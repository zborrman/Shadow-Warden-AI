"""Store Help Assistant (PR-HA1): audit, grounded drafts, dry-run checks and the atomic apply."""
from __future__ import annotations

import os
import subprocess
import sys
import uuid

from fastapi import FastAPI
from fastapi.testclient import TestClient

from warden.db.connect import open_persistent_db
from warden.m2m_store import closure, native_checkout
from warden.m2m_store import help_assistant as ha
from warden.m2m_store.inventory import _conn, _db_lock, _get_db_path

from . import test_ai_feeds as feeds
from .test_ai_feeds import _product, _store
from .test_slack_connect import _as

fresh, store_client = feeds.fresh, feeds.client

API = "/m2m-store"
T = {"X-Test-Tenant": "tenant-a"}   # the store routes used to set a store up
B = {"X-Test-Tenant": "tenant-b"}
HA = _as()                          # the Help Assistant needs a signed-in owner
HB = _as("tenant-b")


def _url(sid, tail):
    return f"{API}/stores/{sid}/help-assistant/{tail}"


def _no_model(monkeypatch):
    def unavailable(*a, **k):
        from warden.m2m_store import assist
        raise assist.AssistUnavailableError("no key")
    monkeypatch.setattr(ha, "_llm", unavailable)


def _key():
    return "k-" + uuid.uuid4().hex


# ── Startup, auth, quota order ───────────────────────────────────────────────

def test_the_required_router_imports_and_mounts_without_a_model_key():
    code = ("import sys; sys.modules['anthropic'] = None\n"
            "from fastapi.routing import APIRoute\n"
            "from warden.m2m_store import api\n"
            "paths = {r.path for r in api.router.routes if isinstance(r, APIRoute)}\n"
            "assert '/m2m-store/stores/{store_id}/help-assistant/plan' in paths, paths\n")
    env = {k: v for k, v in os.environ.items() if k != "ANTHROPIC_API_KEY"} | {"ANTHROPIC_API_KEY": ""}
    r = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=180)
    assert r.returncode == 0, r.stderr[-2000:]


def test_only_a_signed_in_owner_reaches_the_assistant():
    from warden.m2m_store import scoped_keys_and_billing as sk
    from warden.m2m_store.api import router

    app = FastAPI()
    app.include_router(router)
    raw = TestClient(app)
    for method, tail in (("get", "audit"), ("post", "plan"), ("post", "apply")):
        for headers in ({}, {"Authorization": "Bearer not-a-session"}, {"X-API-Key": "any-key"}):
            r = getattr(raw, method)(_url("s1", tail), headers=headers)
            assert r.status_code == 401, (tail, headers, r.status_code)
        body = {"plan": {"rubric": "sales_agent"}, "apply": {"rubric": "sales_agent", "idempotency_key": _key(),
                                                             "changes": {"agent_display_name": "x y"}}}.get(tail)
        kw = {"json": body} if body else {}
        assert getattr(raw, method)(_url("s1", tail), headers=_as(role="member"), **kw).status_code == 403
    assert not {k for k in sk.ROUTE_SCOPES if "help-assistant" in k}


def test_another_sellers_store_is_404_without_spending_the_owners_allowance(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    body = {"rubric": "sales_agent", "merchant_input": "greeting: Ask about our paints."}
    for _ in range(15):
        assert store_client.post(_url(sid, "plan"), headers=HB, json=body).status_code == 404
    for _ in range(10):
        assert store_client.post(_url(sid, "plan"), headers=HA, json=body).status_code == 200
    assert store_client.post(_url(sid, "plan"), headers=HA, json=body).status_code == 429


# ── Audit ────────────────────────────────────────────────────────────────────

def _w1_state(sid):
    with _db_lock, _conn() as con:
        for i, note in enumerate(ha.REVIEW_NOTES):
            con.execute("INSERT INTO checkout_aftercare(checkout_session_id, store_id, tenant_id, provider,"
                        " note, updated_at) VALUES(?,?,?,?,?,?)", (f"cs-{i}", sid, "tenant-a", "stripe", note, "x"))
        con.execute("INSERT INTO fulfillment_dispute_holds(checkout_session_id, store_id, tenant_id, updated_at)"
                    " VALUES('cs-d', ?, 'tenant-a', 'x')", (sid,))
        con.execute("INSERT INTO fulfillment_shipments(id, store_id, tenant_id, checkout_session_id,"
                    " idempotency_uuid, state, items_json, created_at, updated_at)"
                    " VALUES('sh-d', ?, 'tenant-a', 'cs-d', 'u', 'ON_HOLD', '[]', 'x', 'x')", (sid,))
        con.execute("INSERT INTO fulfillment_stock_restorations(checkout_session_id, store_id, tenant_id, reason,"
                    " restored_at) VALUES('cs-u', ?, 'tenant-a', 'shipment_canceled:unrecorded', 'x')", (sid,))


def test_the_audit_shows_order_and_stock_state_read_only(store_client):
    sid = _store(store_client)
    _w1_state(sid)
    r = store_client.get(_url(sid, "audit"), headers=HA)
    assert r.status_code == 200, r.text
    ops = {g["code"]: g for g in r.json()["gaps"] if g["kind"] == "OPERATIONAL_REVIEW"}
    assert set(ops) == {*ha.REVIEW_NOTES, "disputed_on_hold", "stock_count_needed"}
    assert all(g["draft_rubric"] == "" and g["link"] for g in ops.values())
    cards = {c["rubric"]: c for c in r.json()["rubrics"]}
    assert len(cards) == 8 and cards["shipping_3pl"]["operational_reviews"] == 2
    assert store_client.get(_url(sid, "audit"), headers=HB).status_code == 404


def test_the_audit_flags_a_paying_store_with_no_zone_in_its_currency(store_client, monkeypatch):
    sid = _store(store_client)
    monkeypatch.setattr(native_checkout, "checkout_mode", lambda store_id: "NATIVE_CHECKOUT")
    codes = {g["code"] for g in store_client.get(_url(sid, "audit"), headers=HA).json()["gaps"]}
    assert "no_zone_in_currency" in codes


# ── Plan: grounding and dry run ──────────────────────────────────────────────

def test_hard_facts_the_seller_never_gave_are_dropped_and_asked_for(store_client, monkeypatch):
    sid = _store(store_client)
    pid = _product(store_client, sid, profile=False)
    monkeypatch.setattr(ha, "_llm", lambda *a, **k: {
        "identifier_value": "4006381333931", "brand_name": "Acme",
        "technical_attributes": {"INCI ingredients": "Aqua, Glycerin", "finish": "matte"},
        "plain_description": "Lasts 48 hours on steel."})
    r = store_client.post(_url(sid, "plan"), headers=HA, json={
        "rubric": "product_profile", "target_id": pid, "merchant_input": "Brand: Acme\nfinish: matte"})
    assert r.status_code == 200, r.text
    out = r.json()
    fields = {i["field"]: i for i in out["items"]}
    assert "identifier_value" not in fields and "plain_description" not in fields
    assert fields["technical_attributes"]["proposed"] == {"finish": "matte"}
    assert fields["brand_name"]["provenance"] == "MERCHANT_PROVIDED"
    asked = {m["key"] for m in out["missing_required_facts"]}
    assert {"identifier_value", "technical_attributes.INCI ingredients", "plain_description"} <= asked
    assert out["mode"] == "LLM"


def test_without_a_model_the_draft_is_a_template_and_saves_nothing(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    secret = "zz-private-" + uuid.uuid4().hex
    r = store_client.post(_url(sid, "plan"), headers=HA, json={
        "rubric": "documents_settings", "merchant_input": f"support email: help@acme.example\nnote: {secret}"})
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["mode"] == "DETERMINISTIC_FALLBACK"
    assert [(i["field"], i["proposed"], i["provenance"]) for i in out["items"]] == [
        ("support_email", "help@acme.example", "MERCHANT_PROVIDED")]
    with _db_lock, _conn() as con:
        assert secret not in "\n".join(con.iterdump())
        assert con.execute("SELECT support_email FROM m2m_store_settings").fetchone() is None


def test_greetings_that_promise_a_hold_or_a_quote_only_checkout_are_refused(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    for text in ("Ask for a checkout link and pay now.", "We reserve stock for you while you chat."):
        r = store_client.post(_url(sid, "plan"), headers=HA, json={
            "rubric": "sales_agent", "merchant_input": f"greeting: {text}"})
        assert r.status_code == 200, r.text
        dry = r.json()["dry_run_summary"]
        assert dry["ok"] is False and dry["errors"], text
        r = store_client.post(_url(sid, "apply"), headers=HA, json={
            "rubric": "sales_agent", "idempotency_key": _key(), "changes": {"welcome_message": text}})
        assert r.status_code == 422, text


def test_stock_and_unknown_fields_cannot_be_changed(store_client):
    sid = _store(store_client)
    pid = _product(store_client, sid)
    r = store_client.post(_url(sid, "apply"), headers=HA, json={
        "rubric": "product_profile", "target_id": pid, "idempotency_key": _key(), "changes": {"stock_qty": 99}})
    assert r.status_code == 422
    stock = store_client.get(f"{API}/stores/{sid}/products", headers=T).json()
    assert next(p for p in stock if p["id"] == pid)["stock"] == 3


def test_a_paying_store_without_a_zone_in_its_currency_gets_a_settings_warning(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    monkeypatch.setattr(native_checkout, "enabled", lambda store_id: True)
    r = store_client.post(_url(sid, "plan"), headers=HA, json={
        "rubric": "documents_settings", "merchant_input": "legal name: Acme Paints Ltd"})
    warnings = r.json()["dry_run_summary"]["warnings"]
    assert any("No shipping zone quotes in USD" in w for w in warnings), warnings


# ── Apply ────────────────────────────────────────────────────────────────────

def test_apply_writes_only_the_ticked_fields_once(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    pid = _product(store_client, sid)
    before = store_client.get(f"{API}/products/{pid}/agentic-profile", headers=T).json()["profile"]
    draft = store_client.post(_url(sid, "plan"), headers=HA, json={
        "rubric": "product_profile", "target_id": pid, "merchant_input": "Brand: Acme Pro"}).json()
    key = _key()
    body = {"rubric": "product_profile", "target_id": pid, "idempotency_key": key,
            "expected_revision": draft["expected_revision"], "changes": {"brand_name": "Acme Pro"}}
    r = store_client.post(_url(sid, "apply"), headers=HA, json=body)
    assert r.status_code == 200, r.text
    assert r.json()["replayed"] is False and "score_after" in r.json()
    after = store_client.get(f"{API}/products/{pid}/agentic-profile", headers=T).json()["profile"]
    assert after == before | {"brand_name": "Acme Pro"}
    again = store_client.post(_url(sid, "apply"), headers=HA, json=body)
    assert again.status_code == 200 and again.json()["replayed"] is True
    with _db_lock, _conn() as con:
        assert con.execute("SELECT COUNT(*) FROM help_assistant_idempotency").fetchone()[0] == 1


def test_a_record_changed_by_another_worker_is_a_409(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    draft = store_client.post(_url(sid, "plan"), headers=HA, json={
        "rubric": "sales_agent", "merchant_input": "display name: Paint helper"}).json()
    other = open_persistent_db("m2m_store", _get_db_path())  # a second worker's connection, WAL
    other.commit()
    other.execute("BEGIN IMMEDIATE")
    other.execute("INSERT INTO m2m_sales_agent_configs(store_id, tenant_id, data_json, updated_at)"
                  " VALUES(?,?,?,?)", (sid, "tenant-a", '{"agent_display_name": "Theirs"}', "2099-01-01"))
    other.commit()
    r = store_client.post(_url(sid, "apply"), headers=HA, json={
        "rubric": "sales_agent", "idempotency_key": _key(), "expected_revision": draft["expected_revision"],
        "changes": {"agent_display_name": "Paint helper"}})
    assert r.status_code == 409, r.text
    from warden.m2m_store import sales_workbench
    assert sales_workbench.saved_config(sid).agent_display_name == "Theirs"


def test_category_guides_may_not_promise_a_hold_and_disclosures_inherit(store_client):
    sid = _store(store_client)
    parent = store_client.post(f"{API}/stores/{sid}/categories", headers=T,
                               json={"slug": "paint", "name": "Paint"}).json()["id"]
    child = store_client.post(f"{API}/stores/{sid}/categories", headers=T,
                              json={"slug": "spray", "name": "Spray", "parent_id": parent}).json()["id"]
    r = store_client.post(_url(sid, "apply"), headers=HA, json={
        "rubric": "categories", "target_id": parent, "idempotency_key": _key(),
        "changes": {"disclosures": ["FLAMMABLE_HAZMAT"]}})
    assert r.status_code == 200, r.text
    r = store_client.post(_url(sid, "apply"), headers=HA, json={
        "rubric": "categories", "target_id": child, "idempotency_key": _key(),
        "changes": {"ai_buying_guide": "We hold your items for an hour."}})
    assert r.status_code == 422
    r = store_client.post(_url(sid, "apply"), headers=HA, json={
        "rubric": "categories", "target_id": child, "idempotency_key": _key(),
        "changes": {"disclosures": ["FLAMMABLE_HAZMAT"], "card_archetype": "INDUSTRIAL_CHEMICALS_PAINT"}})
    assert r.status_code == 200 and any("parent" in w for w in r.json()["warnings"]), r.text


# ── Privacy and data rights ──────────────────────────────────────────────────

def test_counts_are_exported_purged_and_read_by_the_hour_index(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    store_client.get(_url(sid, "audit"), headers=HA)
    store_client.post(_url(sid, "apply"), headers=HA, json={
        "rubric": "documents_settings", "idempotency_key": _key(), "changes": {"legal_business_name": "Acme Ltd"}})
    exported = closure.export_tenant("tenant-a")
    events = [e for s in exported["stores"] for e in s.get("help_assistant_events", [])]
    assert {e["event_kind"] for e in events} >= {"audit", "apply"}
    keys = [k for s in exported["stores"] for k in s.get("help_assistant_idempotency", [])]
    assert len(keys) == 1 and keys[0]["request_hash"] and set(keys[0]) == {
        "idempotency_key", "rubric", "response_hash", "request_hash", "created_at"}
    with _db_lock, _conn() as con:
        plan = " ".join(str(r[-1]) for r in con.execute(
            "EXPLAIN QUERY PLAN SELECT count FROM help_assistant_events_hourly WHERE store_id=? AND hour>=?",
            (sid, 0)).fetchall())
    assert "ix_help_assistant_hour" in plan, plan
    closure.purge_tenant("tenant-a")
    with _db_lock, _conn() as con:
        for table in ("help_assistant_events_hourly", "help_assistant_idempotency"):
            assert con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0


# ── Review follow-ups ────────────────────────────────────────────────────────

def test_applying_only_the_name_keeps_the_greeting_following_the_checkout_mode(store_client, monkeypatch):
    from warden.m2m_store import sales_workbench
    sid = _store(store_client)
    monkeypatch.setattr(native_checkout, "checkout_mode", lambda store_id: "NATIVE_CHECKOUT")
    r = store_client.post(_url(sid, "apply"), headers=HA, json={
        "rubric": "sales_agent", "idempotency_key": _key(), "changes": {"agent_display_name": "Paint helper"}})
    assert r.status_code == 200, r.text
    monkeypatch.setattr(native_checkout, "checkout_mode", lambda store_id: "QUOTE_ONLY")
    saved = sales_workbench.saved_config(sid)
    assert saved.agent_display_name == "Paint helper"
    assert saved.welcome_message == sales_workbench.QUOTE_GREETING
    from warden.auth import account_security
    with account_security._conn() as con:
        events = [row[0] for row in con.execute("SELECT event_type FROM portal_security_audit")]
    assert "store.sales_agent_config_updated" in events


def test_an_invented_figure_in_any_attribute_is_dropped(store_client, monkeypatch):
    sid = _store(store_client)
    pid = _product(store_client, sid, profile=False)
    monkeypatch.setattr(ha, "_llm", lambda *a, **k: {"technical_attributes": {"weight": "3.2 kg", "finish": "matte"}})
    out = store_client.post(_url(sid, "plan"), headers=HA, json={
        "rubric": "product_profile", "target_id": pid, "merchant_input": "finish: matte"}).json()
    attrs = next(i for i in out["items"] if i["field"] == "technical_attributes")["proposed"]
    assert attrs == {"finish": "matte"}
    assert "technical_attributes.weight" in {m["key"] for m in out["missing_required_facts"]}


def test_a_save_in_the_same_second_as_the_draft_is_still_a_409(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    pid = _product(store_client, sid)
    draft = store_client.post(_url(sid, "plan"), headers=HA, json={
        "rubric": "product_profile", "target_id": pid, "merchant_input": "Brand: Acme Pro"}).json()
    with _db_lock, _conn() as con:  # another save that leaves updated_at as it was
        con.execute("UPDATE m2m_product_agentic SET data_json=json_set(data_json, '$.brand_name', 'Other')"
                    " WHERE product_id=?", (pid,))
    r = store_client.post(_url(sid, "apply"), headers=HA, json={
        "rubric": "product_profile", "target_id": pid, "idempotency_key": _key(),
        "expected_revision": draft["expected_revision"], "changes": {"brand_name": "Acme Pro"}})
    assert r.status_code == 409, r.text


def test_a_dispute_after_shipping_is_a_review_item(store_client):
    sid = _store(store_client)
    with _db_lock, _conn() as con:
        con.execute("INSERT INTO checkout_aftercare(checkout_session_id, store_id, tenant_id, provider, note,"
                    " updated_at) VALUES('cs-x', ?, 'tenant-a', 'stripe', 'disputed_check_shipment', 'x')", (sid,))
    gaps = store_client.get(_url(sid, "audit"), headers=HA).json()["gaps"]
    assert any(g["code"] == "disputed_check_shipment" and g["kind"] == "OPERATIONAL_REVIEW" for g in gaps)


# ── Review round 1 (CodeRabbit on a179f85f) ──────────────────────────────────

def test_a_key_reused_for_other_fields_is_a_409_not_a_silent_replay(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    key = _key()
    first = {"rubric": "documents_settings", "idempotency_key": key, "changes": {"legal_business_name": "Acme Ltd"}}
    assert store_client.post(_url(sid, "apply"), headers=HA, json=first).status_code == 200
    other = first | {"changes": {"support_email": "help@acme.example"}}
    r = store_client.post(_url(sid, "apply"), headers=HA, json=other)
    assert r.status_code == 409, r.text
    with _db_lock, _conn() as con:
        assert con.execute("SELECT support_email FROM m2m_store_settings WHERE store_id=?", (sid,)).fetchone()[0] == ""


def test_ingredients_and_brands_named_in_prose_or_nested_keys_are_dropped(store_client, monkeypatch):
    sid = _store(store_client)
    pid = _product(store_client, sid, profile=False)
    monkeypatch.setattr(ha, "_llm", lambda *a, **k: {
        "plain_description": "Ingredients: Aqua, Glycerin.",
        "technical_attributes": {"brand": "InventedCo", "finish": "matte", "materials": "steel, oak"},
        "confirmed_uses": ["Made by Acme for walls"]})
    r = store_client.post(_url(sid, "plan"), headers=HA, json={
        "rubric": "product_profile", "target_id": pid, "merchant_input": "finish: matte\nmaterials: steel, oak"})
    out = r.json()
    fields = {i["field"]: i["proposed"] for i in out["items"]}
    assert "plain_description" not in fields and "confirmed_uses" not in fields
    assert fields["technical_attributes"] == {"finish": "matte", "materials": "steel, oak"}
    asked = {m["key"] for m in out["missing_required_facts"]}
    assert {"plain_description", "confirmed_uses", "technical_attributes.brand"} <= asked
    monkeypatch.setattr(ha, "_llm", lambda *a, **k: {"plain_description": "Contains aqua and glycerin."})
    r = store_client.post(_url(sid, "plan"), headers=HA, json={
        "rubric": "product_profile", "target_id": pid, "merchant_input": "INCI: Aqua, Glycerin"})
    assert "plain_description" in {i["field"] for i in r.json()["items"]}


def test_a_hold_promise_with_the_subject_first_is_caught(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    cid = store_client.post(f"{API}/stores/{sid}/categories", headers=T, json={"slug": "paint", "name": "Paint"}).json()["id"]
    for text in ("Your items are reserved while you chat.", "Stock is held during chat."):
        r = store_client.post(_url(sid, "apply"), headers=HA, json={
            "rubric": "sales_agent", "idempotency_key": _key(), "changes": {"welcome_message": text}})
        assert r.status_code == 422, text
        r = store_client.post(_url(sid, "apply"), headers=HA, json={
            "rubric": "categories", "target_id": cid, "idempotency_key": _key(), "changes": {"ai_buying_guide": text}})
        assert r.status_code == 422, text


def test_a_claim_that_names_the_part_first_is_dropped(store_client, monkeypatch):
    sid = _store(store_client)
    pid = _product(store_client, sid, profile=False)
    for prose in ("Glycerin is an ingredient.", "Aqua and Glycerin are the main ingredients.",
                  "InventedCo is the brand.", "Glycerin is one of our ingredients."):
        monkeypatch.setattr(ha, "_llm", lambda *a, _p=prose, **k: {"plain_description": _p})
        out = store_client.post(_url(sid, "plan"), headers=HA, json={
            "rubric": "product_profile", "target_id": pid, "merchant_input": "finish: matte"}).json()
        assert "plain_description" not in {i["field"] for i in out["items"]}, prose
        assert "plain_description" in {m["key"] for m in out["missing_required_facts"]}, prose
    for prose in ("Glycerin is an ingredient.", "For example, Glycerin is one of our ingredients."):
        monkeypatch.setattr(ha, "_llm", lambda *a, _p=prose, **k: {"plain_description": _p})
        out = store_client.post(_url(sid, "plan"), headers=HA, json={
            "rubric": "product_profile", "target_id": pid, "merchant_input": "INCI: Aqua, Glycerin"}).json()
        assert "plain_description" in {i["field"] for i in out["items"]}, prose


def test_product_wording_says_only_what_the_seller_wrote(store_client, monkeypatch):
    sid = _store(store_client)
    pid = _product(store_client, sid, profile=False)
    seller = "INCI: Aqua, Glycerin. Finish: matte."
    for draft in ({"plain_description": "Infused with Glycerin."},
                  {"plain_description": "Gentle, made with Aqua."},
                  {"use_cases": ["Soothes dry skin"]},
                  {"faq_pairs": [{"question": "Is it vegan?", "answer": "Yes, it is vegan."}]}):
        monkeypatch.setattr(ha, "_llm", lambda *a, _d=draft, **k: dict(_d))
        out = store_client.post(_url(sid, "plan"), headers=HA, json={
            "rubric": "product_profile", "target_id": pid, "merchant_input": seller}).json()
        field = next(iter(draft))
        assert field not in {i["field"] for i in out["items"]}, draft
        assert field in {m["key"] for m in out["missing_required_facts"]}, draft
    monkeypatch.setattr(ha, "_llm", lambda *a, **k: {"technical_attributes": {
        "description": "Infused with Glycerin.", "finish": "matte"}})
    out = store_client.post(_url(sid, "plan"), headers=HA, json={
        "rubric": "product_profile", "target_id": pid, "merchant_input": "Finish: matte"}).json()
    attrs = next((i["proposed"] for i in out["items"] if i["field"] == "technical_attributes"), {})
    assert "description" not in attrs and attrs.get("finish") == "matte"
    assert "technical_attributes.description" in {m["key"] for m in out["missing_required_facts"]}
    monkeypatch.setattr(ha, "_llm", lambda *a, **k: {"plain_description": "Made with Aqua and Glycerin. Matte finish."})
    out = store_client.post(_url(sid, "plan"), headers=HA, json={
        "rubric": "product_profile", "target_id": pid, "merchant_input": seller}).json()
    assert "plain_description" in {i["field"] for i in out["items"]}


def test_a_disclaimer_that_stock_is_not_held_is_allowed(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    cid = store_client.post(f"{API}/stores/{sid}/categories", headers=T, json={"slug": "paint", "name": "Paint"}).json()["id"]
    for text in ("Stock is not held during chat.", "Your items are never reserved.",
                 "We do not reserve stock for you."):
        r = store_client.post(_url(sid, "apply"), headers=HA, json={
            "rubric": "sales_agent", "idempotency_key": _key(), "changes": {"welcome_message": text}})
        assert r.status_code == 200, (text, r.text)
        r = store_client.post(_url(sid, "apply"), headers=HA, json={
            "rubric": "categories", "target_id": cid, "idempotency_key": _key(), "changes": {"ai_buying_guide": text}})
        assert r.status_code == 200, (text, r.text)
    gaps = {g["code"] for g in store_client.get(_url(sid, "audit"), headers=HA).json()["gaps"]}
    assert not {"promises_hold", "guide_promises_hold"} & gaps
    for text in ("We reserve stock for you.", "Your items are reserved while you chat.", "No fees. We reserve stock for you."):
        r = store_client.post(_url(sid, "apply"), headers=HA, json={
            "rubric": "sales_agent", "idempotency_key": _key(), "changes": {"welcome_message": text}})
        assert r.status_code == 422, text


def test_reviews_come_before_the_gap_cap(store_client, monkeypatch):
    sid = _store(store_client)
    _w1_state(sid)
    for n in range(3):
        _product(store_client, sid, name=f"Paint {n}", profile=False)
    monkeypatch.setattr(ha, "MAX_GAPS", 3)
    gaps = store_client.get(_url(sid, "audit"), headers=HA).json()["gaps"]
    assert len(gaps) == 3 and all(g["kind"] == "OPERATIONAL_REVIEW" for g in gaps)


def test_an_unexpected_fault_is_not_counted_as_ok(store_client, monkeypatch):
    import pytest

    sid = _store(store_client)
    monkeypatch.setattr(ha, "audit", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        store_client.get(_url(sid, "audit"), headers=HA)
    with _db_lock, _conn() as con:
        rows = con.execute("SELECT status_class FROM help_assistant_events_hourly WHERE store_id=? AND event_kind="
                           "'audit'", (sid,)).fetchall()
    assert [r[0] for r in rows] == ["error"]
