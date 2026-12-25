"""PR-HA2a, live audit fixes: free-form facts, why a draft is empty, honest readiness, badge parity,
and checklist items that open a draft instead of a dead end."""
from __future__ import annotations

from warden.m2m_store import help_assistant as ha
from warden.m2m_store import sales_workbench

from . import test_ai_feeds as feeds
from .test_ai_feeds import _enable, _product, _store
from .test_help_assistant import API, HA, T, _no_model, _url

fresh, store_client = feeds.fresh, feeds.client


def _audit(client, sid):
    r = client.get(_url(sid, "audit"), headers=HA)
    assert r.status_code == 200, r.text
    return r.json()


def test_facts_that_are_already_saved_are_named_and_the_missing_starters_are_asked(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    greeting = sales_workbench._default_greeting(sid)
    r = store_client.post(_url(sid, "plan"), headers=HA, json={
        "rubric": "sales_agent", "gap_code": "no_starter_prompts", "merchant_input": f"- Greeting: {greeting}"})
    assert r.status_code == 200, r.text
    plan = r.json()
    assert plan["items"] == []
    assert plan["already_matching_fields"] == ["welcome_message"]
    assert [m["key"] for m in plan["missing_required_facts"]] == ["starter_prompts"]
    assert plan["nothing_reason"] == "needs_facts"


def test_plain_questions_and_sentences_need_no_name_value_format(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    r = store_client.post(_url(sid, "plan"), headers=HA, json={
        "rubric": "sales_agent", "merchant_input": "Do you ship paint abroad?\n* Which paint suits a garage floor?"})
    assert r.status_code == 200, r.text
    items = {i["field"]: i["proposed"] for i in r.json()["items"]}
    assert items["starter_prompts"] == ["Do you ship paint abroad?", "Which paint suits a garage floor?"]
    pid = _product(store_client, sid, profile=False)
    r = store_client.post(_url(sid, "plan"), headers=HA, json={
        "rubric": "product_profile", "target_id": pid,
        "merchant_input": "Water based wall paint for indoor rooms.\nFinish = matte"})
    assert r.status_code == 200, r.text
    items = {i["field"]: i["proposed"] for i in r.json()["items"]}
    assert items["plain_description"] == "Water based wall paint for indoor rooms."
    assert items["technical_attributes"]["Finish"] == "matte"


def test_ai_feeds_are_not_ready_while_no_product_is_published(store_client):
    sid = _store(store_client)
    _product(store_client, sid, profile=False)
    _enable(store_client, sid)
    a = _audit(store_client, sid)
    card = next(c for c in a["rubrics"] if c["rubric"] == "ai_feeds")
    assert card["completion_pct"] < 100 and card["config_gaps"] >= 1
    gap = next(g for g in a["gaps"] if g["code"] == "nothing_published")
    assert gap["message"].startswith("0 products are ready to publish") and gap["draft_rubric"] == "product_profile"


def test_no_connected_site_reads_as_optional_not_as_100_percent(store_client):
    sid = _store(store_client)
    card = next(c for c in _audit(store_client, sid)["rubrics"] if c["rubric"] == "connected_sites")
    assert card["completion_pct"] is None and card["note"] == "Optional · No external site connected"


def test_the_badge_counts_exactly_the_rows_the_screen_lists(store_client):
    sid = _store(store_client)
    _product(store_client, sid, profile=False)
    a = _audit(store_client, sid)
    listed = len([g for g in a["gaps"] if g["kind"] == "CONFIG_GAP"]) + len(
        [g for g in a["gaps"] if g["kind"] == "OPERATIONAL_REVIEW"])
    assert a["actionable_gaps"] == a["gaps_total"] == listed
    assert any(not g["draft_rubric"] for g in a["gaps"])  # link-only rows are counted too


def test_a_missing_barcode_is_fixed_in_the_assistant_for_that_very_product(store_client):
    sid = _store(store_client)
    pid = _product(store_client, sid, profile=False)
    gap = next(g for g in _audit(store_client, sid)["gaps"] if g["code"] == "no_gtin")
    assert (gap["draft_rubric"], gap["target_id"], gap["prefill"]) == ("products_bulk_table", pid, "GTIN: ")
    r = store_client.post(_url(sid, "tables/plan"), headers=HA, json={
        "rubric": "products_bulk_table", "target_id": gap["target_id"], "merchant_input": "GTIN: 4006381333931"})
    assert r.status_code == 200, r.text
    row = r.json()["rows"][0]
    assert (row["action"], row["product_id"], row["gtin"], row["ok"]) == ("UPDATE", pid, "4006381333931", True)
    other = store_client.post(_url(sid, "tables/plan"), headers=HA, json={
        "rubric": "products_bulk_table", "target_id": "nope", "merchant_input": "GTIN: 4006381333931"})
    assert other.status_code == 404


def test_no_shipping_zone_opens_the_zone_table(store_client):
    sid = _store(store_client)
    gap = next(g for g in _audit(store_client, sid)["gaps"] if g["code"] == "no_shipping_zone")
    assert gap["draft_rubric"] == "shipping_zones_table"


def test_an_uncategorized_product_is_offered_the_empty_categories(store_client):
    sid = _store(store_client)
    pid = _product(store_client, sid, name="Color hair", profile=False)
    store_client.post(f"{API}/stores/{sid}/categories", headers=T, json={"slug": "color-hair", "name": "color hair"})
    gap = next(g for g in _audit(store_client, sid)["gaps"] if g["code"] == "uncategorized_product")
    assert gap["target_id"] == pid and gap["draft_rubric"] == "products_bulk_table"
    assert "“color hair”" in gap["message"] and gap["prefill"] == "Category: color-hair"


def test_starter_suggestions_come_only_from_ready_products(store_client):
    sid = _store(store_client)
    assert ha.starter_suggestions(sid, "tenant-a") == []
    _product(store_client, sid, name="Garage Floor Paint")
    suggestions = ha.starter_suggestions(sid, "tenant-a")
    assert suggestions and all("Garage Floor Paint" in q for q in suggestions)
    assert ha._ungrounded_prompts(sid, "tenant-a", suggestions) == []
