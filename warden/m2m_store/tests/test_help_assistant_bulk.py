"""Store Help Assistant step 2a (PR-HA2a): table rubrics, W1 stock guards and read-only guidance."""
from __future__ import annotations

import contextlib
import json
import threading
import uuid

import pytest

from warden.db.connect import open_persistent_db
from warden.m2m_store import help_assistant_bulk as hab
from warden.m2m_store import native_checkout
from warden.m2m_store.inventory import _conn, _db_lock, _get_db_path

from . import test_ai_feeds as feeds
from .test_ai_feeds import _product, _store
from .test_help_assistant import HA, HB, _url
from .test_slack_connect import _as

fresh, store_client = feeds.fresh, feeds.client

API = "/m2m-store"
T = {"X-Test-Tenant": "tenant-a"}


def _key():
    return "k-" + uuid.uuid4().hex


def _no_model(monkeypatch):
    def unavailable(*a, **k):
        from warden.m2m_store import assist
        raise assist.AssistUnavailableError("no key")
    monkeypatch.setattr(hab, "_llm_rows", unavailable)


def _with_sku(pid, sku, stock=None, reserved=None):
    with _db_lock, _conn() as con:
        con.execute("UPDATE m2m_products SET data_json=json_set(data_json,'$.sku',?) WHERE id=?", (sku, pid))
        if stock is not None:
            con.execute("UPDATE m2m_products SET data_json=json_set(data_json,'$.stock',?) WHERE id=?", (stock, pid))
        if reserved is not None:
            con.execute("UPDATE m2m_products SET data_json=json_set(data_json,'$.reserved',?) WHERE id=?",
                        (reserved, pid))


def _session(con, cs, sid, state, items):
    con.execute("INSERT INTO checkout_sessions(id, store_id, tenant_id, provider, status_token_sha256, state,"
                " currency, subtotal_minor, shipping_minor, total_minor, line_items_json, expires_at, created_at)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", (cs, sid, "tenant-a", "stripe", "t", state, "USD", 1, 0, 1,
                                                        items, 0, "x"))


def _rows_outside_telemetry(con):
    return [ln for ln in con.iterdump() if ln.startswith("INSERT INTO") and "help_assistant_events" not in ln]


def _product_row(pid):
    with _db_lock, _conn() as con:
        return json.loads(con.execute("SELECT data_json FROM m2m_products WHERE id=?", (pid,)).fetchone()[0])


def _plan(client, sid, rubric, text, **answers):
    r = client.post(_url(sid, "tables/plan"), headers=HA,
                    json={"rubric": rubric, "merchant_input": text, "answers": answers})
    assert r.status_code == 200, r.text
    return r.json()


def _apply_products(client, sid, rows, key=None):
    return client.post(_url(sid, "tables/apply"), headers=HA, json={
        "rubric": "products_bulk_table", "idempotency_key": key or _key(), "product_rows": rows})


def _row_in(r, **over):
    keep = ("action", "product_id", "expected_revision", "base_stock", "apply_stock_qty", "title", "sku", "gtin",
            "price", "currency", "stock_qty", "category_slug")
    return {k: r[k] for k in keep if k in r and r[k] is not None} | over


# ── Products: parsing, grounding, formula cells ───────────────────────────────

def test_a_pasted_table_is_read_without_a_model_and_formula_cells_are_neutralized(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    out = _plan(store_client, sid, "products_bulk_table",
                "sku\ttitle\tprice\tstock\tgtin\nP-1\t=HYPERLINK(\"x\")Red paint\t12.50\t4\t4006381333931\n"
                "P-2\tBlue paint\t9\t\t\n")
    assert out["mode"] == "DETERMINISTIC_PARSE"
    first, second = out["rows"]
    assert first["action"] == "CREATE" and first["ok"], first
    assert not first["title"].startswith("=") and any("Formula" in w for w in first["warnings"])
    assert first["prepared"] == {"sku": "P-1", "name": first["title"], "gtin": "4006381333931",
                                 "price_minor": 1250, "currency": "USD", "stock": 4}
    assert second["ok"] and "stock" not in second["prepared"]


def test_values_a_model_invents_are_dropped_and_the_row_says_so(store_client, monkeypatch):
    sid = _store(store_client)
    monkeypatch.setattr(hab, "_llm_rows", lambda *a, **k: [
        {"sku": "ACME-9", "title": "Primer", "price": "19.99", "stock_qty": "50", "gtin": "4006381333931"}])
    out = _plan(store_client, sid, "products_bulk_table", "primer from acme, about twenty dollars")
    row = out["rows"][0]
    assert out["mode"] == "LLM"
    assert row["sku"] == "" and row["price"] == "" and row["gtin"] == "" and row["stock_qty"] is None
    assert {"sku", "price", "gtin", "stock qty"} <= {m.split(" was ")[0] for m in row["missing_facts"]}
    assert not row["ok"] and row["selected_default"] is False


def test_without_a_header_or_a_model_the_seller_is_asked_for_a_header(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    r = store_client.post(_url(sid, "tables/plan"), headers=HA, json={
        "rubric": "products_bulk_table", "merchant_input": "red paint twelve fifty, four in stock"})
    assert r.status_code == 422 and "first line" in r.json()["detail"]


# ── Products: W1 stock protection ─────────────────────────────────────────────

def test_an_update_leaves_stock_alone_unless_the_row_is_ticked(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    pid = _product(store_client, sid, stock=7, profile=False)
    _with_sku(pid, "P-7")
    out = _plan(store_client, sid, "products_bulk_table", "sku,title,price,stock\nP-7,Paint deluxe,14.00,30\n")
    row = out["rows"][0]
    assert row["action"] == "UPDATE" and row["apply_stock_qty"] is False and "stock_delta" not in row["prepared"]
    r = _apply_products(store_client, sid, [_row_in(row, apply_stock_qty=False)])
    assert r.status_code == 200, r.text
    after = _product_row(pid)
    assert after["stock"] == 7 and after["name"] == "Paint deluxe" and after["price_minor"] == 1400


def test_a_ticked_stock_update_is_a_delta_and_refused_below_open_holds(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    pid = _product(store_client, sid, stock=10, profile=False)
    _with_sku(pid, "P-10", reserved=4)
    row = _plan(store_client, sid, "products_bulk_table", "sku,stock\nP-10,3\n")["rows"][0]
    assert any(w.startswith(hab.STOCK_WARNING) for w in row["warnings"])
    r = _apply_products(store_client, sid, [_row_in(row, apply_stock_qty=True)])
    assert r.status_code == 422 and "reservations" in r.json()["detail"]
    row = _plan(store_client, sid, "products_bulk_table", "sku,stock\nP-10,12\n")["rows"][0]
    _with_sku(pid, "P-10", stock=11)  # a sale moved the stock after the draft
    r = _apply_products(store_client, sid, [_row_in(row, apply_stock_qty=True)])
    assert r.status_code == 409
    row = _plan(store_client, sid, "products_bulk_table", "sku,stock\nP-10,12\n")["rows"][0]
    r = _apply_products(store_client, sid, [_row_in(row, apply_stock_qty=True)])
    assert r.status_code == 200, r.text
    assert _product_row(pid)["stock"] == 12 and _product_row(pid)["reserved"] == 4


def test_w1_review_states_on_a_sku_are_shown_on_its_row(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    pid = _product(store_client, sid, stock=5, profile=False)
    _with_sku(pid, "P-5")
    items = json.dumps([{"product_id": pid, "qty": 1}])
    with _db_lock, _conn() as con:
        for i, note in enumerate(("refunded_check_stock", "refunded_check_return", "partially_refunded_check_return")):
            _session(con, f"cs-{i}", sid, "REFUNDED", items)
            con.execute("INSERT INTO checkout_aftercare(checkout_session_id, store_id, tenant_id, provider, note,"
                        " updated_at) VALUES(?,?,?,?,?,?)", (f"cs-{i}", sid, "tenant-a", "stripe", note, "x"))
        _session(con, "cs-d", sid, "DISPUTED", items)
        con.execute("INSERT INTO fulfillment_dispute_holds(checkout_session_id, store_id, tenant_id, updated_at)"
                    " VALUES('cs-d', ?, 'tenant-a', 'x')", (sid,))
        con.execute("INSERT INTO fulfillment_shipments(id, store_id, tenant_id, checkout_session_id,"
                    " idempotency_uuid, state, items_json, created_at, updated_at)"
                    " VALUES('sh-d', ?, 'tenant-a', 'cs-d', 'u', 'ON_HOLD', '[]', 'x', 'x')", (sid,))
    row = _plan(store_client, sid, "products_bulk_table", "sku,title\nP-5,Paint\n")["rows"][0]
    assert set(row["review_states"]) == {"refunded_check_stock", "refunded_check_return",
                                         "partially_refunded_check_return", "disputed_on_hold"}
    assert any(w.startswith(hab.STOCK_WARNING) for w in row["warnings"])


def test_two_workers_apply_one_key_once_and_a_stale_product_is_a_409(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    out = _plan(store_client, sid, "products_bulk_table", "sku,title,price,stock\nN-1,Varnish,8.00,2\n")
    rows = [_row_in(out["rows"][0])]
    key = _key()
    results = []

    def go():
        results.append(_apply_products(store_client, sid, rows, key))
    threads = [threading.Thread(target=go) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(r.status_code for r in results) == [200, 200]
    assert sorted(bool(r.json()["replayed"]) for r in results) == [False, True]
    with _db_lock, _conn() as con:
        assert con.execute("SELECT COUNT(*) FROM m2m_products WHERE json_extract(data_json,'$.sku')='N-1'"
                           ).fetchone()[0] == 1
    pid = _product(store_client, sid, stock=3, profile=False)
    _with_sku(pid, "S-1")
    row = _plan(store_client, sid, "products_bulk_table", "sku,title\nS-1,Renamed\n")["rows"][0]
    other = open_persistent_db("m2m_store", _get_db_path())  # a second worker, WAL
    other.commit()
    other.execute("BEGIN IMMEDIATE")
    other.execute("UPDATE m2m_products SET data_json=json_set(data_json,'$.description','edited') WHERE id=?", (pid,))
    other.commit()
    r = _apply_products(store_client, sid, [_row_in(row)])
    assert r.status_code == 409
    assert _product_row(pid)["name"] != "Renamed"


def test_a_new_product_needs_usd_and_a_jpy_amount_has_no_decimals(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    rows = _plan(store_client, sid, "products_bulk_table",
                 "sku,title,price,currency\nE-1,Lacquer,10.00,EUR\n")["rows"]
    assert not rows[0]["ok"] and any("USD" in e for e in rows[0]["errors"])
    assert hab._money_minor("1500", "JPY") == 1500
    assert hab._money_minor("12.5", "USD") == 1250
    try:
        hab._money_minor("15.5", "JPY")
        raise AssertionError("JPY takes no decimals")
    except ValueError as exc:
        assert "0 decimal" in str(exc)


# ── Shipping zones ────────────────────────────────────────────────────────────

def _sell_in(sid, *currencies):
    with _db_lock, _conn() as con:
        con.execute("UPDATE m2m_stores SET currencies_json=? WHERE id=?", (json.dumps(["USD", *currencies]), sid))


def test_zone_table_simulation_flags_a_country_zone_in_another_currency(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    _sell_in(sid, "EUR", "JPY")
    out = _plan(store_client, sid, "shipping_zones_table",
                "name,countries,currency,rate,free over,duty,days\n"
                "World,*,USD,15.00,,0,5-9\nGermany,DE,EUR,4.90,50,19,2-3\nJapan,JP,JPY,1200,,10,4-6\n")
    rows = {r["name"]: r for r in out["rows"]}
    assert rows["Japan"]["prepared"]["rate_minor"] == 1200 and rows["Germany"]["prepared"]["rate_minor"] == 490
    assert rows["Germany"]["prepared"]["duty_estimate_bps"] == 1900
    sim = out["simulation"]
    de_usd = next(q for q in sim["quotes"] if q["country"] == "DE" and q["currency"] == "USD")
    assert de_usd["zone"] == "World"
    codes = [f["code"] for f in sim["findings"]]
    assert codes.count("currency_diverges") == 2
    assert sim["minor_digits"] == {"EUR": 2, "JPY": 0, "USD": 2}


def test_zone_replacement_shows_every_removal_and_refuses_a_paying_store_without_cover(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    first = _plan(store_client, sid, "shipping_zones_table", "name,countries,rate\nWorld,*,10\nUS,US,5\n")
    r = store_client.post(_url(sid, "tables/apply"), headers=HA, json={
        "rubric": "shipping_zones_table", "idempotency_key": _key(), "expected_revision": first["expected_revision"],
        "zone_rows": [{k: v for k, v in row.items() if k in hab.ZoneRowIn.model_fields} for row in first["rows"]]})
    assert r.status_code == 200, r.text
    assert r.json()["created"] == 2
    second = _plan(store_client, sid, "shipping_zones_table", "name,countries,rate\nUS,US,6\n", replace_existing="yes")
    actions = {(r["action"], r["name"]) for r in second["rows"]}
    assert actions == {("REPLACE", "US"), ("REMOVE", "World")}
    removal = next(r for r in second["rows"] if r["action"] == "REMOVE")
    assert removal["selected_default"] is True and removal["current"]["countries"] == ["*"]
    monkeypatch.setattr(native_checkout, "checkout_mode", lambda store_id: "NATIVE_CHECKOUT")
    r = store_client.post(_url(sid, "tables/apply"), headers=HA, json={
        "rubric": "shipping_zones_table", "idempotency_key": _key(), "expected_revision": second["expected_revision"],
        "zone_rows": [{"action": "REMOVE", "zone_id": z["zone_id"]} for z in second["rows"]]})
    assert r.status_code == 422 and "no zone quotes in USD" in r.json()["detail"]
    stale = second["expected_revision"]
    store_client.post(f"{API}/stores/{sid}/shipping-zones", headers=T,
                      json={"name": "Extra", "countries": ["CA"], "currency": "USD", "rate_minor": 700})
    r = store_client.post(_url(sid, "tables/apply"), headers=HA, json={
        "rubric": "shipping_zones_table", "idempotency_key": _key(), "expected_revision": stale,
        "zone_rows": [{"action": "REMOVE", "zone_id": removal["zone_id"]}]})
    assert r.status_code == 409, r.text


# ── Read-only guidance ────────────────────────────────────────────────────────

def test_payments_and_3pl_guidance_is_read_only_and_names_the_payplus_gate(store_client):
    sid = _store(store_client)
    with _db_lock, _conn() as con:
        con.execute("INSERT INTO checkout_aftercare(checkout_session_id, store_id, tenant_id, provider, note,"
                    " updated_at) VALUES('cs-r', ?, 'tenant-a', 'stripe', 'refunded_check_stock', 'x')", (sid,))
        con.execute("INSERT INTO fulfillment_cancel_intents(shipment_id, store_id, tenant_id, dispatch_token,"
                    " created_at) VALUES('sh-k', ?, 'tenant-a', 't', 'x')", (sid,))
        before = _rows_outside_telemetry(con)
    pay = store_client.get(_url(sid, "context/payments_checkout"), headers=HA).json()
    assert pay["read_only"] and "sandbox" in pay["payplus_gate"]
    assert [m["note"] for m in pay["markers"]] == ["refunded_check_stock"] and pay["unread_explained"] == list(native_checkout.UNREAD_EXPLAINED)
    ship = store_client.get(_url(sid, "context/shipping_3pl"), headers=HA).json()
    assert any(i["code"] == "no_restock_cancel" for i in ship["reviews"])
    with _db_lock, _conn() as con:
        assert _rows_outside_telemetry(con) == before
    assert store_client.get(_url(sid, "context/payments_checkout"), headers=HB).status_code == 404
    assert store_client.get(_url(sid, "context/orders"), headers=HA).status_code == 422


def test_connected_sites_guidance_keeps_a_quarantine_and_reads_a_pasted_address(store_client):
    sid = _store(store_client)
    site_id = feeds._site(sid, status="QUARANTINED")
    with _db_lock, _conn() as con:
        con.execute("UPDATE m2m_connected_sites SET last_errors_json=? WHERE id=?",
                    (json.dumps([{"field": "price", "reason": "invalid_amount", "count": 3, "first_row": 2}]), site_id))
    out = store_client.get(_url(sid, "context/connected_sites"), headers=HA,
                           params={"url": "https://www.Shop.Example.com/products.json"}).json()
    site = next(s for s in out["sites"] if s["site_id"] == site_id)
    assert site["status"] == "QUARANTINED" and "Read feed now" in site["next_step"]
    assert "currency" in site["fixes"][0]["fix"]
    assert out["normalized"] == {"input_ok": True, "domain": "shop.example.com",
                                 "suggested_connector": "SHOPIFY_JSON",
                                 "feed_url": "https://www.Shop.Example.com/products.json"}
    with _db_lock, _conn() as con:
        assert con.execute("SELECT status FROM m2m_connected_sites WHERE id=?", (site_id,)).fetchone()[0] == "QUARANTINED"


def test_ai_feed_guidance_groups_blockers_and_keeps_the_disclaimer(store_client):
    sid = _store(store_client)
    _product(store_client, sid, profile=False)
    out = store_client.get(_url(sid, "context/ai_feeds"), headers=HA).json()
    assert out["read_only"] and "not a review by OpenAI or Google" in out["note"]
    assert out["excluded_total"] >= 1 and out["excluded_groups"][0]["draft_rubric"] == "product_profile"


def test_table_routes_need_a_signed_in_owner(store_client):
    sid = _store(store_client)
    body = {"rubric": "products_bulk_table", "merchant_input": "sku,title\nA,B\n"}
    assert store_client.post(_url(sid, "tables/plan"), headers=_as(role="member"), json=body).status_code == 403
    assert store_client.post(_url(sid, "tables/plan"), headers=HB, json=body).status_code == 404


def test_a_table_key_reused_for_other_rows_is_a_409(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    rows = _plan(store_client, sid, "products_bulk_table",
                 "sku,title,price\nK-1,Oil,3.00\nK-2,Wax,4.00\n")["rows"]
    key = _key()
    assert _apply_products(store_client, sid, [_row_in(rows[0])], key).status_code == 200
    r = _apply_products(store_client, sid, [_row_in(rows[1])], key)
    assert r.status_code == 409, r.text
    with _db_lock, _conn() as con:
        assert con.execute("SELECT COUNT(*) FROM m2m_products WHERE json_extract(data_json,'$.sku')='K-2'"
                           ).fetchone()[0] == 0


# ── Review fixes (PR #980) ────────────────────────────────────────────────────

def _race_before_tx(monkeypatch, write):
    """Another worker commits ``write`` after the dry run and before the apply's BEGIN IMMEDIATE."""
    real = hab.immediate_tx

    @contextlib.contextmanager
    def raced():
        other = open_persistent_db("m2m_store", _get_db_path())  # a second worker, WAL
        try:
            other.commit()
            other.execute("BEGIN IMMEDIATE")
            write(other)
            other.commit()
        finally:
            other.close()
        with real() as con:
            yield con
    monkeypatch.setattr(hab, "immediate_tx", raced)


def test_a_sku_taken_by_another_worker_after_the_check_is_a_409(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    rival = _product(store_client, sid, stock=1, profile=False)
    row = _plan(store_client, sid, "products_bulk_table", "sku,title,price\nD-1,Primer,9.00\n")["rows"][0]
    assert row["action"] == "CREATE" and row["ok"], row
    _race_before_tx(monkeypatch, lambda con: con.execute(
        "UPDATE m2m_products SET data_json=json_set(data_json,'$.sku','D-1') WHERE id=?", (rival,)))
    r = _apply_products(store_client, sid, [_row_in(row)])
    assert r.status_code == 409, r.text
    with _db_lock, _conn() as con:
        assert con.execute("SELECT COUNT(*) FROM m2m_products WHERE json_extract(data_json,'$.sku')='D-1'"
                           ).fetchone()[0] == 1


def test_a_gtin_taken_by_another_worker_after_the_check_is_a_409(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    rival = _product(store_client, sid, stock=1, profile=False)
    row = _plan(store_client, sid, "products_bulk_table",
                "sku,title,price,gtin\nG-1,Primer,9.00,4006381333931\n")["rows"][0]
    assert row["ok"], row
    _race_before_tx(monkeypatch, lambda con: con.execute(
        "UPDATE m2m_products SET data_json=json_set(data_json,'$.gtin','4006381333931') WHERE id=?", (rival,)))
    assert _apply_products(store_client, sid, [_row_in(row)]).status_code == 409
    with _db_lock, _conn() as con:
        assert con.execute("SELECT COUNT(*) FROM m2m_products WHERE json_extract(data_json,'$.sku')='G-1'"
                           ).fetchone()[0] == 0


def test_a_negative_number_cell_is_refused_not_turned_positive(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    row = _plan(store_client, sid, "products_bulk_table", "sku,title,price,stock\nN-9,Paint,-4.00,-5\n")["rows"][0]
    assert not row["ok"]
    assert "Stock cannot be negative." in row["errors"] and any("negative" in e for e in row["errors"] if "Price" in e)
    assert row["stock_qty"] is None and "stock" not in row["prepared"]
    zone = _plan(store_client, sid, "shipping_zones_table", "name,countries,currency,rate\nHome,US,USD,-3\n")["rows"][0]
    assert not zone["ok"] and zone["prepared"] is None


def test_shipping_zone_apply_requires_the_revision(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    out = _plan(store_client, sid, "shipping_zones_table", "name,countries,currency,rate\nHome,US,USD,5.00\n")
    assert out["expected_revision"] == hab.zone_set_revision([])  # an empty set has a fixed hash too
    rows = [{k: v for k, v in r.items() if k in hab.ZoneRowIn.model_fields} for r in out["rows"]]
    missing = store_client.post(_url(sid, "tables/apply"), headers=HA, json={
        "rubric": "shipping_zones_table", "idempotency_key": _key(), "zone_rows": rows})
    assert missing.status_code == 422
    ok = store_client.post(_url(sid, "tables/apply"), headers=HA, json={
        "rubric": "shipping_zones_table", "idempotency_key": _key(), "expected_revision": out["expected_revision"],
        "zone_rows": rows})
    assert ok.status_code == 200, ok.text


def test_a_rest_of_world_zone_must_be_in_the_sellers_text(store_client, monkeypatch):
    sid = _store(store_client)
    monkeypatch.setattr(hab, "_llm_rows", lambda *a, **k: [
        {"name": "World", "countries": "*", "currency": "USD", "rate": "15"}])
    invented = _plan(store_client, sid, "shipping_zones_table", "germany costs 15 dollars")["rows"][0]
    assert invented["countries"] == [] and any("countries" in m for m in invented["missing_facts"])
    said = _plan(store_client, sid, "shipping_zones_table", "the rest of the world pays 15 USD")["rows"][0]
    assert said["countries"] == ["*"] and said["ok"], said


def test_a_bracket_in_a_country_cell_is_a_row_error_not_a_crash(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    row = _plan(store_client, sid, "shipping_zones_table", "name;countries;currency;rate\nOdd;(DE;USD;5\n")["rows"][0]
    assert not row["ok"] and row["errors"], row  # escaped, then refused by the zone model


def test_the_preview_shows_the_current_category_and_the_dry_run_says_if_checkout_pays(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    pid = _product(store_client, sid, stock=1, profile=False)
    _with_sku(pid, "C-1")
    row = _plan(store_client, sid, "products_bulk_table", "sku,title\nC-1,Renamed\n")["rows"][0]
    assert row["current"]["category_slug"] == ""
    sim = _plan(store_client, sid, "shipping_zones_table", "name,countries,currency,rate\nHome,US,USD,5\n")["simulation"]
    assert sim["paying_checkout"] is False


# ── Follow-ups after the merge of PR #980 ─────────────────────────────────────

def test_negative_delivery_days_are_refused_and_ranges_still_parse(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    assert hab._days("5-9") == (5, 9) and hab._days("5 - 9") == (5, 9) and hab._days("3 to 6 days") == (3, 6)
    assert hab._days("-5") == (-5, -5) and hab._days("2 to -5") == (-5, 2)
    zone = _plan(store_client, sid, "shipping_zones_table",
                 "name,countries,currency,rate,days\nHome,US,USD,5.00,-5\n")["rows"][0]
    assert not zone["ok"] and "Delivery days cannot be negative." in zone["errors"] and zone["prepared"] is None
    ranged = _plan(store_client, sid, "shipping_zones_table",
                   "name,countries,currency,rate,days\nHome,US,USD,5.00,5-9\n")["rows"][0]
    assert ranged["ok"] and (ranged["min_days"], ranged["max_days"]) == (5, 9)


def test_apply_refuses_negative_delivery_days(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    out = _plan(store_client, sid, "shipping_zones_table", "name,countries,currency,rate\nHome,US,USD,5.00\n")
    rows = [{k: v for k, v in r.items() if k in hab.ZoneRowIn.model_fields} for r in out["rows"]]
    rows[0]["min_days"] = -5
    r = store_client.post(_url(sid, "tables/apply"), headers=HA, json={
        "rubric": "shipping_zones_table", "idempotency_key": _key(), "expected_revision": out["expected_revision"],
        "zone_rows": rows})
    assert r.status_code == 422, r.text


def test_a_create_row_naming_a_product_id_is_refused(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    rival = _product(store_client, sid, stock=1, profile=False)
    row = _plan(store_client, sid, "products_bulk_table", "sku,title,price\nC-1,Primer,9.00\n")["rows"][0]
    assert row["action"] == "CREATE" and row["ok"], row
    forged = {**_row_in(row), "product_id": rival}
    assert _apply_products(store_client, sid, [forged]).status_code == 422
    with _db_lock, _conn() as con:
        assert con.execute("SELECT COUNT(*) FROM m2m_products WHERE json_extract(data_json,'$.sku')='C-1'"
                           ).fetchone()[0] == 0


def test_a_create_row_never_owns_an_existing_sku_inside_the_transaction(store_client, monkeypatch):
    _no_model(monkeypatch)
    sid = _store(store_client)
    rival = _product(store_client, sid, stock=1, profile=False)
    with _db_lock, _conn() as con:
        con.execute("UPDATE m2m_products SET data_json=json_set(data_json,'$.sku','R-1') WHERE id=?", (rival,))
        con.commit()
        tenant = con.execute("SELECT json_extract(data_json,'$.tenant_id') FROM m2m_products WHERE id=?",
                             (rival,)).fetchone()[0]
        rows = [{"row": 1, "action": "CREATE", "product_id": rival, "prepared": {"sku": "R-1"}}]
        with pytest.raises(hab.HelpAssistantConflictError):
            hab._assert_unique(con, sid, tenant, rows)
        update = [{"row": 1, "action": "UPDATE", "product_id": rival, "prepared": {"sku": "R-1"}}]
        hab._assert_unique(con, sid, tenant, update)  # the product keeps its own SKU
