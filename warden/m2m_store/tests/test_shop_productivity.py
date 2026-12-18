"""Task 21: shop productivity - the arithmetic, the category rollup, and who may read it."""
# ruff: noqa: F811, F401
from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime

import pytest

from warden.m2m_store import categories, closure
from warden.m2m_store import shop_productivity as sp
from warden.m2m_store.inventory import _conn, _db_lock

from .test_ai_feeds import API, _product, _store, fresh
from .test_ai_feeds import client as store_client
from .test_native_checkout import _buy, _stripe_hook, psp
from .test_native_checkout import _store as _paying_store
from .test_slack_connect import _as, _connect, _route, fake, portal, slack_env

BASE = "/portal/productivity"


def _item(pid="p1", **over):
    return sp.ProductMetricsInput(**{"product_id": pid, "title": pid, "price_minor": 1000, "current_stock": 10,
                                     "ai_score": 90, "ai_eligible": True, "days_since_created": 90} | over)


def _sold(units, price=1000):
    return {"units_sold": units, "priced_units": units, "paid_checkout_revenue_minor": units * price}


def _paid(store_id, pid, qty=2, unit=1000, currency="USD", tenant="tenant-a"):
    now = datetime.now(UTC).isoformat()
    with _db_lock, _conn() as con:
        con.execute(
            "INSERT INTO checkout_sessions(id, store_id, tenant_id, provider, status_token_sha256, state,"
            " currency, subtotal_minor, shipping_minor, total_minor, line_items_json, expires_at, paid_at,"
            " created_at) VALUES(?,?,?,'stripe','x','PAID',?,?,0,?,?,0,?,?)",
            (uuid.uuid4().hex, store_id, tenant, currency, qty * unit, qty * unit,
             json.dumps([{"product_id": pid, "title": "t", "qty": qty, "unit_minor": unit}]), now, now))


def _request(store_id, pid, status, qty, tenant="tenant-a"):
    now = datetime.now(UTC).isoformat()
    with _db_lock, _conn() as con:
        con.execute(
            "INSERT INTO m2m_order_requests(id, store_id, seller_tenant_id, status, currency, subtotal_minor,"
            " shipping_minor, duty_estimate_minor, total_minor, country, items_json, contact_enc,"
            " buyer_token_hash, history_json, created_at, updated_at)"
            " VALUES(?,?,?,?,'USD',0,0,0,0,'US',?,'sealed','h','[]',?,?)",
            (uuid.uuid4().hex, store_id, tenant, status,
             json.dumps([{"product_id": pid, "qty": qty, "unit_minor": 1000}]), now, now))


# 1 -- arithmetic --------------------------------------------------------------

def test_pareto_grades_by_revenue_and_zero_sales_never_divides():
    rows = {r.product_id: r for r in sp.compute_product_productivity(
        [_item("big", **_sold(80)), _item("mid", **_sold(15)), _item("tail", **_sold(5)),
         _item("none", current_stock=0)])}
    assert [rows[k].abc_grade for k in ("big", "mid", "tail", "none")] == ["A", "B", "C", "C"]
    assert rows["none"].sell_through_pct == 0.0 and rows["none"].days_of_inventory is None
    assert rows["none"].return_rate_pct is None and rows["none"].agent_conversion_pct is None


def test_reorder_covers_lead_time_plus_cover_and_actions():
    [row] = sp.compute_product_productivity([_item(current_stock=5, **_sold(30))])
    assert row.days_of_inventory == 5.0 and row.recommended_action == "REORDER_URGENT"
    assert row.reorder_qty_suggested == 1 * (14 + 45) - 5
    [blocked] = sp.compute_product_productivity([_item(ai_score=40, ai_eligible=False)])
    assert blocked.recommended_action == "FIX_AI_BLOCKER"


def test_a_new_product_is_not_dead_stock_and_is_not_cleared():
    [new] = sp.compute_product_productivity([_item(days_since_created=20)])
    [old] = sp.compute_product_productivity([_item(days_since_created=21)])
    assert not new.is_dead_stock and new.recommended_action == "HOLD_OPTIMIZE"
    assert old.is_dead_stock and old.recommended_action == "CLEAR_DEAD_STOCK"


def test_margin_is_null_without_cogs_and_exact_with_it():
    [none] = sp.compute_product_productivity([_item(**_sold(10))])
    assert (none.gross_margin_minor, none.gross_margin_pct, none.gmroi,
            none.inventory_cost_value_minor) == (None, None, None, None)
    [known] = sp.compute_product_productivity([_item(cogs_minor=400, **_sold(10))])
    assert known.gross_margin_minor == 6000 and known.gross_margin_pct == 60.0
    assert known.gmroi == round(6000 * (365 / 30) / 4000, 2)


def test_unpaid_requests_never_count_as_revenue(store_client):
    sid = _store(store_client)
    pid = _product(store_client, sid)
    _paid(sid, pid, qty=2)
    _paid(sid, pid, qty=1, unit=900, currency="EUR")
    _request(sid, pid, "COMPLETED", 3)
    _request(sid, pid, "ACCEPTED", 7)
    _request(sid, pid, "PENDING_MERCHANT", 4)
    _request(sid, pid, "CANCELLED", 9)
    [row] = sp.store_report(sid, "tenant-a", 30)["rows"]
    assert (row.paid_checkout_revenue_minor, row.seller_confirmed_revenue_minor) == (2000, 3000)
    assert row.units_sold == 6 and row.quote_demand_units == 11


def test_a_card_payment_is_counted_once(store_client, portal, slack_env, psp):
    sid, pid = _paying_store(portal, store_client)
    order = _buy(store_client, pid).json()
    assert _stripe_hook(store_client, order).status_code == 200
    report = sp.store_report(sid, "tenant-a", 30)
    [row] = report["rows"]
    assert report["current"]["orders"] == 1 and row.units_sold == 2
    assert row.seller_confirmed_revenue_minor == 0
    assert row.revenue_minor == 2 * row.price_minor


# 2 -- categories ---------------------------------------------------------------

def test_a_product_in_parent_and_child_counts_once(store_client):
    sid = _store(store_client)
    pid = _product(store_client, sid)
    _paid(sid, pid, qty=2)
    parent = store_client.post(f"{API}/stores/{sid}/categories", json={"name": "Paint", "slug": "paint"}).json()["id"]
    child = store_client.post(f"{API}/stores/{sid}/categories",
                              json={"name": "Red", "slug": "red", "parent_id": parent}).json()["id"]
    for cid in (parent, child):
        categories.members(sid, cid, "tenant-a", categories.MembersIn(action="assign", product_ids=[pid]))
    [root] = sp.category_tree("tenant-a", sid, 30)["tree"]
    assert root["has_multi_category_overlap"] and not root["children"][0]["has_multi_category_overlap"]
    assert root["subtree"]["revenue_minor"] == 2000 and root["subtree"]["active_skus"] == 1
    assert root["subtree"]["category_gmroi"] is None


# 3 -- routes -------------------------------------------------------------------

ROUTES = (("get", f"{BASE}/summary"), ("get", f"{BASE}/products?store_id={{sid}}"),
          ("get", f"{BASE}/categories?store_id={{sid}}"), ("get", f"{BASE}/export.csv?store_id={{sid}}"),
          ("post", f"{BASE}/slack-digest?store_id={{sid}}"),
          ("patch", "/portal/stores/{sid}/products/{pid}/unit-economics"))


def test_no_session_is_401_and_another_tenants_store_is_404(store_client, portal, slack_env, fake):
    sid = _store(store_client)
    pid = _product(store_client, sid)
    for method, path in ROUTES:
        url = path.format(sid=sid, pid=pid)
        body = {"json": {"cogs_minor": 1}} if method == "patch" else {}
        assert getattr(portal, method)(url, **body).status_code == 401, url
        other = getattr(portal, method)(url, headers=_as("tenant-b"), **body)
        if not url.endswith("/summary"):
            assert other.status_code == 404, (url, other.text)
    assert portal.get(f"{BASE}/summary", headers=_as("tenant-b")).json()["active_skus"] == 0


def test_a_member_cannot_read_reports_that_carry_costs(store_client, portal):
    sid = _store(store_client)
    for path in ("summary", f"products?store_id={sid}", f"categories?store_id={sid}", f"export.csv?store_id={sid}"):
        assert portal.get(f"{BASE}/{path}", headers=_as(role="member")).status_code == 403, path
        assert portal.get(f"{BASE}/{path}", headers=_as(role="admin")).status_code == 200, path


def test_margin_is_unknown_when_a_switched_off_product_has_no_cost(store_client, portal):
    sid = _store(store_client)
    pid, gone = _product(store_client, sid), "no-longer-listed"
    _paid(sid, pid)
    portal.patch(f"/portal/stores/{sid}/products/{pid}/unit-economics", headers=_as(), json={"cogs_minor": 400})
    def margin():
        return sp.summary("tenant-a", sid, 30)["money"]["USD"]["gross_margin_minor"]
    assert margin() == 1200
    _paid(sid, gone)
    assert margin() is None


def test_a_free_line_takes_its_cost_out_of_the_margin(store_client, portal):
    sid = _store(store_client)
    pid = _product(store_client, sid)
    _paid(sid, pid)
    _paid(sid, "gift", qty=2, unit=0)
    portal.patch(f"/portal/stores/{sid}/products/{pid}/unit-economics", headers=_as(), json={"cogs_minor": 400})
    assert sp.summary("tenant-a", sid, 30)["money"]["USD"]["gross_margin_minor"] is None


def test_a_free_line_of_a_costed_product_lowers_the_margin(store_client, portal):
    sid = _store(store_client)
    pid = _product(store_client, sid)
    _paid(sid, pid)
    _paid(sid, pid, qty=1, unit=0)
    portal.patch(f"/portal/stores/{sid}/products/{pid}/unit-economics", headers=_as(), json={"cogs_minor": 400})
    assert sp.summary("tenant-a", sid, 30)["money"]["USD"]["gross_margin_minor"] == 800


def test_unit_economics_validates_writes_only_what_is_sent_and_is_purged(store_client, portal):
    sid = _store(store_client)
    pid = _product(store_client, sid)
    url = f"/portal/stores/{sid}/products/{pid}/unit-economics"
    for bad in ({"cogs_minor": -1}, {"supplier_lead_time_days": 0}, {"price_minor": 1}):
        assert portal.patch(url, headers=_as(), json=bad).status_code == 422, bad
    assert portal.patch(url, headers=_as(role="member"), json={"cogs_minor": 1}).status_code == 403
    assert portal.patch(url, headers=_as(), json={"cogs_minor": 400}).status_code == 200
    r = portal.patch(url, headers=_as(), json={"supplier_lead_time_days": 21})
    assert r.json()["cogs_minor"] == 400 and r.json()["supplier_lead_time_days"] == 21
    assert closure.export_tenant("tenant-a")["stores"][0]["unit_economics"][0]["cogs_minor"] == 400
    # Another tenant's buyer never sees the cost.
    public = store_client.get(f"{API}/products/{pid}", headers={"X-Test-Tenant": "tenant-b"})
    assert "cogs" not in public.text
    closure.purge_tenant("tenant-a")
    assert sp.economics(sid, "tenant-a") == {}


def test_csv_neutralizes_formulas_and_keeps_negative_numbers(store_client, portal):
    sid = _store(store_client)
    pid = _product(store_client, sid, name="=CMD|' /C calc'!A0")
    _paid(sid, pid, qty=2)
    portal.patch(f"/portal/stores/{sid}/products/{pid}/unit-economics", headers=_as(), json={"cogs_minor": 5000})
    text = portal.get(f"{BASE}/export.csv?store_id={sid}", headers=_as()).text
    assert "'=CMD" in text and ",-8000," in text


def test_digest_needs_slack_and_carries_no_names_or_buyers(store_client, portal, slack_env, fake, monkeypatch):
    sid = _store(store_client)
    pid = _product(store_client, sid, name="Secret Sauce")
    _paid(sid, pid)
    url = f"{BASE}/slack-digest?store_id={sid}"
    assert portal.post(url, headers=_as()).status_code == 409
    _connect(portal)
    assert portal.post(url, headers=_as()).status_code == 409  # connected, no channel chosen
    _route(portal)
    sent: list = []
    from warden.m2m_store import slack_connect as slack
    monkeypatch.setattr(slack, "_send", lambda *a, **kw: sent.append(a))
    assert portal.post(url, headers=_as()).status_code == 200
    [call] = sent
    body = json.dumps(call)
    assert call[1] == "C456" and "20 USD" in body
    assert "Secret Sauce" not in body and "@" not in body


@pytest.mark.parametrize("days", [0, 45, 365])
def test_only_the_four_windows_are_accepted(portal, days):
    assert portal.get(f"{BASE}/summary?window_days={days}", headers=_as()).status_code == 422


# 4 -- P0 fixes: counts that reconcile, the score's parts, the Uncategorized row -------

def _age(pid, days=90):
    old = datetime.fromtimestamp(datetime.now(UTC).timestamp() - days * 86400, UTC).isoformat()
    with _db_lock, _conn() as con:
        con.execute("UPDATE m2m_products SET created_at=? WHERE id=?", (old, pid))


def test_the_score_parts_add_up_to_the_total_and_say_returns_are_not_tracked():
    [row] = sp.compute_product_productivity([_item(ai_score=10, ai_eligible=False, current_stock=5, price_minor=5000)])
    assert row.is_dead_stock and row.productivity_score == 15
    assert row.score_breakdown.model_dump() == {
        "velocity_pts": 0, "ai_readiness_pts": 3, "stock_health_pts": 2, "quality_pts": 10,
        "total_score": 15, "returns_tracked": False}
    for item in (_item("a", **_sold(30), current_stock=5), _item("b", ai_score=55, ai_eligible=False),
                 _item("d", ai_score=55, current_stock=124, **_sold(1)),
                 _item("c", current_stock=0, **_sold(7))):
        [r] = sp.compute_product_productivity([item])
        b = r.score_breakdown
        assert b.velocity_pts + b.ai_readiness_pts + b.stock_health_pts + b.quality_pts == b.total_score
        assert r.productivity_score == b.total_score


def test_a_returns_rate_takes_points_off_quality_only_when_it_is_known():
    kw = {"sell_through_pct": 40.0, "ai_score": 80, "current_stock": 5, "units_sold": 3,
          "is_dead_stock": False, "doi": 30.0, "lead_time_days": 14}
    assert sp.compute_score_breakdown(**kw).quality_pts == 10
    known = sp.compute_score_breakdown(**kw, return_rate_pct=12.0)
    assert known.quality_pts == 6 and known.returns_tracked


def test_the_summary_keeps_primary_counts_apart_from_the_risk_flags(store_client):
    sid = _store(store_client)
    pid = _product(store_client, sid, stock=5, profile=False)
    _age(pid)
    data = sp.summary("tenant-a", sid, 30)
    assert data["primary_action_counts"]["FIX_AI_BLOCKER"] == 1
    assert data["primary_action_counts"]["CLEAR_DEAD_STOCK"] == 0
    assert data["risk_flag_counts"] == {"dead_stock_total": 1, "ai_blocker_total": 1,
                                        "reorder_urgent_total": 0, "clear_dead_stock_list_total": 1}
    assert data["dead_stock_rule"] == {"window_days": 30, "min_age_days": 21}
    for days in sp.WINDOWS:  # the caption quotes the window the backend counted
        assert sp.summary("tenant-a", sid, days)["dead_stock_rule"]["window_days"] == days
        assert sp.products("tenant-a", sid, days)["dead_stock_rule"]["window_days"] == days
    [row] = data["priority_queue"]  # one row per product, even with two risks
    assert row["at_risk_kind"] == "inventory_retail_value" and row["at_risk_minor"] == 25000
    assert row["score_breakdown"]["total_score"] == row["productivity_score"]


def test_revenue_at_stake_is_only_for_a_product_that_sells(store_client):
    sid = _store(store_client)
    pid = _product(store_client, sid, stock=1)
    _age(pid)
    _paid(sid, pid, qty=6)
    [row] = sp.summary("tenant-a", sid, 30)["priority_queue"]
    assert row["recommended_action"] == "REORDER_URGENT" and row["at_risk_kind"] == "revenue_at_stake"
    assert row["at_risk_minor"] == 6000


def test_an_unplaced_product_is_one_uncategorized_row_and_an_empty_category_has_no_skus(store_client):
    sid = _store(store_client)
    pid = _product(store_client, sid, stock=5, profile=False)
    _age(pid)
    empty = store_client.post(f"{API}/stores/{sid}/categories", json={"name": "Empty", "slug": "empty"}).json()["id"]
    data = sp.category_tree("tenant-a", sid, 30)
    by_id = {n["id"]: n for n in data["tree"]}
    assert by_id[empty]["subtree"]["active_skus"] == 0 and by_id[empty]["subtree"]["ai_ready_pct"] is None
    loose = by_id[sp.UNCATEGORIZED]
    assert loose["is_uncategorized"] and loose["name"] == "Uncategorized"
    assert loose["subtree"]["active_skus"] == 1 and loose["subtree"]["dead_stock_value_minor"] == 25000
    assert loose["subtree"]["ai_ready_pct"] == 0.0
    assert data["store_totals"]["active_skus"] == 1
    assert [r["product_id"] for r in sp.products("tenant-a", sid, 30, category_id=sp.UNCATEGORIZED)["products"]] == [pid]
    categories.members(sid, empty, "tenant-a", categories.MembersIn(action="assign", product_ids=[pid]))
    after = sp.category_tree("tenant-a", sid, 30)
    assert sp.UNCATEGORIZED not in {n["id"] for n in after["tree"]}  # nothing left over: no row
    assert sp.products("tenant-a", sid, 30, category_id=sp.UNCATEGORIZED)["products"] == []
