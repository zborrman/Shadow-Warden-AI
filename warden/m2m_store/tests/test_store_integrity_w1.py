"""Wave 1 integrity: router mounting, hosted checkout, order requests, 3PL stock and spend.

Every test here failed on the code before this change (except the pragma and all-or-nothing
guards, which pin behaviour the new transaction code must keep).
"""
# ruff: noqa: F811, F401
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
import time
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from warden import app_factory
from warden.db.connect import open_persistent_db
from warden.m2m_store import fulfillment_3pl as f3
from warden.m2m_store import native_checkout as nc
from warden.m2m_store import order_requests as orq
from warden.m2m_store import sales_agent
from warden.m2m_store.inventory import _conn, _db_lock, _get_db_path, get_inventory

from .test_ai_feeds import API, fresh
from .test_ai_feeds import client as store_client
from .test_fulfillment_3pl import HOOK as WH_HOOK
from .test_fulfillment_3pl import (
    TOKEN,
    _order,
    _pay,
    _raw_shipment,
    _setup,
    _shipments,
    _with_provider,
    shipbob,
    vault,
)
from .test_native_checkout import HOOK, PP, _buy, _row, _store, psp
from .test_slack_connect import _as, portal, slack_env

CONTACT = {"name": "Ada Buyer", "email": "ada@example.org", "address_line1": "1 Main St",
           "city": "Austin", "postal_code": "73301"}


@pytest.fixture
def alerts(monkeypatch):
    sent: list[tuple] = []
    monkeypatch.setattr(f3.slack_connect, "notify", lambda *a, **kw: sent.append((a, kw)))
    return sent


def _stock(pid):
    return get_inventory().get_product(pid).stock


def _stripe(client, kind, obj, event_id=None):
    raw = json.dumps({"id": event_id or "evt_" + secrets.token_hex(6), "type": kind,
                      "data": {"object": obj}}).encode()
    ts = str(int(time.time()))
    sig = hmac.new(HOOK.encode(), ts.encode() + b"." + raw, hashlib.sha256).hexdigest()
    return client.post(f"{API}/storefront/shop-a/webhooks/stripe", content=raw,
                       headers={"Stripe-Signature": f"t={ts},v1={sig}"})


def _paid(client, order, pi):
    r = _stripe(client, "checkout.session.completed", {
        "id": _row(order["checkout_session_id"])["provider_session_id"],
        "client_reference_id": order["checkout_session_id"], "payment_status": "paid",
        "payment_intent": pi, "amount_total": order["total_minor"], "currency": "usd"})
    assert r.status_code == 200 and r.json()["applied"] is True, r.text


def _refund(client, pi, amount, *, whole=True, event_id=None):
    return _stripe(client, "charge.refunded", {"id": "ch_" + pi, "payment_intent": pi, "refunded": whole,
                                               "amount_refunded": amount, "currency": "usd"}, event_id)


# ── Routers fail loudly ───────────────────────────────────────────────────────

def test_a_required_router_that_cannot_import_refuses_to_boot(monkeypatch):
    monkeypatch.delenv("WARDEN_ALLOW_DEGRADED_ROUTERS", raising=False)
    spec = app_factory.RouterSpec("warden.no_such_money_router", label="missing")
    with pytest.raises(app_factory.RequiredRouterError):
        app_factory.register_required_router(FastAPI(), spec)


def test_the_dev_opt_out_boots_degraded_and_never_in_production(monkeypatch):
    monkeypatch.setattr(app_factory, "FAILED_REQUIRED_ROUTERS", [])
    monkeypatch.setenv("WARDEN_ALLOW_DEGRADED_ROUTERS", "true")
    spec = app_factory.RouterSpec("warden.no_such_money_router", label="missing")
    monkeypatch.setattr(app_factory.settings, "warden_env", "dev")
    app_factory.register_required_router(FastAPI(), spec)
    assert app_factory.FAILED_REQUIRED_ROUTERS == ["warden.no_such_money_router"]
    monkeypatch.setattr(app_factory.settings, "warden_env", "production")
    with pytest.raises(app_factory.RequiredRouterError):
        app_factory.register_required_router(FastAPI(), spec)


def test_health_names_a_missing_required_router(monkeypatch):
    from fastapi.testclient import TestClient

    from warden.api import system
    monkeypatch.setattr(system, "FAILED_REQUIRED_ROUTERS", ["warden.m2m_store.api"])
    app = FastAPI()
    app.include_router(system.router)
    body = TestClient(app).get("/health").json()
    assert body["status"] == "degraded" and body["failed_routers"] == ["warden.m2m_store.api"]


def test_every_money_router_is_mounted_as_required():
    source = (Path(__file__).resolve().parents[2] / "main.py").read_text(encoding="utf-8")
    for module in app_factory.REQUIRED_MONEY_ROUTERS:
        assert f'register_required_router(app, _RouterSpec("{module}"' in source, module
        assert f'register_router_safe(app, _RouterSpec("{module}"' not in source, module
    assert not hasattr(app_factory, "OPTIONAL_ROUTERS")


# ── SQLite discipline ─────────────────────────────────────────────────────────

def test_a_store_connection_has_wal_busy_timeout_and_foreign_keys(fresh):
    with _db_lock, _conn() as con:
        assert con.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert con.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
        assert con.execute("PRAGMA foreign_keys").fetchone()[0] == 1


# ── Order requests ────────────────────────────────────────────────────────────

def _quote_shop(portal, store_client):
    sid, pid = _store(portal, store_client)
    r = store_client.post(f"{API}/stores/{sid}/shipping-zones", json={
        "name": "US", "countries": ["US"], "currency": "USD", "rate_minor": 700,
        "free_over_minor": None, "duty_estimate_bps": 1250, "min_days": 2, "max_days": 5})
    assert r.status_code == 201, r.text
    return sid, pid


def _request(store_client, pid, qty=2):
    r = store_client.post(f"{API}/storefront/shop-a/order-requests", json={
        "items": [{"product_id": pid, "qty": qty}], "currency": "USD", "country": "US", "contact": CONTACT})
    assert r.status_code == 201, r.text
    return r.json()


def _move(store_client, rid, status):
    return store_client.patch(f"{API}/order-requests/{rid}", json={"status": status})


def test_a_payment_link_saved_meanwhile_survives_the_next_status_change(portal, store_client, psp):
    _, pid = _quote_shop(portal, store_client)
    rid = _request(store_client, pid)["id"]
    assert _move(store_client, rid, "ACCEPTED").status_code == 200
    with _db_lock, _conn() as con:
        stale = con.execute("SELECT * FROM m2m_order_requests WHERE id=?", (rid,)).fetchone()
    orq.set_payment_link(rid, stale["seller_tenant_id"], "https://buy.stripe.com/test_link")
    orq._move(stale, orq.PAID, "seller")  # read before the link was saved
    with _db_lock, _conn() as con:
        history = json.loads(con.execute("SELECT history_json FROM m2m_order_requests WHERE id=?",
                                         (rid,)).fetchone()[0])
    assert [h.get("event") for h in history].count("payment_link") == 1
    assert history[-1]["status"] == orq.PAID


def test_accepting_is_all_or_nothing_even_when_the_status_write_fails(portal, store_client, psp):
    _, pid = _quote_shop(portal, store_client)
    rid = _request(store_client, pid)["id"]
    before = _stock(pid)
    with _db_lock, _conn() as con:
        con.execute("CREATE TRIGGER w1_refuse BEFORE UPDATE OF status ON m2m_order_requests"
                    " BEGIN SELECT RAISE(ABORT, 'refused'); END")
    try:
        with pytest.raises(sqlite3.DatabaseError):
            orq.seller_move(rid, "tenant-a", orq.StatusChangeIn(status="ACCEPTED"))
    finally:
        with _db_lock, _conn() as con:
            con.execute("DROP TRIGGER w1_refuse")
    assert _stock(pid) == before  # the stock went back with the failed status write
    assert _move(store_client, rid, "ACCEPTED").status_code == 200
    assert _stock(pid) == before - 2


def test_a_short_line_takes_nothing(portal, store_client, psp):
    _, pid = _quote_shop(portal, store_client)
    rid = _request(store_client, pid, qty=3)["id"]
    get_inventory().update_stock(pid, -2)  # 1 left
    assert _move(store_client, rid, "ACCEPTED").status_code == 409
    assert _stock(pid) == 1


def test_accept_waits_for_another_workers_write_instead_of_failing(portal, store_client, psp):
    _, pid = _quote_shop(portal, store_client)
    rid = _request(store_client, pid)["id"]
    other = open_persistent_db("m2m_store", _get_db_path())  # a second worker's own connection
    other.commit()
    other.execute("BEGIN IMMEDIATE")
    other.execute("UPDATE m2m_order_requests SET locale='fr' WHERE id=?", (rid,))
    done: dict[str, object] = {}

    def accept() -> None:
        try:
            done["view"] = orq.seller_move(rid, "tenant-a", orq.StatusChangeIn(status="ACCEPTED"))
        except Exception as exc:  # reported through the assertion below
            done["error"] = exc

    t = threading.Thread(target=accept)
    t.start()
    time.sleep(0.4)
    assert t.is_alive()  # waiting on the lock, not failed
    other.execute("COMMIT")
    other.close()
    t.join(10)
    assert "error" not in done and done["view"]["status"] == "ACCEPTED"
    assert _stock(pid) == 1


# ── Hosted checkout ───────────────────────────────────────────────────────────

def test_paid_orders_lists_only_money_that_arrived(portal, store_client, psp):
    sid, pid = _store(portal, store_client)
    get_inventory().update_stock(pid, 10)
    _buy(store_client, pid, qty=1)                            # stays OPEN
    expired = _buy(store_client, pid, qty=1).json()
    with _db_lock, nc._conn() as con:
        con.execute("UPDATE checkout_sessions SET expires_at=1 WHERE id=?", (expired["checkout_session_id"],))
    paid = _buy(store_client, pid, qty=1).json()
    _paid(store_client, paid, "pi_paid")
    refunded = _buy(store_client, pid, qty=1).json()
    _paid(store_client, refunded, "pi_back")
    assert _refund(store_client, "pi_back", refunded["total_minor"]).status_code == 200
    listed = portal.get(f"/portal/stores/{sid}/paid-orders", headers=_as()).json()["orders"]
    assert [o["checkout_session_id"] for o in listed] == [paid["checkout_session_id"]]


def test_a_payplus_callback_before_the_page_reference_is_stored_still_pays(portal, store_client, psp, monkeypatch):
    _, pid = _store(portal, store_client, "payplus")
    seen: dict[str, object] = {}

    def fast_provider(url, **kw):
        sid = kw["json"]["more_info"]
        with _db_lock, nc._conn() as con:
            total = con.execute("SELECT total_minor FROM checkout_sessions WHERE id=?", (sid,)).fetchone()[0]
        raw = json.dumps({"transaction_type": "Charge", "transaction": {
            "uid": "tx-fast", "status_code": "000", "payment_request_uid": "page-fast", "more_info": sid,
            "amount": total / 100, "currency": "USD"}}, separators=(",", ":")).encode()
        sig = base64.b64encode(hmac.new(PP["secret_key"].encode(), raw, hashlib.sha256).digest()).decode()
        seen["result"] = nc.handle_webhook("shop-a", "payplus", raw, {"hash": sig, "user-agent": "PayPlus"})
        return {"data": {"page_request_uid": "page-fast", "payment_page_link": "https://pp.example/pay"}}

    monkeypatch.setattr(nc, "_post", fast_provider)
    r = _buy(store_client, pid)
    assert r.status_code == 201, r.text
    assert seen["result"]["applied"] is True
    row = _row(r.json()["checkout_session_id"])
    assert (row["state"], row["provider_session_id"]) == ("PAID", "page-fast")


def test_a_late_callback_with_another_page_reference_is_refused(portal, store_client, psp):
    _, pid = _store(portal, store_client, "payplus")
    order = _buy(store_client, pid).json()
    from .test_native_checkout import _payplus_hook
    assert _payplus_hook(store_client, order, ref="another-page").status_code == 409
    assert _row(order["checkout_session_id"])["state"] == "OPEN"


def test_order_requests_and_checkout_quote_the_same_shipping_and_duty(portal, store_client, psp):
    _, pid = _quote_shop(portal, store_client)
    request = _request(store_client, pid)
    session = _buy(store_client, pid).json()
    assert session["currency"] == request["currency"] == "USD"
    assert session["subtotal_minor"] == request["subtotal_minor"]
    assert session["shipping_minor"] == request["shipping_minor"] == 700
    assert session["duty_estimate_minor"] == request["duty_estimate_minor"] > 0
    assert session["total_minor"] == request["total_minor"]  # duty is never charged


# ── Refunds and disputes ──────────────────────────────────────────────────────

def test_a_refund_before_the_warehouse_has_it_cancels_and_restocks_once(psp, portal, store_client, shipbob,
                                                                        alerts):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    order = _order(store_client, pid)
    shipbob.state["status"] = 503  # never reaches the warehouse: stays QUEUED
    _pay(store_client, order, address={})  # no address: UNROUTED, nothing reserved
    cs = order["checkout_session_id"]
    with _db_lock, nc._conn() as con:
        con.execute("INSERT OR REPLACE INTO checkout_aftercare(checkout_session_id, store_id, tenant_id,"
                    " provider, payment_ref, updated_at) VALUES(?,?,?,?,?,?)",
                    (cs, sid, "tenant-a", "stripe", "pi_ship", "x"))
    assert _stock(pid) == before - 2
    r = _refund(store_client, "pi_ship", order["total_minor"], event_id="evt_refund")
    assert r.json()["applied"] is True
    assert _row(cs)["state"] == "REFUNDED"
    assert _shipments(store_client, sid)[0]["state"] == "CANCELED"
    assert _stock(pid) == before
    assert _refund(store_client, "pi_ship", order["total_minor"], event_id="evt_refund").json()["applied"] is False
    _refund(store_client, "pi_ship", order["total_minor"], event_id="evt_refund_again")
    assert _stock(pid) == before  # replayed or repeated: restocked once


def test_a_refund_after_dispatch_is_flagged_not_restocked(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    order = _order(store_client, pid)
    _pay(store_client, order)  # SUBMITTED to ShipBob
    cs = order["checkout_session_id"]
    with _db_lock, nc._conn() as con:
        con.execute("INSERT OR REPLACE INTO checkout_aftercare(checkout_session_id, store_id, tenant_id,"
                    " provider, payment_ref, updated_at) VALUES(?,?,?,?,?,?)",
                    (cs, sid, "tenant-a", "stripe", "pi_sent", "x"))
    assert _refund(store_client, "pi_sent", order["total_minor"]).json()["applied"] is True
    assert _row(cs)["state"] == "REFUNDED" and _stock(pid) == before - 2
    assert _shipments(store_client, sid)[0]["state"] == "SUBMITTED"
    with _db_lock, nc._conn() as con:
        assert con.execute("SELECT note FROM checkout_aftercare WHERE checkout_session_id=?",
                           (cs,)).fetchone()[0] == "refunded_check_return"


def test_the_payment_intent_is_kept_and_a_dispute_holds_an_unsent_order(psp, portal, store_client, shipbob,
                                                                       alerts):
    sid, pid, _ = _setup(portal, store_client)
    order = _order(store_client, pid)
    _paid(store_client, order, "pi_disputed")  # no address in this event: UNROUTED
    cs = order["checkout_session_id"]
    r = _stripe(store_client, "charge.dispute.created", {"id": "dp_1", "payment_intent": "pi_disputed",
                                                          "amount": order["total_minor"], "currency": "usd"})
    assert r.json()["applied"] is True
    assert _row(cs)["state"] == "DISPUTED"
    ship = _shipments(store_client, sid)[0]
    assert (ship["state"], ship["hold_or_exception_reason"]) == ("ON_HOLD", "PAYMENT_DISPUTED")
    listed = portal.get(f"/portal/stores/{sid}/paid-orders", headers=_as()).json()["orders"]
    assert listed[0]["state"] == "DISPUTED" and listed[0]["aftercare"] == "disputed_on_hold"
    # A late "completed" never turns the dispute back into a plain payment.
    _stripe(store_client, "checkout.session.completed", {
        "id": _row(cs)["provider_session_id"], "client_reference_id": cs, "payment_status": "paid",
        "payment_intent": "pi_disputed", "amount_total": order["total_minor"], "currency": "usd"})
    assert _row(cs)["state"] == "DISPUTED"


def test_a_part_refund_keeps_the_order_paid_and_flags_it(portal, store_client, psp):
    _, pid = _store(portal, store_client)
    before = _stock(pid)
    order = _buy(store_client, pid).json()
    _paid(store_client, order, "pi_part")
    assert _refund(store_client, "pi_part", 100, whole=False).json()["applied"] is True
    assert _row(order["checkout_session_id"])["state"] == "PAID" and _stock(pid) == before - 2


def test_a_refund_for_a_payment_that_is_not_ours_changes_nothing(portal, store_client, psp):
    _store(portal, store_client)
    assert _refund(store_client, "pi_unknown", 500).json()["applied"] is False


# ── 3PL stock ─────────────────────────────────────────────────────────────────

def test_cancelling_an_unsent_shipment_restocks_once(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    shipbob.state["status"] = 503
    order = _order(store_client, pid)
    _pay(store_client, order)
    ship = _shipments(store_client, sid)[0]
    assert ship["state"] == "QUEUED" and _stock(pid) == before - 2
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/cancel", json={"restock": True})
    assert r.status_code == 200, r.text
    assert r.json()["restocked"] is True
    assert _stock(pid) == before
    with _db_lock, f3._conn() as con:
        assert f3.payment_reversed(con, order["checkout_session_id"], refunded=True) == "canceled"
    assert _stock(pid) == before  # a refund after the cancel restocks nothing more


def test_a_plain_cancel_of_a_paid_order_keeps_the_units_off_sale(psp, portal, store_client, shipbob, alerts):
    # The seller stops the warehouse order to ship it another way: the goods are still owed.
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    shipbob.state["status"] = 503
    order = _order(store_client, pid)
    _pay(store_client, order)
    ship = _shipments(store_client, sid)[0]
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/cancel")
    assert r.status_code == 200, r.text
    assert r.json()["restocked"] is False and r.json()["state"] == "CANCELED"
    assert _stock(pid) == before - 2
    with _db_lock, f3._conn() as con:
        assert con.execute("SELECT COUNT(*) FROM fulfillment_stock_restorations").fetchone()[0] == 0
        con.execute("INSERT OR REPLACE INTO checkout_aftercare(checkout_session_id, store_id, tenant_id,"
                    " provider, payment_ref, updated_at) VALUES(?,?,?,?,?,?)",
                    (order["checkout_session_id"], sid, "tenant-a", "stripe", "pi_kept", "x"))
    # a full refund afterwards: the goods may have gone out another way, so nothing comes back and
    # the order is flagged for a return check
    r = _refund(store_client, "pi_kept", order["total_minor"])
    assert r.status_code == 200 and _row(order["checkout_session_id"])["state"] == "REFUNDED", r.text
    assert _aftercare(order["checkout_session_id"]) == "refunded_check_return"
    assert _stock(pid) == before - 2


def _event(state, topic="x"):
    return {"ref": "", "external": "", "state": state, "at": "", "carrier": "", "number": "", "url": "",
            "topic": topic}


def _apply(state):
    with _db_lock, f3._conn() as con:
        s = con.execute("SELECT * FROM fulfillment_shipments").fetchone()
        return f3._apply_event(con, s, _event(state))


def test_a_hold_before_the_warehouse_has_the_order_keeps_the_stock_reserved(psp, portal, store_client,
                                                                          shipbob, alerts):
    sid, pid, wh = _setup(portal, store_client)
    shipbob.state["status"] = 503
    _pay(store_client, _order(store_client, pid))
    _apply("ON_HOLD")
    cell = store_client.get(f"{API}/stores/{sid}/inventory-matrix").json()["rows"][0]["cells"][0]
    assert (cell["on_hand"], cell["reserved"]) == (10, 2)
    assert _raw_shipment()["reservation_open"] == 1


def test_a_fault_after_shipping_never_moves_the_order_back(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    _pay(store_client, _order(store_client, pid))
    for state in ("SHIPPED", "EXCEPTION", "PICKING", "CANCELED", "ON_HOLD"):
        _apply(state)
    assert _raw_shipment()["state"] == "EXCEPTION"
    _apply("DELIVERED")
    assert _raw_shipment()["state"] == "DELIVERED"
    ship = _shipments(store_client, sid)[0]
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/retry-or-reroute", json={})
    assert r.status_code == 409


def test_a_completed_return_restocks_once(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    _pay(store_client, _order(store_client, pid))
    for state in ("SHIPPED", "DELIVERED", "RETURN_INITIATED", "RETURN_COMPLETED", "RETURN_COMPLETED"):
        _apply(state)
    assert _stock(pid) == before


# ── Reservations, dead code, spend ────────────────────────────────────────────

def test_a_sale_cannot_consume_a_hold_for_another_product_or_amount(fresh):
    inv = get_inventory()
    from warden.m2m_store.models import Product
    a = inv.add_product(Product(name="A", price_base=1, stock=5), tenant_id="t")
    b = inv.add_product(Product(name="B", price_base=1, stock=5), tenant_id="t")
    res = inv.reserve(a.id, 2)
    assert inv.commit_stock(b.id, 2, res) is False
    assert inv.commit_stock(a.id, 3, res) is False
    assert inv.get_product(a.id).reserved == 2 and inv.get_product(b.id).stock == 5
    assert inv.commit_stock(a.id, 2, res) is True
    assert (inv.get_product(a.id).stock, inv.get_product(a.id).reserved) == (3, 0)


def test_the_unused_agent_stock_hold_is_gone():
    assert not hasattr(sales_agent, "hold_stock")
    assert sales_agent.native_checkout_enabled() is False


# ── Review fixes (#971): what a refund gives back, reversals out of order, refunded orders ──

def _set_stock(pid, stock, reserved=0):
    with _db_lock, _conn() as con:
        con.execute("UPDATE m2m_products SET data_json=json_set(data_json,'$.stock',?,'$.reserved',?) WHERE id=?",
                    (stock, reserved, pid))


def _map_payment(sid, cs, pi):
    with _db_lock, nc._conn() as con:
        con.execute("INSERT OR REPLACE INTO checkout_aftercare(checkout_session_id, store_id, tenant_id,"
                    " provider, payment_ref, updated_at) VALUES(?,?,?,?,?,?)", (cs, sid, "tenant-a", "stripe", pi, "x"))


def _aftercare(cs):
    with _db_lock, nc._conn() as con:
        return con.execute("SELECT note FROM checkout_aftercare WHERE checkout_session_id=?", (cs,)).fetchone()[0]


def _pending(sid=None):
    with _db_lock, nc._conn() as con:
        if sid is None:
            return con.execute("SELECT COUNT(*) FROM checkout_pending_reversals").fetchone()[0]
        return con.execute("SELECT COUNT(*) FROM checkout_pending_reversals WHERE store_id=?", (sid,)).fetchone()[0]


def _spent(event_id):
    with _db_lock, nc._conn() as con:
        return con.execute("SELECT 1 FROM checkout_webhook_events WHERE provider_event_id=?",
                           (event_id,)).fetchone() is not None


def test_a_refund_gives_back_only_what_the_payment_took(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    order = _order(store_client, pid)          # two units ordered
    _set_stock(pid, 1)                         # but only one is left when the money arrives
    _pay(store_client, order, address={})      # UNROUTED: not with the warehouse
    cs = order["checkout_session_id"]
    assert _stock(pid) == 0 and _row(cs)["oversold"] == 1
    with _db_lock, nc._conn() as con:
        assert [tuple(r) for r in con.execute(
            "SELECT product_id, qty FROM checkout_stock_debits WHERE checkout_session_id=?", (cs,))] == [(pid, 1)]
    _map_payment(sid, cs, "pi_short")
    assert _refund(store_client, "pi_short", order["total_minor"]).json()["applied"] is True
    assert _shipments(store_client, sid)[0]["state"] == "CANCELED"
    assert _stock(pid) == 1  # the one unit it took, never the two it ordered
    assert _aftercare(cs) == "refunded_restocked"


def test_an_order_paid_before_debits_were_recorded_restocks_nothing(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    order = _order(store_client, pid)
    _pay(store_client, order, address={})
    cs = order["checkout_session_id"]
    with _db_lock, nc._conn() as con:  # as an order paid before this change
        con.execute("DELETE FROM checkout_stock_debits WHERE checkout_session_id=?", (cs,))
    _map_payment(sid, cs, "pi_old")
    assert _refund(store_client, "pi_old", order["total_minor"]).json()["applied"] is True
    assert _shipments(store_client, sid)[0]["state"] == "CANCELED"
    assert _stock(pid) == before - 2  # what it took is unknown: nothing is assumed back
    assert _aftercare(cs) == "refunded_check_stock"
    with _db_lock, f3._conn() as con:
        reason = con.execute("SELECT reason FROM fulfillment_stock_restorations WHERE checkout_session_id=?",
                             (cs,)).fetchone()[0]
        assert reason == "payment_refunded:unrecorded"
        assert f3.restore_order_stock(con, cs, "return_completed") == "already"
    assert _stock(pid) == before - 2


def test_a_shipment_that_ships_during_the_cancel_is_not_restocked(psp, portal, store_client, shipbob, alerts,
                                                                 monkeypatch):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    _pay(store_client, _order(store_client, pid))
    ship = _shipments(store_client, sid)[0]
    assert ship["state"] == "SUBMITTED"

    def provider_cancel_while_it_ships(s, wh):
        _apply("SHIPPED")  # the warehouse's webhook commits during the provider call

    monkeypatch.setattr(f3, "_cancel_at_provider", provider_cancel_while_it_ships)
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/cancel")
    assert r.status_code == 409 and "shipped" in r.text, r.text
    row = _raw_shipment()
    assert (row["state"], row["hold_or_exception_reason"]) == ("EXCEPTION", "CANCELED_AFTER_SHIPPED")
    assert row["shipped_at"]
    assert _stock(pid) == before - 2
    with _db_lock, f3._conn() as con:
        assert con.execute("SELECT COUNT(*) FROM fulfillment_stock_restorations").fetchone()[0] == 0


def test_a_refunded_order_is_shown_and_never_sent_again(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    order = _order(store_client, pid)
    _pay(store_client, order)                  # SUBMITTED
    _apply("EXCEPTION")                        # a fault at the warehouse
    cs = order["checkout_session_id"]
    _map_payment(sid, cs, "pi_fault")
    assert _refund(store_client, "pi_fault", order["total_minor"]).json()["applied"] is True
    ship = _shipments(store_client, sid)[0]
    assert (ship["state"], ship["payment_state"], ship["aftercare"]) == (
        "EXCEPTION", "REFUNDED", "refunded_check_return")
    sent = len(shipbob.calls)
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/retry-or-reroute", json={})
    assert r.status_code == 409 and "refunded" in r.text, r.text
    assert len(shipbob.calls) == sent and _raw_shipment()["state"] == "EXCEPTION"


def test_refunded_orders_lists_every_refund_and_paid_orders_does_not(portal, store_client, psp):
    sid, pid = _store(portal, store_client)
    get_inventory().update_stock(pid, 10)
    kept = _buy(store_client, pid, qty=1).json()
    _paid(store_client, kept, "pi_kept")
    back = _buy(store_client, pid, qty=1).json()
    _paid(store_client, back, "pi_gone")
    assert _refund(store_client, "pi_gone", back["total_minor"]).json()["applied"] is True
    page = portal.get(f"/portal/stores/{sid}/refunded-orders", headers=_as()).json()
    assert page["next_offset"] is None
    refunded = page["orders"]
    assert [(o["checkout_session_id"], o["state"]) for o in refunded] == [(back["checkout_session_id"], "REFUNDED")]
    assert refunded[0]["aftercare"] and refunded[0]["refunded_minor"] == back["total_minor"]
    paid = portal.get(f"/portal/stores/{sid}/paid-orders", headers=_as()).json()["orders"]
    assert [o["checkout_session_id"] for o in paid] == [kept["checkout_session_id"]]


def test_a_refund_before_the_payment_is_matched_waits_and_applies_on_payment(psp, portal, store_client,
                                                                            shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    order = _order(store_client, pid)
    cs = order["checkout_session_id"]
    r = _refund(store_client, "pi_early", order["total_minor"], event_id="evt_early_refund")
    assert r.status_code == 200 and r.json() == {"received": True, "applied": False, "held": True}
    assert _row(cs)["state"] == "OPEN" and not _spent("evt_early_refund") and _pending(sid) == 1
    _paid(store_client, order, "pi_early")     # no address: UNROUTED, not with the warehouse
    assert _row(cs)["state"] == "REFUNDED"
    assert _shipments(store_client, sid)[0]["state"] == "CANCELED"
    assert _stock(pid) == before and _pending(sid) == 0 and _spent("evt_early_refund")
    again = _refund(store_client, "pi_early", order["total_minor"], event_id="evt_early_refund")
    assert again.json()["applied"] is False and _stock(pid) == before


def test_a_refund_while_the_payment_is_processing_stays_retryable(portal, store_client, psp):
    sid, pid = _store(portal, store_client)
    order = _buy(store_client, pid).json()
    cs = order["checkout_session_id"]
    ref = _row(cs)["provider_session_id"]
    slow = {"id": ref, "client_reference_id": cs, "payment_status": "unpaid", "payment_intent": "pi_slow",
            "amount_total": order["total_minor"], "currency": "usd"}
    assert _stripe(store_client, "checkout.session.completed", slow).json()["applied"] is True
    assert _row(cs)["state"] == "PROCESSING"
    r = _refund(store_client, "pi_slow", order["total_minor"], event_id="evt_slow_refund")
    assert r.json() == {"received": True, "applied": False, "held": True}
    assert _row(cs)["state"] == "PROCESSING" and not _spent("evt_slow_refund")
    ok = _stripe(store_client, "checkout.session.async_payment_succeeded", slow | {"payment_status": "paid"})
    assert ok.json()["applied"] is True
    assert _row(cs)["state"] == "REFUNDED" and _spent("evt_slow_refund") and _pending(sid) == 0
    # A replay after it was applied is a duplicate, as before.
    assert _refund(store_client, "pi_slow", order["total_minor"], event_id="evt_slow_refund").json()["applied"] is False


def test_refunds_for_payments_that_are_not_ours_change_no_order_and_stay_bounded(portal, store_client, psp,
                                                                               monkeypatch):
    sid, pid = _store(portal, store_client)
    order = _buy(store_client, pid).json()
    monkeypatch.setattr(nc, "MAX_PENDING_REVERSALS", 3)
    for n in range(5):
        assert _refund(store_client, f"pi_foreign_{n}", 500).json()["applied"] is False
    assert _pending(sid) == 3
    assert _row(order["checkout_session_id"])["state"] == "OPEN"
    with _db_lock, nc._conn() as con:  # held ones expire with the confirmation window
        con.execute("UPDATE checkout_pending_reversals SET received_at=1")
    _refund(store_client, "pi_foreign_late", 500)
    assert _pending(sid) == 1


def test_deleting_a_store_removes_its_stock_restorations(fresh):
    with _db_lock, f3._conn() as con:
        for store in ("store-gone", "store-kept"):
            con.execute("INSERT INTO fulfillment_stock_restorations(checkout_session_id, store_id, tenant_id,"
                        " reason, restored_at) VALUES(?,?,?,?,?)", (f"cs-{store}", store, "t", "x", "now"))
        f3.wipe_store(con, "store-gone")
        left = [r[0] for r in con.execute("SELECT store_id FROM fulfillment_stock_restorations").fetchall()]
    assert left == ["store-kept"]


# ── Review fixes, round 2 (#971) ──────────────────────────────────────────────

def _pay_pi(client, order, pi, *, event_id, address=None):
    from .test_fulfillment_3pl import ADDRESS
    obj = {"id": _row(order["checkout_session_id"])["provider_session_id"],
           "client_reference_id": order["checkout_session_id"], "payment_status": "paid",
           "payment_intent": pi, "amount_total": order["total_minor"], "currency": "usd",
           "customer_details": {"email": "buyer@example.com", "phone": "+15550100"},
           "collected_information": {"shipping_details": {"name": "Private Buyer",
                                                          "address": ADDRESS if address is None else address}}}
    r = _stripe(client, "checkout.session.completed", obj, event_id)
    assert r.status_code == 200, r.text
    return r.json()


def _creates(shipbob):
    return [c for c in shipbob.calls if c.method == "POST" and c.url.path.endswith("/order")]


def test_an_expired_held_refund_is_dropped_not_applied(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    order = _order(store_client, pid)
    assert _refund(store_client, "pi_stale", order["total_minor"], event_id="evt_stale").json()["held"] is True
    with _db_lock, nc._conn() as con:  # four days later, and no other reversal has cleaned up since
        con.execute("UPDATE checkout_pending_reversals SET received_at=received_at-?", (4 * 24 * 3600,))
    _pay_pi(store_client, order, "pi_stale", event_id="evt_pay_stale")
    assert _row(order["checkout_session_id"])["state"] == "PAID"
    assert _shipments(store_client, sid)[0]["state"] == "SUBMITTED"
    assert _pending() == 0 and not _spent("evt_stale")


def test_a_failed_release_holds_the_shipment_and_a_replay_finishes_it(psp, portal, store_client, shipbob,
                                                                    alerts, monkeypatch):
    sid, pid, _ = _setup(portal, store_client)
    order = _order(store_client, pid)
    cs = order["checkout_session_id"]
    assert _refund(store_client, "pi_flaky", 100, whole=False, event_id="evt_part_early").json()["held"] is True
    real = nc._apply_reversal

    def broken(*a, **kw):
        raise RuntimeError("db hiccup")

    monkeypatch.setattr(nc, "_apply_reversal", broken)
    assert _pay_pi(store_client, order, "pi_flaky", event_id="evt_pay_flaky")["applied"] is True
    assert _row(cs)["state"] == "PAID"
    ship = _shipments(store_client, sid)[0]
    assert ship["state"] == "QUEUED" and not _creates(shipbob)
    f3.submit(ship["id"])  # any other sender is refused while the refund waits
    assert _raw_shipment()["state"] == "QUEUED" and not _creates(shipbob)
    monkeypatch.setattr(nc, "_apply_reversal", real)
    assert _pay_pi(store_client, order, "pi_flaky", event_id="evt_pay_flaky")["applied"] is False  # replay
    assert _spent("evt_part_early") and _pending() == 0
    assert _aftercare(cs) == "partially_refunded_check_return"
    assert _shipments(store_client, sid)[0]["state"] == "SUBMITTED" and _creates(shipbob)


def test_a_refund_committed_during_a_retry_is_never_sent(psp, portal, store_client, shipbob, alerts, monkeypatch):
    sid, pid, _ = _setup(portal, store_client)
    shipbob.state["status"] = 503
    order = _order(store_client, pid)
    _pay(store_client, order)
    cs = order["checkout_session_id"]
    ship = _shipments(store_client, sid)[0]
    assert ship["state"] == "QUEUED"
    shipbob.state["status"] = 200
    sent = len(_creates(shipbob))
    real_reroute = f3._reroute

    def refund_during(s, wh, store_id, warehouse_id):
        real_reroute(s, wh, store_id, warehouse_id)  # passes the refund check, holds the claim
        with _db_lock, nc._conn() as con:            # the refund commits; its cancel meets the claim
            con.execute("UPDATE checkout_sessions SET state='REFUNDED' WHERE id=?", (cs,))

    monkeypatch.setattr(f3, "_reroute", refund_during)
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/retry-or-reroute", json={})
    assert r.status_code == 200, r.text
    assert len(_creates(shipbob)) == sent and _raw_shipment()["state"] == "QUEUED"


def test_a_paid_order_is_still_sent_on_retry(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    shipbob.state["status"] = 503
    _pay(store_client, _order(store_client, pid))
    ship = _shipments(store_client, sid)[0]
    shipbob.state["status"] = 200
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/retry-or-reroute", json={})
    assert r.status_code == 200, r.text
    assert _raw_shipment()["state"] == "SUBMITTED"


def test_a_reroute_stops_when_the_warehouse_cancels_meanwhile(psp, portal, store_client, shipbob, alerts,
                                                             monkeypatch):
    sid, pid, wh = _setup(portal, store_client)
    before = _stock(pid)
    _pay(store_client, _order(store_client, pid))   # SUBMITTED, with a warehouse order id
    _apply("ON_HOLD")
    ship = _shipments(store_client, sid)[0]

    def cancel_arrives(s, w):
        _apply("CANCELED")  # the old warehouse's webhook: back on sale, once

    monkeypatch.setattr(f3, "_cancel_at_provider", cancel_arrives)
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/retry-or-reroute",
                          json={"warehouse_id": wh["id"]})
    assert r.status_code == 409 and "changed" in r.text.lower(), r.text
    assert _raw_shipment()["state"] == "CANCELED" and _stock(pid) == before


# ── Review fixes, round 3 (#971) ──────────────────────────────────────────────

def _refund_now(cs):
    with _db_lock, nc._conn() as con:
        con.execute("UPDATE checkout_sessions SET state='REFUNDED' WHERE id=?", (cs,))


def _queued(portal, store_client, shipbob):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    shipbob.state["status"] = 503
    order = _order(store_client, pid)
    _pay(store_client, order)
    shipbob.state["status"] = 201
    ship = _shipments(store_client, sid)[0]
    assert ship["state"] == "QUEUED"
    return sid, pid, before, order["checkout_session_id"], ship["id"]


def test_a_refund_after_the_claim_stops_the_send(psp, portal, store_client, shipbob, alerts, monkeypatch):
    sid, pid, before, cs, ship_id = _queued(portal, store_client, shipbob)
    sent = len(_creates(shipbob))
    real = f3._adapter

    def adapter(wh):
        _refund_now(cs)  # commits after submit's claim, before the warehouse call
        return real(wh)

    monkeypatch.setattr(f3, "_adapter", adapter)
    f3.submit(ship_id)
    row = _raw_shipment()
    assert (row["state"], row["hold_or_exception_reason"]) == ("CANCELED", "PAYMENT_REFUNDED")
    assert len(_creates(shipbob)) == sent and _stock(pid) == before


def test_a_refund_during_the_warehouse_call_takes_the_order_back(psp, portal, store_client, shipbob, alerts,
                                                                monkeypatch):
    sid, pid, before, cs, ship_id = _queued(portal, store_client, shipbob)
    real = f3._adapter

    def adapter(wh):
        client = real(wh)
        create = client.create_order

        def create_then_refund(*a, **kw):
            external = create(*a, **kw)
            _refund_now(cs)  # the refund commits while the warehouse answers
            return external

        client.create_order = create_then_refund
        return client

    monkeypatch.setattr(f3, "_adapter", adapter)
    f3.submit(ship_id)
    assert any(c.method == "POST" and c.url.path.endswith(":cancel") for c in shipbob.calls)
    row = _raw_shipment()
    assert (row["state"], row["hold_or_exception_reason"]) == ("CANCELED", "PAYMENT_REFUNDED")
    assert _stock(pid) == before


def test_a_bound_refund_never_expires_and_a_retry_applies_it(psp, portal, store_client, shipbob, alerts,
                                                            monkeypatch):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    order = _order(store_client, pid)
    cs = order["checkout_session_id"]
    assert _refund(store_client, "pi_bound", order["total_minor"], event_id="evt_bound").json()["held"] is True
    real = nc._apply_reversal
    monkeypatch.setattr(nc, "_apply_reversal", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("down")))
    _pay_pi(store_client, order, "pi_bound", event_id="evt_pay_bound")
    assert _row(cs)["state"] == "PAID" and _raw_shipment()["state"] == "QUEUED" and not _creates(shipbob)
    with _db_lock, nc._conn() as con:  # far past the window, and a cleanup runs
        con.execute("UPDATE checkout_pending_reversals SET received_at=1")
    _refund(store_client, "pi_someone_else", 500)
    with _db_lock, nc._conn() as con:
        assert con.execute("SELECT COUNT(*) FROM checkout_pending_reversals WHERE checkout_session_id=?",
                           (cs,)).fetchone()[0] == 1
    f3.submit(_raw_shipment()["id"])
    assert _raw_shipment()["state"] == "QUEUED" and not _creates(shipbob)
    monkeypatch.setattr(nc, "_apply_reversal", real)
    ship = _shipments(store_client, sid)[0]
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/retry-or-reroute", json={})
    assert r.status_code == 409 and "refunded" in r.text, r.text  # the refund is applied first
    assert _row(cs)["state"] == "REFUNDED" and _raw_shipment()["state"] == "CANCELED"
    assert _stock(pid) == before and not _creates(shipbob)


def test_a_plain_duplicate_payment_event_sends_nothing_again(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    shipbob.state["status"] = 503
    order = _order(store_client, pid)
    _pay_pi(store_client, order, "pi_dup", event_id="evt_pay_dup")
    attempts = len(_creates(shipbob))
    shipbob.state["status"] = 201
    assert _pay_pi(store_client, order, "pi_dup", event_id="evt_pay_dup")["applied"] is False
    assert len(_creates(shipbob)) == attempts and _raw_shipment()["state"] == "QUEUED"


# ── Review fixes, round 4 (#971) ──────────────────────────────────────────────

def test_the_scheduled_pass_applies_a_kept_refund_without_a_replay(psp, portal, store_client, shipbob, alerts,
                                                                  monkeypatch):
    sid, pid, _ = _setup(portal, store_client)
    order = _order(store_client, pid)
    cs = order["checkout_session_id"]
    assert _refund(store_client, "pi_sched", 100, whole=False, event_id="evt_sched").json()["held"] is True
    real = nc._apply_reversal
    monkeypatch.setattr(nc, "_apply_reversal", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("down")))
    _pay_pi(store_client, order, "pi_sched", event_id="evt_pay_sched")
    assert nc.reconcile_held() == {"held": 1, "settled": 0, "sent": 0}  # still failing: still held
    assert _raw_shipment()["state"] == "QUEUED" and not _creates(shipbob)
    monkeypatch.setattr(nc, "_apply_reversal", real)
    assert nc.reconcile_held() == {"held": 1, "settled": 1, "sent": 1}
    assert _aftercare(cs) == "partially_refunded_check_return" and _pending() == 0
    assert _raw_shipment()["state"] == "SUBMITTED" and _creates(shipbob)
    assert nc.reconcile_held() == {"held": 0, "settled": 0, "sent": 0}


def test_the_reconciliation_cron_is_registered():
    src = (Path(__file__).resolve().parents[2] / "workers" / "settings.py").read_text(encoding="utf-8")
    assert "cron(\n            reconcile_held_reversals," in src.split("cron_jobs", 1)[1]
    assert "        reconcile_held_reversals," in src


def test_refunded_orders_are_paged(portal, store_client, psp):
    sid, pid = _store(portal, store_client)
    with _db_lock, nc._conn() as con:
        for n in range(nc.REFUNDED_PAGE * 2 + 1):
            con.execute("INSERT INTO checkout_sessions(id, store_id, tenant_id, provider, status_token_sha256, state,"
                        " currency, subtotal_minor, shipping_minor, total_minor, line_items_json, expires_at,"
                        " paid_at, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (f"cs-ref-{n:03d}", sid, "tenant-a", "stripe", "x", "REFUNDED", "USD", 100, 0, 100,
                         "[]", 1, f"2026-12-01T00:00:{n % 60:02d}", "2026-12-01"))
    seen, offset = [], 0
    while offset is not None:
        page = portal.get(f"/portal/stores/{sid}/refunded-orders", params={"offset": offset}, headers=_as()).json()
        assert len(page["orders"]) <= nc.REFUNDED_PAGE
        seen += [o["checkout_session_id"] for o in page["orders"]]
        offset = page["next_offset"]
    assert len(seen) == len(set(seen)) == nc.REFUNDED_PAGE * 2 + 1


# ── Review fixes, round 5 (#971) ──────────────────────────────────────────────

def _dispute_now(cs):
    """What a dispute webhook commits, while a send may hold the shipment's lease."""
    with _db_lock, nc._conn() as con:
        con.execute("UPDATE checkout_sessions SET state='DISPUTED' WHERE id=?", (cs,))
        return f3.payment_reversed(con, cs, refunded=False)


def _refund_during_send(monkeypatch, cs, *, lookup=None):
    real = f3._adapter

    def adapter(wh):
        _refund_now(cs)  # commits after submit's claim, before the warehouse call
        client = real(wh)
        if lookup is not None:
            client.find_order = lookup
        return client

    monkeypatch.setattr(f3, "_adapter", adapter)


def test_a_refund_never_restocks_while_an_earlier_send_is_unknown(psp, portal, store_client, shipbob, alerts,
                                                                 monkeypatch):
    sid, pid, before, cs, ship_id = _queued(portal, store_client, shipbob)
    assert _raw_shipment()["create_uncertain"] == 1  # the first create got no answer
    sent = len(_creates(shipbob))

    def no_answer(ref):
        raise f3.providers.ProviderError("timeout", transient=True)

    _refund_during_send(monkeypatch, cs, lookup=no_answer)
    f3.submit(ship_id)
    row = _raw_shipment()
    assert (row["state"], row["hold_or_exception_reason"]) == ("EXCEPTION", "REFUNDED_CHECK_WAREHOUSE")
    assert row["create_uncertain"] == 1 and row["encrypted_shipping_pii"]  # the seller still has the address
    assert len(_creates(shipbob)) == sent and _stock(pid) == before - 2
    with _db_lock, nc._conn() as con:
        assert not con.execute("SELECT 1 FROM fulfillment_stock_restorations WHERE checkout_session_id=?",
                               (cs,)).fetchone()


def test_a_refund_stops_an_earlier_send_the_warehouse_kept_before_restocking(psp, portal, store_client, shipbob,
                                                                            alerts, monkeypatch):
    sid, pid, before, cs, ship_id = _queued(portal, store_client, shipbob)
    ref = _raw_shipment()["idempotency_uuid"]
    shipbob.state["existing"] = [{"reference_id": ref, "id": 777}]  # the first create did land
    sent = len(_creates(shipbob))
    _refund_during_send(monkeypatch, cs)
    f3.submit(ship_id)
    assert any(c.method == "POST" and c.url.path.endswith("/order/777:cancel") for c in shipbob.calls)
    row = _raw_shipment()
    assert (row["state"], row["hold_or_exception_reason"]) == ("CANCELED", "PAYMENT_REFUNDED")
    assert len(_creates(shipbob)) == sent and _stock(pid) == before


def test_a_dispute_after_the_claim_holds_the_order_until_the_seller_sends_it(psp, portal, store_client, shipbob,
                                                                            alerts, monkeypatch):
    sid, pid, before, cs, ship_id = _queued(portal, store_client, shipbob)
    with _db_lock, nc._conn() as con:
        con.execute("INSERT OR REPLACE INTO checkout_aftercare(checkout_session_id, store_id, tenant_id,"
                    " provider, payment_ref, note, updated_at) VALUES(?,?,?,?,?,?,?)",
                    (cs, sid, "tenant-a", "stripe", "pi_dsp", "disputed_check_shipment", "x"))
    sent = len(_creates(shipbob))
    real = f3._adapter
    outcome = []

    def adapter(wh):
        outcome.append(_dispute_now(cs))  # the dispute meets the send's lease
        return real(wh)

    monkeypatch.setattr(f3, "_adapter", adapter)
    f3.submit(ship_id)
    assert outcome == ["review"]
    row = _raw_shipment()
    assert (row["state"], row["hold_or_exception_reason"]) == ("ON_HOLD", "PAYMENT_DISPUTED")
    assert len(_creates(shipbob)) == sent and _aftercare(cs) == "disputed_on_hold"
    monkeypatch.setattr(f3, "_adapter", real)
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship_id}/retry-or-reroute", json={})
    assert r.status_code == 200, r.text  # the seller's retry is the release
    assert _raw_shipment()["state"] == "SUBMITTED" and len(_creates(shipbob)) > sent


def test_a_disputed_order_left_queued_is_not_sent_again_without_a_release(psp, portal, store_client, shipbob,
                                                                         alerts):
    sid, pid, before, cs, ship_id = _queued(portal, store_client, shipbob)
    assert _dispute_now(cs) == "review"  # an unanswered create: the row stays QUEUED
    sent = len(_creates(shipbob))
    f3.submit(ship_id)  # a later send, from the sweep or anything else
    row = _raw_shipment()
    assert (row["state"], row["hold_or_exception_reason"]) == ("ON_HOLD", "PAYMENT_DISPUTED")
    assert len(_creates(shipbob)) == sent


def test_a_release_that_keeps_failing_does_not_starve_later_orders(portal, store_client, psp, monkeypatch):
    sid, pid = _store(portal, store_client)
    with _db_lock, nc._conn() as con:
        for n in range(3):
            cs = f"cs-held-{n}"
            con.execute("INSERT INTO checkout_sessions(id, store_id, tenant_id, provider, status_token_sha256, state,"
                        " currency, subtotal_minor, shipping_minor, total_minor, line_items_json, expires_at,"
                        " paid_at, created_at) VALUES(?,?,?,?,?,'PAID','USD',100,0,100,'[]',1,?,?)",
                        (cs, sid, "tenant-a", "stripe", "x", "2026-12-01", "2026-12-01"))
            con.execute("INSERT INTO checkout_pending_reversals(provider, provider_event_id, store_id, tenant_id,"
                        " payment_ref, checkout_session_id, event_json, received_at) VALUES(?,?,?,?,?,?,?,?)",
                        ("stripe", f"evt-held-{n}", sid, "tenant-a", f"pi-held-{n}", cs, "{}", 1000 + n))
    tried: list[str] = []
    monkeypatch.setattr(nc, "settle_held", lambda session_id: tried.append(session_id) or False)
    for _ in range(3):
        assert nc.reconcile_held(limit=1)["held"] == 1  # every order keeps failing
        with _db_lock, nc._conn() as con:  # the next pass is a later second
            con.execute("UPDATE checkout_pending_reversals SET attempted_at=attempted_at-10"
                        " WHERE attempted_at>0")
    assert sorted(tried) == ["cs-held-0", "cs-held-1", "cs-held-2"]


def test_a_paid_order_whose_send_never_started_is_sent_by_the_sweep(psp, portal, store_client, shipbob, alerts,
                                                                   monkeypatch):
    sid, pid, _ = _setup(portal, store_client)
    monkeypatch.setattr(f3, "_run", lambda fn: None)  # the process stops before the queued send runs
    _pay(store_client, _order(store_client, pid))
    ship_id = _raw_shipment()["id"]
    assert _raw_shipment()["state"] == "QUEUED" and not _creates(shipbob)
    assert f3.dispatch_stranded() == 0  # just queued: left to that send for a while
    with _db_lock, f3._conn() as con:
        con.execute("UPDATE fulfillment_dispatch_due SET due_at=due_at-?", (f3.DISPATCH_GRACE_S + 5,))
    assert f3.dispatch_stranded() == 1
    assert _raw_shipment()["state"] == "SUBMITTED" and len(_creates(shipbob)) == 1
    assert f3.dispatch_stranded() == 0
    with _db_lock, f3._conn() as con:
        assert not con.execute("SELECT 1 FROM fulfillment_dispatch_due WHERE shipment_id=?",
                               (ship_id,)).fetchone()


def test_a_send_that_failed_once_waits_for_the_seller_not_the_sweep(psp, portal, store_client, shipbob, alerts):
    sid, pid, before, cs, ship_id = _queued(portal, store_client, shipbob)  # claimed once, then a 503
    sent = len(_creates(shipbob))
    with _db_lock, f3._conn() as con:
        assert not con.execute("SELECT 1 FROM fulfillment_dispatch_due").fetchone()
    assert f3.dispatch_stranded() == 0 and len(_creates(shipbob)) == sent


# ── Review fixes, round 6 (#971) ──────────────────────────────────────────────

def _failing_create(monkeypatch, cs, *, refund=True, attempted=None):
    real = f3._adapter

    def adapter(wh):
        client = real(wh)

        def create(*a, **kw):
            if attempted is not None:
                attempted.append(True)
            if refund:
                _refund_now(cs)  # the refund commits while the warehouse call fails
            raise f3.providers.ProviderError("timeout", transient=True)

        client.create_order = create
        return client

    monkeypatch.setattr(f3, "_adapter", adapter)


def test_a_refund_during_a_failed_create_cancels_and_restocks_once(psp, portal, store_client, shipbob, alerts,
                                                                  monkeypatch):
    sid, pid, before, cs, ship_id = _queued(portal, store_client, shipbob)
    _failing_create(monkeypatch, cs)
    f3.submit(ship_id)  # the warehouse is asked for our reference first: it has none
    row = _raw_shipment()
    assert (row["state"], row["hold_or_exception_reason"]) == ("CANCELED", "PAYMENT_REFUNDED")
    assert row["reservation_open"] == 0 and not row["encrypted_shipping_pii"] and _stock(pid) == before


def test_a_refund_just_before_the_final_write_is_still_caught(psp, portal, store_client, shipbob, alerts,
                                                             monkeypatch):
    sid, pid, before, cs, ship_id = _queued(portal, store_client, shipbob)
    attempted, injected = [], []
    _failing_create(monkeypatch, cs, refund=False, attempted=attempted)
    real = f3._send_blocked

    def checked(con, session_id):
        answer = real(con, session_id)  # every check reads the real payment state
        if attempted and not injected:
            # The first check after the failed create has read "not refunded"; the refund commits
            # with that read, so only the final write can still see it.
            con.execute("UPDATE checkout_sessions SET state='REFUNDED' WHERE id=?", (session_id,))
            injected.append(answer)
        return answer

    monkeypatch.setattr(f3, "_send_blocked", checked)
    f3.submit(ship_id)
    assert injected == [""]
    row = _raw_shipment()
    assert (row["state"], row["hold_or_exception_reason"]) == ("EXCEPTION", "REFUNDED_CHECK_WAREHOUSE")
    assert row["create_uncertain"] == 1 and _stock(pid) == before - 2  # nothing back until the seller checks


def test_a_dispute_during_the_sellers_retry_stays_held(psp, portal, store_client, shipbob, alerts, monkeypatch):
    sid, pid, before, cs, ship_id = _queued(portal, store_client, shipbob)
    sent = len(_creates(shipbob))
    real = f3._reroute

    def dispute_during(s, wh, store_id, warehouse_id):
        real(s, wh, store_id, warehouse_id)
        assert _dispute_now(cs) == "review"  # the retry holds the lease

    monkeypatch.setattr(f3, "_reroute", dispute_during)
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship_id}/retry-or-reroute", json={})
    assert r.status_code == 200, r.text
    row = _raw_shipment()
    assert (row["state"], row["hold_or_exception_reason"]) == ("ON_HOLD", "PAYMENT_DISPUTED")
    assert len(_creates(shipbob)) == sent


def _quiqup_unanswered(psp, portal, store_client, monkeypatch):
    answer, seen = {"status": 503}, []

    def handler(req):
        seen.append(req)
        return httpx.Response(answer["status"], json={"id": "26000001", "status": "pending"})

    monkeypatch.setattr(f3.providers, "_TRANSPORT", httpx.MockTransport(handler))
    sid, pid, wh = _with_provider(psp, portal, store_client, "quiqup", {"access_token": TOKEN,
                                                                        "webhook_secret": WH_HOOK})
    before = _stock(pid)
    order = _order(store_client, pid)
    _pay(store_client, order)
    row = _raw_shipment()
    assert row["state"] == "QUEUED" and row["create_uncertain"] == 1  # Quiqup cannot be asked for it
    answer["status"] = 200
    return sid, pid, before, order["checkout_session_id"], row["id"], seen


def test_a_refunded_order_on_a_warehouse_without_lookup_can_be_cancelled(psp, portal, store_client, alerts,
                                                                        monkeypatch):
    sid, pid, before, cs, ship_id, seen = _quiqup_unanswered(psp, portal, store_client, monkeypatch)
    with _db_lock, nc._conn() as con:
        con.execute("UPDATE checkout_sessions SET state='REFUNDED' WHERE id=?", (cs,))
        assert f3.payment_reversed(con, cs, refunded=True) == "review"  # the warehouse may have it
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship_id}/cancel")
    assert r.status_code == 200, r.text  # sent again under the same reference, then cancelled
    assert any(q.method == "PATCH" and q.url.path.endswith("/orders/26000001") for q in seen)
    assert _raw_shipment()["state"] == "CANCELED" and _stock(pid) == before


def test_a_disputed_order_on_a_warehouse_without_lookup_can_be_sent_again(psp, portal, store_client, alerts,
                                                                         monkeypatch):
    sid, pid, before, cs, ship_id, seen = _quiqup_unanswered(psp, portal, store_client, monkeypatch)
    assert _dispute_now(cs) == "review"
    f3.submit(ship_id)
    assert _raw_shipment()["state"] == "ON_HOLD"
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship_id}/retry-or-reroute", json={})
    assert r.status_code == 200, r.text
    assert _raw_shipment()["state"] == "SUBMITTED"


def test_a_dispute_during_the_warehouse_call_leaves_a_sent_order_for_the_seller(psp, portal, store_client,
                                                                                shipbob, alerts, monkeypatch):
    # The check before the call and the call itself cannot be one transaction. A dispute that lands
    # after the check is a dispute on a sent order: nothing is cancelled or restocked, it is flagged.
    sid, pid, before, cs, ship_id = _queued(portal, store_client, shipbob)
    with _db_lock, nc._conn() as con:
        con.execute("INSERT OR REPLACE INTO checkout_aftercare(checkout_session_id, store_id, tenant_id,"
                    " provider, payment_ref, note, updated_at) VALUES(?,?,?,?,?,?,?)",
                    (cs, sid, "tenant-a", "stripe", "pi_dsp_late", "", "x"))
    real = f3._adapter

    def adapter(wh):
        client = real(wh)
        create = client.create_order

        def create_then_dispute(*a, **kw):
            external = create(*a, **kw)
            with _db_lock, nc._conn() as con:  # what the dispute webhook commits meanwhile
                con.execute("UPDATE checkout_sessions SET state='DISPUTED' WHERE id=?", (cs,))
                assert f3.payment_reversed(con, cs, refunded=False) == "review"
                con.execute("UPDATE checkout_aftercare SET note='disputed_check_shipment' WHERE checkout_session_id=?",
                            (cs,))
            return external

        client.create_order = create_then_dispute
        return client

    monkeypatch.setattr(f3, "_adapter", adapter)
    stock = _stock(pid)
    f3.submit(ship_id)
    row = _raw_shipment()
    assert row["state"] == "SUBMITTED" and row["external_order_id"] == "9001"
    assert not any(c.url.path.endswith(":cancel") for c in shipbob.calls) and _stock(pid) == stock
    assert _aftercare(cs) == "disputed_check_shipment"


def test_a_refund_note_follows_a_warehouse_cancel_that_closed_the_row_first(psp, portal, store_client, shipbob,
                                                                           alerts, monkeypatch):
    from urllib.parse import urlsplit

    from .test_fulfillment_3pl import _sb_headers
    sid, pid, wh = _setup(portal, store_client)
    before = _stock(pid)
    shipbob.state["status"] = 503
    order = _order(store_client, pid)
    _pay(store_client, order)
    shipbob.state["status"] = 201
    cs, ship_id = order["checkout_session_id"], _raw_shipment()["id"]
    with _db_lock, nc._conn() as con:
        con.execute("INSERT OR REPLACE INTO checkout_aftercare(checkout_session_id, store_id, tenant_id,"
                    " provider, payment_ref, note, updated_at) VALUES(?,?,?,?,?,?,?)",
                    (cs, sid, "tenant-a", "stripe", "pi_note", "refunded_check_return", "x"))
    real = f3._adapter

    def adapter(w):
        client = real(w)
        create = client.create_order

        def create_then_refund(*a, **kw):
            external = create(*a, **kw)
            _refund_now(cs)  # the refund commits while the warehouse answers
            return external

        def cancel_reported_first(external, address):  # its cancel event lands before ours returns
            ref = _raw_shipment()["idempotency_uuid"]
            raw = json.dumps({"data": {"reference_id": ref, "order_id": int(external)}}).encode()
            r = store_client.post(urlsplit(wh["webhook_url"]).path, content=raw,
                                  headers=_sb_headers(raw, event_id="msg_c", topic="order.shipment.cancelled"))
            assert r.status_code == 200 and r.json()["applied"] is True, r.text

        client.create_order, client.cancel = create_then_refund, cancel_reported_first
        return client

    monkeypatch.setattr(f3, "_adapter", adapter)
    f3.submit(ship_id)
    assert _raw_shipment()["state"] == "CANCELED" and _stock(pid) == before
    assert _aftercare(cs) == "refunded_restocked"


# ── Review fixes, round 8 (#971) ──────────────────────────────────────────────

def _hold_shipped(external):
    """What handle_webhook keeps for a Custom3PL "shipped" event that names only the order number."""
    with _db_lock, f3._conn() as con:
        wh_id = con.execute("SELECT warehouse_id FROM fulfillment_shipments").fetchone()[0]
        wh = dict(con.execute("SELECT * FROM warehouse_locations WHERE id=?", (wh_id,)).fetchone())
        f3._hold_event(con, wh, {"ref": "", "external": external, "state": "SHIPPED", "at": "", "carrier": "",
                                 "number": "", "url": "", "topic": "shipped"})


def _refund_in_create(monkeypatch, cs, during_cancel):
    real = f3._adapter

    def adapter(w):
        client = real(w)
        create, cancel = client.create_order, client.cancel

        def create_then_refund(*a, **kw):
            external = create(*a, **kw)
            _refund_now(cs)  # the refund commits while the warehouse answers
            return external

        def cancel_with_event(external, address):
            during_cancel(external)
            return cancel(external, address)

        client.create_order, client.cancel = create_then_refund, cancel_with_event
        return client

    monkeypatch.setattr(f3, "_adapter", adapter)


def test_a_refund_cancel_finishes_after_a_picking_event_moved_the_row(psp, portal, store_client, shipbob,
                                                                     alerts, monkeypatch):
    sid, pid, before, cs, ship_id = _queued(portal, store_client, shipbob)
    with _db_lock, nc._conn() as con:
        con.execute("INSERT OR REPLACE INTO checkout_aftercare(checkout_session_id, store_id, tenant_id,"
                    " provider, payment_ref, note, updated_at) VALUES(?,?,?,?,?,?,?)",
                    (cs, sid, "tenant-a", "stripe", "pi_pick", "refunded_check_return", "x"))
    _refund_in_create(monkeypatch, cs, lambda external: _apply("PICKING"))  # matched by reference
    f3.submit(ship_id)
    row = _raw_shipment()
    assert (row["state"], row["hold_or_exception_reason"]) == ("CANCELED", "PAYMENT_REFUNDED")
    assert _stock(pid) == before and _aftercare(cs) == "refunded_restocked"


def test_a_refund_cancel_applies_a_kept_shipped_event_before_restocking(psp, portal, store_client, shipbob,
                                                                        alerts, monkeypatch):
    sid, pid, before, cs, ship_id = _queued(portal, store_client, shipbob)
    _refund_in_create(monkeypatch, cs, _hold_shipped)  # the row has no order number yet
    f3.submit(ship_id)
    row = _raw_shipment()
    assert row["external_order_id"] == "9001" and row["shipped_at"]
    assert (row["state"], row["hold_or_exception_reason"]) == ("EXCEPTION", "CANCELED_AFTER_SHIPPED")
    assert _stock(pid) == before - 2  # the parcel left: nothing goes back on sale
    with _db_lock, nc._conn() as con:
        assert not con.execute("SELECT 1 FROM fulfillment_stock_restorations WHERE checkout_session_id=?",
                               (cs,)).fetchone()
        assert not con.execute("SELECT 1 FROM fulfillment_pending_events").fetchone()


def test_a_seller_cancel_applies_a_kept_shipped_event_for_the_order_it_found(psp, portal, store_client, shipbob,
                                                                           alerts, monkeypatch):
    sid, pid, before, cs, ship_id = _queued(portal, store_client, shipbob)
    ref = _raw_shipment()["idempotency_uuid"]
    shipbob.state["existing"] = [{"reference_id": ref, "id": 777}]  # the unanswered create did land
    real = f3._adapter

    def adapter(w):
        client = real(w)
        cancel = client.cancel

        def cancel_with_event(external, address):
            _hold_shipped(external)
            return cancel(external, address)

        client.cancel = cancel_with_event
        return client

    monkeypatch.setattr(f3, "_adapter", adapter)
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship_id}/cancel")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "shipped_meanwhile", r.text
    row = _raw_shipment()
    assert row["external_order_id"] == "777" and row["shipped_at"]
    assert _stock(pid) == before - 2


def test_a_reroute_refuses_when_a_kept_shipped_event_names_the_order_it_resent(psp, portal, store_client, alerts,
                                                                              monkeypatch):
    sid, pid, before, cs, ship_id, seen = _quiqup_unanswered(psp, portal, store_client, monkeypatch)
    assert _dispute_now(cs) == "review"
    f3.submit(ship_id)
    assert _raw_shipment()["state"] == "ON_HOLD"
    real = f3._adapter

    def adapter(w):
        client = real(w)
        cancel = client.cancel

        def cancel_with_event(external, address):
            _hold_shipped(external)
            return cancel(external, address)

        client.cancel = cancel_with_event
        return client

    monkeypatch.setattr(f3, "_adapter", adapter)
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship_id}/retry-or-reroute", json={})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "changed_meanwhile", r.text
    row = _raw_shipment()
    # Not requeued: no second order under a new reference, and the shipped mark stays.
    assert row["state"] == "SHIPPED" and row["external_order_id"] == "26000001" and row["shipped_at"]
    assert _stock(pid) == before - 2  # the parcel left: the refused reroute puts nothing back on sale


def _cancel_refused(monkeypatch, *, during_cancel=None, create=None):
    """The warehouse refuses the cancel (picking started); optionally something happens during it."""
    real = f3._adapter

    def adapter(w):
        client = real(w)

        def cancel_locked(external, address):
            if during_cancel:
                during_cancel(external)
            raise f3.providers.ProviderError("cancel_locked")

        client.cancel = cancel_locked
        if create:
            client.create_order = create
        return client

    monkeypatch.setattr(f3, "_adapter", adapter)


def test_a_failed_seller_cancel_keeps_the_order_number_it_resent_and_applies_its_events(psp, portal, store_client,
                                                                                      alerts, monkeypatch):
    sid, pid, before, cs, ship_id, seen = _quiqup_unanswered(psp, portal, store_client, monkeypatch)
    _cancel_refused(monkeypatch, during_cancel=_hold_shipped)  # shipped, reported before we knew its number
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship_id}/cancel")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "cancel_locked", r.text
    row = _raw_shipment()
    assert row["external_order_id"] == "26000001" and row["shipped_at"]  # kept, and its event applied
    assert _stock(pid) == before - 2  # a failed cancel restocks nothing
    with _db_lock, nc._conn() as con:
        assert not con.execute("SELECT 1 FROM fulfillment_pending_events").fetchone()


def test_a_refund_stop_that_cannot_cancel_keeps_the_order_number_it_found(psp, portal, store_client, shipbob,
                                                                         alerts, monkeypatch):
    sid, pid, before, cs, ship_id = _queued(portal, store_client, shipbob)
    ref = _raw_shipment()["idempotency_uuid"]
    shipbob.state["existing"] = [{"reference_id": ref, "id": 777}]  # the unanswered create did land

    def create_unanswered(*a, **kw):
        _refund_now(cs)  # the refund commits while the warehouse does not answer
        raise f3.providers.ProviderError("timeout", transient=True)

    _cancel_refused(monkeypatch, create=create_unanswered)
    f3.submit(ship_id)
    row = _raw_shipment()
    assert (row["state"], row["hold_or_exception_reason"]) == ("EXCEPTION", "REFUNDED_CHECK_WAREHOUSE")
    assert row["external_order_id"] == "777"  # its later events now find the row
    assert _stock(pid) == before - 2


def _counted(monkeypatch):
    seen: list[tuple[str, str]] = []
    real = nc.telemetry.native_order
    monkeypatch.setattr(nc.telemetry, "native_order",
                        lambda slug, provider, status: (seen.append((provider, status)), real(slug, provider, status)))
    return seen


def test_a_stripe_dispute_that_names_no_payment_is_logged_and_counted(portal, store_client, psp, monkeypatch,
                                                                        caplog):
    _store(portal, store_client)
    seen = _counted(monkeypatch)
    with caplog.at_level("WARNING", logger=nc.log.name):
        r = _stripe(store_client, "charge.dispute.created", {"id": "dp_x", "payment_intent": None,
                                                              "amount": 500, "currency": "usd"})
    assert r.status_code == 200 and r.json()["applied"] is False, r.text
    assert ("stripe", "unread") in seen
    assert any("names no payment" in m for m in caplog.messages)


def _payplus_raw(store_client, body):
    raw = json.dumps(body, separators=(",", ":")).encode()
    sig = base64.b64encode(hmac.new(PP["secret_key"].encode(), raw, hashlib.sha256).digest()).decode()
    return store_client.post(f"{API}/storefront/shop-a/webhooks/payplus", content=raw,
                             headers={"hash": sig, "user-agent": "PayPlus"})


def test_a_payplus_chargeback_is_not_swallowed(portal, store_client, psp, monkeypatch, caplog):
    _, pid = _store(portal, store_client, "payplus")
    order = _buy(store_client, pid).json()
    seen = _counted(monkeypatch)
    with caplog.at_level("WARNING", logger=nc.log.name):
        r = _payplus_raw(store_client, {"transaction_type": "Chargeback", "transaction": {
            "uid": "tx-cb", "status_code": "000", "more_info": order["checkout_session_id"],
            "amount": order["total_minor"] / 100, "currency": "USD"}})
    assert r.status_code == 200 and r.json()["applied"] is False, r.text
    assert ("payplus", "unread") in seen
    assert any("type Chargeback" in m for m in caplog.messages)


def test_a_refused_payplus_charge_is_not_reported_as_unread(portal, store_client, psp, monkeypatch, caplog):
    _, pid = _store(portal, store_client, "payplus")
    order = _buy(store_client, pid).json()
    seen = _counted(monkeypatch)
    from .test_native_checkout import _payplus_hook
    with caplog.at_level("WARNING", logger=nc.log.name):
        assert _payplus_hook(store_client, order, code="003").json()["applied"] is False
    # Only the checkout logger counts: caplog also holds the test client's own request lines.
    assert ("payplus", "unread") not in seen
    assert not [r for r in caplog.records if r.name == nc.log.name and r.levelno >= 30]  # WARNING and up


def test_a_refund_after_the_warehouse_cancelled_restocks_nothing_more(psp, portal, store_client, shipbob,
                                                                      alerts):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    order = _order(store_client, pid)
    _pay(store_client, order)
    cs = order["checkout_session_id"]
    _apply("CANCELED")  # the warehouse's own webhook: back on sale, once
    assert _stock(pid) == before
    with _db_lock, nc._conn() as con:
        con.execute("INSERT OR REPLACE INTO checkout_aftercare(checkout_session_id, store_id, tenant_id,"
                    " provider, payment_ref, updated_at) VALUES(?,?,?,?,?,?)",
                    (cs, sid, "tenant-a", "stripe", "pi_wh_cancel", "x"))
    r = _refund(store_client, "pi_wh_cancel", order["total_minor"])
    assert r.status_code == 200 and _row(cs)["state"] == "REFUNDED", r.text
    assert _stock(pid) == before  # the warehouse cancel already holds the one restock


# ── Review fixes, round 10 (#971) ─────────────────────────────────────────────

def test_a_warehouse_cancel_during_a_cancel_without_restock_keeps_the_units_off_sale(psp, portal, store_client,
                                                                                    shipbob, alerts, monkeypatch):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    _pay(store_client, _order(store_client, pid))
    ship = _shipments(store_client, sid)[0]
    assert ship["state"] == "SUBMITTED"

    def cancel_while_the_warehouse_cancels(s, wh, **kw):
        _apply("CANCELED")  # the warehouse's own cancel event commits during the provider call
        return s["external_order_id"]

    monkeypatch.setattr(f3, "_cancel_at_provider", cancel_while_the_warehouse_cancels)
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/cancel")
    assert r.status_code == 200, r.text
    assert r.json()["restocked"] is False and r.json()["state"] == "CANCELED"
    assert _stock(pid) == before - 2  # the seller still owes the goods
    with _db_lock, f3._conn() as con:
        assert not con.execute("SELECT 1 FROM fulfillment_stock_restorations").fetchone()
        assert not con.execute("SELECT 1 FROM fulfillment_cancel_intents").fetchone()


def test_a_cancel_of_an_order_paid_before_debits_were_recorded_asks_for_a_count(psp, portal, store_client,
                                                                               shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    shipbob.state["status"] = 503
    order = _order(store_client, pid)
    _pay(store_client, order)
    with _db_lock, nc._conn() as con:  # as an order paid before this change
        con.execute("DELETE FROM checkout_stock_debits WHERE checkout_session_id=?", (order["checkout_session_id"],))
    ship = _shipments(store_client, sid)[0]
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/cancel", json={"restock": True})
    assert r.status_code == 200, r.text
    assert r.json()["restocked"] is False and r.json()["check_stock"] is True


def _payplus_refund(store_client, order, uid, minor):
    return _payplus_raw(store_client, {"transaction_type": "Refund", "transaction": {
        "uid": uid, "status_code": "000", "more_info": order["checkout_session_id"],
        "amount": minor / 100, "currency": "USD"}})


def test_payplus_part_refunds_that_add_up_to_the_total_refund_the_order(portal, store_client, psp):
    from .test_native_checkout import _payplus_hook, _row
    _, pid = _store(portal, store_client, "payplus")
    order = _buy(store_client, pid).json()
    _payplus_hook(store_client, order)
    cs, total = order["checkout_session_id"], order["total_minor"]
    assert _row(cs)["state"] == "PAID"
    first = total // 2
    assert _payplus_refund(store_client, order, "rf-1", first).status_code == 200
    assert _payplus_refund(store_client, order, "rf-1", first).json()["applied"] is False  # a replay adds nothing
    assert _row(cs)["state"] == "PAID"
    assert _payplus_refund(store_client, order, "rf-2", total - first).json()["applied"] is True
    assert _row(cs)["state"] == "REFUNDED"
    with _db_lock, nc._conn() as con:
        assert con.execute("SELECT refunded_minor FROM checkout_aftercare WHERE checkout_session_id=?",
                           (cs,)).fetchone()[0] == total


def _signed(client, payload, secret):
    raw = json.dumps(payload).encode()
    ts = str(int(time.time()))
    sig = hmac.new(secret.encode(), ts.encode() + b"." + raw, hashlib.sha256).hexdigest()
    return client.post(f"{API}/storefront/shop-a/webhooks/stripe", content=raw,
                       headers={"Stripe-Signature": f"t={ts},v1={sig}"})


def test_a_retired_webhook_key_cannot_reverse_an_order_it_did_not_open(portal, store_client, psp, monkeypatch,
                                                                        caplog):
    from .test_native_checkout import _config
    sid, pid = _store(portal, store_client)
    _buy(store_client, pid, qty=1)  # an open order keeps the first secret in use
    new_hook = "wh" + "sec_" + secrets.token_hex(16)
    assert _config(portal, sid, webhook_secret=new_hook).status_code == 200
    order = _buy(store_client, pid, qty=1).json()
    cs = order["checkout_session_id"]
    r = _signed(store_client, {"id": "evt_paid_new", "type": "checkout.session.completed", "data": {"object": {
        "id": _row(cs)["provider_session_id"], "client_reference_id": cs, "payment_status": "paid",
        "payment_intent": "pi_new", "amount_total": order["total_minor"], "currency": "usd"}}}, new_hook)
    assert r.json()["applied"] is True and _row(cs)["sealed_credentials"] is None
    seen = _counted(monkeypatch)
    refund = {"id": "evt_old_key", "type": "charge.refunded", "data": {"object": {
        "id": "ch_x", "payment_intent": "pi_new", "refunded": True, "amount_refunded": order["total_minor"],
        "currency": "usd"}}}
    with caplog.at_level("WARNING", logger=nc.log.name):
        r = _signed(store_client, refund, HOOK)  # signed by the retired secret
    assert r.status_code == 200 and r.json()["applied"] is False, r.text
    assert _row(cs)["state"] == "PAID" and ("stripe", "unread") in seen
    # the same refund signed by the current secret applies
    assert _signed(store_client, refund | {"id": "evt_new_key"}, new_hook).json()["applied"] is True
    assert _row(cs)["state"] == "REFUNDED"


def test_two_stores_keep_the_same_early_refund_each(fresh):
    event = {"state": "REFUNDED", "event_id": "evt_shared", "type": "charge.refunded", "payment_ref": "pi_s",
             "amount_minor": 100, "currency": "USD"}
    with nc.immediate_tx() as con:
        for store in ({"id": "store-a", "tenant_id": "t-a"}, {"id": "store-b", "tenant_id": "t-b"}):
            nc._hold_reversal(con, store, "stripe", event, "")
    with _db_lock, nc._conn() as con:
        rows = con.execute("SELECT store_id FROM checkout_pending_reversals WHERE provider_event_id='evt_shared'"
                           " ORDER BY store_id").fetchall()
    assert [r[0] for r in rows] == ["store-a", "store-b"]


def test_a_payplus_refund_that_names_no_order_is_logged_and_counted(portal, store_client, psp, monkeypatch,
                                                                    caplog):
    _store(portal, store_client, "payplus")
    seen = _counted(monkeypatch)
    with caplog.at_level("WARNING", logger=nc.log.name):
        r = _payplus_raw(store_client, {"transaction_type": "Refund", "transaction": {
            "uid": "tx-rf", "status_code": "000", "more_info": "invoice 12, line 3", "amount": 5,
            "currency": "USD"}})
    assert r.status_code == 200 and r.json()["applied"] is False, r.text
    assert ("payplus", "unread") in seen
    assert any("names no order" in m for m in caplog.messages)


def test_a_failed_no_restock_cancel_keeps_the_units_off_sale_when_the_warehouse_cancels_later(
        psp, portal, store_client, shipbob, alerts, monkeypatch):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    _pay(store_client, _order(store_client, pid))
    ship = _shipments(store_client, sid)[0]

    def unanswered(s, wh, **kw):
        raise f3.FulfillmentError(502, "upstream", "The warehouse system did not answer.")

    monkeypatch.setattr(f3, "_cancel_at_provider", unanswered)
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/cancel")
    assert r.status_code == 502, r.text
    _apply("CANCELED")  # the warehouse did take the cancel, and says so later
    assert _stock(pid) == before - 2


def test_a_refused_no_restock_cancel_ends_the_decision(psp, portal, store_client, shipbob, alerts, monkeypatch):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    _pay(store_client, _order(store_client, pid))
    ship = _shipments(store_client, sid)[0]

    def locked(s, wh, **kw):
        raise f3.FulfillmentError(409, "cancel_locked", "The warehouse already started picking.")

    monkeypatch.setattr(f3, "_cancel_at_provider", locked)
    assert store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/cancel").status_code == 409
    _apply("CANCELED")  # a later cancel of the warehouse's own: back on sale, once
    assert _stock(pid) == before


def test_a_refund_during_a_seller_cancel_updates_the_return_note(psp, portal, store_client, shipbob, alerts,
                                                                  monkeypatch):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    order = _order(store_client, pid)
    _pay(store_client, order)
    cs, ship = order["checkout_session_id"], _shipments(store_client, sid)[0]

    def refund_during_call(s, wh, **kw):
        _refund_now(cs)  # the refund's own transaction noted "check for a return"
        with _db_lock, nc._conn() as con:
            con.execute("INSERT OR REPLACE INTO checkout_aftercare(checkout_session_id, store_id, tenant_id,"
                        " provider, payment_ref, note, updated_at) VALUES(?,?,?,?,?,?,?)",
                        (cs, sid, "tenant-a", "stripe", "pi_mid", "refunded_check_return", "x"))
        return s["external_order_id"]

    monkeypatch.setattr(f3, "_cancel_at_provider", refund_during_call)
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/cancel")
    assert r.status_code == 200, r.text
    assert _stock(pid) == before
    assert _aftercare(cs) == "refunded_restocked"


@pytest.mark.parametrize("failure", [TypeError("unreadable reply"),
                                     f3.FulfillmentError(409, "response_too_large", "too large")])
def test_an_unknown_cancel_outcome_keeps_the_units_off_sale(psp, portal, store_client, shipbob, alerts,
                                                           monkeypatch, failure):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    _pay(store_client, _order(store_client, pid))
    ship = _shipments(store_client, sid)[0]

    def taken_maybe(s, wh, **kw):
        raise failure

    monkeypatch.setattr(f3, "_cancel_at_provider", taken_maybe)
    with pytest.raises(TypeError) if isinstance(failure, TypeError) else contextlib.nullcontext():
        store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/cancel")
    _apply("CANCELED")  # the warehouse did take it
    assert _stock(pid) == before - 2


def test_a_no_restock_cancel_whose_local_write_fails_keeps_the_units_off_sale(
        psp, portal, store_client, shipbob, alerts, monkeypatch):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    _pay(store_client, _order(store_client, pid))
    ship = _shipments(store_client, sid)[0]
    real = f3._still_mine
    calls = {"n": 0}

    def fails_after_the_warehouse_took_it(con, s):
        calls["n"] += 1
        raise RuntimeError("local write failed")

    monkeypatch.setattr(f3, "_still_mine", fails_after_the_warehouse_took_it)
    with pytest.raises(RuntimeError):
        store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/cancel")
    monkeypatch.setattr(f3, "_still_mine", real)
    assert calls["n"] == 1
    _apply("CANCELED")  # the warehouse did cancel it
    assert _stock(pid) == before - 2


def test_a_refund_after_a_completed_return_says_the_units_are_back(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    order = _order(store_client, pid)
    _pay(store_client, order)
    cs = order["checkout_session_id"]
    for state in ("SHIPPED", "DELIVERED", "RETURN_COMPLETED"):
        _apply(state)
    assert _stock(pid) == before
    with _db_lock, nc._conn() as con:
        con.execute("INSERT OR REPLACE INTO checkout_aftercare(checkout_session_id, store_id, tenant_id,"
                    " provider, payment_ref, updated_at) VALUES(?,?,?,?,?,?)",
                    (cs, sid, "tenant-a", "stripe", "pi_ret", "x"))
    assert _refund(store_client, "pi_ret", order["total_minor"]).json()["applied"] is True
    assert _aftercare(cs) == "refunded_restocked" and _stock(pid) == before


def test_a_warehouse_cancel_after_a_refund_note_updates_it(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    order = _order(store_client, pid)
    _pay(store_client, order)
    cs = order["checkout_session_id"]
    with _db_lock, nc._conn() as con:
        con.execute("INSERT OR REPLACE INTO checkout_aftercare(checkout_session_id, store_id, tenant_id,"
                    " provider, payment_ref, note, updated_at) VALUES(?,?,?,?,?,?,?)",
                    (cs, sid, "tenant-a", "stripe", "pi_n", "refunded_check_return", "x"))
    _apply("CANCELED")
    assert _aftercare(cs) == "refunded_restocked"


def test_an_expired_unmatched_reversal_is_logged(fresh, caplog):
    event = {"state": "REFUNDED", "event_id": "evt_old", "type": "charge.refunded", "payment_ref": "pi_old",
             "amount_minor": 100, "currency": "USD"}
    with nc.immediate_tx() as con:
        nc._hold_reversal(con, {"id": "store-x", "tenant_id": "t-x"}, "stripe", event, "")
        con.execute("UPDATE checkout_pending_reversals SET received_at=1")
    with caplog.at_level("WARNING", logger=nc.log.name), nc.immediate_tx() as con:
        nc._expire_pending(con, int(time.time()))
        assert con.execute("SELECT COUNT(*) FROM checkout_pending_reversals").fetchone()[0] == 0
    assert any("matched no order and expired" in m for m in caplog.messages)


def test_a_refund_during_a_reroute_cancel_closes_the_shipment(psp, portal, store_client, shipbob, alerts,
                                                               monkeypatch):
    sid, pid, _ = _setup(portal, store_client)
    before = _stock(pid)
    order = _order(store_client, pid)
    _pay(store_client, order)              # SUBMITTED
    _apply("EXCEPTION")                    # a fault at the warehouse: the seller sends it again
    cs = order["checkout_session_id"]
    real = f3._cancel_recording

    def refund_during(s, wh):
        real(s, wh)
        _refund_now(cs)  # commits while the reroute holds the claim

    monkeypatch.setattr(f3, "_cancel_recording", refund_during)
    r = store_client.post(f"{API}/stores/{sid}/shipments/{_raw_shipment()['id']}/retry-or-reroute", json={})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "payment_refunded", r.text
    row = _raw_shipment()
    assert (row["state"], row["hold_or_exception_reason"]) == ("CANCELED", "PAYMENT_REFUNDED")
    assert _stock(pid) == before


def test_a_second_dispute_holds_the_order_again(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    shipbob.state["status"] = 503  # stays QUEUED: not with the warehouse
    order = _order(store_client, pid)
    _pay(store_client, order)
    cs = order["checkout_session_id"]
    with _db_lock, nc._conn() as con:
        con.execute("INSERT OR REPLACE INTO checkout_aftercare(checkout_session_id, store_id, tenant_id,"
                    " provider, payment_ref, updated_at) VALUES(?,?,?,?,?,?)",
                    (cs, sid, "tenant-a", "stripe", "pi_dd", "x"))

    def dispute(event_id):
        return _stripe(store_client, "charge.dispute.created", {"id": "dp_" + event_id, "payment_intent": "pi_dd",
                                                                "amount": order["total_minor"], "currency": "usd"},
                       event_id)

    assert dispute("evt_d1").json()["applied"] is True
    with _db_lock, nc._conn() as con:
        v1 = con.execute("SELECT version FROM fulfillment_dispute_holds WHERE checkout_session_id=?",
                         (cs,)).fetchone()[0]
        con.execute("UPDATE fulfillment_dispute_holds SET released=1 WHERE checkout_session_id=?", (cs,))
    assert dispute("evt_d2").status_code == 200
    with _db_lock, nc._conn() as con:
        hold = con.execute("SELECT version, released FROM fulfillment_dispute_holds WHERE checkout_session_id=?",
                           (cs,)).fetchone()
    assert hold[0] == v1 + 1 and hold[1] == 0
