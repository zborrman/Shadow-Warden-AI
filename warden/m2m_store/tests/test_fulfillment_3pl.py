"""Task 20: regional 3PL fulfillment - routing, vault, webhooks, dispatch and public tools."""
# ruff: noqa: F811, F401
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

import httpx
import pytest

from warden.m2m_store import closure
from warden.m2m_store import fulfillment_3pl as f3
from warden.m2m_store import providers_3pl as providers
from warden.m2m_store.inventory import _db_lock, get_inventory

from .test_ai_feeds import API, fresh
from .test_ai_feeds import client as store_client
from .test_native_checkout import _buy, _row, _store, psp
from .test_slack_connect import portal, slack_env

# Assembled at run time: no literal here may look like a real secret.
SB_SECRET = "wh" + "sec_" + base64.b64encode(secrets.token_bytes(32)).decode()
HOOK = secrets.token_urlsafe(32)
TOKEN = secrets.token_hex(20)
ADDRESS = {"line1": "1 Private Lane", "city": "Austin", "state": "TX", "postal_code": "73301", "country": "US"}


@pytest.fixture(autouse=True)
def vault(monkeypatch):
    monkeypatch.setenv("VAULT_MASTER_KEY", base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())
    monkeypatch.setattr(f3, "_run", lambda fn: fn())  # dispatch in the same thread


@pytest.fixture
def shipbob(monkeypatch):
    calls: list[httpx.Request] = []
    state = {"status": 201, "existing": []}

    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(req)
        if req.method == "GET" and req.url.path.endswith("/order"):
            return httpx.Response(200, json=state["existing"])
        return httpx.Response(state["status"], json={"id": 9001})

    monkeypatch.setattr(providers, "_TRANSPORT", httpx.MockTransport(handler))
    return type("ShipBobFake", (), {"calls": calls, "state": state})()


@pytest.fixture
def alerts(monkeypatch):
    sent: list[tuple] = []
    monkeypatch.setattr(f3.slack_connect, "notify", lambda *a, **kw: sent.append((a, kw)))
    return sent


# ── Routing ───────────────────────────────────────────────────────────────────

def _wh(wid, region, **over):
    return {"id": wid, "region": region, "is_active": 1, "supports_dg_hazmat": 0, "supports_lot_fefo": 0,
            "safety_stock_buffer": 2, "priority": 10, "allows_cross_border_fallback": 0} | over


NODES = [_wh("us", "US"), _wh("eu", "EU"), _wh("uk", "UK"), _wh("ae", "AE_MAINLAND"), _wh("fz", "AE_FREEZONE")]
STOCK = {w["id"]: {"A": (20, 0)} for w in NODES}


@pytest.mark.parametrize(("country", "node", "regime"), [
    ("US", "us", "DOMESTIC_DUTY_CLEARED"),
    ("DE", "eu", "DOMESTIC_DUTY_CLEARED"),
    ("GB", "uk", "DOMESTIC_DUTY_CLEARED"),
    ("AE", "ae", "DOMESTIC_DUTY_CLEARED"),
    ("SA", "fz", "DUBAI_FZ_REEXPORT_0PCT_UAE_DUTY"),
])
def test_routes_by_region(country, node, regime):
    wh, got = f3.route_order(country=country, cart={"A": 1}, meta={}, warehouses=NODES, stock=STOCK)
    assert (wh["id"], got) == (node, regime)


def test_mainland_short_of_stock_spills_to_the_free_zone():
    stock = STOCK | {"ae": {"A": (3, 0)}}  # 3 on hand, 2 held back
    wh, regime = f3.route_order(country="AE", cart={"A": 2}, meta={}, warehouses=NODES, stock=stock)
    assert (wh["id"], regime) == ("fz", "UAE_FZ_TO_MAINLAND_MIRSAL2_5PCT_DUTY_5PCT_VAT")


@pytest.mark.parametrize("meta", [{"dg_hazmat_class": "AEROSOL"}, {"requires_lot_expiry_fefo": True}])
def test_uncertified_warehouses_are_skipped_even_with_more_stock(meta):
    nodes = [_wh("big", "US", priority=1),
             _wh("cert", "US", priority=50, supports_dg_hazmat=1, supports_lot_fefo=1)]
    wh, _ = f3.route_order(country="US", cart={"A": 1}, meta={"A": meta}, warehouses=nodes,
                           stock={"big": {"A": (999, 0)}, "cert": {"A": (10, 0)}})
    assert wh["id"] == "cert"


def test_no_warehouse_and_explicit_cross_border_fallback():
    assert f3.route_order(country="JP", cart={"A": 1}, meta={}, warehouses=NODES, stock=STOCK)[0] is None
    nodes = [_wh("us", "US", allows_cross_border_fallback=1)]
    wh, regime = f3.route_order(country="JP", cart={"A": 1}, meta={}, warehouses=nodes, stock=STOCK)
    assert (wh["id"], regime) == ("us", "CROSS_BORDER_EXPORT")


def test_order_uuid_is_stable_and_changes_per_attempt():
    assert f3.order_uuid("s", "o") == f3.order_uuid("s", "o") != f3.order_uuid("s", "o", 2)


# ── Vault and signatures ──────────────────────────────────────────────────────

def test_sealed_values_are_bound_to_their_owner():
    blob = f3.seal_pii({"name": "Buyer"}, tenant_id="t", order_id="o1")
    assert "Buyer" not in blob
    assert f3.open_pii(blob, tenant_id="t", order_id="o1")["name"] == "Buyer"
    with pytest.raises(f3.FulfillmentError):
        f3.open_pii(blob, tenant_id="t", order_id="o2")
    creds = f3.seal_credentials({"access_token": TOKEN}, tenant_id="t", store_id="s", warehouse_id="w1")
    with pytest.raises(f3.FulfillmentError):
        f3.open_credentials(creds, tenant_id="t", store_id="s", warehouse_id="w2")


def test_no_vault_key_fails_closed(monkeypatch):
    monkeypatch.delenv("VAULT_MASTER_KEY")
    with pytest.raises(f3.FulfillmentError) as err:
        f3.seal_pii({"name": "x"}, tenant_id="t", order_id="o")
    assert err.value.status == 503


def _sb_headers(raw, *, event_id="msg_1", topic="order.shipped", age=0, secret=SB_SECRET):
    ts = str(int(time.time()) - age)
    key = base64.b64decode(secret.removeprefix("wh" + "sec_"))
    sig = base64.b64encode(hmac.new(key, f"{event_id}.{ts}.".encode() + raw, hashlib.sha256).digest()).decode()
    return {"webhook-id": event_id, "webhook-timestamp": ts, "webhook-signature": f"v1,{sig}",
            "x-webhook-topic": topic}


def _hex_headers(raw, prefix, *, age=0, secret=HOOK):
    ts = str(int(time.time()) - age)
    sig = hmac.new(secret.encode(), f"{ts}.".encode() + raw, hashlib.sha256).hexdigest()
    return {f"x-{prefix}-timestamp": ts, f"x-{prefix}-signature": sig}


def test_signature_checks():
    raw = b'{"a":1}'
    h = _sb_headers(raw)
    args = (h["webhook-id"], h["webhook-timestamp"], h["webhook-signature"], SB_SECRET)
    assert f3.verify_shipbob(raw, *args)
    assert not f3.verify_shipbob(raw + b" ", *args)
    old = _sb_headers(raw, age=301)
    assert not f3.verify_shipbob(raw, "msg_1", old["webhook-timestamp"], old["webhook-signature"], SB_SECRET)
    q = _hex_headers(raw, "quiqup")
    assert f3.verify_hex(raw, q["x-quiqup-timestamp"], q["x-quiqup-signature"], HOOK)
    assert not f3.verify_hex(raw, q["x-quiqup-timestamp"], "é" * 64, HOOK)
    stale = _hex_headers(raw, "quiqup", age=301)
    assert not f3.verify_hex(raw, stale["x-quiqup-timestamp"], stale["x-quiqup-signature"], HOOK)


# ── Order to shipment ─────────────────────────────────────────────────────────

def _set_product(pid, **fields):
    product = get_inventory().get_product(pid)
    get_inventory().add_product(product.model_copy(update=fields), tenant_id=product.tenant_id)


def _warehouse(store_client, sid, **over):
    body = {"name": "USA ShipBob", "region": "US", "provider": "shipbob", "sla_summary": "2-day ground",
            "provider_location_id": 8,
            "credentials": {"access_token": TOKEN, "channel_id": "55", "webhook_secret": SB_SECRET}} | over
    r = store_client.post(f"{API}/stores/{sid}/warehouses", json=body)
    assert r.status_code == 201, r.text
    return r.json()


def _setup(portal, store_client, *, on_hand=10, **warehouse):
    sid, pid = _store(portal, store_client)
    _set_product(pid, sku="PAINT-1", stock=50)
    wh = _warehouse(store_client, sid, **warehouse)
    r = store_client.put(f"{API}/stores/{sid}/inventory-matrix",
                         json={"cells": [{"warehouse_id": wh["id"], "sku": "PAINT-1", "on_hand": on_hand}]})
    assert r.status_code == 200, r.text
    return sid, pid, wh


def _pay(store_client, order, address=ADDRESS):
    raw = json.dumps({"id": "evt_" + secrets.token_hex(6), "type": "checkout.session.completed", "data": {"object": {
        "id": _row(order["checkout_session_id"])["provider_session_id"],
        "client_reference_id": order["checkout_session_id"], "payment_status": "paid",
        "amount_total": order["total_minor"], "currency": "usd",
        "customer_details": {"email": "buyer@example.com", "phone": "+15550100"},
        "collected_information": {"shipping_details": {"name": "Private Buyer", "address": address}}}}}).encode()
    from .test_native_checkout import HOOK as STRIPE_HOOK
    ts = str(int(time.time()))
    sig = hmac.new(STRIPE_HOOK.encode(), ts.encode() + b"." + raw, hashlib.sha256).hexdigest()
    r = store_client.post(f"{API}/storefront/shop-a/webhooks/stripe", content=raw,
                          headers={"stripe-signature": f"t={ts},v1={sig}"})
    assert r.status_code == 200, r.text


def _shipments(store_client, sid):
    return store_client.get(f"{API}/stores/{sid}/shipments").json()


def _raw_shipment():
    with _db_lock, f3._conn() as con:
        return dict(con.execute("SELECT * FROM fulfillment_shipments").fetchone())


def _order(store_client, pid, qty=2):
    r = _buy(store_client, pid, qty=qty)
    assert r.status_code == 201, r.text
    return r.json()


def _cell(store_client, sid):
    return store_client.get(f"{API}/stores/{sid}/inventory-matrix").json()["rows"][0]["cells"][0]


def test_paid_order_is_routed_reserved_and_sent(psp, portal, store_client, shipbob, alerts):
    sid, pid, wh = _setup(portal, store_client)
    order = _order(store_client, pid)
    assert "phone_number_collection[enabled]" in psp.calls[-1]["data"]
    _pay(store_client, order)
    ship = _shipments(store_client, sid)[0]
    assert (ship["state"], ship["warehouse_id"], ship["external_order_id"]) == ("SUBMITTED", wh["id"], "9001")
    sent = shipbob.calls[-1]
    assert sent.headers["shipbob_channel_id"] == "55" and sent.url.host == "api.shipbob.com"
    body = json.loads(sent.content)
    assert body["type"] == "DTC" and body["recipient"]["address"]["city"] == "Austin"
    cell = _cell(store_client, sid)
    assert (cell["on_hand"], cell["reserved"]) == (8, 0)
    assert "Private Buyer" not in json.dumps(ship)
    assert "Private" not in _raw_shipment()["encrypted_shipping_pii"]
    status = store_client.post(f"{API}/storefront/shop-a/checkout/status", json={
        "checkout_session_id": order["checkout_session_id"], "status_token": order["status_token"]}).json()
    assert status["fulfillment"]["state"] == "SUBMITTED"


def test_provider_outage_stays_queued_and_retry_does_not_duplicate(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    shipbob.state["status"] = 503
    order = _order(store_client, pid)
    _pay(store_client, order)
    ship = _shipments(store_client, sid)[0]
    assert ship["state"] == "QUEUED" and _cell(store_client, sid)["reserved"] == 2
    ref = json.loads(shipbob.calls[-1].content)["reference_id"]
    shipbob.state["existing"] = [{"id": 777, "reference_id": ref}]  # it did arrive the first time
    posts = sum(c.method == "POST" for c in shipbob.calls)
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/retry-or-reroute", json={})
    assert r.json()["state"] == "SUBMITTED" and r.json()["external_order_id"] == "777"
    assert sum(c.method == "POST" for c in shipbob.calls) == posts


def test_no_address_or_no_stock_is_unrouted_and_alerted(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    order = _order(store_client, pid)
    _pay(store_client, order, address={})
    ship = _shipments(store_client, sid)[0]
    assert (ship["state"], ship["hold_or_exception_reason"]) == ("UNROUTED", "ADDRESS_UNAVAILABLE")
    assert _cell(store_client, sid)["reserved"] == 0 and not shipbob.calls
    facts = alerts[-1][0][3]
    assert set(facts) == {"Warehouse", "Order ID", "Duty Regime", "Reason Code"}


def test_store_without_a_warehouse_keeps_no_address(psp, portal, store_client):
    sid, pid = _store(portal, store_client)
    order = _order(store_client, pid)
    assert "phone_number_collection[enabled]" not in psp.calls[-1]["data"]
    _pay(store_client, order)
    assert _shipments(store_client, sid) == []


def test_shipbob_webhooks_verify_deduplicate_and_alert_once(psp, portal, store_client, shipbob, alerts):
    sid, pid, wh = _setup(portal, store_client)
    order = _order(store_client, pid)
    _pay(store_client, order)
    url = urlsplit(wh["webhook_url"]).path  # the advertised address must be the mounted route
    ref = _raw_shipment()["idempotency_uuid"]
    raw = json.dumps({"reference_id": ref}).encode()
    assert store_client.post(url, content=raw, headers=_sb_headers(raw, age=400)).status_code == 401
    assert store_client.post(url, content=raw + b" ", headers=_sb_headers(raw)).status_code == 401
    assert store_client.post(url, content=b"x" * (64 * 1024 + 1)).status_code == 413
    assert store_client.post(url.replace(wh["id"], "wh_nope"), content=raw).status_code == 404

    hold = _sb_headers(raw, event_id="msg_hold", topic="order.shipment.on_hold")
    assert store_client.post(url, content=raw, headers=hold).json()["applied"] is True
    n = len(alerts)
    assert store_client.post(url, content=raw, headers=hold).json()["applied"] is False
    assert len(alerts) == n and alerts[-1][0][2] == "fulfillment_exception"
    assert "Private" not in json.dumps(alerts[-1][0][3])

    done = json.dumps({"reference_id": ref, "tracking": {"carrier": "UPS", "tracking_number": "1Z1",
                                                        "tracking_url": "javascript:alert(1)"}}).encode()
    store_client.post(url, content=done, headers=_sb_headers(done, event_id="m2", topic="order.shipped"))
    store_client.post(url, content=done, headers=_sb_headers(done, event_id="m3", topic="order.shipment.delivered"))
    late = _sb_headers(raw, event_id="m4", topic="order.shipment.on_hold")
    store_client.post(url, content=raw, headers=late)
    ship = _shipments(store_client, sid)[0]
    assert (ship["state"], ship["tracking_number"], ship["tracking_url"]) == ("DELIVERED", "1Z1", "")


def test_addresses_are_scrubbed_after_delivery(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    _pay(store_client, _order(store_client, pid))
    then = (datetime.now(UTC) - timedelta(days=15)).isoformat()
    with _db_lock, f3._conn() as con:
        con.execute("UPDATE fulfillment_shipments SET state='DELIVERED', delivered_at=?, terminal_at=?,"
                    " tracking_number='1Z2', updated_at=?", (then, then, datetime.now(UTC).isoformat()))
    ship = _shipments(store_client, sid)[0]
    assert ship["pii_scrubbed_at"] and ship["tracking_number"] == "1Z2" and ship["destination_country"] == "US"
    assert _raw_shipment()["encrypted_shipping_pii"] is None


def test_export_and_purge(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    _pay(store_client, _order(store_client, pid))
    dump = closure.dumps(closure.export_tenant("tenant-a"))
    for secret in (TOKEN, SB_SECRET, "Private Lane", "Private Buyer", "encrypted_"):
        assert secret not in dump
    removed = closure.purge_tenant("tenant-a")
    assert removed["fulfillment_shipments"] == 1 and removed["warehouse_locations"] == 1


def test_another_tenant_gets_404_and_secrets_are_never_returned(psp, portal, store_client):
    sid, pid, wh = _setup(portal, store_client)
    listed = store_client.get(f"{API}/stores/{sid}/warehouses").text
    assert TOKEN not in listed and SB_SECRET not in listed and wh["id"] in listed
    other = {"X-Test-Tenant": "tenant-b"}
    for path in ("warehouses", "shipments", "inventory-matrix", "inbounds"):
        assert store_client.get(f"{API}/stores/{sid}/{path}", headers=other).status_code == 404
    assert store_client.delete(f"{API}/stores/{sid}/warehouses/{wh['id']}", headers=other).status_code == 404


# ── Quiqup and the seller's own system ────────────────────────────────────────

ORIGIN = {"name": "Example Brand", "address1": "Warehouse 7", "city": "Dubai", "country_code": "AE",
          "phone": "+971500000003"}


def _with_provider(psp, portal, store_client, provider, creds, region="AE_MAINLAND"):
    extra = {"origin": ORIGIN} if provider == "quiqup" else {}
    return _setup(portal, store_client, provider=provider, region=region, credentials=creds,
                  allows_cross_border_fallback=True, **extra)


def test_quiqup_cancel_is_locked_once_picking_started(psp, portal, store_client, monkeypatch, alerts):
    seen: list[httpx.Request] = []
    status = {"value": "pending"}

    def handler(req):
        seen.append(req)
        return httpx.Response(200, json={"id": "26000001", "status": status["value"]})

    monkeypatch.setattr(providers, "_TRANSPORT", httpx.MockTransport(handler))
    sid, pid, wh = _with_provider(psp, portal, store_client, "quiqup",
                                  {"access_token": TOKEN, "webhook_secret": HOOK})
    _pay(store_client, _order(store_client, pid))
    ship = _shipments(store_client, sid)[0]
    assert ship["state"] == "SUBMITTED" and seen[-1].url.host == "platform-api.quiqup.com"

    url = urlsplit(wh["webhook_url"]).path
    raw = json.dumps({"payload": {"id": 26000001, "state": "picking_started",
                                  "state_updated_at": "2026-01-01T00:00:00Z"}}).encode()
    assert store_client.post(url, content=raw, headers=_hex_headers(raw, "quiqup")).json()["applied"] is True
    assert store_client.post(url, content=raw, headers=_hex_headers(raw, "quiqup")).json()["applied"] is False
    status["value"] = "picking_started"
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/cancel")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "cancel_locked"
    assert not any(q.method == "PATCH" for q in seen)


def test_custom_endpoint_must_be_public_https(psp, portal, store_client):
    sid, _ = _store(portal, store_client)
    for endpoint in ("http://wms.example.com", "https://127.0.0.1", "https://169.254.169.254/x",
                     "https://10.0.0.5", "https://user@wms.example.com"):
        r = store_client.post(f"{API}/stores/{sid}/warehouses", json={
            "name": "Own", "region": "EU", "provider": "custom_3pl", "credentials": {"endpoint": endpoint}})
        assert r.status_code == 422, endpoint


def test_custom_replay_is_applied_once_and_a_repeated_level_is_not_lost(psp, portal, store_client,
                                                                        monkeypatch, alerts):
    monkeypatch.setattr(providers, "clean_endpoint", lambda url: url)
    sid, pid, wh = _with_provider(psp, portal, store_client, "custom_3pl",
                                  {"endpoint": "https://wms.example.com", "webhook_secret": HOOK}, region="EU")
    url = urlsplit(wh["webhook_url"]).path

    def body(n):
        return json.dumps({"event": "inventory.updated", "items": [{"sku": "PAINT-1", "available": n}]}).encode()

    signed = _hex_headers(body(4), "3pl", age=30)
    first = store_client.post(url, content=body(4), headers=signed | {"x-3pl-event-id": "a"})
    again = store_client.post(url, content=body(4), headers=signed | {"x-3pl-event-id": "b"})
    assert first.json()["applied"] is True and again.json()["applied"] is False
    for n, age in ((5, 20), (4, 0)):
        r = store_client.post(url, content=body(n),
                              headers=_hex_headers(body(n), "3pl", age=age) | {"x-3pl-event-id": "c"})
        assert r.json()["applied"] is True
    assert _cell(store_client, sid)["on_hand"] == 4


def test_quiqup_export_to_saudi_carries_the_buyer_email(psp, portal, store_client, monkeypatch, alerts):
    seen = []

    def handler(req):
        seen.append(req)
        return httpx.Response(200, json={"id": 26000002, "state": "pending"})

    monkeypatch.setattr(providers, "_TRANSPORT", httpx.MockTransport(handler))
    sid, pid, wh = _with_provider(psp, portal, store_client, "quiqup",
                                  {"access_token": TOKEN, "webhook_secret": HOOK}, region="AE_FREEZONE")
    _pay(store_client, _order(store_client, pid), address=ADDRESS | {"country": "SA"})
    sent = json.loads(next(q for q in seen if q.method == "POST" and q.url.path.endswith("/orders")).content)
    assert sent["shipping_address"]["email"] == "buyer@example.com"
    assert sent["origin_address"]["address1"] == "Warehouse 7" and sent["currency"] == "SAR"


def test_a_routing_fault_still_leaves_a_visible_paid_order(psp, portal, store_client, shipbob, alerts,
                                                          monkeypatch):
    sid, pid, wh = _setup(portal, store_client)

    def boom(*a, **k):
        raise RuntimeError("routing fault")

    monkeypatch.setattr(f3, "_plan", boom)
    _pay(store_client, _order(store_client, pid))
    ship = _shipments(store_client, sid)[0]
    assert ship["state"] == "UNROUTED" and ship["hold_or_exception_reason"] == "INTERNAL"
    assert alerts and alerts[-1][0][2] == "fulfillment_exception"


def test_cancel_waits_while_the_create_is_unanswered(psp, portal, store_client, monkeypatch, alerts):
    def handler(req):
        return httpx.Response(503, json={})

    monkeypatch.setattr(providers, "_TRANSPORT", httpx.MockTransport(handler))
    sid, pid, wh = _with_provider(psp, portal, store_client, "quiqup",
                                  {"access_token": TOKEN, "webhook_secret": HOOK})
    _pay(store_client, _order(store_client, pid))
    ship = _shipments(store_client, sid)[0]
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/cancel")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "create_uncertain"
    assert _cell(store_client, sid)["reserved"] == 2


def test_shipbob_cancel_names_the_channel_and_reads_each_result(monkeypatch):
    seen = []

    def handler(req):
        seen.append(req)
        return httpx.Response(200, json={"canceled_shipment_results": [{"is_success": False}]})

    monkeypatch.setattr(providers, "_TRANSPORT", httpx.MockTransport(handler))
    client = providers.adapter("shipbob", {"access_token": TOKEN, "channel_id": "55"}, sandbox=False)
    with pytest.raises(providers.ProviderError) as e:
        client.cancel("9001", None)
    assert e.value.code == "cancel_failed" and seen[0].headers["shipbob_channel_id"] == "55"


def test_shipbob_stock_is_read_at_the_named_fulfillment_center(monkeypatch):
    def handler(req):
        if req.url.path.endswith("/locations"):
            return httpx.Response(200, json={"inventory_id": 1, "locations": [
                {"location_id": 8, "fulfillable_quantity": 3}, {"location_id": 9, "fulfillable_quantity": 40}]})
        return httpx.Response(200, json={"items": [
            {"sku": "PAINT-1", "inventory_id": 1, "total_fulfillable_quantity": 43}]})

    monkeypatch.setattr(providers, "_TRANSPORT", httpx.MockTransport(handler))
    creds = {"access_token": TOKEN, "channel_id": "55"}
    assert providers.adapter("shipbob", creds, sandbox=False, location_id=8).pull_inventory({"PAINT-1"}) == {
        "PAINT-1": 3}
    monkeypatch.setattr(providers, "_TRANSPORT",
                        httpx.MockTransport(lambda r: httpx.Response(200, json=[])))
    with pytest.raises(providers.ProviderError):
        providers.adapter("shipbob", creds, sandbox=False).pull_inventory({"PAINT-1"})


def test_an_older_stock_push_does_not_replace_a_newer_one(psp, portal, store_client, monkeypatch, alerts):
    monkeypatch.setattr(providers, "clean_endpoint", lambda url: url)
    sid, pid, wh = _with_provider(psp, portal, store_client, "custom_3pl",
                                  {"endpoint": "https://wms.example.com", "webhook_secret": HOOK}, region="EU")
    url = urlsplit(wh["webhook_url"]).path
    for n, age in ((5, 0), (9, 60)):
        raw = json.dumps({"event": "inventory.updated", "items": [{"sku": "PAINT-1", "available": n}]}).encode()
        store_client.post(url, content=raw, headers=_hex_headers(raw, "3pl", age=age) | {"x-3pl-event-id": "x"})
    assert _cell(store_client, sid)["on_hand"] == 5


def test_catalog_stock_sync_publishes_only_what_can_be_sold(psp, portal, store_client):
    sid, pid, wh = _setup(portal, store_client)
    r = store_client.put(f"{API}/stores/{sid}/inventory-matrix", json={
        "cells": [{"warehouse_id": wh["id"], "sku": "PAINT-1", "on_hand": 5}], "sync_store_stock": True})
    assert r.status_code == 200, r.text
    product = get_inventory().get_product(pid)
    assert product.stock - getattr(product, "reserved", 0) == 3


def _rows_left(sid):
    tables = ("warehouse_locations", "warehouse_inventory", "fulfillment_shipments", "warehouse_inbounds",
              "fulfillment_pending_events")
    with _db_lock, f3._conn() as con:
        return {t: con.execute(f"SELECT COUNT(*) FROM {t} WHERE store_id=?", (sid,)).fetchone()[0] for t in tables}


def test_a_failed_wipe_rolls_the_store_delete_back(psp, portal, store_client, shipbob, alerts, monkeypatch):
    sid, pid, _ = _setup(portal, store_client)
    _pay(store_client, _order(store_client, pid))
    real = f3.wipe_store

    def half(con, store_id):
        real(con, store_id)
        raise RuntimeError("disk")

    monkeypatch.setattr(f3, "wipe_store", half)
    with pytest.raises(RuntimeError):
        store_client.delete(f"{API}/stores/{sid}")
    assert store_client.get(f"{API}/stores/{sid}/warehouses").status_code == 200  # the store is still live
    assert _raw_shipment()["encrypted_shipping_pii"] and _rows_left(sid)["warehouse_locations"] == 1
    monkeypatch.setattr(f3, "wipe_store", real)
    assert store_client.delete(f"{API}/stores/{sid}").status_code == 204
    assert not any(_rows_left(sid).values())


@pytest.mark.parametrize(("state", "created_days", "terminal_days", "kept"), [
    ("CANCELED", 0, 0, False),
    ("RETURN_COMPLETED", 0, 0, False),
    ("DELIVERED", 20, 13, True),
    ("DELIVERED", 20, 15, False),
    ("SUBMITTED", 29, None, True),
    ("SUBMITTED", 31, None, False),
])
def test_how_long_an_address_is_kept(psp, portal, store_client, shipbob, alerts, state, created_days,
                                     terminal_days, kept):
    sid, pid, _ = _setup(portal, store_client)
    _pay(store_client, _order(store_client, pid))

    def ago(days):
        return None if days is None else (datetime.now(UTC) - timedelta(days=days)).isoformat()

    with _db_lock, f3._conn() as con:
        con.execute("UPDATE fulfillment_shipments SET state=?, created_at=?, terminal_at=?",
                    (state, ago(created_days), ago(terminal_days)))
    f3.scrub_pii()
    assert bool(_raw_shipment()["encrypted_shipping_pii"]) is kept


def test_a_cancel_wipes_the_address_in_the_same_write(psp, portal, store_client, shipbob, alerts, monkeypatch):
    sid, pid, _ = _setup(portal, store_client)
    shipbob.state["status"] = 500
    _pay(store_client, _order(store_client, pid))
    shipbob.state["status"] = 201
    shipbob.state["existing"] = [{"id": 9001, "reference_id": _raw_shipment()["idempotency_uuid"]}]
    monkeypatch.setattr(providers.ShipBob, "cancel", lambda self, *a: None)
    monkeypatch.setattr(f3, "scrub_pii", lambda *a: 0)
    r = store_client.post(f"{API}/stores/{sid}/shipments/{_raw_shipment()['id']}/cancel")
    assert r.status_code == 200, r.text
    assert _raw_shipment()["encrypted_shipping_pii"] is None


def test_provider_times_compare_as_instants():
    assert f3._instant("2027-01-01T12:00:00.500Z") > f3._instant("2027-01-01T12:00:00Z")
    assert f3._instant("2027-01-01T14:00:00+04:00") < f3._instant("2027-01-01T12:00:00Z")
    assert f3._instant("yesterday") == ""


def test_a_later_refusal_does_not_clear_an_unanswered_create(psp, portal, store_client, monkeypatch, alerts):
    answer = {"status": 503}

    def handler(req):
        return httpx.Response(answer["status"], json={})

    monkeypatch.setattr(providers, "_TRANSPORT", httpx.MockTransport(handler))
    sid, pid, wh = _with_provider(psp, portal, store_client, "quiqup",
                                  {"access_token": TOKEN, "webhook_secret": HOOK})
    _pay(store_client, _order(store_client, pid))
    ship = _shipments(store_client, sid)[0]
    answer["status"] = 409
    assert store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/retry-or-reroute",
                             json={}).json()["state"] == "EXCEPTION"
    r = store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/cancel")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "create_uncertain"


def test_a_first_refusal_leaves_the_order_cancellable(psp, portal, store_client, monkeypatch, alerts):
    monkeypatch.setattr(providers, "_TRANSPORT", httpx.MockTransport(lambda r: httpx.Response(409, json={})))
    sid, pid, wh = _with_provider(psp, portal, store_client, "quiqup",
                                  {"access_token": TOKEN, "webhook_secret": HOOK})
    _pay(store_client, _order(store_client, pid))
    ship = _shipments(store_client, sid)[0]
    assert ship["state"] == "EXCEPTION"
    assert store_client.post(f"{API}/stores/{sid}/shipments/{ship['id']}/cancel").status_code == 200


def test_a_future_or_rejected_event_does_not_hide_later_ones(psp, portal, store_client, shipbob, monkeypatch,
                                                             alerts):
    monkeypatch.setattr(providers, "clean_endpoint", lambda url: url)
    sid, pid, wh = _with_provider(psp, portal, store_client, "custom_3pl",
                                  {"endpoint": "https://wms.example.com", "webhook_secret": HOOK}, region="EU")
    _pay(store_client, _order(store_client, pid))
    url = urlsplit(wh["webhook_url"]).path
    ref = _raw_shipment()["idempotency_uuid"]
    for status, at in (("picking", "2099-01-01T00:00:00Z"), ("shipped", "2026-01-01T00:00:00Z")):
        raw = json.dumps({"order_reference": ref, "status": status, "occurred_at": at}).encode()
        store_client.post(url, content=raw, headers=_hex_headers(raw, "3pl") | {"x-3pl-event-id": "x"})
    assert _shipments(store_client, sid)[0]["state"] == "SHIPPED"


def test_no_warehouse_is_written_for_a_closed_store(psp, portal, store_client, monkeypatch):
    sid, pid, _ = _setup(portal, store_client)
    with _db_lock, f3._conn() as con:
        con.execute("UPDATE m2m_stores SET deleted_at='2027-01-01' WHERE id=?", (sid,))
        con.execute("DELETE FROM warehouse_locations")
    body = f3.WarehouseIn(name="Late", region="US", provider="shipbob",
                          credentials=f3.CredentialsIn(access_token=TOKEN, channel_id="55",
                                                       webhook_secret=SB_SECRET))
    monkeypatch.setattr(f3.sf, "get_store", lambda *a: {"slug": "shop-a"})  # the delete ran after the check
    with pytest.raises(f3.FulfillmentError):
        f3.create_warehouse(sid, "tenant-a", body)
    with _db_lock, f3._conn() as con:
        assert con.execute("SELECT COUNT(*) FROM warehouse_locations").fetchone()[0] == 0


# ── Public tools ──────────────────────────────────────────────────────────────

def _mcp(store_client, name, args):
    r = store_client.post(f"{API}/storefront/shop-a/mcp", json={
        "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}})
    assert r.status_code == 200, r.text
    return r.json()


def test_regional_check_shows_no_warehouse_secret_or_exact_stock(psp, portal, store_client):
    sid, pid, wh = _setup(portal, store_client, on_hand=40)
    out = _mcp(store_client, "check_regional_fulfillment",
               {"country_code": "us", "items": [{"product_id": pid, "quantity": 1}]})["result"]
    body = out["structuredContent"]
    assert body["fulfillable"] is True and body["origin_region"] == "US" and body["customs_is_estimate"] is True
    assert body["items"] == [{"product_id": pid, "availability": "10+ available"}]
    assert wh["id"] not in json.dumps(out) and "38" not in json.dumps(out).replace(pid, "")
    profile = store_client.get(f"{API}/storefront/shop-a/ai/ucp-profile").json()
    assert profile["fulfillment"]["hubs"] == [{"region": "US", "sla_summary": "2-day ground"}]


def test_tracking_needs_the_order_token(psp, portal, store_client, shipbob, alerts):
    sid, pid, _ = _setup(portal, store_client)
    order = _order(store_client, pid)
    _pay(store_client, order)
    ok = _mcp(store_client, "get_shipment_tracking", {
        "checkout_session_id": order["checkout_session_id"], "status_token": order["status_token"]})
    assert ok["result"]["structuredContent"]["fulfillment"]["state"] == "SUBMITTED"
    bad = _mcp(store_client, "get_shipment_tracking", {
        "checkout_session_id": order["checkout_session_id"], "status_token": secrets.token_urlsafe(32)})
    assert bad["result"]["isError"] is True and "1 Private" not in json.dumps(bad)


def test_a_rename_does_not_undo_a_rotation_made_by_another_worker(psp, portal, store_client, monkeypatch):
    """The process lock does not cover a second worker: its new key must survive our PATCH."""
    sid, _, wh = _setup(portal, store_client)
    read = f3._owned_warehouse
    rotated = []

    def read_then_rotate(con, warehouse_id, *args):
        row = read(con, warehouse_id, *args)
        if not rotated:
            rotated.append(True)
            with f3._conn() as other:  # another worker commits between our read and our write
                other.execute("UPDATE warehouse_locations SET encrypted_credentials='v1:new',"
                              " credentials_hint='new-hint' WHERE id=?", (warehouse_id,))
        return row

    monkeypatch.setattr(f3, "_owned_warehouse", read_then_rotate)
    res = store_client.patch(f"{API}/stores/{sid}/warehouses/{wh['id']}", json={"name": "Renamed"})
    assert res.status_code == 200
    with f3._conn() as con:
        row = con.execute("SELECT name, encrypted_credentials, credentials_hint FROM warehouse_locations"
                          " WHERE id=?", (wh["id"],)).fetchone()
    assert tuple(row) == ("Renamed", "v1:new", "new-hint")


# ── ShipBob needs a fulfillment center ────────────────────────────────────────

def test_a_shipbob_node_without_a_center_cannot_be_saved_or_sell(psp, portal, store_client, shipbob, alerts):
    sid, pid, wh = _setup(portal, store_client)
    body = {"name": "EU", "region": "EU", "provider": "shipbob",
            "credentials": {"access_token": TOKEN, "channel_id": "55", "webhook_secret": SB_SECRET}}
    r = store_client.post(f"{API}/stores/{sid}/warehouses", json=body)
    assert r.status_code == 422 and "location_required" in r.text
    with _db_lock, f3._conn() as con:  # a row without one
        con.execute("UPDATE warehouse_locations SET provider_location_id=NULL")
    assert _cell(store_client, sid)["sellable"] == 0
    for path, call in ((f"warehouses/{wh['id']}", store_client.patch),):
        r = call(f"{API}/stores/{sid}/{path}", json={"name": "Still no center"})
        assert r.status_code == 422 and "location_required" in r.text
    r = store_client.post(f"{API}/stores/{sid}/warehouses/{wh['id']}/sync-inventory")
    assert r.status_code == 422 and "location_required" in r.text
    _pay(store_client, _order(store_client, pid))
    assert _raw_shipment()["state"] == "UNROUTED"
    assert store_client.patch(f"{API}/stores/{sid}/warehouses/{wh['id']}",
                              json={"is_active": False}).status_code == 200


def test_the_account_total_is_never_read_as_a_nodes_stock(monkeypatch):
    seen = []

    def handler(req):
        seen.append(req)
        return httpx.Response(200, json={"items": [
            {"sku": "PAINT-1", "inventory_id": 1, "total_fulfillable_quantity": 43}]})

    monkeypatch.setattr(providers, "_TRANSPORT", httpx.MockTransport(handler))
    client = providers.adapter("shipbob", {"access_token": TOKEN, "channel_id": "55"}, sandbox=False)
    with pytest.raises(providers.ProviderError) as e:
        client.pull_inventory({"PAINT-1"})
    assert e.value.code == "location_required" and not seen


# ── A slow provider ───────────────────────────────────────────────────────────

def test_a_late_answer_does_not_overwrite_a_newer_claim(psp, portal, store_client, shipbob, alerts, monkeypatch):
    sid, pid, _ = _setup(portal, store_client)

    def slow(self, *a, **kw):
        with f3._conn() as other:  # a cancel took the row while we waited
            other.execute("UPDATE fulfillment_shipments SET dispatch_token='newer', state='CANCELED'")
        return "555"

    monkeypatch.setattr(providers.ShipBob, "create_order", slow)
    _pay(store_client, _order(store_client, pid))
    row = _raw_shipment()
    assert (row["state"], row["external_order_id"], row["late_external_order_id"]) == ("CANCELED", "", "555")
    assert any("CHECK_WAREHOUSE_ORDER" in str(a) for a in alerts)


def test_a_cancel_overtaken_by_another_claim_changes_nothing(psp, portal, store_client, shipbob, alerts,
                                                           monkeypatch):
    sid, pid, _ = _setup(portal, store_client)
    _pay(store_client, _order(store_client, pid))

    def slow(self, *a):
        with f3._conn() as other:  # our lease ran out and another action claimed the row
            other.execute("UPDATE fulfillment_shipments SET dispatch_token='newer', submit_lock_until=?",
                          (int(time.time()) + 60,))

    monkeypatch.setattr(providers.ShipBob, "cancel", slow)
    r = store_client.post(f"{API}/stores/{sid}/shipments/{_raw_shipment()['id']}/cancel")
    assert r.status_code == 409 and "busy" in r.text
    row = _raw_shipment()
    assert row["state"] == "SUBMITTED" and row["encrypted_shipping_pii"]
    assert row["submit_lock_until"] > int(time.time())  # the newer claim still holds


def test_a_slow_answer_is_cut_off(monkeypatch):
    assert 10 <= providers.TIMEOUT_S <= 15 and providers.DEADLINE_S <= 15
    monkeypatch.setattr(providers, "DEADLINE_S", -1.0)
    monkeypatch.setattr(providers, "_TRANSPORT",
                        httpx.MockTransport(lambda r: httpx.Response(200, json={"id": 1})))
    with pytest.raises(providers.ProviderError) as e:
        providers._call("GET", "https://api.shipbob.com/x", headers={})
    assert e.value.transient


# ── Stock pushes in the same second ───────────────────────────────────────────

def _push(store_client, url, ts, n, **extra):
    raw = json.dumps({"event": "inventory.updated", "items": [{"sku": "PAINT-1", "available": n}]} | extra).encode()
    sig = hmac.new(HOOK.encode(), f"{ts}.".encode() + raw, hashlib.sha256).hexdigest()
    r = store_client.post(url, content=raw, headers={"x-3pl-timestamp": str(ts), "x-3pl-signature": sig,
                                                     "x-3pl-event-id": "e"})
    assert r.status_code == 200, r.text


@pytest.mark.parametrize(("events", "expected"), [
    ([(3, {}), (9, {})], 3),
    ([(9, {}), (3, {})], 3),
    ([(3, {"sequence": 1}), (9, {"sequence": 2})], 9),
    ([(9, {"sequence": 2}), (3, {"sequence": 1})], 9),
    ([(3, {"occurred_at": 0.1}), (9, {"occurred_at": 0.5})], 9),
    ([(9, {"occurred_at": 0.5}), (3, {"occurred_at": 0.1})], 9),
    ([(9, {"sequence": 2, "occurred_at": 0.1}), (3, {"sequence": 1, "occurred_at": 0.5})], 9),
])
def test_two_levels_in_one_second(psp, portal, store_client, monkeypatch, alerts, events, expected):
    monkeypatch.setattr(providers, "clean_endpoint", lambda url: url)
    sid, _, wh = _with_provider(psp, portal, store_client, "custom_3pl",
                                {"endpoint": "https://wms.example.com", "webhook_secret": HOOK}, region="EU")
    url, ts = urlsplit(wh["webhook_url"]).path, int(time.time()) - 5
    for n, extra in events:
        if "occurred_at" in extra:
            extra = extra | {"occurred_at": datetime.fromtimestamp(ts + extra["occurred_at"], UTC).isoformat()}
        _push(store_client, url, ts, n, **extra)
    assert _cell(store_client, sid)["on_hand"] == expected


# ── An event before we know the order number ──────────────────────────────────

def test_an_early_event_is_applied_when_the_order_number_arrives(psp, portal, store_client, monkeypatch, alerts):
    monkeypatch.setattr(providers, "clean_endpoint", lambda url: url)
    sid, pid, wh = _with_provider(psp, portal, store_client, "custom_3pl",
                                  {"endpoint": "https://wms.example.com", "webhook_secret": HOOK}, region="EU")
    url = urlsplit(wh["webhook_url"]).path

    def down(self, *a, **kw):
        raise providers.ProviderError("provider_unreachable", transient=True)

    monkeypatch.setattr(providers.Custom3PL, "create_order", down)
    _pay(store_client, _order(store_client, pid))
    with _db_lock, f3._conn() as con:  # long after: there is no time limit
        con.execute("UPDATE fulfillment_shipments SET updated_at=?, submit_lock_until=0",
                    ((datetime.now(UTC) - timedelta(days=3)).isoformat(),))

    def send(status, event_id):
        raw = json.dumps({"order_id": "W-7", "status": status, "tracking_number": "1Z9"}).encode()
        return store_client.post(url, content=raw,
                                 headers=_hex_headers(raw, "3pl") | {"x-3pl-event-id": event_id})

    assert send("shipped", "a").json() == {"received": True, "applied": False}
    monkeypatch.setattr(providers.Custom3PL, "create_order", lambda self, *a, **kw: "W-7")
    r = store_client.post(f"{API}/stores/{sid}/shipments/{_raw_shipment()['id']}/retry-or-reroute", json={})
    assert r.status_code == 200, r.text
    assert (r.json()["state"], r.json()["tracking_number"]) == ("SHIPPED", "1Z9")
    assert _rows_left(sid)["fulfillment_pending_events"] == 0
    send("picking", "b")
    assert _raw_shipment()["state"] == "SHIPPED"
