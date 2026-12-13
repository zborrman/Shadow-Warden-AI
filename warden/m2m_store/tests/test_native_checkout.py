"""Task 18: hosted checkout on the seller's own Stripe or PayPlus account."""
# ruff: noqa: F811, F401
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time

import pytest
from cryptography.exceptions import InvalidTag

from warden.m2m_store import closure, sales_agent, telemetry
from warden.m2m_store import native_checkout as nc
from warden.m2m_store.inventory import _db_lock, get_inventory

from .test_ai_feeds import API, fresh
from .test_ai_feeds import client as store_client
from .test_sales_agent import _open_store
from .test_slack_connect import _as, portal, slack_env

# Keys are assembled at run time: no literal in this file may look like a real one.
STRIPE_KEY = "rk" + "_test_" + secrets.token_hex(12)
HOOK = "wh" + "sec_" + secrets.token_hex(16)
PP = {"api_key": secrets.token_hex(12), "secret_key": secrets.token_hex(16),
      "payment_page_uid": secrets.token_hex(8)}


@pytest.fixture
def psp(monkeypatch):
    """Record what would be sent to the provider and answer like it."""
    calls: list[dict] = []

    def fake_post(url, **kw):
        calls.append({"url": url} | kw)
        if url == nc.STRIPE_URL:
            return {"id": f"ref-{len(calls)}", "url": "https://checkout.example/pay"}
        return {"data": {"page_request_uid": f"page-{len(calls)}", "payment_page_link": "https://pp.example/pay"}}

    monkeypatch.setattr(nc, "_post", fake_post)
    sent: list[tuple] = []
    monkeypatch.setattr(nc.slack_connect, "notify", lambda *a, **kw: sent.append((a, kw)))
    calls_and_slack = type("Psp", (), {"calls": calls, "slack": sent})
    return calls_and_slack()


def _config(portal, sid, provider="stripe", tenant="tenant-a", **over):
    body = {"checkout_mode": "NATIVE_CHECKOUT", "provider": provider, "sandbox_mode": True}
    body |= {"api_key": STRIPE_KEY, "webhook_secret": HOOK} if provider == "stripe" else PP
    return portal.put(f"/portal/stores/{sid}/payment-config", headers=_as(tenant), json=body | over)


def _store(portal, store_client, provider="stripe"):
    sid, pid = _open_store(store_client)
    r = _config(portal, sid, provider)
    assert r.status_code == 200, r.text
    return sid, pid


def _buy(client, pid, qty=2, country="US", **extra):
    return client.post(f"{API}/storefront/shop-a/checkout/sessions",
                       json={"items": [{"product_id": pid, "quantity": qty}], "customer_country": country} | extra)


def _row(cs):
    with _db_lock, nc._conn() as con:
        return dict(con.execute("SELECT * FROM checkout_sessions WHERE id=?", (cs,)).fetchone())


def _stripe_hook(client, order, *, event_id="evt_1", amount=None, currency="usd", secret=HOOK, age=0,
                 paid="paid", kind="checkout.session.completed"):
    raw = json.dumps({"id": event_id, "type": kind, "data": {"object": {
        "id": _row(order["checkout_session_id"])["provider_session_id"],
        "client_reference_id": order["checkout_session_id"], "payment_status": paid,
        "amount_total": order["total_minor"] if amount is None else amount, "currency": currency,
        "customer_details": {"email": "buyer@example.com"}}}}).encode()
    ts = str(int(time.time()) - age)
    sig = hmac.new(secret.encode(), ts.encode() + b"." + raw, hashlib.sha256).hexdigest()
    return client.post(f"{API}/storefront/shop-a/webhooks/stripe", content=raw,
                       headers={"Stripe-Signature": f"t={ts},v1={sig}"})


def _payplus_hook(client, order, *, ref=None, uid="tx-1", amount=None, ua="PayPlus", code="000", secret=None):
    raw = json.dumps({"transaction_type": "Charge", "transaction": {
        "uid": uid, "status_code": code, "payment_request_uid": ref or _row(order["checkout_session_id"])["provider_session_id"], "more_info": order["checkout_session_id"],
        "amount": order["total_minor"] / 100 if amount is None else amount, "currency": "USD"}},
        separators=(",", ":")).encode()
    sig = base64.b64encode(hmac.new((secret or PP["secret_key"]).encode(), raw, hashlib.sha256).digest())
    return client.post(f"{API}/storefront/shop-a/webhooks/payplus", content=raw,
                       headers={"hash": sig.decode(), "user-agent": ua})


def test_keys_are_sealed_bound_to_the_store_and_never_returned(portal, store_client, psp):
    sid, pid = _store(portal, store_client)
    view = portal.get(f"/portal/stores/{sid}/payment-config", headers=_as()).json()
    assert view["has_credentials"] and view["credentials_hint"] == "…" + STRIPE_KEY[-4:]
    assert view["webhook_urls"]["stripe"].endswith("/m2m-store/storefront/shop-a/webhooks/stripe")
    with _db_lock, nc._conn() as con:
        sealed = con.execute("SELECT encrypted_credentials FROM store_payment_configs").fetchone()[0]
    export = closure.dumps(closure.export_tenant("tenant-a"))
    for text in (json.dumps(view), sealed, export):
        assert STRIPE_KEY not in text and HOOK not in text
    assert sealed not in export
    assert nc.decrypt_credentials(sealed, tenant_id="tenant-a", store_id=sid)["api_key"] == STRIPE_KEY
    for tenant, store in (("tenant-b", sid), ("tenant-a", "other-store")):
        with pytest.raises(InvalidTag):  # AES-GCM refuses the wrong binding
            nc.decrypt_credentials(sealed, tenant_id=tenant, store_id=store)
    assert portal.get(f"/portal/stores/{sid}/payment-config", headers=_as("tenant-b")).status_code == 404
    assert portal.delete(f"/portal/stores/{sid}/payment-config", headers=_as("tenant-b")).status_code == 404
    order = _buy(store_client, pid).json()
    assert _stripe_hook(store_client, order).json()["applied"] is True
    with _db_lock, nc._conn() as con:
        assert con.execute("SELECT COUNT(*) FROM checkout_webhook_events").fetchone()[0] == 1
    closure.purge_tenant("tenant-a")
    with _db_lock, nc._conn() as con:
        assert con.execute("SELECT COUNT(*) FROM store_payment_configs").fetchone()[0] == 0
        assert con.execute("SELECT COUNT(*) FROM checkout_sessions").fetchone()[0] == 0
        assert con.execute("SELECT COUNT(*) FROM checkout_webhook_events").fetchone()[0] == 0


def test_only_restricted_keys_and_a_paying_mode_needs_them(portal, store_client, psp):
    sid, pid = _open_store(store_client)
    assert _buy(store_client, pid).status_code == 404  # off by default
    full = "sk" + "_test_" + secrets.token_hex(12)
    r = _config(portal, sid, api_key=full)
    assert r.status_code == 422 and full not in r.text
    assert _config(portal, sid, sandbox_mode=False).status_code == 422  # a test key in live mode
    r = portal.put(f"/portal/stores/{sid}/payment-config", headers=_as(),
                   json={"checkout_mode": "HYBRID", "provider": "stripe"})
    assert r.status_code == 422
    assert _config(portal, sid).status_code == 200
    r = portal.put(f"/portal/stores/{sid}/payment-config", headers=_as(),
                   json={"checkout_mode": "HYBRID", "provider": "stripe", "sandbox_mode": True})
    assert r.status_code == 200 and r.json()["has_credentials"], r.text
    assert portal.delete(f"/portal/stores/{sid}/payment-config", headers=_as()).status_code == 204
    assert _buy(store_client, pid).status_code == 404


def test_the_server_prices_the_order_and_guards_stock(portal, store_client, psp):
    sid, pid = _store(portal, store_client)
    unit = get_inventory().get_product(pid).price_minor
    for tampered in ({"total_minor": 1}, {"currency": "EUR"}):
        assert _buy(store_client, pid, **tampered).status_code == 422
    r = store_client.post(f"{API}/storefront/shop-a/checkout/sessions",
                          json={"items": [{"product_id": pid, "quantity": 1, "unit_minor": 1}]})
    assert r.status_code == 422
    assert _buy(store_client, "conn:external-1").status_code == 409
    assert _buy(store_client, pid, qty=100).status_code == 409  # more than in stock
    r = _buy(store_client, pid)
    assert r.status_code == 201, r.text
    order = r.json()
    assert order["total_minor"] == unit * 2 and order["currency"] == "USD"
    sent = psp.calls[-1]
    assert sent["url"] == nc.STRIPE_URL
    assert sent["data"]["line_items[0][price_data][unit_amount]"] == str(unit)
    assert sent["headers"]["Idempotency-Key"] == order["checkout_session_id"]
    row = _row(order["checkout_session_id"])
    assert row["state"] == "OPEN" and order["status_token"] not in json.dumps(row)


def test_stripe_picks_the_methods_and_gets_one_currency(portal, store_client, psp):
    """Wallets and PayPal come from the seller's Dashboard: naming methods would switch them off."""
    sid, pid = _store(portal, store_client)
    r = store_client.post(f"{API}/stores/{sid}/shipping-zones", json={
        "name": "US", "countries": ["US"], "currency": "USD", "rate_minor": 550})
    assert r.status_code == 201, r.text
    assert _buy(store_client, pid).status_code == 201
    form = psp.calls[-1]["data"]
    assert not [k for k in form if "payment_method" in k]
    currencies = [v for k, v in form.items() if k.endswith("[currency]")]
    assert currencies == ["usd", "usd"]  # the line item and the shipping rate


def test_payplus_gets_decimal_totals_and_shipping(portal, store_client, psp):
    sid, pid = _store(portal, store_client, "payplus")
    r = store_client.post(f"{API}/stores/{sid}/shipping-zones", json={
        "name": "US", "countries": ["US"], "currency": "USD", "rate_minor": 550})
    assert r.status_code == 201, r.text
    assert _buy(store_client, pid, country=None).status_code == 422  # a country is always needed
    assert _buy(store_client, pid, country="FR").status_code == 422
    order = _buy(store_client, pid, country="US").json()
    sent = psp.calls[-1]
    assert sent["url"] == nc.PAYPLUS_SANDBOX_URL
    assert sent["json"]["amount"] == order["total_minor"] / 100 and sent["json"]["charge_method"] == 1
    assert sent["json"]["more_info"] == order["checkout_session_id"]
    assert order["shipping_minor"] == 550


def test_only_a_verified_matching_stripe_webhook_marks_paid_once(portal, store_client, psp):
    sid, pid = _store(portal, store_client)
    before = get_inventory().get_product(pid).stock
    order = _buy(store_client, pid).json()
    cs = order["checkout_session_id"]
    assert _stripe_hook(store_client, order, secret="wh" + "sec_" + "0" * 32).status_code == 401
    assert _stripe_hook(store_client, order, age=301).status_code == 401
    assert _stripe_hook(store_client, order, amount=1).status_code == 409
    assert _stripe_hook(store_client, order, currency="eur").status_code == 409
    assert _row(cs)["state"] == "OPEN"
    assert _stripe_hook(store_client, order, event_id="evt_0", paid="unpaid").status_code == 200
    assert _row(cs)["state"] == "PROCESSING" and get_inventory().get_product(pid).stock == before
    assert _stripe_hook(store_client, order).json()["applied"] is True
    assert _stripe_hook(store_client, order).status_code == 200  # the provider retries
    assert _stripe_hook(store_client, order, event_id="evt_2").json()["applied"] is False
    assert _row(cs)["state"] == "PAID"
    assert get_inventory().get_product(pid).stock == before - 2
    assert len(psp.slack) == 1 and "buyer@example.com" not in str(psp.slack)
    status = store_client.post(f"{API}/storefront/shop-a/checkout/status",
                               json={"checkout_session_id": cs, "status_token": order["status_token"]})
    assert status.json()["state"] == "PAID"
    bad = store_client.post(f"{API}/storefront/shop-a/checkout/status",
                            json={"checkout_session_id": cs, "status_token": "x" * 32})
    assert bad.status_code == 404
    with _db_lock, nc._conn() as con:
        stored = str([tuple(r) for r in con.execute("SELECT * FROM checkout_webhook_events").fetchall()])
    assert "buyer@example.com" not in stored
    listed = portal.get(f"/portal/stores/{sid}/paid-orders", headers=_as()).json()["orders"]
    assert [o["state"] for o in listed] == ["PAID"]


def test_payplus_webhook_needs_its_agent_hash_and_amount(portal, store_client, psp):
    _, pid = _store(portal, store_client, "payplus")
    order = _buy(store_client, pid).json()
    cs = order["checkout_session_id"]
    assert _payplus_hook(store_client, order, ua="curl").status_code == 401
    assert _payplus_hook(store_client, order, secret="wrong").status_code == 401
    assert _payplus_hook(store_client, order, amount=0.01).status_code == 409
    assert _payplus_hook(store_client, order, ref="another-page").status_code == 409
    assert _payplus_hook(store_client, order, code="033").json()["applied"] is False
    assert _row(cs)["state"] == "OPEN"
    assert _payplus_hook(store_client, order).json()["applied"] is True
    assert _payplus_hook(store_client, order).json()["applied"] is False
    assert _row(cs)["state"] == "PAID"


def test_a_payment_for_stock_already_gone_is_recorded_and_flagged(portal, store_client, psp):
    _, pid = _store(portal, store_client)
    order = _buy(store_client, pid).json()
    inventory = get_inventory()
    inventory.update_stock(pid, -inventory.get_product(pid).stock)
    assert _stripe_hook(store_client, order).json()["applied"] is True
    row = _row(order["checkout_session_id"])
    assert row["state"] == "PAID" and row["oversold"] == 1
    assert inventory.get_product(pid).stock == 0


def test_an_oversized_webhook_and_an_unknown_provider(portal, store_client, psp):
    _store(portal, store_client)
    r = store_client.post(f"{API}/storefront/shop-a/webhooks/stripe", content=b"x" * (64 * 1024 + 1))
    assert r.status_code == 413
    assert store_client.post(f"{API}/storefront/shop-a/webhooks/payplus", content=b"{}").status_code == 404
    assert store_client.post(f"{API}/storefront/none/webhooks/stripe", content=b"{}").status_code == 404


def test_agents_get_native_checkout_only_on_a_configured_store(portal, store_client, psp):
    sid, pid = _open_store(store_client)

    def rpc(method, params=None):
        return store_client.post(f"{API}/storefront/shop-a/mcp", json={
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).json()["result"]

    def names():
        return {t["name"] for t in rpc("tools/list")["tools"]}

    assert "create_checkout_session" not in names()
    assert _config(portal, sid).status_code == 200
    assert "create_checkout_session" in names()
    out = rpc("tools/call", {"name": "create_checkout_session", "arguments": {
        "session_id": "0123456789abcdef", "items": [{"product_id": pid, "quantity": 1}], "customer_country": "US"}})
    assert out["structuredContent"]["checkout_url"].startswith("https://"), out
    plan = store_client.post(f"{API}/storefront/shop-a/agent/checkout-plan", json={
        "session_id": "0123456789abcdef", "items": [{"product_id": pid, "quantity": 1}]}).json()
    assert plan["action_type"] == "NATIVE_CHECKOUT"
    profile = store_client.get(f"{API}/storefront/shop-a/ai/ucp-profile").json()
    assert profile["checkout"] == {"supported": True, "mode": "NATIVE_CHECKOUT", "merchant_of_record": True}
    assert store_client.get(f"{API}/storefront/shop-a").json()["checkout_mode"] == "NATIVE_CHECKOUT"


def test_no_vault_key_means_no_payments_at_all(portal, store_client, psp, monkeypatch):
    sid, pid = _store(portal, store_client)
    monkeypatch.delenv("VAULT_MASTER_KEY")
    monkeypatch.setenv("COMMUNITY_VAULT_KEY", secrets.token_hex(32))  # not a stand-in
    assert _config(portal, sid).status_code == 503
    assert _buy(store_client, pid).status_code == 503
    assert not psp.calls


def test_an_open_order_is_still_confirmed_after_the_seller_removes_the_keys(portal, store_client, psp):
    sid, pid = _store(portal, store_client)
    order = _buy(store_client, pid).json()
    assert portal.delete(f"/portal/stores/{sid}/payment-config", headers=_as()).status_code == 204
    assert _buy(store_client, pid).status_code == 404  # nothing new opens
    assert _stripe_hook(store_client, order).json()["applied"] is True
    assert _row(order["checkout_session_id"])["sealed_credentials"] is None
    assert _stripe_hook(store_client, order, event_id="evt_9").status_code == 404


def test_a_refused_config_never_echoes_the_keys(portal, store_client, psp):
    sid, _ = _open_store(store_client)
    long = STRIPE_KEY + "x" * 300
    for body in ({"checkout_mode": "HYBRID", "provider": "stripe", "api_key": long}, {"api_key": STRIPE_KEY}):
        r = portal.put(f"/portal/stores/{sid}/payment-config", headers=_as(), json=body)
        assert r.status_code == 422 and STRIPE_KEY not in r.text


def test_two_retired_keys_sharing_a_webhook_secret_confirm_both_orders(portal, store_client, psp):
    sid, pid = _store(portal, store_client)
    first = _buy(store_client, pid, qty=1).json()
    assert _config(portal, sid, api_key="rk" + "_test_" + secrets.token_hex(12)).status_code == 200
    second = _buy(store_client, pid, qty=1).json()
    assert portal.delete(f"/portal/stores/{sid}/payment-config", headers=_as()).status_code == 204
    for i, order in enumerate((first, second)):
        assert _stripe_hook(store_client, order, event_id=f"evt_{i}").json()["applied"] is True


def test_an_unreadable_old_key_does_not_block_a_payment_the_current_one_verifies(portal, store_client, psp):
    sid, pid = _store(portal, store_client)
    old = _buy(store_client, pid, qty=1).json()
    with _db_lock, nc._conn() as con:
        con.execute("UPDATE checkout_sessions SET sealed_credentials='v1:AAAA' WHERE id=?",
                    (old["checkout_session_id"],))
    order = _buy(store_client, pid, qty=1).json()
    assert _stripe_hook(store_client, order).json()["applied"] is True
