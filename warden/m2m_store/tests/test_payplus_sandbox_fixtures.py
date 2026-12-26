"""PayPlus callbacks S1-S7 (docs/payplus-sandbox-checklist.md), replayed through the real webhook route.

These bodies are ASSUMED SHAPES from PayPlus's public docs ("Transaction Callback Response"), not
sandbox captures; names, card details and ID numbers are left out. Each body is signed at run time
with a generated secret, like PayPlus signs: base64 HMAC-SHA256 of the raw bytes in the ``hash`` header.
"""
# ruff: noqa: F811, F401
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets

from warden.m2m_store import native_checkout as nc
from warden.m2m_store.inventory import _db_lock

from .test_ai_feeds import API, fresh
from .test_ai_feeds import client as store_client
from .test_native_checkout import PP, _buy, _config, _row, _store, psp
from .test_slack_connect import _as, portal, slack_env


def _send(client, body: dict, *, secret: str | None = None):
    raw = json.dumps(body, separators=(",", ":")).encode()
    sig = base64.b64encode(hmac.new((secret or PP["secret_key"]).encode(), raw, hashlib.sha256).digest()).decode()
    return client.post(f"{API}/storefront/shop-a/webhooks/payplus", content=raw,
                       headers={"hash": sig, "user-agent": "PayPlus"})


def _tx(order, *, kind="Charge", uid="tx-s1", minor=None, code="000", info=None, info2=None, ref=None) -> dict:
    cs = order["checkout_session_id"]
    tx = {"uid": uid, "status_code": code, "currency": "USD", "type": "internal_page",
          "amount": (order["total_minor"] if minor is None else minor) / 100,
          "payment_request_uid": _row(cs)["provider_session_id"] if ref is None else ref,
          "more_info": cs if info is None else info, "more_info_1": "", "more_info_2": cs if info2 is None else info2}
    return {"transaction_type": kind, "transaction": tx}


def _counted(monkeypatch) -> list[str]:
    seen: list[str] = []
    monkeypatch.setattr(nc.telemetry, "native_order", lambda slug, provider, status: seen.append(status))
    return seen


def _aftercare(cs: str) -> dict:
    with _db_lock, nc._conn() as con:
        r = con.execute("SELECT * FROM checkout_aftercare WHERE checkout_session_id=?", (cs,)).fetchone()
    return dict(r) if r else {}


def test_the_payment_page_carries_the_order_id_twice(portal, store_client, psp):
    _, pid = _store(portal, store_client, "payplus")
    order = _buy(store_client, pid).json()
    sent = psp.calls[-1]["json"]
    assert sent["more_info"] == sent["more_info_2"] == order["checkout_session_id"]


def test_s1_charge_pays_the_order_and_keeps_its_transaction_uid(portal, store_client, psp):
    _, pid = _store(portal, store_client, "payplus")
    order = _buy(store_client, pid).json()
    assert _send(store_client, _tx(order)).json()["applied"] is True
    cs = order["checkout_session_id"]
    assert _row(cs)["state"] == "PAID"
    assert _aftercare(cs)["payment_ref"] == "tx-s1"


def test_s1_a_changed_more_info_still_finds_the_order(portal, store_client, psp):
    _, pid = _store(portal, store_client, "payplus")
    order = _buy(store_client, pid).json()
    assert _send(store_client, _tx(order, info="Invoice 1042")).json()["applied"] is True
    assert _row(order["checkout_session_id"])["state"] == "PAID"


def test_s1_no_order_id_at_all_falls_back_to_the_page_reference(portal, store_client, psp):
    _, pid = _store(portal, store_client, "payplus")
    order = _buy(store_client, pid).json()
    assert _send(store_client, _tx(order, info="", info2="")).json()["applied"] is True
    assert _row(order["checkout_session_id"])["state"] == "PAID"


def test_s1_a_more_info_that_is_not_an_order_id_still_falls_back_to_the_page_reference(
        portal, store_client, psp):
    _, pid = _store(portal, store_client, "payplus")
    order = _buy(store_client, pid).json()
    assert _send(store_client, _tx(order, info="invoice-77", info2="")).json()["applied"] is True
    assert _row(order["checkout_session_id"])["state"] == "PAID"


def test_s2_s7_a_cancel_or_a_declined_card_changes_nothing(portal, store_client, psp, monkeypatch):
    _, pid = _store(portal, store_client, "payplus")
    order = _buy(store_client, pid).json()
    seen = _counted(monkeypatch)
    for code in ("006", "033"):
        r = _send(store_client, _tx(order, uid=f"tx-{code}", code=code))
        assert r.status_code == 200 and r.json()["applied"] is False
    assert _row(order["checkout_session_id"])["state"] == "OPEN"
    assert "unread" not in seen  # a refusal is the buyer's to retry, not a case for the seller


def test_s3_s4_s5_part_refund_retry_and_final_refund(portal, store_client, psp):
    _, pid = _store(portal, store_client, "payplus")
    order = _buy(store_client, pid).json()
    cs, total = order["checkout_session_id"], order["total_minor"]
    _send(store_client, _tx(order))
    first = total // 3
    part = _tx(order, kind="Refund", uid="tx-r1", minor=first, info="Credit note 77")
    assert _send(store_client, part).json()["applied"] is True
    assert _row(cs)["state"] == "PAID" and _aftercare(cs)["refunded_minor"] == first
    assert _send(store_client, part).json()["applied"] is False  # S4: the same delivery again
    assert _aftercare(cs)["refunded_minor"] == first
    assert _send(store_client, _tx(order, kind="Refund", uid="tx-r2", minor=total - first)).json()["applied"] is True
    assert _row(cs)["state"] == "REFUNDED" and _aftercare(cs)["refunded_minor"] == total


def test_s6_unknown_page_and_replaced_secret_are_not_applied(portal, store_client, psp, monkeypatch):
    _, pid = _store(portal, store_client, "payplus")
    order = _buy(store_client, pid).json()
    stranger = _tx(order, kind="Refund", uid="tx-x", info="someone else", info2="", ref="page-unknown")
    r = _send(store_client, stranger)
    assert r.status_code in (200, 400) and _row(order["checkout_session_id"])["state"] == "OPEN"
    assert r.status_code == 400 or r.json()["applied"] is False
    assert _send(store_client, _tx(order), secret=secrets.token_hex(16)).status_code == 401


def test_diagnostics_name_the_gate_currency_callback_and_missing_policies(portal, store_client, psp):
    sid, _ = _store(portal, store_client, "payplus")
    view = portal.get(f"/portal/stores/{sid}/payment-config", headers=_as()).json()
    codes = {d["code"] for d in view["diagnostics"]}
    assert {"payplus_sandbox_gate_active", "payplus_currency_check", "payplus_callback_url", "sandbox_mode",
            "missing_shipping_policy_url", "missing_return_policy_url"} <= codes
    assert all(d["level"] in ("info", "warning") for d in view["diagnostics"])
    text = json.dumps(view)
    assert PP["secret_key"] not in text and PP["api_key"] not in text
    # Quote-only stores get no payment notes.
    portal.put(f"/portal/stores/{sid}/payment-config", headers=_as(),
               json={"checkout_mode": "QUOTE_ONLY", "provider": None, "sandbox_mode": False})
    assert portal.get(f"/portal/stores/{sid}/payment-config", headers=_as()).json()["diagnostics"] == []


def test_s6a2_a_refund_naming_another_page_is_unread_and_changes_nothing(portal, store_client, psp, monkeypatch):
    _, pid = _store(portal, store_client, "payplus")
    order = _buy(store_client, pid).json()
    cs, total = order["checkout_session_id"], order["total_minor"]
    _send(store_client, _tx(order))
    seen = _counted(monkeypatch)
    r = _send(store_client, _tx(order, kind="Refund", uid="tx-other", minor=total, ref="page-of-another-order"))
    assert r.status_code == 200 and r.json()["applied"] is False
    assert seen == ["unread"]
    assert _row(cs)["state"] == "PAID" and _aftercare(cs).get("refunded_minor", 0) == 0


def test_s6a2_a_refund_without_a_page_reference_is_placed_by_its_order_id(portal, store_client, psp, monkeypatch):
    _, pid = _store(portal, store_client, "payplus")
    order = _buy(store_client, pid).json()
    cs, total = order["checkout_session_id"], order["total_minor"]
    _send(store_client, _tx(order))
    seen = _counted(monkeypatch)
    dashboard = _tx(order, kind="Refund", uid="tx-dash", minor=total, ref="")  # a dashboard refund sends none
    assert _send(store_client, dashboard).json()["applied"] is True
    assert _row(cs)["state"] == "REFUNDED" and "unread" not in seen
