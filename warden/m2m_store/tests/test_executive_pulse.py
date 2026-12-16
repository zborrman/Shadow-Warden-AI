"""Executive Agent stage 1: the daily pulse is read-only, owner-only and tenant-scoped."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from warden.m2m_store import slack_connect, slack_optin
from warden.m2m_store.inventory import _conn, _db_lock

from . import test_ai_feeds as feeds
from . import test_slack_connect as slack
from .test_ai_feeds import _product, _store
from .test_shop_productivity import _paid, _request
from .test_slack_connect import _as

# Borrowed fixtures: assigning them here registers them with pytest.
fresh, store_client = feeds.fresh, feeds.client
portal, fake, slack_env = slack.portal, slack.fake, slack.slack_env

URL = "/portal/executive/pulse"


def _shipment(store_id, state, tenant="tenant-a"):
    now = datetime.now(UTC).isoformat()
    with _db_lock, _conn() as con:
        con.execute(
            "INSERT INTO fulfillment_shipments(id, store_id, tenant_id, checkout_session_id, idempotency_uuid,"
            " state, items_json, created_at, updated_at) VALUES(?,?,?,?,?,?,'[]',?,?)",
            (uuid.uuid4().hex, store_id, tenant, uuid.uuid4().hex, uuid.uuid4().hex, state, now, now))


def test_pulse_counts_what_needs_attention_and_sends_nothing(store_client, portal, monkeypatch):
    sid = _store(store_client)
    pid = _product(store_client, sid, name="Exterior paint")
    _paid(sid, pid)
    _request(sid, pid, "PENDING_MERCHANT", 1)
    for state in ("ON_HOLD", "ON_HOLD", "EXCEPTION", "SHIPPED"):
        _shipment(sid, state)
    _shipment(sid, "EXCEPTION", tenant="tenant-b")
    old = (datetime.now(UTC) - timedelta(days=200)).date().isoformat()
    with _db_lock, _conn() as con:
        con.execute(
            "INSERT INTO m2m_store_private_documents(id, store_id, tenant_id, category, document_label,"
            " issuer_name, file_sha256, issued_at, created_at) VALUES(?,?,?,'SUPPLIER_INVOICE','Inv','Acme',?,?,?)",
            (uuid.uuid4().hex, sid, "tenant-a", "a" * 64, old, old))
    sent: list = []
    monkeypatch.setattr(slack_connect, "notify", lambda *a, **kw: sent.append(a))

    r = portal.get(URL, headers=_as())
    assert r.status_code == 200, r.text
    body = r.json()
    counts = {a["kind"]: a["count"] for a in body["attention"]}
    assert counts["shipments_on_hold"] == 2 and counts["shipments_exception"] == 1
    assert counts["orders_waiting"] == 1 and counts["documents_older_180d"] == 1
    assert body["attention"][0]["severity"] == "critical"
    assert body["money"]["USD"]["revenue_minor"] == 2000
    assert not sent
    assert "sealed" not in r.text  # the order request's contact blob


def test_pulse_is_for_the_owner_of_the_store_only(store_client, portal):
    sid = _store(store_client)
    assert portal.get(URL).status_code == 401
    assert portal.get(URL, headers=_as(role="member")).status_code == 403
    assert portal.get(f"{URL}?store_id={sid}", headers=_as("tenant-b")).status_code == 404
    other = portal.get(URL, headers=_as("tenant-b")).json()
    assert other["stores"] == [] and not [a for a in other["attention"] if a["kind"] != "quota"]
    assert portal.get(f"{URL}?window_days=45", headers=_as()).status_code == 422


def test_pending_invites_are_counted_past_the_queue_cap(store_client, portal):
    sid = _store(store_client)
    pid = _product(store_client, sid)
    for _ in range(51):
        _request(sid, pid, "PENDING_MERCHANT", 1)
    with _db_lock, slack_connect._conn() as con:
        con.execute("UPDATE m2m_order_requests SET slack_connect_state=?", (slack_optin.PENDING,))
    body = portal.get(URL, headers=_as()).json()
    assert {a["kind"]: a["count"] for a in body["attention"]}["slack_invites_pending"] == 51


def _kinds(body):
    return {a["kind"]: a["count"] for a in body["attention"]}


def test_a_store_with_few_orders_gets_the_setup_checklist(store_client, portal):
    sid = _store(store_client)
    body = portal.get(URL, headers=_as()).json()
    assert body["launch"] == {"store_ids": [sid], "order_floor": 5, "window_days": 30, "ready_score": 70}
    kinds = _kinds(body)
    for kind in ("no_active_product", "no_shipping_zone", "no_return_policy", "no_shipping_policy",
                 "no_hosted_checkout"):
        assert kind in kinds, kind
    assert "products_without_gtin" not in kinds

    _product(store_client, sid, name="Exterior paint")
    kinds = _kinds(portal.get(URL, headers=_as()).json())
    assert "no_active_product" not in kinds and kinds["products_without_gtin"] == 1


def test_the_checklist_stops_at_the_order_floor(store_client, portal):
    sid = _store(store_client)
    pid = _product(store_client, sid)
    for _ in range(4):
        _paid(sid, pid)
    assert portal.get(URL, headers=_as()).json()["launch"]["store_ids"] == [sid]
    _paid(sid, pid)
    body = portal.get(URL, headers=_as()).json()
    assert body["launch"]["store_ids"] == [] and "no_shipping_zone" not in _kinds(body)
