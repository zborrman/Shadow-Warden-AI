"""Task 17B: the buyer's passive opt-in, plan capability and the seller's one-click invite."""
# ruff: noqa: F811, F401
from __future__ import annotations

import json
import re

import pytest

from warden.m2m_store import slack_connect as slack
from warden.m2m_store import slack_optin as optin
from warden.m2m_store.inventory import _db_lock

from .test_ai_feeds import API, fresh
from .test_ai_feeds import client as store_client
from .test_sales_agent import _open_store
from .test_slack_connect import BASE, _as, _connect, _route, _rows, fake, portal, slack_env


def _order(store_client, pid, email="jane.doe@acme-industrial.com", prefer=True, slug="shop-a"):
    r = store_client.post(f"{API}/storefront/{slug}/order-requests", json={
        "items": [{"product_id": pid, "qty": 3}], "currency": "USD", "country": "US",
        "note": "secret bulk note", "prefer_slack_connect": prefer,
        "contact": {"name": "Jane", "email": email, "address_line1": "1 Main St", "city": "Austin"}})
    assert r.status_code == 201, r.text
    return r.json()


def _ready(portal, store_client, fake, *, allow=True):
    sid, pid = _open_store(store_client)
    r = store_client.post(f"{API}/stores/{sid}/shipping-zones", json={
        "name": "US", "countries": ["US"], "currency": "USD", "rate_minor": 500})
    assert r.status_code == 201, r.text
    _connect(portal)
    _route(portal, allow_buyer_slack_connect_opt_in=allow)
    return sid, pid


def _flag(store_client):
    return store_client.get(f"{API}/storefront/shop-a").json()["slack_connect_opt_in_available"]


def _state(order_id):
    with _db_lock, slack._conn() as con:
        return dict(con.execute("SELECT slack_connect_state, buyer_email_domain, buyer_domain_tier"
                                " FROM m2m_order_requests WHERE id=?", (order_id,)).fetchone())


def _approve(portal, order_id, tenant="tenant-a", **body):
    return portal.post(f"{BASE}/order-requests/{order_id}/approve-connect", headers=_as(tenant),
                       json=body or None)


@pytest.mark.parametrize("plan,allow,shown", [("free", True, False), ("std", True, True), ("plus", True, True),
                                             ("std", False, False), ("mystery", True, False)])
def test_the_storefront_flag_needs_a_paid_plan_and_the_store_switch(portal, store_client, fake, plan, allow, shown):
    fake.plan = plan
    _ready(portal, store_client, fake, allow=allow)
    body = store_client.get(f"{API}/storefront/shop-a").json()
    assert body["slack_connect_opt_in_available"] is shown
    assert not {"team_id", "team_name", "workspace", "channel_name"} & set(body)


def test_an_enterprise_restriction_counts_as_paid(portal, store_client, fake):
    fake.errors["team.billing.info"] = "enterprise_is_restricted"
    _ready(portal, store_client, fake)
    assert _flag(store_client) is True


def test_the_public_order_records_only_and_names_only_the_domain(portal, store_client, fake):
    _, pid = _ready(portal, store_client, fake)
    order = _order(store_client, pid)
    assert _state(order["id"]) == {"slack_connect_state": "OPTED_IN_PENDING",
                                   "buyer_email_domain": "acme-industrial.com", "buyer_domain_tier": "corporate"}
    assert not fake.of("conversations.create") and not fake.of("conversations.inviteShared")
    (_, data, _auth), = fake.of("chat.postMessage")
    sent = json.dumps(data)
    assert "Corporate: acme-industrial.com" in sent and f"approve_order={order['id']}" in sent
    assert "jane" not in sent.lower() and "secret bulk note" not in sent and "Austin" not in sent
    freemail = _order(store_client, pid, email="x@gmail.com")
    assert _state(freemail["id"])["buyer_domain_tier"] == "freemail"
    for email, prefer in (("x@mailinator.com", True), ("x@eu.yopmail.com", True), ("x@corp.com", False)):
        other = _order(store_client, pid, email=email, prefer=prefer)
        assert _state(other["id"]) == {"slack_connect_state": "NONE", "buyer_email_domain": None,
                                       "buyer_domain_tier": None}, email


def test_a_bot_cannot_opt_in_on_a_store_that_does_not_offer_it(portal, store_client, fake):
    _, pid = _ready(portal, store_client, fake, allow=False)
    order = _order(store_client, pid)
    assert _state(order["id"])["slack_connect_state"] == "NONE"
    assert not fake.of("chat.postMessage")


def test_approval_sends_once_and_only_for_the_owner(portal, store_client, fake):
    _, pid = _ready(portal, store_client, fake)
    order = _order(store_client, pid)
    assert _approve(portal, order["id"], tenant="tenant-b").status_code == 404
    queue = portal.get(f"{BASE}/pending-approvals", headers=_as()).json()["requests"]
    assert [q["order_request_id"] for q in queue] == [order["id"]]
    assert "jane" not in json.dumps(queue).lower() and queue[0]["item_count"] == 3
    assert portal.get(f"{BASE}/pending-approvals", headers=_as("tenant-b")).json()["requests"] == []
    r = _approve(portal, order["id"])
    assert r.status_code == 200, r.text
    name = r.json()["channel_name"]
    assert len(name) <= 80 and re.fullmatch(r"[a-z0-9-]+", name) and "acme-industrial" in name
    invite, = fake.of("conversations.inviteShared")
    assert invite[1] == {"channel": "C999", "emails": "jane.doe@acme-industrial.com", "external_limited": "true"}
    assert fake.of("conversations.invite")[0][1]["users"] == "U9"
    assert _approve(portal, order["id"]).status_code == 409
    assert len(fake.of("conversations.inviteShared")) == 1
    assert _state(order["id"])["slack_connect_state"] == "INVITE_SENT"
    assert "jane.doe" not in json.dumps(_rows("slack_connect_invites"))


def test_a_refused_invite_latches_the_plan_and_an_upgrade_restores_the_queue(portal, store_client, fake):
    _, pid = _ready(portal, store_client, fake)
    order = _order(store_client, pid)
    fake.errors["conversations.inviteShared"] = "paid_teams_only"
    r = _approve(portal, order["id"])
    assert r.status_code == 409 and r.json()["detail"]["code"] == "paid_teams_only"
    assert _flag(store_client) is False
    assert _state(order["id"])["slack_connect_state"] == "PLAN_RESTRICTED"
    del fake.errors["conversations.inviteShared"]
    r = portal.post(f"{BASE}/refresh-plan", headers=_as())
    assert r.status_code == 200 and r.json()["slack_connect_capable"] is True, r.text
    assert _approve(portal, order["id"]).status_code == 200


def test_a_failed_send_can_be_tried_again_and_dismiss_ends_it(portal, store_client, fake):
    _, pid = _ready(portal, store_client, fake)
    order = _order(store_client, pid)
    fake.errors["conversations.inviteShared"] = "internal_error"
    assert _approve(portal, order["id"]).status_code == 502
    assert _state(order["id"])["slack_connect_state"] == "OPTED_IN_PENDING"
    url = f"{BASE}/order-requests/{order['id']}/dismiss-connect"
    assert portal.post(url, headers=_as("tenant-b")).status_code == 404
    assert portal.post(url, headers=_as()).status_code == 200
    assert _approve(portal, order["id"]).status_code == 409


def test_a_database_from_before_this_task_gets_the_columns(portal, store_client, fake):
    with _db_lock, slack._base_conn() as con:
        con.execute("ALTER TABLE slack_workspaces DROP COLUMN slack_connect_capable")
    _ready(portal, store_client, fake)
    assert _flag(store_client) is True


def test_local_domain_classes_and_channel_names():
    assert optin.classify_buyer_email_domain("A@Acme.IO") == ("corporate", "acme.io")
    assert optin.classify_buyer_email_domain("not-an-email")[0] == "invalid"
    name = optin.build_deal_room_channel_name(store_slug="S" * 60, buyer_domain="b" * 60 + ".com",
                                              order_request_id="o1")
    assert len(name) <= 80 and re.fullmatch(r"[a-z0-9-]+", name)


def test_a_typed_name_cannot_put_two_buyers_in_one_room(portal, store_client, fake):
    _, pid = _ready(portal, store_client, fake)
    first, second = _order(store_client, pid), _order(store_client, pid, email="b@other-co.com")
    taken = _approve(portal, first["id"]).json()["channel_name"]
    fake.errors["conversations.create"] = "name_taken"
    fake.listed = [{"id": "C999", "name": taken, "creator": "U1"}]
    r = _approve(portal, second["id"], channel_name=taken)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "name_taken", r.text
    assert len(fake.of("conversations.inviteShared")) == 1
    assert _state(second["id"])["slack_connect_state"] == "OPTED_IN_PENDING"


def test_sent_invites_never_push_a_waiting_request_out_of_the_queue(portal, store_client, fake):
    _, pid = _ready(portal, store_client, fake)
    waiting = _order(store_client, pid)
    with _db_lock, slack._conn() as con:
        row = dict(con.execute("SELECT * FROM m2m_order_requests WHERE id=?", (waiting["id"],)).fetchone())
        for n in range(60):
            row.update(id=f"sent-{n}", created_at=f"2999-01-01T00:00:{n:02d}", slack_connect_state=optin.SENT,
                       **{k: f"{k}-{n}" for k in ("token_hash",) if k in row})
            con.execute(f"INSERT INTO m2m_order_requests ({','.join(row)}) VALUES"
                        f" ({','.join('?' * len(row))})", list(row.values()))
    queue = optin.pending("tenant-a")
    assert len(queue) == 50 and queue[0]["order_request_id"] == waiting["id"]


def test_an_expired_claim_cannot_overwrite_the_newer_approval(portal, store_client, fake):
    _, pid = _ready(portal, store_client, fake)
    order = _order(store_client, pid)
    stale = optin._claim("tenant-a", order["id"]) - optin.CLAIM_SECONDS - 1
    with _db_lock, slack._conn() as con:
        con.execute("UPDATE m2m_order_requests SET slack_connect_claimed_at=? WHERE id=?",
                    (stale, order["id"]))
    assert _approve(portal, order["id"]).status_code == 200
    optin._finish(order["id"], stale, optin.PENDING)
    assert _state(order["id"])["slack_connect_state"] == "INVITE_SENT"


def test_a_plan_restricted_request_can_be_dismissed(portal, store_client, fake):
    _, pid = _ready(portal, store_client, fake)
    order = _order(store_client, pid)
    fake.errors["conversations.inviteShared"] = "paid_teams_only"
    _approve(portal, order["id"])
    url = f"{BASE}/order-requests/{order['id']}/dismiss-connect"
    assert portal.post(url, headers=_as()).status_code == 200
    assert _state(order["id"])["slack_connect_state"] == "DISMISSED"


def test_a_derived_name_collision_never_reuses_another_buyers_room(portal, store_client, fake, monkeypatch):
    _, pid = _ready(portal, store_client, fake)
    monkeypatch.setattr(optin, "build_deal_room_channel_name", lambda **_: "deal-shop-a-gmail-same")
    first = _order(store_client, pid, email="a@gmail.com")
    second = _order(store_client, pid, email="b@gmail.com")
    assert _approve(portal, first["id"]).status_code == 200
    fake.errors["conversations.create"] = "name_taken"
    fake.listed = [{"id": "C999", "name": "deal-shop-a-gmail-same", "creator": "U1"}]
    r = _approve(portal, second["id"])
    assert r.status_code == 409 and r.json()["detail"]["code"] == "name_taken", r.text
    assert len(fake.of("conversations.inviteShared")) == 1
