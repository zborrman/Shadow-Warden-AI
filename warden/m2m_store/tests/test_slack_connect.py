"""Task 17: Slack connection, routing, best-effort alerts and Slack Connect deal rooms.

Slack itself is faked at the one function that sends HTTP. Tokens are built at runtime.
"""
# ruff: noqa: F811, F401
from __future__ import annotations

import json
import secrets
from urllib.parse import parse_qs, urlparse

import httpx
import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient

import warden.portal_router as pr
from warden.config import settings
from warden.db.connection import get_db
from warden.m2m_store import api as store_api
from warden.m2m_store import closure
from warden.m2m_store import connected_sites as cs
from warden.m2m_store import slack_connect as slack
from warden.m2m_store.inventory import _conn, _db_lock

from .test_ai_feeds import API, _enable, _product, _site, _store, fresh
from .test_ai_feeds import client as store_client
from .test_sales_agent import KEY, _ext_item, _open_store, _plan
from .test_widget_attribution import _confirm, _hex_site
from .test_widget_attribution import _token as _handoff_token

BASE = "/portal/integrations/slack"


def _token() -> str:
    return "xox" + "b-" + secrets.token_hex(12)


class FakeSlack:
    def __init__(self):
        self.calls: list[tuple[str, dict, str]] = []
        self.errors: dict[str, str] = {}
        self.raises: Exception | None = None
        self.token = _token()
        self.plan = "std"
        self.listed: list[dict] = [{"id": "C123", "name": "sales", "is_member": True}]

    def post(self, method, data, headers):
        self.calls.append((method, data, headers.get("Authorization", "")))
        if self.raises:
            raise self.raises
        if method in self.errors:
            return httpx.Response(200, json={"ok": False, "error": self.errors[method]})
        body = {
            "oauth.v2.access": {"access_token": self.token, "bot_user_id": "U1", "scope": "chat:write,conversations.connect:write",
                                "authed_user": {"id": "U9"},
                                "team": {"id": "T1", "name": "Acme"}},
            "conversations.list": {"channels": self.listed},
            "conversations.create": {"channel": {"id": "C999"}},
            "conversations.inviteShared": {"invite_id": "I1"},
            "team.billing.info": {"plan": self.plan},
        }.get(method, {})
        return httpx.Response(200, json={"ok": True} | body)

    def of(self, method):
        return [c for c in self.calls if c[0] == method]


@pytest.fixture(autouse=True)
def slack_env(monkeypatch):
    from warden.limiter import limiter
    from warden.m2m_store import plans

    monkeypatch.setenv("VAULT_MASTER_KEY", Fernet.generate_key().decode())
    monkeypatch.setattr(plans, "DEFAULT_PLAN", "store_business")
    monkeypatch.setattr(limiter, "enabled", False)
    monkeypatch.setattr(settings, "slack_client_id", "client-1")
    monkeypatch.setattr(settings, "slack_client_secret", secrets.token_hex(16))
    monkeypatch.setattr(slack, "_submit", lambda job: job())  # deliver inline
    slack._channel_cache.clear()


@pytest.fixture
def fake(monkeypatch):
    f = FakeSlack()
    monkeypatch.setattr(slack, "_post", f.post)
    return f


@pytest.fixture
def portal():
    app = FastAPI()
    app.include_router(pr.router, prefix="/portal")
    app.dependency_overrides[get_db] = lambda: None
    return TestClient(app)


def _as(tenant="tenant-a", role="owner", user="u1"):
    return {"Authorization": f"Bearer {pr._issue_access_token(user, tenant, role, '')}"}


def _connect(portal, tenant="tenant-a"):
    url = portal.post(f"{BASE}/oauth/start", headers=_as(tenant)).json()["authorize_url"]
    state = parse_qs(urlparse(url).query)["state"][0]
    r = portal.post(f"{BASE}/oauth/exchange", headers=_as(tenant), json={"code": "c", "state": state})
    assert r.status_code == 200, r.text
    return state


def _route(portal, tenant="tenant-a", **over):
    body = {"sales_channel_id": "C123", "sales_channel_name": "sales",
            "ops_alerts_channel_id": "C456", "ops_alerts_channel_name": "ops"} | over
    r = portal.put(f"{BASE}/routing", headers=_as(tenant), json=body)
    assert r.status_code == 200, r.text


def _rows(table):
    with _db_lock, _conn() as con:
        return [dict(r) for r in con.execute(f"SELECT * FROM {table}").fetchall()]


ROUTES = (("get", "/status"), ("post", "/oauth/start"), ("post", "/oauth/exchange"), ("delete", "/disconnect"),
          ("get", "/channels"), ("put", "/routing"), ("post", "/test-message"), ("post", "/connect-deal-room"),
          ("post", "/refresh-plan"), ("get", "/pending-approvals"),
          ("post", "/order-requests/o1/approve-connect"), ("post", "/order-requests/o1/dismiss-connect"))


def test_every_route_needs_a_portal_session_and_changes_need_an_owner_or_admin(portal, fake, monkeypatch):
    monkeypatch.setattr(settings, "slack_client_id", "")
    for method, path in ROUTES:
        assert portal.request(method.upper(), BASE + path).status_code == 401, path
    for method, path in ROUTES[1:]:
        body = {"oauth/exchange": {"code": "c", "state": "s"}, "routing": {},
                "test-message": {"channel_id": "C123"},
                "connect-deal-room": {"store_id": "s", "partner_email": "a@b.co",
                                      "channel_topic_slug": "deal", "partner_opt_in_confirmed": True}
                }.get(path.lstrip("/"))
        r = portal.request(method.upper(), BASE + path, headers=_as(role="member"), json=body)
        assert r.status_code == 403, (path, r.text)
    assert fake.calls == []


def test_start_says_503_until_the_operator_sets_the_app_up(portal, fake, monkeypatch):
    monkeypatch.setattr(settings, "slack_client_id", "")
    r = portal.post(f"{BASE}/oauth/start", headers=_as())
    assert r.status_code == 503 and "SLACK_CLIENT_ID" in r.json()["detail"]
    assert portal.get(f"{BASE}/status", headers=_as()).json()["oauth_configured_on_server"] is False


def test_the_authorize_url_and_the_exchange_use_one_fixed_redirect(portal, fake):
    url = urlparse(portal.post(f"{BASE}/oauth/start", headers=_as()).json()["authorize_url"])
    assert (url.netloc, url.path) == ("slack.com", "/oauth/v2/authorize")
    sent = parse_qs(url.query)
    assert sent["redirect_uri"][0].endswith("/integrations/slack/callback/")
    r = portal.post(f"{BASE}/oauth/exchange", headers=_as(), json={"code": "c", "state": sent["state"][0]})
    assert r.status_code == 200 and r.json()["team_name"] == "Acme"
    assert fake.of("oauth.v2.access")[0][1]["redirect_uri"] == sent["redirect_uri"][0]


def test_a_state_works_once_for_the_account_that_asked_for_it(portal, fake, monkeypatch):
    state = _connect(portal)
    body = {"code": "c", "state": state}
    assert portal.post(f"{BASE}/oauth/exchange", headers=_as(), json=body).status_code == 400
    url = portal.post(f"{BASE}/oauth/start", headers=_as()).json()["authorize_url"]
    fresh_state = {"code": "c", "state": parse_qs(urlparse(url).query)["state"][0]}
    for headers in (_as("tenant-b"), _as(user="u2")):
        assert portal.post(f"{BASE}/oauth/exchange", headers=headers, json=fresh_state).status_code == 400
    real = slack.time.time
    monkeypatch.setattr(slack.time, "time", lambda: real() + slack.STATE_TTL + 1)
    assert portal.post(f"{BASE}/oauth/exchange", headers=_as(), json=fresh_state).status_code == 400
    assert len(fake.of("oauth.v2.access")) == 1


def test_the_token_is_sealed_to_its_tenant_and_never_leaves(portal, fake):
    _connect(portal)
    sealed = _rows("slack_workspaces")[0]["encrypted_bot_token"]
    assert fake.token not in sealed
    assert slack.decrypt_slack_secret(sealed, tenant_id="tenant-a") == fake.token
    with pytest.raises(Exception):  # noqa: B017 - InvalidTag
        slack.decrypt_slack_secret(sealed, tenant_id="tenant-b")
    shown = portal.get(f"{BASE}/status", headers=_as()).text
    exported = json.dumps(closure.export_tenant("tenant-a"), default=str)
    for text in (shown, exported):
        assert fake.token not in text and sealed not in text and "encrypted_bot_token" not in text
    assert "Acme" in exported


def test_purge_and_disconnect_leave_no_slack_rows(portal, fake):
    _connect(portal)
    _route(portal)
    closure.purge_tenant("tenant-a")
    assert not _rows("slack_workspaces") and not _rows("slack_channel_routes")
    _connect(portal)
    _route(portal)
    assert portal.delete(f"{BASE}/disconnect", headers=_as()).status_code == 200
    assert fake.of("auth.revoke")
    assert not _rows("slack_workspaces") and not _rows("slack_channel_routes")


def test_routing_refuses_another_sellers_store_and_a_non_channel(portal, store_client, fake):
    _connect(portal)
    theirs = _store(store_client, slug="shop-b", tenant="tenant-b")
    r = portal.put(f"{BASE}/routing", headers=_as(), json={"store_id": theirs})
    assert r.status_code == 404
    bad = portal.put(f"{BASE}/routing", headers=_as(), json={"sales_channel_id": "https://x.test"})
    assert bad.status_code == 422


def test_a_quote_plan_posts_bounded_facts_and_only_when_switched_on(portal, store_client, fake):
    sid, pid = _open_store(store_client)
    _connect(portal)
    _route(portal)
    r = _plan(store_client, [{"product_id": pid, "quantity": 2}])
    assert r.status_code == 200, r.text
    (_, data, auth), = fake.of("chat.postMessage")
    assert data["channel"] == "C123" and auth == f"Bearer {fake.token}"
    blocks = json.loads(data["blocks"])
    assert [b["type"] for b in blocks] == ["header", "section", "actions"]
    assert all(f["type"] == "plain_text" for f in blocks[1]["fields"])
    assert {f["text"].split(":")[0] for f in blocks[1]["fields"]} == {"Store", "Products", "Subtotal"}
    _route(portal, store_id=sid, notify_quote_requests=False)  # the store's own route wins
    _plan(store_client, [{"product_id": pid, "quantity": 1}])
    assert len(fake.of("chat.postMessage")) == 1


@pytest.mark.parametrize("fault", ["timeout", "server_error", "token_revoked"])
def test_a_slack_fault_never_reaches_the_buyer(portal, store_client, fake, fault, monkeypatch):
    _, pid = _open_store(store_client)
    _connect(portal)
    _route(portal)
    if fault == "timeout":
        fake.raises = httpx.ConnectTimeout("slow")
    elif fault == "token_revoked":
        fake.errors["chat.postMessage"] = "token_revoked"
    else:
        monkeypatch.setattr(slack, "_post", lambda *a: httpx.Response(500, text="boom"))
    assert _plan(store_client, [{"product_id": pid, "quantity": 1}]).status_code == 200
    state = portal.get(f"{BASE}/status", headers=_as()).json()["workspace"]["status"]
    assert state == ("DISCONNECTED_TOKEN_REVOKED" if fault == "token_revoked" else "CONNECTED")


def test_one_strangers_plans_cannot_flood_the_channel(portal, store_client, fake):
    _, pid = _open_store(store_client)
    _connect(portal)
    _route(portal)
    for _ in range(15):
        _plan(store_client, [{"product_id": pid, "quantity": 1}])
    assert len(fake.of("chat.postMessage")) == 10


def test_quarantine_alerts_the_ops_channel_once_per_transition(portal, store_client, fake, monkeypatch):
    sid = _store(store_client)
    _connect(portal)
    _route(portal)
    with _db_lock, cs._conn() as con:
        con.execute(
            "INSERT INTO m2m_connected_sites(id, tenant_id, store_id, domain, connector_type, feed_url,"
            " verification_method, verification_token, handoff_mode, sync_interval_minutes, status,"
            " items_eligible, verified_at, created_at) VALUES('s1','tenant-a',?,'shop.example.com',"
            "'MERCHANT_XML','https://shop.example.com/f.xml','WELL_KNOWN_FILE','t','PRODUCT_LINK',60,"
            "'ACTIVE',1,'2026-12-01','2026-12-01')", (sid,))

    def refuse(*_a, **_k):
        raise cs.QuarantineError("off_domain_link")

    monkeypatch.setattr(cs, "fetch_conditional", lambda *a, **k: cs.FetchResult(200, b""))
    monkeypatch.setattr(cs, "parse_feed", refuse)
    for _ in range(2):
        cs.sync_site("s1", sid, "tenant-a")
    (_, data, _auth), = fake.of("chat.postMessage")
    assert data["channel"] == "C456" and "off_domain_link" not in data["blocks"]


def test_an_attribution_confirmation_and_a_once_only_alert(portal, store_client, fake):
    sid = _store(store_client)
    _connect(portal)
    _route(portal)
    for _ in range(2):
        slack.notify("tenant-a", "", "quota", {"Meter": "x"}, once_key="quota:x:warning_80:2026-12")
    assert len(fake.of("chat.postMessage")) == 1
    slack.notify("tenant-a", sid, "conversion", {"Amount reported by the client's page": "10.00 USD"})
    assert fake.of("chat.postMessage")[-1][1]["channel"] == "C123"


def test_a_store_name_cannot_mention_anyone():
    assert slack._escape("<!channel> & co") == "&lt;!channel&gt; &amp; co"
    blocks = slack.build_blocks("quota", {"Store": "<!channel>"}, "t")
    assert blocks[1]["fields"][0]["type"] == "plain_text"


def _invite(portal, sid, **over):
    body = {"store_id": sid, "partner_email": "buyer@partner.example", "channel_topic_slug": "spring-order",
            "partner_opt_in_confirmed": True} | over
    return portal.post(f"{BASE}/connect-deal-room", headers=_as(), json=body)


def test_a_deal_room_needs_consent_and_keeps_only_a_hash(portal, store_client, fake):
    sid = _store(store_client)
    _connect(portal)
    assert _invite(portal, sid, partner_opt_in_confirmed=False).status_code == 422
    assert _invite(portal, sid, partner_email="a@b.co,c@d.co").status_code == 422
    assert not fake.of("conversations.create")
    r = _invite(portal, sid)
    assert r.status_code == 201, r.text
    assert fake.of("conversations.create")[0][1]["is_private"] == "true"
    invite = fake.of("conversations.inviteShared")[0][1]
    assert invite == {"channel": "C999", "emails": "buyer@partner.example", "external_limited": "true"}
    stored = json.dumps(_rows("slack_connect_invites"))
    assert "buyer@partner.example" not in stored and len(_rows("slack_connect_invites")[0]["invitee_email_sha256"]) == 64


@pytest.mark.parametrize("code,shown", [("not_paid", "paid_teams_only"), ("restricted_action", "restricted_action"),
                                        ("missing_scope", "missing_scope")])
def test_slack_refusals_become_clear_409s_and_a_retry_reuses_the_channel(portal, store_client, fake, code, shown):
    sid = _store(store_client)
    _connect(portal)
    fake.errors["conversations.inviteShared"] = code
    for _ in range(2):
        r = _invite(portal, sid)
        assert r.status_code == 409 and r.json()["detail"]["code"] == shown
    assert len(fake.of("conversations.create")) == 1
    assert {i["status"] for i in _rows("slack_connect_invites")} == {"failed"}


def test_a_signed_handoff_and_its_confirmation_each_post_once(portal, store_client, fake, monkeypatch):
    monkeypatch.setenv("M2M_STORE_HANDOFF_KEY", KEY.decode())
    sid = _store(store_client)
    _enable(store_client, sid)
    site = _hex_site(sid, "a")
    _ext_item(site, sid, ext="1")
    _connect(portal)
    _route(portal)
    r = _plan(store_client, [{"product_id": f"{site}:1", "quantity": 1}])
    assert r.status_code == 200 and r.json()["action_type"] == "CLIENT_CART_HANDOFF", r.text
    token = _handoff_token(sid)
    for _ in range(2):  # a replay is not a second conversion
        assert _confirm(store_client, token).status_code == 200
    titles = [json.loads(c[1]["blocks"])[0]["text"]["text"] for c in fake.of("chat.postMessage")]
    assert titles == ["Signed cart handoff", "Conversion confirmed"]
    assert all("sw_handoff" not in c[1]["blocks"] for c in fake.of("chat.postMessage"))


def test_a_slack_timeout_on_a_portal_route_is_a_clean_502(portal, fake):
    _connect(portal)
    fake.raises = httpx.ConnectTimeout("slow")
    r = portal.post(f"{BASE}/test-message", headers=_as(), json={"channel_id": "C123"})
    assert r.status_code == 502 and r.json()["detail"]["code"] == "slack_error", r.text


def test_an_undelivered_once_only_alert_is_tried_again(portal, fake):
    _connect(portal)
    _route(portal)
    fake.raises = httpx.ConnectTimeout("slow")
    slack.notify("tenant-a", "", "quota", once_key="quota:x")
    fake.raises = None
    for _ in range(2):
        slack.notify("tenant-a", "", "quota", once_key="quota:x")
    assert len(fake.of("chat.postMessage")) == 2  # the failed attempt and the one delivery


def test_the_seller_is_in_the_room_and_another_workspace_gets_its_own(portal, store_client, fake):
    sid = _store(store_client)
    _connect(portal)
    assert _invite(portal, sid).status_code == 201
    assert fake.of("conversations.invite")[0][1] == {"channel": "C999", "users": "U9"}
    fake.errors["conversations.invite"] = "already_in_channel"
    assert _invite(portal, sid).status_code == 201
    assert len(fake.of("conversations.create")) == 1
    with _db_lock, _conn() as con:
        con.execute("UPDATE slack_workspaces SET team_id='T2'")
    assert _invite(portal, sid).status_code == 201
    assert len(fake.of("conversations.create")) == 2


@pytest.mark.parametrize("creator,expected", [("U1", 201), ("U-someone", 409)])
def test_a_lost_create_answer_is_recovered_only_for_our_own_room(portal, store_client, fake, creator, expected):
    sid = _store(store_client)
    _connect(portal)
    assert _invite(portal, sid).status_code == 201
    name = fake.of("conversations.create")[0][1]["name"]
    with _db_lock, _conn() as con:
        con.execute("DELETE FROM slack_connect_invites")
    fake.errors["conversations.create"] = "name_taken"
    fake.listed = [{"id": "C999", "name": name, "creator": creator}]
    assert _invite(portal, sid).status_code == expected


def test_sent_notices_do_not_use_up_the_allowance(portal, fake):
    _connect(portal)
    _route(portal)
    for _ in range(2):
        for n in range(9):
            slack.notify("tenant-a", "", "doc_stale", once_key=f"doc:{n}")
    slack.notify("tenant-a", "", "doc_stale", once_key="doc:tenth")  # the repeats cost nothing
    slack.notify("tenant-a", "", "doc_stale", once_key="doc:new")  # over the minute's ten: not sent
    assert len(fake.of("chat.postMessage")) == 10
    assert "doc:new" not in {r["key"] for r in _rows("slack_notices")}  # so it is tried again later


def test_a_saved_route_can_be_sent_straight_back(portal, fake):
    _connect(portal)
    _route(portal)
    saved, = portal.get(f"{BASE}/status", headers=_as()).json()["routes"]
    r = portal.put(f"{BASE}/routing", headers=_as(), json=saved | {"notify_conversions": False})
    assert r.status_code == 200, r.text
    stored, = portal.get(f"{BASE}/status", headers=_as()).json()["routes"]
    assert stored["notify_conversions"] is False
