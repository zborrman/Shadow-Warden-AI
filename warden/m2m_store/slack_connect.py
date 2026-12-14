"""Slack Connect (Task 17): a seller's own Slack workspace receives store alerts and deal-room invites.

Outbound only, and only to ``https://slack.com/api/<method>`` for a method named in
``_METHODS``. No URL ever comes from a user. A message carries bounded operational
facts (store name, event, counts, amount, a portal link): never a chat transcript,
buyer contact or document. The bot token is AES-256-GCM sealed under a key derived
from ``VAULT_MASTER_KEY`` and bound to the tenant; nothing here returns, exports or
logs it. Notifications are best-effort on a small background pool, so a Slack
outage never reaches a buyer's request.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import BaseModel, ConfigDict, Field, field_validator

from warden.config import settings
from warden.db.ddl_registry import register
from warden.observability import Reason, record_failopen
from warden.secret_keys import InsecureKeyError, _master_secret, resolve_key

from . import store_quota
from . import storefront as sf
from .inventory import _conn as _base_conn
from .inventory import _db_lock

log = logging.getLogger("warden.m2m_store.slack_connect")

_DDL = """
    CREATE TABLE IF NOT EXISTS slack_workspaces (
        tenant_id           TEXT PRIMARY KEY,
        team_id             TEXT NOT NULL,
        team_name           TEXT NOT NULL,
        bot_user_id         TEXT NOT NULL,
        installer_user_id   TEXT NOT NULL,
        encrypted_bot_token TEXT NOT NULL,
        granted_scopes      TEXT NOT NULL,
        status              TEXT NOT NULL CHECK (status IN ('CONNECTED', 'DISCONNECTED_TOKEN_REVOKED')),
        connected_at        TEXT NOT NULL,
        updated_at          TEXT NOT NULL,
        slack_plan_tier     TEXT NOT NULL DEFAULT 'unknown',
        slack_connect_capable INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS slack_oauth_states (
        nonce      TEXT PRIMARY KEY,
        tenant_id  TEXT NOT NULL,
        user_id    TEXT NOT NULL,
        expires_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS slack_channel_routes (
        id                      TEXT PRIMARY KEY,
        tenant_id               TEXT NOT NULL,
        store_id                TEXT NOT NULL DEFAULT '',
        sales_channel_id        TEXT NOT NULL DEFAULT '',
        sales_channel_name      TEXT NOT NULL DEFAULT '',
        ops_alerts_channel_id   TEXT NOT NULL DEFAULT '',
        ops_alerts_channel_name TEXT NOT NULL DEFAULT '',
        notify_quote_requests   INTEGER NOT NULL,
        notify_cart_handoffs    INTEGER NOT NULL,
        notify_conversions      INTEGER NOT NULL,
        notify_site_quarantine  INTEGER NOT NULL,
        notify_doc_stale_180d   INTEGER NOT NULL,
        notify_quota_80pct      INTEGER NOT NULL,
        updated_at              TEXT NOT NULL,
        allow_buyer_slack_connect_opt_in INTEGER NOT NULL DEFAULT 0,
        UNIQUE (tenant_id, store_id)
    );
    CREATE TABLE IF NOT EXISTS slack_connect_invites (
        id                   TEXT PRIMARY KEY,
        tenant_id            TEXT NOT NULL,
        store_id             TEXT NOT NULL,
        team_id              TEXT NOT NULL,
        channel_id           TEXT NOT NULL,
        channel_name         TEXT NOT NULL,
        slack_invite_id      TEXT NOT NULL,
        invitee_email_sha256 TEXT NOT NULL,
        external_limited     INTEGER NOT NULL,
        status               TEXT NOT NULL,
        created_at           TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_slack_invites_tenant ON slack_connect_invites(tenant_id, created_at);
    CREATE TABLE IF NOT EXISTS slack_notices (
        tenant_id TEXT NOT NULL,
        key       TEXT NOT NULL,
        sent_at   TEXT NOT NULL,
        PRIMARY KEY (tenant_id, key)
    );
"""
register("m2m_store", "slack_connect", _DDL)

# Columns added after the tables first shipped (Task 17B). ``ADD COLUMN`` is not
# idempotent, so it cannot sit in the registered DDL: the column list is read first.
_ADDED_COLUMNS: dict[str, tuple[tuple[str, str], ...]] = {
    "slack_workspaces": (("slack_plan_tier", "TEXT NOT NULL DEFAULT 'unknown'"),
                         ("slack_connect_capable", "INTEGER NOT NULL DEFAULT 0")),
    "slack_channel_routes": (("allow_buyer_slack_connect_opt_in", "INTEGER NOT NULL DEFAULT 0"),),
    "m2m_order_requests": (("slack_connect_state", "TEXT NOT NULL DEFAULT 'NONE'"),
                           ("slack_connect_opt_in_at", "TEXT"), ("buyer_email_domain", "TEXT"),
                           ("buyer_domain_tier", "TEXT"), ("deal_channel_id", "TEXT"),
                           ("deal_channel_name", "TEXT"), ("slack_connect_claimed_at", "INTEGER")),
}


@contextmanager
def _conn():
    with _base_conn() as con:
        for table, columns in _ADDED_COLUMNS.items():
            have = {r[1] for r in con.execute(f"PRAGMA table_info({table})").fetchall()}
            if not have:  # the module that owns the table is not loaded
                continue
            for name, decl in columns:
                if name in have:
                    continue
                try:
                    con.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")
                except Exception:  # another worker may have added it between the read and the ALTER
                    if name not in {r[1] for r in con.execute(f"PRAGMA table_info({table})").fetchall()}:
                        raise
        yield con

_TABLES = ("slack_workspaces", "slack_oauth_states", "slack_channel_routes",
           "slack_connect_invites", "slack_notices")
PURGE_SQL = {t: f"DELETE FROM {t} WHERE tenant_id=?" for t in _TABLES}

SCOPES = ("chat:write,channels:read,groups:read,channels:manage,groups:write,"
          "conversations.connect:write,conversations.connect:read,team.billing:read")
AUTHORIZE_URL = "https://slack.com/oauth/v2/authorize"
_API = "https://slack.com/api/"
_METHODS = frozenset({"oauth.v2.access", "auth.revoke", "conversations.list", "conversations.create",
                      "conversations.invite", "conversations.inviteShared", "chat.postMessage",
                      "team.billing.info"})
_REVOKED = frozenset({"token_revoked", "account_inactive", "invalid_auth"})
# Slack's answers that mean this workspace cannot send a Slack Connect invite.
PAID_ERRORS = frozenset({"paid_teams_only", "restricted_action", "not_paid"})
_PAID_TIERS = ("std", "plus", "enterprise")
STATE_TTL = 600
CHANNEL_CACHE_TTL = 30.0
CHANNEL_PAGES = 5  # 200 per page
CHANNEL_ID_PATTERN = r"^$|^[CG][A-Z0-9]{2,30}$"

# event -> (route toggle, route channel column)
EVENTS: dict[str, tuple[str, str]] = {
    "quote_request": ("notify_quote_requests", "sales_channel_id"),
    "cart_handoff": ("notify_cart_handoffs", "sales_channel_id"),
    "conversion": ("notify_conversions", "sales_channel_id"),
    "site_quarantine": ("notify_site_quarantine", "ops_alerts_channel_id"),
    "doc_stale": ("notify_doc_stale_180d", "ops_alerts_channel_id"),
    "quota": ("notify_quota_80pct", "ops_alerts_channel_id"),
    "connect_optin": ("notify_quote_requests", "sales_channel_id"),
    "paid_order": ("notify_quote_requests", "sales_channel_id"),
    # Task 20: held, failed or unroutable shipments go with the other store exceptions.
    "fulfillment_exception": ("notify_site_quarantine", "ops_alerts_channel_id"),
}
_TITLES = {
    "quote_request": "New quote request", "cart_handoff": "Signed cart handoff",
    "conversion": "Conversion confirmed", "site_quarantine": "Connected site quarantined",
    "doc_stale": "Supplier invoice older than 180 days", "quota": "Plan limit nearly reached",
    "connect_optin": "Buyer asked for a Slack Connect channel",
    "paid_order": "Paid native order",
    "fulfillment_exception": "Shipment needs attention",
}
_PATHS = {
    "fulfillment_exception": "/store/manage/", "paid_order": "/store/manage/", "quote_request": "/store/manage/", "cart_handoff": "/store/manage/", "conversion": "/store/manage/",
    "site_quarantine": "/store/manage/", "doc_stale": "/store/manage/", "quota": "/settings/",
    "productivity": "/store/manage/",  # until the productivity screen exists (Task 21B)
}


class SlackError(Exception):
    """Slack refused or could not be reached; ``code`` is Slack's own error name."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class SlackNotConnectedError(Exception):
    pass


class SlackUnavailableError(Exception):
    """The server is not set up for Slack (app credentials or vault key). HTTP 503."""


class OAuthStateError(ValueError):
    pass


class SlackOAuthExchange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(..., min_length=1, max_length=512)
    state: str = Field(..., min_length=1, max_length=1024)


class SlackChannelRoutingUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    store_id: str | None = Field(default=None, max_length=64)
    sales_channel_id: str = Field(default="", pattern=CHANNEL_ID_PATTERN)
    sales_channel_name: str = Field(default="", max_length=80)
    ops_alerts_channel_id: str = Field(default="", pattern=CHANNEL_ID_PATTERN)
    ops_alerts_channel_name: str = Field(default="", max_length=80)
    notify_quote_requests: bool = True
    notify_cart_handoffs: bool = True
    notify_conversions: bool = True
    notify_site_quarantine: bool = True
    notify_doc_stale_180d: bool = True
    notify_quota_80pct: bool = True
    allow_buyer_slack_connect_opt_in: bool = False


class SlackTestMessageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    channel_id: str = Field(..., pattern=r"^[CG][A-Z0-9]{2,30}$")


class SlackConnectDealRoomInviteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    store_id: str = Field(..., min_length=1, max_length=64)
    partner_email: str = Field(..., min_length=5, max_length=254, pattern=r"^[^@\s,]+@[^@\s,]+\.[^@\s,]+$")
    channel_topic_slug: str = Field(..., pattern=r"^[a-z0-9][a-z0-9-]{1,40}$")
    external_limited: bool = True
    partner_opt_in_confirmed: bool

    @field_validator("partner_opt_in_confirmed")
    @classmethod
    def _require_consent(cls, v: bool) -> bool:
        if not v:
            raise ValueError("Recipient opt-in consent is required before sending a Slack Connect invite")
        return v


# ── Keys ──────────────────────────────────────────────────────────────────────

def _aead_key() -> bytes:
    master = (_master_secret() or "").encode()
    if len(master) < 16:
        raise SlackUnavailableError("the server's vault key is not configured")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"shadow-warden-slack-vault-v1",
                info=b"slack-credentials-aes256gcm").derive(master)


def encrypt_slack_secret(plaintext: str, *, tenant_id: str) -> str:
    nonce = os.urandom(12)
    ct = AESGCM(_aead_key()).encrypt(nonce, plaintext.encode(), f"tenant:{tenant_id}".encode())
    return "v1:" + base64.urlsafe_b64encode(nonce + ct).decode("ascii")


def decrypt_slack_secret(ciphertext: str, *, tenant_id: str) -> str:
    if not ciphertext.startswith("v1:"):
        raise ValueError("Unsupported ciphertext version")
    raw = base64.urlsafe_b64decode(ciphertext[3:].encode("ascii"))
    if len(raw) < 29:
        raise ValueError("Truncated ciphertext")
    return AESGCM(_aead_key()).decrypt(raw[:12], raw[12:], f"tenant:{tenant_id}".encode()).decode()


def _state_key() -> bytes:
    try:
        return resolve_key("SLACK_OAUTH_STATE_KEY", purpose="slack_oauth_state")
    except InsecureKeyError as exc:
        raise SlackUnavailableError("the server's signing key is not configured") from exc


def create_oauth_state(*, tenant_id: str, user_id: str, nonce: str, exp_ts: int, hmac_key: bytes) -> str:
    payload = f"{tenant_id}:{user_id}:{nonce}:{exp_ts}"
    sig = hmac.new(hmac_key, f"slack_oauth_v1:{payload}".encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{payload}:{sig}".encode()).decode("ascii")


def verify_oauth_state(state_token: str, *, expected_tenant_id: str, expected_user_id: str,
                       now_ts: int, hmac_key: bytes) -> str:
    try:
        decoded = base64.urlsafe_b64decode(state_token.encode("ascii")).decode()
        tenant_id, user_id, nonce, exp_str, sig = decoded.split(":", 4)
        exp_ts = int(exp_str)
        given = sig.encode("ascii")
    except Exception as exc:
        raise OAuthStateError("Malformed OAuth state") from exc
    payload = f"{tenant_id}:{user_id}:{nonce}:{exp_ts}"
    expected = hmac.new(hmac_key, f"slack_oauth_v1:{payload}".encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(given, expected.encode("ascii")):
        raise OAuthStateError("Invalid OAuth state signature")
    if tenant_id != expected_tenant_id or user_id != expected_user_id:
        raise OAuthStateError("OAuth state belongs to another account")
    if now_ts > exp_ts:
        raise OAuthStateError("OAuth state expired")
    return nonce


# ── Slack Web API ─────────────────────────────────────────────────────────────

def _post(method: str, data: dict[str, str], headers: dict[str, str]) -> httpx.Response:
    with httpx.Client(follow_redirects=False, timeout=5.0) as client:
        return client.post(_API + method, data=data, headers=headers)


def _call(method: str, data: dict[str, str], token: str = "") -> dict[str, Any]:
    if method not in _METHODS:
        raise ValueError(f"unknown Slack method: {method}")
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    try:
        res = _post(method, data, headers)
        if res.status_code == 429:
            raise SlackError("ratelimited")
        body = res.json() if res.status_code == 200 else None
    except SlackError:
        raise
    except Exception:  # the response may carry the token: never chain or log its text
        raise SlackError("unreachable") from None
    if not isinstance(body, dict):
        raise SlackError("unreachable")
    if not body.get("ok"):
        code = str(body.get("error") or "unknown_error")
        raise SlackError(code if code.replace("_", "").isalnum() and len(code) <= 64 else "unknown_error")
    return body


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _workspace(tenant_id: str) -> Any:
    with _db_lock, _conn() as con:
        return con.execute("SELECT * FROM slack_workspaces WHERE tenant_id=?", (tenant_id,)).fetchone()


def _token(tenant_id: str) -> str:
    row = _workspace(tenant_id)
    if row is None or row["status"] != "CONNECTED":
        raise SlackNotConnectedError("connect a Slack workspace first")
    try:
        return decrypt_slack_secret(row["encrypted_bot_token"], tenant_id=tenant_id)
    except SlackUnavailableError:
        raise
    except Exception as exc:  # the vault key changed, or the row was moved between tenants
        raise SlackNotConnectedError("the stored Slack token cannot be read; reconnect") from exc


def _api(tenant_id: str, method: str, data: dict[str, str]) -> dict[str, Any]:
    """One authenticated call; a revoked token marks the workspace disconnected."""
    row = _workspace(tenant_id)
    sealed = row["encrypted_bot_token"] if row is not None else ""
    try:
        return _call(method, data, _token(tenant_id))
    except SlackError as exc:
        if exc.code in _REVOKED:
            with _db_lock, _conn() as con:  # only the credential Slack refused, not a newer one
                con.execute("UPDATE slack_workspaces SET status='DISCONNECTED_TOKEN_REVOKED', updated_at=?"
                            " WHERE tenant_id=? AND encrypted_bot_token=?", (_now(), tenant_id, sealed))
        raise


# ── Plan capability ──────────────────────────────────────────────────────────

def resolve_slack_connect_capability(*, has_enterprise_org: bool, billing_plan: str = "",
                                     billing_error: str = "", has_connect_write_scope: bool) -> tuple[str, bool]:
    """(plan tier, can send Slack Connect invites). Anything unrecognised is "no"."""
    if not has_connect_write_scope:
        return ("unknown", False)
    if has_enterprise_org:
        return ("enterprise", True)
    if billing_plan == "free" or billing_plan in _PAID_TIERS:
        return (billing_plan, billing_plan in _PAID_TIERS)
    if billing_error == "enterprise_is_restricted":
        return ("enterprise", True)
    return ("unknown", False)


def _detect_capability(token: str, *, enterprise: bool, scopes: str) -> tuple[str, bool, str]:
    """(tier, capable, Slack's error name or "")."""
    plan = error = ""
    if not enterprise:
        try:
            plan = str(_call("team.billing.info", {}, token).get("plan") or "")
        except SlackError as exc:
            error = exc.code
    tier, capable = resolve_slack_connect_capability(
        has_enterprise_org=enterprise, billing_plan=plan, billing_error=error,
        has_connect_write_scope="conversations.connect:write" in scopes.split(","))
    return tier, capable, error


def refresh_plan(tenant_id: str) -> dict[str, Any]:
    """Ask Slack again; an upgrade puts plan-restricted requests back in the queue."""
    token = _token(tenant_id)
    row = _workspace(tenant_id)
    tier, capable, error = _detect_capability(
        token, enterprise=row["slack_plan_tier"] == "enterprise", scopes=row["granted_scopes"])
    if error in _REVOKED or error in ("unreachable", "ratelimited"):
        raise SlackError(error)  # not an answer about the plan: keep what we know
    with _db_lock, _conn() as con:
        con.execute("UPDATE slack_workspaces SET slack_plan_tier=?, slack_connect_capable=?, updated_at=?"
                    " WHERE tenant_id=?", (tier, int(capable), _now(), tenant_id))
        if capable and con.execute("PRAGMA table_info(m2m_order_requests)").fetchall():
            con.execute("UPDATE m2m_order_requests SET slack_connect_state='OPTED_IN_PENDING'"
                        " WHERE seller_tenant_id=? AND slack_connect_state='PLAN_RESTRICTED'", (tenant_id,))
    if error == "missing_scope":
        raise SlackError(error)
    return {"slack_plan_tier": tier, "slack_connect_capable": capable}


def _latch_incapable(tenant_id: str) -> None:
    with _db_lock, _conn() as con:
        con.execute("UPDATE slack_workspaces SET slack_connect_capable=0, updated_at=? WHERE tenant_id=?",
                    (_now(), tenant_id))


# ── Connect and disconnect ────────────────────────────────────────────────────

def oauth_configured() -> bool:
    return bool(settings.slack_client_id and settings.slack_client_secret)


def redirect_uri() -> str:
    """One value for both OAuth steps, built here and never taken from the client."""
    return settings.portal_url.rstrip("/") + "/integrations/slack/callback/"


def _require_configured() -> None:
    if not oauth_configured():
        raise SlackUnavailableError(
            "Slack is not set up on this server: the operator must set SLACK_CLIENT_ID and SLACK_CLIENT_SECRET")
    _aead_key()


def oauth_start(tenant_id: str, user_id: str) -> str:
    _require_configured()
    nonce, now = secrets.token_hex(16), int(time.time())
    state = create_oauth_state(tenant_id=tenant_id, user_id=user_id, nonce=nonce,
                               exp_ts=now + STATE_TTL, hmac_key=_state_key())
    with _db_lock, _conn() as con:
        con.execute("DELETE FROM slack_oauth_states WHERE expires_at<?", (now,))
        con.execute("INSERT INTO slack_oauth_states(nonce, tenant_id, user_id, expires_at) VALUES(?,?,?,?)",
                    (nonce, tenant_id, user_id, now + STATE_TTL))
    return AUTHORIZE_URL + "?" + urlencode({
        "client_id": settings.slack_client_id, "scope": SCOPES,
        "redirect_uri": redirect_uri(), "state": state})


def oauth_exchange(tenant_id: str, user_id: str, body: SlackOAuthExchange) -> str:
    """Spend the state once, exchange the code, store the sealed token. Returns the team name."""
    _require_configured()
    now = int(time.time())
    nonce = verify_oauth_state(body.state, expected_tenant_id=tenant_id, expected_user_id=user_id,
                               now_ts=now, hmac_key=_state_key())
    with _db_lock, _conn() as con:
        spent = con.execute(
            "DELETE FROM slack_oauth_states WHERE nonce=? AND tenant_id=? AND user_id=? AND expires_at>=?",
            (nonce, tenant_id, user_id, now)).rowcount
    if spent != 1:
        raise OAuthStateError("This sign-in was already used or has expired. Start again.")
    res = _call("oauth.v2.access", {
        "client_id": settings.slack_client_id, "client_secret": settings.slack_client_secret,
        "code": body.code, "redirect_uri": redirect_uri()})
    token, team = res.get("access_token"), res.get("team")
    if not isinstance(token, str) or not token or not isinstance(team, dict):
        raise SlackError("invalid_response")
    team_name = str(team.get("name") or "")[:120]
    installer = str((res.get("authed_user") or {}).get("id") or "")[:40]
    sealed = encrypt_slack_secret(token, tenant_id=tenant_id)
    scopes = str(res.get("scope") or "")[:600]
    tier, capable, _ = _detect_capability(token, enterprise=bool(res.get("enterprise")), scopes=scopes)
    with _db_lock, _conn() as con:
        old = con.execute("SELECT team_id FROM slack_workspaces WHERE tenant_id=?", (tenant_id,)).fetchone()
        if old is not None and old["team_id"] != str(team.get("id") or ""):
            # Channel ids belong to a workspace: routes to another one would only fail.
            con.execute("DELETE FROM slack_channel_routes WHERE tenant_id=?", (tenant_id,))
        con.execute(
            "INSERT OR REPLACE INTO slack_workspaces(tenant_id, team_id, team_name, bot_user_id,"
            " installer_user_id, encrypted_bot_token, granted_scopes, status, connected_at, updated_at,"
            " slack_plan_tier, slack_connect_capable) VALUES(?,?,?,?,?,?,?,'CONNECTED',?,?,?,?)",
            (tenant_id, str(team.get("id") or ""), team_name, str(res.get("bot_user_id") or ""), installer,
             sealed, scopes, _now(), _now(), tier, int(capable)))
    _channel_cache.pop(tenant_id, None)
    return team_name


def disconnect(tenant_id: str) -> bool:
    """Revoke at Slack when we can, then delete the token and routes whatever Slack said."""
    if _workspace(tenant_id) is None:
        return False
    try:
        _call("auth.revoke", {}, _token(tenant_id))
    except Exception as exc:
        record_failopen("slack_revoke", Reason.BACKEND_ERROR, RuntimeError(type(exc).__name__))
    with _db_lock, _conn() as con:
        for table in ("slack_workspaces", "slack_oauth_states", "slack_channel_routes", "slack_notices"):
            con.execute(f"DELETE FROM {table} WHERE tenant_id=?", (tenant_id,))
    _channel_cache.pop(tenant_id, None)
    return True


# ── Status, channels, routing ─────────────────────────────────────────────────

def _route_view(row: Any) -> dict[str, Any]:
    d = dict(row)
    d.pop("id", None)
    d.pop("tenant_id", None)
    d.pop("updated_at", None)  # the form sends this view back, and the update refuses extra fields
    d["store_id"] = d["store_id"] or None
    for name, value in d.items():
        if name.startswith(("notify_", "allow_")):
            d[name] = bool(value)
    return d


def _routes(tenant_id: str) -> list[dict[str, Any]]:
    with _db_lock, _conn() as con:
        rows = con.execute("SELECT * FROM slack_channel_routes WHERE tenant_id=? ORDER BY store_id",
                           (tenant_id,)).fetchall()
    return [_route_view(r) for r in rows]


def _invites(tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
    """Newest first; a limit of -1 is every row (SQLite), for the export."""
    with _db_lock, _conn() as con:
        rows = con.execute(
            "SELECT store_id, channel_name, external_limited, status, created_at FROM slack_connect_invites"
            " WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?", (tenant_id, limit)).fetchall()
    return [dict(r) | {"external_limited": bool(r["external_limited"])} for r in rows]


def status(tenant_id: str) -> dict[str, Any]:
    row = _workspace(tenant_id)
    workspace = None if row is None else {
        "team_id": row["team_id"], "team_name": row["team_name"], "status": row["status"],
        "granted_scopes": [s for s in row["granted_scopes"].split(",") if s],
        "connected_at": row["connected_at"], "slack_plan_tier": row["slack_plan_tier"],
        "slack_connect_capable": bool(row["slack_connect_capable"])}
    return {"oauth_configured_on_server": oauth_configured(), "workspace": workspace,
            "routes": _routes(tenant_id), "invites": _invites(tenant_id)}


_channel_cache: dict[str, tuple[str, float, list[dict[str, Any]]]] = {}


def _conversations(tenant_id: str, types: str) -> list[dict[str, Any]]:
    """Every live channel of these types, up to ``CHANNEL_PAGES`` pages."""
    found: list[dict[str, Any]] = []
    cursor = ""
    for _ in range(CHANNEL_PAGES):
        data = {"types": types, "exclude_archived": "true", "limit": "200"}
        res = _api(tenant_id, "conversations.list", data | ({"cursor": cursor} if cursor else {}))
        found += [c for c in res.get("channels") or [] if isinstance(c, dict)]
        cursor = str((res.get("response_metadata") or {}).get("next_cursor") or "")
        if not cursor:
            break
    return found


def list_channels(tenant_id: str) -> list[dict[str, Any]]:
    row = _workspace(tenant_id)
    # A reconnect in any worker changes the version, so no worker serves the old workspace's list.
    version = row["connected_at"] if row is not None else ""
    hit = _channel_cache.get(tenant_id)
    if hit and hit[0] == version and time.monotonic() - hit[1] < CHANNEL_CACHE_TTL:
        return hit[2]
    channels = [{"id": str(c.get("id", "")), "name": str(c.get("name", ""))[:80],
                 "is_private": bool(c.get("is_private")), "is_member": bool(c.get("is_member"))}
                for c in _conversations(tenant_id, "public_channel,private_channel")]
    if len(_channel_cache) >= 1024:
        _channel_cache.clear()
    _channel_cache[tenant_id] = (version, time.monotonic(), channels)
    return channels


def save_routing(tenant_id: str, body: SlackChannelRoutingUpdate) -> dict[str, Any]:
    row = _workspace(tenant_id)
    if row is None:
        raise SlackNotConnectedError("connect a Slack workspace first")
    store_id = body.store_id or ""
    if store_id:
        sf.get_store(store_id, tenant_id)  # another seller's store is not found
    values = body.model_dump(exclude={"store_id"})
    with _db_lock, _conn() as con:
        con.execute("DELETE FROM slack_channel_routes WHERE tenant_id=? AND store_id=?", (tenant_id, store_id))
        con.execute(
            "INSERT INTO slack_channel_routes(id, tenant_id, store_id, sales_channel_id, sales_channel_name,"
            " ops_alerts_channel_id, ops_alerts_channel_name, notify_quote_requests, notify_cart_handoffs,"
            " notify_conversions, notify_site_quarantine, notify_doc_stale_180d, notify_quota_80pct,"
            " allow_buyer_slack_connect_opt_in, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (uuid.uuid4().hex, tenant_id, store_id, *values.values(), _now()))
        saved = con.execute("SELECT * FROM slack_channel_routes WHERE tenant_id=? AND store_id=?",
                            (tenant_id, store_id)).fetchone()
    return _route_view(saved)


def _effective_route(tenant_id: str, store_id: str) -> dict[str, Any] | None:
    """The store's own route when it has one, otherwise the organization default."""
    by = {r["store_id"] or "": r for r in _routes(tenant_id)}
    return by.get(store_id) or by.get("")


# ── Messages ──────────────────────────────────────────────────────────────────

def _escape(text: str) -> str:
    """Slack's mrkdwn control characters, so a store named ``<!channel>`` pings nobody."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _plain(text: str) -> dict[str, str]:
    return {"type": "plain_text", "text": text[:150]}


def build_blocks(event: str, facts: dict[str, str], title: str, path: str = "") -> list[dict[str, Any]]:
    link = settings.portal_url.rstrip("/") + (path or _PATHS.get(event, "/integrations/slack/"))
    blocks: list[dict[str, Any]] = [{"type": "header", "text": _plain(title)}]
    if facts:
        blocks.append({"type": "section",
                       "fields": [_plain(f"{k}: {v}") for k, v in list(facts.items())[:10]]})
    blocks.append({"type": "actions", "elements": [
        {"type": "button", "text": _plain("Open in Shadow Warden"), "url": link}]})
    return blocks


def _send(tenant_id: str, channel_id: str, event: str, facts: dict[str, str], title: str,
          path: str = "") -> None:
    _api(tenant_id, "chat.postMessage", {
        "channel": channel_id, "text": _escape(title), "unfurl_links": "false",
        "blocks": json.dumps(build_blocks(event, facts, title, path))})


def send_test(tenant_id: str, channel_id: str) -> None:
    _send(tenant_id, channel_id, "test", {}, "Shadow Warden test message")


def send_digest(tenant_id: str, store_id: str, facts: dict[str, str]) -> None:
    """Task 21: the seller's own click. Counts and amounts, the store name and a link."""
    _token(tenant_id)  # a clear "not connected" before anything else
    route = _effective_route(tenant_id, store_id) or {}
    channel = route.get("ops_alerts_channel_id") or route.get("sales_channel_id")
    if not channel:
        raise SlackNotConnectedError("choose a Slack channel for this store first")
    name = sf.get_store(store_id, tenant_id)["name"]
    _send(tenant_id, channel, "productivity", {"Store": name} | facts, "Shop productivity summary")


# ── Best-effort dispatch ──────────────────────────────────────────────────────

_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="slack-notify")
_SLOTS = threading.BoundedSemaphore(100)
_last_error_log = 0.0


def _submit(job: Any) -> None:
    if not _SLOTS.acquire(blocking=False):
        record_failopen("slack_notify", Reason.BACKEND_ERROR, RuntimeError("queue_full"))
        return

    def run() -> None:
        try:
            job()
        finally:
            _SLOTS.release()

    try:
        _POOL.submit(run)
    except Exception:
        _SLOTS.release()
        raise


def _fail(exc: Exception) -> None:
    global _last_error_log
    code = exc.code if isinstance(exc, SlackError) else type(exc).__name__
    record_failopen("slack_notify", Reason.BACKEND_ERROR, RuntimeError(code))
    if time.monotonic() - _last_error_log >= 60.0:
        _last_error_log = time.monotonic()
        log.warning("slack notification failed: %s", code)


def _claim(tenant_id: str, key: str) -> bool:
    """True the first time this notice is seen: quota and document alerts fire once."""
    with _db_lock, _conn() as con:
        return con.execute("INSERT OR IGNORE INTO slack_notices(tenant_id, key, sent_at) VALUES(?,?,?)",
                           (tenant_id, key, _now())).rowcount == 1


def _deliver(tenant_id: str, store_id: str, event: str, facts: dict[str, str], once_key: str,
             path: str = "") -> None:
    try:
        row = _workspace(tenant_id)
        if row is None or row["status"] != "CONNECTED":
            return
        toggle, column = EVENTS[event]
        route = _effective_route(tenant_id, store_id)
        if not route or not route[toggle] or not route[column]:
            return
        # Claimed before the quota: a notice already sent must not use up the allowance.
        if once_key and not _claim(tenant_id, once_key):
            return
        try:
            # A buyer's checkout plan is anonymous: cap what a stranger can push into a seller's channel.
            store_quota.enforce(f"slack-{event}", tenant_id, store_id or "-", ((60, 10), (3600, 120)))
            if store_id:
                facts = {"Store": sf.get_store(store_id, tenant_id)["name"]} | facts
            _send(tenant_id, route[column], event, facts, _TITLES[event], path)
        except Exception as exc:
            if once_key:  # not delivered: let the next look try again
                with _db_lock, _conn() as con:
                    con.execute("DELETE FROM slack_notices WHERE tenant_id=? AND key=?", (tenant_id, once_key))
            if not isinstance(exc, store_quota.StoreQuotaError):
                raise
    except Exception as exc:
        _fail(exc)


def notify(tenant_id: str, store_id: str, event: str, facts: dict[str, str] | None = None,
           *, once_key: str = "", path: str = "") -> None:
    """Queue one notification. Never raises; call it only after the caller's own write committed."""
    try:
        _submit(lambda: _deliver(tenant_id, store_id, event, dict(facts or {}), once_key, path))
    except Exception as exc:
        _fail(exc)


# ── Deal rooms ────────────────────────────────────────────────────────────────

def _create_room(tenant_id: str, name: str, bot_user_id: str, reuse: bool) -> str:
    try:
        res = _api(tenant_id, "conversations.create", {"name": name, "is_private": "true"})
    except SlackError as exc:
        if exc.code != "name_taken" or not reuse:
            raise
        # An earlier create whose answer was lost: reuse the room only if our bot made it.
        for c in _conversations(tenant_id, "private_channel"):
            if c.get("name") == name and c.get("creator") == bot_user_id and c.get("id"):
                return str(c["id"])
        raise
    channel_id = str((res.get("channel") or {}).get("id") or "")
    if not channel_id:
        raise SlackError("invalid_response")
    return channel_id

def connect_deal_room(tenant_id: str, req: SlackConnectDealRoomInviteRequest) -> dict[str, Any]:
    """One seller click: create the private channel once, then invite one consenting partner."""
    store = sf.get_store(req.store_id, tenant_id)
    short = hashlib.sha256(f"{req.store_id}:{req.channel_topic_slug}".encode()).hexdigest()[:6]
    slug = str(store.get("slug") or "store")[:30]
    name = f"deal-{slug}-{req.channel_topic_slug[:30]}-{short}"[:80]
    create_deal_room(tenant_id, req.store_id, name, req.partner_email, req.external_limited)
    return {"channel_name": name, "status": "sent", "external_limited": req.external_limited}


def create_deal_room(tenant_id: str, store_id: str, name: str, partner_email: str,
                     external_limited: bool, *, reuse: bool = True, same_invitee: bool = False) -> str:
    """Create the private room, add the seller, invite the partner. Returns the channel id.

    ``reuse`` lets an existing room of that name be used again. It must be False for a name a
    person typed: that could be another buyer's room. ``same_invitee`` also refuses reuse when
    the room was ever opened for another address (two derived names can collide).
    """
    ws = _workspace(tenant_id)
    if ws is None or ws["status"] != "CONNECTED":
        raise SlackNotConnectedError("connect a Slack workspace first")
    if not ws["installer_user_id"]:
        raise SlackNotConnectedError("reconnect Slack so you can be added to the deal room")
    digest = hashlib.sha256(partner_email.strip().lower().encode()).hexdigest()
    with _db_lock, _conn() as con:  # every record of this name in the workspace, whoever wrote it
        rooms = con.execute("SELECT tenant_id, store_id, channel_id, invitee_email_sha256"
                            " FROM slack_connect_invites WHERE team_id=? AND channel_name=?",
                            (ws["team_id"], name)).fetchall()
    if same_invitee and any(r["invitee_email_sha256"] != digest for r in rooms):
        reuse = False
    known = next((r for r in rooms if (r["tenant_id"], r["store_id"]) == (tenant_id, store_id)), None)
    channel_id = (known["channel_id"] if known and reuse
                  else _create_room(tenant_id, name, ws["bot_user_id"], reuse))
    # The bot is the room's only member until the seller is added.
    try:
        _api(tenant_id, "conversations.invite", {"channel": channel_id, "users": ws["installer_user_id"]})
    except SlackError as exc:
        if exc.code != "already_in_channel":
            raise
    invite_id, state, error = "", "sent", None
    try:
        res = _api(tenant_id, "conversations.inviteShared", {
            "channel": channel_id, "emails": partner_email,
            "external_limited": "true" if external_limited else "false"})
        invite_id = str(res.get("invite_id") or "")
    except SlackError as exc:
        state, error = "failed", exc
        if exc.code in PAID_ERRORS:  # hides the storefront checkbox until the plan is checked again
            _latch_incapable(tenant_id)
    with _db_lock, _conn() as con:  # recorded even on failure, so a retry reuses the channel
        con.execute(
            "INSERT INTO slack_connect_invites(id, tenant_id, store_id, team_id, channel_id, channel_name,"
            " slack_invite_id, invitee_email_sha256, external_limited, status, created_at)"
            " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (uuid.uuid4().hex, tenant_id, store_id, ws["team_id"], channel_id, name, invite_id, digest,
             1 if external_limited else 0, state, _now()))
    if error:
        raise error
    return channel_id


# ── Closure ───────────────────────────────────────────────────────────────────

def export_tenant(tenant_id: str) -> dict[str, Any]:
    """Workspace metadata and routing. Never the token, sealed or not."""
    s = status(tenant_id)
    return {"slack": {"workspace": s["workspace"], "routes": s["routes"],
                      "invites": _invites(tenant_id, -1)}}
