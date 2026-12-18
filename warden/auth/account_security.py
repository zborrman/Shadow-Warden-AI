"""
warden/auth/account_security.py
───────────────────────────────
Portal account security that the users table does not hold (Task 16A):
2FA recovery codes, sign-in sessions, a security activity log and the
preferences that follow an account across devices.

Accounts live in Postgres (``warden_core.portal_users``); these four things live
in their own SQLite file, which the nightly backup picks up by its name.

What is never stored: a recovery code (only an HMAC of it), a raw User-Agent,
a full client address (cut to /24 or /48), a password, a token, or any
business content.

Sessions and recovery codes are security decisions and fail closed. The
activity log is a record and fails open, with a counter.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, get_args
from zoneinfo import ZoneInfo

from pydantic import BaseModel, ConfigDict, Field, field_validator

from warden.config import data_path, settings
from warden.db.connect import open_db
from warden.db.ddl_registry import register
from warden.observability import Reason, record_failopen
from warden.secret_keys import resolve_key

_DB_KEY = "portal_security"

register(_DB_KEY, "auth.account_security", """
CREATE TABLE IF NOT EXISTS portal_sessions (
    session_id     TEXT PRIMARY KEY,
    user_id        TEXT NOT NULL,
    tenant_id      TEXT NOT NULL,
    device_label   TEXT NOT NULL,
    masked_ip      TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    last_active_at TEXT NOT NULL,
    revoked_at     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS portal_sessions_user_idx ON portal_sessions(user_id, revoked_at);
CREATE TABLE IF NOT EXISTS portal_recovery_codes (
    user_id    TEXT NOT NULL,
    digest     TEXT NOT NULL,
    created_at TEXT NOT NULL,
    used_at    TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (user_id, digest)
);
CREATE TABLE IF NOT EXISTS portal_security_audit (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    tenant_id    TEXT NOT NULL,
    user_id      TEXT NOT NULL,
    event_type   TEXT NOT NULL,
    device_label TEXT NOT NULL,
    masked_ip    TEXT NOT NULL,
    created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS portal_security_audit_idx ON portal_security_audit(tenant_id, user_id, id);
CREATE TABLE IF NOT EXISTS portal_preferences (
    user_id                TEXT PRIMARY KEY,
    tenant_id              TEXT NOT NULL,
    ui_language            TEXT NOT NULL,
    theme                  TEXT NOT NULL,
    timezone               TEXT NOT NULL,
    use_24h_clock          INTEGER NOT NULL,
    notify_site_quarantine INTEGER NOT NULL,
    notify_doc_stale_180d  INTEGER NOT NULL,
    notify_quota_80pct     INTEGER NOT NULL,
    updated_at             TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS portal_security_state (
    user_id             TEXT PRIMARY KEY,
    password_changed_at TEXT NOT NULL DEFAULT '',
    legacy_revoked_at   TEXT NOT NULL DEFAULT ''
);
""")


@contextmanager
def _conn() -> Iterator[sqlite3.Connection]:
    with open_db(_DB_KEY, data_path("warden_portal_security.db", "PORTAL_SECURITY_DB_PATH")) as con:
        _add_key_prefix_column(con)
        yield con


def _add_key_prefix_column(con: sqlite3.Connection) -> None:
    """ALTER is not idempotent, so it cannot sit in the registered DDL."""
    def present() -> bool:
        return any(r[1] == "key_prefix" for r in con.execute("PRAGMA table_info(portal_security_audit)"))

    if present():
        return
    try:
        con.execute("ALTER TABLE portal_security_audit ADD COLUMN key_prefix TEXT NOT NULL DEFAULT ''")
    except sqlite3.OperationalError:
        if not present():  # anything but another worker having added it first
            raise


def _now() -> str:
    return datetime.now(UTC).isoformat()


# ── Client description (minimal by construction) ──────────────────────────────

def mask_ip(raw: str) -> str:
    """IPv4 to /24, IPv6 to /48. Anything unreadable is stored as nothing."""
    try:
        addr = ipaddress.ip_address((raw or "").strip())
    except ValueError:
        return ""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    prefix = 24 if addr.version == 4 else 48
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))


# Order matters: Edge and Opera also say "Chrome", Chrome also says "Safari",
# and Android also says "Linux".
_BROWSERS = (("Edg", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"), ("FxiOS", "Firefox"),
             ("CriOS", "Chrome"), ("Chrome/", "Chrome"), ("Safari/", "Safari"))
_SYSTEMS = (("iPhone", "iOS"), ("iPad", "iPadOS"), ("Android", "Android"), ("Windows", "Windows"),
            ("Mac OS X", "macOS"), ("CrOS", "ChromeOS"), ("Linux", "Linux"))


def device_label(user_agent: str) -> str:
    """One of a fixed set of labels; no part of the header itself is kept."""
    ua = (user_agent or "")[:512]
    browser = next((name for mark, name in _BROWSERS if mark in ua), "")
    system = next((name for mark, name in _SYSTEMS if mark in ua), "")
    if browser and system:
        return f"{browser} on {system}"
    return browser or system or "Unknown device"


class Client(BaseModel):
    """Where a request came from, already reduced to what may be stored."""

    device_label: str = "Unknown device"
    masked_ip: str = ""


# ── Recovery codes ────────────────────────────────────────────────────────────

RECOVERY_CODE_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"  # RFC 4648 Base32: no 0, 1, 8, 9
RECOVERY_CODE_COUNT = 8
_CODE_CLEAN_RE = re.compile(r"[\s-]+")


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    if not 1 <= count <= 16:
        raise ValueError("Recovery code count must be between 1 and 16")
    codes: list[str] = []
    while len(codes) < count:
        raw = "".join(secrets.choice(RECOVERY_CODE_ALPHABET) for _ in range(10))
        code = f"{raw[:5]}-{raw[5:]}"
        if code not in codes:
            codes.append(code)
    return codes


def normalize_recovery_code(raw_code: str) -> str:
    cleaned = _CODE_CLEAN_RE.sub("", raw_code.strip()).upper()
    if len(cleaned) != 10 or any(ch not in RECOVERY_CODE_ALPHABET for ch in cleaned):
        raise ValueError("Invalid recovery code format")
    return cleaned


def _recovery_key() -> bytes:
    """Raises InsecureKeyError in production without a key (the API answers 503)."""
    return resolve_key("PORTAL_RECOVERY_CODE_KEY", purpose="portal_recovery_code")


def hash_recovery_code(user_id: str, raw_code: str, key: bytes) -> str:
    """Bound to the user, so a digest copied to another account matches nothing."""
    msg = f"recovery_v1:{user_id}:{normalize_recovery_code(raw_code)}".encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


def replace_recovery_codes(user_id: str) -> list[str]:
    """A fresh set; every earlier code stops working. The plaintext is returned once."""
    key = _recovery_key()
    codes = generate_recovery_codes()
    now = _now()
    with _conn() as con:
        con.execute("DELETE FROM portal_recovery_codes WHERE user_id=?", (user_id,))
        con.executemany(
            "INSERT INTO portal_recovery_codes (user_id, digest, created_at) VALUES (?,?,?)",
            [(user_id, hash_recovery_code(user_id, c, key), now) for c in codes],
        )
    return codes


def consume_recovery_code(user_id: str, raw_code: str) -> bool:
    """True exactly once per code."""
    try:
        candidate = hash_recovery_code(user_id, raw_code, _recovery_key())
    except ValueError:
        return False
    with _conn() as con:
        rows = con.execute(
            "SELECT digest FROM portal_recovery_codes WHERE user_id=? AND used_at=''", (user_id,),
        ).fetchall()
        match = ""
        for row in rows:  # every row is compared, so timing does not name the one that matched
            if hmac.compare_digest(row["digest"], candidate):
                match = row["digest"]
        if not match:
            return False
        # The condition on used_at is what makes two simultaneous uses yield one success.
        return con.execute(
            "UPDATE portal_recovery_codes SET used_at=? WHERE user_id=? AND digest=? AND used_at=''",
            (_now(), user_id, match),
        ).rowcount == 1


def recovery_codes_remaining(user_id: str) -> int:
    with _conn() as con:
        return con.execute(
            "SELECT COUNT(*) FROM portal_recovery_codes WHERE user_id=? AND used_at=''", (user_id,),
        ).fetchone()[0]


def delete_recovery_codes(user_id: str) -> None:
    with _conn() as con:
        con.execute("DELETE FROM portal_recovery_codes WHERE user_id=?", (user_id,))


# ── Sessions ──────────────────────────────────────────────────────────────────

def _alive_since() -> str:
    """A session idle longer than a refresh token lives can no longer be resumed."""
    return (datetime.now(UTC) - timedelta(days=settings.portal_refresh_token_ttl)).isoformat()


def create_session(user_id: str, tenant_id: str, client: Client) -> str:
    sid = "ses_" + secrets.token_hex(16)
    now = _now()
    with _conn() as con:
        con.execute("DELETE FROM portal_sessions WHERE user_id=? AND last_active_at<?",
                    (user_id, _alive_since()))
        con.execute(
            "INSERT INTO portal_sessions (session_id, user_id, tenant_id, device_label, masked_ip,"
            " created_at, last_active_at) VALUES (?,?,?,?,?,?,?)",
            (sid, user_id, tenant_id, client.device_label, client.masked_ip, now, now),
        )
    return sid


def adopt_legacy_session(user_id: str, tenant_id: str, jti: str, client: Client) -> str | None:
    """
    A refresh cookie from before sessions were recorded gets a row, so nobody is
    signed out by the upgrade. The id comes from the cookie's own ``jti``:
    replaying that cookie lands on the same row, so revoking it sticks. Once the
    user has signed other devices out, no old cookie is accepted at all.
    """
    sid = "ses_legacy_" + hashlib.sha256(f"{user_id}:{jti}".encode()).hexdigest()[:32]
    now = _now()
    with _conn() as con:
        state = con.execute(
            "SELECT legacy_revoked_at FROM portal_security_state WHERE user_id=?", (user_id,)).fetchone()
        if state and state["legacy_revoked_at"]:
            return None
        con.execute(
            "INSERT OR IGNORE INTO portal_sessions (session_id, user_id, tenant_id, device_label,"
            " masked_ip, created_at, last_active_at) SELECT ?,?,?,?,?,?,? WHERE NOT EXISTS"
            " (SELECT 1 FROM portal_security_state WHERE user_id=? AND legacy_revoked_at<>'')",
            (sid, user_id, tenant_id, client.device_label, client.masked_ip, now, now, user_id),
        )
    return sid if session_active(sid, user_id) else None


def session_active(session_id: str, user_id: str) -> bool:
    with _conn() as con:
        return con.execute(
            "SELECT 1 FROM portal_sessions WHERE session_id=? AND user_id=? AND revoked_at=''",
            (session_id, user_id),
        ).fetchone() is not None


def touch_session(session_id: str, user_id: str, client: Client) -> bool:
    """Mark a refresh. False when the session is gone or revoked."""
    with _conn() as con:
        return con.execute(
            "UPDATE portal_sessions SET last_active_at=?, device_label=?, masked_ip=?"
            " WHERE session_id=? AND user_id=? AND revoked_at=''",
            (_now(), client.device_label, client.masked_ip, session_id, user_id),
        ).rowcount == 1


def list_sessions(user_id: str, current: str) -> list[dict[str, Any]]:
    with _conn() as con:
        rows = con.execute(
            "SELECT session_id, device_label, masked_ip, created_at, last_active_at FROM portal_sessions"
            " WHERE user_id=? AND revoked_at='' AND last_active_at>=? ORDER BY last_active_at DESC",
            (user_id, _alive_since()),
        ).fetchall()
    return [dict(r) | {"is_current": r["session_id"] == current} for r in rows]


def revoke_session(user_id: str, session_id: str) -> bool:
    with _conn() as con:
        return con.execute(
            "UPDATE portal_sessions SET revoked_at=? WHERE session_id=? AND user_id=? AND revoked_at=''",
            (_now(), session_id, user_id),
        ).rowcount == 1


def revoke_other_sessions(user_id: str, keep: str = "") -> int:
    """Revoke every session but ``keep`` (none kept when empty), old cookies included."""
    now = _now()
    with _conn() as con:
        con.execute(
            "INSERT INTO portal_security_state (user_id, legacy_revoked_at) VALUES (?,?)"
            " ON CONFLICT(user_id) DO UPDATE SET legacy_revoked_at=excluded.legacy_revoked_at",
            (user_id, now),
        )
        return con.execute(
            "UPDATE portal_sessions SET revoked_at=? WHERE user_id=? AND session_id<>? AND revoked_at=''",
            (now, user_id, keep),
        ).rowcount


def session_tenant(session_id: str, user_id: str) -> str:
    with _conn() as con:
        row = con.execute("SELECT tenant_id FROM portal_sessions WHERE session_id=? AND user_id=?",
                          (session_id, user_id)).fetchone()
    return row["tenant_id"] if row else ""


def mark_password_changed(user_id: str) -> None:
    with _conn() as con:
        con.execute(
            "INSERT INTO portal_security_state (user_id, password_changed_at) VALUES (?,?)"
            " ON CONFLICT(user_id) DO UPDATE SET password_changed_at=excluded.password_changed_at",
            (user_id, _now()),
        )


def password_changed_at(user_id: str) -> str | None:
    """None when the password has not changed since this was first recorded."""
    with _conn() as con:
        row = con.execute(
            "SELECT password_changed_at FROM portal_security_state WHERE user_id=?", (user_id,)).fetchone()
    return (row["password_changed_at"] or None) if row else None


# ── Activity log ──────────────────────────────────────────────────────────────

SecurityEvent = Literal[
    "auth.login_success", "auth.login_failed", "auth.logout", "auth.password_changed",
    "auth.2fa_enabled", "auth.2fa_disabled", "auth.recovery_codes_regenerated",
    "auth.recovery_code_used", "auth.session_revoked", "auth.other_sessions_revoked",
    "account.export_downloaded",
    "apikey.created", "apikey.rolled", "apikey.revoked",
    "slack.workspace_connected", "slack.workspace_disconnected", "slack.deal_room_approved",
    "store.payment_config_updated", "store.payment_config_removed",
    "store.sales_agent_config_updated",
]
_EVENTS = frozenset(get_args(SecurityEvent))
AUDIT_KEEP = 200
# Anyone who knows an address can make failed sign-ins, so they get their own
# smaller allowance and cannot push the real history out.
AUDIT_KEEP_FAILED = 50


def record_event(
    tenant_id: str, user_id: str, event: SecurityEvent, client: Client, key_prefix: str = ""
) -> None:
    if event not in _EVENTS:
        raise ValueError(f"unknown security event: {event}")
    try:
        with _conn() as con:
            con.execute(
                "INSERT INTO portal_security_audit (tenant_id, user_id, event_type, device_label,"
                " masked_ip, created_at, key_prefix) VALUES (?,?,?,?,?,?,?)",
                (tenant_id, user_id, event, client.device_label, client.masked_ip, _now(), key_prefix),
            )
            con.execute(
                "DELETE FROM portal_security_audit WHERE tenant_id=? AND event_type='auth.login_failed'"
                " AND id NOT IN (SELECT id FROM portal_security_audit WHERE tenant_id=?"
                " AND event_type='auth.login_failed' ORDER BY id DESC LIMIT ?)",
                (tenant_id, tenant_id, AUDIT_KEEP_FAILED),
            )
            con.execute(
                "DELETE FROM portal_security_audit WHERE tenant_id=? AND event_type<>'auth.login_failed'"
                " AND id NOT IN (SELECT id FROM portal_security_audit WHERE tenant_id=?"
                " AND event_type<>'auth.login_failed' ORDER BY id DESC LIMIT ?)",
                (tenant_id, tenant_id, AUDIT_KEEP - AUDIT_KEEP_FAILED),
            )
    except Exception as exc:  # the action itself must not fail because its record did
        record_failopen("portal_audit", Reason.BACKEND_ERROR, exc)


def list_events(tenant_id: str, user_id: str, limit: int = 25) -> list[dict[str, Any]]:
    with _conn() as con:
        rows = con.execute(
            "SELECT event_type, device_label, masked_ip, created_at, key_prefix"
            " FROM portal_security_audit"
            " WHERE tenant_id=? AND user_id=? ORDER BY id DESC LIMIT ?",
            (tenant_id, user_id, limit),
        ).fetchall()
    return [dict(r) for r in rows]


# ── Preferences ───────────────────────────────────────────────────────────────

# Mirrors UI_LANGS in portal/src/lib/ui-i18n.ts (pinned by a test).
UiLanguage = Literal["en", "fr", "de", "es", "it", "pt", "pl", "ru", "zh", "ja", "ar"]


class Preferences(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    ui_language: UiLanguage = "en"
    theme: Literal["light", "dark", "system"] = "light"
    timezone: str = Field(default="", max_length=64)  # "" means the browser's own zone
    use_24h_clock: bool = True
    notify_site_quarantine: bool = True
    notify_doc_stale_180d: bool = True
    notify_quota_80pct: bool = True

    @field_validator("timezone")
    @classmethod
    def _iana(cls, value: str) -> str:
        if value:
            try:
                ZoneInfo(value)
            except Exception as exc:  # unknown name, path-like input, directory name
                raise ValueError("Unknown time zone") from exc
        return value


def get_preferences(user_id: str) -> tuple[Preferences, bool]:
    """The saved preferences, and whether any were ever saved."""
    with _conn() as con:
        row = con.execute("SELECT * FROM portal_preferences WHERE user_id=?", (user_id,)).fetchone()
    if not row:
        return Preferences(), False
    return Preferences(**{name: row[name] for name in Preferences.model_fields}), True


def save_preferences(user_id: str, tenant_id: str, prefs: Preferences) -> None:
    with _conn() as con:
        con.execute(
            "INSERT OR REPLACE INTO portal_preferences (user_id, tenant_id, ui_language, theme, timezone,"
            " use_24h_clock, notify_site_quarantine, notify_doc_stale_180d, notify_quota_80pct, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (user_id, tenant_id, prefs.ui_language, prefs.theme, prefs.timezone, prefs.use_24h_clock,
             prefs.notify_site_quarantine, prefs.notify_doc_stale_180d, prefs.notify_quota_80pct, _now()),
        )


# ── Closure ───────────────────────────────────────────────────────────────────

def purge_user(user_id: str) -> None:
    """Everything held here for one login."""
    with _conn() as con:
        con.execute("DELETE FROM portal_sessions WHERE user_id=?", (user_id,))
        con.execute("DELETE FROM portal_recovery_codes WHERE user_id=?", (user_id,))
        con.execute("DELETE FROM portal_preferences WHERE user_id=?", (user_id,))
        con.execute("DELETE FROM portal_security_state WHERE user_id=?", (user_id,))
        con.execute("DELETE FROM portal_security_audit WHERE user_id=?", (user_id,))


def purge_tenant_audit(tenant_id: str) -> None:
    with _conn() as con:
        con.execute("DELETE FROM portal_security_audit WHERE tenant_id=?", (tenant_id,))
