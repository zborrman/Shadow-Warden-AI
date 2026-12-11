"""Portal account security (Task 16A): recovery codes, sessions, step-up,
activity log and synced preferences."""
from __future__ import annotations

import re
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import bcrypt
import pyotp
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

import warden.portal_router as pr
from warden.auth import account_security as acct
from warden.db.connection import get_db
from warden.limiter import limiter

PW = "Seller-Pass-2026!"
EMAIL = "owner@example.com"
SECRET = pyotp.random_base32()
CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/140.0 Safari/537.36")
_HASH = bcrypt.hashpw(PW.encode(), bcrypt.gensalt(4)).decode()


@pytest.fixture(autouse=True)
def security_db(tmp_path, monkeypatch):
    path = tmp_path / "warden_portal_security.db"
    monkeypatch.setenv("PORTAL_SECURITY_DB_PATH", str(path))
    return path


class _Rows:
    def mappings(self):
        return self

    def first(self):
        return {"n": 0}


class _DB:
    def __init__(self, users):
        self.users = users

    async def execute(self, stmt, params=None):
        sql, p = str(stmt), dict(params or {})
        for u in self.users.values():
            if u["id"] == p.get("id"):
                if "password_hash=:pw" in sql:
                    u["password_hash"] = p["pw"]
                if "totp_secret=NULL" in sql:
                    u["totp_secret"], u["totp_enabled"] = None, False
        return _Rows()

    async def commit(self):
        return None


def _user(uid: str, email: str, tenant: str) -> dict:
    return {"id": uid, "email": email, "display_name": "Seller", "tenant_id": tenant, "role": "owner",
            "password_hash": _HASH, "totp_enabled": True, "totp_secret": SECRET,
            "created_at": datetime(2026, 11, 1, tzinfo=UTC)}


@pytest.fixture
def app(monkeypatch):
    limiter.reset()
    users = {EMAIL: _user("u-1", EMAIL, "t-1"), "other@example.com": _user("u-2", "other@example.com", "t-2")}

    async def by_email(_db, email):
        return users.get(email.lower())

    async def by_id(_db, uid):
        return next((u for u in users.values() if u["id"] == uid), None)

    monkeypatch.setattr(pr, "_get_user_by_email", by_email)
    monkeypatch.setattr(pr, "_get_user_by_id", by_id)
    monkeypatch.setattr(pr, "export_tenant", lambda t: {"tenant_id": t, "stores": []})
    monkeypatch.setattr(pr, "purge_tenant", lambda t: {})
    monkeypatch.setattr(pr, "get_client_ip", lambda r: "203.0.113.77")
    import warden.limiter as lim
    monkeypatch.setattr(lim, "get_client_ip", lambda r: r.headers.get("x-test-ip", "t"))
    application = FastAPI()
    application.state.limiter = limiter
    application.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]
    application.include_router(pr.router, prefix="/portal")
    db = _DB(users)
    application.dependency_overrides[get_db] = lambda: db
    yield application
    limiter.reset()


def _client(application) -> TestClient:
    # https: the refresh cookie is Secure and would not be sent back over http.
    return TestClient(application, base_url="https://testserver", headers={"User-Agent": CHROME})


def _sign_in(c: TestClient, email: str = EMAIL, **factor) -> dict:
    pending = c.post("/portal/auth/login", json={"email": email, "password": PW}).json()["totp_session"]
    body = {"totp_session": pending} | (factor or {"code": pyotp.TOTP(SECRET).now()})
    r = c.post("/portal/auth/totp/complete", json=body)
    assert r.status_code == 200, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


def _stepup(**kw) -> dict:
    return {"password": PW, "totp_code": pyotp.TOTP(SECRET).now()} | kw


# ── Pure helpers ──────────────────────────────────────────────────────────────

def test_recovery_codes_have_the_published_shape():
    codes = acct.generate_recovery_codes()
    assert len(codes) == len(set(codes)) == 8
    assert all(re.fullmatch(r"[A-Z2-7]{5}-[A-Z2-7]{5}", c) for c in codes)
    assert acct.normalize_recovery_code(" abcde-fgh23 ") == "ABCDEFGH23"
    for bad in ("ABCDE-FGH0", "ABCDE-FGHI1", "short", ""):
        with pytest.raises(ValueError):
            acct.normalize_recovery_code(bad)


@pytest.mark.parametrize("raw,masked", [
    ("203.0.113.77", "203.0.113.0/24"),
    ("2001:db8:abcd:12:1:2:3:4", "2001:db8:abcd::/48"),
    ("::ffff:203.0.113.77", "203.0.113.0/24"),
    ("not an address", ""),
    ("", ""),
])
def test_addresses_are_cut_before_they_are_kept(raw, masked):
    assert acct.mask_ip(raw) == masked


@pytest.mark.parametrize("ua,label", [
    (CHROME, "Chrome on Windows"),
    (CHROME + " Edg/140.0", "Edge on Windows"),
    ("Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 Version/17 Safari/605.1.15",
     "Safari on macOS"),
    ("<script>alert(1)</script>", "Unknown device"),
    ("", "Unknown device"),
])
def test_a_user_agent_becomes_a_label_from_a_fixed_set(ua, label):
    assert acct.device_label(ua) == label


@pytest.mark.parametrize("zone", ["Mars/Olympus", "../../etc/passwd", "/etc/localtime", "Europe"])
def test_a_time_zone_must_be_a_real_one(zone):
    with pytest.raises(ValueError):
        acct.Preferences(timezone=zone)


def test_server_languages_match_the_portal():
    source = (Path(__file__).resolve().parents[2] / "portal/src/lib/ui-i18n.ts").read_text(encoding="utf-8")
    block = source.split("export const UI_LANGS = [", 1)[1].split("] as const", 1)[0]
    portal = re.findall(r"\['([a-z]{2})',", block)
    assert sorted(portal) == sorted(acct.UiLanguage.__args__)


# ── Recovery codes ────────────────────────────────────────────────────────────

def test_a_code_works_once_and_only_for_its_owner(security_db):
    codes = acct.replace_recovery_codes("u-1")
    assert not acct.consume_recovery_code("u-2", codes[0])
    assert acct.consume_recovery_code("u-1", codes[0].lower())
    assert not acct.consume_recovery_code("u-1", codes[0])
    assert acct.recovery_codes_remaining("u-1") == 7


def test_new_codes_cancel_the_old_ones():
    old = acct.replace_recovery_codes("u-1")
    acct.replace_recovery_codes("u-1")
    assert not acct.consume_recovery_code("u-1", old[0])


def test_no_code_is_stored_in_the_clear(security_db):
    codes = acct.replace_recovery_codes("u-1")
    con = sqlite3.connect(security_db)  # a test reading the file as an attacker would
    stored = " ".join(r[0] for r in con.execute("SELECT digest FROM portal_recovery_codes"))
    con.close()
    assert all(c not in stored and c.replace("-", "") not in stored for c in codes)


def test_regenerating_needs_the_password_and_the_authenticator(app):
    c = _client(app)
    auth = _sign_in(c)
    url = "/portal/me/2fa/recovery-codes/regenerate"
    assert c.post(url, headers=auth, json={"password": "wrong", "totp_code": "000000"}).status_code == 401
    assert c.post(url, headers=auth, json={"password": PW, "totp_code": "abcdef"}).status_code == 401
    assert c.post(url, headers=auth, json={"password": PW}).status_code == 422
    r = c.post(url, headers=auth, json=_stepup())
    assert r.status_code == 200, r.text
    assert len(r.json()["recovery_codes"]) == 8
    assert r.headers["Cache-Control"] == "no-store"
    status = c.get("/portal/auth/totp/status", headers=auth).json()
    assert status["recovery_codes_remaining"] == 8


def test_a_recovery_code_signs_in_once(app):
    codes = acct.replace_recovery_codes("u-1")
    c = _client(app)
    auth = _sign_in(c, recovery_code=codes[0])
    events = [e["event_type"] for e in c.get("/portal/me/security/audit-log", headers=auth).json()]
    assert "auth.recovery_code_used" in events
    pending = c.post("/portal/auth/login", json={"email": EMAIL, "password": PW}).json()["totp_session"]
    again = c.post("/portal/auth/totp/complete",
                   json={"totp_session": pending, "recovery_code": codes[0]})
    assert again.status_code == 401


def test_recovery_codes_cannot_be_guessed_at_leisure(app):
    codes = acct.replace_recovery_codes("u-1")
    c = _client(app)
    pending = c.post("/portal/auth/login", json={"email": EMAIL, "password": PW}).json()["totp_session"]
    url = "/portal/auth/totp/complete"
    for _ in range(5):
        assert c.post(url, json={"totp_session": pending, "recovery_code": "AAAAA-AAAAA"}).status_code == 401
    locked = c.post(url, json={"totp_session": pending, "recovery_code": codes[0]})
    assert locked.status_code == 429 and locked.headers["Retry-After"]


def test_without_a_key_recovery_codes_are_refused(app, monkeypatch):
    c = _client(app)
    auth = _sign_in(c)
    for name in ("PORTAL_RECOVERY_CODE_KEY", "VAULT_MASTER_KEY", "COMMUNITY_VAULT_KEY",
                 "ALLOW_UNAUTHENTICATED", "ALLOW_INSECURE_SECRETS"):
        monkeypatch.delenv(name, raising=False)
    r = c.post("/portal/me/2fa/recovery-codes/regenerate", headers=auth, json=_stepup())
    assert r.status_code == 503


# ── Sessions ──────────────────────────────────────────────────────────────────

def test_a_revoked_session_stops_at_once(app):
    first, second = _client(app), _client(app)
    a1, a2 = _sign_in(first), _sign_in(second)
    rows = first.get("/portal/me/sessions", headers=a1).json()
    assert len(rows) == 2 and sum(r["is_current"] for r in rows) == 1
    assert rows[0]["masked_ip"] == "203.0.113.0/24" and rows[0]["device_label"] == "Chrome on Windows"
    other = next(r["session_id"] for r in rows if not r["is_current"])
    assert first.delete(f"/portal/me/sessions/{other}", headers=a1).status_code == 204
    assert second.get("/portal/me/sessions", headers=a2).status_code == 401
    assert second.post("/portal/auth/refresh").status_code == 401


def test_a_session_can_only_be_revoked_by_its_owner(app):
    mine, theirs = _client(app), _client(app)
    a1 = _sign_in(mine)
    a2 = _sign_in(theirs, "other@example.com")
    victim = theirs.get("/portal/me/sessions", headers=a2).json()[0]["session_id"]
    assert mine.delete(f"/portal/me/sessions/{victim}", headers=a1).status_code == 404
    assert theirs.get("/portal/me/sessions", headers=a2).status_code == 200
    current = mine.get("/portal/me/sessions", headers=a1).json()[0]["session_id"]
    assert mine.delete(f"/portal/me/sessions/{current}", headers=a1).status_code == 409


def test_changing_the_password_signs_other_devices_out(app):
    here, there = _client(app), _client(app)
    a1, a2 = _sign_in(here), _sign_in(there)
    r = here.post("/portal/me/change-password", headers=a1,
                  json={"current_password": PW, "new_password": "Another-Pass-2027!"})
    assert r.status_code == 200, r.text
    assert r.json()["sessions_revoked"] == 1
    assert here.get("/portal/me/sessions", headers=a1).status_code == 200
    assert there.get("/portal/me/sessions", headers=a2).status_code == 401
    assert here.get("/portal/auth/totp/status", headers=a1).json()["password_changed_at"]


def test_signing_out_kills_a_copied_cookie(app):
    c = _client(app)
    _sign_in(c)
    stolen = c.cookies.get(pr._COOKIE_NAME)
    assert c.post("/portal/auth/logout").status_code == 204
    thief = _client(app)
    thief.cookies.set(pr._COOKIE_NAME, stolen)
    assert thief.post("/portal/auth/refresh").status_code == 401


def test_a_cookie_from_before_sessions_is_adopted_once(app):
    old = pr._issue_refresh_token("u-1")
    c = _client(app)
    c.cookies.set(pr._COOKIE_NAME, old)
    token = c.post("/portal/auth/refresh").json()["access_token"]
    auth = {"Authorization": f"Bearer {token}"}
    assert len(c.get("/portal/me/sessions", headers=auth).json()) == 1
    other = _client(app)
    mine = _sign_in(other)
    assert other.post("/portal/me/sessions/revoke-others", headers=mine).json()["revoked"] == 1
    replay = _client(app)
    replay.cookies.set(pr._COOKIE_NAME, old)
    assert replay.post("/portal/auth/refresh").status_code == 401
    unused = _client(app)
    unused.cookies.set(pr._COOKIE_NAME, pr._issue_refresh_token("u-1"))
    assert unused.post("/portal/auth/refresh").status_code == 401


# ── Step-up and export ────────────────────────────────────────────────────────

@pytest.mark.parametrize("path", ["/portal/me/export", "/portal/me/close", "/portal/auth/totp/disable"])
def test_a_stolen_session_alone_changes_nothing(app, path):
    c = _client(app)
    auth = _sign_in(c)
    extra = {"confirm": "DELETE"} if path.endswith("close") else {}
    assert c.post(path, headers=auth, json={"password": PW} | extra).status_code == 401
    assert c.post(path, headers=auth, json=_stepup(password="wrong") | extra).status_code == 401
    both = _stepup(recovery_code="AAAAA-AAAAA") | extra
    assert c.post(path, headers=auth, json=both).status_code == 422
    assert c.post(path, headers=auth, json=_stepup(surprise=1) | extra).status_code == 422


@pytest.mark.parametrize("method,path", [
    ("get", "/portal/me/sessions"), ("get", "/portal/me/preferences"),
    ("get", "/portal/me/security/audit-log"), ("put", "/portal/me/preferences"),
    ("post", "/portal/me/sessions/revoke-others"), ("delete", "/portal/me/sessions/ses_x"),
    ("post", "/portal/me/export"), ("post", "/portal/me/2fa/recovery-codes/regenerate"),
])
def test_nothing_here_answers_without_a_session(app, method, path):
    kwargs = {"json": {}} if method in ("put", "post") else {}
    assert getattr(_client(app), method)(path, **kwargs).status_code == 401


def test_three_exports_an_hour(app):
    c = _client(app)
    auth = _sign_in(c)
    # A wrong password does not use up a download.
    assert c.post("/portal/me/export", headers=auth, json=_stepup(password="wrong")).status_code == 401
    codes = [c.post("/portal/me/export", headers=auth, json=_stepup()).status_code for _ in range(3)]
    assert codes == [200, 200, 200]
    fourth = c.post("/portal/me/export", headers=auth, json=_stepup())
    assert fourth.status_code == 429 and fourth.headers["Retry-After"] == "3600"


def test_the_export_carries_preferences_and_no_secrets(app):
    c = _client(app)
    auth = _sign_in(c)
    acct.replace_recovery_codes("u-1")
    r = c.post("/portal/me/export", headers=auth, json=_stepup())
    body = r.json()
    assert body["schema_version"] == 2 and body["preferences"]["ui_language"] == "en"
    assert body["security_activity"][0]["event_type"] == "account.export_downloaded"
    assert r.headers["Cache-Control"] == "no-store"
    for secret in (SECRET, _HASH, "digest", "ses_"):
        assert secret not in r.text


# ── Activity log and preferences ──────────────────────────────────────────────

def test_the_log_keeps_no_address_agent_or_email(app, security_db):
    c = _client(app)
    c.post("/portal/auth/login", json={"email": EMAIL, "password": "wrong"})
    c.post("/portal/auth/login", json={"email": "nobody@example.com", "password": "wrong"})
    auth = _sign_in(c)
    rows = c.get("/portal/me/security/audit-log", headers=auth).json()
    assert [r["event_type"] for r in rows] == ["auth.login_success", "auth.login_failed"]
    assert set(rows[0]) == {"event_type", "device_label", "masked_ip", "created_at", "key_prefix"}
    con = sqlite3.connect(security_db)
    dump = "\n".join(con.iterdump())
    con.close()
    for leak in ("203.0.113.77", "AppleWebKit", EMAIL, "nobody@example.com", PW):
        assert leak not in dump


def test_failed_sign_ins_cannot_push_history_out():
    client = acct.Client()
    acct.record_event("t-1", "u-1", "auth.password_changed", client)
    for _ in range(acct.AUDIT_KEEP + 20):
        acct.record_event("t-1", "u-1", "auth.login_failed", client)
    events = [e["event_type"] for e in acct.list_events("t-1", "u-1", 500)]
    assert events.count("auth.login_failed") == acct.AUDIT_KEEP_FAILED
    assert "auth.password_changed" in events


def test_preferences_follow_the_account(app):
    c = _client(app)
    auth = _sign_in(c)
    assert c.get("/portal/me/preferences", headers=auth).json()["saved"] is False
    wanted = {"ui_language": "de", "theme": "system", "timezone": "Europe/Berlin",
              "use_24h_clock": False, "notify_site_quarantine": False,
              "notify_doc_stale_180d": True, "notify_quota_80pct": False}
    assert c.put("/portal/me/preferences", headers=auth, json=wanted).status_code == 200
    other_device = _client(app)
    got = other_device.get("/portal/me/preferences", headers=_sign_in(other_device)).json()
    assert got == {"preferences": wanted, "saved": True}
    for bad in ({"theme": "neon"}, {"timezone": "Mars/Base"}, {"ui_language": "xx"}, {"extra": 1}):
        assert c.put("/portal/me/preferences", headers=auth, json=wanted | bad).status_code == 422


def test_closing_the_account_removes_everything_held_here(app, security_db):
    c = _client(app)
    auth = _sign_in(c)
    acct.replace_recovery_codes("u-1")
    acct.save_preferences("u-1", "t-1", acct.Preferences())
    assert c.post("/portal/me/close", headers=auth, json=_stepup(confirm="DELETE")).status_code == 200
    con = sqlite3.connect(security_db)
    for table in ("portal_sessions", "portal_recovery_codes", "portal_preferences",
                  "portal_security_audit", "portal_security_state"):
        assert con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0, table  # noqa: S608
    con.close()


def test_a_half_finished_sign_in_dies_with_the_password():
    claims = pr._decode_token(pr._issue_totp_session("u-1", "old-hash"))
    assert pr._password_unchanged(claims, {"password_hash": "old-hash"})
    assert not pr._password_unchanged(claims, {"password_hash": "new-hash"})
    assert not pr._password_unchanged({}, {"password_hash": "old-hash"})


def test_failed_sign_ins_do_not_push_out_the_real_history():
    tenant, who = "t-retention", acct.Client()
    for _ in range(acct.AUDIT_KEEP):
        acct.record_event(tenant, "u", "auth.login_success", who)
    for _ in range(acct.AUDIT_KEEP_FAILED + 5):
        acct.record_event(tenant, "u", "auth.login_failed", who)
    events = [e["event_type"] for e in acct.list_events(tenant, "u", acct.AUDIT_KEEP + 100)]
    assert events.count("auth.login_success") == acct.AUDIT_KEEP - acct.AUDIT_KEEP_FAILED
    assert events.count("auth.login_failed") == acct.AUDIT_KEEP_FAILED
