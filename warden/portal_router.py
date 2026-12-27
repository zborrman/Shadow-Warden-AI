"""
warden/portal_router.py
━━━━━━━━━━━━━━━━━━━━━━━
Customer portal REST API.

Mounted at /portal in main.py.  All routes except /portal/auth/* require
a valid JWT Bearer token issued by POST /portal/auth/login.

Auth flow
─────────
  Register → POST /portal/auth/register  → {user_id, tenant_id}
  Login    → POST /portal/auth/login     → {access_token, token_type, expires_in}
             (refresh token in HttpOnly cookie)
  Refresh  → POST /portal/auth/refresh   → {access_token, ...}
  Logout   → POST /portal/auth/logout    → 204

JWT payload
───────────
  {sub: user_id, tid: tenant_id, role: "owner"|"member", exp, iat}

Environment variables
─────────────────────
  PORTAL_JWT_SECRET        — min 32 chars; generate with: openssl rand -hex 32
  PORTAL_ACCESS_TOKEN_TTL  — minutes (default 60)
  PORTAL_REFRESH_TOKEN_TTL — days (default 7)
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import os
import secrets
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import bcrypt
import jwt
import pyotp
from fastapi import APIRouter, Cookie, Depends, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from limits import parse as parse_limit
from pydantic import BaseModel, ConfigDict, EmailStr, Field
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from warden.auth import account_security as acct
from warden.auth.password_policy import require_strong
from warden.client_ip import get_client_ip
from warden.config import settings
from warden.db.connection import get_db
from warden.db.sql_safety import safe_set_clause
from warden.limiter import limiter as _limiter
from warden.m2m_store import (
    ai_feeds,
    assist,
    cargo_documents,
    catalog_io,
    categories,
    executive_explain,
    executive_pulse,
    native_checkout,
    plans,
    sales_agent,
    slack_optin,
    store_quota,
    taxonomy,
    variants,
)
from warden.m2m_store import order_requests as orq
from warden.m2m_store import scoped_keys_and_billing as scoped
from warden.m2m_store import shop_productivity as productivity
from warden.m2m_store import slack_connect as slack
from warden.m2m_store.closure import export_tenant, purge_tenant
from warden.m2m_store.storefront import StoreConflictError, StoreInvalidError, StoreNotFoundError
from warden.observability import Reason, record_failopen
from warden.secret_keys import InsecureKeyError

log = logging.getLogger("warden.portal")

# ── Email helper ──────────────────────────────────────────────────────────────

_SMTP_HOST     = settings.smtp_host
_SMTP_PORT     = settings.smtp_port
_SMTP_USER     = settings.smtp_user
_SMTP_PASS     = settings.smtp_pass
_PORTAL_FROM   = settings.portal_from_email or settings.portal_from or _SMTP_USER
_PORTAL_URL    = settings.portal_url


def _send_email_sync(to: str, subject: str, body: str) -> None:
    """Send a plain-text email via SMTP (synchronous — run in executor)."""
    import smtplib
    from email.mime.text import MIMEText

    msg = MIMEText(body, "plain", "utf-8")
    msg["Subject"] = subject
    msg["From"]    = _PORTAL_FROM
    msg["To"]      = to
    with smtplib.SMTP(_SMTP_HOST, _SMTP_PORT, timeout=10) as srv:
        srv.starttls()
        srv.login(_SMTP_USER, _SMTP_PASS)
        srv.sendmail(_PORTAL_FROM, [to], msg.as_string())


async def _send_password_reset_email(to: str, token: str) -> None:
    """Send a password-reset link.  Falls back to logging when SMTP is unconfigured."""
    if not _SMTP_HOST or not _SMTP_USER:
        # Never the token, never the address: a reset token in a log line is a
        # password for whoever can read the logs.
        log.warning("portal: SMTP not configured — password reset email not sent "
                    "(set SMTP_HOST/USER in .env)")
        return

    reset_link = f"{_PORTAL_URL}/reset-password/?token={token}"
    body = (
        "You requested a password reset for your Shadow Warden account.\n\n"
        f"Click the link below to set a new password (expires in 1 hour):\n\n"
        f"  {reset_link}\n\n"
        "If you did not request this, you can safely ignore this email.\n"
    )
    import asyncio
    loop = asyncio.get_running_loop()
    try:
        await loop.run_in_executor(None, _send_email_sync, to, "[Shadow Warden] Password reset", body)
        log.info("portal: password reset email sent")
    except Exception as exc:
        log.error("portal: failed to send reset email: %s", type(exc).__name__)


# ── Config ────────────────────────────────────────────────────────────────────

_JWT_SECRET      = settings.portal_jwt_secret
_JWT_ALGORITHM   = "HS256"
_ACCESS_TTL_MIN  = settings.portal_access_token_ttl
_REFRESH_TTL_DAY = settings.portal_refresh_token_ttl
_COOKIE_NAME     = "warden_refresh"

#: Columns the portal PATCH endpoints may touch — the f-string SET clauses can only
#: interpolate names from these (warden/db/sql_safety.py).
_PORTAL_USER_UPDATE_COLS = frozenset({"display_name", "notify_high", "notify_block"})
_PORTAL_KEY_UPDATE_COLS  = frozenset({"label", "rate_limit"})

router = APIRouter(tags=["portal"])
_bearer = HTTPBearer(auto_error=False)


# ── JWT helpers ───────────────────────────────────────────────────────────────

def _issue_access_token(user_id: str, tenant_id: str, role: str, sid: str = "") -> str:
    exp = datetime.now(UTC) + timedelta(minutes=_ACCESS_TTL_MIN)
    payload = {"sub": user_id, "tid": tenant_id, "role": role, "exp": exp}
    if sid:
        payload["sid"] = sid
    return jwt.encode(payload, _JWT_SECRET, algorithm=_JWT_ALGORITHM)


def _issue_refresh_token(user_id: str, sid: str = "") -> str:
    exp = datetime.now(UTC) + timedelta(days=_REFRESH_TTL_DAY)
    payload = {"sub": user_id, "type": "refresh", "exp": exp, "jti": secrets.token_hex(16)}
    if sid:
        payload["sid"] = sid
    return jwt.encode(payload, _JWT_SECRET, algorithm=_JWT_ALGORITHM)


def _password_mark(password_hash: str) -> str:
    """Names the password a half-finished sign-in proved; a new password changes it."""
    return hmac.new(_JWT_SECRET.encode(), password_hash.encode(), hashlib.sha256).hexdigest()[:32]


def _password_unchanged(claims: dict, user: dict) -> bool:
    return hmac.compare_digest(str(claims.get("pwm") or ""), _password_mark(user["password_hash"]))


def _issue_totp_session(user_id: str, password_hash: str) -> str:
    """Short-lived (15 min) JWT issued after password OK but TOTP not yet verified."""
    exp = datetime.now(UTC) + timedelta(minutes=15)
    payload = {"sub": user_id, "type": "totp_pending", "pwm": _password_mark(password_hash), "exp": exp}
    return jwt.encode(payload, _JWT_SECRET, algorithm=_JWT_ALGORITHM)


def _issue_totp_setup_session(user_id: str, password_hash: str) -> str:
    """Short-lived (15 min) JWT for an account that must enrol an authenticator
    before it may sign in. It opens /auth/totp/enroll/* and nothing else."""
    exp = datetime.now(UTC) + timedelta(minutes=15)
    payload = {"sub": user_id, "type": "totp_setup", "pwm": _password_mark(password_hash), "exp": exp}
    return jwt.encode(payload, _JWT_SECRET, algorithm=_JWT_ALGORITHM)


def _decode_token(token: str) -> dict:
    try:
        return jwt.decode(token, _JWT_SECRET, algorithms=[_JWT_ALGORITHM])
    except jwt.PyJWTError as exc:
        raise HTTPException(status_code=401, detail=f"Invalid token: {exc}") from exc


# ── Auth dependency ───────────────────────────────────────────────────────────

class _PortalUser(BaseModel):
    user_id:   str
    tenant_id: str
    role:      str
    session_id: str = ""


async def require_portal_user(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> _PortalUser:
    if not creds:
        raise HTTPException(status_code=401, detail="Authorization header required.")
    claims = _decode_token(creds.credentials)
    # Only an access token is a session. Refresh, totp_pending and totp_setup
    # tokens carry a "type" (and no tenant); before 2026-11-27 only refresh was
    # refused here, so a password-only totp_pending token reached this check.
    if claims.get("type") is not None or not claims.get("tid"):
        raise HTTPException(status_code=401, detail="Use an access token.")
    # A revoked session stops at once, not when its access token expires. A
    # token with no session id predates session records and lives at most one
    # access TTL after that upgrade; every token issued since carries one.
    sid = str(claims.get("sid") or "")
    if sid:
        try:
            active = await asyncio.to_thread(acct.session_active, sid, claims["sub"])
        except Exception as exc:  # cannot tell whether it was revoked: refuse
            log.error("portal: session check unavailable: %s", type(exc).__name__)
            raise HTTPException(status_code=503, detail="Sign-in check unavailable. Try again.") from exc
        if not active:
            raise HTTPException(status_code=401, detail="This session was signed out.")
    return _PortalUser(
        user_id=claims["sub"],
        tenant_id=claims["tid"],
        role=claims.get("role", "owner"),
        session_id=sid,
    )


# ── Pydantic schemas ──────────────────────────────────────────────────────────

class _RegisterIn(BaseModel):
    email:        EmailStr
    password:     str = Field(..., min_length=8)
    display_name: str = Field("", max_length=80)


class _LoginIn(BaseModel):
    email:    EmailStr
    password: str


class _TokenOut(BaseModel):
    access_token: str
    token_type:   str = "bearer"
    expires_in:   int  # seconds


class _PatchKeyIn(BaseModel):
    label:      str | None = Field(None, max_length=60)
    rate_limit: int | None = Field(None, ge=1, le=10000)


class _PatchMeIn(BaseModel):
    display_name: str | None = Field(None, max_length=80)
    notify_high:  bool | None = None
    notify_block: bool | None = None


class _ChangePasswordIn(BaseModel):
    current_password: str
    new_password:     str = Field(..., min_length=8)


class _StepUpIn(BaseModel):
    """The password again, plus one second factor, before something that cannot be undone."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    password:      str = Field(..., min_length=1, max_length=200)
    totp_code:     str | None = Field(None, min_length=6, max_length=6)
    recovery_code: str | None = Field(None, min_length=10, max_length=20)


class _CloseAccountIn(_StepUpIn):
    # Typed by the person, so a stray request cannot close an account.
    confirm: str


class _RegenerateCodesIn(BaseModel):
    """New recovery codes need the authenticator itself, not an old recovery code."""

    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    password:  str = Field(..., min_length=1, max_length=200)
    totp_code: str = Field(..., min_length=6, max_length=6)


class _ForgotPasswordIn(BaseModel):
    email: EmailStr


class _ResetPasswordIn(BaseModel):
    token:        str
    new_password: str = Field(..., min_length=8)


class _TotpCompleteIn(BaseModel):
    totp_session:  str
    code:          str | None = Field(None, min_length=6, max_length=6)
    recovery_code: str | None = Field(None, min_length=10, max_length=20)


class _TotpEnrollIn(BaseModel):
    setup_session: str


class _TotpEnrollFinishIn(BaseModel):
    setup_session: str
    code:          str = Field(..., min_length=6, max_length=6)


class _TotpConfirmIn(BaseModel):
    code: str = Field(..., min_length=6, max_length=6)


class _WaitlistIn(BaseModel):
    email:      EmailStr
    full_name:  str   = Field(..., min_length=1, max_length=120)
    company:    str   = Field("", max_length=120)
    modules:    list[str] = Field(default_factory=list)


class _CertApplyIn(BaseModel):
    full_name:    str      = Field(..., min_length=1, max_length=120)
    email:        EmailStr
    company:      str      = Field("", max_length=120)
    role:         str      = Field(..., min_length=2, max_length=120)
    experience:   str      = Field(..., pattern=r"^(junior|mid|senior|lead)$")
    motivation:   str      = Field(..., min_length=30, max_length=2000)
    linkedin_url: str      = Field("", max_length=300)
    github_url:   str      = Field("", max_length=300)


# ── DB helpers ────────────────────────────────────────────────────────────────

async def _get_user_by_email(db: AsyncSession, email: str) -> dict | None:
    row = await db.execute(
        text("SELECT * FROM warden_core.portal_users WHERE email = :e"),
        {"e": email.lower()},
    )
    r = row.mappings().first()
    return dict(r) if r else None


async def _get_user_by_id(db: AsyncSession, user_id: str) -> dict | None:
    row = await db.execute(
        text("SELECT * FROM warden_core.portal_users WHERE id = :id"),
        {"id": user_id},
    )
    r = row.mappings().first()
    return dict(r) if r else None


def _hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode()).hexdigest()


def _reload_keys_file(tenant_id: str, key_hash: str, rate_limit: int, revoke: bool = False) -> None:
    """
    Append or revoke an entry in the WARDEN_API_KEYS_PATH JSON file so that
    auth_guard.py picks it up on next reload.  Fail-open — errors are logged.
    """
    import json

    keys_path = settings.warden_api_keys_path
    if not keys_path:
        return
    try:
        try:
            with open(keys_path) as f:
                data: dict[str, Any] = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError):
            data = {}

        if revoke:
            data.pop(key_hash, None)
        else:
            data[key_hash] = {"tenant_id": tenant_id, "rate_limit": rate_limit}

        tmp = keys_path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, keys_path)
        log.info("portal: keys file updated (tenant=%s revoke=%s)", tenant_id, revoke)
    except Exception as exc:
        log.warning("portal: failed to update keys file — %s", exc)


# ── Auth throttling ───────────────────────────────────────────────────────────
#
# Re-audit 2026-11-16: none of these routes had a limit of any kind, so a
# password or a 6-digit TOTP code could be guessed at line rate. Two layers:
#
# * per client IP, on every route, through the shared (Redis-backed) limiter -
#   all uvicorn workers count into one bucket;
# * per account, on failures only (login: the email; TOTP: the user id), so an
#   attacker rotating addresses still meets a ceiling. The account counter is
#   hit for unknown emails too, so the lockout answer reveals nothing about
#   which addresses are registered. It is temporary (one window) by design: a
#   permanent lock would let anyone lock any customer out.

_LOGIN_IP_LIMIT    = "10/minute"
_REGISTER_IP_LIMIT = "5/hour"
_TOTP_IP_LIMIT     = "10/minute"
_RECOVERY_IP_LIMIT = "5/hour"
_LOGIN_FAILURES    = "10/15 minutes"
_TOTP_FAILURES     = "5/15 minutes"


def _account_key(kind: str, ident: str) -> str:
    # Hashed, so the limiter store never holds an email address.
    return hashlib.sha256(f"{kind}:{ident.lower()}".encode()).hexdigest()[:32]


def _account_locked(kind: str, ident: str, limit: str) -> bool:
    try:
        return not _limiter.limiter.test(parse_limit(limit), "portal-fail", _account_key(kind, ident))
    except Exception as exc:  # limiter store down: the per-IP limit still applies
        log.warning("portal: account lockout check unavailable: %s", type(exc).__name__)
        return False


def _record_failure(kind: str, ident: str, limit: str) -> None:
    try:
        _limiter.limiter.hit(parse_limit(limit), "portal-fail", _account_key(kind, ident))
    except Exception as exc:
        log.warning("portal: account lockout record unavailable: %s", type(exc).__name__)


def _locked_out() -> HTTPException:
    return HTTPException(
        status_code=429,
        detail="Too many failed attempts. Please try again later.",
        headers={"Retry-After": "900"},
    )


_DUMMY_HASH: bytes | None = None


def _dummy_hash() -> bytes:
    """A hash at the real cost factor, so an unknown email costs what a known one does."""
    global _DUMMY_HASH
    if _DUMMY_HASH is None:
        _DUMMY_HASH = bcrypt.hashpw(secrets.token_bytes(16), bcrypt.gensalt())
    return _DUMMY_HASH


def _reset_token_hash(token: str) -> str:
    # Stored hashed: a database read must not yield a usable reset link.
    return hashlib.sha256(token.encode()).hexdigest()


# ── Sessions, second factor, step-up ─────────────────────────────────────────

async def _after_password_change(user_id: str, keep: str = "") -> None:
    """
    Revoke again: a sign-in with the old password may have finished between the
    first revocation and the commit. The password is already saved, so a failure
    here is counted, not reported as a failed change.
    """
    try:
        await asyncio.to_thread(acct.revoke_other_sessions, user_id, keep)
        await asyncio.to_thread(acct.mark_password_changed, user_id)
    except Exception as exc:
        record_failopen("portal_password_change", Reason.BACKEND_ERROR, exc)

_STEP_UP_IP_LIMIT = "10/minute"
_EXPORT_LIMIT     = "3/hour"


def _client(request: Request) -> acct.Client:
    return acct.Client(
        device_label=acct.device_label(request.headers.get("User-Agent", "")),
        masked_ip=acct.mask_ip(get_client_ip(request)),
    )


async def _record(
    request: Request, tenant_id: str, user_id: str, event: acct.SecurityEvent, key_prefix: str = ""
) -> None:
    await asyncio.to_thread(
        acct.record_event, tenant_id, user_id, event, _client(request), key_prefix)


def _set_refresh_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=_COOKIE_NAME, value=token,
        httponly=True, secure=True, samesite="lax",
        max_age=_REFRESH_TTL_DAY * 86400,
    )


async def _open_session(request: Request, response: Response, user: dict) -> _TokenOut:
    """Record the session, then hand out the tokens that name it."""
    uid = str(user["id"])
    sid = await asyncio.to_thread(acct.create_session, uid, user["tenant_id"], _client(request))
    _set_refresh_cookie(response, _issue_refresh_token(uid, sid))
    await _record(request, user["tenant_id"], uid, "auth.login_success")
    access = _issue_access_token(uid, user["tenant_id"], user["role"], sid)
    return _TokenOut(access_token=access, expires_in=_ACCESS_TTL_MIN * 60)


def _password_ok(user: dict, password: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), user["password_hash"].encode())
    except ValueError:
        return False


async def _second_factor(
    request: Request, user: dict, totp_code: str | None, recovery_code: str | None
) -> None:
    """One current authenticator code, or one unused recovery code. Failures count."""
    uid = str(user["id"])
    if totp_code and recovery_code:
        raise HTTPException(status_code=422, detail="Send an authenticator code or a recovery code, not both.")
    if totp_code:
        ok = pyotp.TOTP(user["totp_secret"]).verify(totp_code, valid_window=1)
    elif recovery_code:
        try:
            ok = await asyncio.to_thread(acct.consume_recovery_code, uid, recovery_code)
        except InsecureKeyError as exc:
            raise HTTPException(status_code=503, detail="Recovery codes are not available.") from exc
        if ok:
            await _record(request, user["tenant_id"], uid, "auth.recovery_code_used")
    else:
        raise HTTPException(status_code=401, detail="Authenticator code required.")
    if not ok:
        _record_failure("totp", uid, _TOTP_FAILURES)
        raise HTTPException(status_code=401, detail="That code did not work.")


async def _step_up(
    request: Request, user: dict, password: str, totp_code: str | None, recovery_code: str | None
) -> None:
    """A stolen session alone must not be enough: ask for the password and second factor again."""
    uid = str(user["id"])
    if _account_locked("totp", uid, _TOTP_FAILURES):
        raise _locked_out()
    if not _password_ok(user, password):
        _record_failure("totp", uid, _TOTP_FAILURES)
        raise HTTPException(status_code=401, detail="Password incorrect.")
    if user.get("totp_enabled"):
        await _second_factor(request, user, totp_code, recovery_code)


async def _current_user(db: AsyncSession, me: _PortalUser) -> dict:
    user = await _get_user_by_id(db, me.user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    return user


# ── Auth endpoints ────────────────────────────────────────────────────────────

@router.post("/auth/register", status_code=201)
@_limiter.limit(_REGISTER_IP_LIMIT)
async def register(request: Request, body: _RegisterIn, db: AsyncSession = Depends(get_db)):
    """Create a new customer account + tenant."""
    email = body.email.lower()
    require_strong(body.password, email)
    existing = await _get_user_by_email(db, email)
    if existing:
        raise HTTPException(status_code=409, detail="Email already registered.")

    tenant_id = f"tenant_{uuid.uuid4().hex[:12]}"
    pw_hash = bcrypt.hashpw(body.password.encode(), bcrypt.gensalt()).decode()
    user_id = str(uuid.uuid4())

    await db.execute(
        text("""
            INSERT INTO warden_core.portal_users
                (id, email, password_hash, display_name, tenant_id, role)
            VALUES (:id, :email, :pw, :name, :tid, 'owner')
        """),
        {"id": user_id, "email": email, "pw": pw_hash,
         "name": body.display_name or email.split("@")[0], "tid": tenant_id},
    )
    await db.commit()
    log.info("portal: new user registered [user_id=%s tenant=%s]", user_id, tenant_id)
    return {"user_id": user_id, "tenant_id": tenant_id}


@router.post("/auth/login")
@_limiter.limit(_LOGIN_IP_LIMIT)
async def login(
    request: Request, body: _LoginIn, response: Response, db: AsyncSession = Depends(get_db)
):
    email = body.email.lower()
    if _account_locked("login", email, _LOGIN_FAILURES):
        raise _locked_out()
    user = await _get_user_by_email(db, email)
    stored = user["password_hash"].encode() if user else _dummy_hash()
    try:
        valid = bcrypt.checkpw(body.password.encode(), stored)
    except ValueError:
        valid = False
    if not user or not valid:
        _record_failure("login", email, _LOGIN_FAILURES)
        # Only for an account that exists, and by its id: the typed address is never kept.
        if user:
            await _record(request, user["tenant_id"], str(user["id"]), "auth.login_failed")
        raise HTTPException(status_code=401, detail="Invalid email or password.")

    # Two-step sign-in is required for every account (2026-11-27). With an
    # authenticator: a short totp_session, the code comes next. Without one:
    # a setup_session that only opens /auth/totp/enroll/*; no session, no
    # refresh cookie, until the authenticator is confirmed.
    if user.get("totp_enabled"):
        totp_session = _issue_totp_session(str(user["id"]), user["password_hash"])
        return {"requires_totp": True, "totp_session": totp_session}
    return {"requires_totp_setup": True, "setup_session": _issue_totp_setup_session(str(user["id"]), user["password_hash"])}


@router.post("/auth/totp/complete")
@_limiter.limit(_TOTP_IP_LIMIT)
async def totp_complete(
    request: Request, body: _TotpCompleteIn, response: Response, db: AsyncSession = Depends(get_db)
):
    """Step 2 of login: an authenticator code or a recovery code, then a session."""

    try:
        claims = _decode_token(body.totp_session)
    except HTTPException:
        raise HTTPException(status_code=401, detail="TOTP session expired or invalid.") from None

    if claims.get("type") != "totp_pending":
        raise HTTPException(status_code=401, detail="Invalid session token type.")

    user = await _get_user_by_id(db, claims["sub"])
    if not user or not user.get("totp_enabled") or not user.get("totp_secret"):
        raise HTTPException(status_code=401, detail="TOTP not configured for this account.")
    if not _password_unchanged(claims, user):
        raise HTTPException(status_code=401, detail="TOTP session expired or invalid.")

    if _account_locked("totp", str(user["id"]), _TOTP_FAILURES):
        raise _locked_out()
    try:
        await _second_factor(request, user, body.code, body.recovery_code)
    except HTTPException as exc:
        if exc.status_code == 401:
            await _record(request, user["tenant_id"], str(user["id"]), "auth.login_failed")
        raise

    await db.execute(
        text("UPDATE warden_core.portal_users SET last_login_at = NOW() WHERE id = :id"),
        {"id": str(user["id"])},
    )
    await db.commit()
    return await _open_session(request, response, user)


async def _setup_user(db: AsyncSession, setup_session: str) -> dict:
    try:
        claims = _decode_token(setup_session)
    except HTTPException:
        raise HTTPException(status_code=401, detail="Setup session expired. Sign in again.") from None
    if claims.get("type") != "totp_setup":
        raise HTTPException(status_code=401, detail="Invalid session token type.")
    user = await _get_user_by_id(db, claims["sub"])
    if not user or not _password_unchanged(claims, user):
        raise HTTPException(status_code=401, detail="Setup session expired. Sign in again.")
    if user.get("totp_enabled"):
        raise HTTPException(status_code=409, detail="Two-step sign-in is already on. Sign in again.")
    return user


@router.post("/auth/totp/enroll/start")
@_limiter.limit(_TOTP_IP_LIMIT)
async def totp_enroll_start(request: Request, body: _TotpEnrollIn, db: AsyncSession = Depends(get_db)):
    """Required enrolment, step 1: a fresh secret for an account signing in without one."""

    user = await _setup_user(db, body.setup_session)
    secret = pyotp.random_base32()
    uri = pyotp.TOTP(secret).provisioning_uri(name=user["email"], issuer_name="Shadow Warden AI")
    await db.execute(
        text("UPDATE warden_core.portal_users SET totp_secret=:s, totp_enabled=FALSE WHERE id=:id"),
        {"s": secret, "id": str(user["id"])},
    )
    await db.commit()
    return {"secret": secret, "otpauth_uri": uri}


@router.post("/auth/totp/enroll/finish")
@_limiter.limit(_TOTP_IP_LIMIT)
async def totp_enroll_finish(
    request: Request, body: _TotpEnrollFinishIn, response: Response, db: AsyncSession = Depends(get_db)
):
    """Required enrolment, step 2: the first code turns 2FA on and only then opens a session."""

    user = await _setup_user(db, body.setup_session)
    if not user.get("totp_secret"):
        raise HTTPException(status_code=400, detail="Start the setup first.")
    if _account_locked("totp", str(user["id"]), _TOTP_FAILURES):
        raise _locked_out()
    if not pyotp.TOTP(user["totp_secret"]).verify(body.code, valid_window=1):
        _record_failure("totp", str(user["id"]), _TOTP_FAILURES)
        raise HTTPException(status_code=400, detail="That code did not work. Try the next one.")

    await db.execute(
        text("UPDATE warden_core.portal_users SET totp_enabled=TRUE, last_login_at = NOW() WHERE id = :id"),
        {"id": str(user["id"])},
    )
    await db.commit()
    log.info("portal: TOTP enrolled at sign-in for user %s", user["id"])
    await _record(request, user["tenant_id"], str(user["id"]), "auth.2fa_enabled")
    return await _open_session(request, response, user)


@router.post("/auth/totp/setup")
async def totp_setup(user: _PortalUser = Depends(require_portal_user), db: AsyncSession = Depends(get_db)):
    """Generate a new TOTP secret and return otpauth:// URI for QR code rendering."""
    import pyotp  # noqa: PLC0415

    row = await _get_user_by_id(db, user.user_id)
    if not row:
        raise HTTPException(status_code=404, detail="User not found.")
    if row.get("totp_enabled"):
        raise HTTPException(status_code=409, detail="TOTP is already enabled. Disable it first.")

    secret = pyotp.random_base32()
    totp   = pyotp.TOTP(secret)
    email  = row["email"]
    uri    = totp.provisioning_uri(name=email, issuer_name="Shadow Warden AI")

    # Store secret (not yet enabled — confirmed by /auth/totp/confirm)
    await db.execute(
        text("UPDATE warden_core.portal_users SET totp_secret=:s, totp_enabled=FALSE WHERE id=:id"),
        {"s": secret, "id": user.user_id},
    )
    await db.commit()
    return {"secret": secret, "otpauth_uri": uri}


@router.post("/auth/totp/confirm", status_code=200)
async def totp_confirm(
    request: Request,
    body: _TotpConfirmIn,
    user: _PortalUser = Depends(require_portal_user),
    db: AsyncSession = Depends(get_db),
):
    """Confirm the first TOTP code to activate 2FA on the account."""
    import pyotp  # noqa: PLC0415

    row = await _get_user_by_id(db, user.user_id)
    if not row or not row.get("totp_secret"):
        raise HTTPException(status_code=400, detail="Call /auth/totp/setup first.")
    if row.get("totp_enabled"):
        raise HTTPException(status_code=409, detail="TOTP already enabled.")

    totp = pyotp.TOTP(row["totp_secret"])
    if not totp.verify(body.code, valid_window=1):
        raise HTTPException(status_code=400, detail="Invalid code — try again.")

    await db.execute(
        text("UPDATE warden_core.portal_users SET totp_enabled=TRUE WHERE id=:id"),
        {"id": user.user_id},
    )
    await db.commit()
    log.info("portal: TOTP enabled for user %s", user.user_id)
    await _record(request, user.tenant_id, user.user_id, "auth.2fa_enabled")
    return {"totp_enabled": True}


@router.post("/auth/totp/disable", status_code=200)
@_limiter.limit(_STEP_UP_IP_LIMIT)
async def totp_disable(
    request: Request,
    body: _StepUpIn,
    user: _PortalUser = Depends(require_portal_user),
    db: AsyncSession = Depends(get_db),
):
    """Disable TOTP: needs the password and a current code or a recovery code."""
    row = await _get_user_by_id(db, user.user_id)
    if not row or not row.get("totp_enabled") or not row.get("totp_secret"):
        raise HTTPException(status_code=400, detail="TOTP is not enabled.")
    await _step_up(request, row, body.password, body.totp_code, body.recovery_code)

    await db.execute(
        text("UPDATE warden_core.portal_users SET totp_secret=NULL, totp_enabled=FALSE WHERE id=:id"),
        {"id": user.user_id},
    )
    await db.commit()
    await asyncio.to_thread(acct.delete_recovery_codes, user.user_id)
    log.info("portal: TOTP disabled for user %s", user.user_id)
    await _record(request, user.tenant_id, user.user_id, "auth.2fa_disabled")
    return {"totp_enabled": False}


@router.get("/auth/totp/status")
async def totp_status(
    user: _PortalUser = Depends(require_portal_user),
    db: AsyncSession = Depends(get_db),
):
    """Two-step sign-in status, recovery codes left, and the last password change."""
    row = await _current_user(db, user)
    return {
        "totp_enabled": bool(row.get("totp_enabled")),
        "recovery_codes_remaining": await asyncio.to_thread(acct.recovery_codes_remaining, user.user_id),
        "password_changed_at": await asyncio.to_thread(acct.password_changed_at, user.user_id),
    }


def _signed_out(detail: str) -> JSONResponse:
    gone = JSONResponse({"detail": detail}, status_code=401)
    gone.delete_cookie(key=_COOKIE_NAME)
    return gone


async def _session_of(request: Request, claims: dict, tenant_id: str) -> str | None:
    """The live session a refresh token belongs to, or None when it was signed out."""
    uid, sid = claims["sub"], str(claims.get("sid") or "")
    client = _client(request)
    if sid:
        return sid if await asyncio.to_thread(acct.touch_session, sid, uid, client) else None
    return await asyncio.to_thread(
        acct.adopt_legacy_session, uid, tenant_id, str(claims.get("jti") or ""), client)


@router.post("/auth/refresh", response_model=_TokenOut)
async def refresh_token(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    refresh: str | None = Cookie(None, alias=_COOKIE_NAME),
):
    if not refresh:
        raise HTTPException(status_code=401, detail="No refresh token.")
    claims = _decode_token(refresh)
    if claims.get("type") != "refresh":
        raise HTTPException(status_code=401, detail="Not a refresh token.")

    user = await _get_user_by_id(db, claims["sub"])
    if not user:
        raise HTTPException(status_code=401, detail="User not found.")
    # A refresh cookie issued before two-step sign-in was required must not
    # outlive the rule: without an authenticator the account signs in again,
    # which takes it through enrolment.
    if not user.get("totp_enabled"):
        return _signed_out("Two-step sign-in is required. Sign in again.")
    sid = await _session_of(request, claims, user["tenant_id"])
    if not sid:
        return _signed_out("This session was signed out.")

    _set_refresh_cookie(response, _issue_refresh_token(str(user["id"]), sid))
    access = _issue_access_token(str(user["id"]), user["tenant_id"], user["role"], sid)
    return _TokenOut(access_token=access, expires_in=_ACCESS_TTL_MIN * 60)


@router.post("/auth/logout", status_code=204)
async def logout(
    request: Request,
    response: Response,
    refresh: str | None = Cookie(None, alias=_COOKIE_NAME),
):
    """Clear the cookie and revoke its session, so a copy of the cookie is useless too."""
    response.delete_cookie(_COOKIE_NAME)
    if not refresh:
        return
    try:
        claims = _decode_token(refresh)
    except HTTPException:
        return  # expired or forged: there is nothing to revoke
    if claims.get("type") != "refresh":
        return
    uid, sid = claims["sub"], str(claims.get("sid") or "")
    if not sid:
        sid = await asyncio.to_thread(
            acct.adopt_legacy_session, uid, "", str(claims.get("jti") or ""), _client(request)) or ""
    if not sid:
        return
    tenant_id = await asyncio.to_thread(acct.session_tenant, sid, uid)
    if await asyncio.to_thread(acct.revoke_session, uid, sid) and tenant_id:
        await _record(request, tenant_id, uid, "auth.logout")


@router.post("/auth/forgot-password", status_code=202)
@_limiter.limit(_RECOVERY_IP_LIMIT)
async def forgot_password(
    request: Request, body: _ForgotPasswordIn, db: AsyncSession = Depends(get_db)
):
    """Generate a reset token (email delivery is out-of-scope for v1 — token returned in response)."""
    user = await _get_user_by_email(db, body.email.lower())
    if not user:
        return {"detail": "If the email exists, a reset link has been sent."}
    token = secrets.token_urlsafe(32)
    expires = datetime.now(UTC) + timedelta(hours=1)
    await db.execute(
        text("UPDATE warden_core.portal_users SET reset_token=:t, reset_expires=:e WHERE id=:id"),
        {"t": _reset_token_hash(token), "e": expires, "id": str(user["id"])},
    )
    await db.commit()
    await _send_password_reset_email(body.email.lower(), token)
    return {"detail": "If the email exists, a reset link has been sent."}


@router.post("/auth/reset-password", status_code=200)
@_limiter.limit(_RECOVERY_IP_LIMIT)
async def reset_password(
    request: Request, body: _ResetPasswordIn, db: AsyncSession = Depends(get_db)
):
    row = await db.execute(
        text("SELECT * FROM warden_core.portal_users WHERE reset_token = :t"),
        {"t": _reset_token_hash(body.token)},
    )
    user = row.mappings().first()
    if not user:
        raise HTTPException(status_code=400, detail="Invalid or expired reset token.")
    expires = user["reset_expires"]
    if expires and expires < datetime.now(UTC):
        raise HTTPException(status_code=400, detail="Reset token expired.")
    require_strong(body.new_password, str(user.get("email") or ""))
    pw_hash = bcrypt.hashpw(body.new_password.encode(), bcrypt.gensalt()).decode()
    # Revoke first: if the write below fails the person only has to sign in again,
    # the other order could leave an intruder's session alive.
    await asyncio.to_thread(acct.revoke_other_sessions, str(user["id"]))
    await db.execute(
        text("""
            UPDATE warden_core.portal_users
            SET password_hash=:pw, reset_token=NULL, reset_expires=NULL
            WHERE id=:id
        """),
        {"pw": pw_hash, "id": str(user["id"])},
    )
    await db.commit()
    await _after_password_change(str(user["id"]))
    await _record(request, str(user.get("tenant_id") or ""), str(user["id"]), "auth.password_changed")
    return {"detail": "Password reset successfully."}


# ── /me ───────────────────────────────────────────────────────────────────────

@router.get("/me")
async def get_me(
    me: _PortalUser = Depends(require_portal_user),
    db: AsyncSession = Depends(get_db),
):
    user = await _get_user_by_id(db, me.user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    return {
        "user_id":      str(user["id"]),
        "email":        user["email"],
        "display_name": user["display_name"],
        "tenant_id":    user["tenant_id"],
        "role":         user["role"],
        "notify_high":  user["notify_high"],
        "notify_block": user["notify_block"],
        "created_at":   user["created_at"].isoformat() if user["created_at"] else None,
        "last_login_at": user["last_login_at"].isoformat() if user["last_login_at"] else None,
    }


@router.patch("/me")
async def patch_me(
    body: _PatchMeIn,
    me: _PortalUser = Depends(require_portal_user),
    db: AsyncSession = Depends(get_db),
):
    updates: dict[str, Any] = {}
    if body.display_name is not None:
        updates["display_name"] = body.display_name
    if body.notify_high is not None:
        updates["notify_high"] = body.notify_high
    if body.notify_block is not None:
        updates["notify_block"] = body.notify_block
    if not updates:
        raise HTTPException(status_code=422, detail="No fields to update.")

    set_clause = safe_set_clause(updates, _PORTAL_USER_UPDATE_COLS)
    updates["id"] = me.user_id
    await db.execute(
        text(f"UPDATE warden_core.portal_users SET {set_clause} WHERE id = :id"),  # nosemgrep: avoid-sqlalchemy-text -- set_clause is allowlisted, values bound
        updates,
    )
    await db.commit()
    return {"detail": "Updated."}


@router.post("/me/change-password")
@_limiter.limit(_STEP_UP_IP_LIMIT)
async def change_password(
    request: Request,
    body: _ChangePasswordIn,
    me: _PortalUser = Depends(require_portal_user),
    db: AsyncSession = Depends(get_db),
):
    if _account_locked("totp", me.user_id, _TOTP_FAILURES):
        raise _locked_out()
    user = await _get_user_by_id(db, me.user_id)
    if not user or not _password_ok(user, body.current_password):
        _record_failure("totp", me.user_id, _TOTP_FAILURES)
        raise HTTPException(status_code=401, detail="Current password incorrect.")
    require_strong(body.new_password, str(user.get("email") or ""))
    pw_hash = bcrypt.hashpw(body.new_password.encode(), bcrypt.gensalt()).decode()
    revoked = await asyncio.to_thread(acct.revoke_other_sessions, me.user_id, me.session_id)
    await db.execute(
        text("UPDATE warden_core.portal_users SET password_hash=:pw WHERE id=:id"),
        {"pw": pw_hash, "id": me.user_id},
    )
    await db.commit()
    await _after_password_change(me.user_id, me.session_id)
    await _record(request, me.tenant_id, me.user_id, "auth.password_changed")
    return {"detail": "Password changed.", "sessions_revoked": revoked}


# ── Recovery codes, sessions, activity, preferences ──────────────────────────

@router.post("/me/2fa/recovery-codes/regenerate")
@_limiter.limit(_STEP_UP_IP_LIMIT)
async def regenerate_recovery_codes(
    request: Request,
    body: _RegenerateCodesIn,
    response: Response,
    me: _PortalUser = Depends(require_portal_user),
    db: AsyncSession = Depends(get_db),
):
    """Eight new single-use codes, shown once. Every earlier code stops working."""
    user = await _current_user(db, me)
    if not user.get("totp_enabled"):
        raise HTTPException(status_code=409, detail="Turn on two-step sign-in first.")
    await _step_up(request, user, body.password, body.totp_code, None)
    try:
        codes = await asyncio.to_thread(acct.replace_recovery_codes, me.user_id)
    except InsecureKeyError as exc:
        raise HTTPException(status_code=503, detail="Recovery codes are not available.") from exc
    await _record(request, me.tenant_id, me.user_id, "auth.recovery_codes_regenerated")
    response.headers["Cache-Control"] = "no-store"
    return {"recovery_codes": codes}


@router.get("/me/sessions")
async def list_my_sessions(me: _PortalUser = Depends(require_portal_user)):
    return await asyncio.to_thread(acct.list_sessions, me.user_id, me.session_id)


@router.post("/me/sessions/revoke-others")
async def revoke_my_other_sessions(request: Request, me: _PortalUser = Depends(require_portal_user)):
    if not me.session_id:
        raise HTTPException(status_code=409, detail="Sign in again, then retry.")
    revoked = await asyncio.to_thread(acct.revoke_other_sessions, me.user_id, me.session_id)
    await _record(request, me.tenant_id, me.user_id, "auth.other_sessions_revoked")
    return {"revoked": revoked}


@router.delete("/me/sessions/{session_id}", status_code=204)
async def revoke_my_session(
    session_id: str, request: Request, me: _PortalUser = Depends(require_portal_user)
):
    if session_id == me.session_id:
        raise HTTPException(status_code=409, detail="This is the session you are using. Sign out instead.")
    # Scoped to the caller: someone else's session id reads as not found.
    if not await asyncio.to_thread(acct.revoke_session, me.user_id, session_id):
        raise HTTPException(status_code=404, detail="Session not found.")
    await _record(request, me.tenant_id, me.user_id, "auth.session_revoked")


@router.get("/me/security/audit-log")
async def my_security_activity(
    limit: int = Query(25, ge=1, le=100),
    me: _PortalUser = Depends(require_portal_user),
):
    return await asyncio.to_thread(acct.list_events, me.tenant_id, me.user_id, limit)


@router.get("/me/preferences")
async def get_my_preferences(me: _PortalUser = Depends(require_portal_user)):
    prefs, saved = await asyncio.to_thread(acct.get_preferences, me.user_id)
    return {"preferences": prefs.model_dump(), "saved": saved}


@router.put("/me/preferences")
@_limiter.limit("60/minute")
async def put_my_preferences(
    request: Request,
    body: acct.Preferences,
    me: _PortalUser = Depends(require_portal_user),
):
    await asyncio.to_thread(acct.save_preferences, me.user_id, me.tenant_id, body)
    return {"preferences": body.model_dump(), "saved": True}


# ── Data export + account closure (GDPR Art. 15/17/20) ───────────────────────

EXPORT_SCHEMA_VERSION = 2


@router.post("/me/export")
@_limiter.limit(_STEP_UP_IP_LIMIT)
async def export_me(
    request: Request,
    body: _StepUpIn,
    response: Response,
    me: _PortalUser = Depends(require_portal_user),
    db: AsyncSession = Depends(get_db),
):
    """Everything held for this account, after step-up; three downloads an hour per tenant."""
    quota, key = parse_limit(_EXPORT_LIMIT), _account_key("export", me.tenant_id)
    too_many = HTTPException(
        status_code=429, detail="Export limit reached. Try again later.", headers={"Retry-After": "3600"})
    user = await _current_user(db, me)
    # Looked at before the step-up so a recovery code is not spent on a refusal,
    # counted after it so a wrong password does not use up a download.
    if not _quota(_limiter.limiter.test, quota, key):
        raise too_many
    await _step_up(request, user, body.password, body.totp_code, body.recovery_code)
    if not _quota(_limiter.limiter.hit, quota, key):
        raise too_many

    store = await asyncio.to_thread(export_tenant, me.tenant_id)
    prefs, _ = await asyncio.to_thread(acct.get_preferences, me.user_id)
    await _record(request, me.tenant_id, me.user_id, "account.export_downloaded")
    activity = await asyncio.to_thread(acct.list_events, me.tenant_id, me.user_id, acct.AUDIT_KEEP)
    response.headers["Cache-Control"] = "no-store"
    return {
        "schema_version": EXPORT_SCHEMA_VERSION,
        "account": {
            "email": user["email"], "display_name": user["display_name"],
            "tenant_id": user["tenant_id"], "role": user["role"],
            "created_at": user["created_at"].isoformat() if user["created_at"] else None,
        },
        "preferences": prefs.model_dump(),
        "security_activity": activity,
        **store,
    }


def _quota(check: Any, limit: Any, key: str) -> bool:
    try:
        return bool(check(limit, "portal-export", key))
    except Exception as exc:  # no quota store, no export
        log.error("portal: export quota unavailable: %s", type(exc).__name__)
        raise HTTPException(status_code=503, detail="Export is unavailable. Try again.") from exc


@router.post("/me/close")
@_limiter.limit(_LOGIN_IP_LIMIT)
async def close_account(
    request: Request,
    body: _CloseAccountIn,
    response: Response,
    me: _PortalUser = Depends(require_portal_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Close the account at once. Password and second factor are asked again, so a
    stolen session alone cannot do it. The last owner of a tenant takes the
    tenant's store data with it (warden.m2m_store.closure) and its API keys;
    anyone else only removes their own login.
    """
    if body.confirm != "DELETE":
        raise HTTPException(status_code=422, detail='Type DELETE to confirm.')
    user = await _current_user(db, me)
    await _step_up(request, user, body.password, body.totp_code, body.recovery_code)

    others = (await db.execute(
        text("SELECT COUNT(*) AS n FROM warden_core.portal_users WHERE tenant_id=:tid AND id<>:id"),
        {"tid": me.tenant_id, "id": me.user_id},
    )).mappings().first()
    last_owner = me.role == "owner" and not (others and others["n"])

    removed: dict[str, int] = {}
    if last_owner:
        removed = await asyncio.to_thread(purge_tenant, me.tenant_id)
        await db.execute(text("DELETE FROM warden_core.portal_api_keys WHERE tenant_id=:tid"),
                         {"tid": me.tenant_id})
        await asyncio.to_thread(acct.purge_tenant_audit, me.tenant_id)
    else:
        # Keys this person made stay with the tenant; only the reference to them goes.
        await db.execute(text("UPDATE warden_core.portal_api_keys SET created_by=NULL WHERE created_by=:id"),
                         {"id": me.user_id})
    await asyncio.to_thread(acct.purge_user, me.user_id)
    await db.execute(text("DELETE FROM warden_core.portal_users WHERE id=:id"), {"id": me.user_id})
    await db.commit()

    response.delete_cookie(_COOKIE_NAME)
    log.info("portal: account closed [tenant=%s last_owner=%s store_rows=%d]",
             me.tenant_id, last_owner, sum(removed.values()))
    return {"closed": True, "store_data_removed": last_owner}


# ── /keys ─────────────────────────────────────────────────────────────────────

def _key_admin(me: _PortalUser) -> None:
    if me.role not in ("owner", "admin"):
        raise HTTPException(status_code=403, detail="API keys need an owner or admin.")


def _key_quota(tenant_id: str, *, revoke: bool = False) -> None:
    """Issuing and rolling share 20/min; revoking has its own bucket so an exhausted one never blocks it."""
    try:
        if revoke:
            store_quota.enforce("api-keys-revoke", tenant_id, "-", ((60, 30),))
        else:
            store_quota.enforce("api-keys", tenant_id, "-", ((60, 20),))
    except store_quota.StoreQuotaError as exc:
        raise HTTPException(status_code=429, detail="Too many key changes. Try again shortly.",
                            headers={"Retry-After": str(exc.retry_after)}) from exc


@router.get("/keys")
async def list_keys(
    me: _PortalUser = Depends(require_portal_user),
    db: AsyncSession = Depends(get_db),
):
    """
    Scoped keys, then keys issued before them. Those older keys never
    authenticated; they show as ``reissue`` until the seller revokes them.
    """
    keys = await asyncio.to_thread(scoped.list_keys, me.tenant_id)
    rows = await db.execute(
        text("""
            SELECT id, label, key_prefix, active, created_at
            FROM warden_core.portal_api_keys
            WHERE tenant_id = :tid
            ORDER BY created_at DESC
        """),
        {"tid": me.tenant_id},
    )
    return keys + [
        {
            "id": str(r["id"]), "name": r["label"], "env": "live", "key_prefix": r["key_prefix"],
            "scopes": [], "restricted_store_id": None, "restricted_store_name": None,
            "created_at": r["created_at"].isoformat() if r["created_at"] else None,
            "last_used_at": None, "expires_at": None, "grace_expires_at": None,
            "status": "reissue" if r["active"] else "revoked",
        }
        for r in rows.mappings().all()
    ]


@router.post("/keys", status_code=201)
async def create_key(
    request: Request,
    body: scoped.CreateScopedApiKeyRequest,
    response: Response,
    me: _PortalUser = Depends(require_portal_user),
):
    """A new scoped key. The plaintext is in this answer and nowhere else."""
    _key_admin(me)
    _key_quota(me.tenant_id)
    try:
        made = await asyncio.to_thread(scoped.create_key, me.tenant_id, body)
    except StoreNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Store not found.") from exc
    except scoped.KeyStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except InsecureKeyError as exc:
        raise HTTPException(status_code=503, detail="API keys are not available.") from exc
    await _record(request, me.tenant_id, me.user_id, "apikey.created", made["key_prefix"])
    response.headers["Cache-Control"] = "no-store"
    return made


@router.post("/keys/{key_id}/roll", status_code=201)
async def roll_key(
    key_id: str,
    request: Request,
    body: scoped.RollApiKeyRequest,
    response: Response,
    me: _PortalUser = Depends(require_portal_user),
):
    """Replace a key; the old one keeps working for the chosen grace window."""
    _key_admin(me)
    _key_quota(me.tenant_id)
    try:
        made = await asyncio.to_thread(scoped.roll_key, me.tenant_id, key_id, body.grace_period_hours)
    except scoped.KeyNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Key not found.") from exc
    except scoped.KeyStateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except InsecureKeyError as exc:
        raise HTTPException(status_code=503, detail="API keys are not available.") from exc
    await _record(request, me.tenant_id, me.user_id, "apikey.rolled", made.pop("replaced_prefix"))
    response.headers["Cache-Control"] = "no-store"
    return made


@router.patch("/keys/{key_id}")
async def patch_key(
    key_id: str,
    body: _PatchKeyIn,
    me: _PortalUser = Depends(require_portal_user),
    db: AsyncSession = Depends(get_db),
):
    updates: dict[str, Any] = {}
    if body.label is not None:
        updates["label"] = body.label
    if body.rate_limit is not None:
        updates["rate_limit"] = body.rate_limit
    if not updates:
        raise HTTPException(status_code=422, detail="No fields to update.")
    set_clause = safe_set_clause(updates, _PORTAL_KEY_UPDATE_COLS)
    updates.update({"id": key_id, "tid": me.tenant_id})
    await db.execute(
        text(f"UPDATE warden_core.portal_api_keys SET {set_clause} WHERE id=:id AND tenant_id=:tid"),  # nosemgrep: avoid-sqlalchemy-text -- set_clause is allowlisted, values bound
        updates,
    )
    await db.commit()
    return {"detail": "Updated."}


@router.delete("/keys/{key_id}", status_code=204)
async def revoke_key(
    key_id: str,
    request: Request,
    me: _PortalUser = Depends(require_portal_user),
    db: AsyncSession = Depends(get_db),
):
    _key_admin(me)
    _key_quota(me.tenant_id, revoke=True)
    prefix = await asyncio.to_thread(scoped.revoke_key, me.tenant_id, key_id)
    if prefix is not None:
        await _record(request, me.tenant_id, me.user_id, "apikey.revoked", prefix)
        return
    row = await db.execute(
        text("SELECT key_hash FROM warden_core.portal_api_keys WHERE id=:id AND tenant_id=:tid"),
        {"id": key_id, "tid": me.tenant_id},
    )
    key = row.mappings().first()
    if not key:
        raise HTTPException(status_code=404, detail="Key not found.")
    await db.execute(
        text("""
            UPDATE warden_core.portal_api_keys
            SET active=false, revoked_at=NOW()
            WHERE id=:id AND tenant_id=:tid
        """),
        {"id": key_id, "tid": me.tenant_id},
    )
    await db.commit()
    _reload_keys_file(me.tenant_id, key["key_hash"], 0, revoke=True)
    log.info("portal: API key revoked [tenant=%s key_id=%s]", me.tenant_id, key_id)
    await _record(request, me.tenant_id, me.user_id, "apikey.revoked")


# ── /stats ────────────────────────────────────────────────────────────────────

def _load_tenant_logs(tenant_id: str, days: int = 30) -> list[dict]:
    """Read NDJSON log filtered by tenant_id. Returns last `days` days of entries."""
    from warden.analytics.logger import load_entries
    entries = load_entries(days=days)
    return [e for e in entries if e.get("tenant_id") == tenant_id or tenant_id == "default"]


@router.get("/stats/summary")
async def stats_summary(me: _PortalUser = Depends(require_portal_user)):
    entries = _load_tenant_logs(me.tenant_id, days=30)
    total   = len(entries)
    blocked = sum(1 for e in entries if not e.get("allowed", True))
    allowed = total - blocked
    risk_dist: dict[str, int] = {"low": 0, "medium": 0, "high": 0, "block": 0}
    for e in entries:
        lvl = e.get("risk_level", "low")
        if lvl in risk_dist:
            risk_dist[lvl] += 1
    return {
        "total":         total,
        "blocked":       blocked,
        "allowed":       allowed,
        "risk_dist":     risk_dist,
        "period_days":   30,
    }


@router.get("/stats/daily")
async def stats_daily(
    days: int = 30,
    me: _PortalUser = Depends(require_portal_user),
):
    entries = _load_tenant_logs(me.tenant_id, days=days)
    # Group by date
    from collections import defaultdict
    buckets: dict[str, dict[str, int]] = defaultdict(lambda: {"total": 0, "blocked": 0, "allowed": 0})
    for e in entries:
        # `ts`, not `timestamp` — the journal has never written the latter, so
        # this sliced an empty string, hit the `continue` below on every entry,
        # and the endpoint returned [] for every tenant on every call.
        #
        # Only a string is sliced. `str(epoch_float)[:10]` would produce a
        # truthy non-date like "1754821234", which passes the guard below and
        # becomes a junk bucket key in the chart — worse than skipping the row.
        _raw_ts = e.get("ts")
        ts = _raw_ts[:10] if isinstance(_raw_ts, str) else ""  # YYYY-MM-DD
        if not ts:
            continue
        buckets[ts]["total"] += 1
        if not e.get("allowed", True):
            buckets[ts]["blocked"] += 1
        else:
            buckets[ts]["allowed"] += 1
    return [
        {"date": d, **v}
        for d, v in sorted(buckets.items())
    ]


@router.get("/stats/flags")
async def stats_flags(me: _PortalUser = Depends(require_portal_user)):
    entries = _load_tenant_logs(me.tenant_id, days=30)
    from collections import Counter
    counter: Counter[str] = Counter()
    for e in entries:
        for flag in e.get("flags", []):
            counter[flag] += 1
    return [{"flag": f, "count": c} for f, c in counter.most_common(10)]


# ── /billing placeholder ──────────────────────────────────────────────────────

@router.get("/billing")
async def billing(
    me: _PortalUser = Depends(require_portal_user),
    db: AsyncSession = Depends(get_db),
):
    period = datetime.now(UTC).strftime("%Y-%m")
    row = await db.execute(
        text("""
            SELECT requests, cost_usd
            FROM warden_core.billing_usage
            WHERE tenant_id=:tid AND period=:p
        """),
        {"tid": me.tenant_id, "p": period},
    )
    usage = row.mappings().first()
    return {
        "plan":              "Starter",
        "period":            period,
        "requests_used":     usage["requests"] if usage else 0,
        "requests_quota":    10000,
        "cost_usd":          float(usage["cost_usd"]) if usage else 0.0,
        "billing_portal_url": None,  # use /subscription/portal for Lemon Squeezy
    }


# ── /waitlist (public — no auth) ──────────────────────────────────────────────

_ALLOWED_MODULES = {
    "secret-redactor",
    "semantic-guard",
    "obfuscation-decoder",
    "gdpr-tools",
    "impact-calculator",
}


@router.post("/waitlist", status_code=201)
async def waitlist_signup(
    body: _WaitlistIn,
    db:   AsyncSession = Depends(get_db),
):
    """Public endpoint — no auth required.  Stores early-access signups."""
    modules = [m for m in body.modules if m in _ALLOWED_MODULES]

    try:
        await db.execute(
            text("""
                INSERT INTO warden_core.waitlist (email, full_name, company, modules)
                VALUES (:email, :name, :company, :modules)
                ON CONFLICT (email) DO UPDATE
                    SET full_name = EXCLUDED.full_name,
                        company   = EXCLUDED.company,
                        modules   = EXCLUDED.modules
            """),
            {
                "email":   body.email.lower(),
                "name":    body.full_name,
                "company": body.company or None,
                "modules": modules,
            },
        )
        await db.commit()
    except Exception as exc:
        log.warning("waitlist insert failed: %s", exc)
        raise HTTPException(status_code=500, detail="Registration failed, please try again.") from exc

    log.info("waitlist signup: %s modules=%s", body.email, modules)
    return {"status": "ok", "message": "You're on the list! We'll be in touch soon."}


# ── /cert/apply (public — no auth) ────────────────────────────────────────────

_PILOT_COHORT   = "pilot-2025"
_PILOT_CAPACITY = 15


@router.post("/cert/apply", status_code=201, include_in_schema=False)
async def cert_apply(
    body: _CertApplyIn,
    db:   AsyncSession = Depends(get_db),
):
    """Public endpoint — no auth required.  Accepts Red Team Certification applications."""
    # Check cohort capacity
    row = await db.execute(
        text("""
            SELECT COUNT(*) AS cnt
            FROM warden_core.cert_applications
            WHERE cohort = :c AND status NOT IN ('rejected')
        """),
        {"c": _PILOT_COHORT},
    )
    _first = row.mappings().first()
    count = int(_first["cnt"]) if _first else 0
    status_val = "waitlist" if count >= _PILOT_CAPACITY else "pending"

    try:
        await db.execute(
            text("""
                INSERT INTO warden_core.cert_applications
                    (full_name, email, company, role, experience, motivation,
                     linkedin_url, github_url, cohort, status)
                VALUES
                    (:name, :email, :company, :role, :exp, :motivation,
                     :linkedin, :github, :cohort, :status)
                ON CONFLICT (email) DO UPDATE
                    SET full_name    = EXCLUDED.full_name,
                        company      = EXCLUDED.company,
                        role         = EXCLUDED.role,
                        experience   = EXCLUDED.experience,
                        motivation   = EXCLUDED.motivation,
                        linkedin_url = EXCLUDED.linkedin_url,
                        github_url   = EXCLUDED.github_url,
                        applied_at   = NOW()
            """),
            {
                "name":       body.full_name,
                "email":      body.email.lower(),
                "company":    body.company or None,
                "role":       body.role,
                "exp":        body.experience,
                "motivation": body.motivation,
                "linkedin":   body.linkedin_url or None,
                "github":     body.github_url or None,
                "cohort":     _PILOT_COHORT,
                "status":     status_val,
            },
        )
        await db.commit()
    except Exception as exc:
        log.warning("cert apply failed: %s", exc)
        raise HTTPException(status_code=500, detail="Application failed, please try again.") from exc

    log.info("cert application: %s status=%s cohort=%s", body.email, status_val, _PILOT_COHORT)
    if status_val == "waitlist":
        return {
            "status":   "waitlist",
            "message":  "Pilot cohort is full — you're on the waitlist. We'll notify you when a seat opens.",
        }
    return {
        "status":  "ok",
        "message": "Application received! Our team will review it within 48 hours.",
    }


# ── Slack Connect (Task 17) ───────────────────────────────────────────────────
# Every route takes the portal session first, so an anonymous caller gets 401
# before anything about the server's Slack setup is revealed.

# Slack's refusals the seller can act on: (status, code, what to do).
_SLACK_ERRORS = {
    "not_paid": ("paid_teams_only", "Slack Connect needs a paid Slack plan."),
    "paid_teams_only": ("paid_teams_only", "Slack Connect needs a paid Slack plan."),
    "restricted_action": ("restricted_action", "Your Slack workspace settings do not allow this."),
    "missing_scope": ("missing_scope", "Reconnect Slack to grant the missing permission."),
    "not_in_channel": ("not_in_channel", "Invite the app to that channel in Slack, then try again."),
    "channel_not_found": ("channel_not_found", "That channel no longer exists or the app cannot see it."),
    "name_taken": ("name_taken", "A channel with that name already exists. Choose another topic."),
    "token_revoked": ("token_revoked", "Slack access was revoked. Connect the workspace again."),
    "account_inactive": ("token_revoked", "Slack access was revoked. Connect the workspace again."),
    "invalid_auth": ("token_revoked", "Slack access was revoked. Connect the workspace again."),
    "opt_in_not_pending": ("opt_in_not_pending", "This request is not waiting for an invite."),
}


def _slack_manager(me: _PortalUser) -> None:
    if me.role not in ("owner", "admin"):
        raise HTTPException(status_code=403, detail="Slack settings need an owner or admin.")


def _slack_quota(tenant_id: str, scope: str, per_minute: int) -> None:
    try:
        store_quota.enforce(f"slack-api-{scope}", tenant_id, "-", ((60, per_minute),))
    except store_quota.StoreQuotaError as exc:
        raise HTTPException(status_code=429, detail="Too many Slack requests. Try again shortly.",
                            headers={"Retry-After": str(exc.retry_after)}) from exc


async def _slack(fn, *args):
    try:
        return await asyncio.to_thread(fn, *args)
    except slack.SlackUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except slack.SlackNotConnectedError as exc:
        raise HTTPException(status_code=409, detail={"code": "not_connected", "message": str(exc)}) from exc
    except slack.OAuthStateError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except StoreNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Not found.") from exc
    except orq.OrderRequestUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except slack.SlackError as exc:
        known = _SLACK_ERRORS.get(exc.code)
        if known:
            raise HTTPException(status_code=409, detail={"code": known[0], "message": known[1]}) from exc
        raise HTTPException(status_code=502, detail={
            "code": "slack_error", "message": "Slack did not accept the request. Try again."}) from exc


@router.get("/integrations/slack/status")
async def slack_status(me: _PortalUser = Depends(require_portal_user)):
    _slack_quota(me.tenant_id, "status", 60)
    return await _slack(slack.status, me.tenant_id)


@router.post("/integrations/slack/oauth/start")
async def slack_oauth_start(me: _PortalUser = Depends(require_portal_user)):
    _slack_manager(me)
    _slack_quota(me.tenant_id, "oauth", 10)
    return {"authorize_url": await _slack(slack.oauth_start, me.tenant_id, me.user_id)}


@router.post("/integrations/slack/oauth/exchange")
async def slack_oauth_exchange(
    request: Request, body: slack.SlackOAuthExchange, me: _PortalUser = Depends(require_portal_user),
):
    _slack_manager(me)
    _slack_quota(me.tenant_id, "oauth", 10)
    team_name = await _slack(slack.oauth_exchange, me.tenant_id, me.user_id, body)
    await _record(request, me.tenant_id, me.user_id, "slack.workspace_connected")
    return {"connected": True, "team_name": team_name}


@router.delete("/integrations/slack/disconnect")
async def slack_disconnect(request: Request, me: _PortalUser = Depends(require_portal_user)):
    _slack_manager(me)
    _slack_quota(me.tenant_id, "oauth", 10)
    if await _slack(slack.disconnect, me.tenant_id):
        await _record(request, me.tenant_id, me.user_id, "slack.workspace_disconnected")
    return {"connected": False}


@router.get("/integrations/slack/channels")
async def slack_channels(me: _PortalUser = Depends(require_portal_user)):
    _slack_manager(me)
    _slack_quota(me.tenant_id, "channels", 30)
    return {"channels": await _slack(slack.list_channels, me.tenant_id)}


@router.put("/integrations/slack/routing")
async def slack_routing(
    body: slack.SlackChannelRoutingUpdate, me: _PortalUser = Depends(require_portal_user),
):
    _slack_manager(me)
    _slack_quota(me.tenant_id, "routing", 30)
    return await _slack(slack.save_routing, me.tenant_id, body)


@router.post("/integrations/slack/test-message")
async def slack_test_message(
    body: slack.SlackTestMessageRequest, me: _PortalUser = Depends(require_portal_user),
):
    _slack_manager(me)
    _slack_quota(me.tenant_id, "test", 5)
    await _slack(slack.send_test, me.tenant_id, body.channel_id)
    return {"sent": True}


@router.post("/integrations/slack/connect-deal-room", status_code=201)
async def slack_deal_room(
    body: slack.SlackConnectDealRoomInviteRequest, me: _PortalUser = Depends(require_portal_user),
):
    _slack_manager(me)
    _slack_quota(me.tenant_id, "deal-room", 10)
    return await _slack(slack.connect_deal_room, me.tenant_id, body)


@router.post("/integrations/slack/refresh-plan")
async def slack_refresh_plan(me: _PortalUser = Depends(require_portal_user)):
    _slack_manager(me)
    _slack_quota(me.tenant_id, "refresh-plan", 10)
    return await _slack(slack.refresh_plan, me.tenant_id)


@router.get("/integrations/slack/pending-approvals")
async def slack_pending_approvals(me: _PortalUser = Depends(require_portal_user)):
    _slack_manager(me)
    _slack_quota(me.tenant_id, "pending", 10)
    return {"requests": await _slack(slack_optin.pending, me.tenant_id)}


@router.post("/integrations/slack/order-requests/{order_request_id}/approve-connect")
async def slack_approve_connect(
    order_request_id: str, request: Request, body: slack_optin.ApproveConnect | None = None,
    me: _PortalUser = Depends(require_portal_user),
):
    _slack_manager(me)
    _slack_quota(me.tenant_id, "approve", 10)
    result = await _slack(slack_optin.approve, me.tenant_id, order_request_id,
                          body.channel_name if body else None)
    await _record(request, me.tenant_id, me.user_id, "slack.deal_room_approved")
    return result


@router.post("/integrations/slack/order-requests/{order_request_id}/dismiss-connect")
async def slack_dismiss_connect(order_request_id: str, me: _PortalUser = Depends(require_portal_user)):
    _slack_manager(me)
    _slack_quota(me.tenant_id, "approve", 10)
    await _slack(slack_optin.dismiss, me.tenant_id, order_request_id)
    return {"state": "DISMISSED"}


# ── Hosted checkout settings (Task 18) ────────────────────────────────────────

async def _checkout(me: _PortalUser, fn, *args):
    if me.role not in ("owner", "admin"):
        raise HTTPException(status_code=403, detail="Payment settings need an owner or admin.")
    try:
        store_quota.enforce("checkout-config", me.tenant_id, "-", ((60, 20),))
    except store_quota.StoreQuotaError as exc:
        raise HTTPException(status_code=429, detail="Too many requests. Try again shortly.",
                            headers={"Retry-After": str(exc.retry_after)}) from exc
    try:
        return await asyncio.to_thread(fn, *args)
    except StoreNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Not found.") from exc
    except native_checkout.CheckoutError as exc:
        raise HTTPException(status_code=exc.status,
                            detail={"code": exc.code, "message": exc.message}) from exc


@router.get("/stores/{store_id}/payment-config")
async def get_payment_config(store_id: str, me: _PortalUser = Depends(require_portal_user)):
    return await _checkout(me, native_checkout.get_config, store_id, me.tenant_id)


@router.put("/stores/{store_id}/payment-config")
async def put_payment_config(store_id: str, request: Request,
                             me: _PortalUser = Depends(require_portal_user)):
    # Validated here: the app's own 422 answer repeats the rejected input, and this input holds keys.
    try:
        body = native_checkout.PaymentConfigIn.model_validate(await request.json())
    except ValueError:
        raise HTTPException(status_code=422, detail="Check the payment settings.") from None
    result = await _checkout(me, native_checkout.put_config, store_id, me.tenant_id, body)
    await asyncio.to_thread(ai_feeds.invalidate_store, store_id)
    await _record(request, me.tenant_id, me.user_id, "store.payment_config_updated")
    return result


@router.delete("/stores/{store_id}/payment-config", status_code=204)
async def delete_payment_config(store_id: str, request: Request,
                                me: _PortalUser = Depends(require_portal_user)):
    await _checkout(me, native_checkout.delete_config, store_id, me.tenant_id)
    await asyncio.to_thread(ai_feeds.invalidate_store, store_id)
    await _record(request, me.tenant_id, me.user_id, "store.payment_config_removed")


@router.get("/stores/{store_id}/paid-orders")
async def list_paid_orders(store_id: str, me: _PortalUser = Depends(require_portal_user)):
    return {"orders": await _checkout(me, native_checkout.paid_orders, store_id, me.tenant_id)}


@router.get("/stores/{store_id}/refunded-orders")
async def list_refunded_orders(store_id: str, offset: int = Query(0, ge=0, le=1_000_000),
                               me: _PortalUser = Depends(require_portal_user)):
    """Wholly refunded orders and what the refund did, so the seller checks each for a return. Paged."""
    return await _checkout(me, native_checkout.refunded_orders, store_id, me.tenant_id, offset)


# ── Product studio: variants, identifier, duplicate, feed preview (Task 19A) ──

async def _studio(me: _PortalUser, store_id: str, fn, *args, changes: bool = False):
    if me.role not in ("owner", "admin"):
        raise HTTPException(status_code=403, detail="Store changes need an owner or admin.")
    try:
        store_quota.enforce("product-studio", me.tenant_id, "-", ((60, 120),))
    except store_quota.StoreQuotaError as exc:
        raise HTTPException(status_code=429, detail="Too many requests. Try again shortly.",
                            headers={"Retry-After": str(exc.retry_after)}) from exc
    try:
        result = await asyncio.to_thread(fn, *args)
    except StoreNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Not found.") from exc
    except variants.ConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except StoreInvalidError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except plans.PlanLimitError as exc:
        raise HTTPException(status_code=403, detail="Your plan's product limit is reached.") from exc
    if changes:
        await asyncio.to_thread(ai_feeds.invalidate_store, store_id)
    return result


_VARIANTS = "/stores/{store_id}/products/{product_id}/variants"
_CATEGORIES = "/stores/{store_id}/categories"


def _catalog_changed(store_id: str) -> None:
    ai_feeds.invalidate_store(store_id)
    sales_agent.clear_catalog_cache(store_id)


async def _catalog(me: _PortalUser, store_id: str, fn, *args, changes: bool = False,
                   limit: tuple[int, int] = (60, 120), scope: str = "catalog", **kwargs):
    if me.role not in ("owner", "admin"):
        raise HTTPException(status_code=403, detail="Store changes need an owner or admin.")
    try:
        store_quota.enforce(scope, me.tenant_id, "-", (limit,))
    except store_quota.StoreQuotaError as exc:
        raise HTTPException(status_code=429, detail="Too many requests. Try again shortly.",
                            headers={"Retry-After": str(exc.retry_after)}) from exc
    try:
        result = await asyncio.to_thread(fn, *args, **kwargs)
    except StoreNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Not found.") from exc
    except StoreConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except (StoreInvalidError, catalog_io.CsvError) as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except plans.PlanLimitError as exc:
        raise HTTPException(status_code=409, detail="This would pass your plan's product limit.") from exc
    if changes:
        await asyncio.to_thread(_catalog_changed, store_id)
    return result


@router.get("/stores/{store_id}/products")
async def list_catalog(
    store_id: str,
    q: str = "",
    readiness: Literal["all", "ready", "needs_facts"] = "all",
    stock: Literal["all", "in_stock", "low_stock", "out_of_stock"] = "all",
    missing_barcode: bool = False,
    feed_visibility: Literal["", "AUTO", "INCLUDED", "EXCLUDED"] = "",
    category_id: str = "",
    sort: Literal["updated_desc", "price_asc", "price_desc", "stock_asc", "ai_score_desc"] = "updated_desc",
    me: _PortalUser = Depends(require_portal_user),
):
    return await _catalog(me, store_id, catalog_io.listing, store_id, me.tenant_id, q=q[:120],
                          readiness=readiness, stock=stock, missing_barcode=missing_barcode,
                          feed_visibility=feed_visibility, category_id=category_id, sort=sort)


@router.post("/stores/{store_id}/catalog/bulk")
async def bulk_catalog(store_id: str, body: catalog_io.BulkIn, me: _PortalUser = Depends(require_portal_user)):
    return await _catalog(me, store_id, catalog_io.bulk, store_id, me.tenant_id, body, changes=True)


@router.get("/stores/{store_id}/catalog/export.csv")
async def export_catalog(store_id: str, me: _PortalUser = Depends(require_portal_user)):
    text = await _catalog(me, store_id, catalog_io.export_csv, store_id, me.tenant_id,
                          limit=(60, 10), scope="catalog-csv-out")
    return Response(content=text, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": 'attachment; filename="catalog.csv"',
                             "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"})


@router.post("/stores/{store_id}/catalog/import-csv")
async def import_catalog(store_id: str, body: catalog_io.ImportIn, me: _PortalUser = Depends(require_portal_user)):
    return await _catalog(me, store_id, catalog_io.import_csv, store_id, me.tenant_id, body,
                          changes=not body.dry_run, limit=(60, 10), scope="catalog-csv-in")


@router.get(_CATEGORIES)
async def list_catalog_categories(store_id: str, me: _PortalUser = Depends(require_portal_user)):
    return await _catalog(me, store_id, categories.seller_tree, store_id, me.tenant_id)


@router.post(_CATEGORIES + "/reorder")
async def reorder_categories(store_id: str, body: categories.ReorderIn, me: _PortalUser = Depends(require_portal_user)):
    return await _catalog(me, store_id, categories.reorder, store_id, me.tenant_id, body, changes=True)


@router.patch(_CATEGORIES + "/{category_id}")
async def edit_catalog_category(store_id: str, category_id: str, body: categories.CategoryEdit,
                                me: _PortalUser = Depends(require_portal_user)):
    return await _catalog(me, store_id, categories.edit, store_id, category_id, me.tenant_id, body, changes=True)


@router.post(_CATEGORIES + "/{category_id}/products")
async def category_members(store_id: str, category_id: str, body: categories.MembersIn,
                           me: _PortalUser = Depends(require_portal_user)):
    return await _catalog(me, store_id, categories.members, store_id, category_id, me.tenant_id, body, changes=True)


@router.get("/taxonomy/search")
async def search_taxonomy(q: str = "", me: _PortalUser = Depends(require_portal_user)):
    return {"paths": taxonomy.search(q[:80])}


@router.get(_VARIANTS)
async def list_product_variants(store_id: str, product_id: str, me: _PortalUser = Depends(require_portal_user)):
    return {"variants": await _studio(me, store_id, variants.list_variants, store_id, product_id, me.tenant_id)}


@router.post(_VARIANTS, status_code=201)
async def create_product_variant(store_id: str, product_id: str, body: variants.VariantIn,
                                 me: _PortalUser = Depends(require_portal_user)):
    return await _studio(me, store_id, variants.create_variant, store_id, product_id, me.tenant_id, body,
                         changes=True)


@router.patch(_VARIANTS + "/{variant_id}")
async def update_product_variant(store_id: str, product_id: str, variant_id: str, body: variants.VariantPatch,
                                 me: _PortalUser = Depends(require_portal_user)):
    return await _studio(me, store_id, variants.update_variant, store_id, product_id, me.tenant_id, variant_id,
                         body, changes=True)


@router.delete(_VARIANTS + "/{variant_id}", status_code=204)
async def delete_product_variant(store_id: str, product_id: str, variant_id: str,
                                 me: _PortalUser = Depends(require_portal_user)):
    await _studio(me, store_id, variants.delete_variant, store_id, product_id, me.tenant_id, variant_id,
                  changes=True)


@router.post("/stores/{store_id}/products/{product_id}/duplicate", status_code=201)
async def duplicate_product(store_id: str, product_id: str, me: _PortalUser = Depends(require_portal_user)):
    return await _studio(me, store_id, variants.duplicate, store_id, product_id, me.tenant_id)


@router.patch("/stores/{store_id}/products/{product_id}/identifier")
async def set_product_identifier(store_id: str, product_id: str, body: variants.IdentifierIn,
                                 me: _PortalUser = Depends(require_portal_user)):
    return await _studio(me, store_id, variants.set_identifier, store_id, product_id, me.tenant_id, body,
                         changes=True)


@router.get("/stores/{store_id}/products/{product_id}/ai-preview")
async def product_ai_preview(store_id: str, product_id: str, me: _PortalUser = Depends(require_portal_user)):
    return await _studio(me, store_id, ai_feeds.preview, store_id, product_id, me.tenant_id)


# ── Task 21: shop productivity ────────────────────────────────────────────────

_Window = Query(30, description="7, 30, 60 or 90 days")


def _window(days: int) -> int:
    if days not in productivity.WINDOWS:
        raise HTTPException(status_code=422, detail="window_days must be 7, 30, 60 or 90.")
    return days


def _productivity_manager(me: _PortalUser) -> None:
    if me.role not in ("owner", "admin"):  # the figures carry product costs
        raise HTTPException(status_code=403, detail="Shop productivity needs an owner or admin.")


def _productivity_quota(tenant_id: str, scope: str, per_minute: int) -> None:
    try:
        store_quota.enforce(f"productivity-{scope}", tenant_id, "-", ((60, per_minute),))
    except store_quota.StoreQuotaError as exc:
        raise HTTPException(status_code=429, detail="Too many requests. Try again shortly.",
                            headers={"Retry-After": str(exc.retry_after)}) from exc


async def _productivity(fn, *args, **kwargs):
    try:
        return await asyncio.to_thread(fn, *args, **kwargs)
    except StoreNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Not found.") from exc


@router.get("/productivity/summary")
async def productivity_summary(
    store_id: str = Query("", max_length=64), window_days: int = _Window,
    me: _PortalUser = Depends(require_portal_user),
):
    _productivity_manager(me)
    _productivity_quota(me.tenant_id, "read", 60)
    return await _productivity(productivity.summary, me.tenant_id, store_id or None, _window(window_days))


@router.get("/productivity/products")
async def productivity_products(
    store_id: str = Query(..., max_length=64), window_days: int = _Window,
    abc: str = Query("", pattern="^[ABC]?$"), action: str = Query("", max_length=32),
    category_id: str = Query("", max_length=64), q: str = Query("", max_length=80),
    sort: str = Query("revenue", max_length=16),
    me: _PortalUser = Depends(require_portal_user),
):
    _productivity_manager(me)
    _productivity_quota(me.tenant_id, "read", 60)
    return await _productivity(productivity.products, me.tenant_id, store_id, _window(window_days),
                               abc=abc, action=action, category_id=category_id, q=q, sort=sort)


@router.get("/productivity/categories")
async def productivity_categories(
    store_id: str = Query(..., max_length=64), window_days: int = _Window,
    me: _PortalUser = Depends(require_portal_user),
):
    _productivity_manager(me)
    _productivity_quota(me.tenant_id, "read", 60)
    return await _productivity(productivity.category_tree, me.tenant_id, store_id, _window(window_days))


@router.get("/productivity/export.csv")
async def productivity_export(
    store_id: str = Query(..., max_length=64), window_days: int = _Window,
    view: str = Query("products", pattern="^(products|categories)$"),
    me: _PortalUser = Depends(require_portal_user),
):
    _productivity_manager(me)
    _productivity_quota(me.tenant_id, "export", 20)
    body = await _productivity(productivity.export_csv, me.tenant_id, store_id, _window(window_days), view)
    return Response(content=body, media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="productivity-{view}-{window_days}d.csv"',
        "Cache-Control": "no-store"})


@router.post("/productivity/slack-digest")
async def productivity_slack_digest(
    store_id: str = Query(..., max_length=64), window_days: int = _Window,
    me: _PortalUser = Depends(require_portal_user),
):
    _slack_manager(me)
    _productivity_quota(me.tenant_id, "digest", 5)
    facts = await _productivity(productivity.digest_facts, me.tenant_id, store_id, _window(window_days))
    await _slack(slack.send_digest, me.tenant_id, store_id, facts)
    return {"sent": True}


@router.patch("/stores/{store_id}/products/{product_id}/unit-economics")
async def productivity_unit_economics(
    store_id: str, product_id: str, body: productivity.UnitEconomicsPatch,
    me: _PortalUser = Depends(require_portal_user),
):
    if me.role not in ("owner", "admin"):
        raise HTTPException(status_code=403, detail="Product costs need an owner or admin.")
    _productivity_quota(me.tenant_id, "write", 20)
    saved = await _productivity(productivity.set_unit_economics, store_id, product_id, me.tenant_id, body)
    if saved is None:
        raise HTTPException(status_code=404, detail="Not found.")
    return saved


# ── Executive Agent, stage 1: the daily pulse ─────────────────────────────────

@router.get("/executive/pulse")
async def executive_daily_pulse(
    store_id: str = Query("", max_length=64), window_days: int = _Window,
    me: _PortalUser = Depends(require_portal_user),
):
    if me.role not in ("owner", "admin"):  # the figures carry product costs
        raise HTTPException(status_code=403, detail="The daily pulse needs an owner or admin.")
    _productivity_quota(me.tenant_id, "pulse", 30)
    return await _productivity(executive_pulse.pulse, me.tenant_id, store_id or None, _window(window_days))


@router.post("/executive/pulse/explain")
async def executive_explain_pulse(
    store_id: str = Query("", max_length=64), window_days: int = _Window,
    me: _PortalUser = Depends(require_portal_user),
):
    """Stage 2: the model puts the pulse into words. The server builds what it reads."""
    if me.role not in ("owner", "admin"):  # the figures carry product costs
        raise HTTPException(status_code=403, detail="The daily pulse needs an owner or admin.")
    _productivity_quota(me.tenant_id, "pulse-explain", 6)
    try:
        text = await _productivity(executive_explain.explain, me.tenant_id, store_id or None,
                                   _window(window_days))
    except assist.AssistBudgetError as exc:
        raise HTTPException(status_code=403, detail={"error": "ai_budget", "budget_usd": exc.budget}) from exc
    except assist.AssistUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except StoreInvalidError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"explanation": text, "basis": "estimate from your own store data"}


# ── Cargo Documents: the seller's saved projects and shipments ────────────────

async def _cargo(fn, me: _PortalUser, scope: str, per_minute: int, *args):
    if me.role not in ("owner", "admin"):  # partners' details and bank accounts
        raise HTTPException(status_code=403, detail="Cargo Documents needs an owner or admin.")
    try:
        await asyncio.to_thread(store_quota.enforce, f"cargo-{scope}", me.tenant_id, "-", ((60, per_minute),))
        return await asyncio.to_thread(fn, me.tenant_id, *args)
    except store_quota.StoreQuotaError as exc:
        raise HTTPException(status_code=429, detail="Too many requests. Try again shortly.",
                            headers={"Retry-After": str(exc.retry_after)}) from exc
    except cargo_documents.CargoLateError as exc:
        raise HTTPException(status_code=408, detail="The save took too long. Try again.") from exc
    except cargo_documents.CargoConflictError as exc:
        raise HTTPException(status_code=409, detail={"error": "changed_elsewhere"}) from exc
    except (cargo_documents.CargoSealError, InsecureKeyError) as exc:
        log.error("portal: cargo documents unavailable: %s", type(exc).__name__)
        raise HTTPException(status_code=503, detail="Saved shipments are not available right now.") from exc


@router.get("/cargo-documents")
async def cargo_documents_load(response: Response, me: _PortalUser = Depends(require_portal_user)):
    response.headers["Cache-Control"] = "no-store"
    return await _cargo(cargo_documents.load, me, "read", 60)


async def _began() -> float:
    return time.monotonic()


@router.put("/cargo-documents")
async def cargo_documents_save(
    request: Request,
    started: float = Depends(_began),  # first: a slow sign-in check counts towards the deadline too
    me: _PortalUser = Depends(require_portal_user),
):
    """The whole book, on top of the revision it was loaded at."""
    raw = bytearray()
    try:
        async with asyncio.timeout(cargo_documents.SAVE_WITHIN):
            async for chunk in request.stream():  # bounded as it arrives, not after
                raw += chunk
                if len(raw) > cargo_documents.MAX_BYTES:
                    raise HTTPException(status_code=413, detail="Too much to save.")
    except TimeoutError as exc:
        raise HTTPException(status_code=408, detail="The save took too long. Try again.") from exc
    try:
        owner, revision, book = await asyncio.to_thread(cargo_documents.parse, bytes(raw))
    except cargo_documents.CargoInvalidError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    # The portal replays a request after a silent refresh. If another account signed in meanwhile,
    # this book belongs to the first one and must not land in the second.
    if owner != me.tenant_id:
        raise HTTPException(status_code=409, detail={"error": "other_account"})
    return await _cargo(cargo_documents.save, me, "write", 60, revision, book, started)
