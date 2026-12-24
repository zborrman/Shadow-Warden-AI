"""
warden/m2m_store/scoped_keys_and_billing.py
───────────────────────────────────────────
Task 16B: scoped API keys for the store routes, the billing / tax profile, and
the usage figures behind Settings → Plan & Usage.

* A scoped key opens **store routes and listing checks only**: it is verified
  inside ``require_store_owner`` and nowhere else. ``require_api_key`` (the
  gateway-wide guard) does not know these keys.
* Every route a key may reach is listed in ``ROUTE_SCOPES``. A route that is not
  listed is refused, so a new route is closed to keys until someone decides.
* A key restricted to one store reaches only routes whose path names that store,
  plus the listing checks, which read nothing stored. Everything else is a 403.
* Only an HMAC of a key is kept. The plaintext is returned once.
* Portal keys issued before this change never authenticated and still do not
  (owner decision, 2026-12-11): they are listed so the seller can replace them.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import time
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from warden.db.ddl_registry import register
from warden.observability import Reason, record_failopen
from warden.secret_keys import InsecureKeyError, resolve_key

from .inventory import _conn, _db_lock

ApiKeyEnv = Literal["live", "test"]
ApiKeyScope = Literal["preflight:write", "catalog:read", "store:write", "ip_shield:read"]
ALL_API_KEY_SCOPES: tuple[ApiKeyScope, ...] = (
    "preflight:write", "catalog:read", "store:write", "ip_shield:read")
QuotaAlertLevel = Literal["ok", "warning_80", "exceeded_100"]

MAX_LIVE_KEYS = 50
LAST_USED_EVERY_SECONDS = 60
ACTIVITY_KEEP_DAYS = 40
ACTIVITY_KINDS = ("search", "handoff", "conversion")

_KEY_RE = re.compile(r"sw_(?:live|test)_([0-9a-f]{8})_[0-9a-f]{32}")
_TAX_ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9\-./ ]{1,38}[A-Z0-9]$")
_EMAIL_RE = re.compile(r"^[^@\s<>]+@[^@\s<>]+\.[^@\s<>]+$")

# ISO 3166-1 alpha-2.
ISO_COUNTRIES = frozenset(["AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU", "AW", "AX", "AZ", "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ", "BR", "BS", "BT", "BV", "BW", "BY", "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN", "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM", "DO", "DZ", "EC", "EE", "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK", "FM", "FO", "FR", "GA", "GB", "GD", "GE", "GF", "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS", "GT", "GU", "GW", "GY", "HK", "HM", "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM", "IN", "IO", "IQ", "IR", "IS", "IT", "JE", "JM", "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN", "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC", "LI", "LK", "LR", "LS", "LT", "LU", "LV", "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK", "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW", "MX", "MY", "MZ", "NA", "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP", "NR", "NU", "NZ", "OM", "PA", "PE", "PF", "PG", "PH", "PK", "PL", "PM", "PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS", "RU", "RW", "SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS", "ST", "SV", "SX", "SY", "SZ", "TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO", "TR", "TT", "TV", "TW", "TZ", "UA", "UG", "UM", "US", "UY", "UZ", "VA", "VC", "VE", "VG", "VI", "VN", "VU", "WF", "WS", "YE", "YT", "ZA", "ZM", "ZW"])

_DDL = """
    CREATE TABLE IF NOT EXISTS m2m_api_keys (
        id                  TEXT PRIMARY KEY,
        tenant_id           TEXT NOT NULL,
        name                TEXT NOT NULL,
        env                 TEXT NOT NULL DEFAULT 'live',
        key_prefix          TEXT NOT NULL,
        key_hmac_hex        TEXT NOT NULL,
        scopes_json         TEXT NOT NULL,
        restricted_store_id TEXT NOT NULL DEFAULT '',
        created_at          TEXT NOT NULL,
        expires_at          TEXT NOT NULL DEFAULT '',
        last_used_at        TEXT NOT NULL DEFAULT '',
        revoked_at          TEXT NOT NULL DEFAULT '',
        grace_expires_at    TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_m2m_api_keys_tenant ON m2m_api_keys(tenant_id);
    CREATE TABLE IF NOT EXISTS m2m_billing_profile (
        tenant_id          TEXT PRIMARY KEY,
        legal_company_name TEXT,
        billing_email      TEXT,
        country_code       TEXT,
        billing_address    TEXT,
        tax_id             TEXT,
        updated_at         TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS m2m_activity_daily (
        tenant_id TEXT NOT NULL,
        day       TEXT NOT NULL,
        kind      TEXT NOT NULL,
        n         INTEGER NOT NULL,
        PRIMARY KEY (tenant_id, day, kind)
    );
"""
register("m2m_store", "scoped_keys_and_billing", _DDL)

PURGE_SQL = {
    "api_keys": "DELETE FROM m2m_api_keys WHERE tenant_id=?",
    "billing_profile": "DELETE FROM m2m_billing_profile WHERE tenant_id=?",
    "activity_daily": "DELETE FROM m2m_activity_daily WHERE tenant_id=?",
}


class KeyNotFoundError(Exception):
    """No such key for this tenant."""


class KeyStateError(Exception):
    """The key cannot do that in its current state."""


# ── Models ────────────────────────────────────────────────────────────────────

class CreateScopedApiKeyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=2, max_length=80)
    env: ApiKeyEnv = "live"
    scopes: list[ApiKeyScope] = Field(
        default_factory=lambda: list(ALL_API_KEY_SCOPES), min_length=1, max_length=8)
    restricted_store_id: str | None = Field(default=None, max_length=64)
    expires_in_days: Literal[30, 90, 365] | None = None

    @field_validator("scopes")
    @classmethod
    def _dedupe_scopes(cls, v: list[ApiKeyScope]) -> list[ApiKeyScope]:
        return list(dict.fromkeys(v))


class RollApiKeyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    grace_period_hours: Literal[0, 1, 24] = 24


class BillingTaxProfileUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    legal_company_name: str | None = Field(default=None, max_length=160)
    billing_email: str | None = Field(default=None, max_length=254)
    country_code: str | None = Field(default=None, pattern=r"^[A-Z]{2}$")
    billing_address: str | None = Field(default=None, max_length=400)
    tax_id: str | None = Field(default=None, max_length=40)

    @field_validator("legal_company_name", "billing_address")
    @classmethod
    def _blank_is_none(cls, v: str | None) -> str | None:
        return (v or "").strip() or None

    @field_validator("billing_email")
    @classmethod
    def _email(cls, v: str | None) -> str | None:
        v = (v or "").strip()
        if v and not _EMAIL_RE.match(v):
            raise ValueError("Invalid billing email")
        return v or None

    @field_validator("country_code")
    @classmethod
    def _country(cls, v: str | None) -> str | None:
        if v is not None and v not in ISO_COUNTRIES:
            raise ValueError("Unknown country code")
        return v

    @field_validator("tax_id")
    @classmethod
    def _tax_id(cls, v: str | None) -> str | None:
        cleaned = re.sub(r"\s+", " ", (v or "").strip()).upper()
        if not cleaned:
            return None
        if not _TAX_ID_RE.match(cleaned):
            raise ValueError("Invalid Tax / VAT ID format")
        return cleaned


class ResourceQuotaMeter(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: str
    label: str
    used: int = Field(..., ge=0)
    limit: int | None = Field(default=None, ge=1)
    percent: float = Field(default=0.0, ge=0.0, le=100.0, allow_inf_nan=False)
    alert_level: QuotaAlertLevel = "ok"


def build_quota_meter(meter: str, label: str, used: int, limit: int | None) -> ResourceQuotaMeter:
    used = max(0, used)
    if limit is None or limit <= 0:
        return ResourceQuotaMeter(key=meter, label=label, used=used)
    pct = used / limit * 100.0
    level: QuotaAlertLevel = (
        "exceeded_100" if used >= limit else "warning_80" if pct >= 80.0 else "ok")
    return ResourceQuotaMeter(key=meter, label=label, used=used, limit=limit,
                              percent=round(min(100.0, pct), 1), alert_level=level)


# ── Which scope each store route needs ────────────────────────────────────────

_S = "/stores/{store_id}"
_C = _S + "/customers/{customer_id}"
_SITE = _S + "/connected-sites/{site_id}"

_PREFLIGHT = ("POST /listing-lint", "POST /listing-lint/batch")

_IP_SHIELD = (
    f"POST {_S}/trademark-check",
    f"POST {_S}/trademarks/search/build-queries",
    f"POST {_S}/trademarks/search/check-candidates",
    f"GET {_S}/trademark-checks",
    f"GET {_S}/trademarks",
    "POST /trademarks/{mark_id}/refresh",
    f"GET {_S}/brand-cases",
    f"GET {_S}/brand-settings",
)

_CATALOG_READ = (
    "GET /stores",
    "GET /plan",
    "GET /images/{image_id}",
    "GET /products/{product_id}/agentic-profile",
    f"GET {_S}/categories",
    "GET /card-templates",
    f"GET {_S}/categories/{{category_id}}/card-template",
    f"GET {_S}/products",
    f"GET {_S}/shipping-zones",
    f"GET {_S}/settings",
    f"GET {_S}/documents/policies",
    f"GET {_S}/connected-sites",
    f"GET {_SITE}/items",
    f"GET {_SITE}/handoff",
    f"GET {_SITE}/diagnostics",
    f"GET {_S}/ai-feeds",
    f"GET {_S}/ai-feeds/diagnostics",
    f"GET {_S}/ai-feeds/preview/{{kind}}",
    f"GET {_S}/agent-sales/summary",
)

# Everything that changes something, and every read that returns buyers' details
# or the private document register: a catalog key must not see those.
_STORE_WRITE = (
    "POST /products",
    "DELETE /products/{product_id}",
    "PUT /products/{product_id}/prices",
    "PUT /products/{product_id}/translations/{locale}",
    "POST /products/{product_id}/images",
    "POST /products/{product_id}/translate-draft",
    "PUT /products/{product_id}/agentic-profile",
    "POST /products/{product_id}/agentic-enrich",
    f"POST {_S}/products/ai-card-draft",
    "DELETE /images/{image_id}",
    "POST /stores",
    f"PATCH {_S}",
    f"DELETE {_S}",
    f"POST {_S}/categories",
    "PATCH /categories/{category_id}",
    "DELETE /categories/{category_id}",
    f"POST {_S}/shipping-zones",
    "DELETE /shipping-zones/{zone_id}",
    f"GET {_S}/order-requests",
    "PATCH /order-requests/{request_id}",
    "PUT /order-requests/{request_id}/payment-link",
    f"GET {_S}/customers",
    f"GET {_C}",
    f"PATCH {_C}",
    f"GET {_C}/export",
    f"DELETE {_C}",
    f"GET {_C}/journal",
    f"POST {_C}/journal",
    f"PATCH {_C}/journal/{{entry_id}}",
    f"DELETE {_C}/journal/{{entry_id}}",
    "DELETE /trademark-checks/{check_id}",
    f"POST {_S}/trademarks",
    "DELETE /trademarks/{mark_id}",
    f"POST {_S}/brand-cases",
    "PATCH /brand-cases/{case_id}",
    "DELETE /brand-cases/{case_id}",
    f"PUT {_S}/brand-settings",
    f"PUT {_S}/settings",
    f"POST {_S}/documents/policies/generate-draft",
    f"PUT {_S}/documents/policies/{{policy_type}}",
    f"GET {_S}/documents/private",
    f"POST {_S}/documents/private",
    f"DELETE {_S}/documents/private/{{doc_id}}",
    f"POST {_S}/documents/private/{{doc_id}}/verify-hash",
    f"POST {_S}/connected-sites",
    f"POST {_SITE}/verify",
    f"POST {_SITE}/sync",
    f"PATCH {_SITE}",
    f"PATCH {_SITE}/schedule",
    f"DELETE {_SITE}",
    f"PUT {_S}/ai-feeds",
    f"POST {_S}/ai-feeds/refresh",
    "POST /assistant/chat",
    "POST /labels/usage",
)

# The plan is the account's, not a key's.
# Task 20: warehouse credentials and shipments need a signed-in seller, not a key.
PORTAL_ONLY = (
    "POST /plan/trial",
    "GET /stores/{store_id}/warehouses",
    "POST /stores/{store_id}/warehouses",
    "PATCH /stores/{store_id}/warehouses/{warehouse_id}",
    "DELETE /stores/{store_id}/warehouses/{warehouse_id}",
    "POST /stores/{store_id}/warehouses/{warehouse_id}/sync-catalog",
    "POST /stores/{store_id}/warehouses/{warehouse_id}/sync-inventory",
    "GET /stores/{store_id}/inventory-matrix",
    "PUT /stores/{store_id}/inventory-matrix",
    "GET /stores/{store_id}/inbounds",
    "POST /stores/{store_id}/inbounds",
    "GET /stores/{store_id}/shipments",
    "POST /stores/{store_id}/shipments/{shipment_id}/retry-or-reroute",
    "POST /stores/{store_id}/shipments/{shipment_id}/cancel",
    # PR-HA1: the Help Assistant drafts and applies for a signed-in seller, not a key.
    "GET /stores/{store_id}/help-assistant/audit",
    "POST /stores/{store_id}/help-assistant/plan",
    "POST /stores/{store_id}/help-assistant/apply",
)

ROUTE_SCOPES: dict[str, ApiKeyScope] = {
    **dict.fromkeys(_PREFLIGHT, "preflight:write"),
    **dict.fromkeys(_IP_SHIELD, "ip_shield:read"),
    **dict.fromkeys(_CATALOG_READ, "catalog:read"),
    **dict.fromkeys(_STORE_WRITE, "store:write"),
}


# ── Keys ──────────────────────────────────────────────────────────────────────

def looks_scoped(raw: str) -> bool:
    return _KEY_RE.fullmatch(raw.strip()) is not None


def has_scoped_prefix(raw: str) -> bool:
    """Anything that claims to be one of ours. A malformed one is a 401 here, never another guard's input."""
    return raw.strip().lower().startswith(("sw_live_", "sw_test_"))


def generate_scoped_api_key(env: ApiKeyEnv = "live") -> tuple[str, str, str]:
    """(plaintext, display prefix, id)."""
    if env not in ("live", "test"):
        raise ValueError("Invalid API key environment")
    key_id = secrets.token_hex(4)
    secret_part = secrets.token_hex(16)
    return (f"sw_{env}_{key_id}_{secret_part}",
            f"sw_{env}_{key_id[:4]}...{secret_part[-4:]}", key_id)


def _hmac_key() -> bytes:
    return resolve_key("M2M_STORE_API_KEY_HMAC", purpose="m2m_store_api_key")


def hash_api_key_secret(raw_key: str, hmac_key: bytes) -> str:
    return hmac.new(hmac_key, f"sw_apikey_v2:{raw_key.strip()}".encode(), hashlib.sha256).hexdigest()


def _now() -> datetime:
    return datetime.now(UTC)


def _past(stamp: str, now: datetime) -> bool:
    return now >= datetime.fromisoformat(stamp)


def key_status(row: Any, now: datetime | None = None) -> str:
    now = now or _now()
    expired = bool(row["expires_at"]) and _past(row["expires_at"], now)
    if row["revoked_at"]:
        if row["grace_expires_at"] and not _past(row["grace_expires_at"], now) and not expired:
            return "rolling_grace"
        return "revoked"
    return "expired" if expired else "active"


def _public(row: Any, store_names: dict[str, str]) -> dict[str, Any]:
    sid = row["restricted_store_id"]
    return {
        "id": row["id"], "name": row["name"], "env": row["env"], "key_prefix": row["key_prefix"],
        "scopes": json.loads(row["scopes_json"]),
        "restricted_store_id": sid or None,
        "restricted_store_name": store_names.get(sid) if sid else None,
        "created_at": row["created_at"], "last_used_at": row["last_used_at"] or None,
        "expires_at": row["expires_at"] or None, "grace_expires_at": row["grace_expires_at"] or None,
        "status": key_status(row),
    }


def _insert(con: Any, tenant_id: str, name: str, env: ApiKeyEnv, scopes: list[str],
            store_id: str, expires_at: str, digest_key: bytes) -> tuple[str, str, str]:
    plaintext, prefix, key_id = generate_scoped_api_key(env)
    con.execute(
        "INSERT INTO m2m_api_keys (id, tenant_id, name, env, key_prefix, key_hmac_hex,"
        " scopes_json, restricted_store_id, created_at, expires_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (key_id, tenant_id, name, env, prefix, hash_api_key_secret(plaintext, digest_key),
         json.dumps(scopes), store_id, _now().isoformat(), expires_at))
    return plaintext, prefix, key_id


def create_key(tenant_id: str, body: CreateScopedApiKeyRequest) -> dict[str, Any]:
    """The new key, with its plaintext in ``key``: the only time it is readable."""
    from . import storefront as sf

    if body.restricted_store_id:
        sf.get_store(body.restricted_store_id, tenant_id)  # another seller's store: not found
    digest_key = _hmac_key()
    now = _now()
    expires = (now + timedelta(days=body.expires_in_days)).isoformat() if body.expires_in_days else ""
    with _db_lock, _conn() as con:
        live = con.execute(
            "SELECT COUNT(*) AS n FROM m2m_api_keys WHERE tenant_id=? AND revoked_at=''"
            " AND (expires_at='' OR expires_at>?)", (tenant_id, now.isoformat())).fetchone()["n"]
        if live >= MAX_LIVE_KEYS:
            raise KeyStateError(f"An organization can hold at most {MAX_LIVE_KEYS} active keys.")
        plaintext, prefix, key_id = _insert(
            con, tenant_id, body.name.strip(), body.env, list(body.scopes),
            body.restricted_store_id or "", expires, digest_key)
    return {"id": key_id, "key": plaintext, "key_prefix": prefix, "name": body.name.strip()}


def list_keys(tenant_id: str) -> list[dict[str, Any]]:
    from . import storefront as sf

    names = {s["id"]: s["name"] for s in sf.list_stores(tenant_id)}
    with _db_lock, _conn() as con:
        rows = con.execute("SELECT * FROM m2m_api_keys WHERE tenant_id=? ORDER BY created_at DESC",
                           (tenant_id,)).fetchall()
    return [_public(r, names) for r in rows]


def roll_key(tenant_id: str, key_id: str, grace_hours: int) -> dict[str, Any]:
    """Replace a key. The old one lives ``grace_hours`` more, never past its own expiry."""
    digest_key = _hmac_key()
    now = _now()
    with _db_lock, _conn() as con:
        old = con.execute("SELECT * FROM m2m_api_keys WHERE id=? AND tenant_id=?",
                          (key_id, tenant_id)).fetchone()
        if old is None:
            raise KeyNotFoundError(key_id)
        if key_status(old, now) != "active":
            raise KeyStateError("Only an active key can be rolled.")
        grace = ""
        if grace_hours:
            deadline = now + timedelta(hours=grace_hours)
            if old["expires_at"]:  # the old key never outlives its own expiry
                deadline = min(deadline, datetime.fromisoformat(old["expires_at"]))
            grace = deadline.isoformat()
        # The condition makes two simultaneous rolls yield one replacement.
        if con.execute(
            "UPDATE m2m_api_keys SET revoked_at=?, grace_expires_at=?"
            " WHERE id=? AND tenant_id=? AND revoked_at=''",
            (now.isoformat(), grace, key_id, tenant_id),
        ).rowcount != 1:
            raise KeyStateError("This key was already rolled or revoked.")
        expires = ""
        if old["expires_at"]:  # same lifetime as the key it replaces, counted from now
            life = datetime.fromisoformat(old["expires_at"]) - datetime.fromisoformat(old["created_at"])
            expires = (now + life).isoformat()
        plaintext, prefix, new_id = _insert(
            con, tenant_id, old["name"], old["env"], json.loads(old["scopes_json"]),
            old["restricted_store_id"], expires, digest_key)
    return {"id": new_id, "key": plaintext, "key_prefix": prefix, "name": old["name"],
            "replaced_prefix": old["key_prefix"]}


def revoke_key(tenant_id: str, key_id: str) -> str | None:
    """Stop a key now, grace window included. Returns its prefix, or None if it is not ours."""
    with _db_lock, _conn() as con:
        row = con.execute("SELECT key_prefix FROM m2m_api_keys WHERE id=? AND tenant_id=?",
                          (key_id, tenant_id)).fetchone()
        if row is None:
            return None
        con.execute(
            "UPDATE m2m_api_keys SET revoked_at=CASE WHEN revoked_at='' THEN ? ELSE revoked_at END,"
            " grace_expires_at='' WHERE id=? AND tenant_id=?",
            (_now().isoformat(), key_id, tenant_id))
    return row["key_prefix"]


def _subpath(request: Request) -> str:
    path = getattr(request.scope.get("route"), "path", "")
    _, found, rest = path.partition("/m2m-store")
    return rest if found else path


def authorize_store_request(request: Request, raw_key: str) -> str:
    """The tenant a scoped key acts for on this route. 401 / 403 / 503 otherwise."""
    raw_key = raw_key.strip()
    match = _KEY_RE.fullmatch(raw_key)
    invalid = HTTPException(status_code=401, detail="INVALID_KEY")
    if match is None:
        raise invalid
    try:
        digest = hash_api_key_secret(raw_key, _hmac_key())
    except InsecureKeyError as exc:
        raise HTTPException(status_code=503, detail="API keys are not available.") from exc
    now = _now()
    with _db_lock, _conn() as con:
        row = con.execute("SELECT * FROM m2m_api_keys WHERE id=?", (match.group(1),)).fetchone()
    if row is None or not hmac.compare_digest(digest, row["key_hmac_hex"]):
        raise invalid
    status = key_status(row, now)
    if status == "expired":
        raise HTTPException(status_code=401, detail="KEY_EXPIRED")
    if status == "revoked":
        raise HTTPException(status_code=401, detail="KEY_REVOKED")

    route = f"{request.method} {_subpath(request)}"
    needed = ROUTE_SCOPES.get(route)
    request.state.key_scopes = json.loads(row["scopes_json"])
    if needed is None or needed not in request.state.key_scopes:
        raise HTTPException(status_code=403, detail="INSUFFICIENT_SCOPE")
    only = row["restricted_store_id"]
    if only and route not in _PREFLIGHT and request.path_params.get("store_id") != only:
        raise HTTPException(status_code=403, detail="STORE_SCOPE_MISMATCH")

    last = row["last_used_at"]
    if not last or (now - datetime.fromisoformat(last)).total_seconds() >= LAST_USED_EVERY_SECONDS:
        with _db_lock, _conn() as con:
            con.execute("UPDATE m2m_api_keys SET last_used_at=? WHERE id=?",
                        (now.isoformat(), row["id"]))
    return str(row["tenant_id"])


# ── Billing profile, activity, usage ──────────────────────────────────────────

_PROFILE_FIELDS = ("legal_company_name", "billing_email", "country_code", "billing_address", "tax_id")


def get_profile(tenant_id: str) -> dict[str, Any]:
    with _db_lock, _conn() as con:
        row = con.execute("SELECT * FROM m2m_billing_profile WHERE tenant_id=?", (tenant_id,)).fetchone()
    return {f: (row[f] if row else None) for f in _PROFILE_FIELDS}


def save_profile(tenant_id: str, body: BillingTaxProfileUpdate) -> dict[str, Any]:
    values = [getattr(body, f) for f in _PROFILE_FIELDS]
    with _db_lock, _conn() as con:
        con.execute(
            "INSERT OR REPLACE INTO m2m_billing_profile (tenant_id, legal_company_name,"
            " billing_email, country_code, billing_address, tax_id, updated_at)"
            " VALUES (?,?,?,?,?,?,?)", (tenant_id, *values, _now().isoformat()))
    return get_profile(tenant_id)


def count_activity(con: Any, tenant_id: str, kind: str) -> None:
    """Add one to today's total, on the caller's connection. A count only: no store, session or text."""
    if kind not in ACTIVITY_KINDS:
        return
    day = time.strftime("%Y-%m-%d", time.gmtime())
    cutoff = (_now() - timedelta(days=ACTIVITY_KEEP_DAYS)).strftime("%Y-%m-%d")
    # A savepoint: if the counter fails, only its own writes are undone, never the
    # conversion or event the caller is in the middle of recording.
    try:
        con.execute("SAVEPOINT activity_count")
        try:
            con.execute(
                "INSERT INTO m2m_activity_daily (tenant_id, day, kind, n) VALUES (?,?,?,1)"
                " ON CONFLICT(tenant_id, day, kind) DO UPDATE SET n=n+1", (tenant_id, day, kind))
            con.execute("DELETE FROM m2m_activity_daily WHERE tenant_id=? AND day<?", (tenant_id, cutoff))
        except Exception:
            con.execute("ROLLBACK TO activity_count")
            raise
        finally:
            con.execute("RELEASE activity_count")
    except Exception:  # a counter is telemetry: it never stops the write it rides on
        record_failopen("activity_count", Reason.BACKEND_ERROR, RuntimeError("count"))


def activity_30d(tenant_id: str) -> dict[str, int]:
    since = (_now() - timedelta(days=29)).strftime("%Y-%m-%d")
    with _db_lock, _conn() as con:
        rows = con.execute(
            "SELECT kind, SUM(n) AS n FROM m2m_activity_daily WHERE tenant_id=? AND day>=? GROUP BY kind",
            (tenant_id, since)).fetchall()
    by = {r["kind"]: int(r["n"]) for r in rows}
    return {"agent_searches": by.get("search", 0), "signed_handoffs": by.get("handoff", 0),
            "confirmed_conversions": by.get("conversion", 0)}


def _plans() -> list[dict[str, Any]]:
    """The plans that are sold, with the prices and limits from the one price list."""
    from warden.billing.feature_gate import TIER_LIMITS
    from warden.billing.pricing import SOLD_TIERS, annual_price_usd, monthly_price_usd

    return [{
        "id": tier,
        "name": tier.replace("_", " ").title(),
        "usd_per_month": monthly_price_usd(tier) or 0.0,
        "usd_per_year": annual_price_usd(tier) or 0.0,
        "requests_per_month": TIER_LIMITS[tier].get("req_per_month"),
        "retention_days": TIER_LIMITS[tier].get("retention_days"),
    } for tier in SOLD_TIERS]


def quota_meters(tenant_id: str, quota: dict[str, Any] | None = None) -> list[ResourceQuotaMeter]:
    """The meters alone: reading them sends nothing."""
    from warden.billing.pricing import store_plan_limits
    from warden.billing.quota_middleware import get_quota_usage

    from . import ai_feeds, plans
    from . import connected_sites as csites
    from . import storefront as sf

    now = _now()
    quota = quota or get_quota_usage(tenant_id)
    stores = sf.list_stores(tenant_id)
    active = [s for s in stores if s.get("active", True)]
    per_store = max(1, len(active))
    store_limit = store_plan_limits(plans.get_plan(tenant_id).plan)["stores"]
    # The seller view of a store carries no tenant_id; the eligibility check needs it.
    ready = sum(len(ai_feeds.agent_items({**s, "tenant_id": tenant_id})) for s in active)
    with csites._conn() as con:
        sites = con.execute(
            "SELECT COUNT(*) AS n FROM m2m_connected_sites WHERE tenant_id=? AND status='ACTIVE'",
            (tenant_id,)).fetchone()["n"]
    with _db_lock, _conn() as con:
        lookups = con.execute(
            "SELECT COUNT(*) AS n FROM m2m_trademark_checks WHERE tenant_id=? AND created_at>=?",
            (tenant_id, now.strftime("%Y-%m-%d"))).fetchone()["n"]

    meters = [
        build_quota_meter("api_requests", "Filter API Requests",
                          quota["used"], quota["effective_limit"]),
        build_quota_meter("active_stores", "Active Storefronts", len(active), store_limit),
        build_quota_meter("ai_ready_skus", "AI-Ready Catalog SKUs", ready,
                          ai_feeds.MAX_ITEMS * per_store),
        build_quota_meter("connected_sites", "Connected Partner Sites", sites,
                          csites.MAX_SITES_PER_STORE * per_store),
        # No daily allowance exists for lookups, so none is shown.
        build_quota_meter("ip_lookups_today", "IP Shield Checks Today", lookups, None),
    ]
    return meters


def billing_summary(tenant_id: str) -> dict[str, Any]:
    from warden.billing.quota_middleware import get_quota_usage

    from . import slack_connect

    now = _now()
    start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    next_start = (start + timedelta(days=32)).replace(day=1)
    quota = get_quota_usage(tenant_id)
    meters = quota_meters(tenant_id, quota)
    for m in meters:
        if m.alert_level != "ok":  # once per meter, level and month
            slack_connect.notify(tenant_id, "", "quota", {"Meter": m.label, "Used": f"{m.used} of {m.limit}"},
                                 once_key=f"quota:{m.key}:{m.alert_level}:{start:%Y-%m}")
    catalog = _plans()
    plan_id = quota["plan"]
    return {
        "plan_id": plan_id,
        "plan_name": next((p["name"] for p in catalog if p["id"] == plan_id), plan_id.title()),
        "billing_cycle_start": start.date().isoformat(),
        "billing_cycle_end": (next_start - timedelta(days=1)).date().isoformat(),
        "days_remaining": (next_start.date() - now.date()).days,
        "meters": [m.model_dump() for m in meters],
        "activity_30d": activity_30d(tenant_id),
        "tax_profile": get_profile(tenant_id),
        "plans": catalog,
    }


def export_tenant(tenant_id: str) -> dict[str, Any]:
    """Key metadata (never a digest) and the billing profile."""
    keys = [{k: v for k, v in key.items() if k != "id"} for key in list_keys(tenant_id)]
    return {"api_keys": keys, "billing_profile": get_profile(tenant_id)}
