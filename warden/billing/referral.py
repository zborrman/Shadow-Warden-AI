"""
warden/billing/referral.py
──────────────────────────
Referral flywheel for Shadow Warden AI.

Mechanics
─────────
  • Any tenant on Starter / Individual / Pro can generate a referral code.
  • Enterprise tenants are excluded (referral_program=False in TIER_LIMITS).
  • When a new tenant redeems a valid code during signup, both parties receive
    bonus requests credited to their monthly quota for the current month.

Bonus amounts (from TIER_LIMITS["referral_bonus_requests"])
────────────────────────────────────────────────────────────
  Starter:    +  500 req / referral (for the referred tenant)
  Individual: +  500 req / referral
  Pro:        +2 000 req / referral
  Enterprise: referral_program=False — no code generation allowed

Redis key layout
────────────────
  warden:ref:code:{CODE}         → JSON  (90-day TTL, deleted on redemption)
  warden:ref:count:{tenant_id}   → INT   (lifetime referrals made, no TTL)
  warden:ref:bonus:{tenant_id}:{YYYY-MM} → INT  (bonus requests this month, 35d TTL)

Thread-safe: all Redis ops are atomic (SETEX / INCR / GETDEL).
Fail-open: Redis errors degrade gracefully — codes stored in-memory fallback.
"""
from __future__ import annotations

import json
import logging
import os
import uuid
from datetime import UTC, datetime

log = logging.getLogger("warden.billing.referral")

# In-memory fallback for dev/test environments without Redis.
_CODE_STORE: dict[str, str] = {}

_CODE_TTL = 90 * 86400   # 90 days
_BONUS_TTL = 35 * 86400  # ~1 month + 3 days
# A tenant redeems one code in its lifetime, and a referrer is credited for at
# most this many referrals a month (audit 2026-12-22, S9: a tenant could
# redeem any number of codes, and one referrer could farm unlimited bonus by
# redeeming its own codes from throwaway tenants).
_MAX_REFERRALS_PER_MONTH = int(os.getenv("REFERRAL_MAX_REFERRALS_PER_MONTH", "20"))
_REDEEMED: set[str] = set()


# ── Redis helpers ─────────────────────────────────────────────────────────────

_CLIENT: object | None = None


def _reset_client() -> None:
    """Drop the cached client (tests, and after a config change)."""
    global _CLIENT
    _CLIENT = None


def _redis():
    """Return a sync Redis client (None if unavailable).

    The client is cached at module scope. It used to be rebuilt on every call,
    which meant a fresh ``ConnectionPool`` — and so a fresh TCP connect — per
    invocation. ``get_bonus_requests`` is called from ``QuotaMiddleware`` on
    every POST /filter, so that was a per-request connect on the ASGI hot path.

    The ``None`` fail-open is deliberately NOT cached: a transient failure to
    build the client must not disable referral bonuses until the next restart.
    """
    global _CLIENT
    if _CLIENT is not None:
        return _CLIENT
    try:
        import redis as _r

        from warden.config import settings
        _CLIENT = _r.from_url(
            settings.redis_url,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=1,
        )
        return _CLIENT
    except Exception:
        return None


def _month_key_suffix() -> str:
    return datetime.now(UTC).strftime("%Y-%m")


# ── Code generation ───────────────────────────────────────────────────────────

def generate_referral_code(tenant_id: str, plan: str) -> str:
    """
    Generate a unique referral code for *tenant_id*.

    Returns
    -------
    str  — REF-XXXXXXXX  (8 uppercase hex chars)

    Raises
    ------
    PermissionError  — if the tenant's plan has referral_program=False (Enterprise)
    """
    from warden.billing.feature_gate import TIER_LIMITS, _normalize_tier
    tier    = _normalize_tier(plan)
    limits  = TIER_LIMITS.get(tier, TIER_LIMITS["starter"])
    if not limits.get("referral_program", True):
        raise PermissionError(
            f"Referral program is not available on the {tier.upper()} plan."
        )

    code    = f"REF-{uuid.uuid4().hex[:8].upper()}"
    payload = json.dumps({
        "tenant_id":  tenant_id,
        "plan":       tier,
        "created_at": datetime.now(UTC).isoformat(),
    })

    r = _redis()
    if r is not None:
        try:
            r.setex(f"warden:ref:code:{code}", _CODE_TTL, payload)
        except Exception as exc:
            log.debug("referral: Redis SETEX error: %s", exc)
            _CODE_STORE[code] = payload
    else:
        _CODE_STORE[code] = payload

    log.info("referral: generated code=%s tenant=%s plan=%s", code, tenant_id, tier)
    return code


# ── Code redemption ───────────────────────────────────────────────────────────

def redeem_referral_code(code: str, new_tenant_id: str) -> dict:
    """
    Redeem a referral code for a new tenant.

    Credits bonus requests to both the referrer (based on their plan) and the
    new tenant (fixed +500 req welcome bonus regardless of tier).

    Returns
    -------
    {
      "referrer_tenant_id": str,
      "referrer_plan":      str,
      "referrer_bonus_req": int,
      "new_tenant_bonus_req": int,
      "code":               str,
    }

    Raises
    ------
    ValueError  — code is invalid, expired, or already used
    ValueError  — self-referral attempt
    """
    r       = _redis()
    raw_key = f"warden:ref:code:{code}"
    raw     = None

    if r is not None:
        try:
            raw = r.getdel(raw_key)
        except Exception as exc:
            log.debug("referral: Redis GETDEL error: %s", exc)
    else:
        raw = _CODE_STORE.pop(code, None)

    if not raw:
        raise ValueError(
            f"Referral code {code!r} is invalid, expired, or already used."
        )

    data        = json.loads(raw)
    referrer_id = data["tenant_id"]
    referrer_plan = data.get("plan", "starter")

    if referrer_id == new_tenant_id:
        # Put code back so it's not consumed
        if r is not None:
            import contextlib
            with contextlib.suppress(Exception):
                r.setex(raw_key, _CODE_TTL, raw)
        else:
            _CODE_STORE[code] = raw
        raise ValueError("Self-referral is not allowed.")

    if not _mark_redeemed(new_tenant_id, code, r):
        # Put the code back: the referrer did nothing wrong.
        if r is not None:
            import contextlib
            with contextlib.suppress(Exception):
                r.setex(raw_key, _CODE_TTL, raw)
        else:
            _CODE_STORE[code] = raw
        raise ValueError("This tenant has already redeemed a referral code.")

    from warden.billing.feature_gate import TIER_LIMITS, _normalize_tier
    tier   = _normalize_tier(referrer_plan)
    limits = TIER_LIMITS.get(tier, TIER_LIMITS["starter"])
    referrer_bonus = limits.get("referral_bonus_requests", 500)
    new_tenant_bonus = 500  # welcome bonus for the new signup

    month = _month_key_suffix()
    if not _within_monthly_cap(referrer_id, r, month):
        referrer_bonus = 0
    _credit_bonus(referrer_id, referrer_bonus, r, month)
    _credit_bonus(new_tenant_id, new_tenant_bonus, r, month)
    _increment_referral_count(referrer_id, r)

    log.info(
        "referral: redeemed code=%s referrer=%s (bonus=%d) new=%s (bonus=%d)",
        code, referrer_id, referrer_bonus, new_tenant_id, new_tenant_bonus,
    )
    return {
        "referrer_tenant_id":   referrer_id,
        "referrer_plan":        tier,
        "referrer_bonus_req":   referrer_bonus,
        "new_tenant_bonus_req": new_tenant_bonus,
        "code":                 code,
    }


# ── Stats ─────────────────────────────────────────────────────────────────────

def get_referral_stats(tenant_id: str) -> dict:
    """
    Return referral statistics for *tenant_id*.

    {
      "tenant_id":         str,
      "total_referrals":   int,
      "bonus_req_this_month": int,
    }
    """
    r     = _redis()
    month = _month_key_suffix()
    total = 0
    bonus = 0

    if r is not None:
        try:
            raw_total = r.get(f"warden:ref:count:{tenant_id}")
            raw_bonus = r.get(f"warden:ref:bonus:{tenant_id}:{month}")
            total = int(raw_total) if raw_total else 0
            bonus = int(raw_bonus) if raw_bonus else 0
        except Exception as exc:
            log.debug("referral: Redis stats error: %s", exc)

    return {
        "tenant_id":            tenant_id,
        "total_referrals":      total,
        "bonus_req_this_month": bonus,
    }


# ── Internal helpers ──────────────────────────────────────────────────────────

def _mark_redeemed(tenant_id: str, code: str, r) -> bool:
    """Record that *tenant_id* redeemed a code; False if it already had."""
    if r is not None:
        try:
            return bool(r.set(f"warden:ref:redeemed:{tenant_id}", code, nx=True))
        except Exception as exc:
            log.warning("referral: redeemed-marker error: %s", type(exc).__name__)
            return False  # fail closed: no bonus without the one-time check
    if tenant_id in _REDEEMED:
        return False
    _REDEEMED.add(tenant_id)
    return True


def _within_monthly_cap(referrer_id: str, r, month: str) -> bool:
    """Count this referral for the month; False once the referrer is past the cap."""
    if r is None:
        return True
    key = f"warden:ref:monthly:{referrer_id}:{month}"
    try:
        n = r.incr(key)
        if n == 1:
            r.expire(key, _BONUS_TTL)
        return n <= _MAX_REFERRALS_PER_MONTH
    except Exception as exc:
        log.warning("referral: monthly cap error: %s", type(exc).__name__)
        return False


def _credit_bonus(tenant_id: str, bonus_req: int, r, month: str) -> None:
    """Atomically credit bonus requests for this month."""
    if r is None or bonus_req <= 0:
        return
    key = f"warden:ref:bonus:{tenant_id}:{month}"
    try:
        new_total = r.incrby(key, bonus_req)
        if new_total == bonus_req:
            r.expire(key, _BONUS_TTL)
    except Exception as exc:
        log.debug("referral: bonus credit error tenant=%s: %s", tenant_id, exc)


def _increment_referral_count(tenant_id: str, r) -> None:
    """Increment the lifetime referral counter for the referrer."""
    if r is None:
        return
    try:
        r.incr(f"warden:ref:count:{tenant_id}")
    except Exception as exc:
        log.debug("referral: count INCR error tenant=%s: %s", tenant_id, exc)


def get_bonus_requests(tenant_id: str) -> int:
    """
    Return total bonus requests credited to *tenant_id* for the current month.
    Used by quota_middleware to extend the effective limit.
    """
    r     = _redis()
    month = _month_key_suffix()
    if r is None:
        return 0
    try:
        raw = r.get(f"warden:ref:bonus:{tenant_id}:{month}")
        return int(raw) if raw else 0
    except Exception:
        return 0
