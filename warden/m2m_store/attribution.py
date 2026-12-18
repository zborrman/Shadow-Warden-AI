"""
warden/m2m_store/attribution.py
───────────────────────────────
Task 13: verify the ``sw_handoff`` token a client site hands back, and keep aggregate counters.

* The token is ``<unix_ts>.<32 hex>`` and is the one ``sales_agent._sign_handoff_url`` signed:
  HMAC-SHA256 over ``store:session:external_id:quantity:ts`` with the handoff key. It is compared in
  constant time; an expired (> 7 days), future-dated (> +300 s) or altered token is refused.
* A token counts once. Its SHA-256 is kept in a SQLite table (atomic ``INSERT OR IGNORE`` in the same
  transaction as the counter, durable across a Redis flush) for 8 days; a replay answers
  ``already_recorded`` and changes nothing.
* Only aggregates are stored: an hourly bucket per (store, source, currency) holding a count and a
  sum in minor units. No buyer name, e-mail, address, session id or transcript is ever written.
* The figures are **reported by the client's page or server** with a token only a shopper who
  received a signed link holds. They are an estimate of conversions the agent sent, never revenue
  proof, and the portal says so.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import threading
import time
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any

from warden.db.ddl_registry import register

from . import slack_connect
from .inventory import _conn, _db_lock
from .models import EXTERNAL_MINOR_DIGITS
from .scoped_keys_and_billing import count_activity

MAX_AGE_SECONDS = 7 * 86400
FUTURE_SKEW_SECONDS = 300
SEEN_KEEP_SECONDS = 8 * 86400
BUCKET_KEEP_SECONDS = 31 * 24 * 3600
MAX_ORDER_TOTAL = Decimal("10000000")

_DDL = """
    CREATE TABLE IF NOT EXISTS m2m_attribution (
        store_id     TEXT NOT NULL,
        tenant_id    TEXT NOT NULL,
        source_id    TEXT NOT NULL,
        hour         INTEGER NOT NULL,
        currency     TEXT NOT NULL,
        conversions  INTEGER NOT NULL,
        amount_minor INTEGER NOT NULL,
        PRIMARY KEY (store_id, source_id, hour, currency)
    );
    CREATE INDEX IF NOT EXISTS idx_m2m_attribution_tenant ON m2m_attribution(tenant_id, store_id, hour);
    CREATE TABLE IF NOT EXISTS m2m_attribution_seen (
        token_hash TEXT PRIMARY KEY,
        ts         INTEGER NOT NULL
    );
"""
register("m2m_store", "attribution", _DDL)

PURGE_SQL = {"attribution": "DELETE FROM m2m_attribution WHERE tenant_id=?"}
_lock = threading.Lock()

_META_TAG = re.compile(r"<meta\b[^>]*>", re.IGNORECASE)
_ATTR = re.compile(r'([a-zA-Z:_-]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\')')
_PRICE_META = ("og:price:currency", "product:price:currency")


def extract_meta_currency(html_head: str) -> str | None:
    """The page-level price currency a shop declares in a meta tag (either attribute order), or None."""
    for tag in _META_TAG.findall(html_head[:32768]):
        attrs = {m.group(1).lower(): (m.group(2) if m.group(2) is not None else m.group(3))
                 for m in _ATTR.finditer(tag)}
        key = (attrs.get("property") or attrs.get("name") or "").strip().lower()
        code = (attrs.get("content") or "").strip().upper()
        if key in _PRICE_META and re.fullmatch(r"[A-Z]{3}", code):
            return code
    return None


def verify_signed_handoff_token(
    *, token: str, store_id: str, session_id: str, external_id: str, quantity: int, hmac_secret: bytes,
    now_unix: int | None = None, max_age_seconds: int = MAX_AGE_SECONDS,
) -> tuple[bool, str]:
    """Constant-time check of ``sw_handoff=<unix_ts>.<32hex_sig>``."""
    parts = token.strip().split(".")
    if len(parts) != 2 or not (parts[0].isascii() and parts[0].isdigit()) or len(parts[1]) != 32:
        return False, "MALFORMED_TOKEN"
    ts = int(parts[0])
    if parts[0] != str(ts):  # "0123" would verify as 123: one signed token, many spellings
        return False, "MALFORMED_TOKEN"
    now = int(now_unix if now_unix is not None else time.time())
    if ts > now + FUTURE_SKEW_SECONDS:
        return False, "TOKEN_TIMESTAMP_IN_FUTURE"
    if (now - ts) > max_age_seconds:
        return False, "TOKEN_EXPIRED"
    payload = f"{store_id}:{session_id}:{external_id}:{quantity}:{ts}"
    expected = hmac.new(hmac_secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(expected.encode("utf-8"), parts[1].lower().encode("utf-8")):
        return False, "INVALID_SIGNATURE"
    return True, "VALID"


def _money(minor: int, currency: str) -> str:
    """The recorded amount, so an alert can never round differently from the counters."""
    digits = EXTERNAL_MINOR_DIGITS[currency]
    return f"{Decimal(minor).scaleb(-digits):.{digits}f} {currency}"


def _minor(total: float, currency: str) -> int:
    if currency not in EXTERNAL_MINOR_DIGITS:
        raise ValueError("unsupported currency")
    try:
        amount = Decimal(repr(float(total)))
    except (InvalidOperation, ValueError, OverflowError) as exc:
        raise ValueError("invalid order total") from exc
    if not amount.is_finite() or amount <= 0 or amount > MAX_ORDER_TOTAL:
        raise ValueError("invalid order total")
    digits = EXTERNAL_MINOR_DIGITS[currency]
    return int((amount * (Decimal(10) ** digits)).quantize(Decimal(1), rounding=ROUND_HALF_UP))


def _source_for(con: Any, store_id: str, external_id: str, source_id: str | None = None) -> str:
    """The connected site an item belongs to, else '' (never guessed between two).

    Two feeds can both use id ``1``, so a callback names its source (``sw_src`` on the landing
    address); it counts only if that source of this store really holds the item.
    """
    if source_id:
        row = con.execute("SELECT 1 FROM m2m_connected_items WHERE store_id=? AND site_id=? AND ext_id=?",
                          (store_id, source_id, external_id)).fetchone()
        return source_id if row else ""
    rows = con.execute("SELECT DISTINCT site_id FROM m2m_connected_items WHERE store_id=? AND ext_id=?",
                       (store_id, external_id)).fetchall()
    return rows[0]["site_id"] if len(rows) == 1 else ""


def source_domain(store_id: str, external_id: str, source_id: str | None = None) -> str | None:
    """The domain of the source an external id belongs to, for the Origin check on a callback."""
    with _db_lock, _conn() as con:
        site = _source_for(con, store_id, external_id, source_id)
        if not site:
            return None
        row = con.execute("SELECT domain FROM m2m_connected_sites WHERE id=? AND store_id=?",
                          (site, store_id)).fetchone()
    return row["domain"] if row else None


def record(store: dict[str, Any], *, token: str, session_id: str, external_id: str, quantity: int,
           order_total: float, currency: str, secret: bytes, now_unix: int | None = None,
           source_id: str | None = None) -> dict[str, Any]:
    """Verify, deduplicate and count one conversion. ``ValueError`` carries the refusal code."""
    ok, code = verify_signed_handoff_token(
        token=token, store_id=store["id"], session_id=session_id, external_id=external_id,
        quantity=quantity, hmac_secret=secret, now_unix=now_unix)
    if not ok:
        raise ValueError(code)
    minor = _minor(order_total, currency)
    now = int(now_unix if now_unix is not None else time.time())
    stamp, sig = token.strip().split(".")
    h = hashlib.sha256(f"{int(stamp)}.{sig.lower()}".encode()).hexdigest()  # the canonical form
    with _lock, _db_lock, _conn() as con:
        fresh = con.execute("INSERT OR IGNORE INTO m2m_attribution_seen(token_hash, ts) VALUES(?,?)",
                            (h, now)).rowcount == 1
        if not fresh:
            return {"recorded": False, "already_recorded": True}
        source = _source_for(con, store["id"], external_id, source_id)
        con.execute(
            "INSERT INTO m2m_attribution(store_id, tenant_id, source_id, hour, currency, conversions,"
            " amount_minor) VALUES(?,?,?,?,?,1,?) ON CONFLICT(store_id, source_id, hour, currency)"
            " DO UPDATE SET conversions=conversions+1, amount_minor=amount_minor+excluded.amount_minor",
            (store["id"], store["tenant_id"], source, now // 3600, currency, minor))
        count_activity(con, store["tenant_id"], "conversion")
        if now % 20 == 0:
            con.execute("DELETE FROM m2m_attribution_seen WHERE ts < ?", (now - SEEN_KEEP_SECONDS,))
            con.execute("DELETE FROM m2m_attribution WHERE hour < ?", ((now - BUCKET_KEEP_SECONDS) // 3600,))
    slack_connect.notify(store["tenant_id"], store["id"], "conversion",
                         {"Amount reported by the client's page": _money(minor, currency)})
    return {"recorded": True, "already_recorded": False}


def summary(store_id: str, tenant_id: str, source_id: str | None = None,
            hours: int = 24) -> dict[str, Any]:
    """Aggregate counters for the last ``hours`` (optionally one source)."""
    since = (int(time.time()) - hours * 3600) // 3600
    sql = ("SELECT currency, SUM(conversions) AS n, SUM(amount_minor) AS minor FROM m2m_attribution"
           " WHERE tenant_id=? AND store_id=? AND hour>=?")
    args: list[Any] = [tenant_id, store_id, since]
    if source_id:
        sql += " AND source_id=?"
        args.append(source_id)
    with _db_lock, _conn() as con:
        rows = con.execute(sql + " GROUP BY currency", args).fetchall()
    revenue = {}
    for r in rows:
        digits = EXTERNAL_MINOR_DIGITS.get(r["currency"], 2)
        revenue[r["currency"]] = str((Decimal(int(r["minor"])) / (Decimal(10) ** digits)).quantize(
            Decimal(1) / (Decimal(10) ** digits)))
    return {"attributed_orders_24h": sum(int(r["n"]) for r in rows),
            "attributed_revenue_by_currency": revenue, "reported_by_client": True}


def hourly(store_id: str, tenant_id: str, since: int) -> dict[int, int]:
    """Confirmed conversions per epoch hour, from ``since`` (seconds) on."""
    with _db_lock, _conn() as con:
        rows = con.execute(
            "SELECT hour, SUM(conversions) AS n FROM m2m_attribution"
            " WHERE tenant_id=? AND store_id=? AND hour>=? GROUP BY hour",
            (tenant_id, store_id, since // 3600)).fetchall()
    return {int(r["hour"]): int(r["n"]) for r in rows}


def export_store(store_id: str, tenant_id: str) -> dict[str, Any]:
    """The 24 h figures and every retained hourly bucket (the purge deletes them all)."""
    with _db_lock, _conn() as con:
        rows = con.execute(
            "SELECT source_id, hour, currency, conversions, amount_minor FROM m2m_attribution"
            " WHERE tenant_id=? AND store_id=? ORDER BY hour, source_id, currency", (tenant_id, store_id)).fetchall()
    return {"attribution_24h": summary(store_id, tenant_id),
            "attribution_buckets": [{"source_id": r["source_id"], "hour_start_unix": int(r["hour"]) * 3600,
                                     "currency": r["currency"], "conversions": int(r["conversions"]),
                                     "amount_minor": int(r["amount_minor"])} for r in rows]}
