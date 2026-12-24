"""
warden/m2m_store/fulfillment_3pl.py
───────────────────────────────────
Task 20: a paid native order goes to one of the seller's own 3PL warehouses.

* The buyer's address arrives only in the payment provider's signed webhook. It
  is sealed (AES-256-GCM, bound to tenant and order), never returned, exported or
  logged; wiped at once on cancel or completed return, 14 days after delivery,
  30 days at the latest.
* Only a store with an active warehouse stores an address at all.
* The duty regime is an estimate from the warehouse's region and the buyer's
  country. It is not a customs determination.
* ``safety_stock_buffer`` is held back from every sellable figure.
* "Requires lot / expiry" only limits routing to warehouses the seller marked as
  able to do it; lots and dates are kept by the warehouse, not by us.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import BaseModel, ConfigDict, Field

from warden.db.ddl_registry import register

from . import providers_3pl as providers
from . import slack_connect, telemetry
from . import storefront as sf
from .inventory import _conn, _db_lock, add_stock_in, immediate_tx

log = logging.getLogger("warden.m2m_store.3pl")

Region = Literal["US", "EU", "UK", "AE_MAINLAND", "AE_FREEZONE"]
ProviderName = Literal["shipbob", "quiqup", "custom_3pl"]

EU27 = frozenset({
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV", "LT",
    "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE"})
GCC_NON_UAE = frozenset({"SA", "KW", "QA", "BH", "OM"})

MAX_WAREHOUSES = 10
MAX_WEBHOOK_BYTES = 64 * 1024
MAX_MATRIX_ROWS = 500
MAX_SYNC_PRODUCTS = 200
TOLERANCE_S = 300
SCRUB_DELIVERED_DAYS = 14
SCRUB_MAX_DAYS = 30
MAX_PENDING_EVENTS = 500
SUBMIT_LOCK_S = 60
STOCK_CAP = 10

FINAL_STATES = ("DELIVERED", "CANCELED", "RETURN_COMPLETED")
_RANK = {"UNROUTED": 0, "QUEUED": 0, "SUBMITTED": 1, "PICKING": 2, "ON_HOLD": 2, "EXCEPTION": 2,
         "SHIPPED": 3, "OUT_FOR_DELIVERY": 4, "DELIVERED": 5, "CANCELED": 6,
         "RETURN_INITIATED": 6, "RETURN_COMPLETED": 7}
ALERT_STATES = ("ON_HOLD", "EXCEPTION", "UNROUTED")
RETRYABLE = ("UNROUTED", "QUEUED", "ON_HOLD", "EXCEPTION")
# Provider errors raised after the request may have been taken: the warehouse's answer is unknown.
UNCERTAIN_SEND_CODES = ("response_too_large", "provider_redirect")
# Ledger reason suffix: the order was paid before its stock debits were recorded, so nothing came back.
UNRECORDED = ":unrecorded"

register("m2m_store", "fulfillment_3pl", """
    CREATE TABLE IF NOT EXISTS warehouse_locations (
        id                          TEXT PRIMARY KEY,
        store_id                    TEXT NOT NULL,
        tenant_id                   TEXT NOT NULL,
        name                        TEXT NOT NULL,
        region                      TEXT NOT NULL,
        provider                    TEXT NOT NULL,
        sandbox_mode                INTEGER NOT NULL DEFAULT 0,
        encrypted_credentials       TEXT NOT NULL,
        credentials_hint            TEXT NOT NULL DEFAULT '',
        supports_dg_hazmat          INTEGER NOT NULL DEFAULT 0,
        supports_lot_fefo           INTEGER NOT NULL DEFAULT 0,
        safety_stock_buffer         INTEGER NOT NULL DEFAULT 2,
        priority                    INTEGER NOT NULL DEFAULT 10,
        allows_cross_border_fallback INTEGER NOT NULL DEFAULT 0,
        default_service_level       TEXT NOT NULL DEFAULT '',
        sla_summary                 TEXT NOT NULL DEFAULT '',
        is_active                   INTEGER NOT NULL DEFAULT 1,
        provider_location_id        INTEGER,
        origin_json                 TEXT NOT NULL DEFAULT '',
        created_at                  TEXT NOT NULL,
        updated_at                  TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_3pl_wh_store ON warehouse_locations(store_id);
    CREATE TABLE IF NOT EXISTS warehouse_inventory (
        warehouse_id      TEXT NOT NULL,
        store_id          TEXT NOT NULL,
        tenant_id         TEXT NOT NULL,
        sku               TEXT NOT NULL,
        on_hand           INTEGER NOT NULL DEFAULT 0,
        reserved          INTEGER NOT NULL DEFAULT 0,
        inbound_receiving INTEGER NOT NULL DEFAULT 0,
        level_at          INTEGER NOT NULL DEFAULT 0,
        level_seq         INTEGER NOT NULL DEFAULT -1,
        updated_at        TEXT NOT NULL,
        PRIMARY KEY (warehouse_id, sku)
    );
    CREATE TABLE IF NOT EXISTS fulfillment_stock_restorations (
        checkout_session_id TEXT PRIMARY KEY,
        store_id            TEXT NOT NULL,
        tenant_id           TEXT NOT NULL,
        reason              TEXT NOT NULL,
        restored_at         TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS fulfillment_dispute_holds (
        checkout_session_id TEXT PRIMARY KEY,
        store_id            TEXT NOT NULL,
        tenant_id           TEXT NOT NULL,
        released            INTEGER NOT NULL DEFAULT 0,
        version             INTEGER NOT NULL DEFAULT 1,
        updated_at          TEXT NOT NULL
    );
    -- A seller's cancel that keeps the units off sale, while its warehouse call runs: the
    -- warehouse's own CANCELED event in that window must not put them back (_seller_keeps_units).
    CREATE TABLE IF NOT EXISTS fulfillment_cancel_intents (
        shipment_id    TEXT PRIMARY KEY,
        store_id       TEXT NOT NULL,
        tenant_id      TEXT NOT NULL,
        dispatch_token TEXT NOT NULL,
        created_at     TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS fulfillment_dispatch_due (
        shipment_id TEXT PRIMARY KEY,
        store_id    TEXT NOT NULL,
        tenant_id   TEXT NOT NULL,
        due_at      INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS fulfillment_shipments (
        id                       TEXT PRIMARY KEY,
        store_id                 TEXT NOT NULL,
        tenant_id                TEXT NOT NULL,
        checkout_session_id      TEXT NOT NULL UNIQUE,
        warehouse_id             TEXT NOT NULL DEFAULT '',
        provider                 TEXT NOT NULL DEFAULT '',
        idempotency_uuid         TEXT NOT NULL,
        attempt                  INTEGER NOT NULL DEFAULT 1,
        external_order_id        TEXT NOT NULL DEFAULT '',
        duty_regime              TEXT NOT NULL DEFAULT '',
        service_level            TEXT NOT NULL DEFAULT '',
        state                    TEXT NOT NULL,
        provider_state_at        TEXT NOT NULL DEFAULT '',
        hold_or_exception_reason TEXT,
        items_json               TEXT NOT NULL,
        reservation_open         INTEGER NOT NULL DEFAULT 0,
        submit_lock_until        INTEGER NOT NULL DEFAULT 0,
        create_uncertain         INTEGER NOT NULL DEFAULT 0,
        dispatch_token           TEXT NOT NULL DEFAULT '',
        late_external_order_id   TEXT NOT NULL DEFAULT '',
        terminal_at              TEXT,
        carrier                  TEXT NOT NULL DEFAULT '',
        tracking_number          TEXT NOT NULL DEFAULT '',
        tracking_url             TEXT NOT NULL DEFAULT '',
        destination_country      TEXT NOT NULL DEFAULT '',
        encrypted_shipping_pii   TEXT,
        pii_scrubbed_at          TEXT,
        shipped_at               TEXT,
        delivered_at             TEXT,
        created_at               TEXT NOT NULL,
        updated_at               TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_3pl_shp_store ON fulfillment_shipments(store_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_3pl_shp_external ON fulfillment_shipments(warehouse_id, external_order_id);
    CREATE INDEX IF NOT EXISTS idx_3pl_shp_ref ON fulfillment_shipments(idempotency_uuid);
    CREATE TABLE IF NOT EXISTS fulfillment_pending_events (
        warehouse_id      TEXT NOT NULL,
        external_order_id TEXT NOT NULL,
        state             TEXT NOT NULL,
        store_id          TEXT NOT NULL,
        tenant_id         TEXT NOT NULL,
        event_json        TEXT NOT NULL,
        created_at        TEXT NOT NULL,
        PRIMARY KEY (warehouse_id, external_order_id, state)
    );
    CREATE TABLE IF NOT EXISTS warehouse_inbounds (
        id              TEXT PRIMARY KEY,
        store_id        TEXT NOT NULL,
        tenant_id       TEXT NOT NULL,
        warehouse_id    TEXT NOT NULL,
        external_wro_id TEXT NOT NULL DEFAULT '',
        status          TEXT NOT NULL DEFAULT 'DRAFT',
        items_json      TEXT NOT NULL,
        eta_date        TEXT NOT NULL DEFAULT '',
        created_at      TEXT NOT NULL,
        updated_at      TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS fulfillment_webhook_events (
        warehouse_id      TEXT NOT NULL,
        external_event_id TEXT NOT NULL,
        topic             TEXT NOT NULL,
        processed_at      TEXT NOT NULL,
        PRIMARY KEY (warehouse_id, external_event_id)
    );
""")


class FulfillmentError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message
        self.learned = ""  # a warehouse order number found on the way, set by _cancel_at_provider


def _not_found() -> FulfillmentError:
    return FulfillmentError(404, "not_found", "Not found")


def _now() -> str:
    return datetime.now(UTC).isoformat()


# ── Vault ─────────────────────────────────────────────────────────────────────

def _key(purpose: bytes) -> bytes:
    master = os.getenv("VAULT_MASTER_KEY", "").encode()
    if len(master) < 16:
        raise FulfillmentError(503, "vault_unavailable", "Fulfillment is not available right now.")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"shadow-warden-3pl-vault-v1",
                info=purpose).derive(master)


def _seal(data: dict[str, str], purpose: bytes, aad: str) -> str:
    nonce = os.urandom(12)
    raw = json.dumps(data, separators=(",", ":"), sort_keys=True).encode()
    return "v1:" + base64.urlsafe_b64encode(
        nonce + AESGCM(_key(purpose)).encrypt(nonce, raw, aad.encode())).decode("ascii")


def _unseal(blob: str, purpose: bytes, aad: str) -> dict[str, str]:
    try:
        if not blob.startswith("v1:"):
            raise ValueError("version")
        raw = base64.urlsafe_b64decode(blob[3:].encode("ascii"))
        data = json.loads(AESGCM(_key(purpose)).decrypt(raw[:12], raw[12:], aad.encode()))
        if not isinstance(data, dict):
            raise ValueError("shape")
    except (ValueError, InvalidTag) as exc:
        raise FulfillmentError(503, "vault_unavailable", "Stored data could not be opened.") from exc
    return {str(k): str(v) for k, v in data.items()}


_CREDS = b"3pl-credentials-aes256gcm"
_PII = b"3pl-ephemeral-shipping-pii-aes256gcm"


def _creds_aad(tenant_id: str, store_id: str, warehouse_id: str) -> str:
    return f"tenant:{tenant_id}:store:{store_id}:wh:{warehouse_id}"


def seal_credentials(creds: dict[str, str], *, tenant_id: str, store_id: str, warehouse_id: str) -> str:
    return _seal(creds, _CREDS, _creds_aad(tenant_id, store_id, warehouse_id))


def open_credentials(blob: str, *, tenant_id: str, store_id: str, warehouse_id: str) -> dict[str, str]:
    return _unseal(blob, _CREDS, _creds_aad(tenant_id, store_id, warehouse_id))


def seal_pii(address: dict[str, str], *, tenant_id: str, order_id: str) -> str:
    return _seal(address, _PII, f"tenant:{tenant_id}:order:{order_id}")


def open_pii(blob: str, *, tenant_id: str, order_id: str) -> dict[str, str]:
    return _unseal(blob, _PII, f"tenant:{tenant_id}:order:{order_id}")


# ── Webhook signatures ────────────────────────────────────────────────────────

def _fresh(timestamp: str, now: int | None) -> bool:
    ts = timestamp.strip()
    if not ts.isascii() or not ts.isdigit() or len(ts) > 12:
        return False
    return abs((int(time.time()) if now is None else now) - int(ts)) <= TOLERANCE_S


def verify_shipbob(raw: bytes, event_id: str, timestamp: str, signature: str, secret: str,
                   now: int | None = None) -> bool:
    """Standard Webhooks: base64 HMAC-SHA256 over ``id.timestamp.body``."""
    if not (event_id and signature and secret and _fresh(timestamp, now)):
        return False
    try:
        key = base64.b64decode(secret.strip().removeprefix("wh" + "sec_"), validate=True)
    except ValueError:
        return False
    if not key:
        return False
    want = base64.b64encode(hmac.new(key, f"{event_id}.{timestamp}.".encode() + raw, hashlib.sha256).digest())
    matched = False
    for part in signature.split():
        version, _, value = part.partition(",")
        if version == "v1" and hmac.compare_digest(want, value.encode()):
            matched = True
    return matched


def verify_hex(raw: bytes, timestamp: str, signature: str, secret: str, now: int | None = None) -> bool:
    """Quiqup and custom 3PL: lowercase hex HMAC-SHA256 over ``timestamp.body``."""
    if not (signature and secret and _fresh(timestamp, now)):
        return False
    want = hmac.new(secret.encode(), f"{timestamp}.".encode() + raw, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want.encode(), signature.strip().lower().encode())


# ── Routing ───────────────────────────────────────────────────────────────────

def available_to_promise(on_hand: int, reserved: int, safety_buffer: int) -> int:
    return max(0, on_hand - reserved - safety_buffer)


def order_uuid(store_id: str, order_id: str, attempt: int = 1) -> str:
    name = f"shadow-warden-3pl/{store_id}/{order_id}"
    return str(uuid.uuid5(uuid.NAMESPACE_URL, name if attempt == 1 else f"{name}/{attempt}"))


def _unlocated(wh: Any) -> bool:
    """A ShipBob node with no fulfillment center: its stock is unknown, so it has none."""
    w = dict(wh)
    return w.get("provider") == "shipbob" and not w.get("provider_location_id")


def route_order(*, country: str, cart: dict[str, int], meta: dict[str, dict[str, Any]],
                warehouses: list[dict[str, Any]],
                stock: dict[str, dict[str, tuple[int, int]]]) -> tuple[dict[str, Any] | None, str]:
    """One warehouse that can ship the whole cart, and the duty regime that follows from it.

    ``cart`` is SKU -> quantity, ``meta`` SKU -> product customs fields, ``stock``
    warehouse id -> SKU -> (on_hand, reserved).
    """
    cc = country.strip().upper()
    preferred: list[str] = (
        ["US"] if cc == "US" else ["EU"] if cc in EU27 else ["UK"] if cc == "GB"
        else ["AE_MAINLAND", "AE_FREEZONE"] if cc == "AE"
        else ["AE_FREEZONE", "AE_MAINLAND"] if cc in GCC_NON_UAE else [])
    needs_dg = any(meta.get(s, {}).get("dg_hazmat_class", "NONE") != "NONE" for s in cart)
    needs_fefo = any(meta.get(s, {}).get("requires_lot_expiry_fefo") for s in cart)

    def eligible(wh: dict[str, Any]) -> bool:
        if not wh["is_active"] or _unlocated(wh) or (needs_dg and not wh["supports_dg_hazmat"]) \
                or (needs_fefo and not wh["supports_lot_fefo"]):
            return False
        have = stock.get(wh["id"], {})
        return all(available_to_promise(*have.get(sku, (0, 0)), wh["safety_stock_buffer"]) >= qty
                   for sku, qty in cart.items())

    def order(wh: dict[str, Any]) -> tuple[int, str]:
        return wh["priority"], wh["id"]

    for region in preferred:
        fit = sorted((w for w in warehouses if w["region"] == region and eligible(w)), key=order)
        if fit:
            regime = "DOMESTIC_DUTY_CLEARED"
            if cc == "AE" and region == "AE_FREEZONE":
                regime = "UAE_FZ_TO_MAINLAND_MIRSAL2_5PCT_DUTY_5PCT_VAT"
            elif cc in GCC_NON_UAE and region == "AE_FREEZONE":
                regime = "DUBAI_FZ_REEXPORT_0PCT_UAE_DUTY"
            elif cc in GCC_NON_UAE:
                regime = "CROSS_BORDER_EXPORT"
            return fit[0], regime
    fallback = sorted((w for w in warehouses if w["allows_cross_border_fallback"] and eligible(w)),
                      key=lambda w: (w["region"] != "AE_FREEZONE", *order(w)))
    if fallback:
        return fallback[0], "CROSS_BORDER_EXPORT"
    return None, "NO_ELIGIBLE_SINGLE_WAREHOUSE"


# ── Reading ───────────────────────────────────────────────────────────────────

def _products(con: Any, store_id: str, ids: list[str] | None = None) -> dict[str, dict[str, Any]]:
    rows = con.execute(
        "SELECT id, data_json FROM m2m_products WHERE json_extract(data_json,'$.store_id')=?"
        " AND COALESCE(json_extract(data_json,'$.deleted_at'),'')=''", (store_id,)).fetchall()
    out = {r["id"]: json.loads(r["data_json"]) for r in rows}
    return out if ids is None else {i: out[i] for i in ids if i in out}


def _warehouses(con: Any, store_id: str) -> list[dict[str, Any]]:
    return [dict(r) for r in con.execute(
        "SELECT * FROM warehouse_locations WHERE store_id=? ORDER BY priority, id", (store_id,)).fetchall()]


def _stock(con: Any, store_id: str) -> dict[str, dict[str, tuple[int, int]]]:
    out: dict[str, dict[str, tuple[int, int]]] = {}
    for r in con.execute("SELECT warehouse_id, sku, on_hand, reserved FROM warehouse_inventory"
                         " WHERE store_id=?", (store_id,)).fetchall():
        out.setdefault(r["warehouse_id"], {})[r["sku"]] = (r["on_hand"], r["reserved"])
    return out


def _count_metric(region: str, provider: str, state: str) -> None:
    telemetry.shipment(region, provider, state)


def _alert(shipment: dict[str, Any], warehouse_name: str) -> None:
    slack_connect.notify(
        shipment["tenant_id"], shipment["store_id"], "fulfillment_exception",
        {"Warehouse": warehouse_name or "None", "Order ID": shipment["checkout_session_id"],
         "Duty Regime": shipment["duty_regime"] or "Unknown",
         "Reason Code": shipment["hold_or_exception_reason"] or shipment["state"]},
        once_key=f"3pl:{shipment['id']}:{shipment['state']}:{shipment['attempt']}")


def _alert_by_id(shipment_id: str) -> None:
    with _db_lock, _conn() as con:
        r = con.execute("SELECT s.*, w.name AS wh_name, w.region AS region FROM fulfillment_shipments s"
                        " LEFT JOIN warehouse_locations w ON w.id=s.warehouse_id WHERE s.id=?",
                        (shipment_id,)).fetchone()
    if r is None:
        return
    _count_metric(r["region"] or "NONE", r["provider"] or "none", r["state"])
    if r["state"] in ALERT_STATES:
        _alert(dict(r), r["wh_name"] or "")


# ── Retention ─────────────────────────────────────────────────────────────────

def scrub_pii(now: datetime | None = None) -> int:
    """Wipe sealed addresses: at once on cancel or completed return, 14 days after delivery,
    30 days at the latest."""
    now = now or datetime.now(UTC)
    short = (now - timedelta(days=SCRUB_DELIVERED_DAYS)).isoformat()
    hard = (now - timedelta(days=SCRUB_MAX_DAYS)).isoformat()
    with _db_lock, _conn() as con:
        con.execute("DELETE FROM fulfillment_pending_events WHERE created_at<=?", (hard,))
        return con.execute(
            "UPDATE fulfillment_shipments SET encrypted_shipping_pii=NULL, pii_scrubbed_at=?"
            " WHERE encrypted_shipping_pii IS NOT NULL"
            " AND (state IN ('CANCELED','RETURN_COMPLETED') OR created_at<=? OR terminal_at<=?)",
            (now.isoformat(), hard, short)).rowcount


# ── Reservations ──────────────────────────────────────────────────────────────

def _reserve(con: Any, warehouse: dict[str, Any], cart: dict[str, int]) -> None:
    for sku, qty in cart.items():
        if con.execute(
            "UPDATE warehouse_inventory SET reserved=reserved+?, updated_at=? WHERE warehouse_id=? AND sku=?"
            " AND on_hand-reserved-? >= ?",
                (qty, _now(), warehouse["id"], sku, warehouse["safety_stock_buffer"], qty)).rowcount != 1:
            raise FulfillmentError(409, "out_of_stock", "The warehouse no longer has the stock.")


def _close_reservation(con: Any, shipment: Any, *, shipped: bool) -> None:
    """``shipped`` - the provider has taken the stock over, so on_hand drops with it."""
    if not con.execute("UPDATE fulfillment_shipments SET reservation_open=0 WHERE id=? AND reservation_open=1",
                       (shipment["id"],)).rowcount:
        return
    for line in json.loads(shipment["items_json"]):
        con.execute(
            "UPDATE warehouse_inventory SET reserved=MAX(0, reserved-?), on_hand=MAX(0, on_hand-?), updated_at=?"
            " WHERE warehouse_id=? AND sku=?",
            (line["qty"], line["qty"] if shipped else 0, _now(), shipment["warehouse_id"], line["sku"]))


def restore_order_stock(con: Any, session_id: str, reason: str) -> str:
    """Give a paid order's units back to the store's stock, at most once per order.

    The units are those the payment actually took (``checkout_stock_debits``): an oversold line took
    less than it ordered, and only that comes back. Inside the caller's transaction: the ledger row
    and the stock move together, so a replayed refund, a cancel after it or a completed return finds
    the row and restores nothing more.

    Returns "restored", "already" (an earlier restore holds the ledger row), "missing" (no such
    order) or "unrecorded": an order paid before the debits were recorded. Nothing is added back for
    it, since what its payment took is unknown; the ledger row says so and the seller checks the stock.
    """
    r = con.execute("SELECT store_id, tenant_id, line_items_json FROM checkout_sessions WHERE id=?",
                    (session_id,)).fetchone()
    if r is None:
        return "missing"
    debits = con.execute("SELECT product_id, qty FROM checkout_stock_debits WHERE checkout_session_id=?"
                         " ORDER BY line_no", (session_id,)).fetchall()
    recorded = bool(debits) or not json.loads(r["line_items_json"])
    if con.execute("INSERT OR IGNORE INTO fulfillment_stock_restorations(checkout_session_id, store_id,"
                   " tenant_id, reason, restored_at) VALUES(?,?,?,?,?)",
                   (session_id, r["store_id"], r["tenant_id"],
                    (reason if recorded else f"{reason}{UNRECORDED}")[:40], _now())).rowcount != 1:
        return "already"
    if not recorded:
        return "unrecorded"
    for product_id, qty in debits:
        if int(qty) > 0:
            add_stock_in(con, product_id, int(qty))
    return "restored"


def _note_refund_restock(con: Any, session_id: str) -> None:
    """A refunded order whose units came back: its "check for a return" note says so instead."""
    restored = con.execute("SELECT reason FROM fulfillment_stock_restorations WHERE checkout_session_id=?",
                           (session_id,)).fetchone()
    if restored:
        con.execute("UPDATE checkout_aftercare SET note=?, updated_at=? WHERE checkout_session_id=?"
                    " AND note='refunded_check_return'",
                    ("refunded_check_stock" if str(restored[0]).endswith(UNRECORDED) else "refunded_restocked",
                     _now(), session_id))


def _restock_unrecorded(con: Any, session_id: str) -> bool:
    row = con.execute("SELECT reason FROM fulfillment_stock_restorations WHERE checkout_session_id=?",
                      (session_id,)).fetchone()
    return bool(row) and str(row[0]).endswith(UNRECORDED)


def payment_reversed(con: Any, session_id: str, *, refunded: bool) -> str:
    """What a refunded (``refunded``) or disputed payment does to its shipment. No provider is called.

    "canceled": not yet with the warehouse, so the shipment is stopped and the stock returns once
    (or an earlier cancel already returned it).
    "canceled_unrecorded": stopped too, but the order predates the stock-debit record, so nothing
    was put back (``restore_order_stock``); the seller checks the stock.
    "on_hold": a dispute on an order not yet sent; it waits for the seller.
    "review": the order may already be with the warehouse or the carrier, the seller cancelled the
    shipment without restocking (to send it another way), or there is no shipment record; the
    seller decides (a return), nothing is restocked here.
    """
    s = con.execute("SELECT * FROM fulfillment_shipments WHERE checkout_session_id=?", (session_id,)).fetchone()
    if s is None:
        return "review"
    if con.execute("SELECT 1 FROM fulfillment_stock_restorations WHERE checkout_session_id=?",
                   (session_id,)).fetchone():
        # The units are already back (a cancel, or a completed return): nothing more to restock.
        return "canceled_unrecorded" if _restock_unrecorded(con, session_id) else "canceled"
    if s["state"] == "CANCELED" and not s["shipped_at"]:
        # Every cancel that put units back holds a ledger row (above). One without it is the
        # seller's own cancel that kept them off sale to send the goods another way: they may have
        # left since, so a refund restocks nothing and the seller checks for a return.
        return "review"
    now = int(time.time())
    unsent = ("(state IN ('UNROUTED','QUEUED') OR (state='ON_HOLD' AND hold_or_exception_reason="
              "'PAYMENT_DISPUTED')) AND external_order_id='' AND create_uncertain=0"
              " AND late_external_order_id='' AND submit_lock_until<?")
    # A new dispatch token in the same statement: a submit that claims the row later finds no QUEUED
    # row, and one that already claimed it holds the lock, which this condition refuses.
    if refunded:
        moved = con.execute(
            "UPDATE fulfillment_shipments SET state='CANCELED', hold_or_exception_reason='PAYMENT_REFUNDED',"
            " dispatch_token=?, terminal_at=COALESCE(terminal_at, ?), updated_at=?, encrypted_shipping_pii=NULL,"
            f" pii_scrubbed_at=? WHERE id=? AND {unsent}",
            (uuid.uuid4().hex, _now(), _now(), _now(), s["id"], now)).rowcount
        if moved:
            _close_reservation(con, s, shipped=False)
            restore_order_stock(con, session_id, "payment_refunded")
            return "canceled_unrecorded" if _restock_unrecorded(con, session_id) else "canceled"
        return "review"
    # Kept on its own row, whatever the lease: a send that already claimed the shipment reads it just
    # before the warehouse call (``_send_blocked``), and only the seller's retry releases it.
    con.execute("INSERT INTO fulfillment_dispute_holds(checkout_session_id, store_id, tenant_id, released,"
                " updated_at) VALUES(?,?,?,0,?) ON CONFLICT(checkout_session_id) DO UPDATE SET released=0,"
                " version=version+1, updated_at=excluded.updated_at", (session_id, s["store_id"], s["tenant_id"], _now()))
    moved = con.execute(
        "UPDATE fulfillment_shipments SET state='ON_HOLD', hold_or_exception_reason='PAYMENT_DISPUTED',"
        f" dispatch_token=?, updated_at=? WHERE id=? AND {unsent}",
        (uuid.uuid4().hex, _now(), s["id"], now)).rowcount
    return "on_hold" if moved else "review"


# ── From a paid order to a shipment ───────────────────────────────────────────

def address_from_stripe(payload: dict[str, Any]) -> dict[str, str]:
    """The shipping address in a verified ``checkout.session.completed``; {} when there is none."""
    obj = (payload.get("data") or {}).get("object") or {}
    ship = (obj.get("collected_information") or {}).get("shipping_details") or obj.get("shipping_details") or {}
    addr = ship.get("address") or {}
    out = {
        "name": ship.get("name"), "address1": addr.get("line1"), "address2": addr.get("line2"),
        "city": addr.get("city"), "state": addr.get("state"), "postal_code": addr.get("postal_code"),
        "country": addr.get("country"), "phone": (obj.get("customer_details") or {}).get("phone"),
        "email": (obj.get("customer_details") or {}).get("email"),
    }
    clean = {k: str(v).strip()[:200] for k, v in out.items() if v}
    return clean if {"name", "address1", "city", "country"} <= clean.keys() else {}


def has_active_warehouse(store_id: str) -> bool:
    with _db_lock, _conn() as con:
        return con.execute("SELECT 1 FROM warehouse_locations WHERE store_id=? AND is_active=1 LIMIT 1",
                           (store_id,)).fetchone() is not None


def _plan(con: Any, store_id: str, items: list[dict[str, Any]], country: str,
          only: str = "") -> tuple[dict[str, Any] | None, str, list[dict[str, Any]], str]:
    """(warehouse, duty regime, shipment lines, reason when no warehouse)."""
    products = _products(con, store_id, [x["product_id"] for x in items])
    lines: list[dict[str, Any]] = []
    cart: dict[str, int] = {}
    meta: dict[str, dict[str, Any]] = {}
    for x in items:
        p = products.get(x["product_id"]) or {}
        sku = str(p.get("sku") or "")
        lines.append({"product_id": x["product_id"], "sku": sku, "title": str(x.get("title", ""))[:120],
                      "qty": int(x["qty"])})
        cart[sku] = cart.get(sku, 0) + int(x["qty"])
        seen = meta.get(sku, {})
        dg = seen.get("dg_hazmat_class", "NONE")
        meta[sku] = p | {
            "requires_lot_expiry_fefo": bool(seen.get("requires_lot_expiry_fefo") or p.get("requires_lot_expiry_fefo")),
            "dg_hazmat_class": dg if dg != "NONE" else p.get("dg_hazmat_class", "NONE")}
    if "" in cart:
        return None, "", lines, "SKU_MISSING"
    nodes = [w for w in _warehouses(con, store_id) if not only or w["id"] == only]
    wh, regime = route_order(country=country, cart=cart, meta=meta, warehouses=nodes,
                             stock=_stock(con, store_id))
    return (wh, regime, lines, "") if wh else (None, "", lines, regime)


def _cart(lines: list[dict[str, Any]]) -> dict[str, int]:
    cart: dict[str, int] = {}
    for x in lines:
        cart[x["sku"]] = cart.get(x["sku"], 0) + x["qty"]
    return cart


def create_shipment(con: Any, *, store_id: str, tenant_id: str, session_id: str,
                    items: list[dict[str, Any]], address: dict[str, str]) -> str | None:
    """Inside the payment transaction: route, reserve, record. None for a store with no warehouse."""
    if not con.execute("SELECT 1 FROM warehouse_locations WHERE store_id=? AND is_active=1 LIMIT 1",
                       (store_id,)).fetchone():
        return None
    wh, regime, lines, reason = _plan(con, store_id, items, address.get("country", ""))
    if not address:
        wh, regime, reason = None, "", "ADDRESS_UNAVAILABLE"
    sealed = None
    if address:
        try:
            sealed = seal_pii(address, tenant_id=tenant_id, order_id=session_id)
        except FulfillmentError:
            wh, regime, reason = None, "", "VAULT_UNAVAILABLE"  # no address kept, nothing reserved
    if wh:
        _reserve(con, wh, _cart(lines))
    sid, now = "shp_" + uuid.uuid4().hex, _now()
    inserted = con.execute(
        "INSERT OR IGNORE INTO fulfillment_shipments(id, store_id, tenant_id, checkout_session_id, warehouse_id,"
        " provider, idempotency_uuid, duty_regime, service_level, state, hold_or_exception_reason, items_json,"
        " reservation_open, destination_country, encrypted_shipping_pii, created_at, updated_at)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (sid, store_id, tenant_id, session_id, wh["id"] if wh else "", wh["provider"] if wh else "",
         order_uuid(store_id, session_id), regime, wh["default_service_level"] if wh else "",
         "QUEUED" if wh else "UNROUTED", reason or None, json.dumps(lines),
         1 if wh else 0, address.get("country", ""), sealed, now, now)).rowcount
    if inserted and wh:
        # Due until a send claims it: a process that stops before that leaves the row for
        # ``dispatch_stranded`` instead of a QUEUED order nobody sends.
        con.execute("INSERT OR IGNORE INTO fulfillment_dispatch_due(shipment_id, store_id, tenant_id, due_at)"
                    " VALUES(?,?,?,?)", (sid, store_id, tenant_id, int(time.time())))
    return sid


def record_unrouted(con: Any, *, store_id: str, tenant_id: str, session_id: str,
                    items: list[dict[str, Any]]) -> str | None:
    """The row left when ``create_shipment`` failed: the seller sees the paid order. No address is kept."""
    if not con.execute("SELECT 1 FROM warehouse_locations WHERE store_id=? AND is_active=1 LIMIT 1",
                       (store_id,)).fetchone():
        return None
    lines = [{"product_id": x["product_id"], "sku": "", "title": str(x.get("title", ""))[:120],
              "qty": int(x["qty"])} for x in items]
    sid, now = "shp_" + uuid.uuid4().hex, _now()
    con.execute(
        "INSERT OR IGNORE INTO fulfillment_shipments(id, store_id, tenant_id, checkout_session_id,"
        " idempotency_uuid, state, hold_or_exception_reason, items_json, created_at, updated_at)"
        " VALUES(?,?,?,?,?,'UNROUTED','INTERNAL',?,?,?)",
        (sid, store_id, tenant_id, session_id, order_uuid(store_id, session_id), json.dumps(lines), now, now))
    return sid


_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="3pl")


def _run(fn: Any) -> None:
    _pool.submit(fn)


def dispatch_later(shipment_id: str) -> None:
    """After the payment transaction committed. Never raises: the webhook must answer."""
    def work() -> None:
        try:
            submit(shipment_id)
            scrub_pii()
        except Exception as exc:  # a failed submit is left QUEUED for the seller's retry
            log.warning("3pl dispatch failed: %s", type(exc).__name__)
    try:  # queued now: the scheduled sweep leaves it to this send for a while
        with _db_lock, _conn() as con:
            con.execute("UPDATE fulfillment_dispatch_due SET due_at=? WHERE shipment_id=?",
                        (int(time.time()), shipment_id))
    except Exception as exc:
        log.warning("3pl dispatch mark failed: %s", type(exc).__name__)
    try:
        _run(work)
    except Exception as exc:
        log.warning("3pl dispatch not queued: %s", type(exc).__name__)



DISPATCH_GRACE_S = 120
STRANDED_BATCH = 25


def dispatch_stranded(limit: int = STRANDED_BATCH) -> int:
    """The scheduled sweep (``warden/workers/checkout_reversal_recon.py``): paid orders whose send never
    started, because the process stopped before its queued work ran or after a held refund was
    settled. Each is sent once through ``submit``, which still refuses a refunded order, one with a
    reversal kept for it, and a second send of a claimed one."""
    now = int(time.time())
    with _db_lock, _conn() as con:
        con.execute("DELETE FROM fulfillment_dispatch_due WHERE shipment_id NOT IN"
                    " (SELECT id FROM fulfillment_shipments WHERE state='QUEUED')")
        ids = [r[0] for r in con.execute(
            "SELECT d.shipment_id FROM fulfillment_dispatch_due d"
            " JOIN fulfillment_shipments f ON f.id=d.shipment_id"
            " WHERE d.due_at<? AND f.submit_lock_until<?"
            " AND f.checkout_session_id NOT IN (SELECT id FROM checkout_sessions WHERE state='REFUNDED')"
            " AND f.checkout_session_id NOT IN (SELECT checkout_session_id FROM checkout_pending_reversals)"
            " ORDER BY d.due_at LIMIT ?", (now - DISPATCH_GRACE_S, now, max(1, int(limit)))).fetchall()]
    for shipment_id in ids:
        try:
            submit(shipment_id)
        except Exception as exc:  # the next pass, or the seller's retry
            log.warning("3pl stranded send failed: %s", type(exc).__name__)
    return len(ids)

def _adapter(wh: dict[str, Any]) -> Any:
    creds = open_credentials(wh["encrypted_credentials"], tenant_id=wh["tenant_id"],
                             store_id=wh["store_id"], warehouse_id=wh["id"])
    return providers.adapter(wh["provider"], creds, sandbox=bool(wh["sandbox_mode"]),
                             location_id=wh["provider_location_id"],
                             origin=json.loads(wh["origin_json"]) if wh["origin_json"] else None)


def _load(con: Any, shipment_id: str) -> tuple[Any, dict[str, Any] | None]:
    s = con.execute("SELECT * FROM fulfillment_shipments WHERE id=?", (shipment_id,)).fetchone()
    if s is None:
        return None, None
    w = con.execute("SELECT * FROM warehouse_locations WHERE id=?", (s["warehouse_id"],)).fetchone()
    return s, dict(w) if w else None


REFUND_REASONS = ("PAYMENT_REFUNDED", "REFUNDED_CHECK_WAREHOUSE")


def _stop_after_refund(s: Any, wh: dict[str, Any] | None, uncertain: int) -> tuple[str, str, int, str]:
    """A refunded order whose send did not complete. When a create got no answer the warehouse may
    hold the order: it is looked up and cancelled before the stock goes back. If the warehouse
    cannot say, the shipment waits for the seller (who can cancel it) and nothing is restocked.
    The last value is the warehouse's number for an order found, cancelled or not, else ""."""
    learned = ""
    if uncertain:
        try:
            learned = _cancel_at_provider(dict(s) | {"create_uncertain": 1}, wh, resend=False)
        except FulfillmentError as exc:  # the number found still goes on the row, with its events
            return "EXCEPTION", "REFUNDED_CHECK_WAREHOUSE", 1, exc.learned
        except providers.ProviderError:
            return "EXCEPTION", "REFUNDED_CHECK_WAREHOUSE", 1, ""
    return "CANCELED", "PAYMENT_REFUNDED", 0, learned


def submit(shipment_id: str) -> None:
    """Send a QUEUED shipment to its warehouse, once at a time."""
    now = int(time.time())
    lease = now + SUBMIT_LOCK_S
    token = uuid.uuid4().hex
    with _db_lock, _conn() as con:
        # Never a refunded order, nor one with a refund or dispute kept for it and not applied yet
        # (native_checkout._release_reversals). This stops a refund that committed before the claim;
        # one that commits after it is caught by the checks around the warehouse call below.
        claimed = con.execute(
            "UPDATE fulfillment_shipments SET submit_lock_until=?, dispatch_token=?"
            " WHERE id=? AND state='QUEUED' AND submit_lock_until<?"
            " AND checkout_session_id NOT IN (SELECT id FROM checkout_sessions WHERE state='REFUNDED')"
            " AND checkout_session_id NOT IN (SELECT checkout_session_id FROM checkout_pending_reversals)",
            (lease, token, shipment_id, now)).rowcount
        if claimed:  # started: a failure from here on waits for the seller's retry, as before
            con.execute("DELETE FROM fulfillment_dispatch_due WHERE shipment_id=?", (shipment_id,))
        s, wh = _load(con, shipment_id)
    if not claimed or s is None:
        _alert_by_id(shipment_id)  # an UNROUTED shipment still tells the seller
        return
    state, reason, external = "QUEUED", "", ""
    uncertain = prior = s["create_uncertain"]
    stopped = False  # the buyer was refunded during the send and the warehouse took the cancel
    try:
        if wh is None or not s["encrypted_shipping_pii"]:
            raise providers.ProviderError("address_unavailable" if wh else "warehouse_removed")
        address = open_pii(s["encrypted_shipping_pii"], tenant_id=s["tenant_id"],
                           order_id=s["checkout_session_id"])
        client = _adapter(wh)
        with _db_lock, _conn() as con:  # before the call: a crash must not read as "never sent"
            blocked = _send_blocked(con, s["checkout_session_id"])
            if not blocked:
                con.execute("UPDATE fulfillment_shipments SET create_uncertain=1 WHERE id=?", (shipment_id,))
        if blocked == "payment_refunded":
            state, reason, uncertain, external = _stop_after_refund(s, wh, prior)
            raise FulfillmentError(409, reason.lower(), "")
        if blocked:  # a refund, a dispute or a kept reversal that committed after the claim
            raise FulfillmentError(409, blocked, "")
        uncertain = 1
        external = client.create_order(
            s["idempotency_uuid"], json.loads(s["items_json"]), address,
            service_level=s["service_level"], duty_regime=s["duty_regime"])
        state, uncertain = "SUBMITTED", 0
        with _db_lock, _conn() as con:
            refunded = _send_blocked(con, s["checkout_session_id"]) == "payment_refunded"
        if refunded:  # refunded while the warehouse was being called: take the order back
            try:
                client.cancel(external, address)
                stopped = True
            except providers.ProviderError as exc:  # it stays SUBMITTED; the seller sees the refund flag
                log.warning("3pl cancel after a refund failed: %s", exc.code)
    except providers.ProviderError as exc:
        # A later refusal says nothing about an earlier attempt that got no answer.
        uncertain = 1 if exc.transient or exc.code in UNCERTAIN_SEND_CODES else prior
        state, reason = ("QUEUED" if exc.transient else "EXCEPTION"), exc.code.upper()
    except FulfillmentError as exc:
        # A dispute holds the order for the seller; a refund whose earlier send is unknown is theirs to check.
        state = {"payment_disputed": "ON_HOLD", "refunded_check_warehouse": "EXCEPTION"}.get(exc.code, "QUEUED")
        reason = exc.code.upper()
    if state != "SUBMITTED" and reason not in REFUND_REASONS:
        # A refund that committed while the create failed: the order is not left reserved and unsent.
        with _db_lock, _conn() as con:
            refunded = _send_blocked(con, s["checkout_session_id"]) == "payment_refunded"
        if refunded:
            state, reason, uncertain, learned = _stop_after_refund(s, wh, uncertain)
            external = external or learned
    if stopped or reason == "PAYMENT_REFUNDED":
        state, reason = "CANCELED", "PAYMENT_REFUNDED"
    late = None
    with _db_lock, _conn() as con:
        if state not in ("SUBMITTED", "CANCELED") and reason not in REFUND_REASONS \
                and _send_blocked(con, s["checkout_session_id"]) == "payment_refunded":
            # Refunded after the check above. No warehouse call inside this transaction: an order
            # that may be with the warehouse is the seller's to check, any other one stops here.
            state, reason = ("EXCEPTION", "REFUNDED_CHECK_WAREHOUSE") if uncertain else ("CANCELED", "PAYMENT_REFUNDED")
        # Only the latest claim may write: a cancel or a retry since ours owns the row now.
        # The order id first and whatever the state: a webhook may have moved it while we waited.
        mine = con.execute(
            "UPDATE fulfillment_shipments SET external_order_id=CASE WHEN ?='' THEN external_order_id"
            " ELSE ? END, create_uncertain=?, submit_lock_until=0,"
            " late_external_order_id=CASE WHEN late_external_order_id=? THEN '' ELSE late_external_order_id END"
            " WHERE id=? AND dispatch_token=?",
            (external, external, uncertain, external, shipment_id, token)).rowcount
        if mine and state == "CANCELED":
            # Refunded before the warehouse kept the order: stopped, and the units go back once.
            # Events the warehouse sent for its order number before the row had it come first:
            # one that says the parcel left must keep the units off sale.
            if external:
                _apply_pending(con, shipment_id)
            now_row = con.execute("SELECT * FROM fulfillment_shipments WHERE id=?", (shipment_id,)).fetchone()
            if _left(now_row):
                # The warehouse took the cancel yet reports the parcel gone: the seller settles it.
                if _may_move(now_row["state"], "EXCEPTION", _floor(now_row)):
                    con.execute("UPDATE fulfillment_shipments SET state='EXCEPTION',"
                                " hold_or_exception_reason='CANCELED_AFTER_SHIPPED', updated_at=? WHERE id=?",
                                (_now(), shipment_id))
            # Any unshipped state: a webhook (picking, a hold) may have moved it during the cancel.
            elif now_row["state"] != "CANCELED" and con.execute(
                    "UPDATE fulfillment_shipments SET state='CANCELED', hold_or_exception_reason=?,"
                    " terminal_at=COALESCE(terminal_at, ?), updated_at=?, encrypted_shipping_pii=NULL,"
                    " pii_scrubbed_at=? WHERE id=? AND state=? AND shipped_at IS NULL",
                    (reason, _now(), _now(), _now(), shipment_id, now_row["state"])).rowcount:
                _close_reservation(con, now_row, shipped=False)
                restore_order_stock(con, s["checkout_session_id"], "payment_refunded")
            # Whoever closed it, this send or the warehouse's own cancel event meanwhile: once the
            # units are back the note says so, or says to count them when nothing was recorded.
            _note_refund_restock(con, s["checkout_session_id"])
        elif mine:
            current = con.execute(
                "UPDATE fulfillment_shipments SET state=?, hold_or_exception_reason=?, updated_at=?"
                " WHERE id=? AND state='QUEUED'", (state, reason or None, _now(), shipment_id)).rowcount
            if state == "SUBMITTED" and current:
                _close_reservation(con, s, shipped=True)
            if state == "ON_HOLD" and current:
                con.execute("UPDATE checkout_aftercare SET note='disputed_on_hold', updated_at=?"
                            " WHERE checkout_session_id=? AND note='disputed_check_shipment'",
                            (_now(), s["checkout_session_id"]))
            if external:
                _apply_pending(con, shipment_id)
        elif external and con.execute(  # a parcel may exist that the row does not know: tell the seller
                "UPDATE fulfillment_shipments SET late_external_order_id=? WHERE id=? AND external_order_id<>?",
                (external, shipment_id, external)).rowcount:
            late = dict(s) | {"hold_or_exception_reason": "CHECK_WAREHOUSE_ORDER", "state": "LATE_ORDER"}
    if late:
        _alert(late, wh["name"] if wh else "")
    _alert_by_id(shipment_id)
    scrub_pii()


# ── Seller: warehouses ────────────────────────────────────────────────────────

class CredentialsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    access_token: str = Field(default="", max_length=2000, pattern=r"^[\x21-\x7e]*$")
    channel_id: str = Field(default="", max_length=20, pattern=r"^[0-9]*$")
    webhook_secret: str = Field(default="", max_length=200, pattern=r"^[\x21-\x7e]*$")
    endpoint: str = Field(default="", max_length=300)


class OriginIn(BaseModel):
    """The seller's own warehouse address; Quiqup needs it on every order."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=50)
    address1: str = Field(..., min_length=1, max_length=255)
    city: str = Field(..., min_length=1, max_length=50)
    country_code: str = Field(..., pattern=r"^[A-Z]{2}$")
    phone: str = Field(..., pattern=r"^\+[0-9]{6,15}$")


class WarehouseIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=80)
    region: Region
    provider: ProviderName
    sandbox_mode: bool = False
    supports_dg_hazmat: bool = False
    supports_lot_fefo: bool = False
    safety_stock_buffer: int = Field(default=2, ge=0, le=500)
    priority: int = Field(default=10, ge=1, le=100)
    allows_cross_border_fallback: bool = False
    default_service_level: str = Field(default="", max_length=40, pattern=r"^[A-Za-z0-9 ._\-]*$")
    sla_summary: str = Field(default="", max_length=120)
    is_active: bool = True
    credentials: CredentialsIn | None = None
    provider_location_id: int | None = Field(default=None, ge=1, le=10_000_000)
    origin: OriginIn | None = None


class WarehousePatch(BaseModel):
    """Only what the seller sent changes."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=80)
    region: Region | None = None
    provider: ProviderName | None = None
    sandbox_mode: bool | None = None
    supports_dg_hazmat: bool | None = None
    supports_lot_fefo: bool | None = None
    safety_stock_buffer: int | None = Field(default=None, ge=0, le=500)
    priority: int | None = Field(default=None, ge=1, le=100)
    allows_cross_border_fallback: bool | None = None
    default_service_level: str | None = Field(default=None, max_length=40, pattern=r"^[A-Za-z0-9 ._\-]*$")
    sla_summary: str | None = Field(default=None, max_length=120)
    is_active: bool | None = None
    credentials: CredentialsIn | None = None
    provider_location_id: int | None = Field(default=None, ge=1, le=10_000_000)
    origin: OriginIn | None = None


_NEEDS = {"shipbob": ("access_token", "channel_id", "webhook_secret"),
          "quiqup": ("access_token", "webhook_secret"),
          "custom_3pl": ("endpoint", "webhook_secret")}


def _checked_credentials(provider: str, given: CredentialsIn | None) -> tuple[dict[str, str], str, str]:
    """(credentials to seal, the hint to show, a secret to show once)."""
    values = given.model_dump() if given else {}
    creds = {k: v for k, v in values.items() if v and k in _NEEDS[provider]}
    once = ""
    if provider == "custom_3pl":
        try:
            creds["endpoint"] = providers.clean_endpoint(creds.get("endpoint", ""))
        except providers.ProviderError as exc:
            raise FulfillmentError(422, exc.code, "Use an https address on the public internet.") from exc
        if "webhook_secret" not in creds:
            creds["webhook_secret"] = once = secrets.token_urlsafe(32)
        creds["signing_secret"] = creds["webhook_secret"]
    missing = [k for k in _NEEDS[provider] if not creds.get(k)]
    if missing:
        raise FulfillmentError(422, "credentials", "Missing: " + ", ".join(missing))
    hint = creds.get("endpoint") or f"…{creds['access_token'][-4:]}"
    return creds, hint, once


def webhook_url(slug: str, warehouse_id: str) -> str:
    from warden.config import settings
    return f"{settings.public_api_url.rstrip('/')}/m2m-store/storefront/{slug}/webhooks/3pl/{warehouse_id}"


def _wh_view(row: dict[str, Any], slug: str) -> dict[str, Any]:
    flags = ("sandbox_mode", "supports_dg_hazmat", "supports_lot_fefo", "allows_cross_border_fallback",
             "is_active")
    out = {k: v for k, v in row.items() if k not in ("encrypted_credentials", "tenant_id")}
    out.update({k: bool(out[k]) for k in flags})
    out["webhook_url"] = webhook_url(slug, row["id"])
    raw = out.pop("origin_json", "")
    out["origin"] = json.loads(raw) if raw else None
    return out


def _owned_warehouse(con: Any, warehouse_id: str, store_id: str, tenant_id: str) -> dict[str, Any]:
    r = con.execute("SELECT * FROM warehouse_locations WHERE id=? AND store_id=? AND tenant_id=?",
                    (warehouse_id, store_id, tenant_id)).fetchone()
    if r is None:
        raise _not_found()
    return dict(r)


def list_warehouses(store_id: str, tenant_id: str) -> list[dict[str, Any]]:
    store = sf.get_store(store_id, tenant_id)
    with _db_lock, _conn() as con:
        return [_wh_view(w, store["slug"]) for w in _warehouses(con, store_id)]


_COLUMNS = ("name", "region", "provider", "sandbox_mode", "supports_dg_hazmat", "supports_lot_fefo",
            "safety_stock_buffer", "priority", "allows_cross_border_fallback", "default_service_level",
            "sla_summary", "is_active", "provider_location_id")


def _text_ok(*texts: str) -> None:
    from .connected_sites import _injected
    if any(_injected(t) for t in texts if t):
        raise FulfillmentError(422, "text_refused", "That text was refused. Use plain descriptive words.")


def _location_required() -> FulfillmentError:
    return FulfillmentError(422, "location_required", "Set the ShipBob fulfillment center ID.")


def create_warehouse(store_id: str, tenant_id: str, body: WarehouseIn) -> dict[str, Any]:
    store = sf.get_store(store_id, tenant_id)
    _text_ok(body.name, body.sla_summary, *(body.origin.model_dump().values() if body.origin else ()))
    if body.provider == "quiqup" and body.origin is None:
        raise FulfillmentError(422, "origin_required", "Quiqup needs the warehouse address it ships from.")
    if body.provider == "shipbob" and not body.provider_location_id:
        raise _location_required()
    origin = body.origin.model_dump_json() if body.origin else ""
    creds, hint, once = _checked_credentials(body.provider, body.credentials)
    wid, now = "wh_" + uuid.uuid4().hex, _now()
    sealed = seal_credentials(creds, tenant_id=tenant_id, store_id=store_id, warehouse_id=wid)
    values = body.model_dump(include=set(_COLUMNS))
    with _db_lock, _conn() as con:
        if len(_warehouses(con, store_id)) >= MAX_WAREHOUSES:
            raise FulfillmentError(409, "limit", f"A store can connect {MAX_WAREHOUSES} warehouses.")
        con.execute(
            "INSERT INTO warehouse_locations(id, store_id, tenant_id, encrypted_credentials, credentials_hint,"
            " created_at, updated_at, name, region, provider, sandbox_mode, supports_dg_hazmat,"
            " supports_lot_fefo, safety_stock_buffer, priority, allows_cross_border_fallback,"
            " default_service_level, sla_summary, is_active, provider_location_id, origin_json)"
            " SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?"
            " WHERE EXISTS(SELECT 1 FROM m2m_stores WHERE id=? AND deleted_at='')",
            (wid, store_id, tenant_id, sealed, hint, now, now, *(values[c] for c in _COLUMNS), origin, store_id))
        view = _wh_view(_owned_warehouse(con, wid, store_id, tenant_id), store["slug"])
    if once:
        view["webhook_secret_once"] = once
    return view


def update_warehouse(warehouse_id: str, store_id: str, tenant_id: str, body: WarehousePatch) -> dict[str, Any]:
    store = sf.get_store(store_id, tenant_id)
    given = body.model_dump(include=set(_COLUMNS), exclude_unset=True, exclude_none=True)
    _text_ok(given.get("name", ""), given.get("sla_summary", ""),
             *(body.origin.model_dump().values() if body.origin else ()))
    with _db_lock, _conn() as con:
        row = _owned_warehouse(con, warehouse_id, store_id, tenant_id)
        if body.provider and body.provider != row["provider"]:
            raise FulfillmentError(409, "provider_fixed", "Remove this warehouse and add the new provider.")
        sealed, hint, once = None, None, ""
        if body.credentials is not None:
            creds, hint, once = _checked_credentials(row["provider"], body.credentials)
            sealed = seal_credentials(creds, tenant_id=tenant_id, store_id=store_id, warehouse_id=warehouse_id)
        origin = body.origin.model_dump_json() if body.origin else None
        # One statement, and NULL keeps the stored value: the process lock does not stop another worker,
        # so nothing the request left out is written back from what was read above.
        con.execute(
            "UPDATE warehouse_locations SET encrypted_credentials=COALESCE(?, encrypted_credentials),"
            " credentials_hint=COALESCE(?, credentials_hint), updated_at=?, name=COALESCE(?, name),"
            " region=COALESCE(?, region), provider=COALESCE(?, provider),"
            " sandbox_mode=COALESCE(?, sandbox_mode), supports_dg_hazmat=COALESCE(?, supports_dg_hazmat),"
            " supports_lot_fefo=COALESCE(?, supports_lot_fefo),"
            " safety_stock_buffer=COALESCE(?, safety_stock_buffer), priority=COALESCE(?, priority),"
            " allows_cross_border_fallback=COALESCE(?, allows_cross_border_fallback),"
            " default_service_level=COALESCE(?, default_service_level), sla_summary=COALESCE(?, sla_summary),"
            " is_active=COALESCE(?, is_active), provider_location_id=COALESCE(?, provider_location_id),"
            " origin_json=COALESCE(?, origin_json) WHERE id=? AND tenant_id=?",
            (sealed, hint, _now(), *(given.get(c) for c in _COLUMNS), origin, warehouse_id, tenant_id))
        saved = _owned_warehouse(con, warehouse_id, store_id, tenant_id)
        if saved["is_active"] and _unlocated(saved):
            raise _location_required()  # rolls the update back
        view = _wh_view(saved, store["slug"])
    if once:
        view["webhook_secret_once"] = once
    return view


def delete_warehouse(warehouse_id: str, store_id: str, tenant_id: str) -> None:
    marks = ",".join("?" * len(FINAL_STATES))
    with _db_lock, _conn() as con:
        _owned_warehouse(con, warehouse_id, store_id, tenant_id)
        if con.execute(f"SELECT 1 FROM fulfillment_shipments WHERE warehouse_id=? AND state NOT IN ({marks})",
                       (warehouse_id, *FINAL_STATES)).fetchone():
            raise FulfillmentError(409, "shipments_open", "Finish or cancel its open shipments first.")
        con.execute("DELETE FROM warehouse_inventory WHERE warehouse_id=?", (warehouse_id,))
        con.execute("DELETE FROM fulfillment_webhook_events WHERE warehouse_id=?", (warehouse_id,))
        con.execute("DELETE FROM fulfillment_pending_events WHERE warehouse_id=?", (warehouse_id,))
        con.execute("DELETE FROM warehouse_inbounds WHERE warehouse_id=?", (warehouse_id,))
        con.execute("DELETE FROM warehouse_locations WHERE id=?", (warehouse_id,))


# ── Seller: catalog, stock, inbounds ──────────────────────────────────────────

def _sku_products(con: Any, store_id: str) -> list[dict[str, Any]]:
    return [p for p in _products(con, store_id).values() if p.get("sku")]


def sync_catalog(warehouse_id: str, store_id: str, tenant_id: str) -> dict[str, Any]:
    sf.get_store(store_id, tenant_id)
    with _db_lock, _conn() as con:
        wh = _owned_warehouse(con, warehouse_id, store_id, tenant_id)
        products = _sku_products(con, store_id)[:MAX_SYNC_PRODUCTS]
    client = _adapter(wh)
    pushed = skipped = 0
    error = ""
    for p in products:
        price = next((x for x in sf.get_prices(p["id"]) if x["currency"] in ("AED", "SAR")), None)
        item = {"sku": p["sku"], "title": p["name"][:120], "gtin": p.get("gtin") or "",
                "hs_code": p.get("hs_code") or "", "country_of_origin": p.get("country_of_origin") or "",
                "weight_grams": p.get("weight_grams"), "length_mm": p.get("length_mm"),
                "width_mm": p.get("width_mm"), "height_mm": p.get("height_mm"),
                "price": price["amount_minor"] / 100 if price else None,
                "currency": price["currency"] if price else None}
        try:
            if client.push_product(item):
                pushed += 1
            else:
                skipped += 1
        except providers.ProviderError as exc:
            skipped += 1
            error = exc.code
            if exc.transient or exc.code == "provider_auth":
                break
    return {"pushed": pushed, "skipped": skipped, "error": error}


def sync_inventory(warehouse_id: str, store_id: str, tenant_id: str) -> dict[str, Any]:
    sf.get_store(store_id, tenant_id)
    with _db_lock, _conn() as con:
        wh = _owned_warehouse(con, warehouse_id, store_id, tenant_id)
    with _db_lock, _conn() as con:
        skus = {p["sku"] for p in _sku_products(con, store_id)[:MAX_SYNC_PRODUCTS]}
    if _unlocated(wh):
        raise _location_required()
    try:
        levels = _adapter(wh).pull_inventory(skus)
    except providers.ProviderError as exc:
        raise FulfillmentError(502, exc.code, "The warehouse system did not return its stock.") from exc
    with _db_lock, _conn() as con:
        updated = _set_levels(con, wh, levels)
    return {"updated": updated, "unknown_skus": len(levels) - updated}


def _set_levels(con: Any, wh: dict[str, Any], levels: dict[str, int], at: int = 0, seq: int = -1) -> int:
    """``at`` (microseconds) and ``seq`` order pushed levels; a pull or a manual entry passes neither."""
    known = {p["sku"] for p in _sku_products(con, wh["store_id"])}
    n = 0
    for sku, qty in levels.items():
        if sku not in known:
            continue
        _upsert(con, wh, sku, max(0, min(int(qty), 10_000_000)), at, seq)
        n += 1
    return n


def _upsert(con: Any, wh: dict[str, Any], sku: str, on_hand: int, at: int = 0, seq: int = -1) -> None:
    if at:  # read and write share the webhook's write transaction
        old = con.execute("SELECT on_hand, level_at, level_seq FROM warehouse_inventory"
                          " WHERE warehouse_id=? AND sku=?", (wh["id"], sku)).fetchone()
        if old and old["level_at"]:
            was_at, was_seq = old["level_at"], old["level_seq"]
            if at // 1_000_000 < was_at // 1_000_000:
                return
            if at // 1_000_000 == was_at // 1_000_000:
                if seq >= 0 and was_seq >= 0:
                    new_key, old_key = seq, was_seq
                elif at % 1_000_000 and was_at % 1_000_000:
                    new_key, old_key = at, was_at
                else:
                    new_key = old_key = 0
                if new_key < old_key:
                    return
                if new_key == old_key:  # which came first is unknown: the smaller figure cannot oversell
                    on_hand, at, seq = min(on_hand, old["on_hand"]), max(at, was_at), max(seq, was_seq)
    con.execute(
        "INSERT INTO warehouse_inventory(warehouse_id, store_id, tenant_id, sku, on_hand, updated_at, level_at,"
        " level_seq) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(warehouse_id, sku) DO UPDATE SET"
        " on_hand=excluded.on_hand, updated_at=excluded.updated_at,"
        " level_at=CASE WHEN excluded.level_at=0 THEN warehouse_inventory.level_at ELSE excluded.level_at END,"
        " level_seq=CASE WHEN excluded.level_at=0 THEN warehouse_inventory.level_seq ELSE excluded.level_seq END",
        (wh["id"], wh["store_id"], wh["tenant_id"], sku, on_hand, _now(), at, seq))


def _pushed_order(payload: dict[str, Any], header_ts: int) -> tuple[int, int]:
    """(microseconds, sequence) of a signed stock message. A claimed time in the future is not used."""
    at = header_ts * 1_000_000
    occurred = _instant(str(payload.get("occurred_at") or ""))
    if occurred:
        t = datetime.fromisoformat(occurred)
        micros = int(t.timestamp()) * 1_000_000 + t.microsecond
        if 0 < micros <= (header_ts + TOLERANCE_S) * 1_000_000:
            at = micros
    seq = payload.get("sequence")
    return at, seq if type(seq) is int and 0 <= seq < 2**62 else -1


class MatrixCell(BaseModel):
    model_config = ConfigDict(extra="forbid")

    warehouse_id: str = Field(..., max_length=64)
    sku: str = Field(..., min_length=1, max_length=64)
    on_hand: int = Field(..., ge=0, le=10_000_000)


class MatrixIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cells: list[MatrixCell] = Field(default_factory=list, max_length=MAX_MATRIX_ROWS)
    buffers: dict[str, int] = Field(default_factory=dict, max_length=MAX_WAREHOUSES)
    sync_store_stock: bool = False


def inventory_matrix(store_id: str, tenant_id: str) -> dict[str, Any]:
    sf.get_store(store_id, tenant_id)
    with _db_lock, _conn() as con:
        nodes = _warehouses(con, store_id)
        stock = _stock(con, store_id)
        products = _sku_products(con, store_id)[:MAX_MATRIX_ROWS]
    rows = []
    for p in sorted(products, key=lambda x: x["sku"]):
        cells = []
        for w in nodes:
            on_hand, reserved = stock.get(w["id"], {}).get(p["sku"], (0, 0))
            cells.append({"warehouse_id": w["id"], "on_hand": on_hand, "reserved": reserved,
                          "safety_buffer": w["safety_stock_buffer"],
                          "sellable": 0 if _unlocated(w) else
                          available_to_promise(on_hand, reserved, w["safety_stock_buffer"])})
        rows.append({"sku": p["sku"], "product_id": p["id"], "title": p["name"], "cells": cells})
    return {"warehouses": [{"id": w["id"], "name": w["name"], "region": w["region"],
                            "safety_stock_buffer": w["safety_stock_buffer"]} for w in nodes], "rows": rows}


def put_matrix(store_id: str, tenant_id: str, body: MatrixIn) -> dict[str, Any]:
    sf.get_store(store_id, tenant_id)
    with _db_lock, _conn() as con:
        nodes = {w["id"]: w for w in _warehouses(con, store_id)}
        products = {p["sku"]: p for p in _sku_products(con, store_id)}
        if any(c.warehouse_id not in nodes for c in body.cells) or any(w not in nodes for w in body.buffers):
            raise _not_found()
        if any(c.sku not in products for c in body.cells):
            raise FulfillmentError(422, "unknown_sku", "A SKU is not in this store.")
        if any(not 0 <= v <= 500 for v in body.buffers.values()):
            raise FulfillmentError(422, "buffer", "A safety buffer is 0 to 500 units.")
        for c in body.cells:
            _upsert(con, nodes[c.warehouse_id], c.sku, c.on_hand)
        for wid, buffer in body.buffers.items():
            con.execute("UPDATE warehouse_locations SET safety_stock_buffer=?, updated_at=? WHERE id=?",
                        (buffer, _now(), wid))
        if body.sync_store_stock:
            # Only the SKUs the seller just edited; never below what is already reserved.
            for sku in {c.sku for c in body.cells}:
                total = con.execute(  # what checkout may sell: active warehouses, less reserve and buffer
                    "SELECT COALESCE(SUM(MAX(0, i.on_hand-i.reserved-w.safety_stock_buffer)),0)"
                    " FROM warehouse_inventory i JOIN warehouse_locations w ON w.id=i.warehouse_id"
                    " WHERE i.store_id=? AND i.sku=? AND w.is_active=1"
                    " AND NOT (w.provider='shipbob' AND w.provider_location_id IS NULL)",
                    (store_id, sku)).fetchone()[0]
                con.execute(
                    "UPDATE m2m_products SET data_json=json_set(data_json,'$.stock',"
                    " ? + COALESCE(json_extract(data_json,'$.reserved'),0)) WHERE id=?",
                    (int(total), products[sku]["id"]))
    return inventory_matrix(store_id, tenant_id)


class InboundLine(BaseModel):
    model_config = ConfigDict(extra="forbid")

    sku: str = Field(..., min_length=1, max_length=64)
    expected_qty: int = Field(..., ge=1, le=1_000_000)
    received_qty: int = Field(default=0, ge=0, le=1_000_000)


class InboundIn(BaseModel):
    """The seller's own record of a shipment to a warehouse; nothing is sent to the provider."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default="", max_length=64)
    warehouse_id: str = Field(..., max_length=64)
    external_wro_id: str = Field(default="", max_length=64, pattern=r"^[A-Za-z0-9._\-]*$")
    status: Literal["DRAFT", "IN_TRANSIT", "ARRIVED", "STOWED"] = "DRAFT"
    items: list[InboundLine] = Field(..., min_length=1, max_length=100)
    eta_date: str = Field(default="", pattern=r"^(\d{4}-\d{2}-\d{2})?$")


def list_inbounds(store_id: str, tenant_id: str) -> list[dict[str, Any]]:
    sf.get_store(store_id, tenant_id)
    with _db_lock, _conn() as con:
        rows = con.execute("SELECT * FROM warehouse_inbounds WHERE store_id=? AND tenant_id=?"
                           " ORDER BY created_at DESC LIMIT 100", (store_id, tenant_id)).fetchall()
    return [_inbound_view(r) for r in rows]


def _inbound_view(r: Any) -> dict[str, Any]:
    out = {k: r[k] for k in ("id", "warehouse_id", "external_wro_id", "status", "eta_date", "created_at",
                             "updated_at")}
    return out | {"items": json.loads(r["items_json"])}


def save_inbound(store_id: str, tenant_id: str, body: InboundIn) -> dict[str, Any]:
    sf.get_store(store_id, tenant_id)
    items = json.dumps([x.model_dump() for x in body.items])
    now = _now()
    with _db_lock, _conn() as con:
        _owned_warehouse(con, body.warehouse_id, store_id, tenant_id)
        if body.id:
            if not con.execute(
                "UPDATE warehouse_inbounds SET external_wro_id=?, status=?, items_json=?, eta_date=?,"
                " updated_at=? WHERE id=? AND store_id=? AND tenant_id=? AND warehouse_id=?",
                    (body.external_wro_id, body.status, items, body.eta_date, now, body.id, store_id,
                     tenant_id, body.warehouse_id)).rowcount:
                raise _not_found()
            iid = body.id
        else:
            iid = "asn_" + uuid.uuid4().hex
            con.execute(
                "INSERT INTO warehouse_inbounds(id, store_id, tenant_id, warehouse_id, external_wro_id, status,"
                " items_json, eta_date, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (iid, store_id, tenant_id, body.warehouse_id, body.external_wro_id, body.status, items,
                 body.eta_date, now, now))
        r = con.execute("SELECT * FROM warehouse_inbounds WHERE id=?", (iid,)).fetchone()
    return _inbound_view(r)


# ── Seller: shipments ─────────────────────────────────────────────────────────

_SHOWN = ("id", "checkout_session_id", "warehouse_id", "provider", "external_order_id", "duty_regime",
          "service_level", "state", "hold_or_exception_reason", "carrier", "tracking_number", "tracking_url",
          "late_external_order_id", "destination_country", "pii_scrubbed_at", "shipped_at", "delivered_at", "created_at", "updated_at")


def _shipment_view(r: Any, *, with_payment: bool = False) -> dict[str, Any]:
    view = {k: r[k] for k in _SHOWN} | {"items": json.loads(r["items_json"])}
    if with_payment:  # the seller's list: what happened to the buyer's payment
        view |= {"payment_state": r["payment_state"] or "", "aftercare": r["aftercare_note"] or ""}
    return view


def list_shipments(store_id: str, tenant_id: str) -> list[dict[str, Any]]:
    sf.get_store(store_id, tenant_id)
    scrub_pii()
    with _db_lock, _conn() as con:
        rows = con.execute(
            "SELECT f.*, c.state AS payment_state, a.note AS aftercare_note FROM fulfillment_shipments f"
            " LEFT JOIN checkout_sessions c ON c.id=f.checkout_session_id"
            " LEFT JOIN checkout_aftercare a ON a.checkout_session_id=f.checkout_session_id"
            " WHERE f.store_id=? AND f.tenant_id=? ORDER BY f.created_at DESC LIMIT 200",
            (store_id, tenant_id)).fetchall()
    return [_shipment_view(r, with_payment=True) for r in rows]


def _send_blocked(con: Any, session_id: str) -> str:
    """Why this order may not go to the warehouse now, or "" when it may."""
    row = con.execute("SELECT state FROM checkout_sessions WHERE id=?", (session_id,)).fetchone()
    if row is not None and row[0] == "REFUNDED":
        return "payment_refunded"
    if con.execute("SELECT 1 FROM checkout_pending_reversals WHERE checkout_session_id=?",
                   (session_id,)).fetchone():
        return "payment_reversal_pending"
    if con.execute("SELECT 1 FROM fulfillment_dispute_holds WHERE checkout_session_id=? AND released=0",
                   (session_id,)).fetchone():
        return "payment_disputed"  # until the seller sends it again
    return ""


def _refused_if_refunded(con: Any, session_id: str) -> None:
    """A refunded order is never sent again: the buyer has the money back, and the seller is shown it."""
    row = con.execute("SELECT state FROM checkout_sessions WHERE id=?", (session_id,)).fetchone()
    if row is not None and row[0] == "REFUNDED":
        raise FulfillmentError(409, "payment_refunded",
                               "The buyer's payment for this order was refunded, so it is not sent again. "
                               "See Refunded Orders under Payments to check for a return.")


def _owned_shipment(con: Any, shipment_id: str, store_id: str, tenant_id: str) -> Any:
    r = con.execute("SELECT * FROM fulfillment_shipments WHERE id=? AND store_id=? AND tenant_id=?",
                    (shipment_id, store_id, tenant_id)).fetchone()
    if r is None:
        raise _not_found()
    return r


def _reconcile(s: Any, wh: dict[str, Any] | None, *, resend: bool = True) -> str:
    """The create got no answer: the warehouse's number for our reference, or "" when it has none.

    Only a provider that can look the reference up may say "no order". One that cannot (Quiqup,
    Custom3PL) keys its create on our reference, so on the seller's own cancel or retry
    (``resend``) the same create is sent again: it answers with the order the warehouse already
    has, or places it, and the caller cancels that order."""
    unsure = FulfillmentError(409, "create_uncertain", "The warehouse did not answer, so it may already have "
                              "this order. Nothing was changed; try again in a minute.")
    if wh is None:
        raise FulfillmentError(409, "warehouse_removed", "Check and cancel the order in the warehouse system.")
    client = _adapter(wh)
    find = getattr(client, "find_order", None)
    try:
        if find is not None:
            return str(find(s["idempotency_uuid"]))
        if not resend or not s["encrypted_shipping_pii"]:
            raise unsure
        address = open_pii(s["encrypted_shipping_pii"], tenant_id=s["tenant_id"], order_id=s["checkout_session_id"])
        return str(client.create_order(s["idempotency_uuid"], json.loads(s["items_json"]), address,
                                       service_level=s["service_level"], duty_regime=s["duty_regime"]))
    except providers.ProviderError as exc:
        raise unsure from exc


def _cancel_at_provider(s: Any, wh: dict[str, Any] | None, *, resend: bool = True) -> str:
    """Cancel the shipment's order at the warehouse. Returns the order number cancelled ("" when
    there was none); one learned by ``_reconcile`` is not on the row yet (``_record_learned``).
    If the cancel fails, the error carries that number in ``learned`` (``_cancel_recording``)."""
    external = s["external_order_id"]
    if not external and s["create_uncertain"]:
        external = _reconcile(s, wh, resend=resend)
    if not external:
        return ""
    if wh is None:
        raise FulfillmentError(409, "warehouse_removed", "Cancel it in the warehouse system.")
    address = open_pii(s["encrypted_shipping_pii"], tenant_id=s["tenant_id"],
                       order_id=s["checkout_session_id"]) if s["encrypted_shipping_pii"] else None
    try:
        _adapter(wh).cancel(external, address)
    except providers.ProviderError as exc:
        message = ("The warehouse already started picking, so it can no longer be cancelled here."
                   if exc.code == "cancel_locked" else "The warehouse system did not cancel the order.")
        error = FulfillmentError(409 if not exc.transient else 502, exc.code, message)
        error.learned = "" if s["external_order_id"] else external
        raise error from exc
    return external


def _cancel_recording(s: Any, wh: dict[str, Any] | None) -> None:
    """``_cancel_at_provider`` for a claimed row: a number learned on the way goes on the row and
    its kept events apply, whether the cancel went through or failed (nothing is restocked here)."""
    try:
        learned = _cancel_at_provider(s, wh)
    except FulfillmentError as exc:
        _record_learned(s, exc.learned)
        raise
    _record_learned(s, learned)


def _left(row: Any) -> bool:
    """The parcel has left the warehouse; a reported cancel is not "left"."""
    return bool(row["shipped_at"]) or (row["state"] != "CANCELED" and _RANK[row["state"]] >= _RANK["SHIPPED"])


def _record_learned(s: Any, learned: str) -> None:
    """An order number learned while cancelling: kept on the row, and the events the warehouse sent
    for it before we knew it (``_hold_event``) applied now, so a shipped one is not missed."""
    if not learned or s["external_order_id"]:
        return
    with _db_lock, _conn() as con:
        if con.execute("UPDATE fulfillment_shipments SET external_order_id=? WHERE id=? AND dispatch_token=?"
                       " AND external_order_id=''", (learned, s["id"], s["dispatch_token"])).rowcount:
            _apply_pending(con, s["id"])


def _claim(shipment_id: str, store_id: str, tenant_id: str, *,
           keep_units: bool = False) -> tuple[Any, dict[str, Any] | None]:
    """One cancel, retry or submit at a time; the row is read after the lock is ours.

    ``keep_units``: a seller's cancel without restock. Its intent commits with the claim, under the
    claim's token, so a warehouse CANCELED event at any point after the claim sees it.
    """
    now = int(time.time())
    token = uuid.uuid4().hex
    with _db_lock, _conn() as con:
        _owned_shipment(con, shipment_id, store_id, tenant_id)
        if not con.execute("UPDATE fulfillment_shipments SET submit_lock_until=?, dispatch_token=? WHERE id=?"
                           " AND submit_lock_until<?",
                           (now + SUBMIT_LOCK_S, token, shipment_id, now)).rowcount:
            raise FulfillmentError(409, "busy", "The order is being sent right now. Try again in a minute.")
        if keep_units:
            con.execute("INSERT OR REPLACE INTO fulfillment_cancel_intents(shipment_id, store_id, tenant_id,"
                        " dispatch_token, created_at) VALUES(?,?,?,?,?)",
                        (shipment_id, store_id, tenant_id, token, _now()))
        return _load(con, shipment_id)


def _unclaim(shipment_id: str, token: str) -> None:
    with _db_lock, _conn() as con:
        con.execute("UPDATE fulfillment_shipments SET submit_lock_until=0 WHERE id=? AND dispatch_token=?",
                    (shipment_id, token))


def _still_mine(con: Any, s: Any) -> None:
    """First write of a transaction: a claim taken over since must not change the row."""
    if not con.execute("UPDATE fulfillment_shipments SET updated_at=? WHERE id=? AND dispatch_token=?",
                       (_now(), s["id"], s["dispatch_token"])).rowcount:
        raise FulfillmentError(409, "busy", "Another action took this order over. Reload and try again.")


def cancel_shipment(shipment_id: str, store_id: str, tenant_id: str, restock: bool = False) -> dict[str, Any]:
    """Stops the shipment only. The buyer's payment is not refunded by this.

    The order's units go back on sale only when the seller says so (``restock``) or the payment was
    refunded: a seller who stops the warehouse order to ship it some other way still owes the goods,
    and putting them back on sale would sell them twice. A refund that comes later restocks once.
    """
    s, wh = _claim(shipment_id, store_id, tenant_id, keep_units=not restock)
    # The no-restock decision ends only when the cancel's outcome is known: it went through, it was
    # never sent, or the warehouse refused it outright (a 409 such as cancel_locked: no cancel
    # follows). Whenever the warehouse may have taken it (no answer, a 5xx, an answer too large or
    # redirected, an unreadable reply) the intent stays: a CANCELED event the warehouse sends later
    # is this attempt's and must not put the units back. It is bound to this claim's dispatch token,
    # so the next claim (a retry, a reroute, another cancel) ends it.
    outcome_known = True
    try:
        if _RANK[s["state"]] >= _RANK["SHIPPED"] or s["shipped_at"]:
            raise FulfillmentError(409, "closed", "This order has left the warehouse or is already closed.")
        outcome_known = False
        try:
            _cancel_recording(s, wh)
        except FulfillmentError as exc:
            outcome_known = exc.status < 500 and exc.code not in UNCERTAIN_SEND_CODES
            raise
        # The intent ends only once the local cancel below has committed: if that write fails, the
        # shipment stays live and a CANCELED event the warehouse sends later must still find it.
        with _db_lock, _conn() as con:
            _still_mine(con, s)
            # Read again inside the transaction: a SHIPPED webhook can commit during the provider call
            # (it does not wait for the claim), and the row read before the call would miss it.
            now_row = con.execute("SELECT * FROM fulfillment_shipments WHERE id=?", (shipment_id,)).fetchone()
            # A cancel the warehouse reported meanwhile is not "left": it lands as a plain cancel below.
            left = _left(now_row)
            if left:
                # The warehouse says it shipped and also that it cancelled: the two disagree. Nothing
                # goes back on sale and the shipped mark stays; the order becomes an exception for the
                # seller to settle with the warehouse (a return, or a restock after a count).
                if _may_move(now_row["state"], "EXCEPTION", _floor(now_row)):
                    con.execute("UPDATE fulfillment_shipments SET state='EXCEPTION',"
                                " hold_or_exception_reason='CANCELED_AFTER_SHIPPED', updated_at=? WHERE id=?",
                                (_now(), shipment_id))
            else:
                _close_reservation(con, now_row, shipped=False)
                con.execute("UPDATE fulfillment_shipments SET state='CANCELED', hold_or_exception_reason=NULL,"
                            " terminal_at=COALESCE(terminal_at, ?), updated_at=?, encrypted_shipping_pii=NULL,"
                            " pii_scrubbed_at=? WHERE id=?", (_now(), _now(), _now(), shipment_id))
                # the units never left: back on sale, once, if the order will not be sent at all
                refunded = con.execute("SELECT 1 FROM checkout_sessions WHERE id=? AND state='REFUNDED'",
                                       (s["checkout_session_id"],)).fetchone()
                if restock or refunded:
                    restore_order_stock(con, s["checkout_session_id"],
                                        "payment_refunded" if refunded else "shipment_canceled")
                if refunded:  # a refund that landed during this cancel noted "check for a return"
                    _note_refund_restock(con, s["checkout_session_id"])
            r = _owned_shipment(con, shipment_id, store_id, tenant_id)
            # An order paid before its debits were recorded gets a ledger row but no units back.
            restored = con.execute("SELECT reason FROM fulfillment_stock_restorations WHERE checkout_session_id=?",
                                   (s["checkout_session_id"],)).fetchone()
            check_stock = bool(restored) and str(restored[0]).endswith(UNRECORDED)
            restocked = bool(restored) and not check_stock
        outcome_known = True
    finally:
        if outcome_known:
            with _db_lock, _conn() as con:
                con.execute("DELETE FROM fulfillment_cancel_intents WHERE shipment_id=? AND dispatch_token=?",
                            (shipment_id, s["dispatch_token"]))
        _unclaim(shipment_id, s["dispatch_token"])
    if left:
        _alert_by_id(shipment_id)
        raise FulfillmentError(409, "shipped_meanwhile",
                               "The warehouse reported this order shipped while it was being cancelled. "
                               "Nothing was put back in stock; check with the warehouse whether it left.")
    return _shipment_view(r) | {"payment_refunded": False, "restocked": restocked, "check_stock": check_stock}


def retry_or_reroute(shipment_id: str, store_id: str, tenant_id: str, warehouse_id: str = "") -> dict[str, Any]:
    if warehouse_id:
        with _db_lock, _conn() as con:
            _owned_warehouse(con, warehouse_id, store_id, tenant_id)
    with _db_lock, _conn() as con:
        session_id = _owned_shipment(con, shipment_id, store_id, tenant_id)["checkout_session_id"]
        # The dispute the seller saw when they clicked: only that one is released by this retry.
        held = con.execute("SELECT version FROM fulfillment_dispute_holds WHERE checkout_session_id=?"
                           " AND released=0", (session_id,)).fetchone()
    from . import native_checkout  # late: native_checkout imports this module
    if not native_checkout.settle_held(session_id):
        raise FulfillmentError(409, "payment_reversal_pending",
                               "A refund or dispute for this order is still being recorded. Try again in a minute.")
    s, wh = _claim(shipment_id, store_id, tenant_id)
    try:
        _reroute(s, wh, store_id, warehouse_id)
        if held:  # the seller's retry is the release of the dispute they saw; a later one stays held
            with _db_lock, _conn() as con:
                con.execute("UPDATE fulfillment_dispute_holds SET released=1, updated_at=?"
                            " WHERE checkout_session_id=? AND released=0 AND version=?",
                            (_now(), session_id, held[0]))
    finally:
        _unclaim(shipment_id, s["dispatch_token"])
    submit(shipment_id)
    with _db_lock, _conn() as con:
        r = _owned_shipment(con, shipment_id, store_id, tenant_id)
    return _shipment_view(r)


def _finish_refunded_cancel(con: Any, s: Any) -> bool:
    """After the warehouse took a cancel, a refund that committed meanwhile closes the shipment.

    The refund could not stop the claimed row itself, so this does: unless the parcel has left, the
    shipment is CANCELED, the recorded units come back once and the refund note says so. Returns
    whether the order was refunded (the caller then refuses to send it again).
    """
    if not con.execute("SELECT 1 FROM checkout_sessions WHERE id=? AND state='REFUNDED'",
                       (s["checkout_session_id"],)).fetchone():
        return False
    row = con.execute("SELECT * FROM fulfillment_shipments WHERE id=?", (s["id"],)).fetchone()
    if not _left(row) and row["state"] != "CANCELED":
        con.execute("UPDATE fulfillment_shipments SET state='CANCELED', hold_or_exception_reason='PAYMENT_REFUNDED',"
                    " terminal_at=COALESCE(terminal_at, ?), updated_at=?, encrypted_shipping_pii=NULL,"
                    " pii_scrubbed_at=? WHERE id=?", (_now(), _now(), _now(), s["id"]))
        _close_reservation(con, row, shipped=False)
        restore_order_stock(con, s["checkout_session_id"], "payment_refunded")
    if not _left(row):
        _note_refund_restock(con, s["checkout_session_id"])
    return True


def _reroute(s: Any, wh: dict[str, Any] | None, store_id: str, warehouse_id: str) -> None:
    with _db_lock, _conn() as con:
        _refused_if_refunded(con, s["checkout_session_id"])
    if s["state"] not in RETRYABLE or s["shipped_at"]:
        # A hold or a fault after the carrier took the parcel must not send the goods a second time.
        raise FulfillmentError(409, "state", "Only a queued, held or failed order can be sent again.")
    if not s["encrypted_shipping_pii"]:
        raise FulfillmentError(409, "address_unavailable",
                               "There is no address for this order. Ship it from your payment provider's record.")
    if s["state"] == "QUEUED" and (not warehouse_id or warehouse_id == s["warehouse_id"]):
        return  # the same request again, under the same reference
    # Never two live orders for one payment. A number learned on the way, and what the warehouse
    # reported for it meanwhile, go on the row first: a shipped one refuses the requeue below.
    _cancel_recording(s, wh)
    refunded_meanwhile = False
    with immediate_tx() as con:
        _still_mine(con, s)
        # A refund that committed during the provider call closes the shipment here, in the same
        # write transaction that would otherwise requeue it (BEGIN IMMEDIATE, so a refund in another
        # worker cannot land between the check and the requeue and leave a refunded order queued).
        refunded_meanwhile = _finish_refunded_cancel(con, s)
        if not refunded_meanwhile:
            _requeue(con, s, store_id, warehouse_id)
    if refunded_meanwhile:
        with _db_lock, _conn() as con:
            _refused_if_refunded(con, s["checkout_session_id"])


def _requeue(con: Any, s: Any, store_id: str, warehouse_id: str) -> None:
    # The old warehouse may have reported a cancel (and the units gone back on sale) or a
    # shipment while we called it: requeueing then would ship units the store sells again.
    now_row = con.execute("SELECT state, shipped_at FROM fulfillment_shipments WHERE id=?",
                          (s["id"],)).fetchone()
    restored = con.execute("SELECT 1 FROM fulfillment_stock_restorations WHERE checkout_session_id=?",
                           (s["checkout_session_id"],)).fetchone()
    if now_row["state"] != s["state"] or now_row["shipped_at"] or restored:
        raise FulfillmentError(409, "changed_meanwhile",
                               "The warehouse changed this order while it was being sent again "
                               f"(now {now_row['state']}). Reload it before trying again.")
    _close_reservation(con, s, shipped=False)
    nw, regime, lines, reason = _plan(con, store_id, json.loads(s["items_json"]),
                                      s["destination_country"], only=warehouse_id)
    attempt = s["attempt"] + 1
    if nw:
        _reserve(con, nw, _cart(lines))
    con.execute(
        "UPDATE fulfillment_shipments SET warehouse_id=?, provider=?, idempotency_uuid=?, attempt=?,"
        " external_order_id='', duty_regime=?, service_level=?, state=?, hold_or_exception_reason=?,"
        " items_json=?, reservation_open=?, provider_state_at='', create_uncertain=0, carrier='',"
        " tracking_number='', tracking_url='', shipped_at=NULL, delivered_at=NULL, updated_at=? WHERE id=?",
        (nw["id"] if nw else "", nw["provider"] if nw else "",
         order_uuid(store_id, s["checkout_session_id"], attempt), attempt, regime,
         nw["default_service_level"] if nw else "", "QUEUED" if nw else "UNROUTED", reason or None,
         json.dumps(lines), 1 if nw else 0, _now(), s["id"]))


# ── Provider webhooks ─────────────────────────────────────────────────────────

_SHIPBOB_STATES = {"order.shipped": "SHIPPED", "order.shipment.delivered": "DELIVERED",
                   "order.shipment.tracking.updated": "", "order.shipment.on_hold": "ON_HOLD",
                   "order.shipment.exception": "EXCEPTION", "order.shipment.cancelled": "CANCELED",
                   "return.created": "RETURN_INITIATED"}
_QUIQUP_STATES = {"pending": "SUBMITTED", "picking_started": "PICKING", "ready_for_collection": "PICKING",
                  "collected": "SHIPPED", "at_depot": "SHIPPED", "in_transit": "SHIPPED",
                  "out_for_delivery": "OUT_FOR_DELIVERY", "delivery_complete": "DELIVERED",
                  "on_hold": "ON_HOLD", "delivery_failed": "EXCEPTION", "cancelled": "CANCELED",
                  "return_to_origin": "RETURN_INITIATED", "returned_to_origin": "RETURN_COMPLETED"}
_CUSTOM_STATES = {"picking": "PICKING", "on_hold": "ON_HOLD", "exception": "EXCEPTION", "shipped": "SHIPPED",
                  "out_for_delivery": "OUT_FOR_DELIVERY", "delivered": "DELIVERED", "cancelled": "CANCELED",
                  "return_initiated": "RETURN_INITIATED", "return_completed": "RETURN_COMPLETED"}


def _floor(s: Any) -> int:
    """The furthest a shipment has been: a hold or a fault after it does not undo that."""
    if s["delivered_at"]:
        return _RANK["DELIVERED"]
    return _RANK["SHIPPED"] if s["shipped_at"] else 0


def _may_move(current: str, new: str, floor: int = 0) -> bool:
    if current == new or current in ("CANCELED", "RETURN_COMPLETED"):
        return False
    if current == "DELIVERED":
        return new.startswith("RETURN_")
    if new == "EXCEPTION":
        return True
    if new in ("ON_HOLD", "CANCELED"):
        return _RANK[current] < _RANK["SHIPPED"] and floor < _RANK["SHIPPED"]
    if current in ("ON_HOLD", "EXCEPTION"):
        # Out of a hold or a fault: forward from where the shipment had got to, never back.
        return new not in ("QUEUED", "UNROUTED") and _RANK[new] >= floor
    return _RANK[new] > _RANK[current]


def _https(url: Any) -> str:
    u = str(url or "")
    return u if u.startswith("https://") and len(u) <= 500 and u.isascii() and " " not in u else ""


def _instant(v: str) -> str:
    """A provider's time as one comparable UTC form; "" when it is not a time."""
    try:
        t = datetime.fromisoformat(v)
    except ValueError:
        return ""
    return (t if t.tzinfo else t.replace(tzinfo=UTC)).astimezone(UTC).isoformat(timespec="microseconds")


def _plain(v: Any, limit: int = 64) -> str:
    return "".join(c for c in str(v or "") if c.isprintable())[:limit]


def _parse_event(provider: str, payload: dict[str, Any], topic: str) -> dict[str, Any]:
    """Which of our orders, what state, what tracking. Refs are our uuid or the provider's order id."""
    out: dict[str, Any] = {"ref": "", "external": "", "state": "", "at": "", "carrier": "",
                           "number": "", "url": "", "topic": topic}
    if provider == "quiqup":
        p = payload.get("payload") or {}
        raw_state = str(p.get("state") or "")
        out |= {"ref": str(p.get("uuid") or p.get("partner_order_id") or ""), "external": str(p.get("id") or ""),
                "state": _QUIQUP_STATES.get(raw_state, ""), "at": str(p.get("state_updated_at") or ""),
                "url": p.get("tracking_url"), "topic": f"order.{_plain(raw_state, 40)}"}
        return out
    if provider == "shipbob":
        data = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        shipments = data.get("shipments")
        first = shipments[0] if isinstance(shipments, list) and shipments and isinstance(shipments[0], dict) else {}
        tracking = data.get("tracking") or first.get("tracking") or {}
        out |= {"ref": str(data.get("reference_id") or ""),
                "external": str(data.get("order_id") or (data.get("id") if "shipments" in data else "") or ""),
                "state": _SHIPBOB_STATES.get(topic, ""), "carrier": tracking.get("carrier"),
                "number": tracking.get("tracking_number"), "url": tracking.get("tracking_url")}
        return out
    out |= {"ref": str(payload.get("order_reference") or ""), "external": str(payload.get("order_id") or ""),
            "state": _CUSTOM_STATES.get(str(payload.get("status") or ""), ""),
            "at": str(payload.get("occurred_at") or ""), "carrier": payload.get("carrier"),
            "number": payload.get("tracking_number"), "url": payload.get("tracking_url"),
            "topic": _plain(payload.get("event") or payload.get("status"), 40)}
    return out


def handle_webhook(slug: str, warehouse_id: str, raw: bytes, headers: Any) -> dict[str, Any]:
    """Verify, deduplicate, apply - one transaction. No provider is called from here."""
    with _db_lock, _conn() as con:
        # Also a store switched off since: its parcels still move.
        store = con.execute("SELECT id, slug FROM m2m_stores WHERE slug=?", (slug,)).fetchone()
        row = con.execute("SELECT * FROM warehouse_locations WHERE id=?", (warehouse_id,)).fetchone()
    if store is None or row is None or row["store_id"] != store["id"]:
        raise _not_found()
    wh = dict(row)
    creds = open_credentials(wh["encrypted_credentials"], tenant_id=wh["tenant_id"],
                             store_id=wh["store_id"], warehouse_id=wh["id"])
    secret = creds.get("webhook_secret", "")
    topic, event_id = "", ""
    if wh["provider"] == "shipbob":
        event_id = headers.get("webhook-id", "")
        topic = _plain(headers.get("x-webhook-topic", ""), 64)
        ok = verify_shipbob(raw, event_id, headers.get("webhook-timestamp", ""),
                            headers.get("webhook-signature", ""), secret)
    elif wh["provider"] == "quiqup":
        ok = verify_hex(raw, headers.get("x-quiqup-timestamp", ""), headers.get("x-quiqup-signature", ""), secret)
    else:
        event_id = headers.get("x-3pl-event-id", "")
        ok = verify_hex(raw, headers.get("x-3pl-timestamp", ""), headers.get("x-3pl-signature", ""), secret)
    if not ok:
        telemetry.security_event(store["slug"], "3pl_bad_signature")
        raise FulfillmentError(401, "bad_signature", "Signature check failed.")
    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError("shape")
        event = _parse_event(wh["provider"], payload, topic)
        event["at"] = _instant(event["at"])
    except (ValueError, AttributeError, TypeError) as exc:
        raise FulfillmentError(400, "bad_payload", "Unreadable event.") from exc
    if wh["provider"] == "quiqup":
        # Quiqup sends no event id: the order, its state and when it changed identify one.
        event_id = hashlib.sha256(f"{event['external']}|{event['topic']}|{event['at']}".encode()).hexdigest()
    elif wh["provider"] == "custom_3pl" and event_id:
        # The id header is outside the signature; the timestamp and body are inside it, so a replay keeps
        # this key while a later message with the same body (stock 4, 5, 4 again) gets a new one.
        event_id = hashlib.sha256(headers.get("x-3pl-timestamp", "").encode() + b"." + raw).hexdigest()
    if not event_id:
        raise FulfillmentError(400, "bad_payload", "The event has no id.")

    changed = ""
    levels = payload.get("items") if wh["provider"] == "custom_3pl" and \
        payload.get("event") == "inventory.updated" else None
    with _db_lock, _conn() as con:
        if con.execute("INSERT OR IGNORE INTO fulfillment_webhook_events(warehouse_id, external_event_id,"
                       " topic, processed_at) VALUES(?,?,?,?)",
                       (wh["id"], event_id[:200], event["topic"], _now())).rowcount != 1:
            return {"received": True, "applied": False}
        if isinstance(levels, list):
            at, seq = _pushed_order(payload, int(headers.get("x-3pl-timestamp", "0")))
            _set_levels(con, wh, {str(r["sku"]): r["available"] for r in levels
                                  if isinstance(r, dict) and r.get("sku") and type(r.get("available")) is int},
                        at=at, seq=seq)
            return {"received": True, "applied": True}
        s = None
        if event["ref"]:
            s = con.execute("SELECT * FROM fulfillment_shipments WHERE warehouse_id=? AND idempotency_uuid=?",
                            (wh["id"], event["ref"])).fetchone()
        if s is None and event["external"]:
            s = con.execute("SELECT * FROM fulfillment_shipments WHERE warehouse_id=? AND external_order_id=?",
                            (wh["id"], event["external"])).fetchone()
        if s is None:
            # ShipBob and Quiqup echo our reference; only the seller's own system may know just its order id.
            if wh["provider"] == "custom_3pl" and not event["ref"] and event["external"]:
                _hold_event(con, wh, event)
            return {"received": True, "applied": False}
        applied, moved = _apply_event(con, s, event)
        if not applied:
            return {"received": True, "applied": False}
        changed = s["id"] if moved else ""
    if changed:
        _alert_by_id(changed)
    scrub_pii()
    return {"received": True, "applied": True}


def _hold_event(con: Any, wh: dict[str, Any], event: dict[str, Any]) -> None:
    """Keep an event for an order whose number we do not have yet; ``_apply_pending`` uses it."""
    if not con.execute("SELECT 1 FROM fulfillment_shipments WHERE warehouse_id=? AND external_order_id=''",
                       (wh["id"],)).fetchone():
        return
    kept = {"ref": "", "external": event["external"][:64], "state": event["state"], "at": event["at"],
            "carrier": _plain(event["carrier"]), "number": _plain(event["number"]),
            "url": _https(event["url"]), "topic": _plain(event["topic"], 40)}
    con.execute("INSERT OR REPLACE INTO fulfillment_pending_events(warehouse_id, external_order_id, state,"
                " store_id, tenant_id, event_json, created_at) VALUES(?,?,?,?,?,?,?)",
                (wh["id"], kept["external"], kept["state"], wh["store_id"], wh["tenant_id"],
                 json.dumps(kept), _now()))
    con.execute("DELETE FROM fulfillment_pending_events WHERE warehouse_id=? AND rowid NOT IN"
                " (SELECT rowid FROM fulfillment_pending_events WHERE warehouse_id=?"
                " ORDER BY rowid DESC LIMIT ?)", (wh["id"], wh["id"], MAX_PENDING_EVENTS))


def _apply_pending(con: Any, shipment_id: str) -> None:
    s = con.execute("SELECT * FROM fulfillment_shipments WHERE id=?", (shipment_id,)).fetchone()
    key = (s["warehouse_id"], s["external_order_id"])
    rows = con.execute("SELECT event_json FROM fulfillment_pending_events"
                       " WHERE warehouse_id=? AND external_order_id=?", key).fetchall()
    for event in sorted((json.loads(r["event_json"]) for r in rows),
                        key=lambda e: (e["at"], _RANK.get(e["state"], 0))):
        s = con.execute("SELECT * FROM fulfillment_shipments WHERE id=?", (shipment_id,)).fetchone()
        _apply_event(con, s, event)
    con.execute("DELETE FROM fulfillment_pending_events WHERE warehouse_id=? AND external_order_id=?", key)


def _seller_keeps_units(con: Any, s: Any) -> bool:
    """A seller's cancel without restock holds this row's claim, and the order was not refunded."""
    if not con.execute("SELECT 1 FROM fulfillment_cancel_intents WHERE shipment_id=? AND dispatch_token=?",
                       (s["id"], s["dispatch_token"])).fetchone():
        return False
    return not con.execute("SELECT 1 FROM checkout_sessions WHERE id=? AND state='REFUNDED'",
                           (s["checkout_session_id"],)).fetchone()


def _apply_event(con: Any, s: Any, event: dict[str, Any]) -> tuple[bool, bool]:
    """(applied, state changed). States only move forward; a final one is never undone."""
    if event["at"] and event["at"] < s["provider_state_at"]:
        return False, False
    new = event["state"] if event["state"] and _may_move(s["state"], event["state"], _floor(s)) else s["state"]
    now = _now()
    # Only an accepted, not-future event moves the stale-event mark: else it would hide real ones.
    limit = (datetime.now(UTC) + timedelta(seconds=TOLERANCE_S)).isoformat(timespec="microseconds")
    accepted = not event["state"] or new == event["state"]
    mark = event["at"] if accepted and event["at"] <= limit else ""
    con.execute(
        "UPDATE fulfillment_shipments SET state=?, provider_state_at=?, carrier=?, tracking_number=?,"
        " tracking_url=?, hold_or_exception_reason=?, shipped_at=?, delivered_at=?, updated_at=?,"
        " terminal_at=? WHERE id=?",
        (new, mark or s["provider_state_at"], _plain(event["carrier"]) or s["carrier"],
         _plain(event["number"]) or s["tracking_number"], _https(event["url"]) or s["tracking_url"],
         event["topic"].upper().replace(".", "_")[:200] if new in ("ON_HOLD", "EXCEPTION") else None,
         s["shipped_at"] or (now if new in ("SHIPPED", "OUT_FOR_DELIVERY", "DELIVERED") else None),
         s["delivered_at"] or (now if new == "DELIVERED" else None), now,
         s["terminal_at"] or (now if new in (*FINAL_STATES, "RETURN_INITIATED") else None), s["id"]))
    if new == s["state"]:
        return True, False
    if new == "CANCELED":
        _close_reservation(con, s, shipped=False)
        # Cancelled at the warehouse before it left: back on sale, once, unless the seller is
        # cancelling it right now to send the goods another way.
        if not s["shipped_at"] and not _seller_keeps_units(con, s):
            restore_order_stock(con, s["checkout_session_id"], "shipment_canceled")
            _note_refund_restock(con, s["checkout_session_id"])
    elif new not in ("ON_HOLD", "EXCEPTION"):
        # A hold or a fault before the warehouse took the order keeps the stock reserved: only a
        # state the warehouse reaches by having the order hands the stock over.
        _close_reservation(con, s, shipped=True)
    if new == "RETURN_COMPLETED":
        restore_order_stock(con, s["checkout_session_id"], "return_completed")
        _note_refund_restock(con, s["checkout_session_id"])
    return True, True


# ── Buyers and agents ─────────────────────────────────────────────────────────

def tracking(session_id: str) -> dict[str, Any] | None:
    """Non-personal state for a buyer who proved they own the order (checked by the caller)."""
    with _db_lock, _conn() as con:
        r = con.execute("SELECT state, carrier, tracking_number, tracking_url FROM fulfillment_shipments"
                        " WHERE checkout_session_id=?", (session_id,)).fetchone()
    return dict(r) if r else None


def regional_check(store_id: str, country: str, items: list[tuple[str, int]]) -> dict[str, Any]:
    """Can one warehouse ship this cart there? Public: no warehouse id, no raw stock."""
    with _db_lock, _conn() as con:
        products = _products(con, store_id, [i for i, _ in items])
        if len(products) != len({i for i, _ in items}):
            return {"fulfillable": False, "reason": "unknown_product"}
        wh, regime, _lines, _reason = _plan(
            con, store_id, [{"product_id": i, "qty": q} for i, q in items], country)
        stock = _stock(con, store_id)
    if wh is None:
        return {"fulfillable": False, "reason": "not_available_for_this_destination"}
    shown = []
    for pid, _qty in items:
        have = stock.get(wh["id"], {}).get(str(products[pid].get("sku")), (0, 0))
        free = available_to_promise(*have, wh["safety_stock_buffer"])
        shown.append({"product_id": pid,
                      "availability": f"{STOCK_CAP}+ available" if free >= STOCK_CAP else f"{free} available"})
    return {"fulfillable": True, "origin_region": wh["region"], "sla_summary": wh["sla_summary"],
            "sla_is_seller_stated": True, "customs_regime": regime, "customs_is_estimate": True,
            "items": shown}


def has_shipments(store_id: str) -> bool:
    with _db_lock, _conn() as con:
        return con.execute("SELECT 1 FROM fulfillment_shipments WHERE store_id=? LIMIT 1",
                           (store_id,)).fetchone() is not None


def public_hubs(store_id: str) -> list[dict[str, str]]:
    with _db_lock, _conn() as con:
        rows = [w for w in _warehouses(con, store_id) if w["is_active"] and not _unlocated(w)]
    out: list[dict[str, str]] = []
    for r in rows:
        hub = {"region": r["region"], "sla_summary": r["sla_summary"]}
        if hub not in out:
            out.append(hub)
    return out


# ── Export and closure ────────────────────────────────────────────────────────

def export_store(store_id: str, tenant_id: str) -> dict[str, Any]:
    """No credentials and no address: the hint and the country only."""
    with _db_lock, _conn() as con:
        wh = con.execute("SELECT * FROM warehouse_locations WHERE store_id=? AND tenant_id=?",
                         (store_id, tenant_id)).fetchall()
        inv = con.execute("SELECT warehouse_id, sku, on_hand, reserved FROM warehouse_inventory"
                          " WHERE store_id=? AND tenant_id=?", (store_id, tenant_id)).fetchall()
        shp = con.execute("SELECT * FROM fulfillment_shipments WHERE store_id=? AND tenant_id=?",
                          (store_id, tenant_id)).fetchall()
        asn = con.execute("SELECT * FROM warehouse_inbounds WHERE store_id=? AND tenant_id=?",
                          (store_id, tenant_id)).fetchall()
        back = con.execute("SELECT checkout_session_id, reason, restored_at FROM fulfillment_stock_restorations"
                           " WHERE store_id=? AND tenant_id=?", (store_id, tenant_id)).fetchall()
    return {"warehouses": [{k: w[k] for k in ("id", *_COLUMNS, "credentials_hint")} for w in wh],
            "warehouse_inventory": [dict(r) for r in inv],
            "shipments": [_shipment_view(r) for r in shp],
            "inbounds": [_inbound_view(r) for r in asn],
            "stock_restorations": [dict(r) for r in back]}


def wipe_store(con: Any, store_id: str) -> None:
    """A deleted store keeps no 3PL rows. Runs inside the store's own delete transaction."""
    con.execute("DELETE FROM fulfillment_webhook_events WHERE warehouse_id IN"
                " (SELECT id FROM warehouse_locations WHERE store_id=?)", (store_id,))
    for table in ("fulfillment_pending_events", "fulfillment_dispatch_due", "fulfillment_cancel_intents",
                  "fulfillment_shipments",
                  "fulfillment_stock_restorations", "fulfillment_dispute_holds", "warehouse_inbounds",
                  "warehouse_inventory", "warehouse_locations"):
        con.execute(f"DELETE FROM {table} WHERE store_id=?", (store_id,))


PURGE_SQL = {
    # events first: they are found through the warehouses
    "fulfillment_webhook_events": "DELETE FROM fulfillment_webhook_events WHERE warehouse_id IN"
                                  " (SELECT id FROM warehouse_locations WHERE tenant_id=?)",
    "fulfillment_pending_events": "DELETE FROM fulfillment_pending_events WHERE tenant_id=?",
    "fulfillment_dispatch_due": "DELETE FROM fulfillment_dispatch_due WHERE tenant_id=?",
    "fulfillment_cancel_intents": "DELETE FROM fulfillment_cancel_intents WHERE tenant_id=?",
    "fulfillment_dispute_holds": "DELETE FROM fulfillment_dispute_holds WHERE tenant_id=?",
    "fulfillment_shipments": "DELETE FROM fulfillment_shipments WHERE tenant_id=?",
    "fulfillment_stock_restorations": "DELETE FROM fulfillment_stock_restorations WHERE tenant_id=?",
    "warehouse_inbounds": "DELETE FROM warehouse_inbounds WHERE tenant_id=?",
    "warehouse_inventory": "DELETE FROM warehouse_inventory WHERE tenant_id=?",
    "warehouse_locations": "DELETE FROM warehouse_locations WHERE tenant_id=?",
}
