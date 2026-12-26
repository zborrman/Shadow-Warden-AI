"""Task 18: hosted checkout on the seller's own payment account (BYO-PSP).

The seller is the merchant of record. The buyer pays on a page hosted by Stripe
or PayPlus; no card data ever reaches this service. Rules this module keeps:

* prices, shipping and stock come from the database, never from the request;
* only a signature-verified webhook marks a session PAID - a browser return never does;
* one provider event is applied once, in one transaction with the stock change;
* PSP keys are sealed (AES-256-GCM, bound to tenant and store) and never returned;
* webhook bodies carry buyer details, so they are never stored or logged.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import time
import uuid
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation
from typing import Any, Literal

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pydantic import BaseModel, ConfigDict, Field

from warden.config import settings
from warden.db.ddl_registry import register
from warden.observability import Reason, record_failopen

from . import fulfillment_3pl, slack_connect, telemetry
from . import storefront as sf
from .inventory import _conn, _db_lock, get_inventory, immediate_tx
from .models import MINOR_DIGITS

log = logging.getLogger("warden.m2m_store.native_checkout")

CheckoutMode = Literal["QUOTE_ONLY", "NATIVE_CHECKOUT", "HYBRID"]
Provider = Literal["stripe", "payplus"]
PROVIDERS = frozenset({"stripe", "payplus"})
PAYING_MODES = frozenset({"NATIVE_CHECKOUT", "HYBRID"})
CURRENCIES = frozenset({"USD", "EUR", "GBP", "ILS", "CAD", "AUD", "JPY"}) & frozenset(MINOR_DIGITS)

STRIPE_URL = "https://api.stripe.com/v1/checkout/sessions"
PAYPLUS_URL = "https://restapi.payplus.co.il/api/v1.0/PaymentPages/generateLink"
PAYPLUS_SANDBOX_URL = "https://restapidev.payplus.co.il/api/v1.0/PaymentPages/generateLink"
TIMEOUT_S = 8.0
SESSION_SECONDS = 31 * 60  # Stripe's shortest lifetime is 30 minutes
STRIPE_TOLERANCE_S = 300
MAX_WEBHOOK_BYTES = 64 * 1024
MAX_LINES = 20
# How long an unfinished order can still be confirmed after its page expired (Stripe retries for 3 days).
CONFIRM_GRACE_SECONDS = 3 * 24 * 3600
# Refunds and disputes kept for an order that is not paid yet, per store (the oldest go first).
MAX_PENDING_REVERSALS = 200

register("m2m_store", "native_checkout", """
    CREATE TABLE IF NOT EXISTS store_payment_configs (
        store_id              TEXT PRIMARY KEY,
        tenant_id             TEXT NOT NULL,
        checkout_mode         TEXT NOT NULL DEFAULT 'QUOTE_ONLY',
        provider              TEXT,
        sandbox_mode          INTEGER NOT NULL DEFAULT 0,
        encrypted_credentials TEXT,
        credentials_hint      TEXT,
        payplus_auto_invoice  INTEGER NOT NULL DEFAULT 0,
        updated_at            TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS checkout_sessions (
        id                  TEXT PRIMARY KEY,
        store_id            TEXT NOT NULL,
        tenant_id           TEXT NOT NULL,
        provider            TEXT NOT NULL,
        provider_session_id TEXT,
        status_token_sha256 TEXT NOT NULL,
        state               TEXT NOT NULL DEFAULT 'OPEN',
        currency            TEXT NOT NULL,
        subtotal_minor      INTEGER NOT NULL,
        shipping_minor      INTEGER NOT NULL,
        total_minor         INTEGER NOT NULL,
        line_items_json     TEXT NOT NULL,
        shipping_zone_id    TEXT,
        source_channel      TEXT NOT NULL DEFAULT 'storefront',
        checkout_url        TEXT,
        sealed_credentials  TEXT,
        oversold            INTEGER NOT NULL DEFAULT 0,
        expires_at          INTEGER NOT NULL,
        paid_at             TEXT,
        created_at          TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_checkout_sessions_store ON checkout_sessions(store_id, created_at);
    CREATE TABLE IF NOT EXISTS checkout_aftercare (
        checkout_session_id TEXT PRIMARY KEY,
        store_id            TEXT NOT NULL,
        tenant_id           TEXT NOT NULL,
        provider            TEXT NOT NULL,
        payment_ref         TEXT NOT NULL DEFAULT '',
        refunded_minor      INTEGER NOT NULL DEFAULT 0,
        note                TEXT NOT NULL DEFAULT '',
        updated_at          TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_checkout_aftercare_ref ON checkout_aftercare(provider, payment_ref);
    CREATE TABLE IF NOT EXISTS checkout_webhook_events (
        provider            TEXT NOT NULL,
        provider_event_id   TEXT NOT NULL,
        checkout_session_id TEXT NOT NULL,
        event_type          TEXT NOT NULL,
        processed_at        TEXT NOT NULL,
        PRIMARY KEY (provider, provider_event_id)
    );
    -- What each paid line actually took from stock: an oversold line takes less than it ordered,
    -- and a refund or a cancel gives back only this (fulfillment_3pl.restore_order_stock).
    CREATE TABLE IF NOT EXISTS checkout_stock_debits (
        checkout_session_id TEXT NOT NULL,
        line_no             INTEGER NOT NULL,
        store_id            TEXT NOT NULL,
        tenant_id           TEXT NOT NULL,
        product_id          TEXT NOT NULL,
        qty                 INTEGER NOT NULL,
        PRIMARY KEY (checkout_session_id, line_no)
    );
    -- A refund or a dispute that came before its order was paid (Stripe does not order its events):
    -- kept, bounded and for CONFIRM_GRACE_SECONDS, and applied when the order turns PAID.
    CREATE TABLE IF NOT EXISTS checkout_pending_reversals (
        provider            TEXT NOT NULL,
        provider_event_id   TEXT NOT NULL,
        store_id            TEXT NOT NULL,
        tenant_id           TEXT NOT NULL,
        payment_ref         TEXT NOT NULL DEFAULT '',
        checkout_session_id TEXT NOT NULL DEFAULT '',
        event_json          TEXT NOT NULL,
        received_at         INTEGER NOT NULL,
        attempted_at        INTEGER NOT NULL DEFAULT 0,
        -- per store: two stores on one provider account both receive the same event
        PRIMARY KEY (store_id, provider, provider_event_id)
    );
    CREATE INDEX IF NOT EXISTS idx_checkout_pending_reversals ON checkout_pending_reversals(store_id, provider);
""")


class CheckoutError(Exception):
    """A refusal the route turns into an HTTP answer. The message is safe to show."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


class PaymentConfigIn(BaseModel):
    """Key fields left empty keep the stored ones (same provider only)."""

    model_config = ConfigDict(extra="forbid")

    checkout_mode: CheckoutMode
    provider: Provider | None = None
    sandbox_mode: bool = False
    payplus_auto_invoice: bool = False
    api_key: str = Field(default="", max_length=255)
    secret_key: str = Field(default="", max_length=255)      # PayPlus
    webhook_secret: str = Field(default="", max_length=255)  # Stripe
    payment_page_uid: str = Field(default="", max_length=80)  # PayPlus


class CartLine(BaseModel):
    model_config = ConfigDict(extra="forbid")

    product_id: str = Field(..., min_length=1, max_length=160)
    quantity: int = Field(..., ge=1, le=100)


class SessionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    items: list[CartLine] = Field(..., min_length=1, max_length=MAX_LINES)
    shipping_zone_id: str | None = Field(default=None, max_length=64)
    customer_country: str | None = Field(default=None, pattern=r"^[A-Za-z]{2}$")


class StatusIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    checkout_session_id: str = Field(..., pattern=r"^cs_[0-9a-f]{32}$")
    status_token: str = Field(..., min_length=16, max_length=128)


# ── Vault ─────────────────────────────────────────────────────────────────────

def _aead_key() -> bytes:
    master = os.getenv("VAULT_MASTER_KEY", "").encode()
    if len(master) < 16:
        raise CheckoutError(503, "vault_unavailable", "Payments are not available right now.")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=b"shadow-warden-psp-vault-v1",
                info=b"native-checkout-psp-aes256gcm").derive(master)


def encrypt_credentials(creds: dict[str, str], *, tenant_id: str, store_id: str) -> str:
    nonce = os.urandom(12)
    aad = f"tenant:{tenant_id}:store:{store_id}".encode()
    payload = json.dumps(creds, separators=(",", ":"), sort_keys=True).encode()
    return "v1:" + base64.urlsafe_b64encode(
        nonce + AESGCM(_aead_key()).encrypt(nonce, payload, aad)).decode("ascii")


def _open_credentials(row: Any) -> dict[str, str]:
    try:
        return decrypt_credentials(row["encrypted_credentials"], tenant_id=row["tenant_id"],
                                   store_id=row["store_id"])
    except CheckoutError:
        raise
    except Exception as exc:  # a changed vault key or a damaged row: never a 500 with detail
        log.error("checkout credentials cannot be opened: %s", type(exc).__name__)
        raise CheckoutError(503, "vault_unavailable", "Payments are not available right now.") from exc


def decrypt_credentials(ciphertext: str, *, tenant_id: str, store_id: str) -> dict[str, str]:
    if not ciphertext.startswith("v1:"):
        raise ValueError("Unsupported PSP vault version")
    raw = base64.urlsafe_b64decode(ciphertext[3:].encode("ascii"))
    aad = f"tenant:{tenant_id}:store:{store_id}".encode()
    parsed = json.loads(AESGCM(_aead_key()).decrypt(raw[:12], raw[12:], aad))
    return {str(k): str(v) for k, v in parsed.items()}


# ── Signatures ────────────────────────────────────────────────────────────────

def verify_stripe_signature(raw: bytes, header: str, secret: str, now: int | None = None) -> bool:
    if not header or not secret:
        return False
    ts, sigs = "", []
    for item in header.split(","):
        k, _, v = item.strip().partition("=")
        if k == "t" and not ts:
            ts = v
        elif k == "v1" and v:
            sigs.append(v)
    if not sigs or not ts.isascii() or not ts.isdigit():
        return False
    if abs((int(time.time()) if now is None else now) - int(ts)) > STRIPE_TOLERANCE_S:
        return False
    want = hmac.new(secret.encode(), ts.encode() + b"." + raw, hashlib.sha256).hexdigest().encode()
    return any(hmac.compare_digest(want, s.lower().encode()) for s in sigs)


def verify_payplus_signature(raw: bytes, hash_header: str, user_agent: str, secret: str) -> bool:
    if not hash_header or not secret or user_agent != "PayPlus":
        return False
    want = base64.b64encode(hmac.new(secret.encode(), raw, hashlib.sha256).digest())
    return hmac.compare_digest(want, hash_header.strip().encode())


# ── Seller configuration ──────────────────────────────────────────────────────

def _row(store_id: str) -> Any:
    with _db_lock, _conn() as con:
        return con.execute("SELECT * FROM store_payment_configs WHERE store_id=?", (store_id,)).fetchone()


def webhook_url(slug: str, provider: str) -> str:
    base = settings.public_api_url.rstrip("/")
    return f"{base}/m2m-store/storefront/{slug}/webhooks/{provider}"


def _config_view(store: dict[str, Any], row: Any) -> dict[str, Any]:
    provider = row["provider"] if row else None
    return {
        "checkout_mode": row["checkout_mode"] if row else "QUOTE_ONLY",
        "provider": provider,
        "sandbox_mode": bool(row["sandbox_mode"]) if row else False,
        "payplus_auto_invoice": bool(row["payplus_auto_invoice"]) if row else False,
        "has_credentials": bool(row and row["encrypted_credentials"]),
        "credentials_hint": (row["credentials_hint"] or "") if row else "",
        "webhook_urls": {p: webhook_url(store["slug"], p) for p in sorted(PROVIDERS)},
    }


def get_config(store_id: str, tenant_id: str) -> dict[str, Any]:
    store = sf.get_store(store_id, tenant_id)
    row = _row(store_id)
    return _config_view(store, row) | {"diagnostics": diagnostics(store, tenant_id, row),
                                       "unread_explained": list(UNREAD_EXPLAINED)}


# The PayPlus refund and chargeback callbacks have not been run against a real PayPlus account; until
# the sandbox checks are done (docs/payplus-sandbox-checklist.md) a PayPlus store is told so.
PAYPLUS_SANDBOX_VERIFIED = False
PAYPLUS_GATE = ("PayPlus refund and chargeback callbacks have not been checked in the PayPlus sandbox yet. "
                "This is a warning only: it does not turn live payments off.")
UNREAD_EXPLAINED = (
    "A payment event signed with a replaced key for an order that key did not open.",
    "A PayPlus refund whose more_info fields and page reference name no order of this store.",
    "A PayPlus refund whose order id is ours but whose page reference names another payment page.",
    "A PayPlus callback of a type this store does not read, such as a chargeback.",
    "A PayPlus refund with no readable amount. It is still applied as a part refund, so the order "
    "gets the partially_refunded_check_return note.",
    "A Stripe dispute without a payment intent (not from a Checkout payment).",
)


def diagnostics(store: dict[str, Any], tenant_id: str, row: Any) -> list[dict[str, str]]:
    """Read-only notes on this store's payment setup, from its own rows; none of them changes anything."""
    out: list[dict[str, str]] = []
    if not row or row["checkout_mode"] not in PAYING_MODES:
        return out
    if row["provider"] == "payplus":
        if not PAYPLUS_SANDBOX_VERIFIED:
            out.append({"code": "payplus_sandbox_gate_active", "level": "warning", "message": PAYPLUS_GATE})
        # The terminal's currencies are not stored here, so this asks rather than asserts.
        out.append({"code": "payplus_currency_check", "level": "info", "message":
                    f"PayPlus payment pages are created in the order's currency (store default "
                    f"{store['default_currency']}). Check that your PayPlus terminal accepts it."})
        out.append({"code": "payplus_callback_url", "level": "info", "message":
                    "Each payment page is sent with this store's callback URL. If PayPlus is set to use a "
                    "terminal-level callback instead, set it to the PayPlus address shown above."})
    if row["sandbox_mode"]:
        out.append({"code": "sandbox_mode", "level": "info",
                    "message": "Test mode is on: no real card is charged."})
    # Imported here: the documents package imports this package's modules.
    from .documents import registry as doc_reg
    policies = doc_reg.get_settings(store["id"], tenant_id)
    if not policies.get("effective_shipping_policy_url"):
        out.append({"code": "missing_shipping_policy_url", "level": "warning", "message":
                    "Buyers paying online see no shipping policy: publish one in Documents or add your own "
                    "link in Settings."})
    if not policies.get("effective_return_policy_url"):
        out.append({"code": "missing_return_policy_url", "level": "warning", "message":
                    "Buyers paying online see no return policy: publish one in Documents or add your own "
                    "link in Settings."})
    return out


def _checked_credentials(body: PaymentConfigIn) -> dict[str, str]:
    """The new keys, shape-checked. Messages never repeat what was typed."""
    def bad(message: str) -> CheckoutError:
        return CheckoutError(422, "bad_credentials", message)

    if body.provider == "stripe":
        key, hook = body.api_key.strip(), body.webhook_secret.strip()
        mode = "test" if body.sandbox_mode else "live"
        if not key.startswith(f"rk_{mode}_") or len(key) < 20 or not key.isascii():
            raise bad(f"Enter a restricted Stripe key for {mode} mode with write access to Checkout "
                      "Sessions. Full secret keys are not accepted.")
        if not hook.startswith("wh" + "sec_") or len(hook) < 20 or not hook.isascii():
            raise bad("Enter the signing secret of your Stripe webhook endpoint.")
        return {"api_key": key, "webhook_secret": hook}
    out = {"api_key": body.api_key.strip(), "secret_key": body.secret_key.strip(),
           "payment_page_uid": body.payment_page_uid.strip()}
    if any(len(v) < 8 or not v.isascii() or not v.isprintable() for v in out.values()):
        raise bad("Enter the PayPlus API key, secret key and payment page UID.")
    return out


def put_config(store_id: str, tenant_id: str, body: PaymentConfigIn) -> dict[str, Any]:
    sf.get_store(store_id, tenant_id)
    row = _row(store_id)
    typed = any((body.api_key, body.secret_key, body.webhook_secret, body.payment_page_uid))
    sealed, hint = None, ""
    if body.provider and typed:
        creds = _checked_credentials(body)
        sealed = encrypt_credentials(creds, tenant_id=tenant_id, store_id=store_id)
        hint = "…" + creds["api_key"][-4:]
    elif body.provider and row and row["provider"] == body.provider:
        # Stored keys belong to one environment: switching it needs them typed again.
        if bool(row["sandbox_mode"]) != body.sandbox_mode:
            raise CheckoutError(422, "keys_required", "Enter the keys again to switch test mode.")
        sealed, hint = row["encrypted_credentials"], row["credentials_hint"]
    if body.checkout_mode in PAYING_MODES and not sealed:
        raise CheckoutError(422, "keys_required", "Add your payment provider keys first.")
    with _db_lock, _conn() as con:
        con.execute(
            "INSERT INTO store_payment_configs(store_id, tenant_id, checkout_mode, provider,"
            " sandbox_mode, encrypted_credentials, credentials_hint, payplus_auto_invoice, updated_at)"
            " VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(store_id) DO UPDATE SET"
            " checkout_mode=excluded.checkout_mode, provider=excluded.provider,"
            " sandbox_mode=excluded.sandbox_mode, encrypted_credentials=excluded.encrypted_credentials,"
            " credentials_hint=excluded.credentials_hint,"
            " payplus_auto_invoice=excluded.payplus_auto_invoice, updated_at=excluded.updated_at",
            (store_id, tenant_id, body.checkout_mode, body.provider, int(body.sandbox_mode), sealed, hint,
             int(body.payplus_auto_invoice), datetime.now(UTC).isoformat()))
    return get_config(store_id, tenant_id)


def delete_config(store_id: str, tenant_id: str) -> None:
    sf.get_store(store_id, tenant_id)
    wipe_store(store_id)


def wipe_store(store_id: str) -> None:
    """Remove the keys and switch the store back to quote requests."""
    with _db_lock, _conn() as con:
        con.execute("DELETE FROM store_payment_configs WHERE store_id=?", (store_id,))


def checkout_mode(store_id: str) -> str:
    """The one public fact: can this store take a payment? Unsure is QUOTE_ONLY."""
    try:
        row = _row(store_id)
    except Exception as exc:
        record_failopen("native_checkout", Reason.BACKEND_ERROR, RuntimeError(type(exc).__name__))
        return "QUOTE_ONLY"
    if row is None or row["provider"] not in PROVIDERS or not row["encrypted_credentials"]:
        return "QUOTE_ONLY"
    return str(row["checkout_mode"])


def enabled(store_id: str) -> bool:
    return checkout_mode(store_id) in PAYING_MODES


# ── Session creation ──────────────────────────────────────────────────────────

def _quote(store: dict[str, Any], body: SessionIn) -> dict[str, Any]:
    """Lines, shipping and currency from the database. Nothing here is the buyer's number."""
    ids = [ln.product_id for ln in body.items]
    if len(set(ids)) != len(ids):
        raise CheckoutError(422, "duplicate_item", "A product is listed twice.")
    inventory = get_inventory()
    products = []
    for ln in body.items:
        p = inventory.get_product(ln.product_id)
        if p is None or p.store_id != store["id"] or p.deleted_at or not p.active:
            raise CheckoutError(409, "item_unavailable", "A product is not available for checkout.")
        if p.available < ln.quantity:
            raise CheckoutError(409, "out_of_stock", "Not enough stock for this order.")
        products.append((p, ln.quantity))

    country = (body.customer_country or "").upper()
    all_zones = sf.list_zones(store["id"])
    zones = [z for z in all_zones if z["currency"] in CURRENCIES]
    if all_zones and not zones:  # never turn unusable zones into free shipping
        raise CheckoutError(422, "no_shipping", "This store does not ship to that destination.")
    currency = store["default_currency"]
    # Always needed: without it the provider page would not ask for a shipping address.
    if not country:
        raise CheckoutError(422, "country_required", "Choose the country to ship to.")
    if zones:
        # The currency: the store's own when a zone for this destination is priced in it, else the
        # cheapest zone's. The zone, rate and duty then come from the same rule order requests use.
        fit = [z for z in zones if country in z["countries"]] or [z for z in zones if "*" in z["countries"]]
        if body.shipping_zone_id:
            fit = [z for z in fit if z["id"] == body.shipping_zone_id]
        if not fit:
            raise CheckoutError(422, "no_shipping", "This store does not ship to that destination.")
        currency = min(fit, key=lambda z: (z["currency"] != currency, z["rate_minor"], z["name"]))["currency"]
    elif body.shipping_zone_id:
        raise CheckoutError(422, "no_shipping", "This store has no shipping zones.")
    if currency not in CURRENCIES:
        raise CheckoutError(422, "currency", "This currency is not supported for checkout.")

    lines: list[dict[str, Any]] = []
    for p, qty in products:
        prices = {x["currency"]: x["amount_minor"] for x in sf.get_prices(p.id)}
        unit = prices.get(currency)
        if not unit or unit <= 0:
            raise CheckoutError(422, "no_price", "A product has no price in the checkout currency.")
        lines.append({"product_id": p.id, "title": p.name[:120], "qty": qty, "unit_minor": int(unit)})
    subtotal = sum(x["unit_minor"] * x["qty"] for x in lines)
    quote: dict[str, Any] = {"zone_id": None, "zone": "", "shipping_minor": 0, "duty_estimate_minor": 0}
    if zones:
        try:
            quote = sf.pick_zone(store["id"], country, currency, subtotal, zone_id=body.shipping_zone_id)
        except sf.StoreNotFoundError as exc:
            raise CheckoutError(422, "no_shipping", "This store does not ship to that destination.") from exc
    shipping = int(quote["shipping_minor"])
    return {"currency": currency, "lines": lines, "subtotal": subtotal, "shipping": shipping,
            "total": subtotal + shipping, "zone_id": quote["zone_id"], "zone_name": quote["zone"],
            "duty_estimate_minor": int(quote["duty_estimate_minor"]), "country": country}


def _decimal(minor: int, currency: str) -> Decimal:
    return Decimal(minor) / (Decimal(10) ** MINOR_DIGITS[currency])


def _post(url: str, **kw: Any) -> dict[str, Any]:
    try:
        res = httpx.post(url, timeout=TIMEOUT_S, follow_redirects=False, **kw)
        data = res.json()
        if res.status_code == 200 and isinstance(data, dict):
            return data
        log.warning("checkout provider answered %s", res.status_code)
    except (httpx.HTTPError, ValueError) as exc:
        log.warning("checkout provider call failed: %s", type(exc).__name__)
    raise CheckoutError(502, "provider_error", "The payment provider did not accept the request. Try again.")


def _stripe_session(creds: dict[str, str], sid: str, q: dict[str, Any], back: str,
                    expires: int) -> tuple[str, str]:
    cur = q["currency"].lower()
    form: dict[str, str] = {
        "mode": "payment", "client_reference_id": sid, "metadata[checkout_session_id]": sid,
        "success_url": f"{back}?checkout=return&cs={sid}", "cancel_url": f"{back}?checkout=cancel",
        "expires_at": str(expires),
    }
    for i, line in enumerate(q["lines"]):
        p = f"line_items[{i}]"
        form |= {f"{p}[quantity]": str(line["qty"]), f"{p}[price_data][currency]": cur,
                 f"{p}[price_data][unit_amount]": str(line["unit_minor"]),
                 f"{p}[price_data][product_data][name]": line["title"]}
    if q["country"]:  # the address stays with the seller's Stripe account, not with us
        form["shipping_address_collection[allowed_countries][0]"] = q["country"]
    if q.get("phone"):  # the seller's warehouse needs a number for its carrier
        form["phone_number_collection[enabled]"] = "true"
    if q["shipping"]:
        p = "shipping_options[0][shipping_rate_data]"
        form |= {f"{p}[type]": "fixed_amount", f"{p}[display_name]": q["zone_name"][:90] or "Shipping",
                 f"{p}[fixed_amount][amount]": str(q["shipping"]), f"{p}[fixed_amount][currency]": cur}
    data = _post(STRIPE_URL, data=form, headers={
        "Authorization": f"Bearer {creds['api_key']}", "Idempotency-Key": sid})
    return str(data.get("id") or ""), str(data.get("url") or "")


def _payplus_session(creds: dict[str, str], sid: str, q: dict[str, Any], back: str, callback: str,
                     *, sandbox: bool, auto_invoice: bool) -> tuple[str, str]:
    cur = q["currency"]
    items = [{"name": x["title"], "quantity": x["qty"], "price": float(_decimal(x["unit_minor"], cur))}
             for x in q["lines"]]
    if q["shipping"]:
        items.append({"name": q["zone_name"][:90] or "Shipping", "quantity": 1, "shipping": True,
                      "price": float(_decimal(q["shipping"], cur))})
    payload: dict[str, Any] = {
        "payment_page_uid": creds["payment_page_uid"], "charge_method": 1,
        "amount": float(_decimal(q["total"], cur)), "currency_code": cur, "items": items,
        # The order id twice: more_info and more_info_2 are both echoed in every callback (PayPlus docs,
        # "Transaction Callback Response"), so a callback still names the order if one of them is changed.
        "more_info": sid, "more_info_2": sid, "sendEmailApproval": True, "sendEmailFailure": False,
        "refURL_success": f"{back}?checkout=return&cs={sid}",
        "refURL_cancel": f"{back}?checkout=cancel", "refURL_failure": f"{back}?checkout=cancel",
        "refURL_callback": callback, "expiry_datetime": str(SESSION_SECONDS // 60),
    }
    payload["initial_invoice"] = auto_invoice  # explicit, or the page's own default applies
    data = _post(PAYPLUS_SANDBOX_URL if sandbox else PAYPLUS_URL, json=payload,
                 headers={"api-key": creds["api_key"], "secret-key": creds["secret_key"]})
    body = data.get("data")
    if not isinstance(body, dict):
        raise CheckoutError(502, "provider_error", "The payment provider sent an unusable answer.")
    return str(body.get("page_request_uid") or ""), str(body.get("payment_page_link") or "")


def create_session(store: dict[str, Any], body: SessionIn, source_channel: str = "storefront") -> dict[str, Any]:
    row = _row(store["id"])
    if row is None or row["checkout_mode"] not in PAYING_MODES or not row["encrypted_credentials"]:
        raise CheckoutError(409, "checkout_off", "This store does not take online payments.")
    tenant_id, provider = row["tenant_id"], row["provider"]
    creds = _open_credentials(row)
    q = _quote(store, body)
    q["phone"] = fulfillment_3pl.has_active_warehouse(store["id"])
    sid = "cs_" + uuid.uuid4().hex
    token = secrets.token_urlsafe(32)
    expires = int(time.time()) + SESSION_SECONDS
    with _db_lock, _conn() as con:  # recorded first, so a fast webhook always finds it
        con.execute(
            "INSERT INTO checkout_sessions(id, store_id, tenant_id, provider, status_token_sha256,"
            " currency, subtotal_minor, shipping_minor, total_minor, line_items_json, shipping_zone_id,"
            " source_channel, expires_at, created_at, sealed_credentials) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (sid, store["id"], tenant_id, provider, hashlib.sha256(token.encode()).hexdigest(),
             q["currency"], q["subtotal"], q["shipping"], q["total"], json.dumps(q["lines"]),
             q["zone_id"], source_channel, expires, datetime.now(UTC).isoformat(), row["encrypted_credentials"]))
    back = f"{settings.portal_url.rstrip('/')}/s/{store['slug']}/"
    try:
        if provider == "stripe":
            ref, url = _stripe_session(creds, sid, q, back, expires)
        else:
            ref, url = _payplus_session(
                creds, sid, q, back, webhook_url(store["slug"], "payplus"),
                sandbox=bool(row["sandbox_mode"]), auto_invoice=bool(row["payplus_auto_invoice"]))
        if not ref or not url.startswith("https://"):
            raise CheckoutError(502, "provider_error", "The payment provider sent an unusable answer.")
    except CheckoutError:
        with _db_lock, _conn() as con:
            con.execute("UPDATE checkout_sessions SET state='FAILED', sealed_credentials=NULL"
                        " WHERE id=? AND state='OPEN'", (sid,))
        telemetry.native_order(store.get("slug"), provider, "failed")
        raise
    with _db_lock, _conn() as con:
        # A fast webhook may have bound the provider's reference already: never overwrite it.
        con.execute("UPDATE checkout_sessions SET provider_session_id=COALESCE(provider_session_id, ?),"
                    " checkout_url=? WHERE id=?", (ref, url, sid))
    telemetry.native_order(store.get("slug"), provider, "created")
    return {"checkout_session_id": sid, "checkout_url": url, "status_token": token,
            "expires_at": expires, "total_minor": q["total"], "currency": q["currency"],
            "subtotal_minor": q["subtotal"], "shipping_minor": q["shipping"],
            # The seller's own duty rate, the same estimate an order request shows; paid on import,
            # never charged here.
            "duty_estimate_minor": q["duty_estimate_minor"], "duty_is_estimate": True}


def _state_now(r: Any) -> str:
    return "EXPIRED" if r["state"] == "OPEN" and r["expires_at"] < time.time() else r["state"]


def status(store_id: str, body: StatusIn) -> dict[str, Any]:
    with _db_lock, _conn() as con:
        r = con.execute("SELECT * FROM checkout_sessions WHERE id=? AND store_id=?",
                        (body.checkout_session_id, store_id)).fetchone()
    digest = hashlib.sha256(body.status_token.encode()).hexdigest()
    if r is None or not hmac.compare_digest(digest, r["status_token_sha256"]):
        raise CheckoutError(404, "not_found", "Not found")
    return {"checkout_session_id": r["id"], "state": _state_now(r), "currency": r["currency"],
            "total_minor": r["total_minor"], "paid_at": r["paid_at"],
            "fulfillment": fulfillment_3pl.tracking(r["id"])}


def paid_orders(store_id: str, tenant_id: str) -> list[dict[str, Any]]:
    """The seller's fulfilment list. Buyer details are in the seller's provider dashboard."""
    sf.get_store(store_id, tenant_id)
    with _db_lock, _conn() as con:
        # Only money that arrived: never an open, expired, failed or refunded page. A disputed
        # payment stays listed - the seller has to answer it - and says so.
        rows = con.execute(
            "SELECT s.*, a.note AS aftercare_note FROM checkout_sessions s LEFT JOIN checkout_aftercare a"
            " ON a.checkout_session_id=s.id WHERE s.store_id=? AND s.tenant_id=?"
            " AND s.state IN ('PAID','DISPUTED') ORDER BY s.paid_at DESC, s.created_at DESC LIMIT 100",
            (store_id, tenant_id)).fetchall()
    return [_session_view(r) | {"aftercare": r["aftercare_note"] or ""} for r in rows]


REFUNDED_PAGE = 50


def refunded_orders(store_id: str, tenant_id: str, offset: int = 0) -> dict[str, Any]:
    """Every wholly refunded order with what the refund did, with or without a shipment record.

    ``paid_orders`` leaves them out; here the seller sees which ones to check for a return. Paged:
    ``next_offset`` is the offset of the next page, or None after the last one.
    """
    sf.get_store(store_id, tenant_id)
    offset = max(0, int(offset))
    with _db_lock, _conn() as con:
        rows = con.execute(
            "SELECT s.*, a.note AS aftercare_note, a.refunded_minor AS refunded_minor FROM checkout_sessions s"
            " LEFT JOIN checkout_aftercare a ON a.checkout_session_id=s.id WHERE s.store_id=? AND s.tenant_id=?"
            " AND s.state='REFUNDED' ORDER BY a.updated_at DESC, s.paid_at DESC, s.id LIMIT ? OFFSET ?",
            (store_id, tenant_id, REFUNDED_PAGE + 1, offset)).fetchall()
    more = len(rows) > REFUNDED_PAGE
    return {"orders": [_session_view(r) | {"aftercare": r["aftercare_note"] or "",
                                           "refunded_minor": r["refunded_minor"] or 0}
                       for r in rows[:REFUNDED_PAGE]],
            "next_offset": offset + REFUNDED_PAGE if more else None}


def _session_view(r: Any) -> dict[str, Any]:
    return {"checkout_session_id": r["id"], "state": _state_now(r), "provider": r["provider"],
            "currency": r["currency"], "subtotal_minor": r["subtotal_minor"],
            "shipping_minor": r["shipping_minor"], "total_minor": r["total_minor"],
            "items": json.loads(r["line_items_json"]), "source_channel": r["source_channel"],
            "oversold": bool(r["oversold"]), "created_at": r["created_at"], "paid_at": r["paid_at"]}


# ── Webhooks ──────────────────────────────────────────────────────────────────

def _store_by_slug(slug: str) -> Any:
    """Also a store that has since been switched off: a buyer's money can still arrive."""
    with _db_lock, _conn() as con:
        return con.execute("SELECT id, slug, tenant_id FROM m2m_stores WHERE slug=?", (slug,)).fetchone()


def _stripe_reversal(kind: str, payload: dict[str, Any], obj: dict[str, Any]) -> dict[str, Any] | None:
    """``charge.refunded`` (a Charge) and ``charge.dispute.created`` (a Dispute), matched to an order
    through the PaymentIntent the paid Checkout Session named. Neither carries our session id."""
    if kind == "charge.refunded":
        # Stripe sends this for partial refunds too; ``refunded`` is true only for the whole amount.
        state = "REFUNDED" if obj.get("refunded") is True else "PARTIALLY_REFUNDED"
        amount = obj.get("amount_refunded")
    elif kind == "charge.dispute.created":
        state, amount = "DISPUTED", obj.get("amount")
    else:
        return None
    return {"state": state, "event_id": str(payload.get("id") or ""), "type": kind, "session_id": "",
            "ref": "", "payment_ref": str(obj.get("payment_intent") or ""),
            "amount_minor": amount, "currency": str(obj.get("currency") or "").upper()}


def _stripe_event(payload: dict[str, Any]) -> dict[str, Any] | None:
    kind = str(payload.get("type") or "")
    obj = (payload.get("data") or {}).get("object") or {}
    if kind.startswith("charge."):
        return _stripe_reversal(kind, payload, obj)
    paid = kind in ("checkout.session.completed", "checkout.session.async_payment_succeeded")
    new = ("PAID" if paid else "EXPIRED" if kind == "checkout.session.expired"
           else "FAILED" if kind == "checkout.session.async_payment_failed" else "")
    if not new:
        return None
    if new == "PAID" and obj.get("payment_status") != "paid":
        new = "PROCESSING"  # a delayed method: the async result decides
    return {"state": new, "event_id": str(payload.get("id") or ""), "type": kind,
            "session_id": str(obj.get("client_reference_id") or ""), "ref": str(obj.get("id") or ""),
            "payment_ref": str(obj.get("payment_intent") or ""),
            "amount_minor": obj.get("amount_total"), "currency": str(obj.get("currency") or "").upper()}


def _payplus_event(payload: dict[str, Any]) -> dict[str, Any] | None:
    tx = payload.get("transaction") if isinstance(payload.get("transaction"), dict) else payload
    kind = str(payload.get("transaction_type") or tx.get("type") or "Charge")
    # PayPlus names its callback fields loosely and they are unverified against a live account
    # (Task 18): a charge and a refund are read; any other type, a chargeback included, is ignored.
    if str(tx.get("status_code")) != "000" or kind.lower() not in ("charge", "refund"):
        return None  # a refusal can be retried by the buyer
    currency = str(tx.get("currency") or tx.get("currency_code") or "").upper()
    amount = None
    try:
        if currency in MINOR_DIGITS:
            exact = Decimal(str(tx.get("amount"))) * (Decimal(10) ** MINOR_DIGITS[currency])
            amount = int(exact) if exact == exact.to_integral_value(ROUND_HALF_UP) else None
    except (InvalidOperation, ValueError, OverflowError):
        amount = None
    refund = kind.lower() == "refund"
    event_id = str(tx.get("uid") or tx.get("transaction_uid") or "")
    return {"state": "REFUNDED" if refund else "PAID", "event_id": event_id,
            "type": "payplus.refund" if refund else "payplus.charge",
            # The charge's own transaction uid is kept with the order (checkout_aftercare.payment_ref).
            "payment_ref": "" if refund else event_id,
            "session_id": _payplus_order_id(tx, payload),
            "ref": str(tx.get("payment_request_uid") or payload.get("payment_request_uid") or ""),
            "amount_minor": amount, "currency": currency}


def _payplus_order_id(tx: dict[str, Any], payload: dict[str, Any]) -> str:
    """Our order id from the echoed more_info fields, or "" when none is one of ours: every order id
    starts with cs_, and an empty id lets the page-reference fallback find the order."""
    values = [str(src.get(k) or "") for k in ("more_info", "more_info_2", "more_info_1") for src in (tx, payload)]
    return next((v for v in values if v.startswith("cs_")), "")


def _payplus_unread_type(payload: dict[str, Any]) -> str:
    """The type of a successful PayPlus callback we do not read (a chargeback, say), or ""."""
    tx = payload.get("transaction") if isinstance(payload.get("transaction"), dict) else payload
    kind = str(payload.get("transaction_type") or tx.get("type") or "Charge")
    if str(tx.get("status_code")) != "000" or kind.lower() in ("charge", "refund"):
        return ""  # a refusal (the buyer can retry) or a type we read
    return re.sub(r"[^A-Za-z0-9_-]", "", kind)[:40] or "unnamed"


def _unread(store: Any, provider: str, what: str) -> dict[str, Any]:
    """A verified event that changes nothing here: logged and counted so the seller's case is not lost."""
    log.warning("checkout %s event not applied for store %s: %s", provider, store["slug"], what)
    telemetry.native_order(store["slug"], provider, "unread")
    return {"received": True, "applied": False}


def handle_webhook(slug: str, provider: str, raw: bytes, headers: Any) -> dict[str, Any]:
    """Verify, match, apply once. ``headers`` is the request's case-insensitive mapping."""
    store = _store_by_slug(slug)
    if store is None or provider not in PROVIDERS:
        raise CheckoutError(404, "not_found", "Not found")
    current, candidates = _webhook_keys(store["id"], provider)
    if not candidates:
        raise CheckoutError(404, "not_found", "Not found")
    # Every key that verifies, not the first: two sealed copies can share one webhook secret.
    matched: set[str] = set()
    unreadable: CheckoutError | None = None
    opened = 0
    for sealed in candidates:
        try:
            creds = _open_credentials({"encrypted_credentials": sealed, "tenant_id": store["tenant_id"],
                                       "store_id": store["id"]})
        except CheckoutError as exc:  # an old copy under a rotated vault key must not block the others
            unreadable = exc
            continue
        opened += 1
        if provider == "stripe":
            ok = verify_stripe_signature(raw, headers.get("stripe-signature", ""), creds.get("webhook_secret", ""))
        else:
            ok = verify_payplus_signature(raw, headers.get("hash", ""), headers.get("user-agent", ""),
                                          creds.get("secret_key", ""))
        if ok:
            matched.add(sealed)
    if unreadable is not None and not opened:
        raise unreadable
    if not matched:
        telemetry.security_event(store["slug"], "checkout_bad_signature")
        raise CheckoutError(401, "bad_signature", "Signature check failed.")
    try:
        payload = json.loads(raw)
        event = _stripe_event(payload) if provider == "stripe" else _payplus_event(payload)
        if event is not None and provider == "stripe" and event["state"] == "PAID":
            event["address"] = fulfillment_3pl.address_from_stripe(payload)
    except (ValueError, AttributeError, TypeError) as exc:
        raise CheckoutError(400, "bad_payload", "Unreadable event.") from exc
    if event is None:
        unread = _payplus_unread_type(payload) if provider == "payplus" else ""
        return _unread(store, provider, f"type {unread}") if unread else {"received": True, "applied": False}
    if event["type"] == "payplus.refund" and event["amount_minor"] is None:
        log.warning("checkout payplus refund for store %s has no readable amount; kept as a part refund",
                    store["slug"])
        telemetry.native_order(store["slug"], provider, "unread")
    if provider == "payplus" and not event["session_id"] and event["ref"]:
        # No order id in the more_info fields: the page reference this store recorded names it.
        event["session_id"] = _session_for_page(store["id"], event["ref"])
    if provider == "payplus" and not event["session_id"]:
        # Neither the more_info fields nor the page reference name an order of this store: the
        # same answer _apply gives an unknown order (a refund is counted, a charge is ignored).
        if event["state"] in REVERSALS:
            return _unread(store, provider, f"{event['type']} names no order of this store")
        return {"received": True, "applied": False}
    if event["state"] in REVERSALS and not event["session_id"] and not event.get("payment_ref"):
        # Every Checkout Session payment has a PaymentIntent, so this cannot be matched to an order.
        return _unread(store, provider, f"{event['type']} names no payment")
    if not event["session_id"] and event.get("payment_ref"):
        event["session_id"] = _session_for_payment(store["id"], provider, event["payment_ref"])
        if not event["session_id"]:
            if event["state"] not in REVERSALS:  # a payment of the seller's own account, not one of ours
                return {"received": True, "applied": False}
            if not event["event_id"]:
                raise CheckoutError(400, "bad_payload", "The event names no order.")
            if current not in matched:  # a retired key holds nothing for orders it may not have opened
                return _unread(store, provider, f"{event['type']} for an unknown payment, signed by a retired key")
            # Ours but not paid here yet, or not ours at all: kept either way, and it changes no
            # order until a payment with this reference turns one PAID.
            held = _hold_unmatched_reversal(store, provider, event)
            if held is not None:
                return held
    if not event["event_id"] or not event["session_id"]:
        raise CheckoutError(400, "bad_payload", "The event names no order.")
    # Replaced keys confirm only the orders they were used to open.
    result = _apply(store, provider, event, only_sealed=None if current in matched else matched)
    if event["state"] == "PAID" and not result.get("applied"):
        _retry_release(store, provider, event["session_id"])  # a replay finishes a failed release
    return result


def _webhook_keys(store_id: str, provider: str) -> tuple[str, list[str]]:
    """The current sealed keys, then those still needed by unfinished orders after a change."""
    row = _row(store_id)
    current = ""
    if row is not None and row["provider"] == provider:
        current = row["encrypted_credentials"] or ""
    with _db_lock, _conn() as con:
        old = [r[0] for r in con.execute(
            "SELECT DISTINCT sealed_credentials FROM checkout_sessions WHERE store_id=? AND provider=?"
            " AND sealed_credentials IS NOT NULL AND expires_at>?",
            (store_id, provider, int(time.time()) - CONFIRM_GRACE_SECONDS)).fetchall()]
    return current, ([current] if current else []) + [k for k in old if k != current]


def _session_for_page(store_id: str, page_ref: str) -> str:
    with _db_lock, _conn() as con:
        r = con.execute("SELECT id FROM checkout_sessions WHERE store_id=? AND provider='payplus'"
                        " AND provider_session_id=?", (store_id, page_ref[:200])).fetchone()
    return r["id"] if r else ""


def _session_for_payment(store_id: str, provider: str, payment_ref: str) -> str:
    with _db_lock, _conn() as con:
        r = con.execute("SELECT checkout_session_id FROM checkout_aftercare WHERE provider=? AND payment_ref=?"
                        " AND store_id=?", (provider, payment_ref, store_id)).fetchone()
    return r[0] if r else ""


REVERSALS = ("REFUNDED", "PARTIALLY_REFUNDED", "DISPUTED")
# States in which money has arrived, so a refund or a dispute can be applied (or is a repeat).
SETTLED = ("PAID", "DISPUTED", "REFUNDED")


def _hold_reversal(con: Any, store: Any, provider: str, event: dict[str, Any], session_id: str) -> None:
    """Keep a refund or dispute for later, inside the caller's transaction. Its event id is not spent."""
    now = int(time.time())
    _expire_pending(con, now)
    if con.execute("SELECT 1 FROM checkout_webhook_events WHERE provider=? AND provider_event_id=?",
                   (provider, event["event_id"])).fetchone():
        return  # already applied once: a replay is a duplicate, as before
    amount = event.get("amount_minor")
    kept = {"state": event["state"], "event_id": str(event["event_id"])[:120], "type": str(event["type"])[:80],
            "payment_ref": str(event.get("payment_ref") or "")[:120],
            "amount_minor": amount if type(amount) is int else None,
            "currency": str(event.get("currency") or "")[:3]}
    con.execute("INSERT OR IGNORE INTO checkout_pending_reversals(provider, provider_event_id, store_id, tenant_id,"
                " payment_ref, checkout_session_id, event_json, received_at) VALUES(?,?,?,?,?,?,?,?)",
                (provider, kept["event_id"], store["id"], store["tenant_id"], kept["payment_ref"],
                 session_id[:80], json.dumps(kept), now))
    # The cap applies to those no paid order claims yet; one bound to a paid order is never evicted.
    con.execute("DELETE FROM checkout_pending_reversals WHERE rowid IN (SELECT rowid FROM checkout_pending_reversals"
                " WHERE store_id=? AND checkout_session_id='' ORDER BY received_at DESC, rowid DESC LIMIT -1 OFFSET ?)",
                (store["id"], MAX_PENDING_REVERSALS))


def _expire_pending(con: Any, now: int) -> None:
    """Drop kept reversals older than the window, except those bound to a paid order.

    A reversal bound to a PAID (or DISPUTED, REFUNDED) order stays until it is applied: while it is
    kept, ``fulfillment_3pl.submit`` does not send the order, so dropping it would let a refunded
    order ship.
    """
    stale = ("received_at<? AND (checkout_session_id='' OR checkout_session_id NOT IN"
             " (SELECT id FROM checkout_sessions WHERE state IN ('PAID','DISPUTED','REFUNDED')))")
    # Never silently: a refund or dispute that no order of ours claimed in the window may belong to
    # an order paid before payment references were kept. The seller checks it in the provider.
    for store_id, provider, n in con.execute(
            f"SELECT store_id, provider, COUNT(*) FROM checkout_pending_reversals WHERE {stale}"
            " GROUP BY store_id, provider", (now - CONFIRM_GRACE_SECONDS,)).fetchall():
        log.warning("checkout %s: %d kept refund/dispute event(s) for store %s matched no order and expired",
                    provider, n, store_id)
        telemetry.native_order(None, provider, "unread")
    con.execute(f"DELETE FROM checkout_pending_reversals WHERE {stale}", (now - CONFIRM_GRACE_SECONDS,))


def _hold_unmatched_reversal(store: Any, provider: str, event: dict[str, Any]) -> dict[str, Any] | None:
    """None when the payment was matched meanwhile (``event["session_id"]`` is then set)."""
    with immediate_tx() as con:
        r = con.execute("SELECT checkout_session_id FROM checkout_aftercare WHERE provider=? AND payment_ref=?"
                        " AND store_id=?", (provider, event["payment_ref"], store["id"])).fetchone()
        if r is not None:
            event["session_id"] = r[0]
            return None
        _hold_reversal(con, store, provider, event, "")
    return {"received": True, "applied": False, "held": True}


def _release_reversals(store: Any, provider: str, session_id: str) -> None:
    """Apply what was kept for an order that has turned PAID, oldest first.

    Only reversals bound to the order (in the payment's transaction, or kept for it by id) are
    applied, and those never expire. While one is kept, ``fulfillment_3pl.submit`` does not send the
    order, so a failure here holds the goods back until a later call succeeds: a repeated payment
    event, or the seller's retry (``settle_held``).
    """
    with _db_lock, _conn() as con:
        _expire_pending(con, int(time.time()))
        held = con.execute(
            "SELECT provider_event_id, event_json FROM checkout_pending_reversals WHERE store_id=? AND provider=?"
            " AND checkout_session_id=? ORDER BY received_at, rowid",
            (store["id"], provider, session_id)).fetchall()
    for event_id, blob in held:
        with _db_lock, _conn() as con:
            r = con.execute("SELECT * FROM checkout_sessions WHERE id=?", (session_id,)).fetchone()
        if r is None or r["state"] not in SETTLED:
            return
        try:
            _apply_reversal(store, provider, json.loads(blob) | {"session_id": session_id}, r)
        except CheckoutError as exc:  # it does not match this order after all: drop it
            log.warning("held reversal %s not applied to %s: %s", event_id, session_id, exc.code)
            with _db_lock, _conn() as con:
                con.execute("DELETE FROM checkout_pending_reversals WHERE store_id=? AND provider=?"
                            " AND provider_event_id=?", (store["id"], provider, event_id))


def _note_payment(con: Any, r: Any, provider: str, payment_ref: str, now: str) -> None:
    """Keep the provider's payment id, so a later refund or dispute finds its order."""
    con.execute("INSERT OR IGNORE INTO checkout_aftercare(checkout_session_id, store_id, tenant_id, provider,"
                " updated_at) VALUES(?,?,?,?,?)", (r["id"], r["store_id"], r["tenant_id"], provider, now))
    if payment_ref:
        con.execute("UPDATE checkout_aftercare SET payment_ref=?, updated_at=? WHERE checkout_session_id=?"
                    " AND payment_ref=''", (payment_ref[:120], now, r["id"]))


def _bind(con: Any, r: Any, event: dict[str, Any]) -> None:
    """The provider's page reference, bound on first sight inside the event's transaction.

    PayPlus can call back before ``create_session`` has stored the page reference; the order is still
    ours (``more_info`` and a verified signature name it), so the event's reference is bound here and
    the later write in ``create_session`` keeps it. Two different references stay a conflict.
    """
    if not event["ref"]:
        return
    con.execute("UPDATE checkout_sessions SET provider_session_id=? WHERE id=? AND provider_session_id IS NULL",
                (event["ref"], r["id"]))
    bound = con.execute("SELECT provider_session_id FROM checkout_sessions WHERE id=?", (r["id"],)).fetchone()[0]
    if bound != event["ref"]:
        raise CheckoutError(409, "session_mismatch", "The event does not match the order.")


def _apply_reversal(store: Any, provider: str, event: dict[str, Any], r: Any) -> dict[str, Any]:
    """A refund or a dispute of a paid order: state, shipment and stock in one transaction (``_reverse``).

    One that comes before the order is paid is kept (``_hold_reversal``) with its event id unspent,
    and ``_release_reversals`` applies it once the payment arrives.
    """
    if event["currency"] and event["currency"] != r["currency"]:
        raise CheckoutError(409, "amount_mismatch", "The event does not match the order.")
    state = event["state"]
    amount = event["amount_minor"] if type(event["amount_minor"]) is int else 0
    now = datetime.now(UTC).isoformat()
    held = fresh = False
    with immediate_tx() as con:
        current = con.execute("SELECT state FROM checkout_sessions WHERE id=?", (r["id"],)).fetchone()
        if current is None or current[0] not in SETTLED:
            # Not paid yet (a delayed method still PROCESSING, or the completion still on its way):
            # applying now would change nothing and spend the event id, so it waits for the payment.
            _hold_reversal(con, store, provider, event, r["id"])
            held = True
        else:
            fresh = con.execute(
                "INSERT OR IGNORE INTO checkout_webhook_events(provider, provider_event_id,"
                " checkout_session_id, event_type, processed_at) VALUES(?,?,?,?,?)",
                (provider, event["event_id"], r["id"], event["type"][:80], now)).rowcount == 1
            con.execute("DELETE FROM checkout_pending_reversals WHERE store_id=? AND provider=?"
                        " AND provider_event_id=?", (store["id"], provider, event["event_id"]))
        if fresh and state == "REFUNDED" and provider == "payplus":
            # PayPlus sends each refund's own amount, not a "whole refund" flag: the refunds of an
            # order add up (each event id once), and the one that reaches the total refunds it.
            before = con.execute("SELECT refunded_minor FROM checkout_aftercare WHERE checkout_session_id=?",
                                 (r["id"],)).fetchone()
            amount += int(before[0]) if before else 0
            if amount < r["total_minor"]:
                state = "PARTIALLY_REFUNDED"
        note = _reverse(con, r, provider, state, amount, now) if not held and fresh else ""
    if held:
        return {"received": True, "applied": False, "held": True}
    if not fresh:
        return {"received": True, "applied": False}
    telemetry.native_order(store["slug"], provider, state.lower())
    return {"received": True, "applied": bool(note)}


def _reverse(con: Any, r: Any, provider: str, state: str, amount: int, now: str) -> str:
    """The state, shipment and stock change of a reversal, inside its transaction. Returns the note.

    Stock comes back only while the warehouse has not got the order, at most once per order and only
    what the payment took; otherwise the order is flagged for the seller to handle as a return.
    """
    _note_payment(con, r, provider, "", now)
    note = ""
    if state == "REFUNDED":
        if con.execute("UPDATE checkout_sessions SET state='REFUNDED', sealed_credentials=NULL"
                       " WHERE id=? AND state IN ('PAID','DISPUTED')", (r["id"],)).rowcount:
            outcome = fulfillment_3pl.payment_reversed(con, r["id"], refunded=True)
            note = {"canceled": "refunded_restocked",
                    "canceled_unrecorded": "refunded_check_stock"}.get(outcome, "refunded_check_return")
    elif state == "DISPUTED":
        # A second dispute on a disputed payment (Stripe allows several) holds the order again: the
        # hold's version moves, so a retry that read the earlier one does not release this one.
        if con.execute("UPDATE checkout_sessions SET state='DISPUTED' WHERE id=? AND state IN ('PAID','DISPUTED')",
                       (r["id"],)).rowcount:
            outcome = fulfillment_3pl.payment_reversed(con, r["id"], refunded=False)
            note = "disputed_on_hold" if outcome == "on_hold" else "disputed_check_shipment"
    elif con.execute("SELECT 1 FROM checkout_sessions WHERE id=? AND state IN ('PAID','DISPUTED')",
                     (r["id"],)).fetchone():
        note = "partially_refunded_check_return"  # nothing is restocked for a part refund
    if note:
        con.execute("UPDATE checkout_aftercare SET note=?, refunded_minor=MAX(refunded_minor, ?), updated_at=?"
                    " WHERE checkout_session_id=?", (note, amount if state != "DISPUTED" else 0, now, r["id"]))
    return note


def _apply(store: Any, provider: str, event: dict[str, Any], only_sealed: set[str] | None = None) -> dict[str, Any]:
    with _db_lock, _conn() as con:
        r = con.execute("SELECT * FROM checkout_sessions WHERE id=? AND store_id=? AND provider=?",
                        (event["session_id"], store["id"], provider)).fetchone()
    if r is None:  # an event of the seller's own provider account that is not one of ours
        if event["state"] in REVERSALS:  # a refund we cannot place must not pass unseen
            return _unread(store, provider, f"{event['type']} names no order of this store")
        return {"received": True, "applied": False}
    # A key kept only for unfinished orders confirms just the orders opened with it. A closed order
    # (its sealed copy gone) is reached only by the current key: the provider signs new events with
    # it, and a retired secret must not reverse an order it never opened.
    if only_sealed is not None and r["sealed_credentials"] not in only_sealed:
        if event["state"] in REVERSALS:
            return _unread(store, provider, f"{event['type']} signed by a retired key for an order it did not open")
        return {"received": True, "applied": False}
    if event["state"] in REVERSALS:
        # A PayPlus refund is checked against the page reference only when it carries one: a refund
        # made from the dashboard (or by transaction uid) may send none and is then placed by its
        # order id within this store. A reference naming another page is not applied (owner, S6a2).
        if (provider == "payplus" and event["ref"] and r["provider_session_id"]
                and event["ref"] != r["provider_session_id"]):
            return _unread(store, provider, f"{event['type']} names another payment page")
        return _apply_reversal(store, provider, event, r)
    if provider == "payplus" and not event["ref"]:
        raise CheckoutError(409, "session_mismatch", "The event does not match the order.")
    if event["ref"] and r["provider_session_id"] and event["ref"] != r["provider_session_id"]:
        raise CheckoutError(409, "session_mismatch", "The event does not match the order.")
    if event["state"] == "PAID" and (
            type(event["amount_minor"]) is not int or event["amount_minor"] != r["total_minor"]
            or event["currency"] != r["currency"]):
        telemetry.security_event(store["slug"], "checkout_amount_mismatch")
        log.warning("checkout amount or currency mismatch for %s", r["id"])
        raise CheckoutError(409, "amount_mismatch", "The paid amount does not match the order.")

    now = datetime.now(UTC).isoformat()
    oversold = False
    with immediate_tx() as con:  # one transaction: the event, the state and the stock
        _bind(con, r, event)
        if con.execute(
            "INSERT OR IGNORE INTO checkout_webhook_events(provider, provider_event_id,"
            " checkout_session_id, event_type, processed_at) VALUES(?,?,?,?,?)",
                (provider, event["event_id"], r["id"], event["type"][:80], now)).rowcount != 1:
            return {"received": True, "applied": False}
        if event.get("payment_ref"):
            _note_payment(con, r, provider, event["payment_ref"], now)
            # A refund or dispute that came first names only the payment: tie it to this order now,
            # in the payment's transaction, so the shipment is held until it is applied.
            con.execute("UPDATE checkout_pending_reversals SET checkout_session_id=? WHERE store_id=?"
                        " AND provider=? AND checkout_session_id='' AND payment_ref=? AND received_at>=?",
                        (r["id"], r["store_id"], provider, event["payment_ref"][:120],
                         int(time.time()) - CONFIRM_GRACE_SECONDS))
        if event["state"] == "PROCESSING":
            con.execute("UPDATE checkout_sessions SET state='PROCESSING' WHERE id=? AND state='OPEN'", (r["id"],))
            return {"received": True, "applied": True}
        if event["state"] != "PAID":
            con.execute("UPDATE checkout_sessions SET state=?, sealed_credentials=NULL"
                        " WHERE id=? AND state IN ('OPEN','PROCESSING')", (event["state"], r["id"]))
            return {"received": True, "applied": True}
        # A late confirmation may still turn an expired or failed page into a sale; a refund or a
        # dispute is never turned back into an unremarked payment.
        if con.execute("UPDATE checkout_sessions SET state='PAID', paid_at=?, sealed_credentials=NULL"
                       " WHERE id=? AND state IN ('OPEN','PROCESSING','EXPIRED','FAILED')",
                       (now, r["id"])).rowcount != 1:
            return {"received": True, "applied": False}
        lines = json.loads(r["line_items_json"])
        for line_no, line in enumerate(lines):
            have = con.execute(
                "SELECT COALESCE(json_extract(data_json,'$.stock'),0),"
                " COALESCE(json_extract(data_json,'$.reserved'),0) FROM m2m_products WHERE id=?",
                (line["product_id"],)).fetchone()
            if have is None or have[0] - have[1] < line["qty"]:
                oversold = True  # the money has moved: record it and tell the seller
            con.execute(
                "UPDATE m2m_products SET data_json=json_set(data_json,'$.stock',"
                " MAX(MIN(COALESCE(json_extract(data_json,'$.stock'),0),"
                "         COALESCE(json_extract(data_json,'$.reserved'),0)),"
                "     COALESCE(json_extract(data_json,'$.stock'),0) - ?)) WHERE id=?",
                (line["qty"], line["product_id"]))
            # What this line really took (less than ordered when stock was short): a refund or a
            # cancel gives back exactly this, never units the payment did not take.
            after = con.execute("SELECT COALESCE(json_extract(data_json,'$.stock'),0) FROM m2m_products"
                                " WHERE id=?", (line["product_id"],)).fetchone()
            taken = max(0, int(have[0]) - int(after[0])) if have is not None and after is not None else 0
            con.execute("INSERT OR IGNORE INTO checkout_stock_debits(checkout_session_id, line_no, store_id,"
                        " tenant_id, product_id, qty) VALUES(?,?,?,?,?,?)",
                        (r["id"], line_no, r["store_id"], r["tenant_id"], line["product_id"], taken))
        if oversold:
            con.execute("UPDATE checkout_sessions SET oversold=1 WHERE id=?", (r["id"],))
        # Task 20: a fulfillment fault must not roll back a payment that already happened.
        shipment_id = None
        con.execute("SAVEPOINT fulfillment")
        try:
            shipment_id = fulfillment_3pl.create_shipment(
                con, store_id=r["store_id"], tenant_id=r["tenant_id"], session_id=r["id"],
                items=lines, address=event.get("address") or {})
            con.execute("RELEASE fulfillment")
        except Exception as exc:
            con.execute("ROLLBACK TO fulfillment")
            con.execute("RELEASE fulfillment")
            record_failopen("m2m_3pl_create_shipment", Reason.BACKEND_ERROR, exc)
            try:
                shipment_id = fulfillment_3pl.record_unrouted(
                    con, store_id=r["store_id"], tenant_id=r["tenant_id"], session_id=r["id"], items=lines)
            except Exception as again:
                record_failopen("m2m_3pl_record_unrouted", Reason.BACKEND_ERROR, again)

    # A refund or a dispute that came before this payment is applied now, before the shipment is sent.
    # The payment itself is already recorded: a fault here must not turn its webhook into an error,
    # and the shipment is not sent (submit refuses while a reversal is kept); a replay retries.
    released = _try_release(store, provider, r["id"])
    telemetry.native_order(store["slug"], provider, "paid")
    facts = {"Order": "Paid Native Order", "SKUs": str(len(lines)),
             "Total": f"{_decimal(r['total_minor'], r['currency']):.{MINOR_DIGITS[r['currency']]}f} "
                      f"{r['currency']}"}
    if oversold:
        facts["Stock"] = "Short - check before shipping"
    slack_connect.notify(r["tenant_id"], r["store_id"], "paid_order", facts, once_key=f"paid:{r['id']}")
    if shipment_id and released:
        fulfillment_3pl.dispatch_later(shipment_id)
    return {"received": True, "applied": True}


def _try_release(store: Any, provider: str, session_id: str) -> bool:
    try:
        _release_reversals(store, provider, session_id)
        return True
    except Exception as exc:
        record_failopen("m2m_checkout_release_reversals", Reason.BACKEND_ERROR, exc)
        return False


def _retry_release(store: Any, provider: str, session_id: str) -> None:
    """A repeated payment event for an order already paid: finish a release that failed, then send.

    The order is sent only once nothing is kept for it, and only if it was never sent before
    (no warehouse order id, no uncertain create): a plain duplicate of a delivered event sends nothing.
    """
    bound = _bound_reversals(session_id)
    if bound and not _try_release(store, provider, session_id):
        return
    if bound and _bound_reversals(session_id):
        return
    if bound:
        _dispatch_if_never_sent(store["id"], session_id)


def _dispatch_if_never_sent(store_id: str, session_id: str) -> bool:
    """Send the order's shipment that a kept reversal held back, if it was never sent at all."""
    with _db_lock, _conn() as con:
        ship = con.execute("SELECT id FROM fulfillment_shipments WHERE checkout_session_id=? AND store_id=?"
                           " AND state='QUEUED' AND external_order_id='' AND create_uncertain=0",
                           (session_id, store_id)).fetchone()
    if ship:
        fulfillment_3pl.dispatch_later(ship[0])
    return bool(ship)


RECONCILE_BATCH = 100


def reconcile_held(limit: int = RECONCILE_BATCH) -> dict[str, int]:
    """The scheduled pass (``warden/workers/checkout_reversal_recon.py``) over paid orders whose
    early refund or dispute is still kept because applying it failed: apply it, then send the order
    if nothing is kept any more. A failure leaves the order held for the next pass, never sent."""
    now = int(time.time())
    with _db_lock, _conn() as con:
        # The least recently tried first, and each one marked as tried before it runs: an order whose
        # release keeps failing moves to the back, so it never keeps later orders from a turn.
        sessions = [r[0] for r in con.execute(
            "SELECT p.checkout_session_id FROM checkout_pending_reversals p"
            " JOIN checkout_sessions s ON s.id=p.checkout_session_id"
            " WHERE s.state IN ('PAID','DISPUTED','REFUNDED') GROUP BY p.checkout_session_id"
            " ORDER BY MAX(p.attempted_at), MIN(p.received_at) LIMIT ?", (max(1, int(limit)),)).fetchall()]
        con.executemany("UPDATE checkout_pending_reversals SET attempted_at=? WHERE checkout_session_id=?",
                        [(now, x) for x in sessions])
    counts = {"held": len(sessions), "settled": 0, "sent": 0}
    for session_id in sessions:
        if settle_held(session_id):
            counts["settled"] += 1
            with _db_lock, _conn() as con:
                store_id = con.execute("SELECT store_id FROM checkout_sessions WHERE id=?",
                                       (session_id,)).fetchone()[0]
            counts["sent"] += int(_dispatch_if_never_sent(store_id, session_id))
    return counts


def _bound_reversals(session_id: str) -> int:
    with _db_lock, _conn() as con:
        return int(con.execute("SELECT COUNT(*) FROM checkout_pending_reversals WHERE checkout_session_id=?",
                               (session_id,)).fetchone()[0])


def settle_held(session_id: str) -> bool:
    """Apply what is kept for an order before it is sent again. True when nothing is kept any more."""
    if not _bound_reversals(session_id):
        return True
    with _db_lock, _conn() as con:
        r = con.execute("SELECT store_id, provider FROM checkout_sessions WHERE id=?", (session_id,)).fetchone()
        store = con.execute("SELECT id, slug, tenant_id FROM m2m_stores WHERE id=?",
                            (r["store_id"],)).fetchone() if r else None
    if store is None:
        return False
    _try_release(store, r["provider"], session_id)
    return not _bound_reversals(session_id)


# ── Export and closure ────────────────────────────────────────────────────────

def export_store(store_id: str, tenant_id: str) -> dict[str, Any]:
    with _db_lock, _conn() as con:
        cfg = con.execute("SELECT checkout_mode, provider, sandbox_mode, payplus_auto_invoice, updated_at"
                          " FROM store_payment_configs WHERE store_id=? AND tenant_id=?",
                          (store_id, tenant_id)).fetchone()
        rows = con.execute("SELECT * FROM checkout_sessions WHERE store_id=? AND tenant_id=?"
                           " ORDER BY created_at", (store_id, tenant_id)).fetchall()
        after = con.execute("SELECT checkout_session_id, provider, payment_ref, refunded_minor, note, updated_at"
                            " FROM checkout_aftercare WHERE store_id=? AND tenant_id=?",
                            (store_id, tenant_id)).fetchall()
    return {"payment_config": dict(cfg) if cfg else None,
            "checkout_sessions": [_session_view(r) for r in rows],
            "checkout_aftercare": [dict(r) for r in after]}


PURGE_SQL = {
    # events first: they are found through the sessions
    "checkout_webhook_events": "DELETE FROM checkout_webhook_events WHERE checkout_session_id IN"
                               " (SELECT id FROM checkout_sessions WHERE tenant_id=?)",
    "checkout_pending_reversals": "DELETE FROM checkout_pending_reversals WHERE tenant_id=?",
    "checkout_stock_debits": "DELETE FROM checkout_stock_debits WHERE tenant_id=?",
    "checkout_aftercare": "DELETE FROM checkout_aftercare WHERE tenant_id=?",
    "checkout_sessions": "DELETE FROM checkout_sessions WHERE tenant_id=?",
    "store_payment_configs": "DELETE FROM store_payment_configs WHERE tenant_id=?",
}
