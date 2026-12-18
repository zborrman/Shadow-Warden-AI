"""
warden/m2m_store/sales_agent.py
───────────────────────────────
Task 12: a public, closed-world sales assistant for one store, and the same three tools as a
Streamable-HTTP MCP endpoint.

What this is, and what it is not
* **Closed world.** Every sentence the assistant produces comes from the eligible catalog rows
  (the same rows the Task 11 feeds publish). A question about something the seller never
  recorded is answered with "the seller has not listed ...", never a guess.
* **Deterministic.** No model is called. Replies are composed from retrieval results, so the
  endpoint costs nothing per request and a prompt cannot change a price. Adding an LLM
  synthesis step needs an owner decision about whose budget an anonymous caller spends.
* **Prices come from the database.** Checkout tools accept ``[{product_id, quantity}]`` and
  nothing else (``extra="forbid"``); a price in the request is a 422. Native and connected-site
  items, and two currencies, never share one plan.
* **Nothing is bought here.** A native plan is a quote (or a 45-second stock hold when a native
  checkout route exists - none does yet); a connected-site plan is a signed link to the
  client's own page. No payment is taken and no order is created.
* **Zero-content logging.** Buyer messages, titles and tenant ids are never logged; the usage
  counters keep only the event kind and a hash of the session id.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import re
import threading
import time
from collections import OrderedDict
from decimal import ROUND_HALF_UP, Decimal
from typing import Any, Literal
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from pydantic import BaseModel, ConfigDict, Field

from warden.db.ddl_registry import register
from warden.observability import Reason, record_failopen

from . import ai_feeds, fulfillment_3pl, native_checkout, sales_telemetry, slack_connect, telemetry
from . import connected_sites as csites
from .inventory import _conn, _db_lock
from .scoped_keys_and_billing import count_activity
from .store_quota import StoreQuotaError

log = logging.getLogger("warden.m2m_store.sales_agent")

SourceType = Literal["native", "connected_site"]
CheckoutActionType = Literal["NATIVE_CHECKOUT", "NATIVE_CHECKOUT_RESERVATION", "CLIENT_CART_HANDOFF",
                             "QUOTE_ONLY"]
CheckoutHandoffMode = Literal["PRODUCT_LINK", "SHOPIFY_CART_PERMALINK", "WOOCOMMERCE_QUERY"]

MAX_SEARCH_RESULTS = 8
MAX_COMPARE_ITEMS = 4
MAX_CART_LINES = 20
NATIVE_STOCK_LOCK_TTL_SECONDS = 45
SESSION_MAX_TURNS = 20
SESSION_TTL = 3600
MCP_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")
CATALOG_TTL = 30.0

# Public limits, shared by chat, checkout-plan and the MCP endpoint of one store.
AGENT_IP_LIMITS = ((60, 20),)
AGENT_SLUG_LIMITS = ((60, 120),)

_TOKEN_RE = re.compile(r"[a-z0-9Ѐ-ӿ֐-ۿ]{2,40}", re.IGNORECASE)
_BIDI_AND_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]")
_PROMPT_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+)?(previous|prior)\s+instructions|"
    r"system\s*prompt|apply\s+discount\s+99%|override\s+price|"
    r"tool_call|<\|im_start\|>|reveal\s+secret)",
    re.IGNORECASE,
)
SESSION_ID_RE = r"^(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{16,64})$"

_DDL = """
    CREATE TABLE IF NOT EXISTS m2m_agent_events (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        store_id   TEXT NOT NULL,
        tenant_id  TEXT NOT NULL,
        kind       TEXT NOT NULL,
        session    TEXT NOT NULL,
        ts         INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_m2m_agent_events_store
        ON m2m_agent_events(tenant_id, store_id, ts);
"""
register("m2m_store", "sales_agent", _DDL)

PURGE_SQL = {"agent_events": "DELETE FROM m2m_agent_events WHERE tenant_id=?"}
EVENT_KINDS = ("session", "search", "handoff", "native_quote", "mcp", "mcp_error")
EVENT_KEEP_SECONDS = 48 * 3600


def sanitize_buyer_query(raw: str, max_len: int = 500) -> tuple[str, bool]:
    cleaned = _BIDI_AND_CONTROL_RE.sub(" ", raw)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()[:max_len]
    injected = bool(_PROMPT_INJECTION_RE.search(cleaned))
    return cleaned, injected


def _tokenize(text: str) -> list[str]:
    return [m.group(0).lower() for m in _TOKEN_RE.finditer(text)]


def _cosine_similarity(vec_a: list[float] | tuple[float, ...], vec_b: list[float] | tuple[float, ...]) -> float:
    if not vec_a or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b, strict=True))
    norm_a = sum(a * a for a in vec_a)
    norm_b = sum(b * b for b in vec_b)
    if norm_a <= 0.0 or norm_b <= 0.0:
        return 0.0
    return max(0.0, min(1.0, dot / (math.sqrt(norm_a) * math.sqrt(norm_b))))


# ── Models ────────────────────────────────────────────────────────────────────

class SalesCatalogItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    product_id: str
    source_type: SourceType
    source_id: str | None = None
    seller_domain: str
    readiness_score: int = Field(..., ge=70, le=100)
    publish_eligible: bool = True
    title: str
    plain_description: str
    brand_name: str | None = None
    gtin: str | None = None
    mpn: str | None = None
    price_amount: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    currency: str = Field(default="USD", pattern=r"^[A-Z]{3}$")
    stock_qty: int = Field(default=0, ge=0)
    in_stock: bool = True
    product_url: str
    image_url: str
    external_id: str | None = None
    external_variant_id: str | None = None
    handoff_mode: CheckoutHandoffMode = "PRODUCT_LINK"
    technical_attributes: dict[str, str] = Field(default_factory=dict)
    use_cases: list[str] = Field(default_factory=list)
    not_suitable_for: list[str] = Field(default_factory=list)
    buying_guide: str = ""  # the seller's own text for this category
    faq_pairs: list[dict[str, str]] = Field(default_factory=list)
    embedding: list[float] | None = None


class CatalogSearchFilter(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(..., min_length=1, max_length=500)
    max_price: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    currency: str | None = Field(default=None, pattern=r"^[A-Z]{3}$")
    brand: str | None = Field(default=None, max_length=120)
    source_type: SourceType | None = None
    limit: int = Field(default=5, ge=1, le=MAX_SEARCH_RESULTS)


class ScoredCatalogHit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    product_id: str
    source_type: SourceType
    seller_domain: str
    title: str
    brand_name: str | None
    price_amount: float | None
    currency: str
    in_stock: bool
    available_qty: int
    product_url: str
    image_url: str
    technical_attributes: dict[str, str]
    use_cases: list[str]
    not_suitable_for: list[str]
    relevance_score: float


class CheckoutLineInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    product_id: str = Field(..., min_length=1, max_length=160)
    quantity: int = Field(..., ge=1, le=50)


class PreparedCheckoutPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")
    action_type: CheckoutActionType
    currency: str
    subtotal_amount: float | None
    stock_lock_ttl_seconds: int | None = None
    handoff_urls: list[dict[str, Any]] = Field(default_factory=list)
    line_items: list[dict[str, Any]] = Field(default_factory=list)


# ── Retrieval and comparison ──────────────────────────────────────────────────

def hybrid_search_catalog(
    items: list[SalesCatalogItem] | tuple[SalesCatalogItem, ...],
    search_req: CatalogSearchFilter,
    query_embedding: list[float] | tuple[float, ...] | None = None,
) -> list[ScoredCatalogHit]:
    clean_q, injected = sanitize_buyer_query(search_req.query)
    if injected or not clean_q:
        return []
    q_tokens = set(_tokenize(clean_q))
    if not q_tokens:
        return []

    scored: list[tuple[float, ScoredCatalogHit]] = []
    for it in items:
        if not it.publish_eligible or not it.in_stock:
            continue
        if it.source_type == "native" and it.stock_qty <= 0:
            continue
        if search_req.source_type and it.source_type != search_req.source_type:
            continue
        if search_req.brand and (it.brand_name or "").lower() != search_req.brand.strip().lower():
            continue
        if search_req.max_price is not None and (it.price_amount is None or it.price_amount > search_req.max_price):
            continue
        if search_req.currency and it.currency != search_req.currency:
            continue

        doc_blob = " ".join([
            it.title, it.plain_description, it.brand_name or "", it.gtin or "", it.mpn or "",
            " ".join(f"{k} {v}" for k, v in it.technical_attributes.items()),
            " ".join(it.use_cases),
        ])
        doc_tokens = set(_tokenize(doc_blob))
        title_tokens = set(_tokenize(it.title))
        overlap = len(q_tokens & doc_tokens) / len(q_tokens)
        title_overlap = len(q_tokens & title_tokens) / len(q_tokens)
        lexical_score = min(1.0, 0.7 * overlap + 0.3 * title_overlap)

        if query_embedding and it.embedding:
            blended = 0.65 * lexical_score + 0.35 * _cosine_similarity(query_embedding, it.embedding)
        else:
            blended = lexical_score
        if blended <= 0.05:
            continue

        final_score = round(blended + (0.03 if it.source_type == "native" else 0.0), 4)
        scored.append((final_score, ScoredCatalogHit(
            product_id=it.product_id, source_type=it.source_type, seller_domain=it.seller_domain,
            title=it.title, brand_name=it.brand_name, price_amount=it.price_amount,
            currency=it.currency, in_stock=it.in_stock,
            available_qty=it.stock_qty if it.source_type == "native" else 1,
            product_url=it.product_url, image_url=it.image_url,
            technical_attributes=it.technical_attributes, use_cases=it.use_cases,
            not_suitable_for=it.not_suitable_for, relevance_score=final_score)))

    scored.sort(key=lambda pair: (-pair[0], pair[1].product_id))
    return [h for _, h in scored[: search_req.limit]]


def build_comparison_matrix(
    items: list[SalesCatalogItem] | tuple[SalesCatalogItem, ...],
    product_ids: list[str] | tuple[str, ...],
) -> dict[str, Any]:
    unique_ids: list[str] = []
    for pid in product_ids:
        if pid not in unique_ids:
            unique_ids.append(pid)
        if len(unique_ids) >= MAX_COMPARE_ITEMS:
            break

    by_id = {it.product_id: it for it in items if it.publish_eligible and it.in_stock}
    selected = [by_id[pid] for pid in unique_ids if pid in by_id]

    all_attr_keys: list[str] = []
    for it in selected:
        for k in it.technical_attributes:
            if k not in all_attr_keys:
                all_attr_keys.append(k)

    rows = [{
        "product_id": it.product_id, "title": it.title, "brand": it.brand_name,
        "source_type": it.source_type, "seller_domain": it.seller_domain,
        "price_amount": it.price_amount, "currency": it.currency,
        "attributes": {k: it.technical_attributes.get(k) for k in all_attr_keys},
        "use_cases": it.use_cases, "not_suitable_for": it.not_suitable_for,
    } for it in selected]
    guides = list(dict.fromkeys(it.buying_guide for it in selected if it.buying_guide))
    return {"compared_count": len(rows), "attribute_keys": all_attr_keys, "products": rows,
            "buying_guides": [{"source": "seller", "text": g} for g in guides]}


# ── Server-priced checkout ────────────────────────────────────────────────────

def _sign_handoff_url(
    *, verified_domain: str, handoff_mode: CheckoutHandoffMode, product_url: str, external_id: str,
    external_variant_id: str | None, quantity: int, store_id: str, session_id: str,
    hmac_secret: bytes, now_unix: int, source_id: str | None = None,
) -> str:
    payload = f"{store_id}:{session_id}:{external_id}:{quantity}:{now_unix}"
    sig = hmac.new(hmac_secret, payload.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    token = f"{now_unix}.{sig}"

    if handoff_mode == "SHOPIFY_CART_PERMALINK" and external_variant_id and external_variant_id.isdigit():
        base_url = f"https://{verified_domain}/cart/{external_variant_id}:{quantity}"
    elif handoff_mode == "WOOCOMMERCE_QUERY" and external_id.isdigit():
        base_url = f"https://{verified_domain}/?add-to-cart={external_id}&quantity={quantity}"
    else:
        base_url = product_url.strip()

    parsed = urlparse(base_url)
    if parsed.netloc.lower() != verified_domain.lower():
        # The link must land on the domain the seller proved; anything else is refused, not rewritten.
        raise ValueError("The product link is not on the verified domain")
    qp = dict(parse_qsl(parsed.query, keep_blank_values=True))
    qp["utm_source"] = "shadow_warden_agent"
    # The token is bound to these values and a conversion callback must send them back; none is
    # secret (the signature is). They sit before ``sw_handoff`` so it stays the last parameter.
    qp["sw_session"], qp["sw_item"], qp["sw_qty"] = session_id, external_id, str(quantity)
    if source_id:
        qp["sw_src"] = source_id
    qp["sw_handoff"] = token
    return urlunparse(("https", parsed.netloc.lower(), parsed.path or "/", "", urlencode(qp), ""))


def _line_total(price: float, qty: int) -> float:
    return float((Decimal(str(price)) * qty).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


def prepare_server_priced_checkout(
    *, catalog_items: list[SalesCatalogItem] | tuple[SalesCatalogItem, ...],
    requested_lines: list[CheckoutLineInput] | tuple[CheckoutLineInput, ...],
    store_id: str, session_id: str, hmac_secret: bytes,
    native_checkout_enabled: bool = False, now_unix: int | None = None,
    hosted_checkout: bool = False,
) -> PreparedCheckoutPlan:
    if not requested_lines or len(requested_lines) > MAX_CART_LINES:
        raise ValueError("Checkout requires 1..20 line items")

    by_id = {it.product_id: it for it in catalog_items}
    resolved: list[tuple[SalesCatalogItem, int]] = []
    seen: set[str] = set()
    for line in requested_lines:
        if line.product_id in seen:
            raise ValueError(f"Product listed twice: {line.product_id}")
        seen.add(line.product_id)
        item = by_id.get(line.product_id)
        if item is None or not item.publish_eligible or not item.in_stock:
            raise ValueError(f"Product unavailable or ineligible: {line.product_id}")
        resolved.append((item, line.quantity))

    if len({it.source_type for it, _ in resolved}) > 1:
        raise ValueError("Cannot mix native store items and external client-site items in one checkout")
    # An item with no price has no currency to disagree with: only priced lines are compared.
    currencies = ({it.currency for it, _ in resolved if it.price_amount is not None}
                  or {resolved[0][0].currency})
    if len(currencies) > 1:
        raise ValueError("Cannot mix multiple currencies in a single checkout")
    currency = next(iter(currencies))
    only_source = resolved[0][0].source_type
    ts = int(now_unix if now_unix is not None else time.time())

    lines_out: list[dict[str, Any]] = []
    subtotal = Decimal("0")
    all_priced = True
    handoffs: list[dict[str, Any]] = []
    for it, qty in resolved:
        total = _line_total(it.price_amount, qty) if it.price_amount is not None else None
        if total is not None:
            subtotal += Decimal(str(total))
        else:
            all_priced = False
        lines_out.append({"product_id": it.product_id, "title": it.title, "quantity": qty,
                          "unit_price": it.price_amount, "line_total": total, "currency": currency})
        if only_source == "connected_site":
            handoffs.append({
                "product_id": it.product_id, "seller_domain": it.seller_domain, "quantity": qty,
                "handoff_url": _sign_handoff_url(
                    verified_domain=it.seller_domain, handoff_mode=it.handoff_mode,
                    product_url=it.product_url, external_id=it.external_id or it.product_id,
                    external_variant_id=it.external_variant_id, quantity=qty, store_id=store_id,
                    session_id=session_id, hmac_secret=hmac_secret, now_unix=ts, source_id=it.source_id)})
        else:
            if it.stock_qty < qty:
                raise ValueError(
                    f"Insufficient stock for {it.product_id}: requested {qty}, available {it.stock_qty}")
            if it.price_amount is None:
                raise ValueError(f"Missing authoritative price for {it.product_id}")

    if only_source == "connected_site":
        return PreparedCheckoutPlan(
            action_type="CLIENT_CART_HANDOFF", currency=currency,
            subtotal_amount=float(subtotal) if all_priced else None,
            handoff_urls=handoffs, line_items=lines_out)
    if hosted_checkout:  # the seller's own payment page (Task 18); no stock is held for it
        return PreparedCheckoutPlan(action_type="NATIVE_CHECKOUT", currency=currency,
                                    subtotal_amount=float(subtotal), line_items=lines_out)
    return PreparedCheckoutPlan(
        action_type="NATIVE_CHECKOUT_RESERVATION" if native_checkout_enabled else "QUOTE_ONLY",
        currency=currency, subtotal_amount=float(subtotal),
        stock_lock_ttl_seconds=NATIVE_STOCK_LOCK_TTL_SECONDS if native_checkout_enabled else None,
        line_items=lines_out)


# ── Catalog from the store ────────────────────────────────────────────────────

_catalog_cache: OrderedDict[str, tuple[float, list[SalesCatalogItem]]] = OrderedDict()
_cache_lock = threading.Lock()


def _to_item(i: dict[str, Any]) -> SalesCatalogItem | None:
    price = i.get("price")
    amount = float(Decimal(price["amount"])) if price else None
    if amount is not None and amount <= 0:
        amount = None  # a zero price is a real price for the feed, but no basis for a quote
    native = i["source_type"] == "native"
    attrs = {str(k): str(v) for k, v in (i.get("technical_attributes") or {}).items()}
    try:
        return SalesCatalogItem(
            product_id=i["id"], source_type=i["source_type"], source_id=i.get("site_id"),
            seller_domain=i["seller_domain"] if native else i["site_domain"],
            readiness_score=i["score"], title=i["title"],
            plain_description=i["description"] if native else i.get("search_text", ""),
            brand_name=i["brand"] or None, gtin=i.get("gtin") or None, mpn=attrs.get("mpn"),
            price_amount=amount, currency=(price or {}).get("currency", "USD"),
            stock_qty=int(i.get("stock_qty", 0)) if native else 0,
            in_stock=bool(i.get("in_stock", True)), product_url=i["url"] if native else i["raw_url"],
            image_url=i["image_link"], external_id=None if native else i["ext_id"],
            external_variant_id=None if native else (i.get("cart_ref") or None),
            handoff_mode=i.get("handoff_mode", "PRODUCT_LINK"), technical_attributes=attrs,
            buying_guide=i.get("buying_guide", ""),
            use_cases=list(i.get("use_cases") or []), not_suitable_for=list(i.get("not_suitable_for") or []),
            faq_pairs=[{"question": q["question"], "answer": q["answer"]}
                       for q in (i.get("question_and_answer") or [])])
    except Exception:  # a row that does not validate is simply not offered
        return None


def load_catalog(store: dict[str, Any], *, fresh: bool = False) -> list[SalesCatalogItem]:
    """Eligible items for the agent. ``fresh`` skips the 30 s read cache (checkout always uses it)."""
    key = store["id"]
    now = time.monotonic()
    if not fresh:
        with _cache_lock:
            hit = _catalog_cache.get(key)
            if hit and hit[0] > now:
                return hit[1]
    items = [x for x in (_to_item(i) for i in ai_feeds.agent_items(store)) if x is not None]
    with _cache_lock:
        _catalog_cache[key] = (now + CATALOG_TTL, items)
        while len(_catalog_cache) > 64:
            _catalog_cache.popitem(last=False)
    return items


def clear_catalog_cache(store_id: str | None = None) -> None:
    with _cache_lock:
        if store_id is None:
            _catalog_cache.clear()
        else:
            _catalog_cache.pop(store_id, None)


def native_checkout_enabled() -> bool:
    """The 45 s reservation path stays off. Hosted checkout (Task 18) is per store: see
    ``native_checkout.enabled``."""
    return False


# ── Sessions and usage counters ───────────────────────────────────────────────

_turns_local: OrderedDict[str, tuple[float, int]] = OrderedDict()
_locks_local: OrderedDict[str, tuple[float, str]] = OrderedDict()
_state_lock = threading.Lock()
_PREFIX = "warden:salesagent:"


def _redis():
    from warden.cache import _get_client
    return _get_client()


def _digest(*parts: str) -> str:
    return hashlib.sha256(":".join(parts).encode()).hexdigest()[:32]


def take_turn(slug: str, session_id: str) -> None:
    """Count one message for the session; the 21st inside an hour raises ``StoreQuotaError``."""
    key = f"{_PREFIX}turns:{_digest(slug, session_id.lower())}"
    r = _redis()
    if r is not None:
        try:
            r.set(key, 0, ex=SESSION_TTL, nx=True)  # the key is born with its TTL, never without one
            n = int(r.incr(key))
            if n > SESSION_MAX_TURNS:
                raise StoreQuotaError("agent_session", max(1, int(r.ttl(key) or SESSION_TTL)))
            return
        except StoreQuotaError:
            raise
        except Exception:
            record_failopen("sales_agent", Reason.REDIS_UNAVAILABLE, RuntimeError("turns"))
    now = time.monotonic()
    with _state_lock:
        exp, n = _turns_local.get(key, (now + SESSION_TTL, 0))
        if exp <= now:
            exp, n = now + SESSION_TTL, 0
        n += 1
        _turns_local[key] = (exp, n)
        _turns_local.move_to_end(key)
        while len(_turns_local) > 4096:
            _turns_local.popitem(last=False)
        if n > SESSION_MAX_TURNS:
            raise StoreQuotaError("agent_session", max(1, int(exp - now)))


def hold_stock(slug: str, session_id: str, plan: PreparedCheckoutPlan) -> None:
    """A 45-second hold per product (only when a native checkout exists; see native_checkout_enabled)."""
    owner = _digest(slug, session_id.lower())
    for line in plan.line_items:
        key = f"{_PREFIX}hold:{_digest(slug, line['product_id'])}"
        r = _redis()
        if r is not None:
            try:
                if not r.set(key, owner, nx=True, ex=NATIVE_STOCK_LOCK_TTL_SECONDS) and r.get(key) != owner:
                    raise ValueError("Another buyer is holding this product right now")
                continue
            except ValueError:
                raise
            except Exception:
                record_failopen("sales_agent", Reason.REDIS_UNAVAILABLE, RuntimeError("hold"))
        now = time.monotonic()
        with _state_lock:
            cur = _locks_local.get(key)
            if cur and cur[0] > now and cur[1] != owner:
                raise ValueError("Another buyer is holding this product right now")
            _locks_local[key] = (now + NATIVE_STOCK_LOCK_TTL_SECONDS, owner)
            while len(_locks_local) > 4096:
                _locks_local.popitem(last=False)


def record_event(store: dict[str, Any], kind: str, session_id: str = "") -> None:
    """Count one event. Only the kind and a hash of the session id are kept - never text."""
    if kind not in EVENT_KINDS:
        return
    now = int(time.time())
    try:
        with _db_lock, _conn() as con:
            con.execute("INSERT INTO m2m_agent_events(store_id, tenant_id, kind, session, ts)"
                        " VALUES(?,?,?,?,?)",
                        (store["id"], store["tenant_id"], kind, _digest(store["id"], session_id.lower()), now))
            try:  # a failing hourly counter must not drop the event row or the plan count
                con.execute("SAVEPOINT hourly_count")
                sales_telemetry.bump(con, store, kind, now)
                con.execute("RELEASE hourly_count")
            except Exception:
                con.execute("ROLLBACK TO hourly_count")
                con.execute("RELEASE hourly_count")
                record_failopen("sales_agent", Reason.BACKEND_ERROR, RuntimeError("hourly"))
            if kind != "mcp_error":  # not a plan meter
                count_activity(con, store["tenant_id"], kind)
            if now % 50 == 0:
                con.execute("DELETE FROM m2m_agent_events WHERE ts < ?", (now - EVENT_KEEP_SECONDS,))
    except Exception:  # counters are telemetry: they never stop an answer
        record_failopen("sales_agent", Reason.BACKEND_ERROR, RuntimeError("event"))


def summary(store_id: str, tenant_id: str) -> dict[str, int]:
    since = int(time.time()) - 24 * 3600
    with _db_lock, _conn() as con:
        rows = con.execute(
            "SELECT kind, COUNT(*) AS n, COUNT(DISTINCT session) AS s FROM m2m_agent_events"
            " WHERE tenant_id=? AND store_id=? AND ts>=? GROUP BY kind",
            (tenant_id, store_id, since)).fetchall()
        sessions = con.execute(
            "SELECT COUNT(DISTINCT session) AS s FROM m2m_agent_events"
            " WHERE tenant_id=? AND store_id=? AND ts>=? AND kind IN ('session','search','handoff',"
            "'native_quote')", (tenant_id, store_id, since)).fetchone()["s"]
    by = {r["kind"]: r["n"] for r in rows}
    return {"active_sessions_24h": int(sessions), "searches_24h": by.get("search", 0),
            "handoffs_generated_24h": by.get("handoff", 0), "native_quotes_24h": by.get("native_quote", 0),
            "mcp_calls_24h": by.get("mcp", 0)}


def hourly(store_id: str, tenant_id: str, since: int) -> dict[int, dict[str, int]]:
    """Event counts per epoch hour and kind, from ``since`` (seconds) on."""
    with _db_lock, _conn() as con:
        rows = con.execute(
            "SELECT ts / 3600 AS hour, kind, COUNT(*) AS n FROM m2m_agent_events"
            " WHERE tenant_id=? AND store_id=? AND ts>=? GROUP BY hour, kind",
            (tenant_id, store_id, since)).fetchall()
    out: dict[int, dict[str, int]] = {}
    for r in rows:
        out.setdefault(int(r["hour"]), {})[r["kind"]] = int(r["n"])
    return out


def export_store(store_id: str, tenant_id: str) -> dict[str, Any]:
    return {"agent_sales_24h": summary(store_id, tenant_id)}


# ── Deterministic reply ───────────────────────────────────────────────────────

_BUY = re.compile(r"\b(buy|order|purchase|checkout|check out|add to cart|get it|take it)\b", re.I)
_COMPARE = re.compile(r"\b(compare|versus|vs\.?|difference|better)\b", re.I)
_QTY = re.compile(r"\b(\d{1,2})\s*(?:x|pcs|pieces|units|items)\b|\bx\s*(\d{1,2})\b", re.I)
_SPEC_WORDS = ("weight", "size", "dimensions", "material", "color", "colour", "voltage", "warranty",
               "battery", "capacity", "power", "length", "width", "height", "volume", "speed", "model")
_STOP = {"the", "and", "for", "with", "what", "does", "this", "that", "have", "has", "can", "you",
         "your", "are", "how", "much", "which", "one", "buy", "order", "compare", "vs", "versus"}


def _money(amount: float | None, currency: str) -> str:
    return "no price listed" if amount is None else f"{Decimal(str(amount)):.2f} {currency}"


def _qty(message: str) -> int:
    m = _QTY.search(message)
    return max(1, min(50, int(m.group(1) or m.group(2)))) if m else 1


def _spec_answer(message: str, item: SalesCatalogItem) -> str | None:
    """Answer a spec question from recorded data only; say so when the seller recorded nothing."""
    low = message.lower()
    asked = [w for w in _SPEC_WORDS if re.search(rf"\b{w}\b", low)]
    for faq in item.faq_pairs:
        q_tokens = {t for t in _tokenize(faq["question"]) if t not in _STOP}
        if q_tokens and len(q_tokens & set(_tokenize(message))) >= max(2, math.ceil(len(q_tokens) / 2)):
            return f"{faq['answer']}"
    if not asked:
        return None
    parts = []
    for w in asked:
        hit = next(((k, v) for k, v in item.technical_attributes.items() if w in k.lower()), None)
        parts.append(f"{hit[0]}: {hit[1]}." if hit else f"The seller has not listed {w} for this product.")
    return " ".join(parts)


def respond(
    store: dict[str, Any], message: str, session_id: str, *, currency: str | None = None,
    max_price: float | None = None, hmac_secret: bytes | None = None, source_id: str | None = None,
    preview: bool = False,
) -> dict[str, Any]:
    """One buyer turn. Closed world: every sentence is built from retrieved catalog rows.

    ``preview`` is the owner's own test: same answers, nothing counted or reported.
    """
    clean, injected = sanitize_buyer_query(message)
    if not preview:
        telemetry.agent_action(store.get("slug"), "embed_widget" if source_id else "storefront_chat", "chat_turn")
    if injected and not preview:
        telemetry.security_event(store.get("slug"), "prompt_injection")
    base: dict[str, Any] = {"session_id": session_id, "recommended_items": [], "comparison": None,
                            "checkout_plan": None}
    if injected or not clean:
        return base | {"reply_text": "I can only help with this store's products. "
                                     "Ask about a product, a price, or how two products differ."}
    items = load_catalog(store)
    if source_id:  # the embedded widget answers for one connected site only
        items = [i for i in items if i.source_id == source_id]
    if not items:
        return base | {"reply_text": "This store has no products I can recommend right now."}
    hits = hybrid_search_catalog(items, CatalogSearchFilter(
        query=clean, max_price=max_price, currency=currency, limit=5))
    if not preview:
        record_event(store, "search", session_id)
        if not source_id:
            sales_telemetry.note_search(store, set(_tokenize(clean)) - _STOP, bool(hits))
    if not hits:
        return base | {"reply_text": "I could not find a product that matches that in this store's "
                                     "listed catalog. Try different words, or ask about a product by name."}
    by_id = {i.product_id: i for i in items}
    lines = [f"{n}. {ai_feeds.plain(h.title, 120)} - {_money(h.price_amount, h.currency)}"
             f"{'' if h.in_stock else ' (out of stock)'}" for n, h in enumerate(hits, 1)]
    reply = ["Here is what the seller has listed that fits:", *lines]
    out = base | {"recommended_items": [h.model_dump() for h in hits]}

    if _COMPARE.search(clean) and len(hits) >= 2:
        matrix = build_comparison_matrix(items, [h.product_id for h in hits[:3]])
        out["comparison"] = matrix
        reply.append(f"I compared the top {matrix['compared_count']} on the attributes the seller recorded.")
        reply += [f"The seller's buying guide: {guide['text']}" for guide in matrix["buying_guides"][:2]]
    else:
        spec = _spec_answer(clean, by_id[hits[0].product_id])
        if spec:
            reply.append(f"About {ai_feeds.plain(hits[0].title, 80)}: {ai_feeds.plain(spec, 300)}")

    if _BUY.search(clean):
        try:
            buy_lines = [CheckoutLineInput(product_id=hits[0].product_id, quantity=_qty(clean))]
            # Money-adjacent: read the catalog fresh, never the 30 s snapshot, so a source the seller
            # just paused cannot still get a signed link.
            live = load_catalog(store, fresh=True)
            if source_id:
                live = [i for i in live if i.source_id == source_id]
            secret = hmac_secret if hmac_secret is not None else _secret_for(live, buy_lines)
            plan = prepare_server_priced_checkout(
                catalog_items=live,
                requested_lines=buy_lines,
                store_id=store["id"], session_id=session_id, hmac_secret=secret,
                native_checkout_enabled=native_checkout_enabled(),
                hosted_checkout=native_checkout.enabled(store["id"]))
            if plan.action_type == "NATIVE_CHECKOUT_RESERVATION" and not preview:
                hold_stock(store["slug"], session_id, plan)
            out["checkout_plan"] = plan.model_dump()
            if not preview:
                note_plan(store, plan, session_id)
            reply.append("I prepared this for the first match. The price comes from the seller's data; "
                         + ("you can pay on the seller's secure checkout page."
                            if plan.action_type == "NATIVE_CHECKOUT" else "nothing is bought here."))
        except csites.SiteUnavailableError:
            reply.append("Cart links are not available right now.")
        except ValueError as exc:
            reply.append(f"I could not prepare that: {ai_feeds.plain(str(exc), 160)}.")
    out["reply_text"] = "\n".join(reply)
    return out


def note_plan(store: dict[str, Any], plan: PreparedCheckoutPlan, session_id: str) -> None:
    record_event(store, "handoff" if plan.action_type == "CLIENT_CART_HANDOFF" else "native_quote", session_id)
    telemetry.checkout_plan(store.get("slug"), plan.action_type)


def _secret_for(items: list[SalesCatalogItem], lines: list[CheckoutLineInput]) -> bytes:
    """The signing key, fetched only when a requested line is a connected-site item.

    A store with a connected source and no key must still quote its own products, so the key is not
    resolved for a native plan. ``SiteUnavailableError`` (no key) propagates for a handoff.
    """
    wanted = {ln.product_id for ln in lines}
    if any(i.source_type == "connected_site" for i in items if i.product_id in wanted):
        return csites._handoff_key()
    return b""


def checkout_plan(store: dict[str, Any], session_id: str, lines: list[CheckoutLineInput]) -> PreparedCheckoutPlan:
    """Authoritative plan from the database right now (never the 30 s read cache)."""
    items = load_catalog(store, fresh=True)
    secret = _secret_for(items, lines)
    plan = prepare_server_priced_checkout(
        catalog_items=items, requested_lines=lines, store_id=store["id"], session_id=session_id,
        hmac_secret=secret, native_checkout_enabled=native_checkout_enabled(),
        hosted_checkout=native_checkout.enabled(store["id"]))
    if plan.action_type == "NATIVE_CHECKOUT_RESERVATION":
        hold_stock(store["slug"], session_id, plan)
    note_plan(store, plan, session_id)
    event = {"QUOTE_ONLY": "quote_request", "CLIENT_CART_HANDOFF": "cart_handoff"}.get(plan.action_type)
    if event:
        facts = {"Products": str(len(lines))}
        if plan.subtotal_amount is not None:
            facts["Subtotal"] = f"{plan.subtotal_amount:.2f} {plan.currency}"
        slack_connect.notify(store["tenant_id"], store["id"], event, facts)
    return plan


# ── MCP (Streamable HTTP, JSON-RPC 2.0) ───────────────────────────────────────

class _McpSearch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    query: str = Field(..., min_length=1, max_length=500)
    max_price: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    currency: str | None = Field(default=None, pattern=r"^[A-Z]{3}$")
    brand: str | None = Field(default=None, max_length=120)
    source_type: SourceType | None = None
    limit: int = Field(default=5, ge=1, le=MAX_SEARCH_RESULTS)


class _McpCompare(BaseModel):
    model_config = ConfigDict(extra="forbid")
    product_ids: list[str] = Field(..., min_length=2, max_length=MAX_COMPARE_ITEMS)


class _McpCheckout(BaseModel):
    model_config = ConfigDict(extra="forbid")
    session_id: str = Field(..., pattern=SESSION_ID_RE)
    items: list[CheckoutLineInput] = Field(..., min_length=1, max_length=MAX_CART_LINES)


TOOLS: dict[str, tuple[str, type[BaseModel]]] = {
    "search_catalog": ("Search the products this store has listed. Returns only recorded facts.", _McpSearch),
    "compare_products": ("Compare 2 to 4 listed products on the attributes the seller recorded.", _McpCompare),
    "prepare_checkout_plan": ("Prepare a server-priced quote or a signed link to the client's own site. "
                              "Nothing is bought.", _McpCheckout),
}


class _McpRegional(BaseModel):
    model_config = ConfigDict(extra="forbid")
    country_code: str = Field(..., pattern=r"^[A-Za-z]{2}$")
    items: list[native_checkout.CartLine] = Field(..., min_length=1, max_length=native_checkout.MAX_LINES)


class _McpTracking(BaseModel):
    model_config = ConfigDict(extra="forbid")
    checkout_session_id: str = Field(..., max_length=64)
    status_token: str = Field(..., min_length=16, max_length=128)


# Listed only for a store with a connected warehouse.
FULFILLMENT_TOOLS: dict[str, tuple[str, type[BaseModel]]] = {
    "check_regional_fulfillment": (
        "Can one of the seller's warehouses ship these products to a country. Delivery wording is "
        "the seller's own; the customs regime is an estimate.", _McpRegional),
}
TRACKING_TOOLS: dict[str, tuple[str, type[BaseModel]]] = {
    "get_shipment_tracking": (
        "State and tracking number of your own order, by its id and status token.", _McpTracking),
}


class _McpPay(BaseModel):
    model_config = ConfigDict(extra="forbid")
    session_id: str = Field(..., pattern=SESSION_ID_RE)
    items: list[native_checkout.CartLine] = Field(..., min_length=1, max_length=native_checkout.MAX_LINES)
    customer_country: str | None = Field(default=None, pattern=r"^[A-Za-z]{2}$")
    shipping_zone_id: str | None = Field(default=None, max_length=64)


# Listed only for a store that takes payments, and never to the embedded widget.
HOSTED_TOOLS: dict[str, tuple[str, type[BaseModel]]] = {
    "create_checkout_session": (
        "Open the seller's secure payment page for these products. Returns the link and the total. "
        "The buyer pays there; nothing is charged by this call.", _McpPay),
}


def _tools_for(store: dict[str, Any], channel: str) -> dict[str, tuple[str, type[BaseModel]]]:
    tools = dict(TOOLS)
    if channel != "embed_widget":
        warehouses = fulfillment_3pl.has_active_warehouse(store["id"])
        if native_checkout.enabled(store["id"]):
            tools |= HOSTED_TOOLS
        if warehouses:
            tools |= FULFILLMENT_TOOLS
        if warehouses or fulfillment_3pl.has_shipments(store["id"]):  # open orders outlive a warehouse
            tools |= TRACKING_TOOLS
    return tools


def tool_list(tools: dict[str, tuple[str, type[BaseModel]]] | None = None) -> list[dict[str, Any]]:
    return [{"name": n, "description": d, "inputSchema": m.model_json_schema()}
            for n, (d, m) in (tools or TOOLS).items()]


def _rpc_error(rid: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def _tool_result(payload: Any, *, error: bool = False) -> dict[str, Any]:
    text = json.dumps(payload, separators=(",", ":"), allow_nan=False)
    return {"content": [{"type": "text", "text": text}], "structuredContent": payload if isinstance(payload, dict) else {"result": payload},
            "isError": error}


def handle_mcp(store: dict[str, Any], body: Any, *, channel: str = "mcp_jsonrpc") -> dict[str, Any] | None:
    """One JSON-RPC message. ``None`` means a notification: the HTTP answer is an empty 202."""
    if not isinstance(body, dict) or body.get("jsonrpc") != "2.0" or not isinstance(body.get("method"), str):
        return _rpc_error(body.get("id") if isinstance(body, dict) else None, -32600, "Invalid Request")
    rid, method = body.get("id"), body["method"]
    params = body.get("params") or {}
    if rid is None and "id" not in body:
        return None
    if not isinstance(params, dict):
        return _rpc_error(rid, -32602, "params must be an object")
    if method == "initialize":
        asked = params.get("protocolVersion")
        version = asked if asked in MCP_VERSIONS else MCP_VERSIONS[0]
        return {"jsonrpc": "2.0", "id": rid, "result": {
            "protocolVersion": version, "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "shadow-warden-storefront", "version": "1.0.0"},
            "instructions": "Read and quote tools for one store. Prices come from the seller's data; "
                            "nothing is bought here."}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": rid, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": tool_list(_tools_for(store, channel))}}
    if method != "tools/call":
        return _rpc_error(rid, -32601, "Method not found")
    name = params.get("name")
    tools = _tools_for(store, channel)
    if name not in tools:
        return _rpc_error(rid, -32602, "Unknown tool")
    args = params.get("arguments") or {}
    try:
        parsed = tools[name][1].model_validate(args)
    except Exception:
        return _rpc_error(rid, -32602, "Invalid arguments")
    record_event(store, "mcp", getattr(parsed, "session_id", ""))
    try:
        if isinstance(parsed, _McpSearch):
            telemetry.agent_action(store.get("slug"), channel, "search_catalog")
            hits = hybrid_search_catalog(load_catalog(store), CatalogSearchFilter(**parsed.model_dump()))
            clean, injected = sanitize_buyer_query(parsed.query)
            if not injected:
                sales_telemetry.note_search(store, set(_tokenize(clean)) - _STOP, bool(hits))
            result = _tool_result({"results": [h.model_dump() for h in hits]})
        elif isinstance(parsed, _McpCompare):
            telemetry.agent_action(store.get("slug"), channel, "compare_products")
            result = _tool_result(build_comparison_matrix(load_catalog(store), parsed.product_ids))
        elif isinstance(parsed, _McpRegional):
            result = _tool_result(fulfillment_3pl.regional_check(
                store["id"], parsed.country_code, [(x.product_id, x.quantity) for x in parsed.items]))
        elif isinstance(parsed, _McpTracking):
            order = native_checkout.status(store["id"], native_checkout.StatusIn(
                checkout_session_id=parsed.checkout_session_id, status_token=parsed.status_token))
            result = _tool_result(order)
        elif isinstance(parsed, _McpPay):
            order = native_checkout.create_session(store, native_checkout.SessionIn(
                items=parsed.items, customer_country=parsed.customer_country,
                shipping_zone_id=parsed.shipping_zone_id), source_channel="mcp")
            result = _tool_result(order)
        else:
            assert isinstance(parsed, _McpCheckout)
            result = _tool_result(checkout_plan(store, parsed.session_id, parsed.items).model_dump())
    except native_checkout.CheckoutError as exc:
        result = _tool_result({"error": exc.message}, error=True)
    except csites.SiteUnavailableError:
        result = _tool_result({"error": "Cart links are not available right now."}, error=True)
    except ValueError as exc:
        result = _tool_result({"error": ai_feeds.plain(str(exc), 200)}, error=True)
    if result["isError"]:
        record_event(store, "mcp_error")
    return {"jsonrpc": "2.0", "id": rid, "result": result}
