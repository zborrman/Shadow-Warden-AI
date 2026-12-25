"""
warden/m2m_store/api.py
──────────────────────────
M2M Commerce Store — FastAPI router.

Prefix: /m2m-store
Tier:   every plan (API key only)

Routes
──────
  GET  /m2m-store/catalog                 — search products (UCP-compatible)
  GET  /m2m-store/catalog/ucp             — UCP JSON catalog for external agents
  GET  /m2m-store/catalog/{id}            — product detail
  POST /m2m-store/offers                  — generate dynamic price offer
  POST /m2m-store/offers/{id}/reserve     — confirm/extend reservation
  POST /m2m-store/orders                  — create order (budget check + AP2 payment)
  GET  /m2m-store/orders/{id}             — order status
  GET  /m2m-store/orders/history          — agent order history
  POST /m2m-store/products                — create a product, or update one you own
  DELETE /m2m-store/products/{id}         — soft-delete a product you own

Store builder (plan stage M2) — owner routes act on the caller's own rows only
  POST/GET     /m2m-store/stores
  PATCH/DELETE /m2m-store/stores/{store_id}
  POST         /m2m-store/stores/{store_id}/categories
  PATCH/DELETE /m2m-store/categories/{category_id}
  POST/GET     /m2m-store/stores/{store_id}/shipping-zones
  DELETE       /m2m-store/shipping-zones/{zone_id}
  PUT          /m2m-store/products/{id}/prices
  PUT          /m2m-store/products/{id}/translations/{locale}

Store builder (plan stage M3) — owner routes also accept a portal session token
  GET          /m2m-store/stores/{store_id}/products  — owner listing, with images
  GET          /m2m-store/stores/{store_id}/categories — owner category tree
  POST         /m2m-store/products/{id}/images        — raw image body, re-encoded
  DELETE       /m2m-store/images/{image_id}
  GET          /m2m-store/images/{image_id}           — the stored photo

Storefront (buyer view of an active store)
  GET /m2m-store/storefront/{slug}                 — store + category tree
  GET /m2m-store/storefront/{slug}/catalog/ucp     — per-store UCP feed
  GET /m2m-store/storefront/{slug}/shipping/quote  — shipping + duty estimate
"""
from __future__ import annotations

import asyncio
import functools
import importlib
import logging
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Literal

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
)
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, model_validator

from warden.admin_guard import require_admin_key
from warden.auth import account_security
from warden.auth_guard import AuthResult, require_api_key
from warden.limiter import limiter as _limiter
from warden.m2m_store import agentic_profile as agentic
from warden.m2m_store import (
    ai_feed_diagnostics,
    ai_feeds,
    attribution,
    card_studio,
    category_card_templates,
    fulfillment_3pl,
    media,
    native_checkout,
    plans,
    sales_agent,
    sales_workbench,
    slack_optin,
    store_quota,
    telemetry,
    tm_search,
    variants,
)
from warden.m2m_store import connected_sites as csites
from warden.m2m_store import customers as cust
from warden.m2m_store import order_requests as orq
from warden.m2m_store import scoped_keys_and_billing as scoped
from warden.m2m_store import storefront as sf
from warden.m2m_store import trademarks as tm
from warden.m2m_store import widget as widget_mod
from warden.m2m_store.catalog import get_catalog
from warden.m2m_store.documents import engine as doc_eng
from warden.m2m_store.documents import registry as doc_reg
from warden.m2m_store.inventory import OwnershipError, get_inventory
from warden.m2m_store.models import (
    STORE_LOCALES,
    CategoryIn,
    CategoryPatch,
    OfferRequest,
    OrderRequest,
    PlanGrantIn,
    PriceIn,
    Product,
    ShippingZoneIn,
    StoreIn,
    StorePatch,
    TranslationIn,
)
from warden.m2m_store.security import (
    PromptInjectionError,
    check_rate_limit,
    issue_order_challenge,
    validate_content_string,
    validate_fido2_token,
    validate_offer_request,
    validate_order_request,
)
from warden.m2m_store.store_agent import get_agent
from warden.m2m_store.trademark_check import NoticeIn as _TrademarkNoticeIn
from warden.m2m_store.trademark_contracts import VerifyNoticeResponse as _TrademarkCheckOut
from warden.marketplace.actor_binding import CallerAgent, caller_agent_binding

log = logging.getLogger("warden.m2m_store.api")

router = APIRouter(prefix="/m2m-store", tags=["M2M Store"])
AuthDep = Depends(require_api_key)
_bearer = HTTPBearer(auto_error=False)
# Portal roles that may change a store. A token without a role is the
# account's owner (portal_router.require_portal_user defaults it the same way).
_WRITER_ROLES = frozenset({"owner", "admin"})


async def require_store_owner(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> AuthResult:
    """
    The seller behind an owner route: a portal session or an API key.

    The portal's own server holds one gateway key, so a portal request that
    authenticated with that key would act as one tenant for every user. A
    portal session token carries the user's own tenant, and it is checked
    first: a present but invalid token is a 401, never a fall-through to the
    key, so a broken session cannot land on another tenant's rows.
    """
    if creds is not None:
        from warden.portal_router import require_portal_user

        user = await require_portal_user(creds)
        if user.role not in _WRITER_ROLES:
            raise HTTPException(status_code=403, detail="Store changes need an owner or admin")
        return AuthResult(api_key="", tenant_id=user.tenant_id)
    # HTTPBearer(auto_error=False) yields None for a header it cannot parse
    # ("Bearer" with no token, another scheme). The caller still tried to send a
    # session, so falling through to the key would act as the key's tenant — the
    # portal server's shared one. A session that is present but unusable is 401.
    if request.headers.get("Authorization", "").strip():
        raise HTTPException(status_code=401, detail="Malformed Authorization header")
    key = request.headers.get("X-API-Key")
    # A scoped key is decided here and only here: it never falls through to the
    # gateway guard, which in dev mode would accept any string as "default".
    if key and scoped.has_scoped_prefix(key):
        tenant = await asyncio.to_thread(scoped.authorize_store_request, request, key)
        return AuthResult(api_key="", tenant_id=tenant)
    return require_api_key(key)


OwnerDep = Depends(require_store_owner)


async def require_portal_session(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> Any:
    """A signed-in person. An API key, whatever its scopes, never reaches billing."""
    if creds is None:
        raise HTTPException(status_code=401, detail="Authorization header required.")
    from warden.portal_router import require_portal_user

    return await require_portal_user(creds)


def _require_admin(
    x_admin_key: str | None = Header(default=None, alias="X-Admin-Key"),
) -> None:
    """The operator, and nobody else. 503 when ADMIN_KEY is unset, never open."""
    require_admin_key(x_admin_key)


AdminDep = Depends(_require_admin)

# Fields only the owner may see. The catalog is shared across sellers; the
# seller's tenant id is not part of what a buyer is shown.
# Task 19A settings are the seller's: kept from other tenants' views.
_STUDIO_FIELDS = ("updated_at", "sku", "compare_at_minor", "weight_grams", "low_stock_threshold", "feed_visibility",
                  "hs_code", "country_of_origin", "length_mm", "width_mm", "height_mm", "dg_hazmat_class",
                  "requires_lot_expiry_fefo",
                  "structured_specs", "highlights", "subtitle_en", "spec_evidence")
_PRIVATE = {"tenant_id", *_STUDIO_FIELDS}
# A seller can read an order for its product; the buyer's payment token is
# not part of that.
_ORDER_PRIVATE = {"payment_token"}


def _screen(*texts: str) -> None:
    """Catalog text is read by other tenants' buying agents: screen it before it is stored."""
    try:
        for text in texts:
            validate_content_string(text or "", "text")
    except PromptInjectionError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def _strings_in(value: Any) -> Iterator[str]:
    """Every string inside a JSON-shaped value, dict keys included."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from _strings_in(k)
            yield from _strings_in(v)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _strings_in(item)


def _plan_limit(exc: plans.PlanLimitError) -> HTTPException:
    """403 with a machine-readable body: the portal turns it into an upgrade prompt.

    403 rather than 402, following the add-on gate's convention - 403 is "your
    plan does not include this", 402 is "your plan allows it and it is unpaid".
    """
    return HTTPException(status_code=403, detail={
        "error": "plan_limit", "limit": exc.limit, "max": exc.maximum, "plan": exc.plan,
    })


@contextmanager
def _store_errors() -> Iterator[None]:
    try:
        yield
    except sf.StoreNotFoundError as exc:
        raise HTTPException(status_code=404, detail=f"{exc} not found") from exc
    except sf.StoreConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except sf.StoreInvalidError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except plans.PlanLimitError as exc:
        raise _plan_limit(exc) from exc
    except plans.PlanInvalidError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except plans.PlanConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except media.MediaUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except orq.OrderRequestUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except store_quota.StoreQuotaError as exc:
        raise HTTPException(status_code=429, detail=str(exc),
                            headers={"Retry-After": str(exc.retry_after)}) from exc


def _rate_guard(agent_id: str) -> None:
    if not check_rate_limit(agent_id):
        raise HTTPException(status_code=429, detail="Rate limit exceeded — 100 req/min per agent")


# ── Catalog ───────────────────────────────────────────────────────────────────

@router.get("/catalog", response_model=list[dict])
async def search_catalog(
    q: str = Query(default=""),
    category: str = Query(default=""),
    min_price: float = Query(default=0.0),
    max_price: float = Query(default=1_000_000.0),
    in_stock_only: bool = Query(default=True),
    auth: AuthResult = AuthDep,
):
    filters = {
        "category": category or None,
        "min_price": min_price,
        "max_price": max_price,
        "in_stock_only": in_stock_only,
    }
    products = get_catalog().search(q, filters)
    return [p.model_dump(exclude=_PRIVATE) for p in products]


@router.get("/catalog/ucp", response_model=dict)
async def ucp_catalog(auth: AuthResult = AuthDep):
    """UCP-compatible JSON catalog for external AI agent discovery."""
    return get_catalog().to_ucp_catalog()


@router.get("/catalog/{product_id}", response_model=dict)
async def get_product(product_id: str, auth: AuthResult = AuthDep):
    p = get_catalog().get_product(product_id)
    if p is None or p.deleted_at:
        raise HTTPException(status_code=404, detail="Product not found")
    return p.model_dump(exclude=_PRIVATE) | {
        "prices": sf.get_prices(p.id), "translations": sf.get_translations(p.id),
    }


@router.post("/products", response_model=dict, status_code=201)
async def add_product(product: Product, auth: AuthResult = OwnerDep):
    """
    Create a product owned by the caller's tenant, or update one it owns.

    Catalog text is read by other tenants' buying agents, so it is screened
    for injection patterns before it is stored.
    """
    # `metadata` is returned to other tenants' buying agents by /catalog just like
    # the named fields, so an unscreened dict was a way around this screen.
    _screen(product.name, product.description, product.category, product.unit, product.sku,
            *_strings_in(product.metadata), *product.gpsr.values(), product.subtitle_en, *product.highlights,
            *_strings_in(product.structured_specs), *_strings_in(product.spec_evidence))
    product.deleted_at = ""
    product.updated_at = datetime.now(UTC).isoformat()
    if product.id:
        existing = get_inventory().get_product(product.id)
        if existing is not None and existing.deleted_at:
            raise HTTPException(status_code=409, detail="Product was deleted")
        if existing is not None and existing.tenant_id == auth.tenant_id:
            # A form that does not know a newer setting must not reset it.
            for name in _STUDIO_FIELDS:
                if name not in product.model_fields_set:
                    setattr(product, name, getattr(existing, name))
    with _store_errors():
        sf.check_placement(auth.tenant_id, product.store_id, product.category_id)
    # One GTIN names one product: a second live product with it is a typing slip.
    if variants.gtin_in_use(auth.tenant_id, product.gtin, product_id=product.id):
        raise HTTPException(status_code=409, detail="Another of your products already has this GTIN")
    try:
        saved = get_inventory().add_product(product, tenant_id=auth.tenant_id)
    except OwnershipError as exc:
        raise HTTPException(status_code=409, detail="Product id belongs to another seller") from exc
    except plans.PlanLimitError as exc:
        raise _plan_limit(exc) from exc
    return {"id": saved.id, "name": saved.name}


# ── Offers ────────────────────────────────────────────────────────────────────

@router.post("/offers", response_model=dict, status_code=201)
async def create_offer(body: OfferRequest, auth: AuthResult = AuthDep, _agent_binding: CallerAgent = Depends(caller_agent_binding)):
    body.agent_id = _agent_binding.bind(body.agent_id)
    try:
        validate_offer_request(body.product_id, body.agent_id)
    except PromptInjectionError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    _rate_guard(body.agent_id)

    agent = get_agent()
    offer = agent.generate_offer(
        agent_id=body.agent_id,
        product_id=body.product_id,
        qty=body.qty,
        tenant_id=auth.tenant_id,
    )
    if offer is None:
        raise HTTPException(status_code=409, detail="Product unavailable or insufficient stock")

    offer = agent.hold_reservation(offer)
    get_inventory().save_offer(offer)

    return offer.model_dump(exclude={"seller_tenant_id"})


@router.post("/offers/{offer_id}/reserve", response_model=dict)
async def extend_reservation(
    offer_id: str,
    agent_id: str = Query(...),
    auth: AuthResult = AuthDep,
    _agent_binding: CallerAgent = Depends(caller_agent_binding),
):
    # Only feeds the rate limiter, but naming another tenant's agent would
    # spend that agent's budget.
    agent_id = _agent_binding.bind(agent_id)
    inv = get_inventory()
    offer = inv.get_offer(offer_id, auth.tenant_id)
    if offer is None:
        raise HTTPException(status_code=404, detail="Offer not found or expired")
    _rate_guard(agent_id)

    # The reservation is extended with the offer: extending only the offer let
    # the purge release the stock under a still-valid offer.
    valid_until = int(time.time()) + 45
    if not inv.extend_offer(offer_id, auth.tenant_id, valid_until):
        raise HTTPException(status_code=410, detail="Offer expired")
    if offer.reservation_id:
        inv.extend(offer.reservation_id, 45)
    return {"offer_id": offer_id, "valid_until": valid_until}


@router.post("/offers/{offer_id}/challenge", response_model=dict)
async def offer_challenge(offer_id: str, auth: AuthResult = AuthDep):
    """WebAuthn options for the buyer's passkey to approve this offer."""
    offer = get_inventory().get_offer(offer_id, auth.tenant_id)
    if offer is None:
        raise HTTPException(status_code=404, detail="Offer not found or expired")
    if int(time.time()) > offer.valid_until:
        raise HTTPException(status_code=410, detail="Offer expired")
    return issue_order_challenge(auth.tenant_id, offer_id)


# ── Orders ────────────────────────────────────────────────────────────────────

def _authorize(tenant_id: str, offer: Any, mandate_id: str) -> None:
    """
    The FT-6 money chokepoint, like marketplace listing and clearing. A broken
    import of it must not brick an order flow nobody has opted into, so a
    failure to *call* it proceeds and is counted; a verdict is always obeyed.
    """
    amount_usd = float(Decimal(offer.price_final_minor) / 100)
    try:
        from warden.payments.authorize import authorize_payment
        result = authorize_payment(tenant_id, offer.agent_id, "purchase", amount_usd,
                                   merchant=offer.seller_tenant_id or "m2m-store",
                                   mandate_id=mandate_id or None)
    except Exception as exc:
        from warden.observability import Reason, record_failopen
        log.warning("m2m_store: authorize_payment call failed, order proceeds: %s", type(exc).__name__)
        record_failopen("payments_authorize", Reason.BACKEND_ERROR, exc)
        return
    if result.verdict == "DENY":
        raise HTTPException(status_code=403, detail={"verdict": "DENY", "reasons": result.reasons})
    if result.verdict == "REQUIRE_APPROVAL":
        raise HTTPException(status_code=402, detail={"verdict": "REQUIRE_APPROVAL",
                                                     "reasons": result.reasons})


@router.post("/orders", response_model=dict, status_code=201)
async def create_order(body: OrderRequest, auth: AuthResult = AuthDep):
    try:
        validate_order_request(body.offer_id, body.mandate_id, body.payment_token)
    except PromptInjectionError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    inv = get_inventory()
    # Scoped to the caller: another tenant's offer id reads as not found.
    offer = inv.get_offer(body.offer_id, auth.tenant_id)
    if offer is None:
        raise HTTPException(status_code=404, detail="Offer not found or expired")
    if int(time.time()) > offer.valid_until:
        raise HTTPException(status_code=410, detail="Offer expired")

    _rate_guard(offer.agent_id)

    # The buyer's passkey approves this one offer (challenge from
    # POST /offers/{id}/challenge, single-use, bound to the offer id).
    fido_result = validate_fido2_token(body.payment_token, auth.tenant_id, body.offer_id)
    if not fido_result["valid"]:
        raise HTTPException(status_code=401, detail=f"FIDO2 validation failed: {fido_result['reason']}")

    _authorize(auth.tenant_id, offer, body.mandate_id)

    # One order per offer, across workers. A failed order hands it back.
    if not inv.claim_offer(body.offer_id, auth.tenant_id):
        raise HTTPException(status_code=409, detail="Offer already used or expired")

    result = get_agent().finalize_order(
        offer=offer,
        mandate_id=body.mandate_id,
        payment_token=body.payment_token,
        tenant_id=auth.tenant_id,
    )

    if not result["success"]:
        inv.unclaim_offer(body.offer_id, auth.tenant_id)
        if "action" in result:  # a Budget Guardian decision
            raise HTTPException(status_code=402, detail=result)
        if result.get("reason") == "out_of_stock":
            raise HTTPException(status_code=409, detail=result)
        raise HTTPException(status_code=400, detail=result)

    order = result["order"]
    return {
        "order_id":       order.id,
        "status":         order.status,
        "total":          order.total,
        "total_minor":    order.total_minor,
        "currency":       order.currency,
        "transaction_id": result.get("transaction_id"),
        "stix_chain_id":  order.stix_chain_id,
    }


@router.get("/orders/history", response_model=list[dict])
async def order_history(
    agent_id: str = Query(...),
    limit: int = Query(default=50, le=200),
    auth: AuthResult = AuthDep,
):
    # The caller's own purchases only: the history used to be any agent's,
    # for any tenant that knew or guessed the agent id.
    orders = get_inventory().list_orders(agent_id=agent_id, limit=limit, tenant_id=auth.tenant_id)
    return [o.model_dump(exclude=_ORDER_PRIVATE) for o in orders]


@router.get("/orders/{order_id}", response_model=dict)
async def get_order(order_id: str, auth: AuthResult = AuthDep):
    # Buyer or seller of record only; anyone else gets the same 404 as a
    # missing id, so order ids cannot be probed.
    order = get_inventory().get_order(order_id, tenant_id=auth.tenant_id)
    if order is None:
        raise HTTPException(status_code=404, detail="Order not found")
    return order.model_dump(exclude=_ORDER_PRIVATE)


@router.delete("/products/{product_id}", status_code=204)
async def delete_product(product_id: str, auth: AuthResult = OwnerDep):
    try:
        if not get_inventory().delete_product(product_id, auth.tenant_id):
            raise HTTPException(status_code=404, detail="Product not found")
    finally:
        await asyncio.to_thread(_bust_product, product_id)


@router.put("/products/{product_id}/prices", response_model=list[dict])
async def set_prices(product_id: str, prices: list[PriceIn], auth: AuthResult = OwnerDep):
    if not prices or len(prices) > 32:
        raise HTTPException(status_code=422, detail="between 1 and 32 prices")
    try:
        with _store_errors():
            return sf.set_prices(product_id, auth.tenant_id, prices)
    finally:
        await asyncio.to_thread(_bust_product, product_id)


@router.put("/products/{product_id}/translations/{locale}", response_model=dict)
async def set_translation(product_id: str, locale: str, body: TranslationIn,
                          auth: AuthResult = OwnerDep):
    _screen(body.name, body.description)
    with _store_errors():
        return sf.set_translation(product_id, auth.tenant_id, locale, body)


# ── Store builder ─────────────────────────────────────────────────────────────

@router.post("/stores", response_model=dict, status_code=201)
async def create_store(body: StoreIn, auth: AuthResult = OwnerDep):
    _screen(body.name, body.description)
    with _store_errors():
        return sf.create_store(auth.tenant_id, body)


@router.get("/stores", response_model=list[dict])
async def list_stores(auth: AuthResult = OwnerDep):
    return sf.list_stores(auth.tenant_id)


@router.patch("/stores/{store_id}", response_model=dict)
async def patch_store(store_id: str, body: StorePatch, auth: AuthResult = OwnerDep):
    _screen(body.name or "", body.description or "")
    try:
        with _store_errors():
            return sf.patch_store(store_id, auth.tenant_id, body)
    finally:
        await asyncio.to_thread(ai_feeds.invalidate_store, store_id)


@router.delete("/stores/{store_id}", status_code=204)
async def delete_store(store_id: str, auth: AuthResult = OwnerDep):
    try:
        with _store_errors():
            # Closed first, so nothing new is written for it. If a wipe fails, the same request runs them again.
            try:
                sf.delete_store(store_id, auth.tenant_id,  # 3PL keys and addresses go with it, or neither
                                wipe=lambda con: fulfillment_3pl.wipe_store(con, store_id))
            except sf.StoreNotFoundError:
                if not sf.was_deleted(store_id, auth.tenant_id):
                    raise
            native_checkout.wipe_store(store_id)  # a deleted store keeps no payment keys
            variants.wipe_store(store_id)
    finally:
        await asyncio.to_thread(ai_feeds.invalidate_store, store_id)


@router.post("/stores/{store_id}/categories", response_model=dict, status_code=201)
async def create_category(store_id: str, body: CategoryIn, auth: AuthResult = OwnerDep):
    _screen(body.name)
    with _store_errors():
        return sf.create_category(store_id, auth.tenant_id, body)


@router.get("/stores/{store_id}/categories", response_model=list[dict])
async def list_categories(store_id: str, auth: AuthResult = OwnerDep):
    """The owner's category tree, readable while the store is still inactive."""
    with _store_errors():
        sf.get_store(store_id, auth.tenant_id)
        return sf.category_tree(store_id)


@router.patch("/categories/{category_id}", response_model=dict)
async def patch_category(category_id: str, body: CategoryPatch, auth: AuthResult = OwnerDep):
    _screen(body.name or "")
    with _store_errors():
        return sf.patch_category(category_id, auth.tenant_id, body)


@router.delete("/categories/{category_id}", status_code=204)
async def delete_category(category_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        sf.delete_category(category_id, auth.tenant_id)


@router.post("/stores/{store_id}/shipping-zones", response_model=dict, status_code=201)
async def create_zone(store_id: str, body: ShippingZoneIn, auth: AuthResult = OwnerDep):
    _screen(body.name)
    with _store_errors():
        return sf.create_zone(store_id, auth.tenant_id, body)


@router.get("/stores/{store_id}/shipping-zones", response_model=list[dict])
async def list_zones(store_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        sf.get_store(store_id, auth.tenant_id)
        return sf.list_zones(store_id)


@router.delete("/shipping-zones/{zone_id}", status_code=204)
async def delete_zone(zone_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        sf.delete_zone(zone_id, auth.tenant_id)


@router.get("/stores/{store_id}/products", response_model=list[dict])
async def list_store_products(store_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        products = sf.list_store_products(store_id, auth.tenant_id)
    scores = agentic.summaries(store_id, auth.tenant_id)
    extra = ai_feeds.studio_rows(store_id, auth.tenant_id, products)
    return [p | {"images": media.list_images(p["id"]), "agentic": scores.get(p["id"])} | extra[p["id"]]
            for p in products]


async def _read_capped(request: Request, limit: int) -> bytes:
    """The request body, refused as soon as it passes ``limit`` — not after it is all in memory."""
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise HTTPException(status_code=413, detail="image too large")
    buf = bytearray()
    async for chunk in request.stream():
        buf.extend(chunk)
        if len(buf) > limit:
            raise HTTPException(status_code=413, detail="image too large")
    return bytes(buf)


@router.post("/products/{product_id}/images", response_model=dict, status_code=201)
async def upload_image(product_id: str, request: Request, auth: AuthResult = OwnerDep):
    """Body: the raw image (JPEG, PNG or WebP). It is re-encoded, which strips EXIF and GPS."""
    if not request.headers.get("content-type", "").lower().startswith("image/"):
        raise HTTPException(status_code=415, detail="send the image itself with an image/* type")
    data = await _read_capped(request, media.MAX_IMAGE_BYTES)
    try:
        with _store_errors():
            return media.add_image(product_id, auth.tenant_id, data)
    finally:
        await asyncio.to_thread(_bust_product, product_id)


@router.delete("/images/{image_id}", status_code=204)
async def delete_image(image_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        media.delete_image(image_id, auth.tenant_id)


@router.get("/images/{image_id}", response_class=Response)
async def get_image(image_id: str, auth: AuthResult = OwnerDep):
    # Photos are public product media; OwnerDep only lets a portal session fetch
    # them for the builder preview. An API key still works, through its fallback.
    with _store_errors():
        data, content_type = media.get_image(image_id)
    return Response(
        content=data,
        media_type=content_type,
        headers={"X-Content-Type-Options": "nosniff",
                 "Content-Security-Policy": "default-src 'none'",
                 "Cache-Control": "private, max-age=3600"},
    )


# ── Storefront ────────────────────────────────────────────────────────────────
# A buyer's browser holds no API key, so these reads are anonymous. They only
# ever return what the seller published: an active store's live products, and
# never an owner field. The limit is per client IP (``tenant_key`` falls back to
# ``get_client_ip``), so one scraper cannot exhaust it for everyone.

_PUBLIC_READ_LIMIT = "120/minute"
BRAND_SETTINGS_LIMITS = ((60, 20),)   # saves per store a minute
_PUBLIC_IMAGE_LIMIT = "600/minute"


@router.get("/storefront/{slug}", response_model=dict)
@_limiter.limit(_PUBLIC_READ_LIMIT)
async def storefront(request: Request, slug: str):
    with _store_errors():
        store = sf.get_public_store(slug)
        return store | {"categories": sf.public_tree(store["id"]),
                        "slack_connect_opt_in_available": slack_optin.available(store["id"]),
                        "checkout_mode": native_checkout.checkout_mode(store["id"])}


@router.get("/storefront/{slug}/catalog/ucp", response_model=dict)
@_limiter.limit(_PUBLIC_READ_LIMIT)
async def storefront_ucp(request: Request, slug: str):
    with _store_errors():
        return sf.store_ucp_catalog(slug)


@router.get("/storefront/{slug}/shipping/quote", response_model=dict)
@_limiter.limit(_PUBLIC_READ_LIMIT)
async def shipping_quote(
    request: Request,
    slug: str,
    country: str = Query(..., min_length=2, max_length=2),
    currency: str = Query(..., min_length=3, max_length=3),
    subtotal_minor: int = Query(default=0, ge=0, le=10**12),
):
    with _store_errors():
        return sf.quote_shipping(slug, country, currency, subtotal_minor)


@router.get("/storefront/{slug}/images/{image_id}", response_class=Response)
@_limiter.limit(_PUBLIC_IMAGE_LIMIT)
async def storefront_image(request: Request, slug: str, image_id: str):
    with _store_errors():
        data, content_type = media.get_public_image(slug, image_id)
    # An image id is never reused (a new upload is a new id), so it can be cached for good.
    return Response(
        content=data,
        media_type=content_type,
        headers={"X-Content-Type-Options": "nosniff",
                 "Content-Security-Policy": "default-src 'none'",
                 "Cache-Control": "public, max-age=31536000, immutable"},
    )


# ── Order requests (M5) ───────────────────────────────────────────────────────
# A human buyer asks; the seller answers. The platform moves no money: since M6.5
# the seller may attach their own payment link, and the buyer pays them. The create
# route is anonymous like the rest of the storefront, so it is held to a tight
# per-IP limit and the module caps unanswered requests per store.

@router.post("/storefront/{slug}/order-requests", response_model=dict, status_code=201)
@_limiter.limit("5/minute")
async def create_order_request(request: Request, slug: str, body: orq.OrderRequestIn,
                               background_tasks: BackgroundTasks):
    with _store_errors():
        view, token, seller_tenant = orq.create_request(slug, body)
    if body.prefer_slack_connect:
        slack_optin.record(view["id"], body.contact.email)
    from warden.webhook_dispatch import dispatch_tenant_event
    background_tasks.add_task(
        dispatch_tenant_event, tenant_id=seller_tenant,
        event_type="m2m_store.order_request.created", data=orq.webhook_summary(view, slug),
    )
    # The token is shown once; it is the buyer's only way back to the request.
    return view | {"buyer_token": token}


@router.get("/storefront/{slug}/order-requests/{request_id}", response_model=dict)
@_limiter.limit(_PUBLIC_READ_LIMIT)
async def get_order_request(request: Request, slug: str, request_id: str,
                            x_order_token: str = Header(default="", max_length=128)):
    # The token travels in a header, not the query string, so access logs never hold it.
    with _store_errors():
        return orq.get_for_buyer(slug, request_id, x_order_token)


@router.post("/storefront/{slug}/order-requests/{request_id}/cancel", response_model=dict)
@_limiter.limit("10/minute")
async def cancel_order_request(request: Request, slug: str, request_id: str,
                               x_order_token: str = Header(default="", max_length=128)):
    with _store_errors():
        return orq.buyer_cancel(slug, request_id, x_order_token)


@router.get("/stores/{store_id}/order-requests", response_model=list[dict])
async def list_order_requests(store_id: str, status: str = Query(default="", max_length=20),
                              auth: AuthResult = OwnerDep):
    with _store_errors():
        return orq.list_for_seller(store_id, auth.tenant_id, status.upper())


@router.patch("/order-requests/{request_id}", response_model=dict)
async def answer_order_request(request_id: str, body: orq.StatusChangeIn,
                               auth: AuthResult = OwnerDep):
    with _store_errors():
        return orq.seller_move(request_id, auth.tenant_id, body)


@router.put("/order-requests/{request_id}/payment-link", response_model=dict)
async def set_order_payment_link(request_id: str, body: orq.PaymentLinkIn,
                                 auth: AuthResult = OwnerDep):
    with _store_errors():
        return orq.set_payment_link(request_id, auth.tenant_id, body.url)


# ── Customers (R8.1) ──────────────────────────────────────────────────────────
# The seller's own buyers, built from its order requests. Owner routes only:
# another seller's customer reads as 404, never 403.

@router.get("/stores/{store_id}/customers", response_model=list[dict])
async def list_customers(store_id: str, q: str = Query(default="", max_length=100),
                         auth: AuthResult = OwnerDep):
    with _store_errors():
        return cust.list_customers(store_id, auth.tenant_id, q)


@router.get("/stores/{store_id}/customers/{customer_id}", response_model=dict)
async def get_customer(store_id: str, customer_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        return cust.get_customer(store_id, auth.tenant_id, customer_id)


@router.patch("/stores/{store_id}/customers/{customer_id}", response_model=dict)
async def update_customer(store_id: str, customer_id: str, body: cust.CustomerPatch,
                          auth: AuthResult = OwnerDep):
    with _store_errors():
        return cust.update_customer(store_id, auth.tenant_id, customer_id, body)


@router.get("/stores/{store_id}/customers/{customer_id}/export", response_model=dict)
async def export_customer(store_id: str, customer_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        return cust.export_customer(store_id, auth.tenant_id, customer_id)


@router.delete("/stores/{store_id}/customers/{customer_id}", status_code=204)
async def erase_customer(store_id: str, customer_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        cust.erase_customer(store_id, auth.tenant_id, customer_id)


# Journal (R8.2): the seller's log and message drafts. Nothing here sends mail.

@router.get("/stores/{store_id}/customers/{customer_id}/journal", response_model=list[dict])
async def customer_journal(store_id: str, customer_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        return cust.journal(store_id, auth.tenant_id, customer_id)


@router.post("/stores/{store_id}/customers/{customer_id}/journal", response_model=dict,
             status_code=201)
async def add_journal_entry(store_id: str, customer_id: str, body: cust.JournalIn,
                            auth: AuthResult = OwnerDep):
    with _store_errors():
        return cust.add_entry(store_id, auth.tenant_id, customer_id, body)


@router.patch("/stores/{store_id}/customers/{customer_id}/journal/{entry_id}",
              response_model=dict)
async def update_journal_entry(store_id: str, customer_id: str, entry_id: str,
                               body: cust.JournalPatch, auth: AuthResult = OwnerDep):
    with _store_errors():
        return cust.update_entry(store_id, auth.tenant_id, customer_id, entry_id, body)


@router.delete("/stores/{store_id}/customers/{customer_id}/journal/{entry_id}",
               status_code=204)
async def delete_journal_entry(store_id: str, customer_id: str, entry_id: str,
                               auth: AuthResult = OwnerDep):
    with _store_errors():
        cust.delete_entry(store_id, auth.tenant_id, customer_id, entry_id)


# ── Plans ─────────────────────────────────────────────────────────────────────
# The seller reads its own plan and may start its one trial. Putting a tenant on
# a plan is the operator's act (X-Admin-Key) until a payment rail exists; the
# subscription webhook will write the same table and nothing else changes.
#
# No route here returns a price. Paid plans cannot be bought yet, and a price
# served by the API is a public claim (capability matrix: SIMULATED).

@router.get("/plan", response_model=dict)
async def get_store_plan(auth: AuthResult = OwnerDep):
    """The caller's plan, its limits, and what the tenant holds against them."""
    state = plans.get_plan(auth.tenant_id)
    return state.as_dict() | {
        "usage": plans.usage(auth.tenant_id),
        "trial_available": plans.trial_available(auth.tenant_id),
    }


class ListingTextIn(BaseModel):
    name: str = Field(default="", max_length=500)
    description: str = Field(default="", max_length=8_000)


@router.post("/listing-lint", response_model=list[dict])
async def listing_lint(body: ListingTextIn, auth: AuthResult = OwnerDep):
    """Claims in a product's own text that need proof or a registration (EPA, FDA, FTC, EU)."""
    from warden.m2m_store.listing_lint import lint
    return lint({"name": body.name, "description": body.description})


class ListingBatchIn(BaseModel):
    # A whole catalog export at once; text only, no buyer data in a listings report.
    items: list[ListingTextIn] = Field(max_length=2_000)


@router.post("/listing-lint/batch", response_model=list[list[dict]])
async def listing_lint_batch(body: ListingBatchIn, auth: AuthResult = OwnerDep):
    """The same check for every row of a catalog export, in order."""
    from warden.m2m_store.listing_lint import lint
    return [lint({"name": i.name, "description": i.description}) for i in body.items]


@router.post("/stores/{store_id}/trademark-check", response_model=_TrademarkCheckOut, response_model_exclude_none=True,
             summary="Risk estimate for a trademark notice, checked against USPTO fees and TSDR")
@_limiter.limit("30/minute")
async def trademark_check(request: Request, store_id: str, body: _TrademarkNoticeIn,
                          auth: AuthResult = OwnerDep):
    """Risk estimate for a trademark notice: USPTO, or a private solicitation?

    Takes fields the seller reads off the notice, never the notice itself. Keeps
    the outcome (risk, flag codes, channel, serial, file SHA-256) in the store's
    history; no text and no amounts. Adds the USPTO's own record (TSDR) when a
    key is set.
    """
    import asyncio

    from warden.m2m_store import trademark_check as tc
    from warden.m2m_store import tsdr

    with _store_errors():
        sf.get_store(store_id, auth.tenant_id)
    official: dict | None = None
    if body.serial_number:
        if tsdr.configured():
            with _store_errors():
                official = await asyncio.to_thread(
                    functools.partial(tsdr.lookup, body.serial_number, store_id=store_id,
                                      tenant_id=auth.tenant_id))
        else:
            official = {"status": "not_configured"}
    result = tc.check_notice(body, official)
    with _store_errors():
        result["check_id"] = tm.record_check(
            store_id, auth.tenant_id, result, channel=body.channel.value,
            serial_number=body.serial_number, evidence_sha256=body.evidence_sha256)
    return result


@router.post("/stores/{store_id}/trademarks/search/build-queries", response_model=dict)
@_limiter.limit("30/minute")
async def trademark_build_queries(request: Request, store_id: str, body: tm_search.QueryRequest,
                                  auth: AuthResult = OwnerDep):
    """Query strings for tmsearch.uspto.gov, written for the seller to paste there.

    Nothing is sent to the USPTO and nothing is stored, so it costs no TSDR quota.
    """
    with _store_errors():
        sf.get_store(store_id, auth.tenant_id)
    try:
        return tm_search.build_clearance_queries(body)
    except tm_search.QueryBuildError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/stores/{store_id}/trademarks/search/check-candidates", response_model=dict)
@_limiter.limit("30/minute")
async def trademark_check_candidates(request: Request, store_id: str,
                                     body: tm_search.CandidateRequest,
                                     auth: AuthResult = OwnerDep):
    """TSDR record and technical overlap signals for serials the seller found in tmsearch.

    Cached answers cost nothing; live ones spend the store's TSDR allowance. When it runs
    out part-way, the rows already read come back with ``quota_exceeded`` and
    ``retry_after``; with none read at all it is a 429.
    """
    import asyncio

    from warden.m2m_store import tsdr
    from warden.m2m_store.store_quota import StoreQuotaError

    with _store_errors():
        sf.get_store(store_id, auth.tenant_id)
    if not tsdr.configured():
        raise HTTPException(status_code=503, detail="TSDR is not configured")
    rows: list[dict] = []
    retry_after = 0
    for serial in body.identifiers:
        try:
            res = await asyncio.to_thread(functools.partial(
                tsdr.lookup, serial, store_id=store_id, tenant_id=auth.tenant_id))
        except StoreQuotaError as exc:
            if not rows:
                with _store_errors():
                    raise
            retry_after = exc.retry_after
            break
        row: dict = {"serial": serial, "status": res.get("status"),
                     "tsdr_url": tm_search.tsdr_link(serial)}
        if res.get("status") == "found":
            rec = res["record"]
            row |= {"mark": rec.get("mark", ""), "owner": rec.get("owner", ""),
                    "status_text": rec.get("status_text", ""), "classes": rec.get("classes", [])}
            row |= tm_search.overlap(body.candidate_brand, body.candidate_classes, rec)
        rows.append(row)
    out: dict = {"results": rows, "quota_exceeded": bool(retry_after),
                 "note": ("Technical signals from the USPTO record, not legal advice. A federal "
                          "search does not cover common-law or state marks, and these results "
                          "do not say a name is clear or safe to register.")}
    if retry_after:
        out["retry_after"] = retry_after
    return out


@router.get("/stores/{store_id}/trademark-checks", response_model=list[dict])
async def trademark_checks(store_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        return tm.list_checks(store_id, auth.tenant_id)


@router.delete("/trademark-checks/{check_id}", status_code=204)
async def delete_trademark_check(check_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        tm.delete_check(auth.tenant_id, check_id)


@router.get("/stores/{store_id}/trademarks", response_model=list[dict])
async def list_trademarks(store_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        return tm.list_marks(store_id, auth.tenant_id)


@router.post("/stores/{store_id}/trademarks", response_model=dict, status_code=201)
@_limiter.limit("30/minute")
async def add_trademark(request: Request, store_id: str, body: tm.MarkIn, auth: AuthResult = OwnerDep):
    import asyncio
    with _store_errors():
        return await asyncio.to_thread(tm.add_mark, store_id, auth.tenant_id, body)


@router.post("/trademarks/{mark_id}/refresh", response_model=dict)
@_limiter.limit("30/minute")
async def refresh_trademark(request: Request, mark_id: str, auth: AuthResult = OwnerDep):
    import asyncio
    with _store_errors():
        return await asyncio.to_thread(tm.refresh_mark, auth.tenant_id, mark_id)


@router.delete("/trademarks/{mark_id}", status_code=204)
async def delete_trademark(mark_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        tm.delete_mark(auth.tenant_id, mark_id)


@router.get("/stores/{store_id}/brand-cases", response_model=list[dict])
async def list_brand_cases(store_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        return tm.list_cases(store_id, auth.tenant_id)


@router.post("/stores/{store_id}/brand-cases", response_model=dict, status_code=201)
async def add_brand_case(store_id: str, body: tm.CaseIn, auth: AuthResult = OwnerDep):
    with _store_errors():
        return tm.add_case(store_id, auth.tenant_id, body)


@router.patch("/brand-cases/{case_id}", response_model=dict)
async def patch_brand_case(case_id: str, body: tm.CasePatch, auth: AuthResult = OwnerDep):
    with _store_errors():
        return tm.update_case(auth.tenant_id, case_id, body)


@router.delete("/brand-cases/{case_id}", status_code=204)
async def delete_brand_case(case_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        tm.delete_case(auth.tenant_id, case_id)


@router.get("/stores/{store_id}/brand-settings", response_model=dict)
async def get_brand_settings(store_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        return tm.get_brand_settings(store_id, auth.tenant_id)


@router.put("/stores/{store_id}/brand-settings", response_model=dict)
async def put_brand_settings(store_id: str, body: tm.BrandSettingsIn, auth: AuthResult = OwnerDep):
    with _store_errors():
        tm.get_brand_settings(store_id, auth.tenant_id)   # 404 for another seller's store first
        # The quota reads Redis synchronously; off the event loop so a Redis outage
        # (a 5 s connect timeout) cannot stall every other request on this worker.
        await asyncio.to_thread(store_quota.enforce, "brand_settings", auth.tenant_id,
                                store_id, BRAND_SETTINGS_LIMITS)
        return tm.put_brand_settings(store_id, auth.tenant_id, body)


# ── Unified settings, hosted policies, private evidence digests (Task 14) ─────
# Settings and policy writes: 20 a minute per (tenant, store). Registering or checking
# a digest: 30. The keys carry the tenant, so naming another seller's store cannot spend
# that seller's allowance. A file never reaches these routes - only its SHA-256.

STORE_SETTINGS_LIMITS = ((60, 20),)
STORE_POLICY_LIMITS = ((60, 20),)
PRIVATE_DOC_LIMITS = ((60, 30),)
POLICY_IP_LIMITS = ((60, 60),)      # per (caller address, store) on the public read
POLICY_SLUG_LIMITS = ((60, 300),)   # per store, all callers
_POLICY_CACHE = "public, max-age=300"
_POLICY_ANON = "anon"


@contextmanager
def _document_errors() -> Iterator[None]:
    with _store_errors():
        try:
            yield
        except doc_reg.SettingsInvalidError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except doc_reg.DocumentLimitError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc


async def _owner_quota(scope: str, auth: AuthResult, store_id: str, limits: tuple[tuple[int, int], ...]) -> None:
    """404 first for another seller's store, then the allowance (off the loop: Redis is synchronous)."""
    with _store_errors():
        sf.get_store(store_id, auth.tenant_id)
    with _store_errors():
        await asyncio.to_thread(store_quota.enforce, scope, auth.tenant_id, store_id, limits)


@router.get("/stores/{store_id}/settings", response_model=dict)
async def get_store_settings(store_id: str, auth: AuthResult = OwnerDep):
    with _document_errors():
        return doc_reg.get_settings(store_id, auth.tenant_id)


@router.put("/stores/{store_id}/settings", response_model=dict)
async def put_store_settings(store_id: str, body: doc_eng.UnifiedStoreSettingsUpdate,
                             auth: AuthResult = OwnerDep):
    await _owner_quota("store_settings", auth, store_id, STORE_SETTINGS_LIMITS)
    _screen(body.store_name, body.legal_business_name or "", body.eu_responsible_person or "")
    try:
        doc_eng.reject_injection(body.store_description)  # 2000 chars: the 500-char catalog cap does not fit
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    try:
        with _document_errors():
            return await asyncio.to_thread(doc_reg.put_settings, store_id, auth.tenant_id, body)
    finally:
        await asyncio.to_thread(ai_feeds.invalidate_store, store_id)


@router.get("/stores/{store_id}/documents/policies", response_model=list[dict])
async def list_store_policies(store_id: str, auth: AuthResult = OwnerDep):
    with _document_errors():
        return doc_reg.list_policies(store_id, auth.tenant_id)


class PolicyDraftIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_type: doc_eng.PublicPolicyType
    return_window_days: int = Field(default=30, ge=0, le=365)
    restocking_fee_percent: int = Field(default=0, ge=0, le=50)
    handling_business_days: int = Field(default=2, ge=0, le=30)
    transit_business_days_min: int = Field(default=3, ge=1, le=60)
    transit_business_days_max: int = Field(default=7, ge=1, le=90)


class PolicyPutIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    body_markdown: str = Field(default="", max_length=doc_eng.MAX_POLICY_LEN)
    published: bool = False


@router.post("/stores/{store_id}/documents/policies/generate-draft", response_model=dict)
async def generate_policy_draft(store_id: str, body: PolicyDraftIn, auth: AuthResult = OwnerDep):
    """A template filled from what the seller saved. Nothing is stored."""
    await _owner_quota("store_policies", auth, store_id, STORE_POLICY_LIMITS)
    with _document_errors():
        merchant, email = doc_reg.store_contact(store_id, auth.tenant_id)
        settings = doc_reg.get_settings(store_id, auth.tenant_id)
        params = doc_eng.PolicyTemplateParams(
            merchant_name=merchant, support_email=email,
            eu_responsible_person=settings["eu_responsible_person"], **body.model_dump())
        return {"policy_type": body.policy_type,
                "body_markdown": doc_eng.generate_policy_markdown(params),
                "note": "A starting draft, not legal advice. Check every line against how you really "
                        "work, and fill each [[…]] gap before you publish."}


@router.put("/stores/{store_id}/documents/policies/{policy_type}", response_model=dict)
async def put_store_policy(store_id: str, policy_type: doc_eng.PublicPolicyType, body: PolicyPutIn,
                           auth: AuthResult = OwnerDep):
    await _owner_quota("store_policies", auth, store_id, STORE_POLICY_LIMITS)
    # No catalog _screen here: it caps at 500 chars and reads "update the" as SQL. put_policy runs
    # engine.sanitize_policy_body (8000 chars, HTML and control characters out, injection refused).
    try:
        with _document_errors():
            return await asyncio.to_thread(doc_reg.put_policy, store_id, auth.tenant_id, policy_type,
                                           body.body_markdown, body.published)
    finally:
        await asyncio.to_thread(ai_feeds.invalidate_store, store_id)


@router.get("/stores/{store_id}/documents/private", response_model=list[dict])
async def list_private_documents(store_id: str, auth: AuthResult = OwnerDep):
    with _document_errors():
        return doc_reg.open_private(store_id, auth.tenant_id)


@router.post("/stores/{store_id}/documents/private", response_model=dict, status_code=201)
async def add_private_document(store_id: str, body: doc_eng.PrivateDocumentRegisterRequest,
                               auth: AuthResult = OwnerDep):
    await _owner_quota("private_docs", auth, store_id, PRIVATE_DOC_LIMITS)
    with _document_errors():
        return await asyncio.to_thread(doc_reg.add_private, store_id, auth.tenant_id, body)


@router.delete("/stores/{store_id}/documents/private/{doc_id}", status_code=204)
async def delete_private_document(store_id: str, doc_id: str, auth: AuthResult = OwnerDep):
    with _document_errors():
        doc_reg.delete_private(store_id, auth.tenant_id, doc_id)


@router.post("/stores/{store_id}/documents/private/{doc_id}/verify-hash", response_model=dict)
async def verify_private_document(store_id: str, doc_id: str, body: doc_eng.VerifyHashRequest,
                                  auth: AuthResult = OwnerDep):
    await _owner_quota("private_docs", auth, store_id, PRIVATE_DOC_LIMITS)
    with _document_errors():
        return doc_reg.verify_private(store_id, auth.tenant_id, doc_id, body.candidate_sha256)


@router.get("/storefront/{slug}/policies/{policy_slug}", response_class=Response)
@_limiter.limit(_PUBLIC_READ_LIMIT)
async def hosted_policy(request: Request, slug: str, policy_slug: str):
    """A published policy of a store that is visible to buyers; anything else is a plain 404.

    The visibility check is one indexed query and runs before any limiter key or cache is touched,
    so a made-up slug allocates nothing. No server-side cache: the browser and the edge hold it.
    """
    ua = request.headers.get("user-agent", "")
    row = await asyncio.to_thread(doc_reg.public_policy, slug, policy_slug)
    if row is None:
        telemetry.feed_request(None, "policy", ua, "404")
        raise HTTPException(status_code=404, detail="policy not found")
    from warden.client_ip import get_client_ip
    try:
        await asyncio.to_thread(store_quota.enforce, "policy_ip", get_client_ip(request), slug, POLICY_IP_LIMITS)
        await asyncio.to_thread(store_quota.enforce, "policy_slug", _POLICY_ANON, slug, POLICY_SLUG_LIMITS)
    except store_quota.StoreQuotaError as exc:
        telemetry.security_event(slug, "rate_limit_429")  # public_policy confirmed the store
        raise HTTPException(status_code=429, detail=str(exc),
                            headers={"Retry-After": str(exc.retry_after)}) from exc
    as_json = "application/json" in request.headers.get("accept", "").lower()
    etag = row["etag"][:-1] + '-json"' if as_json else row["etag"]
    headers = {"ETag": etag, "Cache-Control": _POLICY_CACHE, "Vary": "Accept",
               "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "default-src 'none'"}
    if request.headers.get("if-none-match", "").strip() == etag:
        telemetry.feed_request(slug, "policy", ua, "304")
        return Response(status_code=304, headers=headers)
    telemetry.feed_request(slug, "policy", ua, "miss")  # policies are read from the table: no server cache
    if as_json:
        return JSONResponse({"policy_slug": policy_slug, "body_markdown": row["body"],
                             "updated_at": row["updated_at"]}, headers=headers)
    return Response(content=row["body"], media_type="text/plain; charset=utf-8", headers=headers)


class TranslateIn(BaseModel):
    locales: list[str] = Field(min_length=1, max_length=len(STORE_LOCALES) - 1)


@router.post("/products/{product_id}/translate-draft", response_model=dict)
async def translate_draft(product_id: str, body: TranslateIn, auth: AuthResult = OwnerDep):
    """AI draft of a product's translations (R8.6a). Returns drafts; saves nothing."""
    import asyncio

    from warden.m2m_store import assist
    try:
        with _store_errors():
            return await asyncio.to_thread(assist.translate_product, product_id, auth.tenant_id, body.locales)
    except assist.AssistBudgetError as exc:
        raise HTTPException(status_code=403, detail={"error": "ai_budget", "budget_usd": exc.budget}) from exc
    except assist.AssistUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


AGENTIC_SAVE_LIMITS = ((60, 30),)         # profile saves per store a minute
AGENTIC_DRAFT_LIMITS = ((60, 5), (3600, 30))  # AI drafts per store: 5 a minute, 30 an hour


@router.get("/products/{product_id}/agentic-profile", response_model=dict)
async def get_agentic_profile(product_id: str, auth: AuthResult = OwnerDep):
    """The seller's saved profile for one product and its score. Seller-side only."""
    with _store_errors():
        return agentic.get_profile(product_id, auth.tenant_id)


@router.put("/products/{product_id}/agentic-profile", response_model=dict)
async def put_agentic_profile(product_id: str, body: agentic.ProfileIn, auth: AuthResult = OwnerDep):
    """Save the profile and return its score. Nothing here is published."""
    with _store_errors():
        product = sf._owned_product(product_id, auth.tenant_id)
        store_quota.enforce("agentic_profile", auth.tenant_id, product.store_id, AGENTIC_SAVE_LIMITS)
        try:
            return agentic.put_profile(product_id, auth.tenant_id, body)
        finally:
            await asyncio.to_thread(ai_feeds.invalidate_store, product.store_id)


class AgenticDraftIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    brand_name: str = Field(default="", max_length=120)
    technical_attributes: dict[str, str] = Field(max_length=agentic.MAX_ATTRS)


@router.post("/products/{product_id}/agentic-enrich", response_model=dict)
async def agentic_enrich(product_id: str, body: AgenticDraftIn, auth: AuthResult = OwnerDep):
    """Closed-world AI draft (description and answers) from confirmed attributes. Saves nothing."""
    import asyncio

    from warden.m2m_store import assist
    try:
        with _store_errors():
            product = sf._owned_product(product_id, auth.tenant_id)
            store_quota.enforce("agentic_draft", auth.tenant_id, product.store_id, AGENTIC_DRAFT_LIMITS)
            return await asyncio.to_thread(agentic.draft, product_id, auth.tenant_id,
                                           body.brand_name, body.technical_attributes)
    except assist.AssistBudgetError as exc:
        raise HTTPException(status_code=403, detail={"error": "ai_budget", "budget_usd": exc.budget}) from exc
    except assist.AssistUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


# ── Category card templates and the AI card studio ───────────────────────────

@router.get("/card-templates", response_model=dict)
async def card_templates(auth: AuthResult = OwnerDep):
    """The eight product-card archetypes: fields, variation axes, prompts. Same for every seller."""
    cct = category_card_templates
    return {"default": cct.DEFAULT_ARCHETYPE,
            "templates": [t.model_dump() for t in cct.TEMPLATES.values()]}


@router.get("/stores/{store_id}/categories/{category_id}/card-template", response_model=dict)
async def category_card_template(store_id: str, category_id: str, auth: AuthResult = OwnerDep):
    """The archetype a category uses, on itself or inherited, with where it came from."""
    with _store_errors():
        return card_studio.category_template(store_id, auth.tenant_id, category_id)


@router.post("/stores/{store_id}/products/ai-card-draft", response_model=dict)
async def ai_card_draft(store_id: str, body: card_studio.AiCardDraftIn, auth: AuthResult = OwnerDep):
    """Draft a product card from pasted text. Saves nothing; the seller saves the product."""
    import asyncio

    from warden.m2m_store import assist
    try:
        with _store_errors():
            sf.get_store(store_id, auth.tenant_id)  # another seller's store is a 404 before any count
            store_quota.enforce("card_draft", auth.tenant_id, store_id, card_studio.CARD_DRAFT_LIMITS)
            return await asyncio.to_thread(card_studio.make_draft, store_id, auth.tenant_id, body)
    except assist.AssistBudgetError as exc:
        raise HTTPException(status_code=403, detail={"error": "ai_budget", "budget_usd": exc.budget}) from exc


# ── Connected client sites (Task 10) ──────────────────────────────────────────

SITE_CREATE_LIMITS = ((3600, 10),)             # registrations per store an hour
SITE_VERIFY_LIMITS = ((60, 3), (3600, 20))     # outbound ownership checks per store
SITE_SYNC_LIMITS = ((60, 2), (3600, 20))       # outbound feed fetches per store
SITE_HANDOFF_LIMITS = ((60, 60),)
SITE_SCHEDULE_LIMITS = ((60, 10),)             # schedule changes per store a minute (no outbound call)
SITE_DIAG_LIMITS = ((60, 60),)                 # diagnostics reads per store a minute


@contextmanager
def _site_errors() -> Iterator[None]:
    try:
        with _store_errors():
            yield
    except csites.SiteUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


class ConnectedSiteIn(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    domain: str = Field(max_length=253)
    connector_type: Literal["MERCHANT_XML", "SHOPIFY_JSON", "SCHEMA_JSONLD", "CSV_FEED", "TSV_FEED", "JSON_FEED"]
    feed_url: str = Field(max_length=500)
    verification_method: Literal["WELL_KNOWN_FILE", "DNS_TXT"] = "WELL_KNOWN_FILE"
    handoff_mode: Literal["PRODUCT_LINK", "SHOPIFY_CART_PERMALINK", "WOOCOMMERCE_QUERY"] = "PRODUCT_LINK"
    # None = read only on the owner's request (the default); otherwise hourly, every 6 h or daily.
    sync_interval_minutes: Literal[60, 360, 1440] | None = None


class ConnectedSiteSchedule(BaseModel):
    model_config = ConfigDict(extra="forbid")
    sync_interval_minutes: Literal[60, 360, 1440] | None


class ConnectedSitePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["ACTIVE", "PAUSED"] | None = None
    default_currency: str | None = Field(default=None, pattern=r"^[A-Z]{3}$")
    currency_confirmed: bool | None = None

    @model_validator(mode="after")
    def _one_change(self) -> ConnectedSitePatch:
        has_cur = self.default_currency is not None or self.currency_confirmed is not None
        if self.status is None and not has_cur:
            raise ValueError("nothing to change")
        if self.status is not None and has_cur:
            raise ValueError("change the status or the currency, not both")
        if has_cur and (self.default_currency is None or self.currency_confirmed is None):
            raise ValueError("default_currency and currency_confirmed go together")
        return self


@router.get("/stores/{store_id}/connected-sites", response_model=list[dict])
async def list_connected_sites(store_id: str, auth: AuthResult = OwnerDep):
    import asyncio
    with _site_errors():
        return await asyncio.to_thread(csites.list_sites, store_id, auth.tenant_id)


def _create_site_blocking(store_id: str, tenant_id: str, body: ConnectedSiteIn) -> dict[str, Any]:
    sf.get_store(store_id, tenant_id)
    store_quota.enforce("site_create", tenant_id, store_id, SITE_CREATE_LIMITS)
    return csites.create_site(store_id, tenant_id, **body.model_dump())


@router.post("/stores/{store_id}/connected-sites", response_model=dict, status_code=201)
async def create_connected_site(store_id: str, body: ConnectedSiteIn, auth: AuthResult = OwnerDep):
    """Register a client's domain. Nothing is fetched until the owner proves control of it."""
    import asyncio
    with _site_errors():
        return await asyncio.to_thread(_create_site_blocking, store_id, auth.tenant_id, body)


def _outbound_blocking(scope: str, limits: tuple[tuple[int, int], ...], fn: Any, site_id: str,
                       store_id: str, tenant_id: str) -> dict[str, Any]:
    """Ownership check, then the per-store quota, then the outbound call: all off the event loop."""
    csites.get_site(site_id, store_id, tenant_id)
    store_quota.enforce(scope, tenant_id, store_id, limits)
    return fn(site_id, store_id, tenant_id)


@router.post("/stores/{store_id}/connected-sites/{site_id}/verify", response_model=dict)
async def verify_connected_site(store_id: str, site_id: str, auth: AuthResult = OwnerDep):
    import asyncio
    try:
        with _site_errors():
            return await asyncio.to_thread(_outbound_blocking, "site_verify", SITE_VERIFY_LIMITS,
                                           csites.verify_site, site_id, store_id, auth.tenant_id)
    finally:
        await asyncio.to_thread(ai_feeds.invalidate_store, store_id)


@router.post("/stores/{store_id}/connected-sites/{site_id}/sync", response_model=dict)
async def sync_connected_site(store_id: str, site_id: str, auth: AuthResult = OwnerDep):
    import asyncio
    try:
        with _site_errors():
            return await asyncio.to_thread(_outbound_blocking, "site_sync", SITE_SYNC_LIMITS,
                                           csites.sync_site, site_id, store_id, auth.tenant_id)
    finally:
        await asyncio.to_thread(ai_feeds.invalidate_store, store_id)


@router.patch("/stores/{store_id}/connected-sites/{site_id}", response_model=dict)
async def patch_connected_site(store_id: str, site_id: str, body: ConnectedSitePatch,
                               auth: AuthResult = OwnerDep):
    import asyncio
    try:
        with _site_errors():
            if body.status is None:
                assert body.default_currency is not None and body.currency_confirmed is not None
                return await asyncio.to_thread(csites.set_currency, site_id, store_id, auth.tenant_id,
                                               body.default_currency, body.currency_confirmed)
            return await asyncio.to_thread(csites.set_status, site_id, store_id, auth.tenant_id,
                                           body.status)
    finally:
        await asyncio.to_thread(ai_feeds.invalidate_store, store_id)


def _site_schedule_blocking(store_id: str, site_id: str, tenant_id: str, minutes: int | None) -> dict[str, Any]:
    csites.get_site(site_id, store_id, tenant_id)                    # a stranger's site is a 404 first
    store_quota.enforce("site_schedule", tenant_id, store_id, SITE_SCHEDULE_LIMITS)
    return csites.set_schedule(site_id, store_id, tenant_id, minutes)


@router.patch("/stores/{store_id}/connected-sites/{site_id}/schedule", response_model=dict)
async def schedule_connected_site(store_id: str, site_id: str, body: ConnectedSiteSchedule,
                                  auth: AuthResult = OwnerDep):
    """Manual, hourly, every 6 hours or daily. A scheduled read is the same read as the button."""
    import asyncio
    with _site_errors():
        return await asyncio.to_thread(_site_schedule_blocking, store_id, site_id, auth.tenant_id,
                                       body.sync_interval_minutes)


def _site_diag_blocking(store_id: str, site_id: str, tenant_id: str) -> dict[str, Any]:
    csites.get_site(site_id, store_id, tenant_id)
    store_quota.enforce("site_diagnostics", tenant_id, store_id, SITE_DIAG_LIMITS)
    return csites.diagnostics(site_id, store_id, tenant_id)


@router.get("/stores/{store_id}/connected-sites/{site_id}/diagnostics", response_model=dict)
async def connected_site_diagnostics(store_id: str, site_id: str, auth: AuthResult = OwnerDep):
    """The last read: counts, field reason codes, freshness and quarantine reason. No feed text."""
    import asyncio
    with _site_errors():
        return await asyncio.to_thread(_site_diag_blocking, store_id, site_id, auth.tenant_id)


@router.delete("/stores/{store_id}/connected-sites/{site_id}", status_code=204)
async def delete_connected_site(store_id: str, site_id: str, auth: AuthResult = OwnerDep):
    import asyncio
    try:
        with _site_errors():
            await asyncio.to_thread(csites.delete_site, site_id, store_id, auth.tenant_id)
    finally:
        await asyncio.to_thread(ai_feeds.invalidate_store, store_id)


@router.get("/stores/{store_id}/connected-sites/{site_id}/items", response_model=dict)
async def list_connected_items(store_id: str, site_id: str, limit: int = 100, offset: int = 0,
                               auth: AuthResult = OwnerDep):
    import asyncio
    with _site_errors():
        return await asyncio.to_thread(csites.list_items, site_id, store_id, auth.tenant_id,
                                       limit=limit, offset=offset)


def _handoff_blocking(store_id: str, site_id: str, tenant_id: str, ext_id: str, qty: int) -> dict[str, Any]:
    store_quota.enforce("site_handoff", tenant_id, store_id, SITE_HANDOFF_LIMITS)
    return csites.build_handoff(site_id, store_id, tenant_id, ext_id, qty)


@router.get("/stores/{store_id}/connected-sites/{site_id}/handoff", response_model=dict)
async def connected_item_handoff(store_id: str, site_id: str, ext_id: str, quantity: int = 1,
                                 auth: AuthResult = OwnerDep):
    """A signed link to the client's own page. No order is created and no money moves.

    The product id is a query parameter: a feed id may contain slashes (a page URL), which a path
    segment cannot carry.
    """
    import asyncio
    with _site_errors():
        return await asyncio.to_thread(_handoff_blocking, store_id, site_id, auth.tenant_id, ext_id, quantity)


class ChatTurn(BaseModel):
    role: str = Field(pattern="^(user|assistant)$")
    content: str = Field(max_length=2_000)


class ConsultIn(BaseModel):
    messages: list[ChatTurn] = Field(min_length=1, max_length=20)


_SSE_END = "\n\n"  # an SSE event ends with a blank line


def _ui_stream(pieces: Iterator[str]) -> Iterator[str]:
    """
    The AI SDK UI message stream (v1): Server-Sent Events, one JSON part each.
    The portal reads it with `useChat`; the model, the allowance and the content
    screen stay here, so the browser holds no key and calls no model.
    """
    import json
    import uuid

    def part(obj: dict[str, Any]) -> str:
        return "data: " + json.dumps(obj, separators=(",", ":")) + _SSE_END

    text_id = uuid.uuid4().hex
    yield part({"type": "start"})
    yield part({"type": "text-start", "id": text_id})
    from warden.m2m_store import assist
    try:
        for piece in pieces:
            yield part({"type": "text-delta", "id": text_id, "delta": piece})
    except assist.AssistUnavailableError as exc:
        yield part({"type": "text-end", "id": text_id})
        yield part({"type": "error", "errorText": str(exc)})
        yield "data: [DONE]" + _SSE_END
        return
    yield part({"type": "text-end", "id": text_id})
    yield part({"type": "finish"})
    yield "data: [DONE]" + _SSE_END


@router.post("/assistant/chat", response_model=dict)
async def assistant_chat(body: ConsultIn, request: Request, auth: AuthResult = OwnerDep):
    """
    The seller consultant (R8.6b): one reply; the conversation stays in the browser.

    With `Accept: text/event-stream` the reply arrives as it is written, in the AI
    SDK UI message stream format. Every refusal (bad conversation, spent
    allowance, no key) is decided before the first byte and is an HTTP status in
    both forms.
    """
    import asyncio

    from fastapi.responses import StreamingResponse

    from warden.m2m_store import assist
    turns = [t.model_dump() for t in body.messages]
    streaming = "text/event-stream" in request.headers.get("accept", "")
    try:
        with _store_errors():
            if streaming:
                pieces = await asyncio.to_thread(assist.consult_stream, auth.tenant_id, turns)
            else:
                reply = await asyncio.to_thread(assist.consult, auth.tenant_id, turns)
    except assist.AssistBudgetError as exc:
        raise HTTPException(status_code=403, detail={"error": "ai_budget", "budget_usd": exc.budget}) from exc
    except assist.AssistUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if streaming:
        return StreamingResponse(_ui_stream(pieces), media_type="text/event-stream", headers={
            "Cache-Control": "no-cache, no-transform",
            "X-Accel-Buffering": "no",
            "x-vercel-ai-ui-message-stream": "v1",
        })
    return {"reply": reply}


class LabelUseIn(BaseModel):
    count: int = Field(ge=1, le=5_000)


@router.post("/labels/usage", response_model=dict)
async def use_labels(body: LabelUseIn, auth: AuthResult = OwnerDep):
    """Count labels about to be printed against the plan's monthly allowance (403 when over)."""
    try:
        return plans.take_labels(auth.tenant_id, body.count)
    except plans.PlanLimitError as exc:
        raise _plan_limit(exc) from exc


@router.post("/plan/trial", response_model=dict, status_code=201)
async def start_store_trial(auth: AuthResult = OwnerDep):
    """Start the caller's one trial of the paid plan. 409 once it has been used."""
    with _store_errors():
        return plans.start_trial(auth.tenant_id).as_dict()


@router.put("/admin/plans/{tenant_id}", response_model=dict, dependencies=[AdminDep])
async def grant_store_plan(tenant_id: str, body: PlanGrantIn):
    """Operator: put a named tenant on a plan (pilot and founding sellers)."""
    with _store_errors():
        return plans.grant_plan(tenant_id, body.plan, source=body.source,
                                actor="operator", days=body.days).as_dict()


@router.delete("/admin/plans/{tenant_id}", status_code=204, dependencies=[AdminDep])
async def revoke_store_plan(tenant_id: str):
    """Operator: return a tenant to the default plan. Its stores and products stay."""
    plans.revoke_plan(tenant_id, actor="operator")


@router.get("/admin/plans/{tenant_id}", response_model=dict, dependencies=[AdminDep])
async def read_store_plan(tenant_id: str):
    """Operator: a tenant's plan, usage and the audit trail of every change."""
    return plans.get_plan(tenant_id).as_dict() | {
        "usage": plans.usage(tenant_id),
        "history": plans.history(tenant_id),
    }


# ── AI discovery feeds (Task 11) ──────────────────────────────────────────────

AI_FEEDS_PUT_LIMITS = ((60, 20),)
AI_FEED_IP_LIMITS = ((60, 60),)      # per (client ip, slug)
AI_FEED_SLUG_LIMITS = ((60, 300),)   # per slug, all callers


def _bust_product(product_id: str) -> None:
    p = get_inventory().get_product(product_id)
    if p is not None and p.store_id:
        ai_feeds.invalidate_store(p.store_id)


class AiFeedsIn(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    ai_feeds_enabled: bool


@router.get("/stores/{store_id}/ai-feeds", response_model=dict)
async def get_ai_feeds(store_id: str, auth: AuthResult = OwnerDep):
    with _store_errors():
        return await asyncio.to_thread(ai_feeds.seller_view, store_id, auth.tenant_id)


@router.put("/stores/{store_id}/ai-feeds", response_model=dict)
async def put_ai_feeds(store_id: str, body: AiFeedsIn, auth: AuthResult = OwnerDep):
    def _go() -> dict[str, Any]:
        sf.get_store(store_id, auth.tenant_id)  # 404 for another tenant's store, before any count
        store_quota.enforce("ai_feeds_put", auth.tenant_id, store_id, AI_FEEDS_PUT_LIMITS)
        ai_feeds.set_enabled(store_id, auth.tenant_id, body.ai_feeds_enabled)
        ai_feeds.invalidate_store(store_id)
        return ai_feeds.seller_view(store_id, auth.tenant_id)
    with _store_errors():
        return await asyncio.to_thread(_go)


AI_FEEDS_REFRESH_LIMITS = ((60, 10),)
AI_FEEDS_READ_LIMITS = ((60, 60),)


@router.get("/stores/{store_id}/ai-feeds/diagnostics", response_model=dict)
async def get_ai_feed_diagnostics(store_id: str, page: int = Query(1, ge=1, le=1000),
                                  page_size: int = Query(20, ge=1, le=ai_feed_diagnostics.PAGE_MAX),
                                  auth: AuthResult = OwnerDep):
    """Why products are left out, the readiness checks, sizes and crawler counts. Nothing is fetched."""
    def _go() -> dict[str, Any]:
        sf.get_store(store_id, auth.tenant_id)
        store_quota.enforce("ai_feeds_read", auth.tenant_id, store_id, AI_FEEDS_READ_LIMITS)
        return ai_feed_diagnostics.diagnostics(store_id, auth.tenant_id, page, page_size)
    with _store_errors():
        return await asyncio.to_thread(_go)


@router.get("/stores/{store_id}/ai-feeds/preview/{kind}", response_model=dict)
async def get_ai_feed_preview(store_id: str, kind: str, auth: AuthResult = OwnerDep):
    def _go() -> dict[str, Any]:
        sf.get_store(store_id, auth.tenant_id)
        store_quota.enforce("ai_feeds_read", auth.tenant_id, store_id, AI_FEEDS_READ_LIMITS)
        return ai_feed_diagnostics.preview(store_id, auth.tenant_id, kind)
    with _store_errors():
        return await asyncio.to_thread(_go)


@router.post("/stores/{store_id}/ai-feeds/refresh", response_model=dict)
async def post_ai_feeds_refresh(store_id: str, auth: AuthResult = OwnerDep):
    def _go() -> dict[str, Any]:
        sf.get_store(store_id, auth.tenant_id)
        store_quota.enforce("ai_feeds_refresh", auth.tenant_id, store_id, AI_FEEDS_REFRESH_LIMITS)
        return ai_feed_diagnostics.refresh(store_id, auth.tenant_id)
    with _store_errors():
        return await asyncio.to_thread(_go)


def _public_feed(request: Request, slug: str, kind: str) -> Response:
    from warden.client_ip import get_client_ip

    ua = request.headers.get("user-agent", "")
    with telemetry.timed("feeds") as t:
        try:
            store_quota.enforce("ai_feed_ip", get_client_ip(request), slug, AI_FEED_IP_LIMITS)
            store_quota.enforce("ai_feed_slug", "public", slug, AI_FEED_SLUG_LIMITS)
        except store_quota.StoreQuotaError:
            telemetry.security_event(None, "rate_limit_429")  # the store is not confirmed yet
            raise
        try:
            entry = ai_feeds.render(slug, kind)
        except sf.StoreNotFoundError:
            telemetry.feed_request(None, kind, ua, "404")
            ai_feed_diagnostics.record_hit(slug, kind, ua, 404)
            raise
        t.store(slug)
        headers = {"ETag": entry["etag"], "Cache-Control": f"public, max-age={ai_feeds.CACHE_TTL}"}
        if request.headers.get("if-none-match", "").strip() == entry["etag"]:
            telemetry.feed_request(slug, kind, ua, "304")
            ai_feed_diagnostics.record_hit(slug, kind, ua, 304)
            return Response(status_code=304, headers=headers)
        telemetry.feed_request(slug, kind, ua, entry.get("cache", "miss"))
        ai_feed_diagnostics.record_hit(slug, kind, ua, 200)
        return Response(content=entry["body"], media_type=entry["content_type"], headers=headers)


@router.get("/storefront/{slug}/ai/{kind}", response_class=Response)
async def storefront_ai_feed(request: Request, slug: str, kind: str):
    """Public by protocol: 404 unless the store is open and the seller switched feeds on."""
    try:
        with _store_errors():
            return await asyncio.to_thread(_public_feed, request, slug, kind)
    except HTTPException as exc:
        if exc.status_code == 404:  # the contract: no body, nothing to tell a crawler
            return Response(status_code=404)
        raise


# ── Public sales agent and MCP (Task 12) ──────────────────────────────────────

class AgentChatIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    session_id: str = Field(..., pattern=sales_agent.SESSION_ID_RE)
    message: str = Field(..., min_length=1, max_length=500)
    currency: str | None = Field(default=None, pattern=r"^[A-Z]{3}$")
    max_price: float | None = Field(default=None, gt=0, allow_inf_nan=False)
    source_id: str | None = Field(default=None, pattern=widget_mod.SOURCE_ID_RE)  # set by the embedded widget


class AttributionIn(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)
    sw_handoff: str = Field(..., min_length=3, max_length=80)
    session_id: str = Field(..., pattern=sales_agent.SESSION_ID_RE)
    external_id: str = Field(..., min_length=1, max_length=160)
    source_id: str | None = Field(default=None, pattern=widget_mod.SOURCE_ID_RE)  # sw_src from the landing address
    quantity: int = Field(..., ge=1, le=50)
    order_total: float = Field(..., gt=0, allow_inf_nan=False)
    currency: str = Field(..., pattern=r"^[A-Z]{3}$")


class AgentCheckoutIn(BaseModel):
    """Lines carry a product id and a quantity and nothing else: a price here is a 422."""
    model_config = ConfigDict(extra="forbid")
    session_id: str = Field(..., pattern=sales_agent.SESSION_ID_RE)
    items: list[sales_agent.CheckoutLineInput] = Field(..., min_length=1, max_length=sales_agent.MAX_CART_LINES)
    source_id: str | None = Field(default=None, pattern=widget_mod.SOURCE_ID_RE)  # set by the embedded widget


MCP_MAX_BYTES = 64 * 1024


def agent_store(request: Request, slug: str) -> dict[str, Any]:
    """Gate, then limits. Runs before the body is validated: a hidden store answers 404 first.

    The gate is one indexed lookup (the store is open AND the seller switched feeds on); only then
    are the 20/min per (IP, store) and 120/min per store limits counted.
    """
    from warden.client_ip import get_client_ip

    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MCP_MAX_BYTES:
        raise HTTPException(status_code=413, detail="Request too large")
    try:
        store = ai_feeds.open_store(slug)
    except sf.StoreNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Not found") from exc
    try:
        store_quota.enforce("agent_ip", get_client_ip(request), slug, sales_agent.AGENT_IP_LIMITS)
        store_quota.enforce("agent_slug", "public", slug, sales_agent.AGENT_SLUG_LIMITS)
    except store_quota.StoreQuotaError as exc:
        telemetry.security_event(store["slug"], "rate_limit_429")
        raise HTTPException(status_code=429, detail=str(exc),
                            headers={"Retry-After": str(exc.retry_after)}) from exc
    return store


AgentStore = Depends(agent_store)


async def _agent_body(request: Request, model: type[Any]) -> Any:
    """Read the body only after the gate and the limits, counting real bytes, then validate it.

    FastAPI would decode a declared body model before running ``agent_store``, so a malformed or
    huge body to a hidden store would be read and answered (422) before the 404.
    """
    size, chunks = 0, []
    async for chunk in request.stream():
        size += len(chunk)
        if size > MCP_MAX_BYTES:
            raise HTTPException(status_code=413, detail="Request too large")
        chunks.append(chunk)
    try:
        return model.model_validate_json(b"".join(chunks))
    except ValueError as exc:  # pydantic.ValidationError is a ValueError
        raise HTTPException(status_code=422, detail="Invalid request body") from exc


@router.post("/storefront/{slug}/agent/chat", response_model=dict)
async def storefront_agent_chat(request: Request, slug: str, store: dict[str, Any] = AgentStore):
    with telemetry.timed("agent_chat", slug):
        return await _agent_chat(request, slug, store)


async def _agent_chat(request: Request, slug: str, store: dict[str, Any]):
    body: AgentChatIn = await _agent_body(request, AgentChatIn)

    origin, referer = request.headers.get("origin"), request.headers.get("referer")
    if body.source_id:  # a widget turn: the source must be this store's ACTIVE one, on its own domain
        try:
            await asyncio.to_thread(widget_mod.widget_site, store, body.source_id, origin, referer)
        except widget_mod.WidgetNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Not found") from exc

    def _go() -> dict[str, Any]:
        sales_agent.take_turn(slug, body.session_id)
        return sales_agent.respond(store, body.message, body.session_id, currency=body.currency,
                                   max_price=body.max_price, source_id=body.source_id)
    with _store_errors():
        out = await asyncio.to_thread(_go)
    return JSONResponse(out, headers=widget_mod.cors_headers(origin if body.source_id else None))


@router.post("/storefront/{slug}/agent/checkout-plan", response_model=dict)
async def storefront_agent_checkout_plan(request: Request, slug: str, store: dict[str, Any] = AgentStore):
    with telemetry.timed("agent_chat", slug):
        return await _agent_checkout_plan(request, slug, store)


async def _agent_checkout_plan(request: Request, slug: str, store: dict[str, Any]):
    body: AgentCheckoutIn = await _agent_body(request, AgentCheckoutIn)
    origin = request.headers.get("origin")
    if body.source_id:  # a widget call: this source, on its own domain, and only its own products
        try:
            await asyncio.to_thread(widget_mod.widget_site, store, body.source_id, origin,
                                    request.headers.get("referer"))
        except widget_mod.WidgetNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Not found") from exc
        if any(not ln.product_id.startswith(body.source_id + ":") for ln in body.items):
            raise HTTPException(status_code=422, detail="That product is not part of this source.")

    def _go() -> dict[str, Any]:
        return sales_agent.checkout_plan(store, body.session_id, body.items).model_dump()
    try:
        return JSONResponse(await asyncio.to_thread(_go),
                            headers=widget_mod.cors_headers(origin if body.source_id else None))
    except csites.SiteUnavailableError as exc:
        raise HTTPException(status_code=503, detail="Cart links are not available right now.") from exc
    except ValueError as exc:  # mixed sources, mixed currencies, unavailable product, short stock
        raise HTTPException(status_code=422, detail=ai_feeds.plain(str(exc), 200)) from exc


@router.post("/storefront/{slug}/mcp", response_model=None)
async def storefront_mcp(request: Request, slug: str, store: dict[str, Any] = AgentStore,
                         source_id: str | None = Query(None, pattern=widget_mod.SOURCE_ID_RE)):
    """Streamable-HTTP MCP, one JSON-RPC message per POST (batching was removed in 2025-06-18)."""
    with telemetry.timed("widget" if source_id else "mcp", slug):
        return await _storefront_mcp(request, slug, store, source_id)


async def _storefront_mcp(request: Request, slug: str, store: dict[str, Any], source_id: str | None):
    import json as _json

    origin = request.headers.get("origin")
    if source_id:  # the widget's WebMCP tools: same gate as its chat, and CORS only after it
        try:
            await asyncio.to_thread(widget_mod.widget_site, store, source_id, origin,
                                    request.headers.get("referer"))
        except widget_mod.WidgetNotFoundError as exc:
            raise HTTPException(status_code=404, detail="Not found") from exc
    cors = widget_mod.cors_headers(origin if source_id else None)

    raw = b""
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MCP_MAX_BYTES:
            raise HTTPException(status_code=413, detail="Request too large")
    try:
        doc = _json.loads(raw)
    except ValueError:
        return JSONResponse({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                            headers=cors)
    out = await asyncio.to_thread(sales_agent.handle_mcp, store, doc,
                                  channel="embed_widget" if source_id else "mcp_jsonrpc")
    if out is None:
        return Response(status_code=202, headers=cors)
    return JSONResponse(out, headers=cors)


def widget_store(request: Request, slug: str) -> dict[str, Any]:
    """Gate, then the widget limits (60/min per caller and store). A closed store is a 404 first."""
    from warden.client_ip import get_client_ip

    try:
        store = ai_feeds.open_store(slug)
    except sf.StoreNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Not found") from exc
    try:
        store_quota.enforce("widget_ip", get_client_ip(request), slug, widget_mod.WIDGET_IP_LIMITS)
        store_quota.enforce("widget_slug", "public", slug, widget_mod.WIDGET_SLUG_LIMITS)
    except store_quota.StoreQuotaError as exc:
        telemetry.security_event(store["slug"], "rate_limit_429")
        raise HTTPException(status_code=429, detail=str(exc),
                            headers={"Retry-After": str(exc.retry_after)}) from exc
    return store


WidgetStore = Depends(widget_store)


@router.get("/storefront/{slug}/widget/config.json", response_model=None)
async def storefront_widget_config(request: Request, slug: str, source_id: str = Query("", max_length=64),
                                   store: dict[str, Any] = WidgetStore):
    with telemetry.timed("widget", slug):
        return await _widget_config(request, store, source_id)


async def _widget_config(request: Request, store: dict[str, Any], source_id: str):
    origin = request.headers.get("origin")
    try:
        site = await asyncio.to_thread(widget_mod.widget_site, store, source_id, origin,
                                       request.headers.get("referer"))
    except widget_mod.WidgetNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Not found") from exc
    return JSONResponse(widget_mod.config(store, site), headers=widget_mod.cors_headers(origin)
                        | {"Cache-Control": "no-store"})


@router.get("/storefront/{slug}/widget.js", response_model=None)
async def storefront_widget_js(slug: str, store: dict[str, Any] = WidgetStore):
    with telemetry.timed("widget", slug):
        return _widget_js(store)


def _widget_js(store: dict[str, Any]) -> Response:
    try:
        body = widget_mod.script_for(store["slug"])
    except widget_mod.WidgetNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Not found") from exc
    return Response(body, media_type="application/javascript; charset=utf-8",
                    headers={"Cache-Control": "public, max-age=300", "X-Content-Type-Options": "nosniff"})


@router.post("/storefront/{slug}/agent/attribution/confirm", response_model=dict)
async def storefront_attribution_confirm(request: Request, slug: str, store: dict[str, Any] = WidgetStore):
    with telemetry.timed("attribution", slug):
        return await _attribution_confirm(request, slug, store)


async def _attribution_confirm(request: Request, slug: str, store: dict[str, Any]):
    body: AttributionIn = await _agent_body(request, AttributionIn)
    origin = request.headers.get("origin")

    def _go() -> tuple[bool, dict[str, Any]]:
        domain = attribution.source_domain(store["id"], body.external_id, body.source_id)
        host = widget_mod.request_host(origin, request.headers.get("referer"))
        if domain is not None and not widget_mod.host_matches(domain, host):
            raise LookupError  # a browser callback from a page that is not the source's domain
        # CORS is granted only to the one origin that was checked against a source's domain.
        known = domain is not None and host is not None
        return known, attribution.record(
            store, token=body.sw_handoff, session_id=body.session_id, external_id=body.external_id,
            quantity=body.quantity, order_total=body.order_total, currency=body.currency,
            secret=csites._handoff_key(), source_id=body.source_id)
    try:
        known, out = await asyncio.to_thread(_go)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail="Not found") from exc
    except csites.SiteUnavailableError as exc:
        raise HTTPException(status_code=503, detail="Attribution is not available right now.") from exc
    except ValueError as exc:  # the token or the amount; the code names the reason, never the secret
        raise HTTPException(status_code=422, detail=ai_feeds.plain(str(exc), 60)) from exc
    if out.get("recorded"):  # a replayed token answers already_recorded and is not a second conversion
        telemetry.conversion(slug)
    return JSONResponse(out, headers=widget_mod.cors_headers(origin if known else None))


@router.get("/stores/{store_id}/agent-sales/summary", response_model=dict)
async def agent_sales_summary(store_id: str, request: Request, auth: AuthResult = OwnerDep,
                              window: Literal["24h", "7d", "30d"] | None = Query(None)):
    # Order counts follow the order list's scope: a read-only catalog key does not get them.
    scopes = getattr(request.state, "key_scopes", None)  # None: a portal session or gateway key
    orders = scopes is None or "store:write" in scopes
    def _go() -> dict[str, Any]:
        sf.get_store(store_id, auth.tenant_id)  # 404 for another tenant's store
        tenant = auth.tenant_id
        last = int(time.time()) // 3600
        since = (last - 24) * 3600  # the oldest, partial hour is inside the 24 h
        events = sales_agent.hourly(store_id, tenant, since)
        conversions = attribution.hourly(store_id, tenant, since)
        series = [{"hour_start_unix": h * 3600,
                   **{k: events.get(h, {}).get(k, 0) for k in ("search", "handoff", "native_quote", "mcp")},
                   "conversions": conversions.get(h, 0)} for h in range(last - 24, last + 1)]
        out = (sales_agent.summary(store_id, tenant) | attribution.summary(store_id, tenant)
               | (orq.live_counts(store_id, tenant) if orders else {}) | {"hourly": series})
        if window:  # the Sales Agent workbench: readiness, funnel, attribution and demand gaps
            workbench = sales_workbench.window_figures(store_id, tenant, window)
            if not orders:  # a read-only catalog key gets no order figures
                for key in ("native_checkout_sessions", "paid_agent_orders", "paid_agent_volume_minor"):
                    workbench["funnel"].pop(key)
            out["workbench"] = workbench
        return out
    with _store_errors():
        return await asyncio.to_thread(_go)


# ── Sales Agent workbench: a signed-in owner or admin only, never an API key ─

def _agent_owner(user: Any, *, write: bool = False) -> str:
    if write and user.role not in _WRITER_ROLES:
        raise HTTPException(status_code=403, detail="The sales agent settings need an owner or admin")
    return user.tenant_id


@router.get("/stores/{store_id}/sales-agent/config", response_model=dict)
async def get_sales_agent_config(store_id: str, user: Any = Depends(require_portal_session)):
    with _store_errors():
        return await asyncio.to_thread(sales_workbench.get_config, store_id, _agent_owner(user))


@router.put("/stores/{store_id}/sales-agent/config", response_model=dict)
async def put_sales_agent_config(store_id: str, body: sales_workbench.SalesAgentConfig, request: Request,
                                 user: Any = Depends(require_portal_session)):
    from warden.client_ip import get_client_ip

    tenant = _agent_owner(user, write=True)

    def _go() -> dict[str, Any]:
        sf.get_store(store_id, tenant)  # 404 before anything is counted
        store_quota.enforce("agent_config", tenant, store_id, ((60, 20),))
        out = sales_workbench.put_config(store_id, tenant, body)
        account_security.record_event(tenant, user.user_id, "store.sales_agent_config_updated",
                                      account_security.Client(
            device_label=account_security.device_label(request.headers.get("User-Agent", "")),
            masked_ip=account_security.mask_ip(get_client_ip(request))))
        return out
    with _store_errors():
        return await asyncio.to_thread(_go)


@router.post("/stores/{store_id}/sales-agent/mcp-probe", response_model=dict)
async def sales_agent_mcp_probe(store_id: str, user: Any = Depends(require_portal_session)):
    tenant = _agent_owner(user, write=True)

    def _go() -> dict[str, Any]:
        sf.get_store(store_id, tenant)
        store_quota.enforce("agent_probe", tenant, store_id, ((60, 20),))
        return sales_workbench.mcp_probe(store_id, tenant)
    with _store_errors():
        return await asyncio.to_thread(_go)


@router.post("/stores/{store_id}/sales-agent/attribution-dry-run", response_model=dict)
async def sales_agent_attribution_dry_run(store_id: str, payload: dict[str, Any],
                                          user: Any = Depends(require_portal_session)):
    """Check a sample confirm body against the live schema. The signature is not checked and nothing
    is counted, so a real handoff token is not used up."""
    tenant = _agent_owner(user, write=True)

    def _go() -> dict[str, Any]:
        sf.get_store(store_id, tenant)
        store_quota.enforce("agent_dry_run", tenant, store_id, ((60, 20),))
        try:
            AttributionIn.model_validate(payload)
        except ValueError as exc:  # field and reason only, never the value sent
            errors = [{"field": ".".join(str(x) for x in e["loc"]), "problem": e["msg"]}
                      for e in getattr(exc, "errors", list)()]
            return {"valid": False, "errors": errors[:20], "signature_checked": False}
        return {"valid": True, "errors": [], "signature_checked": False}
    with _store_errors():
        return await asyncio.to_thread(_go)


@router.post("/stores/{store_id}/sales-agent/sandbox-turn", response_model=dict)
async def sales_agent_sandbox_turn(store_id: str, body: sales_workbench.SandboxIn,
                                   user: Any = Depends(require_portal_session)):
    tenant = _agent_owner(user, write=True)

    def _go() -> dict[str, Any]:
        sf.get_store(store_id, tenant)
        store_quota.enforce("agent_sandbox", tenant, store_id, ((60, 30),))
        return sales_workbench.sandbox_turn(store_id, tenant, body)
    with _store_errors():
        return await asyncio.to_thread(_go)


# ── Plan, usage and billing details (Task 16B) ───────────────────────────────

@router.get("/billing/summary", response_model=dict, summary="Plan, usage meters and billing details")
async def get_billing_summary(user: Any = Depends(require_portal_session)):
    return await asyncio.to_thread(scoped.billing_summary, user.tenant_id)


@router.put("/billing/tax-profile", response_model=dict, summary="Save the billing and tax details")
async def put_tax_profile(body: scoped.BillingTaxProfileUpdate,
                          user: Any = Depends(require_portal_session)):
    if user.role not in _WRITER_ROLES:
        raise HTTPException(status_code=403, detail="Billing details need an owner or admin")
    with _store_errors():
        store_quota.enforce("tax-profile", user.tenant_id, "-", ((60, 20),))
    return await asyncio.to_thread(scoped.save_profile, user.tenant_id, body)


# ── Hosted checkout on the seller's own payment account (Task 18) ─────────────

def _checkout_refusal(exc: native_checkout.CheckoutError) -> HTTPException:
    if exc.status == 404:
        return HTTPException(status_code=404, detail="Not found")
    return HTTPException(status_code=exc.status, detail={"code": exc.code, "message": exc.message})


def _checkout_limit(store: dict[str, Any], scope: str, who: str, per_minute: int) -> None:
    try:
        store_quota.enforce(scope, who, store["slug"], ((60, per_minute),))
    except store_quota.StoreQuotaError as exc:
        telemetry.security_event(store["slug"], "rate_limit_429")
        raise HTTPException(status_code=429, detail=str(exc),
                            headers={"Retry-After": str(exc.retry_after)}) from exc


def checkout_store(request: Request, slug: str) -> dict[str, Any]:
    """A visible store that takes payments, else a bare 404 before any body is read."""
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MCP_MAX_BYTES:
        raise HTTPException(status_code=413, detail="Request too large")
    try:
        store = sf.get_public_store(slug)
    except sf.StoreNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Not found") from exc
    if not native_checkout.enabled(store["id"]):
        raise HTTPException(status_code=404, detail="Not found")
    return store


CheckoutStore = Depends(checkout_store)


@router.post("/storefront/{slug}/checkout/sessions", response_model=dict, status_code=201)
async def create_checkout_session(request: Request, slug: str, store: dict[str, Any] = CheckoutStore):
    from warden.client_ip import get_client_ip

    _checkout_limit(store, "checkout_ip", get_client_ip(request), 20)
    _checkout_limit(store, "checkout_slug", "public", 120)
    body: native_checkout.SessionIn = await _agent_body(request, native_checkout.SessionIn)
    try:
        with _store_errors():
            return await asyncio.to_thread(native_checkout.create_session, store, body)
    except native_checkout.CheckoutError as exc:
        raise _checkout_refusal(exc) from exc


@router.post("/storefront/{slug}/checkout/status", response_model=dict)
async def checkout_session_status(request: Request, slug: str):
    """Also after the seller switched checkout off: a buyer can still see their own order."""
    from warden.client_ip import get_client_ip

    try:
        store = sf.get_public_store(slug)
    except sf.StoreNotFoundError as exc:
        raise HTTPException(status_code=404, detail="Not found") from exc
    _checkout_limit(store, "checkout_status", get_client_ip(request), 60)
    body: native_checkout.StatusIn = await _agent_body(request, native_checkout.StatusIn)
    try:
        return await asyncio.to_thread(native_checkout.status, store["id"], body)
    except native_checkout.CheckoutError as exc:
        raise _checkout_refusal(exc) from exc


@router.post("/storefront/{slug}/webhooks/{provider}", response_model=dict)
async def checkout_webhook(request: Request, slug: str, provider: str):
    """The only thing that marks an order paid. The signature is checked over the raw bytes."""
    from warden.client_ip import get_client_ip

    size, chunks = 0, []
    async for chunk in request.stream():
        size += len(chunk)
        if size > native_checkout.MAX_WEBHOOK_BYTES:
            raise HTTPException(status_code=413, detail="Request too large")
        chunks.append(chunk)
    # Per caller only: a shared quota would let unsigned traffic block the provider's callbacks.
    await asyncio.to_thread(  # the quota store is a synchronous Redis client
        _checkout_limit, {"slug": "_all"}, "checkout_webhook", get_client_ip(request), 600)  # one bucket per caller
    try:
        return await asyncio.to_thread(
            native_checkout.handle_webhook, slug, provider, b"".join(chunks), request.headers)
    except native_checkout.CheckoutError as exc:
        raise _checkout_refusal(exc) from exc

# ── Regional 3PL fulfillment (Task 20) ────────────────────────────────────────

WAREHOUSE_WRITE_LIMITS = ((60, 20),)
THREEPL_SYNC_LIMITS = ((60, 10),)


class RerouteIn(BaseModel):
    warehouse_id: str = Field(default="", max_length=64)


async def _3pl(fn: Any, *args: Any, limit: tuple[str, str, str, Any] | None = None) -> Any:
    try:
        with _store_errors():
            if limit:
                await asyncio.to_thread(store_quota.enforce, *limit)
            return await asyncio.to_thread(fn, *args)
    except fulfillment_3pl.FulfillmentError as exc:
        raise HTTPException(exc.status, {"code": exc.code, "message": exc.message}) from exc


@router.get("/stores/{store_id}/warehouses", response_model=list[dict])
async def list_warehouses(store_id: str, auth: AuthResult = OwnerDep):
    return await _3pl(fulfillment_3pl.list_warehouses, store_id, auth.tenant_id)


@router.post("/stores/{store_id}/warehouses", response_model=dict, status_code=201)
async def create_warehouse(store_id: str, body: fulfillment_3pl.WarehouseIn, auth: AuthResult = OwnerDep):
    return await _3pl(fulfillment_3pl.create_warehouse, store_id, auth.tenant_id, body,
                      limit=("3pl_write", auth.tenant_id, store_id, WAREHOUSE_WRITE_LIMITS))


@router.patch("/stores/{store_id}/warehouses/{warehouse_id}", response_model=dict)
async def update_warehouse(store_id: str, warehouse_id: str, body: fulfillment_3pl.WarehousePatch,
                           auth: AuthResult = OwnerDep):
    return await _3pl(fulfillment_3pl.update_warehouse, warehouse_id, store_id, auth.tenant_id, body,
                      limit=("3pl_write", auth.tenant_id, store_id, WAREHOUSE_WRITE_LIMITS))


@router.delete("/stores/{store_id}/warehouses/{warehouse_id}", status_code=204)
async def delete_warehouse(store_id: str, warehouse_id: str, auth: AuthResult = OwnerDep) -> None:
    await _3pl(fulfillment_3pl.delete_warehouse, warehouse_id, store_id, auth.tenant_id)


@router.post("/stores/{store_id}/warehouses/{warehouse_id}/sync-catalog", response_model=dict)
async def sync_warehouse_catalog(store_id: str, warehouse_id: str, auth: AuthResult = OwnerDep):
    return await _3pl(fulfillment_3pl.sync_catalog, warehouse_id, store_id, auth.tenant_id,
                      limit=("3pl_sync", auth.tenant_id, store_id, THREEPL_SYNC_LIMITS))


@router.post("/stores/{store_id}/warehouses/{warehouse_id}/sync-inventory", response_model=dict)
async def sync_warehouse_inventory(store_id: str, warehouse_id: str, auth: AuthResult = OwnerDep):
    return await _3pl(fulfillment_3pl.sync_inventory, warehouse_id, store_id, auth.tenant_id,
                      limit=("3pl_sync", auth.tenant_id, store_id, THREEPL_SYNC_LIMITS))


@router.get("/stores/{store_id}/inventory-matrix", response_model=dict)
async def get_inventory_matrix(store_id: str, auth: AuthResult = OwnerDep):
    return await _3pl(fulfillment_3pl.inventory_matrix, store_id, auth.tenant_id)


@router.put("/stores/{store_id}/inventory-matrix", response_model=dict)
async def put_inventory_matrix(store_id: str, body: fulfillment_3pl.MatrixIn, auth: AuthResult = OwnerDep):
    try:
        return await _3pl(fulfillment_3pl.put_matrix, store_id, auth.tenant_id, body,
                          limit=("3pl_write", auth.tenant_id, store_id, WAREHOUSE_WRITE_LIMITS))
    finally:
        if body.sync_store_stock:
            await asyncio.to_thread(ai_feeds.invalidate_tenant, auth.tenant_id)


@router.get("/stores/{store_id}/inbounds", response_model=list[dict])
async def list_inbounds(store_id: str, auth: AuthResult = OwnerDep):
    return await _3pl(fulfillment_3pl.list_inbounds, store_id, auth.tenant_id)


@router.post("/stores/{store_id}/inbounds", response_model=dict)
async def save_inbound(store_id: str, body: fulfillment_3pl.InboundIn, auth: AuthResult = OwnerDep):
    return await _3pl(fulfillment_3pl.save_inbound, store_id, auth.tenant_id, body,
                      limit=("3pl_write", auth.tenant_id, store_id, WAREHOUSE_WRITE_LIMITS))


@router.get("/stores/{store_id}/shipments", response_model=list[dict])
async def list_shipments(store_id: str, auth: AuthResult = OwnerDep):
    return await _3pl(fulfillment_3pl.list_shipments, store_id, auth.tenant_id)


@router.post("/stores/{store_id}/shipments/{shipment_id}/retry-or-reroute", response_model=dict)
async def retry_shipment(store_id: str, shipment_id: str, body: RerouteIn, auth: AuthResult = OwnerDep):
    return await _3pl(fulfillment_3pl.retry_or_reroute, shipment_id, store_id, auth.tenant_id,
                      body.warehouse_id, limit=("3pl_sync", auth.tenant_id, store_id, THREEPL_SYNC_LIMITS))


class CancelShipmentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    restock: bool = False  # put the order's units back on sale; off when the seller ships it another way


@router.post("/stores/{store_id}/shipments/{shipment_id}/cancel", response_model=dict)
async def cancel_shipment(store_id: str, shipment_id: str, body: CancelShipmentIn | None = None,
                          auth: AuthResult = OwnerDep):
    return await _3pl(fulfillment_3pl.cancel_shipment, shipment_id, store_id, auth.tenant_id,
                      bool(body and body.restock),
                      limit=("3pl_sync", auth.tenant_id, store_id, THREEPL_SYNC_LIMITS))


@router.post("/storefront/{slug}/webhooks/3pl/{warehouse_id}", response_model=dict)
async def fulfillment_webhook(request: Request, slug: str, warehouse_id: str):
    """A warehouse system reporting a status. The signature over the raw body is the authentication."""
    from warden.client_ip import get_client_ip
    chunks: list[bytes] = []
    size = 0
    async for chunk in request.stream():  # bounded as it arrives, not after
        size += len(chunk)
        if size > fulfillment_3pl.MAX_WEBHOOK_BYTES:
            raise HTTPException(status_code=413, detail="Payload too large")
        chunks.append(chunk)
    await asyncio.to_thread(_checkout_limit, {"slug": "_all"}, "3pl_webhook", get_client_ip(request), 600)
    return await _3pl(fulfillment_3pl.handle_webhook, slug, warehouse_id, b"".join(chunks), request.headers)


def _register_route_modules() -> None:
    """Route modules that register on ``router`` with this module's owner dependency, so they are
    imported after both exist (an import at the top would be circular)."""
    importlib.import_module("warden.m2m_store.api_help_assistant")  # registers its routes


_register_route_modules()
