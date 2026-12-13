"""
warden/m2m_store/variants.py
────────────────────────────
Task 19A: product variants, the inline identifier edit and "duplicate product".

A variant is a feed row of its parent (``item_group_id``), with its own price,
stock and codes. It cannot be ordered on its own: checkout, order requests and
stock reservations all work on the parent product, so nothing here may be read
as "buyable".

Every read and write is scoped by (tenant, store, product); another seller's
row is a ``StoreNotFoundError`` (404).
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from warden.db.ddl_registry import register

from . import agentic_profile as agentic
from . import gtin as gtin_mod
from . import storefront as sf
from .inventory import _conn, _db_lock, get_inventory
from .models import PriceIn, Product
from .security import PromptInjectionError, validate_content_string

MAX_VARIANTS = 50

_DDL = """
    CREATE TABLE IF NOT EXISTS m2m_product_variants (
        id                TEXT PRIMARY KEY,
        tenant_id         TEXT NOT NULL,
        store_id          TEXT NOT NULL,
        parent_product_id TEXT NOT NULL,
        option_summary    TEXT NOT NULL,
        attributes_json   TEXT NOT NULL DEFAULT '{}',
        sku               TEXT NOT NULL DEFAULT '',
        gtin              TEXT NOT NULL DEFAULT '',
        price_minor       INTEGER NOT NULL,
        currency          TEXT NOT NULL,
        stock_qty         INTEGER NOT NULL DEFAULT 0,
        is_active         INTEGER NOT NULL DEFAULT 1,
        sort_order        INTEGER NOT NULL DEFAULT 0,
        created_at        TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_m2m_variants_parent
        ON m2m_product_variants(tenant_id, store_id, parent_product_id);
"""
register("m2m_store", "product_variants", _DDL)

PURGE_SQL = {"product_variants": "DELETE FROM m2m_product_variants WHERE tenant_id=?"}

_SKU = r"^[A-Za-z0-9._\-/ ]{0,64}$"
_FNSKU = re.compile(r"^[0-9A-Z]{10}$")


class ConflictError(ValueError):
    """The request is well formed but cannot be applied (409)."""


class VariantIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    option_summary: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=120)]
    attributes: dict[str, str] = Field(default_factory=dict, max_length=10)
    sku: str = Field(default="", pattern=_SKU)
    gtin: str = Field(default="", max_length=20)
    price_minor: int = Field(ge=1, le=10**10)
    stock_qty: int = Field(default=0, ge=0, le=1_000_000)
    is_active: bool = True
    sort_order: int = Field(default=0, ge=0, le=1000)


class VariantPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    option_summary: str | None = None
    attributes: dict[str, str] | None = None
    sku: str | None = None
    gtin: str | None = None
    price_minor: int | None = None
    stock_qty: int | None = None
    is_active: bool | None = None
    sort_order: int | None = None


class IdentifierIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identifier_type: Literal["NONE", "GTIN", "EAN", "UPC", "MPN", "SKU", "FNSKU"]
    identifier_value: str = Field(default="", max_length=64)


def owned(store_id: str, product_id: str, tenant_id: str) -> Product:
    """The caller's live product in the caller's store, or 404."""
    sf.get_store(store_id, tenant_id)
    product = sf._owned_product(product_id, tenant_id)
    if product.store_id != store_id:
        raise sf.StoreNotFoundError("product")
    return product


def _row(r: Any) -> dict[str, Any]:
    return {"id": r["id"], "parent_product_id": r["parent_product_id"], "option_summary": r["option_summary"],
            "attributes": json.loads(r["attributes_json"]), "sku": r["sku"], "gtin": r["gtin"],
            "price_minor": r["price_minor"], "currency": r["currency"], "stock_qty": r["stock_qty"],
            "in_stock": r["stock_qty"] > 0, "is_active": bool(r["is_active"]), "sort_order": r["sort_order"],
            "created_at": r["created_at"]}


_ORDER = " ORDER BY sort_order, created_at, id"


def by_parent(store_id: str, tenant_id: str) -> dict[str, list[dict[str, Any]]]:
    """Every variant of one store, grouped by parent product."""
    with _db_lock, _conn() as con:
        rows = con.execute("SELECT * FROM m2m_product_variants WHERE tenant_id=? AND store_id=?" + _ORDER,
                           (tenant_id, store_id)).fetchall()
    out: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        out.setdefault(r["parent_product_id"], []).append(_row(r))
    return out


def list_variants(store_id: str, product_id: str, tenant_id: str) -> list[dict[str, Any]]:
    owned(store_id, product_id, tenant_id)
    return by_parent(store_id, tenant_id).get(product_id, [])


def _screen(*texts: str) -> None:
    for text in texts:
        try:
            validate_content_string(text or "", "text")
        except PromptInjectionError as exc:
            raise sf.StoreInvalidError(str(exc)) from exc


def gtin_in_use(tenant_id: str, code: str, *, product_id: str = "", variant_id: str = "") -> bool:
    """A live product, or a variant of one, already carries this GTIN."""
    if not code:
        return False
    if gtin_mod.taken_by(tenant_id, code, product_id):
        return True
    with _db_lock, _conn() as con:
        row = con.execute(
            "SELECT v.id FROM m2m_product_variants v JOIN m2m_products p ON p.id = v.parent_product_id"
            " WHERE v.tenant_id=? AND v.gtin=? AND v.id<>?"
            " AND COALESCE(json_extract(p.data_json,'$.deleted_at'),'')=''",
            (tenant_id, code, variant_id)).fetchone()
    return row is not None


# "No live product and no live variant of this seller has the GTIN", inside the write itself.
_GTIN_FREE = (
    "(?='' OR (NOT EXISTS (SELECT 1 FROM m2m_products WHERE json_extract(data_json,'$.tenant_id')=?"
    " AND json_extract(data_json,'$.gtin')=? AND COALESCE(json_extract(data_json,'$.deleted_at'),'')='')"
    " AND NOT EXISTS (SELECT 1 FROM m2m_product_variants o JOIN m2m_products op ON op.id=o.parent_product_id"
    " WHERE o.tenant_id=? AND o.gtin=? AND o.id<>? AND COALESCE(json_extract(op.data_json,'$.deleted_at'),'')='')))")


def _gtin_args(tenant_id: str, code: str, variant_id: str = "") -> tuple[str, ...]:
    return (code, tenant_id, code, tenant_id, code, variant_id)


def _checked(body: VariantIn, tenant_id: str, variant_id: str = "") -> VariantIn:
    _screen(body.option_summary, body.sku, *body.attributes.keys(), *body.attributes.values())
    if any(len(k) > 40 or len(v) > 80 for k, v in body.attributes.items()):
        raise sf.StoreInvalidError("An attribute name is at most 40 characters and its value 80.")
    try:
        code = gtin_mod.normalize(body.gtin)
    except gtin_mod.GtinError as exc:
        raise sf.StoreInvalidError(str(exc)) from exc
    if gtin_in_use(tenant_id, code, variant_id=variant_id):
        raise ConflictError("Another of your products already has this GTIN.")
    return body.model_copy(update={"gtin": code})


def create_variant(store_id: str, product_id: str, tenant_id: str, body: VariantIn) -> dict[str, Any]:
    owned(store_id, product_id, tenant_id)
    body = _checked(body, tenant_id)
    currency = sf.get_store(store_id, tenant_id)["default_currency"]
    vid = uuid.uuid4().hex
    with _db_lock, _conn() as con:
        # One statement: the cap, the GTIN and a parent that still exists (not deleted or purged).
        cur = con.execute(
            "INSERT INTO m2m_product_variants(id, tenant_id, store_id, parent_product_id, option_summary,"
            " attributes_json, sku, gtin, price_minor, currency, stock_qty, is_active, sort_order, created_at)"
            " SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM m2m_product_variants"
            " WHERE tenant_id=? AND parent_product_id=?) < ?"
            " AND EXISTS (SELECT 1 FROM m2m_products WHERE id=? AND json_extract(data_json,'$.tenant_id')=?"
            " AND COALESCE(json_extract(data_json,'$.deleted_at'),'')='')"
            " AND " + _GTIN_FREE,
            (vid, tenant_id, store_id, product_id, body.option_summary, json.dumps(body.attributes),
             body.sku, body.gtin, body.price_minor, currency, body.stock_qty, int(body.is_active),
             body.sort_order, datetime.now(UTC).isoformat(), tenant_id, product_id, MAX_VARIANTS,
             product_id, tenant_id, *_gtin_args(tenant_id, body.gtin)))
    if cur.rowcount != 1:
        owned(store_id, product_id, tenant_id)  # 404 when the product went away
        if gtin_in_use(tenant_id, body.gtin):
            raise ConflictError("Another of your products already has this GTIN.")
        raise ConflictError(f"A product has at most {MAX_VARIANTS} variants.")
    return get_variant(store_id, product_id, tenant_id, vid)


def get_variant(store_id: str, product_id: str, tenant_id: str, variant_id: str) -> dict[str, Any]:
    owned(store_id, product_id, tenant_id)
    with _db_lock, _conn() as con:
        r = con.execute("SELECT * FROM m2m_product_variants WHERE id=? AND tenant_id=? AND store_id=?"
                        " AND parent_product_id=?", (variant_id, tenant_id, store_id, product_id)).fetchone()
    if r is None:
        raise sf.StoreNotFoundError("variant")
    return _row(r)


def update_variant(store_id: str, product_id: str, tenant_id: str, variant_id: str,
                   patch: VariantPatch) -> dict[str, Any]:
    now = get_variant(store_id, product_id, tenant_id, variant_id)
    merged = {k: now[k] for k in VariantIn.model_fields} | patch.model_dump(exclude_none=True)
    try:
        body = VariantIn(**merged)
    except ValueError as exc:
        raise sf.StoreInvalidError("Check the variant fields.") from exc
    body = _checked(body, tenant_id, variant_id)
    # Write only what the patch supplies: a price edit must not put back an older stock count.
    values = body.model_dump()
    values["is_active"], values["attributes"] = int(body.is_active), json.dumps(body.attributes)
    names = list(patch.model_dump(exclude_none=True))
    if names:
        sets = ", ".join(f"{'attributes_json' if n == 'attributes' else n}=?" for n in names)
        sql = f"UPDATE m2m_product_variants SET {sets} WHERE id=? AND tenant_id=?"
        args = [values[n] for n in names] + [variant_id, tenant_id]
        if "gtin" in names:
            sql += " AND " + _GTIN_FREE
            args += _gtin_args(tenant_id, body.gtin, variant_id)
        with _db_lock, _conn() as con:
            changed = con.execute(sql, args).rowcount
        if not changed and "gtin" in names and gtin_in_use(tenant_id, body.gtin, variant_id=variant_id):
            raise ConflictError("Another of your products already has this GTIN.")
    return get_variant(store_id, product_id, tenant_id, variant_id)


def delete_variant(store_id: str, product_id: str, tenant_id: str, variant_id: str) -> None:
    get_variant(store_id, product_id, tenant_id, variant_id)
    with _db_lock, _conn() as con:
        con.execute("DELETE FROM m2m_product_variants WHERE id=? AND tenant_id=?", (variant_id, tenant_id))


def wipe_store(store_id: str) -> None:
    with _db_lock, _conn() as con:
        con.execute("DELETE FROM m2m_product_variants WHERE store_id=?", (store_id,))


def export_store(store_id: str, tenant_id: str) -> dict[str, Any]:
    return {"product_variants": [v for rows in by_parent(store_id, tenant_id).values() for v in rows]}


def _set_fields(product_id: str, tenant_id: str, **fields: str) -> None:
    """Change named fields only, so a concurrent stock change is never written back."""
    with _db_lock, _conn() as con:
        for name, value in fields.items():
            con.execute("UPDATE m2m_products SET data_json=json_set(data_json, ?, ?) WHERE id=?"
                        " AND json_extract(data_json,'$.tenant_id')=?",
                        (f"$.{name}", value, product_id, tenant_id))


def set_identifier(store_id: str, product_id: str, tenant_id: str, body: IdentifierIn) -> dict[str, Any]:
    """Keep the product's codes and its AI profile saying the same thing."""
    product = owned(store_id, product_id, tenant_id)
    kind, raw = body.identifier_type, body.identifier_value.strip()
    if kind != "NONE" and not raw:
        raise sf.StoreInvalidError("Enter a value for this identifier.")
    fields: dict[str, str] = {}
    profile: tuple[str, str] | None = None
    if kind in ("GTIN", "EAN", "UPC"):
        try:
            code = gtin_mod.normalize(raw)
        except gtin_mod.GtinError as exc:
            raise sf.StoreInvalidError(str(exc)) from exc
        if kind == "UPC" and len(code) != 12:
            raise sf.StoreInvalidError("UPC-A has exactly 12 digits (keep leading zeros).")
        if kind == "EAN" and len(code) not in (8, 13):
            raise sf.StoreInvalidError("EAN has 8 or 13 digits.")
        if gtin_in_use(tenant_id, code, product_id=product_id):
            raise ConflictError("Another of your products already has this GTIN.")
        fields, profile = {"gtin": code}, ("GTIN", code)
    elif kind == "FNSKU":
        code = raw.upper()
        if not _FNSKU.match(code):
            raise sf.StoreInvalidError("An Amazon FNSKU is 10 letters and digits (for example X00...).")
        fields = {"fnsku": code}
    elif kind in ("SKU", "MPN"):
        if not re.match(_SKU, raw):
            raise sf.StoreInvalidError(f"{kind} has up to 64 letters, digits, spaces and . _ - /")
        _screen(raw)
        fields = {"sku": raw} if kind == "SKU" else {}
        profile = (kind, raw)
    else:
        fields, profile = {"gtin": ""}, ("NONE", "")
    if profile is not None:
        saved = agentic.get_profile(product_id, tenant_id)
        current = agentic.ProfileIn(**saved["profile"])
        agentic.put_profile(product_id, tenant_id, current.model_copy(
            update={"identifier_type": profile[0], "identifier_value": profile[1]}))
    _set_fields(product.id, tenant_id, **fields)
    fresh = owned(store_id, product_id, tenant_id)
    return {"identifier_type": kind, "identifier_value": fields.get("gtin") or fields.get("fnsku") or raw,
            "symbology": gtin_mod.kind(fresh.gtin), "gtin": fresh.gtin, "sku": fresh.sku, "fnsku": fresh.fnsku}


def duplicate(store_id: str, product_id: str, tenant_id: str) -> dict[str, str]:
    """A hidden copy with no codes, stock, photos or variants: those belong to one item."""
    source = owned(store_id, product_id, tenant_id)
    copy = source.model_copy(update={
        "id": "", "name": f"{source.name} (Copy)", "gtin": "", "fnsku": "", "sku": "",
        "stock": 0, "reserved": 0, "active": False})
    saved = get_inventory().add_product(copy, tenant_id=tenant_id)  # the plan limit applies here
    prices = [PriceIn(currency=p["currency"], amount_minor=p["amount_minor"]) for p in sf.get_prices(source.id)]
    if prices:
        sf.set_prices(saved.id, tenant_id, prices)
    original = agentic.get_profile(source.id, tenant_id)
    if original["saved"]:
        profile = agentic.ProfileIn(**original["profile"])
        agentic.put_profile(saved.id, tenant_id, profile.model_copy(
            update={"identifier_type": "NONE", "identifier_value": ""}))
    return {"id": saved.id, "name": saved.name}
