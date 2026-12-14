"""Task 19B: the catalog list with filters and totals, bulk actions, CSV in and out."""
from __future__ import annotations

import csv
import io
import json
import re
import uuid
from decimal import Decimal, InvalidOperation
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from . import agentic_profile as agentic
from . import ai_feeds, plans, variants
from . import categories as cat
from . import gtin as gtin_mod
from . import storefront as sf
from .inventory import _STOCK, _db_lock, _now_iso
from .models import MINOR_DIGITS, Product, to_minor
from .security import PromptInjectionError, validate_content_string

MAX_CSV_BYTES = 2 * 1024 * 1024
MAX_CSV_ROWS = 500
_DANGEROUS = ("=", "+", "-", "@", "\t", "\r", "\n")
COLUMNS = ("sku", "name", "description", "price_usd", "stock", "gtin", "compare_at_price", "weight_grams",
           "low_stock_threshold", "feed_visibility")
EXPORT_COLUMNS = ("id", *COLUMNS, "active", "brand", "english_title", "english_summary")


class BulkIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["assign_category", "unassign_category", "set_feed_visibility", "adjust_stock", "delete"]
    product_ids: list[str] = Field(min_length=1, max_length=100)
    category_id: str = Field(default="", max_length=64)
    feed_visibility: Literal["AUTO", "INCLUDED", "EXCLUDED"] | None = None
    delta: int | None = Field(default=None, ge=-1_000_000, le=1_000_000)


class ImportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    csv: str = Field(max_length=MAX_CSV_BYTES)
    dry_run: bool = True


class CsvError(ValueError):
    """The file as a whole cannot be read (422)."""


def listing(store_id: str, tenant_id: str, *, q: str = "", readiness: str = "all", stock: str = "all",
            missing_barcode: bool = False, feed_visibility: str = "", category_id: str = "",
            sort: str = "updated_desc") -> dict[str, Any]:
    store = sf.get_store(store_id, tenant_id) | {"tenant_id": tenant_id}
    products = cat.live_products(store_id, tenant_id)
    studio = ai_feeds.studio_rows(store_id, tenant_id, [{"id": p.id} for p in products])
    profiles = ai_feeds._profiles(store_id, tenant_id)
    options = variants.by_parent(store_id, tenant_id)
    cats, members = cat.resolve(store, products)
    with _db_lock, sf._catalog_conn() as con:
        created = dict(con.execute("SELECT id, created_at FROM m2m_products"
                                   " WHERE json_extract(data_json,'$.store_id')=?", (store_id,)).fetchall())
    items = []
    for p in products:
        mine = [v for v in options.get(p.id, []) if v["is_active"]]
        quantity = sum(v["stock_qty"] for v in mine) if mine else p.available
        in_stock = ai_feeds._in_stock(p, mine)
        state = "out_of_stock" if not in_stock else "low_stock" if quantity <= p.low_stock_threshold else "in_stock"
        row = studio[p.id]
        items.append(p.model_dump(exclude={"tenant_id", "metadata"}) | row | {
            "available": p.available, "stock_state": state, "stock_total": quantity,
            "category_ids": [c["id"] for c in cats if p.id in members[c["id"]]],
            "missing_barcode": not (row["identifier_type"] == "GTIN" or any(v["gtin"] for v in mine)),
            "created_at": created.get(p.id, "")})
    summary = {
        "total_skus": len(items),
        "ai_ready_skus": sum(1 for i in items if i["ai_eligible"]),
        "avg_ai_score": round(sum(i["ai_score"] for i in items) / len(items)) if items else 0,
        "missing_barcode_skus": sum(1 for i in items if i["missing_barcode"]),
        "low_or_out_stock_skus": sum(1 for i in items if i["stock_state"] != "in_stock"),
    }
    words = q.casefold().strip()
    if words:
        def text(i: dict[str, Any]) -> str:
            prof = profiles.get(i["id"]) or agentic.ProfileIn()
            return " ".join((i["name"], prof.english_title, i["sku"], i["gtin"], prof.brand_name,
                             *(v["sku"] + " " + v["gtin"] for v in options.get(i["id"], [])))).casefold()
        items = [i for i in items if words in text(i)]
    if readiness == "ready":
        items = [i for i in items if i["ai_eligible"]]
    elif readiness == "needs_facts":
        items = [i for i in items if i["ai_score"] < agentic.THRESHOLD]
    if stock == "in_stock":
        items = [i for i in items if i["stock_state"] != "out_of_stock"]
    elif stock in ("low_stock", "out_of_stock"):
        items = [i for i in items if i["stock_state"] == stock]
    if missing_barcode:
        items = [i for i in items if i["missing_barcode"]]
    if feed_visibility:
        items = [i for i in items if i["feed_visibility"] == feed_visibility]
    if category_id:
        if category_id not in members:
            raise sf.StoreNotFoundError("category")
        items = [i for i in items if category_id in i["category_ids"]]
    if sort == "price_asc":
        items.sort(key=lambda i: (i["price_minor"], i["id"]))
    elif sort == "price_desc":
        items.sort(key=lambda i: (-i["price_minor"], i["id"]))
    elif sort == "stock_asc":
        items.sort(key=lambda i: (i["stock_total"], i["id"]))
    elif sort == "ai_score_desc":
        items.sort(key=lambda i: (-i["ai_score"], i["id"]))
    else:
        items.sort(key=lambda i: (i["updated_at"] or i["created_at"], i["id"]), reverse=True)
    return {"items": items, "catalog_summary": summary}


def bulk(store_id: str, tenant_id: str, body: BulkIn) -> dict[str, int]:
    """One transaction: every product is changed, or none."""
    sf.get_store(store_id, tenant_id)
    needs = {"assign_category": body.category_id, "unassign_category": body.category_id,
             "set_feed_visibility": body.feed_visibility, "adjust_stock": body.delta}
    if body.action in needs and needs[body.action] in (None, ""):
        raise sf.StoreInvalidError("This action needs its value.")
    with _db_lock, sf._catalog_conn() as con:
        con.execute("UPDATE m2m_products SET id=id WHERE 0")  # take the write lock before reading
        ids = cat.owned_ids(con, store_id, tenant_id, body.product_ids)
        marks = ",".join("?" * len(ids))
        if body.action in ("assign_category", "unassign_category"):
            cat.apply_members(con, store_id, body.category_id,
                              "assign" if body.action == "assign_category" else "remove", ids)
        elif body.action == "set_feed_visibility":
            con.execute(f"UPDATE m2m_products SET data_json=json_set(data_json,'$.feed_visibility',?)"
                        f" WHERE id IN ({marks})", (body.feed_visibility, *ids))
        elif body.action == "adjust_stock":
            con.execute(f"UPDATE m2m_products SET data_json=json_set(data_json,'$.stock',"
                        f" MAX(0, {_STOCK} + ?)) WHERE id IN ({marks})", (body.delta, *ids))
        else:
            con.execute(f"UPDATE m2m_products SET data_json=json_set(data_json,'$.active',json('false'),"
                        f"'$.deleted_at',?) WHERE id IN ({marks})", (_now_iso(), *ids))
        con.execute(f"UPDATE m2m_products SET data_json=json_set(data_json,'$.updated_at',?) WHERE id IN ({marks})",
                    (_now_iso(), *ids))
    return {"changed": len(ids)}


def safe_cell(value: Any) -> str:
    """OWASP CSV injection: a spreadsheet must not run a cell as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith((*_DANGEROUS, "'")) else text


def _decimal_text(minor: int | None) -> str:
    return "" if minor is None else str(Decimal(minor) / (10 ** MINOR_DIGITS["USD"]))


def export_csv(store_id: str, tenant_id: str) -> str:
    sf.get_store(store_id, tenant_id)
    profiles = ai_feeds._profiles(store_id, tenant_id)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(EXPORT_COLUMNS)
    for p in sorted(cat.live_products(store_id, tenant_id), key=lambda p: (p.name.casefold(), p.id)):
        prof = profiles.get(p.id) or agentic.ProfileIn()
        usd = p.price_minor if p.currency == "USD" else None
        writer.writerow([safe_cell(v) for v in (
            p.id, p.sku, p.name, p.description, _decimal_text(usd), p.stock, p.gtin,
            _decimal_text(p.compare_at_minor), p.weight_grams, p.low_stock_threshold, p.feed_visibility,
            "yes" if p.active else "no", prof.brand_name, prof.english_title, prof.english_summary)])
    return "﻿" + out.getvalue()


def _parse(text: str) -> list[dict[str, str]]:
    if len(text.encode("utf-8")) > MAX_CSV_BYTES:
        raise CsvError("The file is larger than 2 MB.")
    reader = csv.DictReader(io.StringIO(text.lstrip("﻿"), newline=""))
    try:
        names = [n.strip().lower() for n in (reader.fieldnames or [])]
        if not set(names) & {"sku", "name"}:
            raise CsvError("The first line must name the columns, with at least sku or name.")
        reader.fieldnames = names
        out: list[dict[str, str]] = []
        for raw in reader:
            if len(out) >= MAX_CSV_ROWS:
                raise CsvError(f"A file holds at most {MAX_CSV_ROWS} rows.")
            row = {}
            for key in ("id", *COLUMNS):
                value = (raw.get(key) or "").strip()
                if value.startswith("'") and value[1:].startswith((*_DANGEROUS, "'")):
                    value = value[1:]  # our own export added the quote
                row[key] = value
            out.append(row)
    except csv.Error as exc:
        raise CsvError("The file is not readable CSV.") from exc
    return out


def _money(text: str) -> int:
    try:
        value = Decimal(text)
    except InvalidOperation as exc:
        raise ValueError("not a number") from exc
    if not value.is_finite() or value < 0 or value > 10**8 or value != value.quantize(Decimal("0.01")):
        raise ValueError("an amount of 0 or more with at most two decimals")
    return to_minor(value, "USD")


def _whole(text: str, top: int) -> int:
    if not re.fullmatch(r"[0-9]{1,9}", text) or int(text) > top:
        raise ValueError(f"a whole number from 0 to {top}")
    return int(text)


def _values(row: dict[str, str]) -> tuple[dict[str, Any], list[tuple[str, str]]]:
    """The product fields one row sets (empty cells set nothing) and what is wrong with it."""
    values: dict[str, Any] = {}
    errors: list[tuple[str, str]] = []
    for field, text in row.items():
        if not text:
            continue
        try:
            if field in ("name", "description", "sku"):
                validate_content_string(text, "text")
                limit = {"name": 200, "description": 500, "sku": 64}[field]
                if len(text) > limit:
                    raise ValueError(f"at most {limit} characters")
                if field == "sku" and not re.fullmatch(r"[A-Za-z0-9._\-/ ]+", text):
                    raise ValueError("letters, digits, spaces and . _ - /")
                values[field] = text
            elif field == "price_usd":
                values["price_minor"] = _money(text)
            elif field == "compare_at_price":
                values["compare_at_minor"] = _money(text)
            elif field == "stock":
                values["stock"] = _whole(text, 1_000_000)
            elif field == "low_stock_threshold":
                values[field] = _whole(text, 1_000_000)
            elif field == "weight_grams":
                values[field] = _whole(text, 10_000_000)
            elif field == "gtin":
                values["gtin"] = gtin_mod.normalize(text)
            elif field == "feed_visibility":
                if text.upper() not in ("AUTO", "INCLUDED", "EXCLUDED"):
                    raise ValueError("AUTO, INCLUDED or EXCLUDED")
                values[field] = text.upper()
        except (ValueError, PromptInjectionError) as exc:  # GtinError is a ValueError
            errors.append((field, str(exc)))
    return values, errors


def import_csv(store_id: str, tenant_id: str, body: ImportIn) -> dict[str, Any]:
    """Upsert by product id (our export carries it), else by SKU, within this store.
    Any bad row, and nothing is written."""
    sf.get_store(store_id, tenant_id)
    parsed = _parse(body.csv)
    plan = plans.get_plan(tenant_id)
    errors: list[dict[str, Any]] = []
    writes: list[tuple[str, Product]] = []
    with _db_lock, sf._catalog_conn() as con:
        con.execute("UPDATE m2m_products SET id=id WHERE 0")  # take the write lock before reading
        live = [Product(**json.loads(r["data_json"])) for r in con.execute(
            "SELECT data_json FROM m2m_products WHERE json_extract(data_json,'$.tenant_id')=?"
            " AND COALESCE(json_extract(data_json,'$.deleted_at'),'')=''", (tenant_id,)).fetchall()]
        variant_gtins = {r["gtin"] for r in con.execute(
            "SELECT v.gtin FROM m2m_product_variants v JOIN m2m_products p ON p.id=v.parent_product_id"
            " WHERE v.tenant_id=? AND v.gtin<>'' AND COALESCE(json_extract(p.data_json,'$.deleted_at'),'')=''",
            (tenant_id,)).fetchall()}
        by_id = {p.id: p for p in live if p.store_id == store_id}
        by_sku: dict[str, list[Product]] = {}
        for p in live:
            if p.sku and p.store_id == store_id:
                by_sku.setdefault(p.sku, []).append(p)
        gtin_owner = {p.gtin: p.id for p in live if p.gtin}
        seen_sku: set[str] = set()  # SKUs this file gives to a product
        seen_id: set[str] = set()
        for number, row in enumerate(parsed, 2):  # line 1 is the header
            values, bad = _values(row)
            sku = row["sku"]
            found = by_sku.get(sku, []) if sku else []
            if row["id"]:
                old = by_id.get(row["id"])
                if old is None:
                    bad.append(("id", "no product with this id in this store"))
            else:
                old = found[0] if found else None
                if len(found) > 1:
                    bad.append(("sku", "several products have this SKU; use the id column"))
            if sku and (old is None or old.sku != sku):  # a SKU new to this product must be free
                if sku in seen_sku or (row["id"] and found):
                    bad.append(("sku", "another product already has this SKU"))
                seen_sku.add(sku)
            if old is not None:
                if old.id in seen_id:
                    bad.append(("id" if row["id"] else "sku", "this product is in the file twice"))
                seen_id.add(old.id)
            if old is None and not row["name"]:
                bad.append(("name", "a new product needs a name"))
            if old is None and not row["price_usd"]:
                bad.append(("price_usd", "a new product needs a price"))
            if old is not None and old.currency != "USD" and "price_minor" in values:
                bad.append(("price_usd", "this product is priced in another currency"))
            new_id = old.id if old else str(uuid.uuid4())
            code = values.get("gtin", "")
            if code and (gtin_owner.get(code, new_id) != new_id or code in variant_gtins):
                bad.append(("gtin", "another of your products already has this GTIN"))
            if code:
                gtin_owner[code] = new_id
            if bad:
                errors += [{"row": number, "field": f, "message": m} for f, m in bad]
                continue
            values["updated_at"] = _now_iso()
            try:
                if old is None:
                    writes.append(("create", Product(id=new_id, tenant_id=tenant_id, store_id=store_id, **values)))
                else:
                    writes.append(("update", Product(**(old.model_dump() | values))))
            except ValueError:
                errors.append({"row": number, "field": "", "message": "this row is not a valid product"})
        created = sum(1 for kind, _ in writes if kind == "create")
        limit = plan.limit("products")
        if created and len(live) + created > limit:
            raise plans.PlanLimitError("products", limit, plan.plan)
        result = {"created": created, "updated": len(writes) - created, "errors": errors,
                  "dry_run": body.dry_run, "applied": False}
        if errors:
            return result | {"created": 0, "updated": 0}
        if body.dry_run:
            return result
        for kind, p in writes:
            if kind == "create":
                con.execute("INSERT INTO m2m_products(id, data_json, created_at) VALUES(?,?,?)",
                            (p.id, p.model_dump_json(), _now_iso()))
            else:
                con.execute("UPDATE m2m_products SET data_json=? WHERE id=?"
                            " AND json_extract(data_json,'$.tenant_id')=?", (p.model_dump_json(), p.id, tenant_id))
    return result | {"applied": True}
