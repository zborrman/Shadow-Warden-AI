"""Task 19B: category engine — Manual / Smart / Hybrid collections, pins, exclusions.

One resolver (:func:`resolve`) decides which products a category holds. The
seller's tree, the catalog filter, the public storefront, the feeds and the
sales agent all read it, so they cannot disagree.

* MANUAL: products whose own ``category_id`` is this one, plus assigned links.
* SMART: products matching the rules. Pins only order them.
* HYBRID: both.
* An exclusion removes a product in every mode. A hidden category hides its branch.

Every write is SQL on one connection: a nested ``open_db`` would commit on its own.
"""
from __future__ import annotations

import json
import sqlite3
from decimal import Decimal
from typing import Any, Literal, get_args

from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import agentic_profile as agentic
from . import category_card_templates as cct
from . import storefront as sf
from . import taxonomy
from .documents import engine as doc_eng
from .inventory import _db_lock, _now_iso, get_inventory
from .models import MINOR_DIGITS
from .security import PromptInjectionError, validate_content_string

Mode = Literal["MANUAL", "SMART", "HYBRID"]
Disclosure = Literal["ALLERGEN_NOTICE", "FLAMMABLE_HAZMAT", "AGE_RESTRICTED", "CHOKING_HAZARD",
                     "PROP65_WARNING", "FEFO_EXPIRY_REQUIRED"]
DISCLOSURES: tuple[str, ...] = get_args(Disclosure)


class SmartRules(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    in_stock_only: bool = False
    min_ai_score: int | None = Field(default=None, ge=0, le=100)
    min_price: Decimal | None = Field(default=None, ge=Decimal("0"), le=Decimal("1000000000"))
    max_price: Decimal | None = Field(default=None, ge=Decimal("0"), le=Decimal("1000000000"))
    brand_equals: str | None = Field(default=None, max_length=120)
    keyword_contains: str | None = Field(default=None, max_length=80)

    @field_validator("brand_equals", "keyword_contains")
    @classmethod
    def _blank_is_no_rule(cls, value: str | None) -> str | None:
        return value if value and value.strip() else None  # "   " would match every product

    def is_empty(self) -> bool:
        return not (self.in_stock_only or self.min_ai_score is not None or self.min_price is not None
                    or self.max_price is not None or self.brand_equals or self.keyword_contains)


class CategoryEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=120)
    slug: str | None = Field(default=None, pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", max_length=64)
    parent_id: str | None = Field(default=None, max_length=64)  # "" moves to the root
    sort_order: int | None = Field(default=None, ge=0, le=10_000)
    description: str | None = Field(default=None, max_length=2_000)
    ai_buying_guide: str | None = Field(default=None, max_length=600)
    standard_taxonomy_path: str | None = Field(default=None, max_length=200)
    collection_mode: Mode | None = None
    smart_rules: SmartRules | None = None
    is_visible: bool | None = None
    card_archetype: str | None = Field(default=None, max_length=40)  # "" = inherit
    disclosures: list[Disclosure] | None = Field(default=None, max_length=len(DISCLOSURES))


class Move(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str = Field(max_length=64)
    parent_id: str = Field(default="", max_length=64)
    sort_order: int = Field(default=0, ge=0, le=10_000)


class ReorderIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    moves: list[Move] = Field(min_length=1, max_length=500)


class MembersIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: Literal["assign", "pin", "unpin", "exclude", "remove"]
    product_ids: list[str] = Field(min_length=1, max_length=100)


def _disclosures(raw: str | None) -> list[str]:
    """The stored list, kept to the known codes in their fixed order (a stored row is not trusted)."""
    try:
        found = set(json.loads(raw or "[]"))
    except (TypeError, ValueError):
        return []
    return [d for d in DISCLOSURES if d in found]


def resolved_disclosures(cats: list[dict[str, Any]], category_id: str) -> list[str]:
    """Notices of the category and every ancestor, merged: a warning set on a parent still applies below."""
    by_id = {c["id"]: c for c in cats}
    found: set[str] = set()
    seen: set[str] = set()
    cur = by_id.get(category_id)
    while cur is not None and cur["id"] not in seen:
        seen.add(cur["id"])
        found |= set(cur.get("disclosures") or [])
        cur = by_id.get(cur.get("parent_id") or "")
    return [d for d in DISCLOSURES if d in found]


def rows(store_id: str) -> list[dict[str, Any]]:
    """Live categories of a store with every setting, in display order."""
    with _db_lock, sf._catalog_conn() as con:
        found = con.execute("SELECT * FROM m2m_categories WHERE store_id=? AND deleted_at=''"
                            " ORDER BY position, slug", (store_id,)).fetchall()
    return [{
        "id": r["id"], "store_id": r["store_id"], "parent_id": r["parent_id"], "slug": r["slug"],
        "name": r["name"], "sort_order": r["position"], "description": r["description"],
        "ai_buying_guide": r["ai_buying_guide"], "standard_taxonomy_path": r["standard_taxonomy_path"],
        "collection_mode": r["collection_mode"], "is_visible": bool(r["is_visible"]),
        "card_archetype": r["card_archetype"],
        "disclosures": _disclosures(r["disclosures_json"]),
        "smart_rules": json.loads(r["smart_rules_json"] or "{}")} for r in found]


def links(store_id: str) -> list[dict[str, Any]]:
    with _db_lock, sf._catalog_conn() as con:
        found = con.execute("SELECT product_id, category_id, pinned_rank, is_excluded"
                            " FROM m2m_product_category_links WHERE store_id=?", (store_id,)).fetchall()
    return [dict(r) for r in found]


def visible_ids(cats: list[dict[str, Any]]) -> set[str]:
    """Categories that are visible and whose whole chain of parents is."""
    by_id = {c["id"]: c for c in cats}

    def shown(c: dict[str, Any] | None) -> bool:
        seen: set[str] = set()
        while c is not None and c["id"] not in seen:
            if not c["is_visible"]:
                return False
            seen.add(c["id"])
            c = by_id.get(c["parent_id"])
        return True

    return {c["id"] for c in cats if shown(c)}


def _facts(products: list[Any], store: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """What the smart rules look at, computed once per product."""
    from . import ai_feeds, media, variants  # late: ai_feeds reads this module

    profiles = ai_feeds._profiles(store["id"], store["tenant_id"])
    options = variants.by_parent(store["id"], store["tenant_id"])
    out: dict[str, dict[str, Any]] = {}
    for p in products:
        prof = profiles.get(p.id) or agentic.ProfileIn()
        prices = {x["currency"]: x["amount_minor"] for x in sf.get_prices(p.id)}
        cur = store["default_currency"]  # one currency per rule: another one's number means something else
        price = Decimal(prices[cur]) / (10 ** MINOR_DIGITS[cur]) if cur in prices else None
        out[p.id] = {
            "in_stock": ai_feeds._in_stock(p, options.get(p.id, [])),
            "score": agentic.evaluate(p.name, p.description, prof, len(media.list_images(p.id)))["readiness_score"],
            "price": price, "brand": prof.brand_name.strip().casefold(),
            "text": " ".join((p.name, p.description, prof.english_title)).casefold()}
    return out


def _matches(rules: SmartRules, f: dict[str, Any]) -> bool:
    if rules.is_empty():  # no rule must not mean "everything"
        return False
    price = f["price"]
    return not (
        (rules.in_stock_only and not f["in_stock"])
        or (rules.min_ai_score is not None and f["score"] < rules.min_ai_score)
        or (rules.min_price is not None and (price is None or price < rules.min_price))
        or (rules.max_price is not None and (price is None or price > rules.max_price))
        or (rules.brand_equals and f["brand"] != rules.brand_equals.strip().casefold())
        or (rules.keyword_contains and rules.keyword_contains.strip().casefold() not in f["text"]))


def live_products(store_id: str, tenant_id: str) -> list[Any]:
    return [p for p in get_inventory().list_products(active_only=False)
            if p.store_id == store_id and p.tenant_id == tenant_id and not p.deleted_at]


def resolve(store: dict[str, Any], products: list[Any]) -> tuple[list[dict[str, Any]], dict[str, list[str]]]:
    """(categories, {category_id: product ids, pinned first}) for these products of one store."""
    cats = rows(store["id"])
    by_cat: dict[str, dict[str, dict[str, Any]]] = {}
    for link in links(store["id"]):
        by_cat.setdefault(link["category_id"], {})[link["product_id"]] = link
    smart = any(c["collection_mode"] != "MANUAL" for c in cats)
    facts = _facts(products, store) if smart else {}
    names = {p.id: p.name.casefold() for p in products}
    members_of: dict[str, list[str]] = {}
    for c in cats:
        mine = by_cat.get(c["id"], {})
        chosen: set[str] = set()
        if c["collection_mode"] != "SMART":
            chosen |= {p.id for p in products if p.category_id == c["id"]}
            chosen |= {pid for pid, link in mine.items() if not link["is_excluded"] and pid in names}
        if c["collection_mode"] != "MANUAL":
            rules = SmartRules(**c["smart_rules"])
            chosen |= {p.id for p in products if _matches(rules, facts[p.id])}
        chosen -= {pid for pid, link in mine.items() if link["is_excluded"]}

        def order(pid: str, mine: dict[str, dict[str, Any]] = mine) -> tuple[bool, int, str, str]:
            rank = mine.get(pid, {}).get("pinned_rank")
            return (rank is None, rank or 0, names[pid], pid)

        members_of[c["id"]] = sorted(chosen, key=order)
    return cats, members_of


def seller_tree(store_id: str, tenant_id: str) -> dict[str, Any]:
    store = sf.get_store(store_id, tenant_id) | {"tenant_id": tenant_id}
    cats, members_of = resolve(store, live_products(store_id, tenant_id))
    pins: dict[str, list[str]] = {}
    excluded: dict[str, list[str]] = {}
    for link in sorted(links(store_id), key=lambda x: (x["pinned_rank"] or 0, x["product_id"])):
        if link["is_excluded"]:
            excluded.setdefault(link["category_id"], []).append(link["product_id"])
        elif link["pinned_rank"] is not None:
            pins.setdefault(link["category_id"], []).append(link["product_id"])
    saved = agentic.summaries(store_id, tenant_id)
    nodes: dict[str, dict[str, Any]] = {c["id"]: c | {"product_ids": members_of[c["id"]], "pinned_ids": pins.get(c["id"], []),
                           "excluded_ids": excluded.get(c["id"], []),
                           "direct_product_count": len(members_of[c["id"]]), "children": [],
                           "archetype": cct.resolve_archetype(cats, c["id"]),
                           "resolved_disclosures": resolved_disclosures(cats, c["id"])} for c in cats}
    roots: list[dict[str, Any]] = []
    for node in nodes.values():
        parent = nodes.get(node["parent_id"])
        (parent["children"] if parent else roots).append(node)

    def total(node: dict[str, Any], depth: int) -> set[str]:
        node["depth"] = depth
        below = set(node["product_ids"])
        for child in node["children"]:
            below |= total(child, depth + 1)
        node["total_product_count"] = node["sku_count"] = len(below)
        scores = [saved[pid]["score"] for pid in below if pid in saved]
        # Unknown, never zero: a category with no saved profile has no average.
        node["avg_ai_score"] = round(sum(scores) / len(scores)) if scores else None
        node["ai_ready_pct"] = (round(100 * sum(1 for pid in below if saved.get(pid, {}).get("tier") == "READY")
                                      / len(below)) if below else None)
        return below

    for root in roots:
        total(root, 1)
    return {"tree": roots, "max_depth": sf.MAX_CATEGORY_DEPTH}


def public_view(store: dict[str, Any], products: list[Any]) -> tuple[set[str], dict[str, list[str]]]:
    """(visible category ids, {product_id: visible category ids}) for the storefront."""
    cats, members_of = resolve(store, products)
    shown = visible_ids(cats)
    by_product: dict[str, list[str]] = {}
    for c in cats:
        if c["id"] in shown:
            for pid in members_of[c["id"]]:
                by_product.setdefault(pid, []).append(c["id"])
    return shown, by_product


def feed_categories(store: dict[str, Any], products: list[Any]) -> dict[str, tuple[str, str, list[str]]]:
    """{product_id: (taxonomy path, buying guide, disclosures)} from the product's own category first,
    walking up to the nearest parent that has one (disclosures are merged up the chain)."""
    cats, members_of = resolve(store, products)
    by_id = {c["id"]: c for c in cats}
    shown = visible_ids(cats)

    def up(category_id: str, key: str) -> str:
        seen: set[str] = set()
        while category_id in shown and category_id not in seen:
            seen.add(category_id)
            if by_id[category_id][key]:
                return str(by_id[category_id][key])
            category_id = by_id[category_id]["parent_id"]
        return ""

    out: dict[str, tuple[str, str, list[str]]] = {}
    for p in products:
        order = [p.category_id] + [c["id"] for c in cats if c["id"] != p.category_id]
        order = [cid for cid in order if cid in shown and p.id in members_of[cid]]
        path, guide = (next((v for v in (up(cid, key) for cid in order) if v), "")
                       for key in ("standard_taxonomy_path", "ai_buying_guide"))
        notices = sorted({d for cid in order for d in resolved_disclosures(cats, cid)}, key=DISCLOSURES.index)
        out[p.id] = (path, guide, notices)
    return out


# ── Writes ────────────────────────────────────────────────────────────────────

def _lock_and_parents(con: sqlite3.Connection, store_id: str) -> dict[str, str]:
    """Take the write lock first, so two reorders cannot each see a tree without the other."""
    con.execute("UPDATE m2m_categories SET position=position WHERE store_id=?", (store_id,))
    return {r["id"]: r["parent_id"] for r in con.execute(
        "SELECT id, parent_id FROM m2m_categories WHERE store_id=? AND deleted_at=''", (store_id,)).fetchall()}


def check_tree(parents: dict[str, str]) -> None:
    for start in parents:
        seen: set[str] = set()
        node = start
        while node:
            if node in seen:
                raise sf.StoreInvalidError("A category cannot move under itself or its own subcategories.")
            if node not in parents:
                raise sf.StoreInvalidError("parent_id is not a category of this store")
            seen.add(node)
            if len(seen) > sf.MAX_CATEGORY_DEPTH:
                raise sf.StoreInvalidError(f"categories nest at most {sf.MAX_CATEGORY_DEPTH} deep")
            node = parents[node]


def _screen(*texts: str | None) -> None:
    for text in texts:
        try:
            validate_content_string(text or "", "text")
        except PromptInjectionError as exc:
            raise sf.StoreInvalidError(str(exc)) from exc


def edit(store_id: str, category_id: str, tenant_id: str, body: CategoryEdit) -> dict[str, Any]:
    sf.get_store(store_id, tenant_id)
    given = prepare_edit(body)
    try:
        with _db_lock, sf._catalog_conn() as con:
            write_edit(con, store_id, category_id, given)
    except sqlite3.IntegrityError as exc:
        raise sf.StoreConflictError("That address is already used by another category of this store.") from exc
    return next(c for c in rows(store_id) if c["id"] == category_id)


def prepare_edit(body: CategoryEdit) -> dict[str, Any]:
    """The columns an edit writes, screened and checked. Pure: no database (the Help Assistant
    validates a draft with it before its own transaction)."""
    given = body.model_dump(exclude_none=True, exclude={"smart_rules", "disclosures"})
    if body.disclosures is not None:
        given["disclosures_json"] = json.dumps(_disclosures(json.dumps(body.disclosures)))
    _screen(body.name)
    # Longer than the 500-char catalog screen allows: HTML and invisible characters out, injection refused.
    for field, limit in (("description", 2_000), ("ai_buying_guide", 600)):
        if field in given:
            try:
                given[field] = doc_eng.sanitize_policy_body(given[field], limit)[0]
            except ValueError as exc:
                raise sf.StoreInvalidError(str(exc)) from exc
    # It goes into both product feeds unchanged, so only a path from our own list is accepted.
    if given.get("standard_taxonomy_path") and given["standard_taxonomy_path"] not in taxonomy.PATHS:
        raise sf.StoreInvalidError("Pick a taxonomy path from the list.")
    if body.smart_rules is not None:
        r = body.smart_rules
        _screen(r.brand_equals, r.keyword_contains)
        if r.min_price is not None and r.max_price is not None and r.min_price > r.max_price:
            raise sf.StoreInvalidError("The minimum price is above the maximum price.")
        given["smart_rules_json"] = r.model_dump_json(exclude_none=True)
    if given.get("card_archetype") and given["card_archetype"] not in cct.TEMPLATES:
        raise sf.StoreInvalidError("Pick a card archetype from the list.")
    if "sort_order" in given:
        given["position"] = given.pop("sort_order")
    if "is_visible" in given:
        given["is_visible"] = int(given["is_visible"])
    return given


def write_edit(con: sqlite3.Connection, store_id: str, category_id: str, given: dict[str, Any]) -> None:
    """Write a :func:`prepare_edit` result on the caller's connection (tree checked under the lock)."""
    parents = _lock_and_parents(con, store_id)
    if category_id not in parents:
        raise sf.StoreNotFoundError("category")
    if "parent_id" in given:
        check_tree(parents | {category_id: given["parent_id"]})
    if given:
        given = given | {"updated_at": _now_iso()}
        sets = ", ".join(f"{name}=?" for name in given)  # names come from CategoryEdit
        con.execute(f"UPDATE m2m_categories SET {sets} WHERE id=? AND store_id=?",
                    (*given.values(), category_id, store_id))


def reorder(store_id: str, tenant_id: str, body: ReorderIn) -> dict[str, int]:
    """Apply every move, then check the tree that results: all of it, or nothing."""
    sf.get_store(store_id, tenant_id)
    with _db_lock, sf._catalog_conn() as con:
        parents = _lock_and_parents(con, store_id)
        if any(m.id not in parents for m in body.moves):
            raise sf.StoreNotFoundError("category")
        check_tree(parents | {m.id: m.parent_id for m in body.moves})
        for m in body.moves:
            con.execute("UPDATE m2m_categories SET parent_id=?, position=?, updated_at=? WHERE id=? AND store_id=?",
                        (m.parent_id, m.sort_order, _now_iso(), m.id, store_id))
    return {"moved": len(body.moves)}


def owned_ids(con: sqlite3.Connection, store_id: str, tenant_id: str, product_ids: list[str]) -> list[str]:
    """The ids, if every one is a live product of this seller's store; otherwise 404."""
    ids = list(dict.fromkeys(product_ids))
    marks = ",".join("?" * len(ids))
    found = con.execute(
        f"SELECT COUNT(*) FROM m2m_products WHERE id IN ({marks})"
        " AND json_extract(data_json,'$.tenant_id')=? AND json_extract(data_json,'$.store_id')=?"
        " AND COALESCE(json_extract(data_json,'$.deleted_at'),'')=''", (*ids, tenant_id, store_id)).fetchone()[0]
    if found != len(ids):
        raise sf.StoreNotFoundError("product")
    return ids


def apply_members(con: sqlite3.Connection, store_id: str, category_id: str, action: str, ids: list[str]) -> None:
    """Change links on the caller's connection (the ids are already checked)."""
    row = con.execute("SELECT collection_mode FROM m2m_categories WHERE id=? AND store_id=? AND deleted_at=''",
                      (category_id, store_id)).fetchone()
    if row is None:
        raise sf.StoreNotFoundError("category")
    if action == "assign" and row["collection_mode"] == "SMART":
        raise sf.StoreInvalidError("A smart collection is filled by its rules; make it Hybrid to add products.")
    top = con.execute("SELECT COALESCE(MAX(pinned_rank), 0) FROM m2m_product_category_links"
                      " WHERE store_id=? AND category_id=?", (store_id, category_id)).fetchone()[0]
    upsert = ("INSERT INTO m2m_product_category_links(store_id, product_id, category_id, pinned_rank, is_excluded)"
              " VALUES(?,?,?,?,?) ON CONFLICT(store_id, product_id, category_id) DO UPDATE SET ")
    for n, pid in enumerate(ids, 1):
        key = (store_id, pid, category_id)
        if action == "assign":
            con.execute(upsert + "is_excluded=0", (*key, None, 0))
        elif action == "pin":
            con.execute(upsert + "pinned_rank=excluded.pinned_rank, is_excluded=0", (*key, top + n, 0))
        elif action == "unpin":
            con.execute("UPDATE m2m_product_category_links SET pinned_rank=NULL"
                        " WHERE store_id=? AND product_id=? AND category_id=?", key)
        elif action == "exclude":
            con.execute(upsert + "is_excluded=1, pinned_rank=NULL", (*key, None, 1))
        else:
            con.execute("DELETE FROM m2m_product_category_links"
                        " WHERE store_id=? AND product_id=? AND category_id=?", key)
            con.execute("UPDATE m2m_products SET data_json=json_set(data_json,'$.category_id','')"
                        " WHERE id=? AND json_extract(data_json,'$.category_id')=?", (pid, category_id))


def members(store_id: str, category_id: str, tenant_id: str, body: MembersIn) -> dict[str, int]:
    sf.get_store(store_id, tenant_id)
    with _db_lock, sf._catalog_conn() as con:
        con.execute("UPDATE m2m_categories SET position=position WHERE store_id=?", (store_id,))
        ids = owned_ids(con, store_id, tenant_id, body.product_ids)
        apply_members(con, store_id, category_id, body.action, ids)
    return {"changed": len(ids)}


def export_store(store_id: str) -> dict[str, Any]:
    return {"category_settings": rows(store_id), "category_links": links(store_id)}
