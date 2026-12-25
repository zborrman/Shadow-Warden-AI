"""Persistence for Task 14: extra store settings, hosted policies, the digest registry.

Zero-content rule for the private registry: a row holds metadata and a client-computed SHA-256 only.
No file, no file text, ever reaches this module, and none of these values is logged.
"""
from __future__ import annotations

import hashlib
import sqlite3
import uuid
from datetime import UTC, date, datetime
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from warden.db.ddl_registry import register

from .. import ai_feeds, slack_connect
from .. import storefront as sf
from .. import trademarks as tm
from ..inventory import _conn, _db_lock
from ..models import _check_locales
from . import engine as eng

_DDL = """
    CREATE TABLE IF NOT EXISTS m2m_store_settings (
        store_id                      TEXT PRIMARY KEY,
        tenant_id                     TEXT NOT NULL,
        legal_business_name           TEXT NOT NULL DEFAULT '',
        support_email                 TEXT NOT NULL DEFAULT '',
        eu_responsible_person         TEXT NOT NULL DEFAULT '',
        agent_mode                    TEXT NOT NULL DEFAULT 'DETERMINISTIC_ONLY',
        daily_llm_budget_usd          TEXT NOT NULL DEFAULT '0.00',
        stock_reservation_ttl_seconds INTEGER NOT NULL DEFAULT 45,
        native_checkout_enabled       INTEGER NOT NULL DEFAULT 0,
        custom_return_policy_url      TEXT NOT NULL DEFAULT '',
        custom_shipping_policy_url    TEXT NOT NULL DEFAULT '',
        updated_at                    TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_m2m_store_settings_tenant ON m2m_store_settings(tenant_id);
    CREATE TABLE IF NOT EXISTS m2m_store_policy_documents (
        id            TEXT PRIMARY KEY,
        tenant_id     TEXT NOT NULL,
        store_id      TEXT NOT NULL,
        policy_type   TEXT NOT NULL CHECK (policy_type IN
            ('RETURN_POLICY','SHIPPING_POLICY','TERMS_OF_SERVICE','PRIVACY_POLICY','GPSR_SAFETY_STATEMENT')),
        body_markdown TEXT NOT NULL,
        published     INTEGER NOT NULL DEFAULT 0,
        updated_at    TEXT NOT NULL,
        UNIQUE (store_id, policy_type)
    );
    CREATE INDEX IF NOT EXISTS idx_m2m_store_policy_tenant ON m2m_store_policy_documents(tenant_id);
    CREATE TABLE IF NOT EXISTS m2m_store_private_documents (
        id                      TEXT PRIMARY KEY,
        tenant_id               TEXT NOT NULL,
        store_id                TEXT NOT NULL,
        category                TEXT NOT NULL CHECK (category IN
            ('SUPPLIER_INVOICE','TRADEMARK_CERTIFICATE','PATENT_FILING','BUSINESS_REGISTRATION',
             'GPSR_COMPLIANCE_DOC')),
        document_label          TEXT NOT NULL,
        issuer_name             TEXT NOT NULL,
        file_sha256             TEXT NOT NULL,
        issued_at               TEXT NOT NULL,
        expires_at              TEXT NOT NULL DEFAULT '',
        linked_trademark_serial TEXT NOT NULL DEFAULT '',
        linked_product_id       TEXT NOT NULL DEFAULT '',
        created_at              TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_m2m_store_private_store ON m2m_store_private_documents(tenant_id, store_id);
"""
register("m2m_store", "store_documents", _DDL)

PURGE_SQL = {
    "store_settings": "DELETE FROM m2m_store_settings WHERE tenant_id=?",
    "store_policies": "DELETE FROM m2m_store_policy_documents WHERE tenant_id=?",
    "store_private_documents": "DELETE FROM m2m_store_private_documents WHERE tenant_id=?",
}

MAX_PRIVATE_DOCS = 200   # per store, one conditional INSERT (not count-then-insert)


class SettingsInvalidError(ValueError):
    """The write is well-formed but cannot be applied to this store."""


class DocumentLimitError(Exception):
    """The store holds as many evidence records as it may."""


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _money(value: float) -> str:
    return str(Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))


# ── Hosted policies ───────────────────────────────────────────────────────────

def _policy_row(r: sqlite3.Row | None, ptype: eng.PublicPolicyType, slug: str) -> dict[str, Any]:
    return {
        "policy_type": ptype, "policy_slug": eng.POLICY_SLUG_MAP[ptype],
        "published": bool(r and r["published"]), "body_markdown": r["body_markdown"] if r else "",
        "updated_at": r["updated_at"] if r else "",
        "public_url": f"{ai_feeds.origin()}/s/{slug}/policies/{eng.POLICY_SLUG_MAP[ptype]}/",
    }


def list_policies(store_id: str, tenant_id: str) -> list[dict[str, Any]]:
    store = sf.get_store(store_id, tenant_id)
    with _db_lock, _conn() as con:
        rows = {r["policy_type"]: r for r in con.execute(
            "SELECT * FROM m2m_store_policy_documents WHERE store_id=? AND tenant_id=?",
            (store_id, tenant_id)).fetchall()}
    return [_policy_row(rows.get(t), t, store["slug"]) for t in eng.POLICY_TYPES]


def put_policy(store_id: str, tenant_id: str, ptype: eng.PublicPolicyType, body: str,
               published: bool) -> dict[str, Any]:
    store = sf.get_store(store_id, tenant_id)
    clean, warnings = eng.sanitize_policy_body(body)          # ValueError → 422 in the route
    if published and not clean:
        raise SettingsInvalidError("An empty policy cannot be published")
    if published and eng.has_placeholder(clean):
        raise SettingsInvalidError("Replace every [[…]] gap in the text before publishing it")
    with _db_lock, _conn() as con:
        con.execute(
            "INSERT INTO m2m_store_policy_documents(id, tenant_id, store_id, policy_type, body_markdown,"
            " published, updated_at) VALUES (?,?,?,?,?,?,?) ON CONFLICT(store_id, policy_type) DO UPDATE SET"
            " body_markdown=excluded.body_markdown, published=excluded.published,"
            " updated_at=excluded.updated_at WHERE m2m_store_policy_documents.tenant_id=excluded.tenant_id",
            (uuid.uuid4().hex, tenant_id, store_id, ptype, clean, int(published), _now()))
        r = con.execute("SELECT * FROM m2m_store_policy_documents WHERE store_id=? AND policy_type=?",
                        (store_id, ptype)).fetchone()
    return _policy_row(r, ptype, store["slug"]) | {"warnings": warnings}


def public_policy(slug: str, policy_slug: str) -> dict[str, str] | None:
    """The buyer's read. One indexed query decides visibility; nothing is cached before it.

    ``None`` for an unknown policy name, a hidden or missing store, and an unpublished policy alike.
    """
    ptype = eng.SLUG_TO_POLICY_TYPE.get(policy_slug)
    if ptype is None:
        return None
    with _db_lock, _conn() as con:
        r = con.execute(
            "SELECT p.body_markdown AS body, p.updated_at AS updated_at FROM m2m_stores s"
            " JOIN m2m_store_policy_documents p ON p.store_id = s.id AND p.policy_type = ?"
            " WHERE s.slug = ? AND s.active = 1 AND s.deleted_at = '' AND p.published = 1",
            (ptype, slug)).fetchone()
    if r is None or not r["body"]:
        return None
    body = r["body"]
    return {"body": body, "updated_at": r["updated_at"],
            "etag": '"sha256-' + hashlib.sha256(body.encode("utf-8")).hexdigest() + '"'}


def _published_types(store_id: str) -> list[eng.PublicPolicyType]:
    with _db_lock, _conn() as con:
        rows = con.execute("SELECT policy_type FROM m2m_store_policy_documents"
                           " WHERE store_id=? AND published=1", (store_id,)).fetchall()
    return [r["policy_type"] for r in rows]


def feed_return_policy_url(store_id: str) -> str:
    """The return-policy link a product falls back on when its own profile has none ("" if none)."""
    with _db_lock, _conn() as con:
        st = con.execute("SELECT slug, active FROM m2m_stores WHERE id=? AND deleted_at=''",
                         (store_id,)).fetchone()
        ex = con.execute("SELECT custom_return_policy_url FROM m2m_store_settings WHERE store_id=?",
                         (store_id,)).fetchone()
    if st is None:
        return ""
    url, _ = eng.resolve_effective_policy_urls(
        base_portal_url=ai_feeds.origin(), store_slug=st["slug"], visible_to_buyers=bool(st["active"]),
        published_hosted_types=_published_types(store_id),
        custom_return_url=ex["custom_return_policy_url"] if ex else None, custom_shipping_url=None)
    return url or ""


def feed_seller_policy_urls(store_id: str) -> tuple[str, str]:
    """(privacy policy, terms of service) addresses, each "" unless that page is published here
    and the store is visible to buyers: a link to a page that answers 404 helps no one."""
    with _db_lock, _conn() as con:
        st = con.execute("SELECT slug, active FROM m2m_stores WHERE id=? AND deleted_at=''", (store_id,)).fetchone()
    if st is None or not st["active"]:
        return "", ""
    published = _published_types(store_id)
    root = f"{ai_feeds.origin()}/s/{st['slug']}/policies"
    def link(t: eng.PublicPolicyType) -> str:
        return f"{root}/{eng.POLICY_SLUG_MAP[t]}/" if t in published else ""
    return link("PRIVACY_POLICY"), link("TERMS_OF_SERVICE")


# ── Settings ──────────────────────────────────────────────────────────────────

def _extras(store_id: str, tenant_id: str) -> sqlite3.Row | None:
    with _db_lock, _conn() as con:
        return con.execute("SELECT * FROM m2m_store_settings WHERE store_id=? AND tenant_id=?",
                           (store_id, tenant_id)).fetchone()


def get_settings(store_id: str, tenant_id: str) -> dict[str, Any]:
    store = sf.get_store(store_id, tenant_id)               # 404 for another seller's store
    ex = _extras(store_id, tenant_id)
    brand = tm.get_brand_settings(store_id, tenant_id)
    country = brand["applicant_country"]
    ret, ship = eng.resolve_effective_policy_urls(
        base_portal_url=ai_feeds.origin(), store_slug=store["slug"], visible_to_buyers=store["active"],
        published_hosted_types=_published_types(store_id),
        custom_return_url=ex["custom_return_policy_url"] if ex else None,
        custom_shipping_url=ex["custom_shipping_policy_url"] if ex else None)
    out = eng.ResolvedStoreSettingsResponse(
        store_id=store_id, store_slug=store["slug"], store_name=store["name"],
        store_description=store["description"], visible_to_buyers=store["active"],
        ai_feeds_enabled=ai_feeds.is_enabled(store_id), default_currency=store["default_currency"],
        storefront_languages=store["locales"],
        legal_business_name=(ex["legal_business_name"] or None) if ex else None,
        applicant_domicile_country=country, us_counsel_required=eng.compute_us_counsel_required(country),
        support_email=(ex["support_email"] or None) if ex else None,
        eu_responsible_person=(ex["eu_responsible_person"] or None) if ex else None,
        agent_mode=ex["agent_mode"] if ex else "DETERMINISTIC_ONLY",
        daily_llm_budget_usd=float(ex["daily_llm_budget_usd"]) if ex else 0.0,
        stock_reservation_ttl_seconds=ex["stock_reservation_ttl_seconds"] if ex else 45,
        native_checkout_enabled=bool(ex["native_checkout_enabled"]) if ex else False,
        custom_return_policy_url=(ex["custom_return_policy_url"] or None) if ex else None,
        custom_shipping_policy_url=(ex["custom_shipping_policy_url"] or None) if ex else None,
        effective_return_policy_url=ret, effective_shipping_policy_url=ship)
    return out.model_dump()


def put_settings(store_id: str, tenant_id: str, body: eng.UnifiedStoreSettingsUpdate) -> dict[str, Any]:
    store = sf.get_store(store_id, tenant_id)
    if body.default_currency != store["default_currency"]:
        raise SettingsInvalidError("The default currency cannot be changed after the store is created")
    locales = _check_locales(body.storefront_languages)      # ValueError → 422 in the route
    # Every check above runs before the first write, so a refusal leaves the store as it was.
    sf.patch_store(store_id, tenant_id, sf.StorePatch(
        name=body.store_name.strip(), description=body.store_description.strip(),
        active=body.visible_to_buyers, locales=locales))
    ai_feeds.set_enabled(store_id, tenant_id, body.ai_feeds_enabled)
    brand = tm.get_brand_settings(store_id, tenant_id)
    if brand["applicant_country"] != body.applicant_domicile_country:
        tm.put_brand_settings(store_id, tenant_id, tm.BrandSettingsIn(
            applicant_country=body.applicant_domicile_country, amazon_brand_name=brand["amazon_brand_name"]))
    with _db_lock, _conn() as con:
        con.execute(
            "INSERT INTO m2m_store_settings(store_id, tenant_id, legal_business_name, support_email,"
            " eu_responsible_person, agent_mode, daily_llm_budget_usd, stock_reservation_ttl_seconds,"
            " native_checkout_enabled, custom_return_policy_url, custom_shipping_policy_url, updated_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(store_id) DO UPDATE SET"
            " legal_business_name=excluded.legal_business_name, support_email=excluded.support_email,"
            " eu_responsible_person=excluded.eu_responsible_person, agent_mode=excluded.agent_mode,"
            " daily_llm_budget_usd=excluded.daily_llm_budget_usd,"
            " stock_reservation_ttl_seconds=excluded.stock_reservation_ttl_seconds,"
            " native_checkout_enabled=excluded.native_checkout_enabled,"
            " custom_return_policy_url=excluded.custom_return_policy_url,"
            " custom_shipping_policy_url=excluded.custom_shipping_policy_url, updated_at=excluded.updated_at"
            " WHERE m2m_store_settings.tenant_id=excluded.tenant_id",
            (store_id, tenant_id, body.legal_business_name or "", body.support_email or "",
             body.eu_responsible_person or "", body.agent_mode, _money(body.daily_llm_budget_usd),
             body.stock_reservation_ttl_seconds, int(body.native_checkout_enabled),
             body.custom_return_policy_url or "", body.custom_shipping_policy_url or "", _now()))
    return get_settings(store_id, tenant_id)


CONTACT_FIELDS = ("legal_business_name", "support_email", "eu_responsible_person",
                  "custom_return_policy_url", "custom_shipping_policy_url")


def write_contact_fields(con: Any, store_id: str, tenant_id: str, fields: dict[str, str]) -> None:
    """Write some of :data:`CONTACT_FIELDS` on the caller's connection, leaving every other setting as it is.

    The values are already checked (``engine.clean_text``, the email pattern, ``clean_https_url``).
    """
    names = [n for n in CONTACT_FIELDS if n in fields]
    if not names:
        return
    cols = ", ".join(names)
    marks = ", ".join("?" for _ in names)
    sets = ", ".join(f"{n}=excluded.{n}" for n in names)  # names come from CONTACT_FIELDS
    con.execute(
        f"INSERT INTO m2m_store_settings(store_id, tenant_id, {cols}, updated_at) VALUES (?,?,{marks},?)"
        f" ON CONFLICT(store_id) DO UPDATE SET {sets}, updated_at=excluded.updated_at"
        " WHERE m2m_store_settings.tenant_id=excluded.tenant_id",
        (store_id, tenant_id, *(fields[n] or "" for n in names), _now()))


def store_contact(store_id: str, tenant_id: str) -> tuple[str, str]:
    """(merchant name, support email) for the template form, from what the seller already saved."""
    store = sf.get_store(store_id, tenant_id)
    ex = _extras(store_id, tenant_id)
    name = (ex["legal_business_name"] if ex and ex["legal_business_name"] else store["name"])
    return name, (ex["support_email"] if ex else "")


# ── Private evidence digests ──────────────────────────────────────────────────

def _doc_view(r: sqlite3.Row, today: date) -> dict[str, Any]:
    status, age = eng.evaluate_document_freshness(
        category=r["category"], issued_at=date.fromisoformat(r["issued_at"]),
        expires_at=date.fromisoformat(r["expires_at"]) if r["expires_at"] else None, today=today)
    return {
        "id": r["id"], "store_id": r["store_id"], "category": r["category"],
        "document_label": r["document_label"], "issuer_name": r["issuer_name"],
        "file_sha256": r["file_sha256"], "issued_at": r["issued_at"], "expires_at": r["expires_at"] or None,
        "linked_trademark_serial": r["linked_trademark_serial"] or None,
        "linked_product_id": r["linked_product_id"] or None, "created_at": r["created_at"],
        "freshness_status": status, "age_days": age,
    }


def list_private(store_id: str, tenant_id: str, today: date | None = None) -> list[dict[str, Any]]:
    sf.get_store(store_id, tenant_id)
    day = today or datetime.now(UTC).date()
    with _db_lock, _conn() as con:
        rows = con.execute("SELECT * FROM m2m_store_private_documents WHERE store_id=? AND tenant_id=?"
                           " ORDER BY created_at DESC, id", (store_id, tenant_id)).fetchall()
    return [_doc_view(r, day) for r in rows]


def open_private(store_id: str, tenant_id: str, today: date | None = None) -> list[dict[str, Any]]:
    """The Documents page: the only read that alerts Slack (an export reads ``list_private``)."""
    views = list_private(store_id, tenant_id, today)
    for view in views:
        if view["freshness_status"] == "STALE_180D":
            slack_connect.notify(tenant_id, store_id, "doc_stale", once_key=f"doc:{view['id']}")
    return views


def add_private(store_id: str, tenant_id: str, body: eng.PrivateDocumentRegisterRequest,
                today: date | None = None) -> dict[str, Any]:
    sf.get_store(store_id, tenant_id)
    did = uuid.uuid4().hex
    with _db_lock, _conn() as con:
        cur = con.execute(
            "INSERT INTO m2m_store_private_documents(id, tenant_id, store_id, category, document_label,"
            " issuer_name, file_sha256, issued_at, expires_at, linked_trademark_serial, linked_product_id,"
            " created_at) SELECT ?,?,?,?,?,?,?,?,?,?,?,? WHERE"
            " EXISTS (SELECT 1 FROM m2m_stores WHERE id=? AND tenant_id=? AND deleted_at='')"
            " AND (SELECT COUNT(*) FROM m2m_store_private_documents WHERE tenant_id=? AND store_id=?) < ?",
            (did, tenant_id, store_id, body.category, body.document_label, body.issuer_name, body.file_sha256,
             body.issued_at.isoformat(), body.expires_at.isoformat() if body.expires_at else "",
             body.linked_trademark_serial or "", body.linked_product_id or "", _now(),
             store_id, tenant_id, tenant_id, store_id, MAX_PRIVATE_DOCS))
        if cur.rowcount != 1:
            # One statement checks the store is still live and the cap: a closure that ran
            # between get_store() above and here must not leave a record behind.
            alive = con.execute("SELECT 1 FROM m2m_stores WHERE id=? AND tenant_id=? AND deleted_at=''",
                                (store_id, tenant_id)).fetchone()
            if alive is None:
                raise sf.StoreNotFoundError("store")
            raise DocumentLimitError(f"A store can hold {MAX_PRIVATE_DOCS} evidence records")
        r = con.execute("SELECT * FROM m2m_store_private_documents WHERE id=?", (did,)).fetchone()
    return _doc_view(r, today or datetime.now(UTC).date())


def _own_doc(con: Any, store_id: str, tenant_id: str, doc_id: str) -> sqlite3.Row:
    r = con.execute("SELECT * FROM m2m_store_private_documents WHERE id=? AND store_id=? AND tenant_id=?",
                    (doc_id, store_id, tenant_id)).fetchone()
    if r is None:
        raise sf.StoreNotFoundError("document")
    return r


def delete_private(store_id: str, tenant_id: str, doc_id: str) -> None:
    sf.get_store(store_id, tenant_id)
    with _db_lock, _conn() as con:
        _own_doc(con, store_id, tenant_id, doc_id)
        con.execute("DELETE FROM m2m_store_private_documents WHERE id=? AND tenant_id=?", (doc_id, tenant_id))


def verify_private(store_id: str, tenant_id: str, doc_id: str, candidate: str,
                   today: date | None = None) -> dict[str, Any]:
    sf.get_store(store_id, tenant_id)
    with _db_lock, _conn() as con:
        r = _own_doc(con, store_id, tenant_id, doc_id)
    view = _doc_view(r, today or datetime.now(UTC).date())
    return {"matched": eng.verify_document_sha256_match(r["file_sha256"], candidate),
            "freshness_status": view["freshness_status"], "age_days": view["age_days"]}


# ── Export ────────────────────────────────────────────────────────────────────

def export_store(store_id: str, tenant_id: str) -> dict[str, Any]:
    return {"store_settings": get_settings(store_id, tenant_id),
            "store_policies": list_policies(store_id, tenant_id),
            "store_private_documents": list_private(store_id, tenant_id)}
