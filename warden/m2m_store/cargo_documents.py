"""Cargo Documents: the seller's projects and shipments, kept as one sealed record per tenant.

The record holds the other company's details and bank accounts, so it is AES-256-GCM sealed under a
key derived from ``VAULT_MASTER_KEY`` and bound to the tenant; nothing here logs its content. The
browser owns the shape (``portal/src/lib/cargoDocs.ts`` reads it back field by field): the server
checks only the envelope and the limits. No model ever reads it, so it is not injection-screened.

A save names the revision it started from and is one conditional statement, so of two tabs (or two
gateway workers) only one wins and the other is told, never overwritten.
"""
from __future__ import annotations

import hashlib
import json
import os
import zlib
from datetime import UTC, datetime
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from warden.db.ddl_registry import register
from warden.secret_keys import InsecureKeyError, resolve_key

from .inventory import _conn, _db_lock

register("m2m_store", "cargo_documents", """
    CREATE TABLE IF NOT EXISTS m2m_cargo_documents (
        tenant_id   TEXT PRIMARY KEY,
        revision    INTEGER NOT NULL,
        sealed_book BLOB NOT NULL,
        updated_at  TEXT NOT NULL
    );
""")

PURGE_SQL = {"cargo_documents": "DELETE FROM m2m_cargo_documents WHERE tenant_id=?"}
MAX_BYTES = 4_000_000
MAX_PROJECTS, MAX_SHIPMENTS = 50, 100  # BOOK in portal/src/lib/cargoDocs.ts


class CargoInvalidError(ValueError):
    """The body is not a saved book."""


class CargoConflictError(Exception):
    """The stored book is not the one this save started from."""


class CargoSealError(Exception):
    """The stored book cannot be opened with the present key."""


def _cipher() -> AESGCM:
    """Raises ``InsecureKeyError`` when there is no key: nothing is ever stored in the clear."""
    return AESGCM(hashlib.sha256(resolve_key("M2M_CARGO_DOCS_KEY", purpose="m2m_cargo_documents")).digest())


def _aad(tenant_id: str) -> bytes:
    return f"cargo-documents:v1:tenant:{tenant_id}".encode()


def _no_constant(name: str) -> Any:
    raise CargoInvalidError(f"{name} is not JSON")


def parse(raw: bytes) -> tuple[str, int, dict[str, Any]]:
    """``(owner, revision, book)`` from a request body, or ``CargoInvalidError``."""
    try:
        body = json.loads(raw, parse_constant=_no_constant)
    except (ValueError, RecursionError) as exc:
        raise CargoInvalidError("The body is not valid JSON.") from exc
    if not isinstance(body, dict):
        raise CargoInvalidError("The body is not an object.")
    owner, revision, book = body.get("owner"), body.get("revision"), body.get("book")
    if not isinstance(owner, str) or type(revision) is not int or not 0 <= revision < 2**53:
        raise CargoInvalidError("The owner or the revision is missing.")
    if not isinstance(book, dict):
        raise CargoInvalidError("The book is missing.")
    projects, shipments, current = book.get("projects"), book.get("shipments"), book.get("current")
    if (not isinstance(projects, list) or not isinstance(shipments, list) or not isinstance(current, str)
            or not all(isinstance(x, dict) for x in projects + shipments)):
        raise CargoInvalidError("The book has another shape.")
    if len(projects) > MAX_PROJECTS or not 1 <= len(shipments) <= MAX_SHIPMENTS:
        raise CargoInvalidError(f"There is room for {MAX_SHIPMENTS} shipments and {MAX_PROJECTS} projects.")
    return owner, revision, {"projects": projects, "shipments": shipments, "current": current}


def load(tenant_id: str) -> dict[str, Any]:
    with _db_lock, _conn() as con:
        row = con.execute("SELECT revision, sealed_book, updated_at FROM m2m_cargo_documents WHERE tenant_id=?",
                          (tenant_id,)).fetchone()
    if row is None:
        return {"owner": tenant_id, "revision": 0, "updated_at": None, "book": None}
    blob = bytes(row["sealed_book"])
    try:
        book = json.loads(zlib.decompress(_cipher().decrypt(blob[:12], blob[12:], _aad(tenant_id))))
    except (InvalidTag, ValueError, zlib.error) as exc:
        raise CargoSealError("The saved shipments could not be opened.") from exc
    return {"owner": tenant_id, "revision": row["revision"], "updated_at": row["updated_at"], "book": book}


def save(tenant_id: str, revision: int, book: dict[str, Any]) -> dict[str, Any]:
    """Store ``book`` if the stored revision is still ``revision`` (0: nothing stored yet)."""
    # "replace": half of a surrogate pair is legal in JSON text but cannot be written as UTF-8.
    plain = json.dumps(book, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "replace")
    nonce = os.urandom(12)
    sealed = nonce + _cipher().encrypt(nonce, zlib.compress(plain), _aad(tenant_id))
    now = datetime.now(UTC).isoformat()
    with _db_lock, _conn() as con:
        if revision:
            done = con.execute(
                "UPDATE m2m_cargo_documents SET revision=revision+1, sealed_book=?, updated_at=?"
                " WHERE tenant_id=? AND revision=?", (sealed, now, tenant_id, revision)).rowcount
        else:
            done = con.execute(
                "INSERT INTO m2m_cargo_documents(tenant_id, revision, sealed_book, updated_at) VALUES(?,1,?,?)"
                " ON CONFLICT(tenant_id) DO NOTHING", (tenant_id, sealed, now)).rowcount
    if done != 1:
        raise CargoConflictError
    return {"revision": revision + 1, "updated_at": now}


def export_tenant(tenant_id: str) -> dict[str, Any]:
    """The opened book. One that cannot be opened is said to be so, never shown as empty."""
    try:
        kept = load(tenant_id)
    except (CargoSealError, InsecureKeyError):
        return {"cargo_documents": {"error": "Saved, but could not be opened. Contact support."}}
    return {"cargo_documents": {"updated_at": kept["updated_at"], **kept["book"]} if kept["book"] else None}
