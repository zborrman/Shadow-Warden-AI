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
import time
import zlib
from datetime import UTC, datetime, timedelta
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
    CREATE TABLE IF NOT EXISTS m2m_cargo_closed (
        tenant_id TEXT PRIMARY KEY,
        closed_at TEXT NOT NULL
    );
""")

PURGE_SQL = {"cargo_documents": "DELETE FROM m2m_cargo_documents WHERE tenant_id=?"}
# How long a closed account refuses a first save. Not for ever: a closure that failed halfway must not
# lock the account out. A save older than SAVE_WITHIN is never written, so none outlives the mark.
CLOSED_FOR = timedelta(days=1)
SAVE_WITHIN = 300.0  # seconds from the start of the request to the write
MAX_BYTES = 4_000_000
MAX_PROJECTS, MAX_SHIPMENTS, MAX_CONTAINERS = 50, 100, 50  # BOOK in portal/src/lib/cargoDocs.ts


class CargoInvalidError(ValueError):
    """The body is not a saved book."""


class CargoConflictError(Exception):
    """The stored book is not the one this save started from."""


class CargoLateError(Exception):
    """The save took too long to arrive or to be written."""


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
    kept = {"projects": projects, "shipments": shipments, "current": current}
    if "containers" in book:  # a page opened before there were containers does not send them: see save()
        containers = book["containers"]
        if not isinstance(containers, list) or not all(isinstance(x, dict) for x in containers):
            raise CargoInvalidError("The book has another shape.")
        if len(containers) > MAX_CONTAINERS:
            raise CargoInvalidError(f"There is room for {MAX_CONTAINERS} containers.")
        kept["containers"] = containers
    return owner, revision, kept


def load(tenant_id: str) -> dict[str, Any]:
    _cipher()  # without a key nothing can be saved, so an empty book must not open for editing either
    return _read(tenant_id)


def mark_closed(con: Any, tenant_id: str) -> None:
    """Part of the closure purge, in its transaction: a first save under way must not store the book again."""
    now = datetime.now(UTC)
    con.execute("DELETE FROM m2m_cargo_closed WHERE closed_at<=?", ((now - CLOSED_FOR).isoformat(),))
    con.execute("INSERT OR REPLACE INTO m2m_cargo_closed(tenant_id, closed_at) VALUES(?,?)", (tenant_id, now.isoformat()))


def _read(tenant_id: str) -> dict[str, Any]:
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


def save(tenant_id: str, revision: int, book: dict[str, Any], started: float | None = None) -> dict[str, Any]:
    """Store ``book`` if the stored revision is still ``revision`` (0: nothing stored yet).

    ``started`` is ``time.monotonic()`` when the request began.
    """
    started = time.monotonic() if started is None else started
    if "containers" not in book and ((_read(tenant_id)["book"] or {}).get("containers")):
        raise CargoConflictError  # an old page would erase containers it does not know about
    # "replace": half of a surrogate pair is legal in JSON text but cannot be written as UTF-8.
    plain = json.dumps(book, separators=(",", ":"), ensure_ascii=False).encode("utf-8", "replace")
    nonce = os.urandom(12)
    sealed = nonce + _cipher().encrypt(nonce, zlib.compress(plain), _aad(tenant_id))
    with _db_lock, _conn() as con:
        # Under the lock: the wait for it counts too, and the clock is read right before the write.
        if time.monotonic() - started > SAVE_WITHIN:
            raise CargoLateError
        at = datetime.now(UTC)
        now, open_since = at.isoformat(), (at - CLOSED_FOR).isoformat()
        if revision:
            done = con.execute(
                "UPDATE m2m_cargo_documents SET revision=revision+1, sealed_book=?, updated_at=?"
                " WHERE tenant_id=? AND revision=?", (sealed, now, tenant_id, revision)).rowcount
        else:
            done = con.execute(
                "INSERT INTO m2m_cargo_documents(tenant_id, revision, sealed_book, updated_at)"
                " SELECT ?,1,?,? WHERE NOT EXISTS"
                " (SELECT 1 FROM m2m_cargo_closed WHERE tenant_id=? AND closed_at>?)"
                " ON CONFLICT(tenant_id) DO NOTHING", (tenant_id, sealed, now, tenant_id, open_since)).rowcount
    if done != 1:
        raise CargoConflictError
    return {"revision": revision + 1, "updated_at": now}


def export_tenant(tenant_id: str) -> dict[str, Any]:
    """The opened book. One that cannot be opened is said to be so, never shown as empty."""
    try:
        kept = _read(tenant_id)
    except (CargoSealError, InsecureKeyError):
        return {"cargo_documents": {"error": "Saved, but could not be opened. Contact support."}}
    return {"cargo_documents": {"updated_at": kept["updated_at"], **kept["book"]} if kept["book"] else None}
