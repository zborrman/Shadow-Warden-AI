"""
warden/m2m_store/trademarks.py
──────────────────────────────
What the Trademark & IP section keeps for a seller, per store:

* ``m2m_trademark_checks`` — the outcome of each notice check: risk level,
  flag codes, channel, serial and, when the seller read a file, its SHA-256.
  Never the notice, never a message, never an amount (amounts are on the
  notice; the codes say what was wrong with them).
* ``m2m_trademarks`` — the seller's own marks by serial number, with the
  public fields TSDR returns (mark, status, dates, owner as registered).
* ``m2m_brand_cases`` — Amazon Brand Registry case numbers the seller types,
  with a kind, a status and dates. No free text in this version.
* ``m2m_brand_settings`` — one row per store: the trademark owner's country
  (to pre-fill the notice check) and the exact brand name the seller uses on
  Amazon (to pre-fill the Brand Registry comparison). Private to the seller.

The brief asked for PostgreSQL with row-level security. The store's data lives
in the module's SQLite database (``ddl_registry``, ``db_key="m2m_store"``) and
the Alembic tree is Postgres-only by design, so these tables sit beside the
rest of the store. Isolation is the module's own: every query carries the
seller's ``tenant_id``, and another seller's row reads as not found.

Nothing here is published. A serial number a seller types proves nothing about
who owns the mark, so no "verified brand" flag reaches the storefront or feed.
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, date, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from warden.db.ddl_registry import register

from . import storefront as sf
from .inventory import _conn, _db_lock

MAX_CHECKS = 500
MAX_MARKS = 50
MAX_CASES = 200

RISKS = ("likely_scam", "suspicious", "no_red_flags_found")
CASE_KINDS = ("enrollment", "infringement_report", "verification", "appeal", "other")
CASE_STATUSES = ("open", "waiting_on_amazon", "waiting_on_me", "closed")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_SERIAL = re.compile(r"^\d{8}$")
_CASE = re.compile(r"^[A-Za-z0-9-]{4,32}$")

_DDL = f"""
    CREATE TABLE IF NOT EXISTS m2m_trademark_checks (
        id              TEXT PRIMARY KEY,
        tenant_id       TEXT NOT NULL,
        store_id        TEXT NOT NULL,
        risk            TEXT NOT NULL CHECK (risk IN {RISKS!r}),
        flag_codes      TEXT NOT NULL,
        channel         TEXT NOT NULL,
        serial_number   TEXT NOT NULL CHECK (serial_number = '' OR length(serial_number) = 8),
        evidence_sha256 TEXT NOT NULL CHECK (evidence_sha256 = '' OR length(evidence_sha256) = 64),
        created_at      TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_m2m_trademark_checks_store
        ON m2m_trademark_checks(tenant_id, store_id, created_at);
    CREATE TABLE IF NOT EXISTS m2m_trademarks (
        id                TEXT PRIMARY KEY,
        tenant_id         TEXT NOT NULL,
        store_id          TEXT NOT NULL,
        serial_number     TEXT NOT NULL CHECK (length(serial_number) = 8),
        tsdr_status       TEXT NOT NULL,
        mark              TEXT NOT NULL DEFAULT '',
        status_text       TEXT NOT NULL DEFAULT '',
        registration_date TEXT NOT NULL DEFAULT '',
        application_date  TEXT NOT NULL DEFAULT '',
        owner             TEXT NOT NULL DEFAULT '',
        checked_at        TEXT NOT NULL,
        created_at        TEXT NOT NULL,
        UNIQUE (store_id, serial_number)
    );
    CREATE INDEX IF NOT EXISTS idx_m2m_trademarks_store ON m2m_trademarks(tenant_id, store_id);
    CREATE TABLE IF NOT EXISTS m2m_brand_cases (
        id           TEXT PRIMARY KEY,
        tenant_id    TEXT NOT NULL,
        store_id     TEXT NOT NULL,
        trademark_id TEXT NOT NULL DEFAULT '',
        case_number  TEXT NOT NULL,
        kind         TEXT NOT NULL CHECK (kind IN {CASE_KINDS!r}),
        status       TEXT NOT NULL CHECK (status IN {CASE_STATUSES!r}),
        opened_on    TEXT NOT NULL,
        created_at   TEXT NOT NULL,
        updated_at   TEXT NOT NULL,
        UNIQUE (store_id, case_number)
    );
    CREATE INDEX IF NOT EXISTS idx_m2m_brand_cases_store ON m2m_brand_cases(tenant_id, store_id);
    CREATE TABLE IF NOT EXISTS m2m_brand_settings (
        store_id          TEXT PRIMARY KEY,
        tenant_id         TEXT NOT NULL,
        applicant_country TEXT NOT NULL DEFAULT '' CHECK (applicant_country = '' OR length(applicant_country) = 2),
        amazon_brand_name TEXT NOT NULL DEFAULT '' CHECK (length(amazon_brand_name) <= 200),
        updated_at        TEXT NOT NULL
    );
"""
register("m2m_store", "trademarks", _DDL)


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def clean_sha256(v: str) -> str:
    v = v.strip().lower()
    if v and not _SHA256.match(v):
        raise ValueError("evidence_sha256 is 64 hex characters")
    return v


# ── Notice checks ─────────────────────────────────────────────────────────────

def record_check(store_id: str, tenant_id: str, result: dict[str, Any], *, channel: str,
                 serial_number: str, evidence_sha256: str) -> str:
    sf.get_store(store_id, tenant_id)
    cid = uuid.uuid4().hex
    codes = json.dumps([f["code"] for f in result["flags"]])
    with _db_lock, _conn() as con:
        # A rolling cap: the oldest checks make room for the new one.
        con.execute(
            "DELETE FROM m2m_trademark_checks WHERE id IN (SELECT id FROM m2m_trademark_checks"
            " WHERE tenant_id=? AND store_id=? ORDER BY created_at DESC, id DESC LIMIT -1 OFFSET ?)",
            (tenant_id, store_id, MAX_CHECKS - 1))
        con.execute(
            "INSERT INTO m2m_trademark_checks(id, tenant_id, store_id, risk, flag_codes, channel,"
            " serial_number, evidence_sha256, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
            (cid, tenant_id, store_id, result["risk"], codes, channel, serial_number,
             clean_sha256(evidence_sha256), _now()))
    return cid


def _check_view(r: Any) -> dict[str, Any]:
    return {"id": r["id"], "risk": r["risk"], "flag_codes": json.loads(r["flag_codes"]),
            "channel": r["channel"], "serial_number": r["serial_number"],
            "evidence_sha256": r["evidence_sha256"], "created_at": r["created_at"]}


def list_checks(store_id: str, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
    sf.get_store(store_id, tenant_id)
    with _db_lock, _conn() as con:
        rows = con.execute(
            "SELECT * FROM m2m_trademark_checks WHERE tenant_id=? AND store_id=?"
            " ORDER BY created_at DESC, id DESC LIMIT ?", (tenant_id, store_id, limit)).fetchall()
    return [_check_view(r) for r in rows]


def delete_check(tenant_id: str, check_id: str) -> None:
    with _db_lock, _conn() as con:
        if con.execute("DELETE FROM m2m_trademark_checks WHERE id=? AND tenant_id=?",
                       (check_id, tenant_id)).rowcount != 1:
            raise sf.StoreNotFoundError("check")


# ── The seller's marks ────────────────────────────────────────────────────────

class MarkIn(BaseModel):
    serial_number: str = Field(max_length=8)

    @field_validator("serial_number")
    @classmethod
    def _serial(cls, v: str) -> str:
        v = v.strip()
        if not _SERIAL.match(v):
            raise ValueError("A US serial number is 8 digits")
        return v


def _tsdr_fields(serial: str, store_id: str = "", tenant_id: str = "") -> dict[str, str]:
    from . import tsdr
    if not tsdr.configured():
        return {"tsdr_status": "not_configured"}
    got = tsdr.lookup(serial, store_id=store_id, tenant_id=tenant_id)
    rec = got.get("record") or {}
    return {"tsdr_status": got["status"],
            **{k: str(rec.get(k, ""))[:300] for k in
               ("mark", "status_text", "registration_date", "application_date", "owner")}}


def _mark_view(r: Any, today: date | None = None) -> dict[str, Any]:
    from .trademark_check import TSDR_URL, maintenance_windows
    view = {k: r[k] for k in ("id", "serial_number", "tsdr_status", "mark", "status_text",
                              "registration_date", "application_date", "owner",
                              "checked_at", "created_at")}
    view["tsdr_link"] = TSDR_URL.format(serial=r["serial_number"])
    view["next_maintenance"] = None
    today = today or date.today()
    try:
        reg = date.fromisoformat(r["registration_date"]) if r["registration_date"] else None
    except ValueError:
        reg = None
    if reg:
        horizon = reg.replace(year=min(reg.year + 60, 9999))
        nxt = next(((s, e) for s, e in maintenance_windows(reg, horizon) if e >= today), None)
        if nxt:
            view["next_maintenance"] = {"opens": nxt[0].isoformat(), "closes_with_grace": nxt[1].isoformat()}
    return view


def add_mark(store_id: str, tenant_id: str, body: MarkIn) -> dict[str, Any]:
    sf.get_store(store_id, tenant_id)
    fields = _tsdr_fields(body.serial_number, store_id, tenant_id)  # outside the DB lock: it may call TSDR
    mid, now = uuid.uuid4().hex, _now()
    cols = {"mark": "", "status_text": "", "registration_date": "", "application_date": "",
            "owner": ""} | fields
    with _db_lock, _conn() as con:
        if con.execute("SELECT 1 FROM m2m_trademarks WHERE store_id=? AND serial_number=?",
                       (store_id, body.serial_number)).fetchone():
            raise sf.StoreConflictError("this serial number is already in the list")
        cur = con.execute(
            "INSERT INTO m2m_trademarks(id, tenant_id, store_id, serial_number, tsdr_status, mark,"
            " status_text, registration_date, application_date, owner, checked_at, created_at)"
            " SELECT ?,?,?,?,?,?,?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM m2m_trademarks"
            " WHERE tenant_id=? AND store_id=?) < ?",
            (mid, tenant_id, store_id, body.serial_number, cols["tsdr_status"], cols["mark"],
             cols["status_text"], cols["registration_date"], cols["application_date"],
             cols["owner"], now, now, tenant_id, store_id, MAX_MARKS))
        if cur.rowcount != 1:
            raise sf.StoreConflictError(f"a store keeps at most {MAX_MARKS} marks")
        return _mark_view(con.execute("SELECT * FROM m2m_trademarks WHERE id=?", (mid,)).fetchone())


def list_marks(store_id: str, tenant_id: str) -> list[dict[str, Any]]:
    sf.get_store(store_id, tenant_id)
    with _db_lock, _conn() as con:
        rows = con.execute("SELECT * FROM m2m_trademarks WHERE tenant_id=? AND store_id=?"
                           " ORDER BY created_at", (tenant_id, store_id)).fetchall()
    return [_mark_view(r) for r in rows]


def _mark_row(con: Any, tenant_id: str, mark_id: str) -> Any:
    r = con.execute("SELECT * FROM m2m_trademarks WHERE id=? AND tenant_id=?",
                    (mark_id, tenant_id)).fetchone()
    if r is None:
        raise sf.StoreNotFoundError("mark")
    return r


def refresh_mark(tenant_id: str, mark_id: str) -> dict[str, Any]:
    with _db_lock, _conn() as con:
        row = _mark_row(con, tenant_id, mark_id)
        serial, store_id = row["serial_number"], row["store_id"]
    fields = _tsdr_fields(serial, store_id, tenant_id)
    sets = ", ".join(f"{k}=?" for k in fields)
    with _db_lock, _conn() as con:
        con.execute(f"UPDATE m2m_trademarks SET {sets}, checked_at=? WHERE id=? AND tenant_id=?",
                    (*fields.values(), _now(), mark_id, tenant_id))
        return _mark_view(_mark_row(con, tenant_id, mark_id))


def delete_mark(tenant_id: str, mark_id: str) -> None:
    with _db_lock, _conn() as con:
        _mark_row(con, tenant_id, mark_id)
        con.execute("UPDATE m2m_brand_cases SET trademark_id='' WHERE trademark_id=? AND tenant_id=?",
                    (mark_id, tenant_id))
        con.execute("DELETE FROM m2m_trademarks WHERE id=? AND tenant_id=?", (mark_id, tenant_id))


# ── Amazon Brand Registry cases ───────────────────────────────────────────────

class CaseIn(BaseModel):
    case_number: str = Field(max_length=32)
    kind: Literal["enrollment", "infringement_report", "verification", "appeal", "other"]
    status: Literal["open", "waiting_on_amazon", "waiting_on_me", "closed"] = "open"
    opened_on: date
    trademark_id: str = Field(default="", max_length=32)

    @field_validator("case_number")
    @classmethod
    def _case(cls, v: str) -> str:
        v = v.strip()
        if not _CASE.match(v):
            raise ValueError("Use the case ID Amazon shows: 4-32 letters, digits or dashes")
        return v


class CasePatch(BaseModel):
    status: Literal["open", "waiting_on_amazon", "waiting_on_me", "closed"] | None = None
    trademark_id: str | None = Field(default=None, max_length=32)


def _case_view(r: Any) -> dict[str, Any]:
    return {k: r[k] for k in ("id", "case_number", "kind", "status", "opened_on", "trademark_id",
                              "created_at", "updated_at")}


def _check_mark_link(con: Any, tenant_id: str, store_id: str, trademark_id: str) -> None:
    if trademark_id and not con.execute(
            "SELECT 1 FROM m2m_trademarks WHERE id=? AND tenant_id=? AND store_id=?",
            (trademark_id, tenant_id, store_id)).fetchone():
        raise sf.StoreNotFoundError("mark")


def add_case(store_id: str, tenant_id: str, body: CaseIn) -> dict[str, Any]:
    sf.get_store(store_id, tenant_id)
    cid, now = uuid.uuid4().hex, _now()
    with _db_lock, _conn() as con:
        _check_mark_link(con, tenant_id, store_id, body.trademark_id)
        if con.execute("SELECT 1 FROM m2m_brand_cases WHERE store_id=? AND case_number=?",
                       (store_id, body.case_number)).fetchone():
            raise sf.StoreConflictError("this case is already in the list")
        cur = con.execute(
            "INSERT INTO m2m_brand_cases(id, tenant_id, store_id, trademark_id, case_number, kind,"
            " status, opened_on, created_at, updated_at) SELECT ?,?,?,?,?,?,?,?,?,?"
            " WHERE (SELECT COUNT(*) FROM m2m_brand_cases WHERE tenant_id=? AND store_id=?) < ?",
            (cid, tenant_id, store_id, body.trademark_id, body.case_number, body.kind, body.status,
             body.opened_on.isoformat(), now, now, tenant_id, store_id, MAX_CASES))
        if cur.rowcount != 1:
            raise sf.StoreConflictError(f"a store keeps at most {MAX_CASES} cases")
        return _case_view(con.execute("SELECT * FROM m2m_brand_cases WHERE id=?", (cid,)).fetchone())


def list_cases(store_id: str, tenant_id: str) -> list[dict[str, Any]]:
    sf.get_store(store_id, tenant_id)
    with _db_lock, _conn() as con:
        rows = con.execute("SELECT * FROM m2m_brand_cases WHERE tenant_id=? AND store_id=?"
                           " ORDER BY opened_on DESC, created_at DESC", (tenant_id, store_id)).fetchall()
    return [_case_view(r) for r in rows]


def _case_row(con: Any, tenant_id: str, case_id: str) -> Any:
    r = con.execute("SELECT * FROM m2m_brand_cases WHERE id=? AND tenant_id=?",
                    (case_id, tenant_id)).fetchone()
    if r is None:
        raise sf.StoreNotFoundError("case")
    return r


def update_case(tenant_id: str, case_id: str, body: CasePatch) -> dict[str, Any]:
    with _db_lock, _conn() as con:
        row = _case_row(con, tenant_id, case_id)
        status = body.status or row["status"]
        mark = row["trademark_id"] if body.trademark_id is None else body.trademark_id
        _check_mark_link(con, tenant_id, row["store_id"], mark)
        con.execute("UPDATE m2m_brand_cases SET status=?, trademark_id=?, updated_at=?"
                    " WHERE id=? AND tenant_id=?", (status, mark, _now(), case_id, tenant_id))
        return _case_view(_case_row(con, tenant_id, case_id))


def delete_case(tenant_id: str, case_id: str) -> None:
    with _db_lock, _conn() as con:
        _case_row(con, tenant_id, case_id)
        con.execute("DELETE FROM m2m_brand_cases WHERE id=? AND tenant_id=?", (case_id, tenant_id))


# ── Brand settings ────────────────────────────────────────────────────────────

_COUNTRY = re.compile(r"^[A-Z]{2}$")


class BrandSettingsIn(BaseModel):
    applicant_country: str = Field(default="", max_length=2)
    amazon_brand_name: str = Field(default="", max_length=200)

    @field_validator("applicant_country")
    @classmethod
    def _country(cls, v: str) -> str:
        v = v.strip().upper()
        if v and not _COUNTRY.match(v):
            raise ValueError("Two letters, such as US, IL or DE")
        return v

    @field_validator("amazon_brand_name")
    @classmethod
    def _brand(cls, v: str) -> str:
        # Kept exactly as typed apart from the outer spaces: the point is a
        # letter-for-letter comparison, so case, hyphens and inner spaces stay.
        if any(ord(c) < 32 or ord(c) == 127 for c in v):
            raise ValueError("The brand name has a control character in it")
        return v.strip()


def _settings_view(country: str, brand: str, updated_at: str) -> dict[str, Any]:
    # 37 CFR 2.11(a): an applicant domiciled outside the US is represented by a
    # US-licensed attorney. Shown as a reminder, never as a legal finding.
    return {"applicant_country": country, "amazon_brand_name": brand,
            "us_counsel_required": bool(country) and country != "US", "updated_at": updated_at}


def get_brand_settings(store_id: str, tenant_id: str) -> dict[str, Any]:
    sf.get_store(store_id, tenant_id)
    with _db_lock, _conn() as con:
        r = con.execute("SELECT * FROM m2m_brand_settings WHERE store_id=? AND tenant_id=?",
                        (store_id, tenant_id)).fetchone()
    if r is None:
        return _settings_view("", "", "")
    return _settings_view(r["applicant_country"], r["amazon_brand_name"], r["updated_at"])


def put_brand_settings(store_id: str, tenant_id: str, body: BrandSettingsIn) -> dict[str, Any]:
    sf.get_store(store_id, tenant_id)
    now = _now()
    with _db_lock, _conn() as con:
        con.execute(
            "INSERT INTO m2m_brand_settings(store_id, tenant_id, applicant_country, amazon_brand_name,"
            " updated_at) VALUES (?,?,?,?,?) ON CONFLICT(store_id) DO UPDATE SET"
            " applicant_country=excluded.applicant_country,"
            " amazon_brand_name=excluded.amazon_brand_name, updated_at=excluded.updated_at"
            " WHERE m2m_brand_settings.tenant_id=excluded.tenant_id",
            (store_id, tenant_id, body.applicant_country, body.amazon_brand_name, now))
    return get_brand_settings(store_id, tenant_id)


# ── Account export / closure ──────────────────────────────────────────────────

def export_store(store_id: str, tenant_id: str) -> dict[str, Any]:
    return {"trademarks": list_marks(store_id, tenant_id),
            "trademark_checks": list_checks(store_id, tenant_id, limit=MAX_CHECKS),
            "brand_cases": list_cases(store_id, tenant_id),
            "brand_settings": get_brand_settings(store_id, tenant_id)}


PURGE_SQL = {
    "trademark_checks": "DELETE FROM m2m_trademark_checks WHERE tenant_id=?",
    "trademarks": "DELETE FROM m2m_trademarks WHERE tenant_id=?",
    "brand_cases": "DELETE FROM m2m_brand_cases WHERE tenant_id=?",
    "brand_settings": "DELETE FROM m2m_brand_settings WHERE tenant_id=?",
}
