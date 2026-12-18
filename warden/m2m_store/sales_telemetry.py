"""Hourly counters and demand gaps of the public sales agent (Sales Agent 2.0).

Counts only. No buyer message, query, address or session is kept here: a demand gap is a counter
for ``(store, hour, kind, product id or "__store__")``. Anyone can call the public agent, so every
figure is an estimate a stranger could inflate.
"""
from __future__ import annotations

import threading
import time
from typing import Any

from warden.db.ddl_registry import register
from warden.observability import Reason, record_failopen

from . import agentic_profile, categories
from .inventory import _conn, _db_lock

KEEP_SECONDS = 31 * 24 * 3600
STORE_TARGET = "__store__"
WINDOW_HOURS = {"24h": 24, "7d": 7 * 24, "30d": 30 * 24}
_POOL_TTL = 30.0
_MAX_HITS = 10

_DDL = """
    CREATE TABLE IF NOT EXISTS m2m_agent_hourly (
        store_id   TEXT NOT NULL,
        tenant_id  TEXT NOT NULL,
        hour       INTEGER NOT NULL,
        kind       TEXT NOT NULL,
        n          INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (store_id, hour, kind)
    );
    CREATE TABLE IF NOT EXISTS m2m_agent_demand_gaps (
        store_id    TEXT NOT NULL,
        tenant_id   TEXT NOT NULL,
        hour        INTEGER NOT NULL,
        signal_kind TEXT NOT NULL,
        target_id   TEXT NOT NULL,
        n           INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (store_id, hour, signal_kind, target_id)
    );
    CREATE INDEX IF NOT EXISTS ix_agent_hourly_hour ON m2m_agent_hourly(hour);
    CREATE INDEX IF NOT EXISTS ix_agent_gaps_hour ON m2m_agent_demand_gaps(hour);
"""
register("m2m_store", "sales_telemetry", _DDL)

PURGE_SQL = {
    "agent_hourly": "DELETE FROM m2m_agent_hourly WHERE tenant_id=?",
    "agent_demand_gaps": "DELETE FROM m2m_agent_demand_gaps WHERE tenant_id=?",
}

_pool_lock = threading.Lock()
_pool: dict[str, tuple[float, list[tuple[str, frozenset[str], str]]]] = {}


def bump(con: Any, store: dict[str, Any], kind: str, now: int) -> None:
    """Add one to this hour's counter, on the caller's connection."""
    con.execute(
        "INSERT INTO m2m_agent_hourly(store_id, tenant_id, hour, kind, n) VALUES(?,?,?,?,1)"
        " ON CONFLICT(store_id, hour, kind) DO UPDATE SET n=n+1",
        (store["id"], store["tenant_id"], now // 3600, kind))
    if now % 50 == 0:
        oldest = (now - KEEP_SECONDS) // 3600
        con.execute("DELETE FROM m2m_agent_hourly WHERE hour < ?", (oldest,))
        con.execute("DELETE FROM m2m_agent_demand_gaps WHERE hour < ?", (oldest,))


def excluded_products(store: dict[str, Any]) -> list[tuple[str, frozenset[str], str]]:
    """(product id, words, kind) for live products the agent cannot offer: no stock or not READY."""
    from .sales_agent import _tokenize  # sales_agent imports this module

    now = time.monotonic()
    with _pool_lock:
        hit = _pool.get(store["id"])
        if hit and hit[0] > now:
            return hit[1]
    saved = agentic_profile.summaries(store["id"], store["tenant_id"])
    rows = []
    for p in categories.live_products(store["id"], store["tenant_id"]):
        if not p.active or p.feed_visibility == "EXCLUDED":
            continue
        if p.available <= 0:
            kind = "OUT_OF_STOCK_HIT"
        elif saved.get(p.id, {}).get("tier") != "READY":
            kind = "LOW_AI_SCORE_HIT"
        else:
            continue
        rows.append((p.id, frozenset(_tokenize(f"{p.name} {p.description}")), kind))
    with _pool_lock:
        _pool[store["id"]] = (now + _POOL_TTL, rows)
        while len(_pool) > 64:
            _pool.pop(next(iter(_pool)))
    return rows


def clear_pool() -> None:
    with _pool_lock:
        _pool.clear()


def note_search(store: dict[str, Any], words: set[str], found: bool) -> None:
    """Count what a search could not show. ``words`` are matched here and then dropped."""
    if not words:
        return
    try:
        signals = [(kind, pid) for pid, doc, kind in excluded_products(store)
                   if 2 * len(words & doc) >= len(words)][:_MAX_HITS]
        if not signals and not found:
            signals = [("ZERO_RESULT_SEARCH", STORE_TARGET)]
        if not signals:
            return
        hour = int(time.time()) // 3600
        with _db_lock, _conn() as con:
            con.executemany(
                "INSERT INTO m2m_agent_demand_gaps(store_id, tenant_id, hour, signal_kind, target_id, n)"
                " VALUES(?,?,?,?,?,1) ON CONFLICT(store_id, hour, signal_kind, target_id)"
                " DO UPDATE SET n=n+1",
                [(store["id"], store["tenant_id"], hour, kind, target) for kind, target in signals])
    except Exception:  # telemetry never stops an answer
        record_failopen("sales_agent", Reason.BACKEND_ERROR, RuntimeError("demand_gap"))


def counts(store_id: str, tenant_id: str, since_hour: int) -> tuple[dict[str, int], int | None]:
    """(events per kind from ``since_hour``, the first hour anything was ever counted)."""
    with _db_lock, _conn() as con:
        rows = con.execute(
            "SELECT kind, SUM(n) AS n FROM m2m_agent_hourly WHERE tenant_id=? AND store_id=? AND hour>=?"
            " GROUP BY kind", (tenant_id, store_id, since_hour)).fetchall()
        first = con.execute("SELECT MIN(hour) AS h FROM m2m_agent_hourly WHERE tenant_id=? AND store_id=?",
                            (tenant_id, store_id)).fetchone()["h"]
    return {r["kind"]: int(r["n"]) for r in rows}, first


def gaps(store_id: str, tenant_id: str, since_hour: int) -> list[tuple[str, str, int]]:
    """(kind, target id, hits) from ``since_hour``, most hit first."""
    with _db_lock, _conn() as con:
        rows = con.execute(
            "SELECT signal_kind, target_id, SUM(n) AS n FROM m2m_agent_demand_gaps"
            " WHERE tenant_id=? AND store_id=? AND hour>=? GROUP BY signal_kind, target_id"
            " ORDER BY n DESC, target_id", (tenant_id, store_id, since_hour)).fetchall()
    return [(r["signal_kind"], r["target_id"], int(r["n"])) for r in rows]


def export_store(store_id: str, tenant_id: str) -> dict[str, Any]:
    with _db_lock, _conn() as con:
        hourly = con.execute(
            "SELECT hour, kind, n FROM m2m_agent_hourly WHERE tenant_id=? AND store_id=? ORDER BY hour, kind",
            (tenant_id, store_id)).fetchall()
    return {"agent_hourly_counts": [{"hour_start_unix": r["hour"] * 3600, "kind": r["kind"], "count": r["n"]}
                                    for r in hourly],
            "agent_demand_gaps": [
                {"signal_kind": k, "target_id": t, "hits": n} for k, t, n in gaps(store_id, tenant_id, 0)]}
