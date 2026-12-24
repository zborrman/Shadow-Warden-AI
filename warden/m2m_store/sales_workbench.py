"""The seller's Sales Agent workbench (Sales Agent 2.0): settings, figures and self-tests.

Everything here is for the signed-in owner of one store. The public agent is not changed by it,
except for the three display texts the widget shows. The sandbox runs the same ``respond`` a
buyer gets, with ``preview=True``: nothing is counted, held, reported or bought.
"""
from __future__ import annotations

import json
import time
from datetime import UTC, datetime
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator

from warden.db.ddl_registry import register

from . import (
    ai_feeds,
    attribution,
    categories,
    fulfillment_3pl,
    native_checkout,
    sales_agent,
    sales_telemetry,
)
from . import connected_sites as csites
from . import storefront as sf
from .agentic_profile import THRESHOLD, summaries
from .inventory import _conn, _db_lock
from .security import validate_content_string

_DDL = """
    CREATE TABLE IF NOT EXISTS m2m_sales_agent_configs (
        store_id   TEXT PRIMARY KEY,
        tenant_id  TEXT NOT NULL,
        data_json  TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
"""
register("m2m_store", "sales_workbench", _DDL)

PURGE_SQL = {"sales_agent_config": "DELETE FROM m2m_sales_agent_configs WHERE tenant_id=?"}

# The greeting never promises a payment page the store cannot open. A store that can take a
# payment gets the second text until the seller saves their own.
QUOTE_GREETING = "Ask about a product, compare two, or request a quote."
CHECKOUT_GREETING = "Ask about a product, compare two, or ask for a checkout link."

Prompt = Annotated[str, StringConstraints(min_length=1, max_length=80)]


def _clean(value: str, label: str) -> str:
    text = " ".join(value.split())
    if not text:
        raise ValueError(f"{label} cannot be empty")
    if any(c in "<>`" or not c.isprintable() for c in text):
        raise ValueError(f"{label} contains characters that are not allowed")
    return text


class SalesAgentConfig(BaseModel):
    """Display texts only. None of them changes what the agent says about a product or a price."""

    model_config = ConfigDict(extra="forbid")

    agent_display_name: str = Field(default="Product Advisor", min_length=2, max_length=40)
    welcome_message: str = Field(default=QUOTE_GREETING, min_length=5, max_length=240)
    starter_prompts: list[Prompt] = Field(default_factory=list, max_length=4)

    @field_validator("agent_display_name", "welcome_message")
    @classmethod
    def _one_line(cls, value: str) -> str:
        return _clean(value, "This text")

    @field_validator("starter_prompts")
    @classmethod
    def _prompts(cls, items: list[str]) -> list[str]:
        return [_clean(x, "A starter prompt") for x in items]


class SandboxIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    message: str = Field(..., min_length=1, max_length=500)
    simulated_country: str = Field(default="US", pattern=r"^[A-Z]{2}$")

    @field_validator("message")
    @classmethod
    def _not_blank(cls, value: str) -> str:
        if not sales_agent.sanitize_buyer_query(value)[0]:  # whitespace or control characters only
            raise ValueError("The message is empty")
        return value


def _store(store_id: str, tenant_id: str) -> dict[str, Any]:
    return sf.get_store(store_id, tenant_id) | {"tenant_id": tenant_id}  # 404 for another tenant


def _stored(store_id: str) -> dict[str, Any] | None:
    with _db_lock, _conn() as con:
        row = con.execute("SELECT data_json FROM m2m_sales_agent_configs WHERE store_id=?",
                          (store_id,)).fetchone()
    return json.loads(row["data_json"]) if row else None


def _default_greeting(store_id: str) -> str:
    return CHECKOUT_GREETING if native_checkout.enabled(store_id) else QUOTE_GREETING


def saved_config(store_id: str) -> SalesAgentConfig:
    """The store's display texts, or the defaults. The caller has already gated the store.

    A greeting the seller never saved follows the store's current checkout mode."""
    raw = _stored(store_id) or {}
    if "welcome_message" not in raw:
        raw = raw | {"welcome_message": _default_greeting(store_id)}
    return SalesAgentConfig.model_validate(raw)


def get_config(store_id: str, tenant_id: str) -> dict[str, Any]:
    _store(store_id, tenant_id)
    return saved_config(store_id).model_dump()


def put_config(store_id: str, tenant_id: str, body: SalesAgentConfig) -> dict[str, Any]:
    _store(store_id, tenant_id)
    raw = body.model_dump()
    if "welcome_message" not in body.model_fields_set:
        # Left out: keep a greeting the seller saved, otherwise store none so the default
        # keeps following the checkout mode.
        kept = (_stored(store_id) or {}).get("welcome_message")
        raw.pop("welcome_message")
        if kept is not None:
            raw["welcome_message"] = kept
    # Buyers read these, so they pass the same screen as catalog text.
    for value in (raw["agent_display_name"], raw.get("welcome_message", ""), *raw["starter_prompts"]):
        validate_content_string(value, "sales agent text")
    with _db_lock, _conn() as con:
        write_config(con, store_id, tenant_id, raw)
    return saved_config(store_id).model_dump()


def write_config(con: Any, store_id: str, tenant_id: str, raw: dict[str, Any]) -> None:
    """Store screened display texts on the caller's connection."""
    con.execute(
        "INSERT INTO m2m_sales_agent_configs(store_id, tenant_id, data_json, updated_at) VALUES(?,?,?,?)"
        " ON CONFLICT(store_id) DO UPDATE SET data_json=excluded.data_json, updated_at=excluded.updated_at"
        " WHERE m2m_sales_agent_configs.tenant_id=excluded.tenant_id",
        (store_id, tenant_id, json.dumps(raw), datetime.now(UTC).isoformat()))


def export_store(store_id: str, tenant_id: str) -> dict[str, Any]:
    with _db_lock, _conn() as con:
        row = con.execute("SELECT data_json FROM m2m_sales_agent_configs WHERE store_id=? AND tenant_id=?",
                          (store_id, tenant_id)).fetchone()
    return {"sales_agent_config": json.loads(row["data_json"]) if row else None}


# ── Readiness and figures ─────────────────────────────────────────────────────

def _blocking(store: dict[str, Any]) -> list[str]:
    """Why the public agent answers 404, in the words of ``ai_feeds.open_store``."""
    reasons = []
    if not store["active"]:
        reasons.append("store_hidden")
    if not ai_feeds.is_enabled(store["id"]):
        reasons.append("ai_feeds_off")
    return reasons


def readiness(store: dict[str, Any]) -> dict[str, Any]:
    sid, tenant = store["id"], store["tenant_id"]
    saved = summaries(sid, tenant)
    products = [p for p in categories.live_products(sid, tenant) if p.active]
    return {
        "visible_to_buyers": bool(store["active"]),
        "public_ai_feeds_enabled": ai_feeds.is_enabled(sid),
        "is_publicly_live": not _blocking(store),
        "checkout_mode": native_checkout.get_config(sid, tenant)["checkout_mode"],
        "active_mcp_tools": list(sales_agent._tools_for(store, "mcp_jsonrpc")),
        "ai_ready_skus": sum(saved.get(p.id, {}).get("tier") == "READY" for p in products),
        "total_skus": len(products),
        "ready_score": THRESHOLD,
        "has_shipping_zone": bool(sf.list_zones(sid)),
        "has_active_warehouse": fulfillment_3pl.has_active_warehouse(sid),
        "connected_verified_sites": sum(s["status"] == "ACTIVE" for s in csites.list_sites(sid, tenant)),
    }


def _checkouts(store_id: str, tenant_id: str, since: datetime) -> dict[str, Any]:
    """Payment pages opened by an agent over MCP, and those a signed webhook marked paid."""
    cut = since.isoformat()
    with _db_lock, _conn() as con:
        opened = con.execute(
            "SELECT COUNT(*) AS n FROM checkout_sessions WHERE store_id=? AND tenant_id=?"
            " AND source_channel='mcp' AND created_at>=?", (store_id, tenant_id, cut)).fetchone()["n"]
        paid = con.execute(
            "SELECT currency, COUNT(*) AS n, SUM(total_minor) AS minor FROM checkout_sessions"
            " WHERE store_id=? AND tenant_id=? AND source_channel='mcp' AND state='PAID' AND paid_at>=?"
            " GROUP BY currency", (store_id, tenant_id, cut)).fetchall()
    return {"native_checkout_sessions": int(opened),
            "paid_agent_orders": sum(int(r["n"]) for r in paid),
            "paid_agent_volume_minor": {r["currency"]: int(r["minor"]) for r in paid}}


def _demand(store: dict[str, Any], since_hour: int) -> dict[str, Any]:
    sid, tenant = store["id"], store["tenant_id"]
    products = {p.id: p for p in categories.live_products(sid, tenant)}
    saved = summaries(sid, tenant)
    out: dict[str, Any] = {"zero_result_searches": 0, "low_ai_score_skus": [], "out_of_stock_skus": []}
    for kind, target, hits in sales_telemetry.gaps(sid, tenant, since_hour):
        if kind == "ZERO_RESULT_SEARCH":
            out["zero_result_searches"] = hits
            continue
        p = products.get(target)
        if p is None:  # deleted since it was counted
            continue
        row = {"product_id": p.id, "sku": p.sku or "", "title": p.name, "hit_count": hits}
        if kind == "LOW_AI_SCORE_HIT":
            out["low_ai_score_skus"].append(row | {"ai_score": saved.get(p.id, {}).get("score", 0)})
        else:
            out["out_of_stock_skus"].append(row)
    return out


def window_figures(store_id: str, tenant_id: str, window: str) -> dict[str, Any]:
    """Readiness, funnel, attribution and demand gaps for ``24h``, ``7d`` or ``30d``."""
    store = _store(store_id, tenant_id)
    hours = sales_telemetry.WINDOW_HOURS[window]
    now = int(time.time())
    since_hour = now // 3600 - hours
    by, first = sales_telemetry.counts(store_id, tenant_id, since_hour)
    confirmed = attribution.summary(store_id, tenant_id, hours=hours)
    return {
        "window": window,
        # Longer windows start when counting did; before that is unknown, not zero.
        "counted_since_unix": None if first is None else max(first, since_hour) * 3600,
        "readiness": readiness(store),
        "funnel": {
            "searches": by.get("search", 0), "mcp_calls": by.get("mcp", 0),
            "mcp_error_calls": by.get("mcp_error", 0), "handoff_links": by.get("handoff", 0),
            "native_quotes": by.get("native_quote", 0),
        } | _checkouts(store_id, tenant_id, datetime.fromtimestamp(now - hours * 3600, UTC)),
        "attribution": {"confirmed_conversions": confirmed["attributed_orders_24h"],
                        "attributed_volume_by_currency": confirmed["attributed_revenue_by_currency"]},
        "demand_gaps": _demand(store, since_hour),
    }


# ── Self-tests ────────────────────────────────────────────────────────────────

def mcp_probe(store_id: str, tenant_id: str) -> dict[str, Any]:
    """``tools/list`` against the store's own handler, in process: no network is used."""
    store = _store(store_id, tenant_id)
    start = time.perf_counter()
    answer = sales_agent.handle_mcp(store, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    latency = round((time.perf_counter() - start) * 1000, 1)
    reasons = _blocking(store)
    # What the public address would answer, from the same two switches; nothing is requested.
    return {"public_endpoint_expected": 404 if reasons else 200, "is_live": not reasons,
            "protocol_version": sales_agent.MCP_VERSIONS[0],
            "tools": [t["name"] for t in (answer or {}).get("result", {}).get("tools", [])],
            "blocking_reasons": reasons, "in_process_latency_ms": latency}


def _evaluations(store: dict[str, Any], offered: list[Any]) -> list[dict[str, Any]]:
    saved = summaries(store["id"], store["tenant_id"])
    shown = {i.product_id for i in offered}
    rows = []
    for p in categories.live_products(store["id"], store["tenant_id"]):
        if not p.active:
            continue
        if p.id in shown:
            disposition = "RECOMMENDABLE"
        elif p.feed_visibility == "EXCLUDED":
            disposition = "EXCLUDED_FROM_FEED"
        elif p.available <= 0:
            disposition = "OUT_OF_STOCK"
        elif saved.get(p.id, {}).get("tier") != "READY":
            disposition = "LOW_AI_SCORE"
        else:
            disposition = "NOT_OFFERED"  # no photo, or another rule of the public feeds
        rows.append({"product_id": p.id, "title": p.name, "ai_score": saved.get(p.id, {}).get("score", 0),
                     "disposition": disposition})
    return rows[:50]


def sandbox_turn(store_id: str, tenant_id: str, body: SandboxIn) -> dict[str, Any]:
    """The owner's test turn, also while the store is hidden. Returns the reply and what was done."""
    store = _store(store_id, tenant_id)
    start = time.perf_counter()
    out = sales_agent.respond(store, body.message, "0" * 32, preview=True)
    offered = sales_agent.load_catalog(store)
    plan = out.get("checkout_plan")
    clean, injected = sales_agent.sanitize_buyer_query(body.message)
    searched = bool(offered) and not injected and bool(clean)  # respond() refuses before searching otherwise
    tools = ((["search_catalog"] if searched else []) + (["compare_products"] if out.get("comparison") else [])
             + (["prepare_checkout_plan"] if plan else []))
    delivery: dict[str, Any] = {
        "shipping_zone": any(body.simulated_country in z["countries"] or "*" in z["countries"]
                             for z in sf.list_zones(store_id)),
        "warehouse": None,
    }
    natives = [(x["product_id"], x["quantity"]) for x in (plan or {}).get("line_items", [])
               if ":" not in x["product_id"]]
    if natives and fulfillment_3pl.has_active_warehouse(store_id):
        delivery["warehouse"] = fulfillment_3pl.regional_check(store_id, body.simulated_country, natives)
    return {
        "reply": out["reply_text"],
        "checkout_plan": plan,
        "recommended_items": out["recommended_items"],
        "trace": {
            "simulated_country": body.simulated_country,
            "checkout_mode": native_checkout.get_config(store_id, tenant_id)["checkout_mode"],
            "draft_preview": bool(_blocking(store)),
            "tools_invoked": tools,
            "products": _evaluations(store, offered),
            "delivery": delivery,
            "checkout_action": plan["action_type"] if plan else "NONE",
            "unlisted_fact_refused": "The seller has not listed" in out["reply_text"],
            "latency_ms": round((time.perf_counter() - start) * 1000, 1),
        },
    }
