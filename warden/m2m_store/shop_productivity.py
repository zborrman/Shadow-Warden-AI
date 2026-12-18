"""Task 21: shop productivity - what sells, what to reorder, what is stuck.

Every figure is an estimate from the seller's own rows. A figure with no source
is ``None``, never zero:

* Sales are paid native checkouts plus order requests the seller marked paid,
  shipped or completed ("the seller says so"), returned as two separate sums.
  Pending and accepted requests are unpaid: they are only ``quote_demand_units``.
* No per-product agent funnel and no per-product returns are recorded.
* Margin and stock cost need ``cogs_minor``; an aggregate needs it on every item.
* Money is integer minor units in the store's default currency. Nothing is
  converted: a sale in another currency counts as units, not revenue.

``cogs_minor`` is seller-private, so it lives in its own table and never on the
product record that buyers' agents and feeds read.
"""
from __future__ import annotations

import csv
import io
import json
import time
from datetime import UTC, datetime, timedelta
from decimal import ROUND_HALF_UP, Decimal
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from warden.db.ddl_registry import register

from . import agentic_profile as agentic
from . import ai_feeds, categories, media
from . import fulfillment_3pl as f3
from . import storefront as sf
from .catalog_io import safe_cell
from .inventory import _conn, _db_lock, _now_iso
from .models import MINOR_DIGITS

register("m2m_store", "shop_productivity", """
    CREATE TABLE IF NOT EXISTS m2m_product_unit_economics (
        product_id              TEXT PRIMARY KEY,
        store_id                TEXT NOT NULL,
        tenant_id               TEXT NOT NULL,
        cogs_minor              INTEGER,
        supplier_lead_time_days INTEGER NOT NULL DEFAULT 14,
        updated_at              TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_m2m_unit_economics_store
        ON m2m_product_unit_economics(tenant_id, store_id);
""")

PURGE_SQL = {"unit_economics": "DELETE FROM m2m_product_unit_economics WHERE tenant_id=?"}
WINDOWS = (7, 30, 60, 90)
TARGET_COVER_DAYS = 45
DEFAULT_LEAD_DAYS = 14
NEW_PRODUCT_DAYS = 21
CONFIRMED = ("PAID", "SHIPPED", "COMPLETED")  # the seller's word that money or goods moved
UNPAID = ("PENDING_MERCHANT", "ACCEPTED")

UNCATEGORIZED = "__uncategorized__"  # a row of the Categories report, never a real category id
ABCGrade = Literal["A", "B", "C"]
Action = Literal["REORDER_URGENT", "FIX_AI_BLOCKER", "SCALE_WINNER", "HOLD_OPTIMIZE",
                 "CLEAR_DEAD_STOCK"]
ACTIONS: tuple[Action, ...] = ("REORDER_URGENT", "FIX_AI_BLOCKER", "CLEAR_DEAD_STOCK",
                               "SCALE_WINNER", "HOLD_OPTIMIZE")  # most urgent first


class ProductMetricsInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    product_id: str
    sku: str = ""
    title: str
    price_minor: int | None = Field(default=None, ge=0)
    cogs_minor: int | None = Field(default=None, ge=0)
    current_stock: int = Field(..., ge=0)
    stock_source: Literal["store", "warehouse"] = "store"
    supplier_lead_time_days: int = Field(default=DEFAULT_LEAD_DAYS, ge=1, le=365)
    ai_score: int = Field(default=0, ge=0, le=100)
    ai_eligible: bool = False
    units_sold: int = Field(default=0, ge=0)  # paid plus seller-confirmed, any currency
    priced_units: int = Field(default=0, ge=0)  # the part with revenue in this currency
    paid_checkout_revenue_minor: int = Field(default=0, ge=0)
    seller_confirmed_revenue_minor: int = Field(default=0, ge=0)
    quote_demand_units: int = Field(default=0, ge=0)
    days_since_created: int = Field(default=0, ge=0)


class ScoreBreakdown(BaseModel):
    """The four parts of the 0-100 productivity score, as shown to the seller."""
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    velocity_pts: int = Field(..., ge=0, le=40)
    ai_readiness_pts: int = Field(..., ge=0, le=30)
    stock_health_pts: int = Field(..., ge=0, le=20)
    quality_pts: int = Field(..., ge=0, le=10)
    total_score: int = Field(..., ge=0, le=100)
    returns_tracked: bool = False  # False: returns are not recorded, quality is a flat 10


def compute_score_breakdown(
    *, sell_through_pct: float, ai_score: int, current_stock: int, units_sold: int,
    is_dead_stock: bool, doi: float | None, lead_time_days: int,
    return_rate_pct: float | None = None,
) -> ScoreBreakdown:
    """The score and its parts. The total is rounded once, from the unrounded parts."""
    velocity = min(40.0, sell_through_pct / 80.0 * 40.0)
    readiness = ai_score / 100.0 * 30.0
    if current_stock == 0 and units_sold > 0:
        health = 4.0
    elif is_dead_stock:
        health = 2.0
    elif doi is not None and doi < lead_time_days:
        health = 10.0
    else:
        health = 20.0
    quality = (10.0 if return_rate_pct is None or return_rate_pct <= 8.0
               else max(0.0, 10.0 - (return_rate_pct - 8.0)))
    total = max(0, min(100, round(velocity + readiness + health + quality)))
    parts = [round(velocity), round(readiness), round(health), round(quality)]
    caps = (40, 30, 20, 10)
    residual = total - sum(parts)  # rounding the parts one by one can be off the total by a point or two
    for i in (3, 2, 1, 0):  # give it to (or take it from) whichever part has room, within its bounds
        step = max(-parts[i], min(caps[i] - parts[i], residual))
        parts[i] += step
        residual -= step
    return ScoreBreakdown(velocity_pts=parts[0], ai_readiness_pts=parts[1], stock_health_pts=parts[2],
                          quality_pts=parts[3], total_score=total,
                          returns_tracked=return_rate_pct is not None)


class ProductProductivityRow(BaseModel):
    model_config = ConfigDict(extra="forbid")

    product_id: str
    sku: str
    title: str
    abc_grade: ABCGrade
    revenue_share_pct: float = Field(..., ge=0.0, le=100.0, allow_inf_nan=False)
    revenue_minor: int
    paid_checkout_revenue_minor: int
    seller_confirmed_revenue_minor: int
    units_sold: int
    quote_demand_units: int
    return_rate_pct: float | None = None  # not recorded per product
    agent_conversion_pct: float | None = None  # not recorded per product
    price_minor: int | None
    cogs_minor: int | None
    supplier_lead_time_days: int
    current_stock: int
    stock_source: str
    sell_through_pct: float = Field(..., ge=0.0, le=100.0, allow_inf_nan=False)
    daily_velocity: float = Field(..., ge=0.0, allow_inf_nan=False)
    days_of_inventory: float | None = None
    reorder_qty_suggested: int = 0
    gross_margin_minor: int | None = None
    gross_margin_pct: float | None = None
    gmroi: float | None = None
    inventory_retail_value_minor: int | None = None
    inventory_cost_value_minor: int | None = None
    is_dead_stock: bool
    ai_score: int
    ai_eligible: bool
    productivity_score: int = Field(..., ge=0, le=100)
    score_breakdown: ScoreBreakdown
    recommended_action: Action
    action_reason: str
    # Independent of the one action above: a product can carry several risks at once.
    flag_reorder_urgent: bool = False
    flag_ai_blocker: bool = False


def dead_stock_rule(window_days: int) -> dict[str, int]:
    """The rule the dead-stock flag applies, for the screen to quote."""
    return {"window_days": window_days, "min_age_days": NEW_PRODUCT_DAYS}


def _pct(part: float, whole: float) -> float | None:
    return round(part / whole * 100.0, 1) if whole > 0 else None


def compute_product_productivity(
    items: list[ProductMetricsInput], *, window_days: int = 30,
) -> list[ProductProductivityRow]:
    """One store's products (one currency), ranked by revenue."""
    if window_days <= 0:
        raise ValueError("window_days must be positive")

    def revenue(i: ProductMetricsInput) -> int:
        return i.paid_checkout_revenue_minor + i.seller_confirmed_revenue_minor

    total = sum(revenue(i) for i in items)
    cum = 0
    out: list[ProductProductivityRow] = []
    for item in sorted(items, key=lambda x: (-revenue(x), -x.units_sold, x.product_id)):
        rev = revenue(item)
        grade: ABCGrade = "C"
        share = 0.0
        if rev > 0:
            before = cum / total * 100.0
            cum += rev
            share = round(rev / total * 100.0, 2)
            grade = "A" if before < 80.0 else ("B" if before < 95.0 else "C")

        stock, sold, lead = item.current_stock, item.units_sold, item.supplier_lead_time_days
        sell_through = _pct(sold, sold + stock) or 0.0
        velocity = sold / window_days
        doi = round(stock / velocity, 1) if velocity else None
        reorder = 0
        if doi is not None and doi <= lead + 7:
            needed = int((Decimal(sold) * (lead + TARGET_COVER_DAYS) / window_days)
                         .quantize(Decimal("1"), rounding=ROUND_HALF_UP))
            reorder = max(0, needed - stock)

        cost_value = margin = margin_pct = gmroi = None
        if item.cogs_minor is not None:
            cost_value = stock * item.cogs_minor
            if rev > 0:
                margin = rev - item.cogs_minor * item.priced_units
                margin_pct = _pct(margin, rev)
                if cost_value > 0:
                    gmroi = round(margin * (365.0 / window_days) / cost_value, 2)

        is_new = item.days_since_created < NEW_PRODUCT_DAYS
        dead = stock > 0 and sold == 0 and not is_new

        breakdown = compute_score_breakdown(
            sell_through_pct=sell_through, ai_score=item.ai_score, current_stock=stock, units_sold=sold,
            is_dead_stock=dead, doi=doi, lead_time_days=lead)  # returns are not recorded: no deduction

        needs_reorder = (grade != "C" or sold >= 5) and (stock == 0 or (doi is not None and doi <= lead))
        ai_blocked = not item.ai_eligible or item.ai_score < agentic.THRESHOLD

        action: Action
        if needs_reorder:
            action = "REORDER_URGENT"
            reason = ("Out of stock on an active seller" if stock == 0
                      else f"About {doi} days of stock left, supplier lead time {lead} days")
        elif ai_blocked:
            action = "FIX_AI_BLOCKER"
            reason = f"AI readiness {item.ai_score}/100: the product profile is not ready"
        elif dead or (grade == "C" and sell_through < 20.0 and stock > 0 and not is_new):
            action = "CLEAR_DEAD_STOCK"
            reason = (f"No sales in {window_days} days with {stock} units on hand" if dead
                      else f"Slow mover: {sell_through}% sell-through, class C")
        elif grade == "A" and sell_through >= 50.0:
            action = "SCALE_WINNER"
            reason = f"Class A: {share}% of revenue, AI readiness {item.ai_score}/100"
        else:
            action = "HOLD_OPTIMIZE"
            reason = f"Class {grade}, {sell_through}% sell-through"

        out.append(ProductProductivityRow(
            product_id=item.product_id, sku=item.sku, title=item.title, abc_grade=grade,
            revenue_share_pct=share, revenue_minor=rev,
            paid_checkout_revenue_minor=item.paid_checkout_revenue_minor,
            seller_confirmed_revenue_minor=item.seller_confirmed_revenue_minor,
            units_sold=sold, quote_demand_units=item.quote_demand_units,
            price_minor=item.price_minor, cogs_minor=item.cogs_minor,
            supplier_lead_time_days=lead, current_stock=stock, stock_source=item.stock_source,
            sell_through_pct=sell_through, daily_velocity=round(velocity, 3),
            days_of_inventory=doi, reorder_qty_suggested=reorder,
            gross_margin_minor=margin, gross_margin_pct=margin_pct, gmroi=gmroi,
            inventory_retail_value_minor=None if item.price_minor is None else stock * item.price_minor,
            inventory_cost_value_minor=cost_value, is_dead_stock=dead,
            ai_score=item.ai_score, ai_eligible=item.ai_eligible,
            productivity_score=breakdown.total_score, score_breakdown=breakdown,
            recommended_action=action, action_reason=reason,
            flag_reorder_urgent=needs_reorder, flag_ai_blocker=ai_blocked))
    return out


# ── Reading the store ─────────────────────────────────────────────────────────

def _since(days: int) -> str:
    return (datetime.now(UTC) - timedelta(days=days)).isoformat()


def _sales(store_id: str, tenant_id: str, currency: str, start: str, end: str) -> dict[str, Any]:
    """Sales per product between two ISO instants, plus order counts."""
    per: dict[str, dict[str, int]] = {}
    orders = {"paid_checkouts": 0, "seller_confirmed": 0}

    def add(pid: str, **amounts: int) -> None:
        row = per.setdefault(pid, dict.fromkeys(("units", "priced", "paid", "confirmed", "quoted"), 0))
        for key, value in amounts.items():
            row[key] += value

    marks = ",".join("?" * (len(CONFIRMED) + len(UNPAID)))
    with _db_lock, _conn() as con:
        paid = con.execute(
            "SELECT currency, line_items_json FROM checkout_sessions WHERE store_id=? AND tenant_id=?"
            " AND state='PAID' AND paid_at>=? AND paid_at<?", (store_id, tenant_id, start, end)).fetchall()
        requests = con.execute(
            f"SELECT status, currency, items_json FROM m2m_order_requests WHERE store_id=?"
            f" AND seller_tenant_id=? AND created_at>=? AND created_at<? AND status IN ({marks})",
            (store_id, tenant_id, start, end, *CONFIRMED, *UNPAID)).fetchall()
    for r in paid:
        orders["paid_checkouts"] += 1
        here = r["currency"] == currency
        for line in json.loads(r["line_items_json"]):
            qty = int(line["qty"])
            add(line["product_id"], units=qty, priced=qty if here else 0,
                paid=qty * int(line["unit_minor"]) if here else 0)
    for r in requests:
        here = r["currency"] == currency
        confirmed = r["status"] in CONFIRMED
        orders["seller_confirmed"] += int(confirmed)
        for line in json.loads(r["items_json"]):
            qty = int(line["qty"])
            if confirmed:
                add(line["product_id"], units=qty, priced=qty if here else 0,
                    confirmed=qty * int(line["unit_minor"]) if here else 0)
            else:
                add(line["product_id"], quoted=qty)
    return {"per_product": per, "orders": orders}


def economics(store_id: str, tenant_id: str) -> dict[str, dict[str, Any]]:
    with _db_lock, _conn() as con:
        rows = con.execute(
            "SELECT product_id, cogs_minor, supplier_lead_time_days FROM m2m_product_unit_economics"
            " WHERE tenant_id=? AND store_id=?", (tenant_id, store_id)).fetchall()
    return {r["product_id"]: dict(r) for r in rows}


def _warehouse_stock(store_id: str) -> dict[str, int]:
    """SKU -> units the seller's active warehouses can promise."""
    with _db_lock, _conn() as con:
        rows = con.execute(
            "SELECT i.sku, i.on_hand, i.reserved, w.safety_stock_buffer, w.provider,"
            " w.provider_location_id FROM warehouse_inventory i JOIN warehouse_locations w"
            " ON w.id=i.warehouse_id WHERE i.store_id=? AND w.is_active=1", (store_id,)).fetchall()
    out: dict[str, int] = {}
    for r in rows:
        if f3._unlocated(r):
            continue
        atp = f3.available_to_promise(r["on_hand"], r["reserved"], r["safety_stock_buffer"])
        out[r["sku"]] = out.get(r["sku"], 0) + atp
    return out


def _created(ids: list[str]) -> dict[str, str]:
    if not ids:
        return {}
    with _db_lock, _conn() as con:
        rows = con.execute(f"SELECT id, created_at FROM m2m_products WHERE id IN ({','.join('?' * len(ids))})",
                           ids).fetchall()
    return {r["id"]: r["created_at"] for r in rows}


def _age_days(created_at: str) -> int:
    try:
        created = datetime.fromisoformat(created_at)
    except ValueError:
        return 0  # unknown age is treated as new: nothing is called dead on a guess
    return max(0, int((time.time() - created.timestamp()) // 86400))


def _store(store_id: str, tenant_id: str) -> dict[str, Any]:
    return sf.get_store(store_id, tenant_id) | {"tenant_id": tenant_id}  # 404 for another tenant


def store_report(store_id: str, tenant_id: str, window_days: int) -> dict[str, Any]:
    """Rows for one store, plus this and the previous window's sales totals."""
    store = _store(store_id, tenant_id)
    currency = store["default_currency"]
    products = [p for p in categories.live_products(store_id, tenant_id) if p.active]
    cut = _since(window_days)  # one instant, so no sale can fall in both windows
    now_sales = _sales(store_id, tenant_id, currency, cut, _now_iso())
    before = _sales(store_id, tenant_id, currency, _since(window_days * 2), cut)
    profiles = ai_feeds._profiles(store_id, tenant_id)
    costs = economics(store_id, tenant_id)
    warehouse = _warehouse_stock(store_id)
    created = _created([p.id for p in products])
    items = []
    for p in products:
        prof = profiles.get(p.id) or agentic.ProfileIn()
        verdict = agentic.evaluate(p.name, p.description, prof, len(media.list_images(p.id)))
        prices = {x["currency"]: x["amount_minor"] for x in sf.get_prices(p.id)}
        sold = now_sales["per_product"].get(p.id, {})
        cost = costs.get(p.id, {})
        in_warehouse = bool(p.sku) and p.sku in warehouse
        items.append(ProductMetricsInput(
            product_id=p.id, sku=p.sku, title=p.name, price_minor=prices.get(currency),
            cogs_minor=cost.get("cogs_minor"),
            supplier_lead_time_days=cost.get("supplier_lead_time_days") or DEFAULT_LEAD_DAYS,
            current_stock=warehouse[p.sku] if in_warehouse else max(0, p.stock - p.reserved),
            stock_source="warehouse" if in_warehouse else "store",
            ai_score=verdict["readiness_score"], ai_eligible=verdict["tier"] == "READY",
            units_sold=sold.get("units", 0), priced_units=sold.get("priced", 0),
            paid_checkout_revenue_minor=sold.get("paid", 0),
            seller_confirmed_revenue_minor=sold.get("confirmed", 0),
            quote_demand_units=sold.get("quoted", 0),
            days_since_created=_age_days(created.get(p.id, ""))))

    def totals(sales: dict[str, Any]) -> dict[str, int]:
        per = sales["per_product"].values()
        return {"revenue_minor": sum(x["paid"] + x["confirmed"] for x in per),
                "units_sold": sum(x["units"] for x in per),
                "orders": sum(sales["orders"].values())}

    # Margin covers every product that sold, including ones since switched off or deleted.
    margins = []
    for pid, sold in now_sales["per_product"].items():
        revenue = sold["paid"] + sold["confirmed"]
        if sold["priced"] > 0:  # a free line still costs its COGS
            cogs = costs.get(pid, {}).get("cogs_minor")
            margins.append(None if cogs is None else revenue - cogs * sold["priced"])

    return {"store": store, "currency": currency, "products": products, "margins": margins,
            "rows": compute_product_productivity(items, window_days=window_days),
            "current": totals(now_sales), "previous": totals(before)}


def _all_or_none(values: list[Any]) -> int | None:
    """A sum only when every part is known."""
    return None if any(v is None for v in values) else sum(values)


def _at_risk(row: ProductProductivityRow) -> tuple[int | None, str]:
    """(amount, what it is). Only a seller with real sales has revenue at stake; the rest is stock."""
    if row.recommended_action == "REORDER_URGENT" and row.daily_velocity > 0:
        return row.revenue_minor, "revenue_at_stake"
    return row.inventory_retail_value_minor, "inventory_retail_value"  # retail value on hand, not lost sales


def _is_clear_list(row: ProductProductivityRow) -> bool:
    """What the Clear dead stock list shows: dead stock, or a slow mover the action names."""
    return row.is_dead_stock or row.recommended_action == "CLEAR_DEAD_STOCK"


def summary(tenant_id: str, store_id: str | None, window_days: int) -> dict[str, Any]:
    ids = [store_id] if store_id else [s["id"] for s in sf.list_stores(tenant_id)]
    reports = [store_report(sid, tenant_id, window_days) for sid in ids]
    money: dict[str, dict[str, Any]] = {}
    queue: list[dict[str, Any]] = []
    counts = dict.fromkeys(ACTIONS, 0)
    urgent = 0
    for currency in sorted({r["currency"] for r in reports}):
        mine = [r for r in reports if r["currency"] == currency]
        rows = [row for r in mine for row in r["rows"]]
        margins = [m for r in mine for m in r["margins"]]
        money[currency] = {
            **{k: sum(r["current"][k] for r in mine) for k in ("revenue_minor", "units_sold", "orders")},
            "previous": {k: sum(r["previous"][k] for r in mine)
                         for k in ("revenue_minor", "units_sold", "orders")},
            "gross_margin_minor": _all_or_none(margins) if margins else None,
            "inventory_retail_value_minor": _all_or_none(
                [r.inventory_retail_value_minor for r in rows if r.current_stock > 0]),
            "inventory_cost_value_minor": _all_or_none(
                [r.inventory_cost_value_minor for r in rows if r.current_stock > 0]),
        }
    all_rows: list[ProductProductivityRow] = []
    for report in reports:
        for row in report["rows"]:
            all_rows.append(row)
            counts[row.recommended_action] += 1
            if row.recommended_action == "REORDER_URGENT" and row.abc_grade != "C" or row.recommended_action == "FIX_AI_BLOCKER" and row.current_stock >= 10:
                urgent += 1
            if row.recommended_action != "HOLD_OPTIMIZE":
                amount, kind = _at_risk(row)
                queue.append(row.model_dump() | {"store_id": report["store"]["id"],
                                                 "currency": report["currency"],
                                                 "at_risk_minor": amount, "at_risk_kind": kind})
    queue.sort(key=lambda x: (ACTIONS.index(x["recommended_action"]), x["at_risk_minor"] is None,
                              -(x["at_risk_minor"] or 0), x["product_id"]))
    ready = sum(r.ai_eligible for r in all_rows)
    flags = {"dead_stock_total": sum(r.is_dead_stock for r in all_rows),
             "ai_blocker_total": sum(r.flag_ai_blocker for r in all_rows),
             "reorder_urgent_total": sum(r.flag_reorder_urgent for r in all_rows),
             "clear_dead_stock_list_total": sum(_is_clear_list(r) for r in all_rows)}
    return {"window_days": window_days, "money": money, "action_counts": counts,
            "primary_action_counts": counts, "risk_flag_counts": flags,
            "dead_stock_rule": dead_stock_rule(window_days),
            "priority_queue": queue[:20], "urgent_action_count": urgent,
            "active_skus": len(all_rows), "ai_ready_skus": ready,
            "ai_ready_pct": _pct(ready, len(all_rows))}


def products(tenant_id: str, store_id: str, window_days: int, *, abc: str = "", action: str = "",
             category_id: str = "", q: str = "", sort: str = "revenue") -> dict[str, Any]:
    report = store_report(store_id, tenant_id, window_days)
    rows = report["rows"]
    if category_id:
        _, members = categories.resolve(report["store"], report["products"])
        if category_id == UNCATEGORIZED:
            wanted = {r.product_id for r in rows} - {pid for ids in members.values() for pid in ids}
        else:
            wanted = set(members.get(category_id, []))
        rows = [r for r in rows if r.product_id in wanted]
    needle = q.strip().casefold()
    rows = [r for r in rows
            if (not abc or r.abc_grade == abc) and (not action or r.recommended_action == action)
            and (not needle or needle in r.title.casefold() or needle in r.sku.casefold())]
    keys = {"revenue": lambda r: -r.revenue_minor, "units": lambda r: -r.units_sold,
            "score": lambda r: r.productivity_score, "stock": lambda r: r.current_stock,
            "doi": lambda r: (r.days_of_inventory is None, r.days_of_inventory or 0.0),
            "title": lambda r: r.title.casefold()}
    rows = sorted(rows, key=keys.get(sort, keys["revenue"]))
    return {"window_days": window_days, "currency": report["currency"],
            "dead_stock_rule": dead_stock_rule(window_days),
            "products": [r.model_dump() for r in rows]}


def _rollup(rows: list[ProductProductivityRow], store_revenue: int) -> dict[str, Any]:
    """One category's figures for a set of products, each counted once."""
    n = len(rows)
    ready = sum(r.ai_eligible for r in rows)
    stocked = [r for r in rows if r.current_stock > 0]
    sold = [r for r in rows if r.revenue_minor > 0]
    revenue = sum(r.revenue_minor for r in rows)
    margin = _all_or_none([r.gross_margin_minor for r in sold]) if sold else None
    cost = _all_or_none([r.inventory_cost_value_minor for r in stocked]) if stocked else None
    found = {r.recommended_action for r in rows}
    return {
        "revenue_minor": revenue, "gmv_share_pct": _pct(revenue, store_revenue) or 0.0,
        "active_skus": n, "ai_ready_skus": ready, "ai_ready_pct": _pct(ready, n),
        "avg_ai_score": round(sum(r.ai_score for r in rows) / n, 1) if n else None,
        "avg_sell_through_pct": round(sum(r.sell_through_pct for r in rows) / n, 1) if n else None,
        "stockout_skus": sum(r.current_stock == 0 for r in rows),
        "dead_stock_value_minor": _all_or_none(
            [r.inventory_retail_value_minor for r in rows if r.is_dead_stock]),  # at retail price
        "margin_minor": margin, "inventory_cost_value_minor": cost,
        "agent_conversion_pct": None,
        "recommended_action": next((a for a in ACTIONS if a in found), None),
    }


def category_tree(tenant_id: str, store_id: str, window_days: int) -> dict[str, Any]:
    report = store_report(store_id, tenant_id, window_days)
    cats, members = categories.resolve(report["store"], report["products"])
    by_id = {r.product_id: r for r in report["rows"]}
    total = report["current"]["revenue_minor"]
    nodes = {c["id"]: {"id": c["id"], "name": c["name"], "parent_id": c["parent_id"],
                       "collection_mode": c["collection_mode"], "is_uncategorized": False,
                       "children": []} for c in cats}
    roots: list[dict[str, Any]] = []
    for node in nodes.values():
        parent = nodes.get(node["parent_id"])
        (parent["children"] if parent else roots).append(node)

    def figures(rows: list[ProductProductivityRow]) -> dict[str, Any]:
        out = _rollup(rows, total)
        margin, cost = out.pop("margin_minor"), out.pop("inventory_cost_value_minor")
        out["category_gmroi"] = (round(margin * (365.0 / window_days) / cost, 2)
                                 if margin is not None and cost else None)
        return out

    def walk(node: dict[str, Any], depth: int) -> list[list[str]]:
        """Every member list in this branch, the node's own first."""
        own = [pid for pid in members.get(node["id"], []) if pid in by_id]
        lists = [own]
        for child in node["children"]:
            lists += walk(child, depth + 1)
        every = [pid for one in lists for pid in one]
        unique = dict.fromkeys(every)
        node["depth"] = depth
        node["direct"] = figures([by_id[pid] for pid in own])
        node["subtree"] = figures([by_id[pid] for pid in unique])
        node["has_multi_category_overlap"] = len(every) != len(unique)
        return lists

    for root in roots:
        walk(root, 1)
    # Whatever no category holds, so the table adds up to every active product of the store.
    placed = {pid for ids in members.values() for pid in ids}
    loose = [r for r in report["rows"] if r.product_id not in placed]
    if loose:
        figs = figures(loose)
        roots.append({"id": UNCATEGORIZED, "name": "Uncategorized", "parent_id": None,
                      "collection_mode": "MANUAL", "is_uncategorized": True, "children": [], "depth": 1,
                      "direct": figs, "subtree": figs, "has_multi_category_overlap": False})
    return {"window_days": window_days, "currency": report["currency"], "tree": roots,
            "store_totals": {"active_skus": len(report["rows"]), "revenue_minor": total}}


# ── Unit economics ────────────────────────────────────────────────────────────

class UnitEconomicsPatch(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)

    cogs_minor: int | None = Field(default=None, ge=0, le=10**10)  # an explicit null clears it
    supplier_lead_time_days: int | None = Field(default=None, ge=1, le=365)


def set_unit_economics(store_id: str, product_id: str, tenant_id: str,
                       body: UnitEconomicsPatch) -> dict[str, Any] | None:
    """Write only the fields sent. None when this store has no such product."""
    _store(store_id, tenant_id)
    if all(p.id != product_id for p in categories.live_products(store_id, tenant_id)):
        return None
    sent = body.model_fields_set
    with _db_lock, _conn() as con:
        con.execute(
            "INSERT OR IGNORE INTO m2m_product_unit_economics(product_id, store_id, tenant_id, updated_at)"
            " VALUES(?,?,?,?)", (product_id, store_id, tenant_id, _now_iso()))
        con.execute("UPDATE m2m_product_unit_economics SET store_id=?, updated_at=?"
                    " WHERE product_id=? AND tenant_id=?", (store_id, _now_iso(), product_id, tenant_id))
        if "cogs_minor" in sent:
            con.execute("UPDATE m2m_product_unit_economics SET cogs_minor=? WHERE product_id=? AND tenant_id=?",
                        (body.cogs_minor, product_id, tenant_id))
        if body.supplier_lead_time_days is not None:
            con.execute("UPDATE m2m_product_unit_economics SET supplier_lead_time_days=?"
                        " WHERE product_id=? AND tenant_id=?",
                        (body.supplier_lead_time_days, product_id, tenant_id))
        saved = con.execute(
            "SELECT product_id, cogs_minor, supplier_lead_time_days FROM m2m_product_unit_economics"
            " WHERE product_id=? AND tenant_id=?", (product_id, tenant_id)).fetchone()
    return dict(saved)


def export_store(store_id: str, tenant_id: str) -> dict[str, Any]:
    return {"unit_economics": list(economics(store_id, tenant_id).values())}


# ── CSV and digest ────────────────────────────────────────────────────────────

_PRODUCT_COLUMNS = (
    "sku", "title", "abc_grade", "revenue_minor", "paid_checkout_revenue_minor",
    "seller_confirmed_revenue_minor", "units_sold", "quote_demand_units", "current_stock",
    "stock_source", "sell_through_pct", "days_of_inventory", "reorder_qty_suggested", "cogs_minor",
    "supplier_lead_time_days", "gross_margin_minor", "gmroi", "ai_score", "productivity_score",
    "recommended_action", "action_reason")
_BASIS = "estimate from your own store data"
_CATEGORY_COLUMNS = (
    "revenue_minor", "gmv_share_pct", "active_skus", "ai_ready_pct", "avg_sell_through_pct",
    "stockout_skus", "dead_stock_value_minor", "category_gmroi", "recommended_action")


def export_csv(tenant_id: str, store_id: str, window_days: int, view: str) -> str:
    out = io.StringIO()
    writer = csv.writer(out)

    def row(values: list[Any]) -> None:
        # Only text can carry a formula; a negative number must stay a number.
        writer.writerow([safe_cell(v) if isinstance(v, str) else ("" if v is None else v) for v in values])

    if view == "categories":
        data = category_tree(tenant_id, store_id, window_days)
        writer.writerow(("category", "depth", "currency", *_CATEGORY_COLUMNS, "basis"))

        def walk(node: dict[str, Any]) -> None:
            row([node["name"], node["depth"], data["currency"],
                 *(node["subtree"][c] for c in _CATEGORY_COLUMNS), _BASIS])
            for child in node["children"]:
                walk(child)

        for root in data["tree"]:
            walk(root)
    else:
        data = products(tenant_id, store_id, window_days)
        writer.writerow(("currency", *_PRODUCT_COLUMNS, "basis"))
        for product in data["products"]:
            row([data["currency"], *(product[c] for c in _PRODUCT_COLUMNS), _BASIS])
    return out.getvalue()


def digest_facts(tenant_id: str, store_id: str, window_days: int) -> dict[str, str]:
    """Counts and amounts only: no product names, no buyer data."""
    data = summary(tenant_id, store_id, window_days)
    rows = store_report(store_id, tenant_id, window_days)["rows"]
    currency, money = next(iter(data["money"].items()))
    digits = 10 ** MINOR_DIGITS[currency]

    def amount(minor: int | None) -> str:
        return "not available" if minor is None else f"{Decimal(minor) / digits} {currency}"

    dead = _all_or_none([r.inventory_retail_value_minor for r in rows if r.is_dead_stock])
    return {
        "Period": f"{window_days} days",
        "Sales (estimate)": amount(money["revenue_minor"]),
        "Units sold": str(money["units_sold"]),
        "Class A out of stock": str(sum(r.abc_grade == "A" and r.current_stock == 0 for r in rows)),
        "Reorder now": str(data["action_counts"]["REORDER_URGENT"]),
        "AI profile blockers": str(data["action_counts"]["FIX_AI_BLOCKER"]),
        "Dead stock at retail price": amount(dead),
    }
