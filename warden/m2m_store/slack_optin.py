"""Task 17B: a buyer's passive Slack Connect opt-in on an order request.

The anonymous side only records a flag: it never calls ``conversations.create`` or
``conversations.inviteShared``. A seller reads the queue in the portal and sends the
invite with one click. Only the email's domain is kept in the clear and only the
domain is named in the Slack alert; the address stays in the sealed contact.
"""
from __future__ import annotations

import hashlib
import logging
import re
import time
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from warden.observability import Reason, record_failopen

from . import order_requests as orq
from . import slack_connect as slack
from . import storefront as sf
from .inventory import _db_lock
from .models import MINOR_DIGITS

log = logging.getLogger("warden.m2m_store.slack_optin")

NONE, PENDING, SENT, DISMISSED, RESTRICTED = (
    "NONE", "OPTED_IN_PENDING", "INVITE_SENT", "DISMISSED", "PLAN_RESTRICTED")
CLAIM_SECONDS = 120  # an approval that died mid-way can be tried again after this

_FREEMAIL_DOMAINS = frozenset({
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "outlook.com",
    "hotmail.com", "live.com", "msn.com", "icloud.com", "me.com", "aol.com",
    "proton.me", "protonmail.com", "gmx.com", "zoho.com", "yandex.com",
    "yandex.ru", "mail.ru", "walla.co.il", "walla.com",
})
_DISPOSABLE_DOMAINS = frozenset({
    "mailinator.com", "tempmail.com", "10minutemail.com", "guerrillamail.com",
    "yopmail.com", "trashmail.com", "sharklasers.com", "getnada.com",
})
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@([a-z0-9.-]+\.[a-z]{2,24})$", re.I)


class ApproveConnect(BaseModel):
    model_config = ConfigDict(extra="forbid")

    channel_name: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9-]{1,79}$")


def classify_buyer_email_domain(raw_email: str) -> tuple[str, str]:
    """("corporate" | "freemail" | "disposable" | "invalid", domain), from a local list only."""
    m = _EMAIL_RE.match(raw_email.strip().lower())
    if not m:
        return ("invalid", "")
    domain = m.group(1).strip(".")
    if any(domain == d or domain.endswith("." + d) for d in _DISPOSABLE_DOMAINS):
        return ("disposable", domain)
    if domain in _FREEMAIL_DOMAINS:
        return ("freemail", domain)
    return ("corporate", domain)


def build_deal_room_channel_name(*, store_slug: str, buyer_domain: str, order_request_id: str) -> str:
    def clean(text: str, fallback: str) -> str:
        return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:24] or fallback

    short = hashlib.sha256(order_request_id.encode()).hexdigest()[:12]
    company = clean(buyer_domain.split(".")[0], "buyer")
    return f"deal-{clean(store_slug, 'store')}-{company}-{short}"[:80].strip("-")


def _available(store_id: str, tenant_id: str) -> bool:
    ws = slack._workspace(tenant_id)
    if ws is None or ws["status"] != "CONNECTED" or not ws["slack_connect_capable"]:
        return False
    route = slack._effective_route(tenant_id, store_id)
    return bool(route and route["allow_buyer_slack_connect_opt_in"])


def available(store_id: str) -> bool:
    """The one public fact: may this store's order form offer the checkbox? Unsure is no."""
    try:
        with _db_lock, slack._conn() as con:
            row = con.execute("SELECT tenant_id FROM m2m_stores WHERE id=?", (store_id,)).fetchone()
        return row is not None and _available(store_id, row["tenant_id"])
    except Exception as exc:
        record_failopen("slack_optin", Reason.BACKEND_ERROR, RuntimeError(type(exc).__name__))
        return False


def _subtotal(minor: int, currency: str) -> str:
    digits = MINOR_DIGITS.get(currency, 2)
    return f"{minor / 10 ** digits:.{digits}f} {currency}"


def record(order_request_id: str, buyer_email: str) -> None:
    """Note the buyer's wish and tell the seller. Never fails the order request."""
    try:
        tier, domain = classify_buyer_email_domain(buyer_email)
        if tier not in ("corporate", "freemail"):
            return
        with _db_lock, slack._conn() as con:
            r = con.execute("SELECT * FROM m2m_order_requests WHERE id=?", (order_request_id,)).fetchone()
        if r is None or not _available(r["store_id"], r["seller_tenant_id"]):
            return  # a bot cannot force opt-in rows onto a store that does not offer it
        with _db_lock, slack._conn() as con:
            con.execute(
                "UPDATE m2m_order_requests SET slack_connect_state=?, slack_connect_opt_in_at=?,"
                " buyer_email_domain=?, buyer_domain_tier=? WHERE id=?",
                (PENDING, datetime.now(UTC).isoformat(), domain, tier, order_request_id))
        items = orq._base_view(r)["items"]
        slack.notify(
            r["seller_tenant_id"], r["store_id"], "connect_optin",
            {"SKU count": str(len(items)), "Subtotal": _subtotal(r["subtotal_minor"], r["currency"]),
             "Slack Connect Opt-in": "Yes",
             "Corporate" if tier == "corporate" else "Freemail": domain},
            once_key=f"optin:{order_request_id}",
            path=f"/integrations/slack/?approve_order={order_request_id}")
    except Exception as exc:
        record_failopen("slack_optin", Reason.BACKEND_ERROR, RuntimeError(type(exc).__name__))
        log.warning("slack opt-in not recorded: %s", type(exc).__name__)


def pending(tenant_id: str) -> list[dict[str, Any]]:
    """The seller's queue, 50 rows. A cancelled or rejected order withdraws the wish.

    Rows the seller can still act on come first, so sent invites never push them out.
    """
    stores = {s["id"]: s for s in sf.list_stores(tenant_id)}
    if not stores:
        return []
    marks = ",".join("?" * len(stores))  # a deleted store's requests are not offered
    with _db_lock, slack._conn() as con:
        rows = con.execute(
            "SELECT * FROM m2m_order_requests WHERE seller_tenant_id=?"
            " AND slack_connect_state IN (?,?,?) AND status NOT IN (?,?)"
            f" AND store_id IN ({marks})"
            " ORDER BY (slack_connect_state=?), created_at DESC LIMIT 50",
            (tenant_id, PENDING, SENT, RESTRICTED, orq.CANCELLED, orq.REJECTED,
             *stores, SENT)).fetchall()
    out = []
    for r in rows:
        store = stores[r["store_id"]]
        items = orq._base_view(r)["items"]
        out.append({
            "order_request_id": r["id"], "store_id": r["store_id"], "store_name": store["name"],
            "created_at": r["created_at"], "item_count": sum(i["qty"] for i in items),
            "subtotal_minor": r["subtotal_minor"], "currency": r["currency"],
            "buyer_email_domain": r["buyer_email_domain"], "buyer_domain_tier": r["buyer_domain_tier"],
            "suggested_channel_name": r["deal_channel_name"] or build_deal_room_channel_name(
                store_slug=store["slug"], buyer_domain=r["buyer_email_domain"] or "",
                order_request_id=r["id"]),
            "state": r["slack_connect_state"],
        })
    return out


def pending_count(tenant_id: str, store_ids: list[str]) -> int:
    """Invites waiting for the seller in these stores, counted without the queue's row cap."""
    if not store_ids:
        return 0
    marks = ",".join("?" * len(store_ids))
    with _db_lock, slack._conn() as con:
        row = con.execute(
            "SELECT COUNT(*) AS n FROM m2m_order_requests WHERE seller_tenant_id=?"
            " AND slack_connect_state=? AND status NOT IN (?,?)"
            f" AND store_id IN ({marks})",
            (tenant_id, PENDING, orq.CANCELLED, orq.REJECTED, *store_ids)).fetchone()
    return int(row["n"])


def _owned(tenant_id: str, order_request_id: str) -> Any:
    with _db_lock, slack._conn() as con:
        r = con.execute("SELECT * FROM m2m_order_requests WHERE id=? AND seller_tenant_id=?",
                        (order_request_id, tenant_id)).fetchone()
    if r is None:
        raise sf.StoreNotFoundError("order request")
    return r


def _claim(tenant_id: str, order_request_id: str, states: tuple[str, ...] = (PENDING,)) -> int:
    """One approver at a time, across workers: the database hands out the order once.

    Returns the claim stamp; only its holder may write the outcome.
    """
    marks = ",".join("?" * len(states))
    now = int(time.time())
    with _db_lock, slack._conn() as con:
        claimed = con.execute(
            "UPDATE m2m_order_requests SET slack_connect_claimed_at=? WHERE id=? AND seller_tenant_id=?"
            f" AND slack_connect_state IN ({marks}) AND slack_connect_opt_in_at IS NOT NULL AND status NOT IN (?,?)"
            " AND (slack_connect_claimed_at IS NULL OR slack_connect_claimed_at < ?)",
            (now, order_request_id, tenant_id, *states, orq.CANCELLED, orq.REJECTED,
             now - CLAIM_SECONDS)).rowcount
    if claimed != 1:
        raise slack.SlackError("opt_in_not_pending")
    return now


def _finish(order_request_id: str, claim: int, state: str, channel_id: str | None = None,
            channel_name: str | None = None) -> None:
    with _db_lock, slack._conn() as con:
        con.execute(
            "UPDATE m2m_order_requests SET slack_connect_state=?, deal_channel_id=?, deal_channel_name=?,"
            " slack_connect_claimed_at=NULL WHERE id=? AND slack_connect_claimed_at=?",
            (state, channel_id, channel_name, order_request_id, claim))


def approve(tenant_id: str, order_request_id: str, channel_name: str | None = None) -> dict[str, Any]:
    """The seller's click: a private room, the seller in it, the buyer invited as a limited guest."""
    r = _owned(tenant_id, order_request_id)
    ws = slack._workspace(tenant_id)
    if ws is None or ws["status"] != "CONNECTED":
        raise slack.SlackNotConnectedError("connect a Slack workspace first")
    if not ws["slack_connect_capable"]:
        raise slack.SlackError("paid_teams_only")
    store = sf.get_store(r["store_id"], tenant_id)
    claim = _claim(tenant_id, order_request_id)
    state = PENDING
    channel_id = None
    try:
        email = str(orq._open(r["contact_enc"]).get("email") or "")
        derived = build_deal_room_channel_name(
            store_slug=store["slug"], buyer_domain=r["buyer_email_domain"] or "",
            order_request_id=order_request_id)
        name = channel_name or derived
        # Only this order's own derived name may reuse a room: a typed one could be another buyer's.
        channel_id = slack.create_deal_room(tenant_id, r["store_id"], name, email, True,
                                            reuse=name == derived, same_invitee=True)
        state = SENT
    except slack.SlackError as exc:
        if exc.code in slack.PAID_ERRORS:
            state = RESTRICTED
        raise
    finally:
        _finish(order_request_id, claim, state, channel_id, name if state == SENT else None)
    return {"state": SENT, "channel_name": name}


def dismiss(tenant_id: str, order_request_id: str) -> None:
    _owned(tenant_id, order_request_id)
    claim = _claim(tenant_id, order_request_id, (PENDING, RESTRICTED))
    _finish(order_request_id, claim, DISMISSED)
