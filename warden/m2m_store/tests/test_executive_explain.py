"""Executive Agent stage 2: the server builds the prompt and discards invented figures."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from warden.m2m_store import assist, executive_explain, executive_pulse, slack_connect
from warden.m2m_store.inventory import _db_lock
from warden.staff.economics import get_tracker

from . import test_ai_feeds as feeds
from . import test_slack_connect as slack
from .test_ai_feeds import _product, _store
from .test_shop_productivity import _paid, _request
from .test_slack_connect import _as

# Borrowed fixtures: assigning them here registers them with pytest.
fresh, store_client = feeds.fresh, feeds.client
portal, fake, slack_env = slack.portal, slack.fake, slack.slack_env

URL = "/portal/executive/pulse/explain"


class Model:
    def __init__(self, reply: str, stop: str = "end_turn") -> None:
        self.reply, self.stop, self.calls, self.messages = reply, stop, [], self

    def create(self, **kwargs):
        self.calls.append(kwargs)
        return SimpleNamespace(
            content=[SimpleNamespace(text=self.reply)], stop_reason=self.stop,
            usage=SimpleNamespace(input_tokens=100, output_tokens=20, cache_read_input_tokens=0))


@pytest.fixture
def model(monkeypatch):
    m = Model("Revenue is 20.00 USD. Answer the waiting order in the Orders tab.")
    monkeypatch.setattr(assist, "_client", lambda: m)
    return m


@pytest.fixture
def seeded(store_client):
    sid = _store(store_client)
    pid = _product(store_client, sid, name="Exterior paint")
    _paid(sid, pid)
    _request(sid, pid, "PENDING_MERCHANT", 1)
    with _db_lock, slack_connect._conn() as con:
        con.execute("UPDATE m2m_order_requests SET buyer_email_domain='acme-wholesale.example'")
    return sid


def test_the_model_reads_formatted_figures_and_nothing_private(seeded, portal, model, monkeypatch):
    seen: list = []
    monkeypatch.setattr(get_tracker(), "record", lambda *a: seen.append(a))
    r = portal.post(URL, headers=_as())
    assert r.status_code == 200, r.text
    assert r.json()["explanation"].startswith("Revenue is 20.00 USD")
    call = model.calls[0]
    assert "tools" not in call and call["model"] == assist.MODEL
    prompt = call["messages"][0]["content"]
    assert '"revenue": "20.00 USD"' in prompt and "revenue_minor" not in prompt
    for private in ("sealed", "contact", "buyer", "acme-wholesale", seeded, "generated_at", "product_id"):
        assert private not in prompt
    assert seen[0][2] == "pulse_explain"


@pytest.mark.parametrize("reply,stop", [
    ("Revenue is 2,000 USD.", "end_turn"),
    ("Sales grew 37 percent.", "end_turn"),
    ("Revenue is 20.00 USD.", "max_tokens"),
    ("", "end_turn"),
])
def test_an_invented_or_incomplete_reply_is_discarded(seeded, portal, model, reply, stop):
    model.reply, model.stop = reply, stop
    assert portal.post(URL, headers=_as()).status_code == 503


def test_a_spent_allowance_sends_nothing(seeded, portal, model, monkeypatch):
    monkeypatch.setattr("warden.finops.llm_budget.mtd_spend_usd", lambda *a, **kw: 10**6)
    r = portal.post(URL, headers=_as())
    assert r.status_code == 403 and r.json()["detail"]["error"] == "ai_budget"
    assert not model.calls


def test_owner_only_and_own_store_only(seeded, portal, model):
    assert portal.post(URL).status_code == 401
    assert portal.post(URL, headers=_as(role="member")).status_code == 403
    assert portal.post(f"{URL}?store_id={seeded}", headers=_as("tenant-b")).status_code == 404
    assert portal.post(URL, headers=_as("tenant-b")).status_code == 422
    assert not model.calls


def test_the_fields_the_model_sees_are_pinned(seeded):
    """A field added to the pulse must not reach the model without a change here."""
    facts = executive_explain.facts(executive_pulse.pulse("tenant-a", None, 30))
    assert set(facts) == {"window_days", "stores", "money", "urgent_actions", "actions",
                          "top_products", "attention"}
    assert set(facts["money"]["USD"]) == {
        "revenue", "units_sold", "orders", "previous_period_revenue", "previous_period_units_sold",
        "previous_period_orders", "gross_margin"}
    assert set(facts["top_products"][0]) == {"title", "action", "reason", "stock", "store"}
    assert set(facts["attention"][0]) == {"kind", "severity", "count", "store"}
