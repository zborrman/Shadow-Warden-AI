"""
Money paths that could be bent by the caller (audit 2026-12-22, S9).

* Voice x402: a negative amount credited the balance, any key could spend any
  agent's balance, and confirm credited whatever amount the caller claimed for
  any successful transaction hash, again and again.
* WAT: a negative transfer reversed direction; settle let any key name any
  buyer and marked the listing settled even when the payment failed.
* Referrals: one tenant could redeem any number of codes, and a referrer was
  credited for unlimited referrals.
"""
from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

import warden.auth_guard as ag
import warden.marketplace.actor_binding as ab
from warden.auth_guard import AuthResult

A = AuthResult(api_key="ka", tenant_id="tenant-a")
PAY_TO = "0x" + "ab" * 20
USDC = "0x" + "cd" * 20
TRANSFER = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


@pytest.fixture
def owners(monkeypatch):
    table = {"agent-own": ["tenant-a"], "agent-foreign": ["tenant-b"], "agent-orphan": []}
    monkeypatch.delenv("ADMIN_KEY", raising=False)
    monkeypatch.setattr(ab, "tier_header_trusted", lambda: False)
    monkeypatch.setattr(ab, "agent_owners", lambda aid: table.get(aid, []))
    monkeypatch.setattr(ab, "get_agent", lambda aid: object() if aid in table else None)
    return table


def _client(router, monkeypatch) -> TestClient:
    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[ag.require_api_key] = lambda: A
    return TestClient(app, raise_server_exceptions=False)


# ── voice x402 ───────────────────────────────────────────────────────────────

@pytest.fixture
def voice(monkeypatch, tmp_path, owners):
    import warden.voice.api as vapi
    import warden.voice.x402 as vx

    monkeypatch.setattr(vapi, "_require_voice", lambda: None)
    monkeypatch.setattr(vx, "_PAYMENT_ADDR", PAY_TO)
    monkeypatch.setattr(vx, "_USDC_CONTRACT", USDC)
    monkeypatch.setenv("VOICE_X402_DB_PATH", str(tmp_path / "vx.db"))
    monkeypatch.setattr(vx, "_DB_PATH", str(tmp_path / "vx.db"))
    return _client(vapi.router, monkeypatch), vx


@pytest.mark.parametrize("amount", [0, -50])
def test_voice_non_positive_amount_is_rejected(voice, amount):
    client, _ = voice
    r = client.post("/voice/x402/request", json={"agent_id": "agent-own", "service_id": "s",
                                                 "amount_usd": amount})
    assert r.status_code == 422


@pytest.mark.parametrize("agent", ["agent-foreign", "agent-orphan"])
def test_voice_cannot_spend_another_agents_balance(voice, agent):
    client, _ = voice
    r = client.post("/voice/x402/request", json={"agent_id": agent, "service_id": "s",
                                                 "amount_usd": 1})
    assert r.status_code == 403


def _receipt(value_units: int, to: str = PAY_TO, token: str = USDC, status: str = "0x1") -> dict:
    return {"status": status, "logs": [{
        "address": token,
        "topics": [TRANSFER, "0x" + "0" * 64, "0x" + to[2:].rjust(64, "0")],
        "data": hex(value_units),
    }]}


def test_voice_confirm_credits_the_on_chain_amount_once(voice, monkeypatch):
    client, vx = voice
    monkeypatch.setattr(vx.X402Protocol, "_verify_on_chain",
                        lambda self, tx, rcpt: vx.X402Protocol._paid_in_receipt(
                            _receipt(2_000_000), rcpt))
    tx = "0x" + "1" * 64
    body = {"tx_hash": tx, "agent_id": "agent-own", "amount_usd": 1.0}
    r = client.post("/voice/x402/confirm", json=body)
    assert r.status_code == 200
    assert r.json()["balance"] == pytest.approx(2.0)  # what the chain shows, not the claim
    # The same transaction never credits twice.
    assert client.post("/voice/x402/confirm", json=body).status_code == 400
    # A claim above what was paid is refused.
    body2 = {"tx_hash": "0x" + "2" * 64, "agent_id": "agent-own", "amount_usd": 5.0}
    assert client.post("/voice/x402/confirm", json=body2).status_code == 400


@pytest.mark.parametrize("receipt", [
    _receipt(5_000_000, to="0x" + "ee" * 20),       # paid someone else
    _receipt(5_000_000, token="0x" + "99" * 20),     # another token
    _receipt(5_000_000, status="0x0"),               # reverted
    {"status": "0x1", "logs": []},                   # no transfer at all
])
def test_voice_receipt_must_pay_usdc_to_us(voice, monkeypatch, receipt):
    _, vx = voice

    class _Resp:
        def raise_for_status(self):
            return None

        def json(self):
            return {"result": receipt}

    import httpx
    monkeypatch.setattr(httpx, "post", lambda *a, **k: _Resp())
    assert vx.X402Protocol()._verify_on_chain("0x" + "3" * 64, PAY_TO) is None


def test_voice_unconfigured_contract_fails_closed(voice, monkeypatch):
    _, vx = voice
    monkeypatch.setattr(vx, "_USDC_CONTRACT", "")
    assert vx.X402Protocol()._verify_on_chain("0x" + "4" * 64, PAY_TO) is None


# ── WAT ──────────────────────────────────────────────────────────────────────

def test_wat_transfer_rejects_non_positive_amounts():
    from warden.tokenomics.agent_token import AgentToken

    tok = AgentToken()
    for amount in (0, -10):
        with pytest.raises(ValueError):
            tok.transfer("a", "b", amount)


def test_wat_settle_buyer_must_be_the_callers(monkeypatch, owners):
    import warden.tokenomics.api as tapi

    client = _client(tapi.router, monkeypatch)
    r = client.post("/tokenomics/listings/OL-1/settle",
                    json={"buyer_agent_id": "agent-foreign", "achieved_value": 1})
    assert r.status_code == 403
    r = client.post("/tokenomics/listings/OL-1/settle",
                    json={"buyer_agent_id": "agent-own", "achieved_value": -1})
    assert r.status_code == 422
    r = client.post("/tokenomics/listings/outcome",
                    json={"community_id": "c", "seller_agent_id": "agent-own",
                          "base_price_usd": -5, "kpi_definition": {}, "target_value": 1})
    assert r.status_code == 422


# ── referrals ────────────────────────────────────────────────────────────────

@pytest.fixture
def referral(monkeypatch):
    import warden.billing.referral as ref

    monkeypatch.setattr(ref, "_redis", lambda: None)
    monkeypatch.setattr(ref, "_CODE_STORE", {})
    monkeypatch.setattr(ref, "_REDEEMED", set())
    return ref


def test_a_tenant_redeems_one_code_only(referral):
    c1 = referral.generate_referral_code("ref-1", "pro")
    c2 = referral.generate_referral_code("ref-2", "pro")
    referral.redeem_referral_code(c1, "newbie")
    with pytest.raises(ValueError, match="already redeemed"):
        referral.redeem_referral_code(c2, "newbie")
    # The second referrer's code was not consumed.
    referral.redeem_referral_code(c2, "another-newbie")
