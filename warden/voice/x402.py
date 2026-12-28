"""
warden/voice/x402.py
HTTP 402 Micropayment Protocol — per-API-call USDC micro-charges via payment channels.

Flow
----
  1. Agent calls a paid resource endpoint.
  2. If balance insufficient → raise HTTP 402 with payment instructions.
  3. Agent funds payment channel / completes payment.
  4. POST /voice/x402/confirm → access granted, balance deducted.

Storage: SQLite (VOICE_X402_DB_PATH) + in-process fallback.
Network: Polygon Amoy or Base Sepolia testnets (configurable).
"""
from __future__ import annotations

import logging
import os
import re
import sqlite3
import threading
import time
import uuid
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass

from fastapi import HTTPException

from warden.config import data_path
from warden.db.connect import open_db
from warden.db.ddl_registry import register
from warden.payments.x402_balance import (
    X402_BALANCES_DDL,
    credit_balance,
    deduct_strict,
    get_balance,
)

log = logging.getLogger("warden.voice.x402")

_DB_PATH      = data_path("warden_voice_x402.db", "VOICE_X402_DB_PATH")
_CHAIN_RPC    = os.getenv("VOICE_X402_RPC", "https://rpc-amoy.polygon.technology")
_PAYMENT_ADDR = os.getenv("VOICE_X402_PAYMENT_ADDRESS", "0x0000000000000000000000000000000000000000")
# The USDC token contract on the payment chain. Without it no payment can be
# confirmed: a successful transaction alone proves nothing about who was paid
# or how much (audit 2026-12-22, S9).
_USDC_CONTRACT = os.getenv("VOICE_X402_USDC_CONTRACT", "").strip().lower()
_USDC_DECIMALS = int(os.getenv("VOICE_X402_USDC_DECIMALS", "6"))
_ZERO_ADDR = "0x" + "0" * 40
#: keccak256("Transfer(address,address,uint256)")
_TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"
_TX_HASH_RE = re.compile(r"^0x[0-9a-fA-F]{64}$")
_db_lock      = threading.RLock()

_VOICE_X402_DDL = f"""
    {X402_BALANCES_DDL}
    CREATE TABLE IF NOT EXISTS x402_channels (
        channel_id  TEXT PRIMARY KEY,
        agent_id    TEXT NOT NULL,
        initial_usd REAL NOT NULL,
        status      TEXT NOT NULL DEFAULT 'open',
        created_at  TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS x402_transactions (
        tx_id       TEXT PRIMARY KEY,
        agent_id    TEXT NOT NULL,
        amount_usd  REAL NOT NULL,
        resource    TEXT NOT NULL,
        verified    INTEGER NOT NULL DEFAULT 0,
        ts          TEXT NOT NULL
    );
"""
register("voice_x402", "warden.voice.x402", _VOICE_X402_DDL)


@contextmanager
def _conn() -> Generator[sqlite3.Connection, None, None]:
    with open_db("voice_x402", _DB_PATH, module_default_path=_DB_PATH) as con:
        yield con


@dataclass
class PaymentRequest:
    service_id:      str
    amount_usd:      float
    payment_address: str
    payment_uri:     str
    expires_at:      str


@dataclass
class PaymentChannel:
    channel_id:     str
    agent_id:       str
    balance_usd:    float
    status:         str


class X402Protocol:
    """HTTP 402 micropayment processor."""

    # ── Payments ───────────────────────────────────────────────────────────────

    def generate_402_response(
        self, service_id: str, amount_usd: float, payment_address: str | None = None
    ) -> HTTPException:
        """Return HTTP 402 with payment instructions when balance insufficient."""
        addr    = payment_address or _PAYMENT_ADDR
        expires = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 300))
        detail  = {
            "error":           "payment_required",
            "service":         service_id,
            "amount_usd":      amount_usd,
            "payment_address": addr,
            "payment_uri":     f"web3:{addr}?amount={amount_usd}&currency=USDC&chain=polygon-amoy",
            "expires_at":      expires,
            "instructions":    "Send USDC to the payment_address, then POST /voice/x402/confirm",
        }
        return HTTPException(status_code=402, detail=detail)

    def verify_payment(self, tx_hash: str, expected_amount: float, expected_recipient: str) -> bool:
        """True when *tx_hash* is a successful on-chain USDC transfer of at least
        *expected_amount* to *expected_recipient*. Fail-closed on any error."""
        paid = self.paid_amount(tx_hash, expected_recipient)
        return paid is not None and paid + 1e-9 >= expected_amount

    def paid_amount(self, tx_hash: str, recipient: str) -> float | None:
        """USD paid in USDC to *recipient* by *tx_hash*, or None if it cannot be
        established. A tx hash recorded before is never counted again."""
        if not tx_hash or not _TX_HASH_RE.match(tx_hash):
            return None
        with _db_lock, _conn() as con:
            seen = con.execute(
                "SELECT 1 FROM x402_transactions WHERE tx_id = ?", (tx_hash.lower(),)
            ).fetchone()
        if seen:
            return None
        try:
            return self._verify_on_chain(tx_hash, recipient)
        except Exception as exc:
            log.warning("x402 on-chain verify failed (fail-closed): %s", type(exc).__name__)
            return None

    def create_payment_channel(self, agent_id: str, initial_balance_usd: float) -> str:
        """Open a pre-funded payment channel for the agent."""
        cid = str(uuid.uuid4())
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with _db_lock, _conn() as con:
            con.execute(
                "INSERT INTO x402_channels (channel_id, agent_id, initial_usd, status, created_at) "
                "VALUES (?, ?, ?, 'open', ?)",
                (cid, agent_id, initial_balance_usd, now),
            )
            credit_balance(con, agent_id, initial_balance_usd)
        return cid

    # ── Balance management ─────────────────────────────────────────────────────

    def get_balance(self, agent_id: str) -> float:
        with _db_lock, _conn() as con:
            return get_balance(con, agent_id)

    def deduct(self, agent_id: str, amount_usd: float, resource: str) -> bool:
        """Deduct amount from agent balance.  Returns False if insufficient."""
        if amount_usd <= 0:
            return False  # a negative deduction would credit the balance
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with _db_lock, _conn() as con:
            if not deduct_strict(con, agent_id, amount_usd):
                return False
            con.execute(
                "INSERT INTO x402_transactions (tx_id, agent_id, amount_usd, resource, verified, ts) "
                "VALUES (?, ?, ?, ?, 1, ?)",
                (str(uuid.uuid4()), agent_id, amount_usd, resource, now),
            )
            return True

    def confirm_payment(self, tx_hash: str, agent_id: str, amount_usd: float, resource: str) -> bool:
        """Credit the agent with what the chain shows was paid, once per tx.

        The amount credited is the on-chain USDC value, never the amount the
        caller claims; *amount_usd* is only the minimum the caller expects.
        Before 2026-12-22 any successful transaction hash credited any claimed
        amount, and a hash already recorded verified again (audit, S9).
        """
        if amount_usd <= 0:
            return False
        paid = self.paid_amount(tx_hash, _PAYMENT_ADDR)
        if paid is None or paid + 1e-9 < amount_usd:
            return False
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with _db_lock, _conn() as con:
            try:
                con.execute(
                    "INSERT INTO x402_transactions (tx_id, agent_id, amount_usd, resource, verified, ts) "
                    "VALUES (?, ?, ?, ?, 1, ?)",
                    (tx_hash.lower(), agent_id, paid, resource, now),
                )
            except sqlite3.IntegrityError:
                return False  # confirmed concurrently by another request
            credit_balance(con, agent_id, paid)
            return True

    def close_channel(self, channel_id: str) -> bool:
        with _db_lock, _conn() as con:
            con.execute(
                "UPDATE x402_channels SET status = 'closed' WHERE channel_id = ?", (channel_id,)
            )
            return True

    # ── On-chain verification (best-effort) ────────────────────────────────────

    def _verify_on_chain(self, tx_hash: str, recipient: str) -> float | None:
        """Sum of USDC Transfer events to *recipient* in a successful receipt."""
        recipient = (recipient or "").lower()
        if not _USDC_CONTRACT or not recipient or recipient == _ZERO_ADDR:
            log.warning("x402: VOICE_X402_USDC_CONTRACT or VOICE_X402_PAYMENT_ADDRESS unset; refusing")
            return None
        import httpx  # noqa: PLC0415
        payload = {"jsonrpc": "2.0", "method": "eth_getTransactionReceipt", "params": [tx_hash], "id": 1}
        resp    = httpx.post(_CHAIN_RPC, json=payload, timeout=10.0)
        resp.raise_for_status()
        return self._paid_in_receipt(resp.json().get("result"), recipient)

    @staticmethod
    def _paid_in_receipt(result: dict | None, recipient: str) -> float | None:
        """USDC sent to *recipient* by a successful receipt, from its Transfer logs."""
        recipient = (recipient or "").lower()
        if not result or result.get("status") != "0x1":
            return None
        to_topic = "0x" + recipient[2:].rjust(64, "0")
        units = 0
        for entry in result.get("logs") or []:
            topics = [str(t).lower() for t in entry.get("topics") or []]
            if (
                str(entry.get("address", "")).lower() == _USDC_CONTRACT
                and len(topics) == 3
                and topics[0] == _TRANSFER_TOPIC
                and topics[2] == to_topic
            ):
                units += int(str(entry.get("data", "0x0")), 16)
        if units <= 0:
            return None
        return units / (10 ** _USDC_DECIMALS)
