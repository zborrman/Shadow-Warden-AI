"""Startup fuse for the sleeping money rails (owner decision 2026-12-25, PR-FUSE).

The M2M marketplace, crypto settlement, x402, L402, WAT and SaaS overage rails have had no real
transaction and no audit remediation yet (waves W2-W4 are deferred while work goes to the store).
They are off by default. This fuse makes "off" hold in production: a gateway or worker that
finds one of them armed refuses to start, and names each flag.

To unfreeze a rail, finish its audit remediation PR, then remove its check from ``_CHECKS`` in the
same PR. Do not unfreeze by turning the fuse off.

Not a rail: the store's own hosted checkout (Stripe / PayPlus on the seller's account), 3PL,
order requests and the Help Assistant are untouched, and ``LEDGER_DUAL_WRITE`` is a read-only
mirror of payments into the FT-2 ledger for reconciliation - it moves no money (owner decision).
"""

from __future__ import annotations

import logging
import os
from collections.abc import Callable, Mapping

log = logging.getLogger("warden.frozen_rails_guard")

_TRUE = ("1", "true", "yes", "on")
_FALSE = ("0", "false", "no", "off")


def _on(env: Mapping[str, str], name: str) -> bool:
    return env.get(name, "").strip().lower() in _TRUE


def _off(env: Mapping[str, str], name: str) -> bool:
    return env.get(name, "").strip().lower() in _FALSE


def _set(env: Mapping[str, str], name: str) -> bool:
    return bool(env.get(name, "").strip())


def _overage_prices_set(_env: Mapping[str, str]) -> bool:
    from warden.billing.feature_gate import OVERAGE_PRICES  # late: billing imports config

    return any(OVERAGE_PRICES.values())


# (what is armed, check). Each check reads the environment as the rail itself reads it.
_CHECKS: tuple[tuple[str, Callable[[Mapping[str, str]], bool]], ...] = (
    ("X402_GATE_ENABLED is on (x402 paid MCP gate)", lambda e: _on(e, "X402_GATE_ENABLED")),
    ("USDC_SIMULATE is off (live USDC transfers)", lambda e: _off(e, "USDC_SIMULATE")),
    ("ESCROW_SETTLE_CHAINS is set (on-chain escrow settlement)", lambda e: _set(e, "ESCROW_SETTLE_CHAINS")),
    ("AUTHORIZE_PAYMENT_ENFORCED is on (marketplace payment enforcement)",
     lambda e: _on(e, "AUTHORIZE_PAYMENT_ENFORCED")),
    ("OVERAGE_CHARGE_ENFORCED is on (SaaS overage charges)", lambda e: _on(e, "OVERAGE_CHARGE_ENFORCED")),
    ("OVERAGE_PRICES is not empty (SaaS overage prices)", _overage_prices_set),
    ("L402_LND_URL and L402_LND_MACAROON_HEX are set (live Lightning node)",
     lambda e: _set(e, "L402_LND_URL") and _set(e, "L402_LND_MACAROON_HEX")),
    ("WAT_SIMULATE is off (live WAT token contract)", lambda e: _off(e, "WAT_SIMULATE")),
)


def check_frozen_money_rails(env: Mapping[str, str] | None = None) -> list[str]:
    """Every frozen rail the environment has armed; empty when all are off."""
    env = os.environ if env is None else env
    return [label for label, armed in _CHECKS if armed(env)]


def enforced(env: Mapping[str, str] | None = None) -> bool:
    """The fuse refuses to start in production and staging, or wherever ENFORCE_FROZEN_RAILS is on."""
    env = os.environ if env is None else env
    stage = env.get("WARDEN_ENV", "").strip().lower()
    return stage in ("prod", "production", "staging") or _on(env, "ENFORCE_FROZEN_RAILS")


class FrozenRailArmedError(RuntimeError):
    """A frozen money rail is armed where the fuse is enforced."""


# Armed rails found at a dev/test boot (the fuse only warned); read by /health.
ARMED_AT_BOOT: list[str] = []


def enforce_frozen_rails(env: Mapping[str, str] | None = None) -> list[str]:
    """Refuse to start with an armed rail where enforced; elsewhere warn and return the list."""
    armed = check_frozen_money_rails(env)
    ARMED_AT_BOOT[:] = armed
    if not armed:
        return []
    if enforced(env):
        raise FrozenRailArmedError(
            "frozen money rails are armed: " + "; ".join(armed)
            + ". These rails are frozen until their audit remediation PR lands; that PR removes the "
            "rail from warden/frozen_rails_guard.py. Turn the flags off to start.")
    log.warning("frozen money rails armed (allowed outside production): %s", "; ".join(armed))
    return armed
