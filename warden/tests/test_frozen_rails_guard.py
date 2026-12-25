"""PR-FUSE: the sleeping money rails cannot be armed in production.

The rails (x402, live USDC, escrow settlement, marketplace payment enforcement, overage, live L402,
live WAT) have had no real transaction and no audit remediation. These tests pin that an armed rail
stops a production boot, that the shipped compose defaults boot clean with the store's own features
on, and that dev/test only warn so unit tests can still toggle the flags.
"""
from __future__ import annotations

import asyncio
import inspect
import logging
import re
from pathlib import Path

import pytest

from warden import frozen_rails_guard as frg

ROOT = Path(__file__).resolve().parents[2]

ARMED = [
    ("X402_GATE_ENABLED", "true", "X402_GATE_ENABLED"),
    ("USDC_SIMULATE", "false", "USDC_SIMULATE"),
    ("USDC_SIMULATE", "0", "USDC_SIMULATE"),
    ("ESCROW_SETTLE_CHAINS", "base", "ESCROW_SETTLE_CHAINS"),
    ("AUTHORIZE_PAYMENT_ENFORCED", "true", "AUTHORIZE_PAYMENT_ENFORCED"),
    ("OVERAGE_CHARGE_ENFORCED", "yes", "OVERAGE_CHARGE_ENFORCED"),
    ("WAT_SIMULATE", "off", "WAT_SIMULATE"),
]


@pytest.mark.parametrize(("name", "value", "label"), ARMED)
@pytest.mark.parametrize("stage", ["production", "prod", "staging"])
def test_an_armed_rail_stops_a_production_boot(name, value, label, stage):
    env = {"WARDEN_ENV": stage, name: value}
    with pytest.raises(frg.FrozenRailArmedError) as exc:
        frg.enforce_frozen_rails(env)
    assert label in str(exc.value)
    assert "frozen_rails_guard.py" in str(exc.value)


def test_a_live_lightning_node_stops_a_production_boot():
    env = {"WARDEN_ENV": "production", "L402_LND_URL": "https://lnd.internal:8080",
           "L402_LND_MACAROON_HEX": "ab" * 16}
    with pytest.raises(frg.FrozenRailArmedError, match="L402_LND_URL"):
        frg.enforce_frozen_rails(env)


def test_every_armed_rail_is_named_at_once():
    env = {"WARDEN_ENV": "production", "X402_GATE_ENABLED": "true", "ESCROW_SETTLE_CHAINS": "base"}
    with pytest.raises(frg.FrozenRailArmedError) as exc:
        frg.enforce_frozen_rails(env)
    assert "X402_GATE_ENABLED" in str(exc.value) and "ESCROW_SETTLE_CHAINS" in str(exc.value)


def test_overage_prices_in_code_count_as_armed(monkeypatch):
    from warden.billing import feature_gate
    monkeypatch.setattr(feature_gate, "OVERAGE_PRICES", {"community_business": {"requests": 0.001}})
    with pytest.raises(frg.FrozenRailArmedError, match="OVERAGE_PRICES"):
        frg.enforce_frozen_rails({"WARDEN_ENV": "production"})


def test_enforce_frozen_rails_flag_enforces_outside_production():
    with pytest.raises(frg.FrozenRailArmedError):
        frg.enforce_frozen_rails({"WARDEN_ENV": "dev", "ENFORCE_FROZEN_RAILS": "true",
                                  "X402_GATE_ENABLED": "true"})


def _compose_defaults(service: str) -> dict[str, str]:
    """The `${VAR:-default}` defaults compose gives a service when .env sets nothing."""
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    block = re.search(rf"^  {re.escape(service)}:\n(.*?)(?=^  \S)", text, re.S | re.M)
    assert block, service
    return {m[0]: m[1] for m in re.findall(r"^\s+- (\w+)=\$\{\w+:-([^}]*)\}", block.group(1), re.M)}


@pytest.mark.parametrize("service", ["warden", "arq-worker"])
def test_the_shipped_compose_defaults_boot_clean_with_the_store_on(service):
    env = _compose_defaults(service)
    assert env.get("ENFORCE_FROZEN_RAILS") == "true"
    # The store's own features are not rails: hosted checkout, 3PL, the Help Assistant's model key
    # and the ledger mirror (on in production) do not trip the fuse.
    env |= {"WARDEN_ENV": "production", "ANTHROPIC_API_KEY": "x", "LEDGER_DUAL_WRITE": "true",
            "SHIPBOB_API_BASE": "https://api.shipbob.com/2026-07", "M2M_STORE_PII_KEY": "x"}
    assert frg.check_frozen_money_rails(env) == []
    assert frg.enforce_frozen_rails(env) == []


def test_compose_passes_every_env_rail_to_both_services():
    for service in ("warden", "arq-worker"):
        listed = _compose_defaults(service)
        for name in ("ENFORCE_FROZEN_RAILS", "USDC_SIMULATE", "X402_GATE_ENABLED", "ESCROW_SETTLE_CHAINS",
                     "AUTHORIZE_PAYMENT_ENFORCED", "OVERAGE_CHARGE_ENFORCED"):
            assert name in listed, (service, name)


def test_dev_and_test_only_warn_so_unit_tests_can_toggle_flags(caplog):
    env = {"WARDEN_ENV": "test", "X402_GATE_ENABLED": "true"}
    with caplog.at_level(logging.WARNING, logger="warden.frozen_rails_guard"):
        armed = frg.enforce_frozen_rails(env)
    assert armed and "X402_GATE_ENABLED" in armed[0]
    assert "frozen money rails armed" in caplog.text
    assert armed == frg.ARMED_AT_BOOT
    frg.enforce_frozen_rails({"WARDEN_ENV": "test"})
    assert frg.ARMED_AT_BOOT == []


def test_health_lists_rails_armed_at_a_dev_boot(monkeypatch):
    from fastapi.testclient import TestClient

    from warden.main import app
    with TestClient(app) as client:  # the boot itself re-runs the fuse; record the dev finding after it
        monkeypatch.setattr("warden.api.system.ARMED_AT_BOOT",
                            ["X402_GATE_ENABLED is on (x402 paid MCP gate)"])
        body = client.get("/health").json()
    assert body["frozen_rails_armed"] == ["X402_GATE_ENABLED is on (x402 paid MCP gate)"]


def test_health_omits_the_key_when_nothing_is_armed(monkeypatch):
    from fastapi.testclient import TestClient

    from warden.main import app
    with TestClient(app) as client:
        monkeypatch.setattr("warden.api.system.ARMED_AT_BOOT", [])
        assert "frozen_rails_armed" not in client.get("/health").json()


def test_the_worker_refuses_to_start_with_an_armed_rail(monkeypatch):
    import importlib
    import sys
    # The worker module builds RedisSettings from REDIS_URL at import; the test env's memory://
    # is not a DSN it accepts. Nothing connects here.
    monkeypatch.setenv("REDIS_URL", "redis://localhost:6379/0")
    monkeypatch.delitem(sys.modules, "warden.workers.settings", raising=False)
    try:
        worker = importlib.import_module("warden.workers.settings")
    except ImportError:
        pytest.skip("arq is not installed")
    monkeypatch.setenv("ENFORCE_FROZEN_RAILS", "true")
    monkeypatch.setenv("X402_GATE_ENABLED", "true")
    monkeypatch.setattr(worker, "_start_metrics_server", lambda: None)
    with pytest.raises(frg.FrozenRailArmedError):
        asyncio.run(worker.startup({}))


def test_the_gateway_lifespan_runs_the_fuse_before_anything_else_starts():
    from warden import main
    src = inspect.getsource(main.lifespan)
    fuse = src.index("enforce_frozen_rails()")
    assert fuse < src.index("PQC self-check"), "the fuse runs right after config validation"
