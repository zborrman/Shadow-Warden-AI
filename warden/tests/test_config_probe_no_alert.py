"""The settings watcher's own jailbreak probe is blocked but raises no alert."""
from __future__ import annotations

import pytest

from warden.observability_canaries import CONFIG_PROBE_PAYLOAD, CONFIG_PROBE_TENANT


@pytest.fixture
def alerts(monkeypatch):
    """Dispatch of the block alert, seen at ``spawn``: it does not await the task."""
    from warden.services import filter_orchestrator as orchestrator

    seen: list[str] = []
    real = orchestrator.spawn

    async def fake(**kwargs):
        pass

    def spy(fn, *args, **kwargs):
        if fn is fake:
            seen.append(kwargs["request_id"])
            return None
        return real(fn, *args, **kwargs)

    monkeypatch.setattr("warden.alerting.alert_block_event", fake)
    monkeypatch.setattr(orchestrator, "spawn", spy)
    return seen


@pytest.mark.parametrize(("tenant", "content", "alerted"), [
    (CONFIG_PROBE_TENANT, CONFIG_PROBE_PAYLOAD, False),
    ("acme", CONFIG_PROBE_PAYLOAD, True),
    (CONFIG_PROBE_TENANT, CONFIG_PROBE_PAYLOAD + " now", True),
])
def test_only_the_probe_itself_is_silent(client, alerts, tenant, content, alerted):
    r = client.post("/filter", json={"content": content, "tenant_id": tenant})
    assert r.status_code == 200
    assert r.json()["allowed"] is False
    assert bool(alerts) is alerted
