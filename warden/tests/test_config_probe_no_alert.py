"""The settings watcher's own jailbreak probe is blocked but raises no alert."""
from __future__ import annotations

import pytest

from warden.observability_canaries import CONFIG_PROBE_PAYLOAD, CONFIG_PROBE_TENANT


@pytest.fixture
def alerts(monkeypatch):
    seen: list[str] = []

    async def fake(**kwargs):
        seen.append(kwargs["request_id"])

    monkeypatch.setattr("warden.alerting.alert_block_event", fake)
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
