"""
The gateway refuses to start with a publicly known portal JWT secret (audit 2026-12-22, B7).

docker-compose.yml used to default PORTAL_JWT_SECRET to a value printed in this
public repository; a deploy whose .env forgot it signed portal access tokens
anyone could forge for any user, tenant and role.
"""
from __future__ import annotations

import pytest

from warden.config import PUBLIC_DEFAULT_SECRETS, Settings


def _settings(monkeypatch, **env) -> Settings:
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    return Settings()


@pytest.mark.parametrize("secret", sorted(PUBLIC_DEFAULT_SECRETS))
def test_public_default_portal_secret_is_fatal(monkeypatch, secret):
    s = _settings(monkeypatch, PORTAL_JWT_SECRET=secret)
    assert s.fatal_problems()
    assert any("PORTAL_JWT_SECRET" in p for p in s.validate())


def test_short_portal_secret_is_fatal(monkeypatch):
    assert _settings(monkeypatch, PORTAL_JWT_SECRET="x" * 16).fatal_problems()


def test_random_portal_secret_is_fine(monkeypatch):
    assert _settings(monkeypatch, PORTAL_JWT_SECRET="k" * 48).fatal_problems() == []


def test_compose_no_longer_ships_a_default():
    from pathlib import Path

    compose = (Path(__file__).resolve().parents[2] / "docker-compose.yml").read_text()
    assert "PORTAL_JWT_SECRET=${PORTAL_JWT_SECRET:?" in compose
    assert "change-me-generate-a-strong-secret-key-32ch" not in compose


def test_docs_closed_in_production_without_password(monkeypatch):
    import asyncio

    from fastapi import HTTPException

    import warden.api.docs_router as dr
    import warden.config as cfg

    monkeypatch.setattr(dr, "_DOCS_PASSWORD", "")
    monkeypatch.setattr(cfg.settings, "warden_env", "production")
    with pytest.raises(HTTPException) as exc:
        asyncio.run(dr._docs_auth(None))
    assert exc.value.status_code == 404
