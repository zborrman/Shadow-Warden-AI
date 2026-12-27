"""warden/api/whitelabel.py  (ENT-02) — /whitelabel/* REST endpoints."""
from __future__ import annotations

import re

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, field_validator

from warden.auth_guard import caller_tenant_path, require_api_key

# Router-level authentication (anonymous-route audit, 2026-07-29).
#
# Every route in this module was reachable without credentials in production.
# There is no global auth middleware in warden/main.py — only attach_request_id
# and security_headers — so an absent dependency means genuinely no auth.
#
# Marketplace reputation endpoints (agent trust / readiness / protocol schema)
# are deliberately left open: unauthenticated discovery is the premise of the
# agentic marketplace. These are not that — they return tenant- and
# agent-scoped state. See docs/anonymous-route-audit-2026-07-29.md.
router = APIRouter(prefix="/whitelabel", tags=["White-Label"], dependencies=[Depends(require_api_key)])


_HOSTNAME = r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
_COLOR = r"^#[0-9a-fA-F]{3,8}$"


class WhitelabelIn(BaseModel):
    # The domain and brand name go into a Caddy vhost snippet and the CSS goes
    # into the tenant's pages, so each field is held to its shape
    # (audit 2026-12-22, B3).
    domain:          str  = Field(default="", max_length=253)
    brand_name:      str  = Field(default="Shadow Warden AI", max_length=80, pattern=r"^[^\n\r{}<>]*$")
    logo_url:        str  = Field(default="/logo.png", max_length=2048, pattern=r"^(/|https://)[^\s\"'<>]*$")
    primary_color:   str  = Field(default="#6366f1", pattern=_COLOR)
    secondary_color: str  = Field(default="#4f46e5", pattern=_COLOR)
    support_email:   str  = Field(default="", max_length=254, pattern=r"^([^@\s<>]+@[^@\s<>]+)?$")
    hide_branding:   bool = False
    custom_css:      str  = Field(default="", max_length=20_000)

    @field_validator("domain")
    @classmethod
    def _domain_is_a_hostname(cls, v: str) -> str:
        v = v.strip().lower()
        if v and not re.fullmatch(_HOSTNAME, v):
            raise ValueError("domain must be a bare hostname, e.g. security.example.com")
        return v

    @field_validator("custom_css")
    @classmethod
    def _css_stays_css(cls, v: str) -> str:
        lowered = v.lower()
        if "<" in v or "@import" in lowered or "javascript:" in lowered or "expression(" in lowered:
            raise ValueError("custom_css may not contain '<', @import, javascript: or expression()")
        return v


@router.get("/{tenant_id}")
async def get_whitelabel(tenant_id: str = Depends(caller_tenant_path)):
    from dataclasses import asdict  # noqa: PLC0415

    from warden.whitelabel.config import get_config  # noqa: PLC0415
    return asdict(get_config(tenant_id))


@router.put("/{tenant_id}")
async def save_whitelabel(body: WhitelabelIn, tenant_id: str = Depends(caller_tenant_path)):
    from dataclasses import asdict  # noqa: PLC0415

    from warden.whitelabel.config import WhitelabelConfig, save_config  # noqa: PLC0415
    cfg = WhitelabelConfig(tenant_id=tenant_id, **body.model_dump())
    save_config(cfg)
    return asdict(cfg)


@router.delete("/{tenant_id}")
async def delete_whitelabel(tenant_id: str = Depends(caller_tenant_path)):
    from warden.whitelabel.config import delete_config  # noqa: PLC0415
    delete_config(tenant_id)
    return {"deleted": tenant_id}


@router.get("/{tenant_id}/css")
async def whitelabel_css(tenant_id: str = Depends(caller_tenant_path)):
    from fastapi.responses import Response  # noqa: PLC0415

    from warden.whitelabel.config import get_config, render_css  # noqa: PLC0415
    css = render_css(get_config(tenant_id))
    return Response(content=css, media_type="text/css")


@router.get("/{tenant_id}/caddy-snippet")
async def caddy_snippet(tenant_id: str = Depends(caller_tenant_path)):
    from warden.whitelabel.config import caddy_vhost_snippet, get_config  # noqa: PLC0415
    return {"snippet": caddy_vhost_snippet(get_config(tenant_id))}
