"""Obsidian Business Community Integration — /obsidian/* endpoints."""
from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, BackgroundTasks, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field

from warden.api.communities_v2 import require_community_access
from warden.auth_guard import AuthResult, caller_tenant, require_api_key
from warden.integrations.obsidian.note_scanner import scan_note as _scan

router = APIRouter(tags=["obsidian"])

# /share publishes a note into a caller-named community_id and registers a
# UECIID for it, so it needs a real caller identity: `_get_tenant` below is a
# plain query parameter defaulting to 'default', which authenticates nothing.
# The scanning endpoints (/scan, /ai-filter, /scan-attachment) stay open —
# they are the plugin's main surface and the API key in its settings tab is
# documented as optional. See docs/anonymous-route-audit-2026-07-29.md.

_RISK_ORDER = ("ALLOW", "LOW", "MEDIUM", "HIGH", "BLOCK")


def _get_tenant(x_tenant_id: str = "default") -> str:
    # Only a label on the open scanning routes. Routes that act on stored data
    # (share, feed, reputation) take the tenant from the API key through
    # ``caller_tenant`` instead (audit 2026-12-22, S7).
    return x_tenant_id


# ── Pydantic models ───────────────────────────────────────────────────────────

class ScanNoteRequest(BaseModel):
    content: str
    filename: str = ""


class ShareNoteRequest(BaseModel):
    content: str
    filename: str = ""
    display_name: str
    community_id: str
    data_class: str | None = None
    tags: dict = Field(default_factory=dict)


class AIFilterRequest(BaseModel):
    prompt: str
    context: str = ""


# ── Helpers ───────────────────────────────────────────────────────────────────

def _risk_from_scan(result: dict) -> tuple[str, list[str]]:
    secrets = result["secrets_found"]
    flags: list[str] = []
    risk = "ALLOW"

    if result["data_class"] == "CLASSIFIED":
        risk = "BLOCK"
        flags.append("classified_content")

    if secrets:
        flags.append("secrets_detected")
        worst = "HIGH" if len(secrets) > 1 else "MEDIUM"
        if _RISK_ORDER.index(worst) > _RISK_ORDER.index(risk):
            risk = worst

    return risk, flags


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.post("/scan")
async def scan_note(
    body: ScanNoteRequest,
    background_tasks: BackgroundTasks,
    tenant_id: str = Depends(_get_tenant),
):
    result = _scan(body.content)
    risk, flags = _risk_from_scan(result)

    if risk in ("HIGH", "BLOCK"):
        from warden import alerting  # noqa: PLC0415
        background_tasks.add_task(
            alerting.alert_obsidian_event,
            filename=body.filename,
            risk_level=risk,
            flags=flags,
            data_class=result["data_class"],
            tenant_id=tenant_id,
        )

    return {
        "allowed": risk not in ("HIGH", "BLOCK"),
        "risk_level": risk,
        "secrets_found": result["secrets_found"],
        "flags": flags,
        "data_class": result["data_class"],
        "word_count": result["word_count"],
        "redacted_content": result["redacted_body"],
        "filename": body.filename,
        "tenant_id": tenant_id,
        "scanned_at": datetime.now(UTC).isoformat(),
    }


@router.post("/share", dependencies=[Depends(require_api_key)])
async def share_note(
    body: ShareNoteRequest,
    background_tasks: BackgroundTasks,
    tenant_id: str = Depends(caller_tenant),
    auth: AuthResult = Depends(require_api_key),
):
    require_community_access(body.community_id, auth, "member")
    result = _scan(body.content)
    if result["secrets_found"]:
        raise HTTPException(
            400,
            f"Cannot share — {len(result['secrets_found'])} secret(s) detected. "
            "Use /obsidian/scan to get the redacted version first.",
        )

    data_class = (body.data_class or result["data_class"]).upper()
    entity_id = str(uuid.uuid4())
    ueciid: str

    try:
        from warden.communities.sep import register_ueciid
        entry = register_ueciid(
            entity_id=entity_id,
            community_id=body.community_id,
            display_name=body.display_name,
            content_type="text/markdown",
            byte_size=len(body.content.encode()),
        )
        ueciid = entry.ueciid
    except Exception:
        ueciid = f"SEP-{uuid.uuid4().hex[:11].upper()}"

    from warden import alerting  # noqa: PLC0415
    background_tasks.add_task(
        alerting.alert_obsidian_event,
        filename=body.filename,
        risk_level="ALLOW",
        flags=[],
        data_class=data_class,
        tenant_id=tenant_id,
        ueciid=ueciid,
    )

    return {
        "ueciid": ueciid,
        "entity_id": entity_id,
        "community_id": body.community_id,
        "display_name": body.display_name,
        "data_class": data_class,
        "filename": body.filename,
        "word_count": result["word_count"],
        "shared_at": datetime.now(UTC).isoformat(),
        "tenant_id": tenant_id,
    }


@router.get("/feed", dependencies=[Depends(require_api_key)])
async def community_feed(
    community_id: str,
    limit: int = 20,
    tenant_id: str = Depends(caller_tenant),
    auth: AuthResult = Depends(require_api_key),
):
    require_community_access(community_id, auth, "read")
    try:
        from warden.communities.sep import list_ueciids
        entries = list_ueciids(community_id=community_id, limit=limit)
        return [
            {
                "ueciid": e.ueciid,
                "display_name": e.display_name,
                "content_type": e.content_type,
                "byte_size": e.byte_size,
                "shared_at": e.created_at,
            }
            for e in entries
        ]
    except Exception:
        return []


@router.post("/ai-filter")
async def ai_filter(
    body: AIFilterRequest,
    tenant_id: str = Depends(_get_tenant),
):
    """Scan an AI prompt through the full Warden pipeline before sending to an LLM."""
    from warden.secret_redactor import SecretRedactor
    from warden.semantic_guard import SemanticGuard

    redact_result = SecretRedactor().redact(body.prompt)
    secrets = [f.kind for f in redact_result.findings]

    guard = SemanticGuard()
    guard_result = guard.analyse(redact_result.text)

    risk = "ALLOW"
    if secrets:
        risk = "MEDIUM"
    if guard_result.risk_level in ("HIGH", "BLOCK"):
        risk = guard_result.risk_level

    return {
        "allowed": risk not in ("HIGH", "BLOCK"),
        "risk_level": risk,
        "secrets_found": secrets,
        "flags": guard_result.flags,
        "filtered_prompt": redact_result.text,
        "tenant_id": tenant_id,
    }


@router.get("/reputation", dependencies=[Depends(require_api_key)])
async def obsidian_reputation(tenant_id: str = Depends(caller_tenant)):
    """Return community reputation for the requesting tenant (for Obsidian sidebar)."""
    try:
        from warden.communities.reputation import get_reputation  # noqa: PLC0415
        rec = get_reputation(tenant_id)
        return rec.to_dict()
    except Exception:
        return {
            "tenant_id": tenant_id,
            "points": 0,
            "badge": "NEWCOMER",
            "badge_emoji": "🌱",
            "entry_count": 0,
        }


@router.post("/scan-attachment")
async def scan_attachment(
    file: UploadFile = File(...),
    background_tasks: BackgroundTasks = BackgroundTasks(),
    tenant_id: str = Depends(_get_tenant),
):
    """Convert a non-markdown file (PDF, DOCX, PPTX …) to Markdown, then scan it."""
    from warden.communities.doc_converter import DocConverterUnavailable, convert_to_markdown

    try:
        file_bytes = await file.read()
        converted = convert_to_markdown(file_bytes, file.filename or "attachment")
    except DocConverterUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    scan_result = _scan(converted.markdown)
    risk, flags = _risk_from_scan(scan_result)
    if converted.secrets_found:
        flags.append("secrets_redacted_pre_scan")
        if _RISK_ORDER.index(risk) < _RISK_ORDER.index("MEDIUM"):
            risk = "MEDIUM"

    if risk in ("HIGH", "BLOCK"):
        from warden import alerting  # noqa: PLC0415
        background_tasks.add_task(
            alerting.alert_obsidian_event,
            filename=file.filename or "attachment",
            risk_level=risk,
            flags=flags,
            data_class=converted.data_class,
            tenant_id=tenant_id,
        )

    return {
        "allowed": risk not in ("HIGH", "BLOCK"),
        "risk_level": risk,
        "secrets_found": converted.secrets_found,
        "flags": flags,
        "data_class": converted.data_class,
        "word_count": converted.word_count,
        "redacted_content": converted.markdown,
        "filename": file.filename or "attachment",
        "tenant_id": tenant_id,
        "scanned_at": datetime.now(UTC).isoformat(),
    }


@router.get("/stats")
async def obsidian_stats(tenant_id: str = Depends(_get_tenant)):
    return {
        "integration": "obsidian",
        "version": "1.0.0",
        "tenant_id": tenant_id,
        "endpoints": ["scan", "scan-attachment", "share", "feed", "ai-filter", "reputation", "stats"],
        "status": "active",
    }
