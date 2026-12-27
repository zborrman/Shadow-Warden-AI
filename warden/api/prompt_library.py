"""
warden/api/prompt_library.py  (CM-37)
──────────────────────────────────────
FastAPI router for Shared Prompt Library.

Prefix: /prompt-library
Tier:   Community Business+ (prompt_library_enabled)
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field

import warden.communities.prompt_library as _prompt_store
from warden.api.communities_v2 import require_community_access
from warden.auth_guard import AuthResult, require_api_key
from warden.billing.feature_gate import require_feature

# Every route needs an API key and a role in the prompt's community
# (audit 2026-12-22, S8: the plan gate was the only check).
router = APIRouter(prefix="/prompt-library", tags=["Prompt Library"],
                   dependencies=[Depends(require_api_key)])
AuthDep = Depends(require_api_key)


def _prompt_in_community(prompt_id: str, auth: AuthResult) -> dict:
    p = _prompt_store.get_prompt(prompt_id)
    if not p:
        raise HTTPException(status_code=404, detail=f"Prompt {prompt_id!r} not found")
    require_community_access(str(p.get("community_id", "")), auth, "member")
    return p
_Gate  = require_feature("prompt_library_enabled")


class PromptCreateRequest(BaseModel):
    community_id: str
    created_by:   str
    title:        str = Field(..., min_length=1, max_length=200)
    prompt_text:  str = Field(..., min_length=1)
    category:     str = "general"
    tags:         list[str] = Field(default_factory=list)
    visibility:   str = "community"
    description:  str = ""


class VersionRequest(BaseModel):
    new_text:    str = Field(..., min_length=1)
    updated_by:  str


@router.get("", summary="Search/list prompts in a community", dependencies=[_Gate])
async def list_prompts(
    community_id: str,
    query:        str | None = None,
    category:     str | None = None,
    limit:        int = 20,
    auth: AuthResult = AuthDep,
) -> dict:
    from warden.communities.prompt_library import search_prompts
    require_community_access(community_id, auth, "member")
    items = search_prompts(community_id, query=query or "", category=category, limit=limit)
    return {"prompts": items, "count": len(items)}


@router.post("", summary="Add a prompt to the library", dependencies=[_Gate])
async def create_prompt(body: PromptCreateRequest, auth: AuthResult = AuthDep) -> dict:
    from warden.communities.prompt_library import add_prompt
    require_community_access(body.community_id, auth, "member")
    try:
        entry = add_prompt(
            community_id=body.community_id,
            created_by=body.created_by,
            title=body.title,
            prompt_text=body.prompt_text,
            category=body.category,
            tags=body.tags,
            visibility=body.visibility,
            description=body.description,
        )
        return entry
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/stats", summary="Prompt library stats for a community", dependencies=[_Gate])
async def get_stats(community_id: str, auth: AuthResult = AuthDep) -> dict:
    from warden.communities.prompt_library import get_library_stats
    require_community_access(community_id, auth, "member")
    return get_library_stats(community_id)


@router.get("/{prompt_id}", summary="Get a specific prompt", dependencies=[_Gate])
async def get_prompt(prompt_id: str, auth: AuthResult = AuthDep) -> dict:
    return _prompt_in_community(prompt_id, auth)


@router.post("/{prompt_id}/use", summary="Record a use of a prompt", dependencies=[_Gate])
async def record_use(prompt_id: str, auth: AuthResult = AuthDep) -> dict:
    from warden.communities.prompt_library import increment_use
    _prompt_in_community(prompt_id, auth)
    increment_use(prompt_id)
    return {"recorded": True, "prompt_id": prompt_id}


@router.post("/{prompt_id}/version", summary="Create a new version of a prompt", dependencies=[_Gate])
async def version_prompt(prompt_id: str, body: VersionRequest, auth: AuthResult = AuthDep) -> dict:
    from warden.communities.prompt_library import create_version
    _prompt_in_community(prompt_id, auth)
    try:
        return create_version(prompt_id, body.new_text, body.updated_by)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/from-file", summary="Convert a file to Markdown and add it to the Prompt Library", dependencies=[_Gate])
async def create_prompt_from_file(
    file: UploadFile = File(...),
    community_id: str = Form(...),
    created_by: str = Form(...),
    title: str = Form(...),
    category: str = Form("general"),
    tags: str = Form(""),
    visibility: str = Form("community"),
    description: str = Form(""),
    auth: AuthResult = AuthDep,
) -> dict:
    """Upload any supported file (PDF, DOCX, PPTX …), convert it to Markdown, and add it
    to the community Prompt Library with injection screening applied automatically."""
    from warden.communities.doc_converter import DocConverterUnavailable, convert_to_markdown
    from warden.communities.prompt_library import add_prompt

    require_community_access(community_id, auth, "member")
    try:
        file_bytes = await file.read()
        converted = convert_to_markdown(file_bytes, file.filename or "upload.tmp")
    except DocConverterUnavailable as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if converted.data_class == "CLASSIFIED":
        raise HTTPException(status_code=422, detail="CLASSIFIED documents cannot be added to the Prompt Library.")

    tag_list = [t.strip() for t in tags.split(",") if t.strip()]

    try:
        entry = add_prompt(
            community_id=community_id,
            created_by=created_by,
            title=title,
            prompt_text=converted.markdown,
            category=category,
            tags=tag_list,
            visibility=visibility,
            description=description or f"Converted from {converted.filename}",
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    return {
        **entry,
        "conversion": {
            "filename": converted.filename,
            "data_class": converted.data_class,
            "secrets_found": converted.secrets_found,
            "redacted": converted.redacted,
            "word_count": converted.word_count,
        },
    }
