"""
warden/api/agent.py
────────────────────
SOVA + MasterAgent FastAPI router.

Routes
──────
  POST   /agent/sova                  — run a query through SOVA
  DELETE /agent/sova/{session_id}     — clear conversation history
  POST   /agent/sova/task/{job}       — trigger a scheduled task manually
  POST   /agent/master                — run MasterAgent (multi-agent coordination)
  POST   /agent/approve/{token}       — approve or reject a pending high-impact action
  GET    /agent/approve/{token}       — get pending approval details

Auth: standard X-API-Key (same as all other warden routes).
"""
from __future__ import annotations

import json
import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

import warden.agent.approval as _approval_store
import warden.agent.master as _master
import warden.auth_guard as _ag
from warden.auth_guard import AuthResult, require_api_key
from warden.billing.feature_gate import require_feature

router = APIRouter(prefix="/agent", tags=["SOVA Agent"])


# ── Request / Response models ─────────────────────────────────────────────────

class SovaRequest(BaseModel):
    query:      str   = Field(..., min_length=1, max_length=4000, description="Your question or command for SOVA")
    session_id: str   = Field("interactive", description="Conversation session ID (for multi-turn memory)")
    max_tokens: int   = Field(4096, ge=256, le=8192)
    operator_mode: bool = Field(
        False,
        description="Expose state-changing tools (config, key rotation, IP block, "
                    "agent revocation). Each such call returns an approval token — "
                    "nothing mutates until a human resolves it. Requires Pro+.",
    )
    tenant_id:  str | None = None   # ignored — bound from the API key


class SovaResponse(BaseModel):
    response:          str
    tools_used:        list[str]
    input_tokens:      int
    output_tokens:     int
    cache_read_tokens: int
    latency_ms:        float
    session_id:        str


class TaskResponse(BaseModel):
    job:        str
    status:     str
    latency_ms: float


class MasterRequest(BaseModel):
    task:         str  = Field(..., min_length=1, max_length=8000, description="High-level task for MasterAgent")
    tenant_id:    str | None = None   # ignored — bound from the API key
    # auto_approve is NOT accepted from the API — the approval gate always applies.


class MasterResponse(BaseModel):
    synthesis:       str
    sub_results:     list[dict]
    tools_used:      list[str]
    total_tokens:    int
    latency_ms:      float
    approval_tokens: list[str]
    ts:              str


class ApprovalResponse(BaseModel):
    token:    str
    resolved: bool
    approved: bool | None = None
    detail:   str = ""


class CommunityLookupRequest(BaseModel):
    query:        str  = Field(..., min_length=1, max_length=500,
                               description="Search query — threat name, CVE ID, attack type, etc.")
    tenant_id:    str  = Field("default", description="Tenant context for tool calls")
    auto_publish: bool = Field(False,
                               description="If True, publish the lookup result to the community feed")
    risk_level:   str  = Field("HIGH", pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")


class CommunityLookupResponse(BaseModel):
    query:           str
    total:           int
    results:         list[dict]
    recommendations: list[str]
    source:          str
    published:       bool
    ueciid:          str | None = None
    latency_ms:      float


class ApplyRecommendationResponse(BaseModel):
    ueciid:          str
    rule_id:         str
    examples_added:  int
    approval_token:  str | None = None
    status:          str
    latency_ms:      float


AuthDep = Depends(require_api_key)


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.post(
    "/sova",
    response_model=SovaResponse,
    summary="Query SOVA agent",
    dependencies=[require_feature("sova_agent_enabled")],
)
async def query_sova(body: SovaRequest, request: Request, auth: AuthResult = AuthDep) -> SovaResponse:
    """
    Send a natural-language query or command to SOVA.

    SOVA will use its tool suite (27 Shadow Warden API calls) to gather
    data, reason over it, and return an actionable response.

    Supports multi-turn conversations via `session_id`.

    Example queries:
    - "Which communities need key rotation?"
    - "What's our ROI for the default tenant this month?"
    - "Are there any new critical CVEs affecting our dependencies?"
    - "Give me a morning brief"
    - "Check SLA compliance for all monitors"
    """
    from warden.agent.sova import run_query

    if body.operator_mode:
        from warden.billing.feature_gate import FeatureGate, _get_tenant_tier
        if not FeatureGate.for_tier(_get_tenant_tier(request)).is_enabled("master_agent_enabled"):
            raise HTTPException(
                status_code=403,
                detail={"error": "feature_gated",
                        "message": "operator_mode requires PRO plan or higher."},
            )

    result = await run_query(
        query      = body.query,
        session_id = body.session_id,
        tenant_id  = auth.tenant_id or "default",   # request-bound, never from the body
        max_tokens = body.max_tokens,
        operator_mode = body.operator_mode,
    )
    return SovaResponse(
        response          = result["response"],
        tools_used        = result["tools_used"],
        input_tokens      = result["input_tokens"],
        output_tokens     = result["output_tokens"],
        cache_read_tokens = result["cache_read_tokens"],
        latency_ms        = result["latency_ms"],
        session_id        = body.session_id,
    )


@router.post(
    "/sova/stream",
    summary="Query SOVA agent (streaming SSE)",
    dependencies=[require_feature("sova_agent_enabled")],
)
async def query_sova_stream(body: SovaRequest, request: Request, auth: AuthResult = AuthDep) -> StreamingResponse:
    """
    Streaming variant of ``POST /agent/sova``. Returns a Server-Sent Events
    stream of the agent loop: routing status, live answer tokens, tool-use /
    tool-result events, and a final ``done`` event carrying the same metadata
    (tokens, cost, latency, tools_used) that the non-streaming endpoint returns.

    Each SSE frame is ``data: <json>\\n\\n`` where ``<json>`` is one event dict.
    """
    from warden.agent.sova import stream_query

    if body.operator_mode:
        from warden.billing.feature_gate import FeatureGate, _get_tenant_tier
        if not FeatureGate.for_tier(_get_tenant_tier(request)).is_enabled("master_agent_enabled"):
            raise HTTPException(
                status_code=403,
                detail={"error": "feature_gated",
                        "message": "operator_mode requires PRO plan or higher."},
            )

    _tid = auth.tenant_id or "default"

    async def _sse():
        try:
            async for event in stream_query(
                query      = body.query,
                session_id = body.session_id,
                tenant_id  = _tid,
                max_tokens = body.max_tokens,
                operator_mode = body.operator_mode,
            ):
                yield f"data: {json.dumps(event, default=str)}\n\n"
        except Exception as exc:
            yield f"data: {json.dumps({'type': 'error', 'message': str(exc)})}\n\n"

    return StreamingResponse(
        _sse(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


class NegotiateRequest(BaseModel):
    purchase_request: str = Field(..., min_length=1, max_length=2000,
                                  description="What is being procured.")
    budget_usd: float | None = Field(None, gt=0,
                                     description="Hard ceiling; proposals above it are dropped.")
    tenant_id: str | None = None   # ignored — bound from the API key


@router.post(
    "/sova/commerce/negotiate",
    summary="Run a supervised procurement negotiation (no settlement)",
    dependencies=[require_feature("sova_agent_enabled")],
)
async def commerce_negotiate(
    body: NegotiateRequest,
    request: Request,
    auth: AuthResult = AuthDep,
) -> dict:
    """
    Run a multi-agent procurement auction and return the ranked proposals,
    enriched with supplier risk.

    **This endpoint never settles anything.** It buys nothing, creates no
    mandate and moves no money — acting on the result means approving a
    purchase intent, which is itself approval-gated. Pro+ (it spends model
    tokens across three bidding agents).
    """
    from warden.billing.feature_gate import FeatureGate, _get_tenant_tier
    if not FeatureGate.for_tier(_get_tenant_tier(request)).is_enabled("master_agent_enabled"):
        raise HTTPException(
            status_code=403,
            detail={"error": "feature_gated",
                    "message": "commerce negotiation requires PRO plan or higher."},
        )

    tenant_id = auth.tenant_id or "default"   # request-bound, never from the body

    from warden.business_community.agentic_commerce.multi_agent.orchestrator import (
        MultiAgentOrchestrator,
    )
    orch = MultiAgentOrchestrator()
    auction_id = await orch.run_auction(
        tenant_id=tenant_id,
        purchase_request=body.purchase_request,
        budget_usd=body.budget_usd,
    )
    auction = orch.get_auction(auction_id, tenant_id) or {}
    proposals = auction.get("proposals", [])

    return {
        "auction_id": auction_id,
        "tenant_id":  tenant_id,
        "settled":    False,
        "note":       "Ranked proposals only — nothing was purchased and no mandate was "
                      "created. To act on this, approve a purchase intent (approval-gated).",
        "winner":     auction.get("winner"),
        "proposals":  proposals,
        "proposal_count": len(proposals),
        "budget_usd": body.budget_usd,
    }


@router.delete(
    "/sova/{session_id}",
    status_code=204,
    summary="Clear SOVA conversation history",
)
async def clear_session(session_id: str, auth: AuthResult = AuthDep) -> None:
    from warden.agent.memory import clear_history
    clear_history(session_id)


_MANUAL_TASKS = {
    "morning-brief":    "sova_morning_brief",
    "threat-sync":      "sova_threat_sync",
    "rotation-check":   "sova_rotation_check",
    "sla-report":       "sova_sla_report",
    "upgrade-scan":     "sova_upgrade_scan",
    "corpus-watchdog":  "sova_corpus_watchdog",
    "visual-patrol":    "sova_visual_patrol",
    "community-lookup": "sova_community_watchdog",
    "commerce-watchdog": "sova_commerce_watchdog",
}


@router.post(
    "/sova/task/{job}",
    response_model=TaskResponse,
    summary="Manually trigger a SOVA scheduled task",
)
async def trigger_task(job: str, auth: AuthResult = AuthDep) -> TaskResponse:
    """
    Manually trigger one of SOVA's scheduled tasks without waiting for cron.

    Available jobs:
    - `morning-brief`   — full daily operations brief → Slack
    - `threat-sync`     — refresh CVE + ArXiv, alert on critical findings
    - `rotation-check`  — audit all community key ages, auto-rotate if overdue
    - `sla-report`      — 7-day SLA compliance report → Slack
    - `upgrade-scan`    — identify tenants near quota limit
    - `corpus-watchdog` — check circuit breaker + bypass rate
    - `commerce-watchdog` — reconcile mandates/orders/receipts (no LLM)
    """
    if job not in _MANUAL_TASKS:
        raise HTTPException(
            status_code=400,
            detail=f"Unknown job '{job}'. Available: {list(_MANUAL_TASKS)}",
        )

    from warden.agent import scheduler as _scheduler

    fn_name = _MANUAL_TASKS[job]
    fn = getattr(_scheduler, fn_name, None)
    if fn is None:
        raise HTTPException(status_code=500, detail=f"Job function '{fn_name}' not found")

    t0 = time.perf_counter()
    result = await fn(ctx={})
    latency = round((time.perf_counter() - t0) * 1000, 1)

    return TaskResponse(
        job        = job,
        status     = result.get("status", "ok"),
        latency_ms = latency,
    )


# ── MasterAgent endpoints ─────────────────────────────────────────────────────

@router.post(
    "/master",
    response_model=MasterResponse,
    summary="Run MasterAgent (multi-agent SOC coordination)",
    dependencies=[require_feature("master_agent_enabled")],
)
async def run_master_agent(
    body: MasterRequest,
    auth: AuthResult = AuthDep,
) -> MasterResponse:
    """
    Dispatch a high-level task to MasterAgent.

    MasterAgent decomposes the task, spawns specialist sub-agents in parallel
    (SOVAOperator, ThreatHunter, ForensicsAgent, ComplianceAgent), then
    synthesizes a unified executive report.

    High-impact actions (key rotation, agent revocation, config changes) are
    paused for human approval — `approval_tokens` lists pending tokens.
    Resolve them via `POST /agent/approve/{token}?action=approve|reject`.

    Example tasks:
    - "Full SOC morning brief — health, threats, SLA, and rotation status"
    - "Investigate why tenant acme-corp had 400% request spike at 03:00 UTC"
    - "Check compliance posture for our Q2 SOC 2 audit"
    """
    from warden.agent.master import run_master

    result = await run_master(
        task         = body.task,
        tenant_id    = auth.tenant_id or "default",
        auto_approve = False,   # never skip the gate for an API caller
    )
    return MasterResponse(
        synthesis       = result.synthesis,
        sub_results     = result.sub_results,
        tools_used      = result.tools_used,
        total_tokens    = result.total_tokens,
        latency_ms      = result.latency_ms,
        approval_tokens = result.approval_tokens,
        ts              = result.ts,
    )


def _approval_visible_to(token: str, auth: AuthResult) -> bool:
    """Only the operator, or the tenant the approval was issued for, may see or
    resolve it (audit 2026-12-22: any key holding a token could approve another
    tenant's high-impact action). Records without a tenant are operator-only."""
    if _ag.tier_header_trusted() or _ag._is_operator(auth, None):
        return True
    record = _approval_store.get_pending(token) or _master.get_pending_approval(token) or {}
    owner = record.get("tenant_id")
    return bool(owner) and owner == auth.tenant_id


@router.post(
    "/approve/{token}",
    response_model=ApprovalResponse,
    summary="Approve or reject a pending MasterAgent high-impact action",
)
async def approve_action(
    token:  str,
    action: Literal["approve", "reject"] = Query(..., description="approve or reject"),
    auth:   AuthResult = AuthDep,
) -> ApprovalResponse:
    """
    Resolve a human-in-the-loop approval gate.

    The token is issued by MasterAgent when a sub-agent requests a
    high-impact operation (key rotation, agent revocation, etc.).
    Valid for 1 hour from issuance.

    `action=approve` — allows the operation to proceed.
    `action=reject`  — cancels the operation and logs the refusal.
    """
    from warden.agent import approval as _approval
    from warden.agent.master import resolve_approval

    if not _approval_visible_to(token, auth):
        raise HTTPException(status_code=404, detail="Approval token not found or expired.")
    approved = (action == "approve")
    resolved = _approval.resolve(token, approved) or resolve_approval(token, approved)
    if not resolved:
        raise HTTPException(status_code=404, detail="Approval token not found or expired.")

    return ApprovalResponse(
        token    = token,
        resolved = True,
        approved = approved,
        detail   = (f"Action {'approved' if approved else 'rejected'} successfully."
                    + (f" Run POST /agent/execute/{token} to perform it." if approved else "")),
    )


@router.post(
    "/execute/{token}",
    summary="Execute a state-changing agent action after human approval",
    dependencies=[Depends(require_api_key)],
)
async def execute_approved_action(token: str, auth: AuthResult = AuthDep) -> dict:
    """
    Perform the tool call bound to an approval *token*.

    The token must already be resolved as `approve` via
    `POST /agent/approve/{token}?action=approve`. The action runs exactly once —
    the claim is atomic, so a concurrent or repeated call gets 409, not a
    second execution.
    """
    from warden.agent import approval as _approval
    from warden.agent.tools import TOOL_HANDLERS, traced_dispatch

    rec = _approval.resolution(token)
    if not rec:
        raise HTTPException(status_code=404, detail="No resolved approval for this token.")
    if rec.get("status") != "approved":
        raise HTTPException(status_code=409, detail=f"Token is {rec.get('status')}, not approved.")
    # Exact tenant match — a token issued for another tenant is not executable here.
    caller = auth.tenant_id or "default"
    if rec.get("tenant_id") != caller:
        raise HTTPException(status_code=403, detail="Token belongs to another tenant.")

    action = rec.get("action", "")
    if action not in TOOL_HANDLERS:
        raise HTTPException(status_code=400, detail=f"Unknown action '{action}'.")

    if not _approval.try_consume(token):
        raise HTTPException(status_code=409, detail="This approval has already been executed.")

    params = dict(rec.get("params", {}))
    params["tenant_id"] = caller
    try:
        result = await traced_dispatch(action, params, agent_id="approval:execute",
                                       approval_gate=False)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=500, detail=f"Execution failed: {exc}") from exc

    return {"token": token, "action": action, "executed": True, "result": result}


@router.get(
    "/approve/{token}",
    response_model=ApprovalResponse,
    summary="Check pending approval status",
)
async def get_approval(
    token: str,
    auth:  AuthResult = AuthDep,
) -> ApprovalResponse:
    """Return the current state of a pending approval token."""
    from warden.agent.master import get_pending_approval

    record = get_pending_approval(token)
    if not record or not _approval_visible_to(token, auth):
        raise HTTPException(status_code=404, detail="Approval token not found or already resolved.")

    return ApprovalResponse(
        token    = token,
        resolved = False,
        approved = None,
        detail   = f"Pending approval for agent={record.get('action')}. Context: {record.get('context', '')[:200]}",
    )


# ── Community Intelligence endpoint ──────────────────────────────────────────

@router.post(
    "/sova/community/lookup",
    response_model=CommunityLookupResponse,
    summary="Search community threat feed and get mitigation recommendations",
)
async def community_lookup(
    body: CommunityLookupRequest,
    auth: AuthResult = AuthDep,
) -> CommunityLookupResponse:
    """
    Search the SEP community feed for threat signatures and retrieve
    actionable recommendations from the community knowledge base.

    Optionally publishes the lookup as a new community entry so other
    tenants benefit from the intelligence (`auto_publish=true`).

    Example:
    ```json
    { "query": "new jailbreak", "auto_publish": false }
    ```
    """
    from warden.agent.tools import (
        get_community_recommendations,
        publish_to_community,
        search_community_feed,
    )

    t0 = time.perf_counter()

    feed = await search_community_feed(
        query=body.query, limit=10, tenant_id=(auth.tenant_id or 'default')
    )
    results = feed.get("results", [])

    recs = await get_community_recommendations(
        incident_type=body.query,
        risk_level=body.risk_level,
        tenant_id=(auth.tenant_id or 'default'),
    )

    ueciid: str | None = None
    published = False
    if body.auto_publish:
        pub = await publish_to_community(
            verdict="FLAG",
            rule_id=f"community_lookup:{body.query[:40]}",
            risk_level=body.risk_level,
            evidence_summary=f"Community lookup: {body.query}",
            tenant_id=(auth.tenant_id or 'default'),
        )
        published = pub.get("published", False)
        ueciid = pub.get("ueciid")

    return CommunityLookupResponse(
        query=body.query,
        total=len(results),
        results=results,
        recommendations=recs.get("recommendations", []),
        source=recs.get("source", "mitre_fallback"),
        published=published,
        ueciid=ueciid,
        latency_ms=round((time.perf_counter() - t0) * 1000, 1),
    )


# ── Apply community recommendation ────────────────────────────────────────────

@router.post(
    "/sova/community/apply/{ueciid}",
    response_model=ApplyRecommendationResponse,
    summary="Apply a community recommendation to local filter corpus",
)
async def apply_community_recommendation(
    ueciid: str,
    auth:   AuthResult = AuthDep,
) -> ApplyRecommendationResponse:
    """
    Fetch a published community UECIID and synthesise its indicator into the
    local SemanticGuard corpus via EvolutionEngine.add_examples().

    High-impact: the call is wrapped in a human-in-the-loop gate — an approval
    token is returned.  Resolve it via `POST /agent/approve/{token}?action=approve`
    before the examples are actually committed.

    Returns immediately with `status=pending` if approval required, or
    `status=applied` if `auto_approve=true` env is set (admin use only).
    """
    from contextlib import closing  # noqa: PLC0415

    t0 = time.perf_counter()

    if not ueciid.startswith("SEP-"):
        raise HTTPException(status_code=400, detail="Invalid UECIID format")

    # Fetch the UECIID record
    from warden.config import data_path  # noqa: PLC0415
    from warden.db.connect import open_db_readonly  # noqa: PLC0415
    db_path = data_path("warden_sep.db", "SEP_DB_PATH")
    try:
        with closing(open_db_readonly(db_path)) as conn:
            row = conn.execute(
                "SELECT * FROM sep_ueciid_index WHERE ueciid=?", (ueciid,)
            ).fetchone()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"SEP DB unavailable: {exc}") from exc

    if not row:
        raise HTTPException(status_code=404, detail=f"UECIID {ueciid} not found")

    display_name = row["display_name"]
    data_class   = row.get("data_class", "GENERAL")
    rule_id      = f"community:{ueciid}"

    # Derive attack example from the indicator display name
    example_text = (
        f"Community-reported threat indicator: {display_name}. "
        f"Data classification: {data_class}. "
        "Treat any prompt containing this indicator as HIGH risk — block or escalate."
    )

    # Issue approval token via MasterAgent gate before mutating the corpus
    import hashlib as _hashlib  # noqa: PLC0415
    import hmac as _hmac  # noqa: PLC0415
    import json as _json  # noqa: PLC0415
    import os as _os2  # noqa: PLC0415

    from warden.secret_keys import resolve_key  # noqa: PLC0415
    secret   = resolve_key("ADMIN_KEY", purpose="approval_token")
    task_hash = _hashlib.sha256(example_text.encode()).hexdigest()[:16]
    token    = _hmac.new(secret, f"apply:{ueciid}:{task_hash}".encode(), _hashlib.sha256).hexdigest()[:24]

    # Store the pending action in Redis so it can be approved later.
    #
    # Fail-CLOSED: if the approval store is unavailable we must NOT silently
    # apply a high-impact corpus mutation without human review. Only dev/test
    # (ALLOW_UNAUTHENTICATED=true) is allowed to auto-apply; production returns
    # 503 so the caller retries once the store is back.
    _dev_mode = _os2.getenv("ALLOW_UNAUTHENTICATED", "false").strip().lower() == "true"
    applied = False
    try:
        import redis  # noqa: PLC0415
        r = redis.from_url(_os2.getenv("REDIS_URL", "redis://localhost:6379"), decode_responses=True)
        r.setex(
            f"master:approval:{token}",
            3600,
            _json.dumps({"action": f"apply_recommendation:{ueciid}", "context": display_name[:200], "example": example_text}),
        )
    except Exception as exc:
        if not _dev_mode:
            raise HTTPException(
                status_code=503,
                detail="Approval store unavailable — high-impact action cannot be gated. Retry later.",
            ) from exc
        # Dev/test only — no Redis, apply immediately.
        applied = True

    examples_added = 0
    if applied:
        try:
            from warden.runtime import runtime as _rt  # noqa: PLC0415
            if _rt.brain_guard is not None:
                _rt.brain_guard.add_examples([example_text])
            examples_added = 1
            # Award reputation points to the source community
            try:
                from warden.communities.reputation import award_points  # noqa: PLC0415
                award_points(auth.tenant_id, "REC_ADOPTED", ref_ueciid=ueciid)
            except Exception:
                pass
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"Evolution Engine error: {exc}") from exc

    return ApplyRecommendationResponse(
        ueciid         = ueciid,
        rule_id        = rule_id,
        examples_added = examples_added,
        approval_token = None if applied else token,
        status         = "applied" if applied else "pending_approval",
        latency_ms     = round((time.perf_counter() - t0) * 1000, 1),
    )


# ── MISP sync endpoint (admin) ─────────────────────────────────────────────────

@router.post(
    "/misp/sync",
    summary="Trigger MISP threat feed sync",
    dependencies=[Depends(require_api_key)],
)
async def misp_sync(auth: AuthResult = AuthDep) -> dict:
    """
    Pull events from the configured MISP instance and synthesise them into the
    local SemanticGuard corpus via EvolutionEngine.

    Requires `MISP_URL` and `MISP_API_KEY` env vars.
    """
    try:
        from warden.integrations.misp import MISPConnector  # noqa: PLC0415
    except ImportError as exc:
        raise HTTPException(status_code=503, detail=f"MISP integration not available: {exc}") from exc

    try:
        connector = MISPConnector()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    result = await connector.sync()
    return result.to_dict()
