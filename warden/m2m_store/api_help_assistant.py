"""Store Help Assistant routes (PR-HA1), on the existing ``/m2m-store`` router (no new prefix).

  GET  /m2m-store/stores/{store_id}/help-assistant/audit   60 a minute per (tenant, store)
  POST /m2m-store/stores/{store_id}/help-assistant/plan    10 a minute
  POST /m2m-store/stores/{store_id}/help-assistant/apply   20 a minute

Owner or admin of the store only, through a portal session (``scoped_keys_and_billing.PORTAL_ONLY``).
The routes live in this module but register on ``api.router`` itself, so every store-route check
(scopes, the anonymous probes, the route inventory) sees them as ordinary routes - FastAPI includes
a nested router lazily, which those checks would not see. Another seller's store is a 404 before any
allowance is spent or any work is done (``api._owner_quota``). Nothing optional is imported at module level: ``m2m_store`` is a required
router, so this module must import without a model key.
"""
from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from fastapi import HTTPException

from warden.auth_guard import AuthResult

from . import help_assistant as ha
from .api import OwnerDep, _owner_quota, _store_errors, router

AUDIT_LIMITS = ((60, 60),)
PLAN_LIMITS = ((60, 10),)
APPLY_LIMITS = ((60, 20),)


@contextmanager
def _errors() -> Iterator[None]:
    with _store_errors():
        try:
            yield
        except ha.HelpAssistantConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ha.HelpAssistantError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc


async def _run(kind: str, rubric: str, auth: AuthResult, store_id: str, fn: Callable[..., Any],
               *args: Any) -> Any:
    status = "ok"
    try:
        with _errors():
            return await asyncio.to_thread(fn, *args)
    except HTTPException as exc:
        status = {409: "conflict", 422: "invalid", 404: "not_found", 429: "limited"}.get(exc.status_code, "error")
        raise
    finally:
        await asyncio.to_thread(ha.count_event, auth.tenant_id, store_id, rubric, kind, status)


@router.get("/stores/{store_id}/help-assistant/audit", response_model=dict)
async def help_assistant_audit(store_id: str, auth: AuthResult = OwnerDep):
    """Eight rubrics from the store's own rows. No model, nothing written but a count."""
    await _owner_quota("help_assistant_audit", auth, store_id, AUDIT_LIMITS)
    return await _run("audit", "all", auth, store_id, ha.audit, store_id, auth.tenant_id)


@router.post("/stores/{store_id}/help-assistant/plan", response_model=dict)
async def help_assistant_plan(store_id: str, body: ha.PlanIn, auth: AuthResult = OwnerDep):
    """A draft of one record, checked by the record's own rules. Nothing is saved."""
    await _owner_quota("help_assistant_plan", auth, store_id, PLAN_LIMITS)
    return await _run("plan", body.rubric, auth, store_id, ha.plan, store_id, auth.tenant_id, body)


@router.post("/stores/{store_id}/help-assistant/apply", response_model=dict)
async def help_assistant_apply(store_id: str, body: ha.ApplyIn, auth: AuthResult = OwnerDep):
    """The ticked fields, written in one transaction; a record changed since the draft is a 409."""
    await _owner_quota("help_assistant_apply", auth, store_id, APPLY_LIMITS)
    return await _run("apply", body.rubric, auth, store_id, ha.apply, store_id, auth.tenant_id, body)
