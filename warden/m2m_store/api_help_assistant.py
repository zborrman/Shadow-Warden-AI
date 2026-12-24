"""Store Help Assistant routes (PR-HA1), on the existing ``/m2m-store`` router (no new prefix).

  GET  /m2m-store/stores/{store_id}/help-assistant/audit   60 a minute per (tenant, store)
  POST /m2m-store/stores/{store_id}/help-assistant/plan    10 a minute
  POST /m2m-store/stores/{store_id}/help-assistant/apply   20 a minute
  POST /m2m-store/stores/{store_id}/help-assistant/tables/plan    10 a minute (HA2a)
  POST /m2m-store/stores/{store_id}/help-assistant/tables/apply   20 a minute (HA2a)
  GET  /m2m-store/stores/{store_id}/help-assistant/context/{rubric}  60 a minute (HA2a, read-only)

Owner or admin of the store only, signed in to the portal: an API key never reaches these routes
(``require_portal_session``), like the Sales Agent settings. Applying Sales Agent texts records the
same security event as saving them on their own screen.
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

from fastapi import Depends, HTTPException, Query, Request

from warden.auth import account_security
from warden.auth_guard import AuthResult

from . import help_assistant as ha
from . import help_assistant_bulk as hab
from . import help_assistant_context as hac
from .api import _agent_owner, _owner_quota, _store_errors, require_portal_session, router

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
    status = "error"  # until fn returns: an unexpected fault is never counted as a success
    try:
        with _errors():
            out = await asyncio.to_thread(fn, *args)
        status = "ok"
        return out
    except HTTPException as exc:
        status = {409: "conflict", 422: "invalid", 404: "not_found", 429: "limited"}.get(
            exc.status_code, "rejected" if exc.status_code < 500 else "error")
        raise
    finally:
        await asyncio.to_thread(ha.count_event, auth.tenant_id, store_id, rubric, kind, status)


def _owner(user: Any) -> AuthResult:
    return AuthResult(api_key="", tenant_id=_agent_owner(user, write=True))  # 403 for other roles


@router.get("/stores/{store_id}/help-assistant/audit", response_model=dict)
async def help_assistant_audit(store_id: str, user: Any = Depends(require_portal_session)):
    """Eight rubrics from the store's own rows. No model, nothing written but a count."""
    auth = _owner(user)
    await _owner_quota("help_assistant_audit", auth, store_id, AUDIT_LIMITS)
    return await _run("audit", "all", auth, store_id, ha.audit, store_id, auth.tenant_id)


@router.post("/stores/{store_id}/help-assistant/plan", response_model=dict)
async def help_assistant_plan(store_id: str, body: ha.PlanIn, user: Any = Depends(require_portal_session)):
    """A draft of one record, checked by the record's own rules. Nothing is saved."""
    auth = _owner(user)
    await _owner_quota("help_assistant_plan", auth, store_id, PLAN_LIMITS)
    return await _run("plan", body.rubric, auth, store_id, ha.plan, store_id, auth.tenant_id, body)


@router.post("/stores/{store_id}/help-assistant/apply", response_model=dict)
async def help_assistant_apply(store_id: str, body: ha.ApplyIn, request: Request,
                               user: Any = Depends(require_portal_session)):
    """The ticked fields, written in one transaction; a record changed since the draft is a 409."""
    auth = _owner(user)
    await _owner_quota("help_assistant_apply", auth, store_id, APPLY_LIMITS)
    out = await _run("apply", body.rubric, auth, store_id, ha.apply, store_id, auth.tenant_id, body)
    if body.rubric == "sales_agent" and not out.get("replayed"):
        from warden.client_ip import get_client_ip
        client = account_security.Client(
            device_label=account_security.device_label(request.headers.get("User-Agent", "")),
            masked_ip=account_security.mask_ip(get_client_ip(request)))
        await asyncio.to_thread(account_security.record_event, auth.tenant_id, user.user_id,
                                "store.sales_agent_config_updated", client)
    return out


@router.post("/stores/{store_id}/help-assistant/tables/plan", response_model=dict)
async def help_assistant_table_plan(store_id: str, body: hab.TablePlanIn,
                                    user: Any = Depends(require_portal_session)):
    """Rows drafted from a pasted table (products or shipping zones), each checked. Nothing is saved."""
    auth = _owner(user)
    await _owner_quota("help_assistant_plan", auth, store_id, PLAN_LIMITS)
    return await _run("plan", body.rubric, auth, store_id, hab.plan, store_id, auth.tenant_id, body)


@router.post("/stores/{store_id}/help-assistant/tables/apply", response_model=dict)
async def help_assistant_table_apply(store_id: str, body: hab.TableApplyIn,
                                     user: Any = Depends(require_portal_session)):
    """The selected rows, written in one transaction; a product or zone changed since the draft is a 409."""
    auth = _owner(user)
    await _owner_quota("help_assistant_apply", auth, store_id, APPLY_LIMITS)
    return await _run("apply", body.rubric, auth, store_id, hab.apply, store_id, auth.tenant_id, body)


@router.get("/stores/{store_id}/help-assistant/context/{rubric}", response_model=dict)
async def help_assistant_context(store_id: str, rubric: hac.ContextRubric,
                                 url: str = Query(default="", max_length=500),
                                 user: Any = Depends(require_portal_session)):
    """Read-only guidance for Payments, Shipping & 3PL, Connected sites or AI feeds. Writes nothing."""
    auth = _owner(user)
    await _owner_quota("help_assistant_audit", auth, store_id, AUDIT_LIMITS)
    return await _run("context", rubric, auth, store_id, hac.context, store_id, auth.tenant_id, rubric, url)
