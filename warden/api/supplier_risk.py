"""
warden/api/supplier_risk.py  (CM-36)
──────────────────────────────────────
FastAPI router for Supplier AI Risk Assessment.

Prefix: /supplier-risk
Tier:   Community Business+ (supplier_risk_enabled)
"""
from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from warden.api.communities_v2 import require_community_access
from warden.auth_guard import AuthResult, CallerTenant, caller_binding, require_api_key
from warden.billing.feature_gate import require_feature

# Assessments belong to a community: an API key and a role there are required
# (audit 2026-12-22, S8: the plan gate was the only check on the reads).
router = APIRouter(prefix="/supplier-risk", tags=["Supplier Risk Assessment"],
                   dependencies=[Depends(require_api_key)])
AuthDep = Depends(require_api_key)
_Gate  = require_feature("supplier_risk_enabled")


class AssessRequest(BaseModel):
    community_id: str
    vendor_id:    str
    tenant_id:    str = ""
    notes:        str = ""
    context:      dict = Field(default_factory=dict)


@router.post("/assess", summary="Run a supplier AI risk assessment", dependencies=[_Gate])
async def assess(
    body: AssessRequest,
    _tenant_binding: CallerTenant = Depends(caller_binding),
    auth: AuthResult = AuthDep,
) -> dict:
    body.tenant_id = _tenant_binding.bind(body.tenant_id)
    require_community_access(body.community_id, auth, "member")
    from warden.communities.supplier_risk import assess_supplier
    return assess_supplier(
        community_id=body.community_id,
        vendor_id=body.vendor_id,
        tenant_id=body.tenant_id,
        context=body.context,
        notes=body.notes,
    )


@router.get("/assessments", summary="List assessments for a community", dependencies=[_Gate])
async def list_assessments(
    community_id: str, risk_label: str | None = None, auth: AuthResult = AuthDep,
) -> dict:
    require_community_access(community_id, auth, "member")
    from warden.communities.supplier_risk import list_assessments as _list
    items = _list(community_id, risk_label=risk_label)
    return {"assessments": items, "count": len(items)}


@router.get("/report/{community_id}", summary="Community supplier risk report", dependencies=[_Gate])
async def get_report(community_id: str, auth: AuthResult = AuthDep) -> dict:
    require_community_access(community_id, auth, "member")
    from warden.communities.supplier_risk import get_community_supplier_report
    return get_community_supplier_report(community_id)
