"""Pure logic for Task 14: settings model, policy templates, sanitising, digest freshness.

No I/O here. Persistence is ``registry.py``; routes are in ``api.py``.

Deviations from the brief's reference module, each deliberate:
* ``applicant_domicile_country`` may be empty. ``m2m_brand_settings`` (Task 07) already stores it
  and "" means the seller has not said; defaulting to ``US`` would assert something about them.
* ``store_description`` allows 2000 characters, the limit the store already has, so a full-body
  save does not reject a description saved earlier.
* A template never invents a contact: an empty support email becomes a ``[[…]]`` placeholder and
  a policy that still holds one cannot be published.
"""
from __future__ import annotations

import hmac
import re
from datetime import date, timedelta
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

PublicPolicyType = Literal[
    "RETURN_POLICY",
    "SHIPPING_POLICY",
    "TERMS_OF_SERVICE",
    "PRIVACY_POLICY",
    "GPSR_SAFETY_STATEMENT",
]

PrivateDocCategory = Literal[
    "SUPPLIER_INVOICE",
    "TRADEMARK_CERTIFICATE",
    "PATENT_FILING",
    "BUSINESS_REGISTRATION",
    "GPSR_COMPLIANCE_DOC",
]

DocFreshnessStatus = Literal["VALID", "STALE_180D", "EXPIRING_SOON", "EXPIRED"]
AgentExecutionMode = Literal["DETERMINISTIC_ONLY", "LLM_ASSISTED"]

POLICY_TYPES: tuple[PublicPolicyType, ...] = (
    "RETURN_POLICY", "SHIPPING_POLICY", "TERMS_OF_SERVICE", "PRIVACY_POLICY", "GPSR_SAFETY_STATEMENT")

POLICY_SLUG_MAP: dict[PublicPolicyType, str] = {
    "RETURN_POLICY": "returns",
    "SHIPPING_POLICY": "shipping",
    "TERMS_OF_SERVICE": "terms",
    "PRIVACY_POLICY": "privacy",
    "GPSR_SAFETY_STATEMENT": "gpsr-safety",
}
SLUG_TO_POLICY_TYPE: dict[str, PublicPolicyType] = {v: k for k, v in POLICY_SLUG_MAP.items()}

MAX_POLICY_LEN = 8000
PLACEHOLDER = "[["          # opens every template gap; a published policy may not contain one
SUPPORT_GAP = "[[your support email]]"

_BIDI_AND_CONTROL_RE = re.compile(
    "[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f"
    "\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]"
)
_HTML_TAG_RE = re.compile(r"<[^>]{1,300}>")
_PROMPT_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+)?(previous|prior)\s+instructions|"
    r"system\s*prompt|apply\s+discount\s+99%|override\s+price|"
    r"tool_call|<\|im_start\|>|reveal\s+secret)",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"^[^@\s<>]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
_HTTPS_RE = re.compile(r"^https://[A-Za-z0-9.-]+(?:[/?#][^\s<>\"'\\]*)?$")


def sanitize_policy_body(raw: str, max_len: int = MAX_POLICY_LEN) -> tuple[str, list[str]]:
    """Strip HTML tags and invisible control chars; reject prompt-injection payloads."""
    warnings: list[str] = []
    cleaned = _BIDI_AND_CONTROL_RE.sub("", raw)
    if cleaned != raw:
        warnings.append("STRIPPED_CONTROL_CHARS")
    if _HTML_TAG_RE.search(cleaned):
        cleaned = _HTML_TAG_RE.sub(" ", cleaned)
        warnings.append("STRIPPED_HTML_TAGS")
    if _PROMPT_INJECTION_RE.search(cleaned):
        raise ValueError("Policy document contains disallowed instruction-injection patterns")
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in cleaned.splitlines()]
    normalized = "\n".join(lines).strip()[:max_len]
    return normalized, warnings


def reject_injection(*texts: str) -> None:
    """Long free text (descriptions): the injection check without the catalog's 500-char cap."""
    for t in texts:
        if _PROMPT_INJECTION_RE.search(_BIDI_AND_CONTROL_RE.sub("", t or "")):
            raise ValueError("Text contains disallowed instruction-injection patterns")


def clean_text(value: str | None, what: str) -> str:
    """A one-line field: outer spaces off, no control or bidi characters (they are rejected)."""
    v = (value or "").strip()
    if _BIDI_AND_CONTROL_RE.search(v) or "\n" in v or "\r" in v or "\t" in v:
        raise ValueError(f"{what} has a control character in it")
    return v


def clean_https_url(value: str | None, what: str) -> str:
    v = (value or "").strip()
    if v and not _HTTPS_RE.match(v):
        raise ValueError(f"{what} must be an https:// address")
    return v


class UnifiedStoreSettingsUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    store_name: str = Field(..., min_length=2, max_length=120)
    store_description: str = Field(default="", max_length=2000)
    visible_to_buyers: bool = True
    ai_feeds_enabled: bool = False

    default_currency: str = Field(default="USD", pattern=r"^[A-Z]{3}$")
    storefront_languages: list[str] = Field(default_factory=lambda: ["en"], min_length=1, max_length=12)

    legal_business_name: str | None = Field(default=None, max_length=160)
    applicant_domicile_country: str = Field(default="", pattern=r"^([A-Z]{2})?$")
    support_email: str | None = Field(default=None, max_length=254)
    eu_responsible_person: str | None = Field(default=None, max_length=300)

    agent_mode: AgentExecutionMode = "DETERMINISTIC_ONLY"
    daily_llm_budget_usd: float = Field(default=0.0, ge=0.0, le=500.0, allow_inf_nan=False)
    stock_reservation_ttl_seconds: int = Field(default=45, ge=15, le=300)
    native_checkout_enabled: bool = False

    custom_return_policy_url: str | None = Field(default=None, max_length=1024)
    custom_shipping_policy_url: str | None = Field(default=None, max_length=1024)

    @field_validator("storefront_languages")
    @classmethod
    def _clean_langs(cls, v: list[str]) -> list[str]:
        cleaned: list[str] = []
        for code in v:
            c = code.strip().lower()
            if not re.match(r"^[a-z]{2}(-[a-z]{2})?$", c):
                raise ValueError(f"Invalid language code: {code}")
            if c not in cleaned:
                cleaned.append(c)
        return cleaned

    @field_validator("legal_business_name", "eu_responsible_person")
    @classmethod
    def _one_line(cls, v: str | None) -> str | None:
        return clean_text(v, "This field")

    @field_validator("support_email")
    @classmethod
    def _email(cls, v: str | None) -> str | None:
        v = clean_text(v, "The support email")
        if v and not _EMAIL_RE.match(v):
            raise ValueError("The support email is not a valid address")
        return v

    @field_validator("custom_return_policy_url", "custom_shipping_policy_url")
    @classmethod
    def _https(cls, v: str | None) -> str | None:
        return clean_https_url(v, "A policy link")


class ResolvedStoreSettingsResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    store_id: str
    store_slug: str
    store_name: str
    store_description: str
    visible_to_buyers: bool
    ai_feeds_enabled: bool
    default_currency: str
    storefront_languages: list[str]
    legal_business_name: str | None
    applicant_domicile_country: str
    us_counsel_required: bool | None
    support_email: str | None
    eu_responsible_person: str | None
    agent_mode: AgentExecutionMode
    daily_llm_budget_usd: float
    stock_reservation_ttl_seconds: int
    native_checkout_enabled: bool
    custom_return_policy_url: str | None
    custom_shipping_policy_url: str | None
    effective_return_policy_url: str | None
    effective_shipping_policy_url: str | None


def compute_us_counsel_required(domicile_country: str) -> bool | None:
    """A reminder (37 CFR 2.11(a)), never a legal finding.

    None = country not set yet (nothing is known, so no statement either way);
    False = the seller said US; True = any other country.
    """
    c = domicile_country.strip().upper()
    if not c:
        return None
    return c != "US"


def resolve_effective_policy_urls(
    *,
    base_portal_url: str,
    store_slug: str,
    visible_to_buyers: bool,
    published_hosted_types: list[PublicPolicyType],
    custom_return_url: str | None,
    custom_shipping_url: str | None,
) -> tuple[str | None, str | None]:
    root = f"{base_portal_url.rstrip('/')}/s/{store_slug}/policies"
    ret_url = custom_return_url or None
    ship_url = custom_shipping_url or None
    if visible_to_buyers and "RETURN_POLICY" in published_hosted_types:
        ret_url = f"{root}/{POLICY_SLUG_MAP['RETURN_POLICY']}/"
    if visible_to_buyers and "SHIPPING_POLICY" in published_hosted_types:
        ship_url = f"{root}/{POLICY_SLUG_MAP['SHIPPING_POLICY']}/"
    return ret_url, ship_url


class PolicyTemplateParams(BaseModel):
    model_config = ConfigDict(extra="forbid")

    policy_type: PublicPolicyType
    merchant_name: str = Field(..., min_length=2, max_length=160)
    support_email: str = Field(default="", max_length=254)
    return_window_days: int = Field(default=30, ge=0, le=365)
    restocking_fee_percent: int = Field(default=0, ge=0, le=50)
    handling_business_days: int = Field(default=2, ge=0, le=30)
    transit_business_days_min: int = Field(default=3, ge=1, le=60)
    transit_business_days_max: int = Field(default=7, ge=1, le=90)
    eu_responsible_person: str | None = Field(default=None, max_length=300)

    @field_validator("merchant_name", "support_email", "eu_responsible_person")
    @classmethod
    def _one_line(cls, v: str | None) -> str | None:
        return clean_text(v, "This field") if v is not None else v

    @model_validator(mode="after")
    def _transit(self) -> PolicyTemplateParams:
        if self.transit_business_days_max < self.transit_business_days_min:
            raise ValueError("The longest transit time cannot be shorter than the shortest")
        return self


def generate_policy_markdown(params: PolicyTemplateParams) -> str:
    """A starting draft. The seller edits it and decides what is true for their business."""
    m = params.merchant_name.strip()
    email = params.support_email.strip() or SUPPORT_GAP

    if params.policy_type == "RETURN_POLICY":
        if params.return_window_days == 0:
            return (
                f"# Return & Refund Policy — {m}\n\n"
                f"All sales from {m} are final unless an item arrives damaged or materially defective. "
                f"Report transit damage within 7 calendar days of delivery to {email} with order details."
            )
        fee_line = (
            "No restocking fee applies to eligible unused returns in original packaging."
            if params.restocking_fee_percent == 0
            else f"A restocking fee of {params.restocking_fee_percent}% may apply to opened non-defective items."
        )
        return (
            f"# Return & Refund Policy — {m}\n\n"
            f"- Return Window: {params.return_window_days} calendar days from confirmed delivery.\n"
            f"- Condition: Items must be unused, unaltered, and in original packaging.\n"
            f"- Restocking Fee: {fee_line}\n"
            f"- Refund Method: Issued to the original payment method within 5 business days after inspection.\n"
            f"- Contact: {email}"
        )

    if params.policy_type == "SHIPPING_POLICY":
        return (
            f"# Shipping & Delivery Policy — {m}\n\n"
            f"- Order Handling Time: {params.handling_business_days} business days after payment confirmation.\n"
            f"- Estimated Transit Time: {params.transit_business_days_min} to "
            f"{params.transit_business_days_max} business days.\n"
            f"- Tracking: Shipment tracking numbers are provided once dispatched.\n"
            f"- Support Contact: {email}"
        )

    if params.policy_type == "GPSR_SAFETY_STATEMENT":
        rp = params.eu_responsible_person or "[[name and address of your EU responsible person]]"
        return (
            f"# EU General Product Safety Regulation (GPSR) Notice — {m}\n\n"
            f"- Manufacturer / Brand Owner: {m}\n"
            f"- EU Responsible Person: {rp}\n"
            f"- Safety & Traceability: [[say how each product can be traced (model, batch or serial "
            f"number) and where its safety instructions are supplied]]\n"
            f"- Safety Contact: {email}"
        )

    if params.policy_type == "PRIVACY_POLICY":
        return (
            f"# Privacy Policy — {m}\n\n"
            f"{m} processes order and fulfillment details solely to complete customer purchases and "
            f"comply with tax and safety laws. "
            f"AI shopping assistant interactions do not store raw payment card credentials. Contact: {email}"
        )

    return (
        f"# Terms of Service — {m}\n\n"
        f"Orders placed through {m} or authorized AI shopping interfaces are subject to stock "
        f"availability and verified server pricing. "
        f"For partner storefront items, checkout is completed directly on the partner merchant's website. "
        f"Contact: {email}"
    )


def has_placeholder(body: str) -> bool:
    return PLACEHOLDER in body


class PrivateDocumentRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    category: PrivateDocCategory
    document_label: str = Field(..., min_length=2, max_length=140)
    issuer_name: str = Field(..., min_length=2, max_length=140)
    file_sha256: str = Field(..., pattern=r"^[a-f0-9]{64}$")
    issued_at: date
    expires_at: date | None = None
    linked_trademark_serial: str | None = Field(default=None, pattern=r"^[0-9]{7,8}$")
    linked_product_id: str | None = Field(default=None, max_length=128)

    @field_validator("document_label", "issuer_name", "linked_product_id")
    @classmethod
    def _one_line(cls, v: str | None) -> str | None:
        return clean_text(v, "This field") if v is not None else v

    @model_validator(mode="after")
    def _dates(self) -> PrivateDocumentRegisterRequest:
        if self.expires_at is not None and self.expires_at < self.issued_at:
            raise ValueError("The expiry date cannot be before the issue date")
        return self


class VerifyHashRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    candidate_sha256: str = Field(..., pattern=r"^[A-Fa-f0-9]{64}$")


def evaluate_document_freshness(
    *,
    category: PrivateDocCategory,
    issued_at: date,
    expires_at: date | None,
    today: date,
) -> tuple[DocFreshnessStatus, int]:
    age_days = max(0, (today - issued_at).days)

    if expires_at is not None:
        if today > expires_at:
            return "EXPIRED", age_days
        if expires_at <= today + timedelta(days=30):
            return "EXPIRING_SOON", age_days

    if category == "SUPPLIER_INVOICE" and age_days > 180:
        return "STALE_180D", age_days

    return "VALID", age_days


def verify_document_sha256_match(stored_sha256: str, candidate_sha256: str) -> bool:
    a = stored_sha256.strip().lower()
    b = candidate_sha256.strip().lower()
    if len(a) != 64 or len(b) != 64 or not (a.isascii() and b.isascii()):
        return False
    return hmac.compare_digest(a.encode("ascii"), b.encode("ascii"))
