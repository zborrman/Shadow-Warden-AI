"""
warden/m2m_store/category_card_templates.py
───────────────────────────────────────────
Category-aware product cards: eight archetypes, each saying which facts a buyer (and an AI
agent) needs for that kind of product, and the rules that keep a card grounded.

Pure module: no database, no model call. The draft maker is ``card_studio``.

Rules this module enforces (they are the contract of the AI card studio):

* A field the AI filled in carries an evidence status. ``SOURCE_VERIFIED`` needs a short
  excerpt that really occurs in the text the seller supplied; otherwise the value is dropped.
* A highlight with a number or a certification word in it is public only while every number
  in it also appears in the seller's own facts. Everything else is quarantined, never shown.
* HS code, GTIN, price and COGS are never taken from a draft: only the seller commits them.
* Nothing here counts reviews, orders or ratings; a badge is a fact the catalog can show.
"""
from __future__ import annotations

import re
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

CategoryArchetype = Literal[
    "AUTOMOTIVE_FITMENT",
    "ELECTRONICS_HARDWARE",
    "INDUSTRIAL_CHEMICALS_PAINT",
    "BEAUTY_COSMETICS_FRAGRANCE",
    "APPAREL_FOOTWEAR",
    "HOME_AUDIO_FURNITURE",
    "FOOD_SUPPLEMENTS",
    "GENERAL_MERCHANDISE",
]
FieldWidgetType = Literal[
    "TEXT", "NUMBER_UNIT", "ENUM", "BOOLEAN", "MULTI_ENUM", "FITMENT_MATRIX", "SPEC_TABLE", "DATE_EXPIRY",
]
EvidenceStatus = Literal["SOURCE_VERIFIED", "MERCHANT_CONFIRMED", "MISSING_NEEDS_FACT"]

DEFAULT_ARCHETYPE: CategoryArchetype = "GENERAL_MERCHANDISE"
MAX_HIGHLIGHTS = 5
MAX_EXCERPT = 200


class CategoryFieldSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key: str
    label: str
    widget: FieldWidgetType
    required_for_ai_ready: bool = False
    show_on_sales_sheet: bool = False
    show_in_pdp_highlights: bool = False
    allowed_values: list[str] | None = None
    unit_hint: str | None = None


class CategoryCardTemplate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    archetype: CategoryArchetype
    display_name: str
    variation_axes: list[str]
    compatibility_banner: str | None = None
    requires_safety_or_compliance_block: bool = False
    default_dg_hazmat_warning: str | None = None
    default_fefo_required: bool = False
    sales_sheet_badges: list[str] = Field(default_factory=list)
    sales_agent_quick_prompts: list[str] = Field(default_factory=list)
    fields: list[CategoryFieldSpec]


class ExtractedFieldValue(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key: str = Field(max_length=64)
    value: Any | None = None
    evidence_status: EvidenceStatus
    source_excerpt: str | None = Field(default=None, max_length=MAX_EXCERPT)


class AiProductDraft(BaseModel):
    model_config = ConfigDict(extra="forbid")
    archetype: CategoryArchetype
    english_title: str = Field(min_length=5, max_length=150)
    english_subtitle: str | None = Field(default=None, max_length=160)
    highlights: list[str] = Field(default_factory=list, max_length=MAX_HIGHLIGHTS)
    fields: list[ExtractedFieldValue] = Field(max_length=40)
    rejected_unverified_claims: list[str] = Field(default_factory=list, max_length=40)


def _f(key: str, label: str, widget: FieldWidgetType, *, req: bool = False, sheet: bool = False,
       hl: bool = False, values: list[str] | None = None, unit: str | None = None) -> CategoryFieldSpec:
    return CategoryFieldSpec(key=key, label=label, widget=widget, required_for_ai_ready=req,
                             show_on_sales_sheet=sheet, show_in_pdp_highlights=hl,
                             allowed_values=values, unit_hint=unit)


_CONNECT = ["Wi-Fi", "Bluetooth", "USB-C", "Ethernet", "HDMI", "Aux", "None"]

TEMPLATES: dict[str, CategoryCardTemplate] = {t.archetype: t for t in (
    CategoryCardTemplate(
        archetype="AUTOMOTIVE_FITMENT", display_name="Automotive parts", variation_axes=["fitment", "finish"],
        compatibility_banner="Check that this part fits your vehicle before you order.",
        sales_sheet_badges=["Fitment listed", "Verified specs"],
        sales_agent_quick_prompts=["Does this fit my vehicle?", "What is the part number?",
                                   "Is it original or aftermarket?"],
        fields=[
            _f("brand", "Brand", "TEXT", req=True, sheet=True),
            _f("part_number", "Part number", "TEXT", req=True, sheet=True, hl=True),
            _f("fitment", "Fits these vehicles", "FITMENT_MATRIX", req=True, sheet=True, hl=True),
            _f("position", "Position", "ENUM", sheet=True, values=["Front", "Rear", "Left", "Right", "Universal"]),
            _f("material", "Material", "TEXT", hl=True),
            _f("oem_reference", "Original-equipment reference", "TEXT"),
        ]),
    CategoryCardTemplate(
        archetype="ELECTRONICS_HARDWARE", display_name="Electronics and hardware",
        variation_axes=["storage", "color", "plug"],
        default_dg_hazmat_warning="Contains lithium cells: dangerous-goods rules apply to shipping.",
        sales_sheet_badges=["Verified specs"],
        sales_agent_quick_prompts=["Which ports does it have?", "What is in the box?", "Is it compatible with my device?"],
        fields=[
            _f("brand", "Brand", "TEXT", req=True, sheet=True),
            _f("model", "Model", "TEXT", req=True, sheet=True),
            _f("connectivity", "Connectivity", "MULTI_ENUM", sheet=True, hl=True, values=_CONNECT),
            _f("power_input", "Power input", "TEXT", hl=True),
            _f("battery_capacity", "Battery capacity", "NUMBER_UNIT", unit="Wh"),
            _f("in_the_box", "In the box", "TEXT", req=True),
        ]),
    CategoryCardTemplate(
        archetype="INDUSTRIAL_CHEMICALS_PAINT", display_name="Paint, chemicals and coatings",
        variation_axes=["volume", "color"], requires_safety_or_compliance_block=True,
        default_dg_hazmat_warning="May be a flammable liquid or aerosol: check the safety data sheet before shipping.",
        default_fefo_required=True, sales_sheet_badges=["Safety sheet on file"],
        sales_agent_quick_prompts=["What is the coverage?", "Is there a safety data sheet?", "What surfaces is it for?"],
        fields=[
            _f("brand", "Brand", "TEXT", req=True, sheet=True),
            _f("volume", "Volume", "NUMBER_UNIT", req=True, sheet=True, unit="L"),
            _f("finish", "Finish", "ENUM", sheet=True, values=["Matt", "Satin", "Gloss", "Clear"]),
            _f("coverage", "Coverage", "NUMBER_UNIT", hl=True, unit="m² per L"),
            _f("sds_available", "Safety data sheet available", "BOOLEAN", req=True),
            _f("shelf_life", "Best before", "DATE_EXPIRY"),
        ]),
    CategoryCardTemplate(
        archetype="BEAUTY_COSMETICS_FRAGRANCE", display_name="Beauty, cosmetics and fragrance",
        variation_axes=["shade", "size"],
        default_dg_hazmat_warning="Perfume and aerosols may need dangerous-goods handling.",
        default_fefo_required=True, requires_safety_or_compliance_block=True,
        sales_sheet_badges=["Ingredients listed"],
        sales_agent_quick_prompts=["What are the ingredients?", "Which skin type is it for?", "How big is it?"],
        fields=[
            _f("brand", "Brand", "TEXT", req=True, sheet=True),
            _f("volume", "Volume", "NUMBER_UNIT", req=True, sheet=True, unit="ml"),
            _f("ingredients", "Ingredients (INCI)", "TEXT", req=True),
            _f("skin_type", "Skin type", "MULTI_ENUM", sheet=True, hl=True,
               values=["All", "Dry", "Oily", "Combination", "Sensitive"]),
            _f("fragrance_family", "Fragrance family", "ENUM", sheet=True,
               values=["Citrus", "Floral", "Woody", "Oriental", "Fresh", "None"]),
            _f("period_after_opening", "Period after opening", "TEXT"),
        ]),
    CategoryCardTemplate(
        archetype="APPAREL_FOOTWEAR", display_name="Apparel and footwear", variation_axes=["size", "color"],
        sales_sheet_badges=["Size chart"],
        sales_agent_quick_prompts=["What sizes are in stock?", "How does it fit?", "What is it made of?"],
        fields=[
            _f("brand", "Brand", "TEXT", req=True, sheet=True),
            _f("material", "Material", "TEXT", req=True, sheet=True, hl=True),
            _f("size_system", "Size system", "ENUM", req=True, values=["US", "EU", "UK", "Other"]),
            _f("fit", "Fit", "ENUM", sheet=True, values=["Slim", "Regular", "Relaxed", "Oversized"]),
            _f("care", "Care", "TEXT", hl=True),
        ]),
    CategoryCardTemplate(
        archetype="HOME_AUDIO_FURNITURE", display_name="Home, audio and furniture",
        variation_axes=["color", "finish", "size"],
        sales_sheet_badges=["Dimensions listed"],
        sales_agent_quick_prompts=["What are the dimensions?", "Does it need assembling?", "What is it made of?"],
        fields=[
            _f("brand", "Brand", "TEXT", req=True, sheet=True),
            _f("dimensions", "Dimensions (W × D × H)", "TEXT", req=True, sheet=True, unit="cm"),
            _f("material", "Material", "TEXT", sheet=True, hl=True),
            _f("weight", "Weight", "NUMBER_UNIT", unit="kg"),
            _f("assembly_required", "Assembly required", "BOOLEAN", req=True, hl=True),
            _f("connectivity", "Connectivity", "MULTI_ENUM", values=_CONNECT),
        ]),
    CategoryCardTemplate(
        archetype="FOOD_SUPPLEMENTS", display_name="Food and supplements",
        variation_axes=["flavor", "pack_size"], requires_safety_or_compliance_block=True,
        default_fefo_required=True, sales_sheet_badges=["Ingredients listed", "Allergens listed"],
        sales_agent_quick_prompts=["What are the ingredients?", "Does it contain allergens?", "What is the best-before date?"],
        fields=[
            _f("brand", "Brand", "TEXT", req=True, sheet=True),
            _f("net_content", "Net content", "NUMBER_UNIT", req=True, sheet=True, unit="g"),
            _f("ingredients", "Ingredients", "TEXT", req=True),
            _f("allergens", "Allergens", "MULTI_ENUM", req=True, sheet=True, hl=True,
               values=["None", "Milk", "Eggs", "Fish", "Shellfish", "Tree nuts", "Peanuts", "Wheat", "Soy", "Sesame"]),
            _f("nutrition_facts", "Nutrition facts", "SPEC_TABLE"),
            _f("best_before", "Best before", "DATE_EXPIRY", req=True),
            _f("storage", "Storage", "TEXT"),
        ]),
    CategoryCardTemplate(
        archetype="GENERAL_MERCHANDISE", display_name="General merchandise", variation_axes=["size", "color"],
        sales_sheet_badges=["Verified specs"],
        sales_agent_quick_prompts=["What is it made of?", "What are the dimensions?", "What is in the box?"],
        fields=[
            _f("brand", "Brand", "TEXT", req=True, sheet=True),
            _f("material", "Material", "TEXT", sheet=True, hl=True),
            _f("dimensions", "Dimensions", "TEXT", sheet=True),
            _f("in_the_box", "In the box", "TEXT", req=True, hl=True),
            _f("use_cases", "Intended use", "TEXT", hl=True),
        ]),
)}
ARCHETYPES = tuple(TEMPLATES)

# Words that say which archetype a text is about. A hint for the studio, never a verdict:
# the seller (or the category) decides.
_KEYWORDS: dict[str, tuple[str, ...]] = {
    "AUTOMOTIVE_FITMENT": ("brake", "fits ", "fitment", "oem", "spark plug", "wiper", "vehicle", "car part"),
    "ELECTRONICS_HARDWARE": ("usb", "bluetooth", "wi-fi", "battery", "charger", "hdmi", "led driver", "router"),
    "INDUSTRIAL_CHEMICALS_PAINT": ("paint", "primer", "solvent", "lacquer", "adhesive", "coating", "varnish"),
    "BEAUTY_COSMETICS_FRAGRANCE": ("perfume", "serum", "cream", "lipstick", "eau de", "fragrance", "shampoo"),
    "APPAREL_FOOTWEAR": ("shirt", "jacket", "sneaker", "dress", "jeans", "shoe", "hoodie", "boots"),
    "HOME_AUDIO_FURNITURE": ("speaker", "sofa", "chair", "table", "shelf", "soundbar", "lamp", "desk"),
    "FOOD_SUPPLEMENTS": ("vitamin", "protein", "supplement", "snack", "tea", "coffee", "capsule", "gummies"),
}


def detect_archetype(text: str) -> CategoryArchetype:
    low = (text or "").casefold()
    best, score = DEFAULT_ARCHETYPE, 0
    for name, words in _KEYWORDS.items():
        hits = sum(1 for w in words if w in low)
        if hits > score:
            best, score = get_template(name).archetype, hits
    return best


def get_template(archetype: str | None) -> CategoryCardTemplate:
    return TEMPLATES.get(archetype or "", TEMPLATES[DEFAULT_ARCHETYPE])


def resolve_archetype(categories: list[dict[str, Any]], category_id: str) -> dict[str, Any]:
    """The nearest archetype on the category or one of its ancestors; GENERAL_MERCHANDISE if none.

    ``categories`` is ``categories.rows(store_id)``. A chain that loops (the tree check forbids
    it, but a stored row is not trusted) ends at the default.
    """
    by_id = {c["id"]: c for c in categories}
    seen: set[str] = set()
    cur = by_id.get(category_id)
    while cur is not None and cur["id"] not in seen:
        seen.add(cur["id"])
        mine = cur.get("card_archetype") or ""
        if mine in TEMPLATES:
            return {"archetype": mine, "source": "category" if cur["id"] == category_id else "ancestor",
                    "inherited_from": cur["id"]}
        cur = by_id.get(cur.get("parent_id") or "")
    return {"archetype": DEFAULT_ARCHETYPE, "source": "default", "inherited_from": None}


# ── Grounding ────────────────────────────────────────────────────────────────

# Words that claim a standard, an award or a superlative. Each one a highlight uses must also
# appear in the seller's own facts; every number in a highlight must too (a unit is not required).
_CERT = re.compile(
    r"military|medical[- ]grade|clinically|certified|approved|guarantee[sd]?|warranty|award|patented|"
    r"\b(?:iso|fda|ce|ul|rohs|reach|ip)\s?-?\d*\b|#\s?1\b|best[- ]selling|number one|world'?s",
    re.I)
_NUMBER = re.compile(r"\d[\d.,]*")
_NUMBER_UNIT = re.compile(r"\d[\d.,]*\s?(?:%|[A-Za-z]{1,4}\b)?")
# Only the seller commits these; a draft that names one has it dropped.
FORBIDDEN_KEYS = frozenset({"hs_code", "gtin", "price", "price_minor", "cogs", "cogs_minor", "compare_at_price",
                            "compare_at_minor", "ean", "upc", "barcode"})


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip().casefold()


def _numbers(text: str) -> set[str]:
    return {n.strip(".,").replace(",", "") for n in _NUMBER.findall(str(text or ""))}


def claim_needs_backing(text: str) -> bool:
    return bool(_NUMBER.search(text or "") or _CERT.search(text or ""))


def _cert_words(text: str) -> set[str]:
    return {re.sub(r"[\s-]+", "", m.group(0)).casefold() for m in _CERT.finditer(text or "")}


def highlight_is_backed(highlight: str, facts_text: str) -> bool:
    """A claim is backed when every number and every certification word in it is in the facts."""
    return _numbers(highlight) <= _numbers(facts_text) and _cert_words(highlight) <= _cert_words(facts_text)


def _words(text: str) -> set[str]:
    return set(re.findall(r"[^\W_]{3,}", str(text or "").casefold()))


def _value_text(value: Any) -> str:
    if isinstance(value, (list, tuple)):
        return " ".join(map(str, value))
    return "" if isinstance(value, bool) else str(value)


def _value_supported(value: Any, excerpt: str) -> bool:
    """The excerpt must say what the value says: its numbers and its words are in it."""
    text = _value_text(value)
    if isinstance(value, bool) or not text.strip():
        return bool(excerpt)  # a yes/no has nothing to compare; the excerpt itself is the evidence
    return _numbers(text) <= _numbers(excerpt) and _words(text) <= _words(excerpt)


def screen_draft(draft: AiProductDraft, source_text: str) -> AiProductDraft:
    """Enforce the grounding rules on whatever the extractor returned."""
    template = get_template(draft.archetype)
    known = {f.key for f in template.fields}
    source = _norm(source_text)
    rejected = list(draft.rejected_unverified_claims)
    kept: dict[str, ExtractedFieldValue] = {}
    for item in draft.fields:
        if item.key in FORBIDDEN_KEYS or item.key not in known or item.key in kept:
            continue
        empty = item.value in (None, "", [], {})
        if empty or item.evidence_status == "MISSING_NEEDS_FACT":
            kept[item.key] = ExtractedFieldValue(key=item.key, evidence_status="MISSING_NEEDS_FACT")
            continue
        excerpt = (item.source_excerpt or "").strip()
        # The model chooses the status, so it proves nothing: a value counts only when an excerpt
        # that really occurs in the pasted text says it. Seller confirmation happens when the
        # seller saves, never in a draft.
        if not excerpt or _norm(excerpt) not in source or not _value_supported(item.value, excerpt):
            if claim_needs_backing(_value_text(item.value)):
                rejected.append(_value_text(item.value)[:200])
            kept[item.key] = ExtractedFieldValue(key=item.key, evidence_status="MISSING_NEEDS_FACT")
            continue
        kept[item.key] = ExtractedFieldValue(
            key=item.key, value=item.value, evidence_status="SOURCE_VERIFIED", source_excerpt=excerpt[:MAX_EXCERPT])
    fields = [kept.get(f.key) or ExtractedFieldValue(key=f.key, evidence_status="MISSING_NEEDS_FACT")
              for f in template.fields]
    facts = source_text  # a claim is backed only by what the seller wrote
    highlights: list[str] = []
    for h in draft.highlights:
        text = str(h).strip()
        if not text:
            continue
        if highlight_is_backed(text, facts) and len(highlights) < MAX_HIGHLIGHTS:
            highlights.append(text[:140])
        else:
            rejected.append(text[:200])
    title = draft.english_title
    if claim_needs_backing(title) and not highlight_is_backed(title, facts):
        rejected.append(title[:200])
        known_numbers, known_words = _numbers(facts), _cert_words(facts)
        title = _CERT.sub(lambda m: m.group(0) if _cert_words(m.group(0)) <= known_words else "", title)
        title = _NUMBER_UNIT.sub(lambda m: m.group(0) if _numbers(m.group(0)) <= known_numbers else "", title)
        title = re.sub(r"\s+", " ", title).strip(" -–,")
        if len(title) < 5:
            title = "Untitled product"
    subtitle = draft.english_subtitle
    if subtitle and not highlight_is_backed(subtitle, facts):
        rejected.append(subtitle[:200])
        subtitle = None
    return AiProductDraft(
        archetype=draft.archetype, english_title=title, english_subtitle=subtitle, highlights=highlights,
        fields=fields, rejected_unverified_claims=list(dict.fromkeys(rejected))[:40])


def _question(spec: CategoryFieldSpec) -> str:
    if spec.allowed_values:
        return f"{spec.label}? Choose: {', '.join(spec.allowed_values)}."
    unit = f" (in {spec.unit_hint})" if spec.unit_hint else ""
    return f"What is the {spec.label.lower()}{unit}?"


def evaluate_draft_readiness(draft: AiProductDraft | dict[str, Any]) -> dict[str, Any]:
    """How much of the template's required facts the seller has supplied or confirmed."""
    d = draft if isinstance(draft, AiProductDraft) else AiProductDraft.model_validate(draft)
    template = get_template(d.archetype)
    by_key = {f.key: f for f in d.fields}
    required = [s for s in template.fields if s.required_for_ai_ready]
    missing: list[dict[str, Any]] = []
    confirmed = 0
    for spec in required:
        f = by_key.get(spec.key)
        if f is not None and f.evidence_status != "MISSING_NEEDS_FACT" and f.value not in (None, "", [], {}):
            confirmed += 1
        else:
            missing.append({"key": spec.key, "label": spec.label, "widget": spec.widget,
                            "allowed_values": spec.allowed_values, "question": _question(spec)})
    total = len(required)
    return {"required_total": total, "required_confirmed": confirmed,
            "template_completeness_pct": 100 if total == 0 else round(100 * confirmed / total),
            "missing_questions": missing,
            "unverified_claims_quarantined": len(d.rejected_unverified_claims)}


def three_pl_warnings(archetype: str) -> list[dict[str, str]]:
    """Reminders for the warehouse fields the seller sets on the product itself."""
    t = get_template(archetype)
    out: list[dict[str, str]] = []
    if t.default_dg_hazmat_warning:
        out.append({"field": "dg_hazmat_class", "message": t.default_dg_hazmat_warning})
    if t.default_fefo_required:
        out.append({"field": "requires_lot_expiry_fefo",
                    "message": "Items like this usually carry a lot number and an expiry date; "
                               "set first-expired-first-out if your warehouse tracks them."})
    out.append({"field": "hs_code", "message": "Customs code: enter it yourself; a draft never fills it in."})
    return out


_OK = ("SOURCE_VERIFIED", "MERCHANT_CONFIRMED")


def verified_highlights(highlights: list[str], specs: dict[str, Any], evidence: dict[str, Any]) -> list[str]:
    """What a buyer sees: stored highlights whose numbers and claim words the seller's verified facts carry."""
    parts: list[str] = []
    for key, value in specs.items():
        entry = evidence.get(key) or {}
        if entry.get("evidence_status") in _OK:
            parts += [_value_text(value), str(entry.get("source_excerpt") or "")]
    facts = " ".join(parts)
    return [h for h in highlights if highlight_is_backed(h, facts)][:MAX_HIGHLIGHTS]


def sales_sheet_chips(archetype: str, specs: dict[str, Any], evidence: dict[str, Any]) -> list[str]:
    """Two or three short facts for a grid tile; only fields the seller supplied or confirmed."""
    out: list[str] = []
    for spec in get_template(archetype).fields:
        v = specs.get(spec.key)
        ok = (evidence.get(spec.key) or {}).get("evidence_status") in ("SOURCE_VERIFIED", "MERCHANT_CONFIRMED")
        if not spec.show_on_sales_sheet or v in (None, "", [], {}) or not ok:
            continue
        text = ", ".join(map(str, v)) if isinstance(v, list) else str(v)
        out.append(f"{spec.label}: {text}"[:48])
        if len(out) == 3:
            break
    return out
