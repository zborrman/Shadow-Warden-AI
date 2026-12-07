"""Trademark search helpers (Task 07): a USPTO query builder and a TSDR candidate check.

The USPTO offers no keyword-search API: ``tmsearch.uspto.gov`` is a browser tool and its
rules forbid automated use. So nothing here calls it. The builder writes query strings the
seller pastes into tmsearch themselves; the checker then looks up the serial numbers the
seller found, through the existing TSDR client (``tsdr.lookup``: cache, negative cache and
the per-store quota all apply).

Everything here is a technical signal, not legal advice (SP-06): a federal search does not
cover common-law or state marks, and no result says a name is clear or safe to register.
Nothing is stored and no seller text is logged.
"""
from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field, field_validator

TMSEARCH_URL = "https://tmsearch.uspto.gov/"
MAX_CANDIDATES = 10
_SERIAL = re.compile(r"^\d{8}$")
_DESIGN_CODE = re.compile(r"^(\d{2})\.?(\d{2})\.?(\d{2})$")
_WORD = re.compile(r"[a-z0-9]+")
_QUOTES = str.maketrans({"“": '"', "”": '"', "‘": "'", "’": "'"})
_DEAD_TEXT = re.compile(r"abandon|cancel|expire|invalid|dead", re.I)

# (from, to): each applied to the whole word, one rule at a time, so a variant is one
# spelling change away from the name and the list stays short and reviewable.
_PHONETIC = (("ph", "f"), ("f", "ph"), ("c", "k"), ("k", "c"), ("q", "k"), ("i", "y"),
             ("y", "i"), ("s", "z"), ("z", "s"), ("x", "ks"), ("ks", "x"), ("ee", "i"),
             ("oo", "u"))
MAX_VARIANTS = 8


class QueryBuildError(ValueError):
    """The input cannot be turned into a valid tmsearch query (a 422)."""


def _words(text: str, *, limit: int, each: int = 40) -> list[str]:
    """Lowercase alphanumeric words only: nothing a user types can add syntax."""
    return [w[:each] for w in _WORD.findall(text.translate(_QUOTES).lower())][:limit]


def _class_code(value: str | int) -> str:
    digits = re.sub(r"\D", "", str(value))
    if not digits or not 1 <= int(digits) <= 45:
        raise QueryBuildError(f"class {value!r} is not between 1 and 45")
    return f"{int(digits):03d}"


def _design_code(value: str) -> str:
    m = _DESIGN_CODE.match(value.strip())
    if not m:
        raise QueryBuildError(f"design code {value!r} is not six digits (for example 26.17.13)")
    return "".join(m.groups())


def _root(word: str) -> str:
    """A crude singular/stem so the wildcard pass also finds plurals."""
    return word[:-1] if len(word) > 4 and word.endswith("s") else word


def _variants(word: str) -> list[str]:
    out: list[str] = []
    for src, dst in _PHONETIC:
        if src in word:
            v = word.replace(src, dst)
            if v != word and v not in out:
                out.append(v)
    return out[:MAX_VARIANTS]


class QueryRequest(BaseModel):
    brand_name: str = Field(min_length=1, max_length=120)
    nice_classes: list[int] = Field(default_factory=list, max_length=45)
    coordinated_classes: list[int] = Field(default_factory=list, max_length=45)
    goods_keywords: list[str] = Field(default_factory=list, max_length=10)
    design_codes: list[str] = Field(default_factory=list, max_length=10)
    live_only: bool = True
    owner_filter: str | None = Field(default=None, max_length=120)


def build_clearance_queries(req: QueryRequest) -> dict:
    """Up to four tmsearch Expert Mode strings plus warnings.

    Tags are UPPERCASE, terms lowercase, quotes straight, booleans UPPERCASE, and a
    wildcard never sits inside quotes. Raises ``QueryBuildError`` on a bad class or code.
    """
    warnings: list[str] = []
    if re.search(r"[“”‘’]", req.brand_name):
        warnings.append("Curly quotes were replaced with straight quotes.")
    if re.search(r"[*?]", req.brand_name):
        warnings.append("Wildcards typed into the name were removed; the builder adds its own.")
    words = _words(req.brand_name, limit=6)
    if not words:
        raise QueryBuildError("the brand name has no letters or digits")
    ic = [_class_code(c) for c in req.nice_classes]
    cc = [_class_code(c) for c in req.coordinated_classes]
    dc = [_design_code(c) for c in req.design_codes]
    goods = [w for k in req.goods_keywords for w in _words(k, limit=3)][:10]
    live = " AND LD:true" if req.live_only else ""
    owner = _words(req.owner_filter or "", limit=6)
    owner_q = f' AND OW:"{" ".join(owner)}"' if owner else ""

    class_parts = []
    if ic:
        class_parts.append(f"IC:({' '.join(ic)})")
    if cc:
        class_parts.append(f"CC:({' '.join(cc)})")
    class_q = f" AND ({' OR '.join(class_parts)})" if class_parts else ""

    phrase = f'CM:"{" ".join(words)}"' if len(words) > 1 else f"CM:{words[0]}"
    passes = [{"id": "exact", "label": "Exact mark",
               "query": f"{phrase}{live}{owner_q}"}]

    roots = [_root(w) for w in words]
    stems = " AND ".join(f"CM:*{r}*" for r in roots)
    passes.append({"id": "expanded_class", "label": "Contains the name, in your classes",
                   "query": f"{stems}{live}{class_q}{owner_q}"})

    joined = "".join(words)
    forms = [joined, *_variants(joined)]
    if len(forms) > 1:
        group = " OR ".join(f"*{_root(f)}*" for f in forms)
        passes.append({"id": "phonetic_variants", "label": "Spelling and sound variants",
                       "query": f"CM:({group}){live}{class_q}{owner_q}"})
    else:
        warnings.append("No spelling variants apply to this name, so that pass was skipped.")

    extra = []
    if goods:
        extra.append(f"GS:({' '.join(goods)})")
    if dc:
        extra.append(f"DC:({' '.join(dc)})")
    if extra:
        passes.append({"id": "goods_and_design", "label": "Same goods or logo",
                       "query": f"CM:*{roots[0]}* AND {' AND '.join(extra)}{live}{owner_q}"})
    else:
        warnings.append("Add goods keywords or a design code to get the goods-and-design pass.")

    return {"queries": passes, "warnings": warnings, "launcher_url": TMSEARCH_URL,
            "note": ("Technical pre-search helper only. The federal USPTO register does not "
                     "cover common-law or state marks, and no query result says a name is "
                     "clear. Paste a query into tmsearch.uspto.gov (Expert Mode) and check "
                     "its syntax help if a search is rejected.")}


class CandidateRequest(BaseModel):
    candidate_brand: str = Field(min_length=1, max_length=120)
    candidate_classes: list[int] = Field(default_factory=list, max_length=45)
    identifiers: list[str] = Field(min_length=1, max_length=MAX_CANDIDATES)

    @field_validator("candidate_classes")
    @classmethod
    def _classes(cls, v: list[int]) -> list[int]:
        if any(not 1 <= c <= 45 for c in v):
            raise ValueError("classes must be between 1 and 45")
        return sorted(set(v))

    @field_validator("identifiers")
    @classmethod
    def _serials(cls, v: list[str]) -> list[str]:
        out: list[str] = []
        for raw in v:
            digits = re.sub(r"\D", "", raw)
            if not _SERIAL.match(digits):
                raise ValueError("each identifier must be an 8-digit serial number")
            if digits not in out:
                out.append(digits)
        return out


def _norm_name(text: str) -> str:
    return "".join(_WORD.findall(text.translate(_QUOTES).lower()))


def is_live_hint(record: dict) -> bool:
    """A reading of the status text, not a legal status: abandoned, cancelled, expired = dead."""
    text = str(record.get("status_text", ""))
    code = str(record.get("status_code", ""))
    return not (_DEAD_TEXT.search(text) or code.startswith("6"))


def overlap(candidate: str, classes: list[int], record: dict) -> dict:
    """Technical overlap signals between the seller's name and one TSDR record."""
    mine, theirs = _norm_name(candidate), _norm_name(str(record.get("mark", "")))
    exact = bool(mine) and mine == theirs
    sub = bool(mine and theirs) and not exact and (mine in theirs or theirs in mine)
    rec_classes = [int(c) for c in record.get("classes", []) if str(c).isdigit()]
    known = bool(rec_classes)
    shared = sorted(set(rec_classes) & set(classes))
    live = is_live_hint(record)
    if not live:
        level: Literal["HIGH", "MEDIUM", "LOW", "DEAD_MARK"] = "DEAD_MARK"
    elif exact or (sub and shared):
        level = "HIGH"
    elif sub or shared:
        level = "MEDIUM"
    else:
        level = "LOW"
    return {"is_live": live, "exact_name_match": exact, "substring_overlap": sub,
            "classes_known": known, "class_overlap": shared, "overlap_level": level}


def tsdr_link(serial: str) -> str:
    return f"https://tsdr.uspto.gov/#caseNumber={serial}&caseType=SERIAL_NO&searchType=statusSearch"
