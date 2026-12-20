"""The product-card surface (sales sheet, quick view, product page, AI Card Studio) stays honest."""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PUBLIC = [
    ROOT / "portal/src/app/s/[store]/_components/Catalog.tsx",
    ROOT / "portal/src/app/s/[store]/_components/QuickView.tsx",
    ROOT / "portal/src/app/s/[store]/_components/AskAgent.tsx",
    ROOT / "portal/src/app/s/[store]/_components/ProductView.tsx",
    ROOT / "portal/src/lib/storefront/card.ts",
]
STUDIO = ROOT / "portal/src/app/store/manage/_components/CardStudio.tsx"


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_no_fake_social_proof_on_the_public_card() -> None:
    banned = re.compile(r"best\s*seller|top\s*rated|\bstars?\b|\bratings?\b|\breviews?\b|sold this month|units sold", re.I)
    for path in PUBLIC:
        hits = banned.findall(_text(path))
        assert not hits, f"{path.name}: social proof wording {hits}"


def test_seller_text_is_never_injected_as_html() -> None:
    for path in [*PUBLIC, STUDIO]:
        src = _text(path)
        assert "dangerouslySetInnerHTML" not in src and "innerHTML" not in src, path.name


def test_studio_never_takes_money_or_codes_from_the_draft() -> None:
    src = _text(STUDIO)
    # The price comes from the seller's own input, an existing product keeps its own codes,
    # and the draft result is never read for a price, cost, customs code or GTIN.
    assert "price_minor: product ? product.price_minor : (priceMinor ?? 0)" in src
    assert "gtin: product ? product.gtin : gtin.error ? '' : gtin.value" in src
    for key in ("hs_code", "cogs", "cogs_minor"):
        assert key not in src


def test_studio_marks_seller_answers_as_confirmed_not_verified() -> None:
    src = _text(ROOT / "portal/src/lib/cardMerge.ts")
    assert "evidence_status: 'MERCHANT_CONFIRMED', source_excerpt: null" in src


def test_agent_chips_call_the_store_agent_not_a_model() -> None:
    src = _text(ROOT / "portal/src/app/s/[store]/_components/AskAgent.tsx")
    assert "/agent/chat" in src
    assert "anthropic" not in src.lower() and "streamText" not in src


def test_options_are_never_offered_as_something_to_buy() -> None:
    # CLAUDE.md, Task 19A: checkout, order requests and stock work on the parent product, so the
    # storefront neither lets a shopper pick an option nor shows an option's own price or stock.
    quick = _text(ROOT / "portal/src/app/s/[store]/_components/QuickView.tsx")
    body = quick[quick.index("export function VariantList"):quick.index("export function Highlights")]
    for banned in ("price_minor", "stock_status", "onClick", "aria-pressed", "money("):
        assert banned not in body, banned
    for path in PUBLIC:
        src = _text(path)
        assert "VariantPicker" not in src and "fromPrice" not in src, path.name
        assert "ordered through this product" not in src, path.name
