"""The Trademark & IP screen stays a draft-and-estimate tool (SP-03, SP-06).

The owner's 2026-12-05 v2 mock-up asked for a verdict banner, a "UCP Verified"
toggle and a report the platform would file. What shipped instead: the seller's
own mail app drafts the USPTO report, and the Brand Registry panel compares two
strings the seller typed, citing the rules it compares against.
"""
from __future__ import annotations

from pathlib import Path

PORTAL = Path(__file__).resolve().parents[3] / "portal" / "src" / "app" / "store" / "manage" / "_components"
TAB = (PORTAL / "TrademarkTab.tsx").read_text(encoding="utf-8")
PANELS = (PORTAL / "TrademarkPanels.tsx").read_text(encoding="utf-8")
BOTH = TAB + PANELS


def test_the_scam_report_is_a_draft_the_seller_sends():
    assert "mailto:${USPTO_SCAM_MAILBOX}" in TAB
    assert "const USPTO_SCAM_MAILBOX = 'TMScams@uspto.gov'" in TAB
    assert "We send nothing" in TAB
    assert "encodeURIComponent(subject)" in TAB and "encodeURIComponent(lines.join" in TAB


def test_the_brand_registry_panel_cites_its_sources():
    for url in ("https://sell.amazon.com/brand-registry", "TMEP-900d1e636.html", "TMEP-900d1e489.html"):
        assert url in PANELS
    assert "It is not Amazon's decision" in PANELS


def test_no_verdict_or_feed_badge_on_the_screen():
    for banned in ("SCAM_BLOCKED", "OFFICIAL_USPTO", "UCP Verified", "brand_tsdr_verified",
                   "Fraud Score", "guarantee", "Verified in TSDR"):
        assert banned not in BOTH, banned
