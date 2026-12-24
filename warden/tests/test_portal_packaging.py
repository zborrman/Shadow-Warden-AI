"""Packaging & Pallets stays a browser-only estimate with sourced, dated limits.

The arithmetic itself is tested by portal/e2e/packaging.test.mjs in the portal-build job.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCREEN = ROOT / "portal/src/app/packaging"
LIB = (ROOT / "portal/src/lib/packaging.ts").read_text(encoding="utf-8")
PDF = (ROOT / "portal/src/lib/packagingPdf.ts").read_text(encoding="utf-8")
UI = "\n".join(p.read_text(encoding="utf-8") for p in sorted(SCREEN.rglob("*.tsx")))
SIDEBAR = (ROOT / "portal/src/components/layout/Sidebar.tsx").read_text(encoding="utf-8")
DOC = (ROOT / "docs/packaging-planner-plan.md").read_text(encoding="utf-8")


def test_the_menu_links_the_screen():
    assert "{ href: '/packaging/', label: 'Packaging & Pallets'" in SIDEBAR


def test_nothing_the_seller_types_leaves_the_browser():
    for src in (UI, LIB, PDF):
        assert not re.search(
            r"\bfetch\(|axios|XMLHttpRequest|sendBeacon|@/lib/api|storeApi|localStorage|sessionStorage", src
        )


def test_limits_carry_their_source_and_one_check_date():
    date = re.search(r"CHECKED = '(\d{4}-\d{2}-\d{2})'", LIB).group(1)
    assert f"checked {date}" in DOC
    assert UI.count("checked on {CHECKED}") == 2
    for source in ("G200141510", "G200978400", "hapag-lloyd.com", "epal-pallets.org", "2025/40"):
        assert source in DOC


def test_the_screen_says_it_is_an_estimate():
    assert "These are planning estimates" in UI
    assert "does not replace a compression test" in UI
    assert "Planning estimate, not a test result" in UI


def test_no_promise_is_made():
    banned = re.compile(r"certified|guarante|compliant|amazon[- ]approved|safe to stack|will not collapse", re.I)
    for src in (UI, LIB, PDF):
        assert not banned.search(src), banned.search(src)


def test_ci_runs_the_number_tests():
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "node --test e2e/packaging.test.mjs" in ci
