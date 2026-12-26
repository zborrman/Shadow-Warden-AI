"""Packaging & Pallets stays a browser-only estimate with sourced, dated limits.

The arithmetic itself is tested by portal/e2e/packaging.test.mjs in the portal-build job.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCREEN = ROOT / "portal/src/app/packaging"
LIB = (ROOT / "portal/src/lib/packaging.ts").read_text(encoding="utf-8")
STYLES = (ROOT / "portal/src/lib/packStyles.ts").read_text(encoding="utf-8")
MARKS = (ROOT / "portal/src/lib/packMarks.ts").read_text(encoding="utf-8")
SETS = (ROOT / "portal/src/lib/packSets.ts").read_text(encoding="utf-8")
LOOK = (ROOT / "portal/src/lib/packLook.ts").read_text(encoding="utf-8")
ART = (ROOT / "portal/src/lib/packArt.ts").read_text(encoding="utf-8")
DESIGNS = (ROOT / "portal/src/lib/packDesigns.ts").read_text(encoding="utf-8")
SHAPES = (ROOT / "portal/src/lib/packShapes.ts").read_text(encoding="utf-8")
CODE = (ROOT / "portal/src/lib/packBarcode.ts").read_text(encoding="utf-8")
PDF = (ROOT / "portal/src/lib/packagingPdf.ts").read_text(encoding="utf-8")
UI = "\n".join(p.read_text(encoding="utf-8") for p in sorted(SCREEN.rglob("*.tsx")))
SIDEBAR = (ROOT / "portal/src/components/layout/Sidebar.tsx").read_text(encoding="utf-8")
DOC = (ROOT / "docs/packaging-planner-plan.md").read_text(encoding="utf-8")


def test_the_menu_links_the_screen():
    assert "{ href: '/packaging/', label: 'Packaging & Pallets'" in SIDEBAR


def test_nothing_the_seller_types_leaves_the_browser():
    for src in (UI, LIB, PDF, STYLES, MARKS, SETS, LOOK, ART, CODE, DESIGNS, SHAPES):
        assert not re.search(
            r"\bfetch\(|axios|XMLHttpRequest|sendBeacon|@/lib/api|storeApi|localStorage|sessionStorage", src
        )


def test_limits_carry_their_source_and_one_check_date():
    date = re.search(r"CHECKED = '(\d{4}-\d{2}-\d{2})'", LIB).group(1)
    assert f"checked {date}" in DOC
    assert UI.count("checked on {CHECKED}") == 2
    for source in ("G200141510", "G200978400", "hapag-lloyd.com", "epal-pallets.org", "2025/40"):
        assert source in DOC


def test_air_rules_are_dated_and_no_rate_is_invented():
    date = re.search(r"AIR_CHECKED = '(\d{4}-\d{2}-\d{2})'", LIB).group(1)
    assert f"air freight, checked {date}" in DOC
    assert "checked on {AIR_CHECKED}" in UI
    assert "An estimate, not a quote" in UI
    # Freight rates have no public source: the field starts empty and the seller fills it in.
    assert "[rate, setRate] = useState<number | null>(null)" in UI


def test_the_screen_says_it_is_an_estimate():
    assert "These are planning estimates" in UI
    assert "does not replace a compression test" in UI
    assert "Planning estimate, not a test result" in UI


def test_no_promise_is_made():
    banned = re.compile(r"certified|guarante|compliant|amazon[- ]approved|safe to stack|will not collapse|free to print|anyone may print", re.I)
    for src in (UI, LIB, PDF, STYLES, MARKS, SETS, LOOK, ART, CODE, DESIGNS, SHAPES):
        assert not banned.search(src), banned.search(src)


def test_ci_runs_the_number_tests():
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "node --test e2e/packaging.test.mjs e2e/pack-styles.test.mjs e2e/pack-sets.test.mjs e2e/pack-designs.test.mjs" in ci


def test_marks_leave_the_decision_to_the_seller():
    assert "You decide whether you may use a mark" in UI
    date = re.search(r"MARKS_CHECKED = '([0-9-]+)'", MARKS).group(1)
    assert f"checked {date}" in DOC
    # Licensed logos are only a frame with their name, never artwork of our own.
    licensed = re.findall(r"^  frame\('(\w+)'", MARKS, re.M)
    assert set(licensed) == {"fsc", "dot", "h2r", "triman", "ukca"}
    assert "most used" not in UI + STYLES + SETS


def test_print_colours_stay_a_matter_for_the_printer():
    assert "Agree a Pantone or CMYK colour and a proof with the printer" in UI


def test_a_picture_is_redrawn_and_stays_in_the_tab():
    assert "Files stay in this browser tab" in UI
    assert "you have the right to print" in UI
    # Only the pixels are kept: an SVG or a photo with its data is never shown or exported as it came.
    assert "canvas.toDataURL" in ART and "FileReader" not in ART
    assert "createObjectURL" in ART and "revokeObjectURL" in ART
    assert "dangerouslySetInnerHTML" not in UI and "innerHTML" not in UI


def test_a_barcode_number_is_never_vouched_for():
    assert "Only the check digit is tested: use a number that GS1 gave you" in UI
    assert "scan a printed sample before you order" in UI


def test_a_printed_inside_reaches_the_pdf():
    assert "if (!look.inside) continue" in PDF and "rgb(look.inside)" in PDF


def test_sample_words_of_ready_designs_claim_nothing():
    assert "Replace the sample words with facts that are true for your product" in UI
    claims = re.compile(r"organic|natural|eco|recycl|biodegrad|vegan|non-toxic|clinical|cures?|healthy|safe|best|no\.? ?1|award", re.I)
    samples = re.findall(r"(?:product|line): '([^']+)'", DESIGNS)
    assert len(samples) == 40
    assert not [t for t in samples if claims.search(t)]
