"""R8.5e: the US Patents screen stays a browser-only worksheet with sourced, dated facts."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAGE = (ROOT / "portal/src/app/patent/page.tsx").read_text(encoding="utf-8")
LIB = (ROOT / "portal/src/lib/patent.ts").read_text(encoding="utf-8")
ROWS = (ROOT / "portal/src/lib/i18n/patent.ts").read_text(encoding="utf-8")
SIDEBAR = (ROOT / "portal/src/components/layout/Sidebar.tsx").read_text(encoding="utf-8")
I18N_DIR = ROOT / "portal/src/lib/i18n"


def _keys() -> set[str]:
    """English source of every screen row, plus the chrome labels."""
    keys = set()
    for path in I18N_DIR.glob("*.ts"):
        keys |= set(re.findall(r"R\(\s*'([^']*)'", path.read_text(encoding="utf-8")))
    chrome = (ROOT / "portal/src/lib/ui-i18n.ts").read_text(encoding="utf-8")
    order = re.search(r"const ORDER = \[(.*?)\n\]", chrome, re.S).group(1)
    return keys | set(re.findall(r"'([^']*)'", order))


def test_the_menu_links_the_screen():
    assert "{ href: '/patent/', label: 'US Patents'" in SIDEBAR


def test_nothing_the_seller_types_leaves_the_browser():
    for src in (PAGE, LIB):
        assert not re.search(r"\bfetch\(|axios|XMLHttpRequest|sendBeacon|@/lib/api|storeApi", src)


def test_every_string_on_the_screen_is_translated():
    used = set(re.findall(r"\bt\('([^']+)'\)", PAGE))
    used |= set(re.findall(r"(?:name|protects|term|apex): '([^']+)'", PAGE))
    used |= set(re.findall(r"label: '([^']+)'", LIB))
    used |= {"Type", "What it protects", "How long it lasts", "Usable in Amazon APEX", "Yes", "No", "Unsure"}
    missing = sorted(used - _keys())
    assert not missing, missing


def test_fees_match_the_dated_uspto_schedule():
    assert "FEES_CHECKED = '2026-12-03'" in LIB
    assert "uspto.gov/learning-and-resources/fees-and-payment/uspto-fee-schedule" in LIB
    assert "code: '1005', usd: [325, 130, 65]" in LIB
    assert "code: '1054', usd: [430, 172, 86]" in LIB


def test_no_provisional_design_is_offered():
    assert "there is no provisional application for a design" in PAGE


def test_the_legal_advice_line_is_in_every_language():
    row = re.search(r"R\('A worksheet for the patent questions.*?\),\n", ROWS, re.S).group(0)
    assert len(re.findall(r"'[^']{40,}'", row)) == 11
    assert all("USPTO" in s for s in re.findall(r"'([^']{40,})'", row))


def test_no_verdict_or_promise_in_any_language():
    """SP-06: an estimate from the seller's own marks, never a clearance."""
    banned = re.compile(
        r"guarantee|garant|гаранти|保证|保証|ضمان|\bprevent(s|ed|ing)?\b|safe to sell|"
        r"no infringement|patent cleared|apex-proof|infringement risk",
        re.I,
    )
    assert not banned.search(ROWS)
    assert not banned.search(PAGE)


def test_csv_cells_cannot_run_as_formulas():
    assert r"/^[=+\-@\t\r]/.test(s)" in LIB


def test_design_term_is_14_years_before_the_2015_change():
    """35 U.S.C. 173: 15 years only for designs filed on or after 2015-05-13."""
    assert "DESIGN_15Y_FROM = Date.UTC(2015, 4, 13)" in LIB
    assert "from.getTime() < DESIGN_15Y_FROM ? 168 : 180" in LIB
    assert "14 years if filed earlier" in PAGE
