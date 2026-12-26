"""Cargo Documents keeps the shipment in the browser and never imitates a paper others issue.

The arithmetic and the documents are tested by portal/e2e/cargo-docs.test.mjs in the portal-build job.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PORTAL = ROOT / "portal/src"
SCREEN = PORTAL / "app/cargo-documents"
LIB = (PORTAL / "lib/cargoDocs.ts").read_text(encoding="utf-8")
PDF = (PORTAL / "lib/cargoDocsPdf.ts").read_text(encoding="utf-8")
FILES = {p.name: p.read_text(encoding="utf-8") for p in sorted(SCREEN.rglob("*.tsx"))}
UI = "\n".join(FILES.values())
DOC = (ROOT / "docs/cargo-documents-plan.md").read_text(encoding="utf-8")


def test_the_menu_links_the_screen_under_the_name_the_owner_gave():
    sidebar = (PORTAL / "components/layout/Sidebar.tsx").read_text(encoding="utf-8")
    assert "{ href: '/cargo-documents/', label: 'Cargo Documents'" in sidebar


def test_the_menu_label_sits_in_the_same_place_in_every_language():
    text = (PORTAL / "lib/ui-i18n.ts").read_text(encoding="utf-8")
    order = re.findall("'([^']*)'", re.search(r"const ORDER = \[(.*?)\n\]", text, re.S).group(1))
    at = order.index("Cargo Documents")
    want = {"de": "Frachtdokumente", "ru": "Cargo Documents", "zh": "货运单证", "ar": "مستندات الشحن"}
    for lang, label in want.items():
        col = re.findall("'([^']*)'", re.search(rf"  {lang}: L\(\[(.*?)\]\)", text, re.S).group(1))
        assert col[at] == label


def test_the_shipment_never_leaves_the_browser():
    sends = re.compile(r"\bfetch\(|axios|XMLHttpRequest|sendBeacon|localStorage|\.(?:post|put|patch|delete)\(")
    for name, src in {**FILES, "lib": LIB, "pdf": PDF}.items():
        assert not sends.search(src), name
        if name != "store.tsx":
            assert "storeApi" not in src, name
    # The page asks only who is signed in; the store file only reads.
    assert re.findall(r"\bapi\.\w+\([^)]*\)", UI) == ["api.get('/me')"]
    assert set(re.findall(r"storeApi\.(\w+)", FILES["store.tsx"])) == {"listStores", "products", "storeSettings"}
    assert not re.search(r"^import ", LIB, re.M)


def test_the_draft_is_removed_at_sign_out_and_tied_to_the_account():
    auth = (PORTAL / "lib/auth.ts").read_text(encoding="utf-8")
    assert "removeStored(CARGO_DRAFT)" in auth.split("export async function logout")[1].split("\n}\n")[0]
    assert "raw?.owner === owner" in FILES["page.tsx"]


def test_no_promise_is_made():
    banned = re.compile(r"guarantee[sd]\b|compliant|legally (?:valid|binding|checked)|accepted by customs|customs[- ]approved|certified", re.I)
    for src in (UI, LIB, PDF):
        assert not banned.search(src), banned.search(src)
    assert "not legal or customs advice" in UI
    assert "Have a lawyer check it before you sign" in LIB


def test_facts_carry_their_check_date():
    date = re.search(r"CHECKED = '(\d{4}-\d{2}-\d{2})'", LIB).group(1)
    assert f"checked {date}" in DOC
    assert "checked on {CHECKED}" in UI


def test_ci_runs_the_document_tests():
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "node --test e2e/cargo-docs.test.mjs" in ci
