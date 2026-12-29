"""Cargo Documents sends the shipment only to the seller's account and never imitates a paper others issue.

The arithmetic and the documents are tested by portal/e2e/cargo-docs.test.mjs in the portal-build job.
"""
import re
from pathlib import Path

from warden.m2m_store.cargo_documents import MAX_CONTAINERS, MAX_PROJECTS, MAX_SHIPMENTS

ROOT = Path(__file__).resolve().parents[2]
PORTAL = ROOT / "portal/src"
SCREEN = PORTAL / "app/cargo-documents"
LIB = (PORTAL / "lib/cargoDocs.ts").read_text(encoding="utf-8")
SYNC = (PORTAL / "lib/cargoSync.ts").read_text(encoding="utf-8")
STORE = (PORTAL / "lib/cargoStore.ts").read_text(encoding="utf-8")
WORDS = (PORTAL / "lib/tradeTerms.ts").read_text(encoding="utf-8")
RISK = (PORTAL / "lib/dealRisk.ts").read_text(encoding="utf-8")
WARN = (PORTAL / "lib/docWarnings.ts").read_text(encoding="utf-8")
HS = (PORTAL / "lib/hsCheck.ts").read_text(encoding="utf-8")
BOX = (PORTAL / "lib/consolidation.ts").read_text(encoding="utf-8")
PDF = (PORTAL / "lib/cargoDocsPdf.ts").read_text(encoding="utf-8")
FILES = {p.name: p.read_text(encoding="utf-8") for p in sorted(SCREEN.rglob("*.ts*"))}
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


def test_the_shipment_goes_to_the_sellers_own_account_and_nowhere_else():
    sends = re.compile(r"\bfetch\(|axios|XMLHttpRequest|sendBeacon|localStorage|sessionStorage|\bapi\b|\.(?:post|put|patch|delete)\(")
    for name, src in {**FILES, "lib": LIB, "words": WORDS, "risk": RISK, "warn": WARN, "hs": HS, "box": BOX, "pdf": PDF, "sync": SYNC.replace("this.listeners.delete(", "")}.items():
        assert not sends.search(src), name
        if name != "store.tsx":
            assert "storeApi" not in src, name
    # One file sends, to one address; the store file only reads.
    assert re.findall(r"\bapi\.\w+\('[^']*'", STORE) == ["api.get('/cargo-documents'", "api.put('/cargo-documents'"]
    assert sorted(sends.findall(STORE.replace("'./api'", ""))) == [".put(", "api", "api", "api"]  # the import and two calls
    assert set(re.findall(r"storeApi\.(\w+)", FILES["store.tsx"])) == {"listStores", "products", "storeSettings"}
    assert not re.search(r"^import ", LIB, re.M)


def test_signing_out_saves_and_then_drops_the_book_while_the_session_still_holds():
    out = (PORTAL / "lib/auth.ts").read_text(encoding="utf-8").split("export async function logout")[1].split("\n}\n")[0]
    assert out.index("leaving") < out.index("/auth/logout")
    assert out.index("return false") < out.index("/auth/logout")  # the seller may stay to keep unsaved edits
    assert "onSignOut(cargo.leave)" in STORE
    sidebar = (PORTAL / "components/layout/Sidebar.tsx").read_text(encoding="utf-8")
    assert "if (await logout()) router.replace" in sidebar


def test_the_screen_and_the_server_have_the_same_limits():
    book = re.search(r"BOOK = \{ projects: (\d+), shipments: (\d+), containers: (\d+)", LIB)
    assert tuple(map(int, book.groups())) == (MAX_PROJECTS, MAX_SHIPMENTS, MAX_CONTAINERS)


def test_no_promise_is_made():
    banned = re.compile(r"guarantee[sd]\b|compliant|legally (?:valid|binding|checked)|accepted by customs|customs[- ]approved|certified", re.I)
    for src in (UI, LIB, PDF, WORDS, RISK, WARN, HS, BOX):
        assert not banned.search(src), banned.search(src)
    assert "not legal or customs advice" in UI
    assert "Have a lawyer check it before you sign" in LIB


def test_facts_carry_their_check_date():
    date = re.search(r"CHECKED = '(\d{4}-\d{2}-\d{2})'", LIB).group(1)
    assert f"checked {date}" in DOC
    assert "checked on {CHECKED}" in UI


def test_container_facts_are_dated_and_no_container_paper_imitates_the_carriers():
    date = re.search(r"Hapag-Lloyd, read (\d{4}-\d{2}-\d{2})", BOX).group(1)
    assert f"read on {date}" in FILES["containers.tsx"] and f"read {date}" in DOC
    assert "This is not a transport document" in BOX and "This is not a customs declaration" in BOX
    documents = BOX.split("export function buildBox")[1].split("\nexport function ")[0]
    assert not re.search(r"splitCosts|\bcost|c\.split|c\.currency", documents)  # the seller's costs stay on the screen
    assert "Do not send it to a customer" in BOX  # the list names every customer in the container


def test_the_fraud_check_gives_signals_not_verdicts():
    screen = FILES["risk.tsx"]
    assert "not a finding that anybody is dishonest" in screen and "does not mean that a deal is safe" in screen
    assert "onChange={e => setText" in screen and "change(" not in screen  # pasted text never enters the shipment
    assert not re.search(r"is (?:a )?(?:fraud|scam|fraudster)\b|safe to pay|\d+ ?% (?:of fraud|accura)", RISK + screen, re.I)


def test_the_help_assistant_reads_shipments_in_the_browser_only():
    manage = PORTAL / "app/store/manage/_components"
    panel = (manage / "HelpCargoPanel.tsx").read_text(encoding="utf-8")
    assert not re.search(r"storeApi|fetch\(|axios|lib/api'|cargo\.edit|Storage|useQuery|useMutation", panel)
    assert "adviceOf" in panel and "not legal or customs advice" in panel
    guidance = (manage / "HelpGuidancePanel.tsx").read_text(encoding="utf-8")
    assert "enabled: view !== 'cargo'" in guidance  # the assistant's routes are not asked about it
    server = (ROOT / "warden/m2m_store").glob("*assist*.py")
    assert not any("cargo" in p.read_text(encoding="utf-8").lower() for p in server)
    assert "/store/manage/?tab=help&view=cargo" in FILES["page.tsx"]


def test_ci_runs_the_document_tests():
    ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    assert "node --test e2e/cargo-docs.test.mjs" in ci
