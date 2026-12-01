"""The storefront speaks eleven languages: every catalog, list and limit must agree."""
import re
from pathlib import Path

from warden.billing import pricing
from warden.m2m_store import assist
from warden.m2m_store.models import STORE_LOCALES

ROOT = Path(__file__).resolve().parents[2]
SF = ROOT / "portal" / "src" / "lib" / "storefront"
LINE = re.compile(r"^\s+(\w+): (['\"])(.*)\2,?\s*$")
BLOCK = re.compile(r"^(?:export )?const (\w+)(?:: Dict)? = \{\s*$")
HOLE = re.compile(r"\{(\w+)\}")


def _catalogs() -> dict[str, dict[str, str]]:
    out: dict[str, dict[str, str]] = {}
    for name in ("i18n.ts", "i18n-more.ts"):
        cur = None
        for line in (SF / name).read_text(encoding="utf-8").splitlines():
            m = BLOCK.match(line)
            if m and m.group(1) in {"en", "fr", "de", "es", "it", "pl", "pt", "ru", "zh", "ja", "ar"}:
                cur = m.group(1)
                out[cur] = {}
                continue
            if cur and line.startswith("}"):
                cur = None
            elif cur and (kv := LINE.match(line)):
                out[cur][kv.group(1)] = kv.group(3)
    return out


def test_every_locale_is_listed_everywhere():
    cats = _catalogs()
    assert set(cats) == STORE_LOCALES
    ts = (SF / "i18n.ts").read_text(encoding="utf-8")
    ui = set(re.findall(r"'(\w\w)'", re.search(r"UI_LOCALES = \[(.*?)\]", ts).group(1)))
    assert ui == STORE_LOCALES
    money = (ROOT / "portal" / "src" / "lib" / "money.ts").read_text(encoding="utf-8")
    assert set(re.findall(r"code: '(\w\w)'", money)) == STORE_LOCALES
    assert set(assist.LANGUAGES) == STORE_LOCALES - {"en"}


def test_catalogs_have_the_same_keys_and_placeholders_as_english():
    cats = _catalogs()
    en = cats["en"]
    assert len(en) > 90
    for loc, cat in cats.items():
        assert set(cat) == set(en), (loc, sorted(set(en) ^ set(cat))[:5])
        for key, text in cat.items():
            assert set(HOLE.findall(text)) == set(HOLE.findall(en[key])), (loc, key)
            assert text.strip(), (loc, key)


def test_a_translation_is_not_the_english_text_left_in_place():
    cats = _catalogs()
    same_ok = {"status", "email", "subtotal", "history"}
    for loc in STORE_LOCALES - {"en"}:
        left = [k for k, v in cats[loc].items() if v == cats["en"][k] and k not in same_ok]
        assert len(left) <= 3, (loc, left)


def test_arabic_is_the_only_right_to_left_locale():
    provider = (ROOT / "portal" / "src" / "app" / "s" / "[store]" / "_components" / "StorefrontProvider.tsx")
    assert "prefs.locale === 'ar' ? 'rtl' : 'ltr'" in provider.read_text(encoding="utf-8")


def test_every_plan_allows_every_storefront_language():
    for plan, limits in pricing.STORE_PLAN_LIMITS.items():
        assert limits["locales"] >= len(STORE_LOCALES), plan
