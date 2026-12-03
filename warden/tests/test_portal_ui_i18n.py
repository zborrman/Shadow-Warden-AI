"""The portal chrome catalog (portal/src/lib/ui-i18n.ts) stays complete and honest."""
import re
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "portal" / "src" / "lib" / "ui-i18n.ts"
TEXT = SRC.read_text(encoding="utf-8")
LANGS = ["fr", "de", "es", "it", "pt", "pl", "ru", "zh", "ja", "ar"]
STR = "'[^']*'"


def _order() -> list[str]:
    block = re.search(r"const ORDER = \[(.*?)\n\]", TEXT, re.S).group(1)
    return re.findall(STR, block)


def _col(lang: str) -> list[str]:
    m = re.search(rf"  {lang}: L\(\[(.*?)\]\),?\n", TEXT, re.S)
    return re.findall(STR, m.group(1))


def test_every_language_has_one_entry_per_label():
    n = len(_order())
    assert n > 25
    for lang in LANGS:
        assert len(_col(lang)) == n, lang


def test_no_translation_is_blank_or_a_placeholder():
    for lang in LANGS:
        for s in _col(lang):
            assert len(s.strip("'")) > 0 and "TODO" not in s, (lang, s)


def test_all_eleven_languages_are_offered():
    codes = re.findall(r"\['([a-z]{2})', '", TEXT)
    assert sorted(codes) == sorted(["en", *LANGS])


def test_arabic_sets_right_to_left():
    assert "lang === 'ar' ? 'rtl' : 'ltr'" in TEXT


def test_no_certification_or_guarantee_claims_in_the_labels():
    banned = re.compile(r"soc ?2|certif|guarantee|garant|гаранти|保证|保証|ضمان", re.I)
    for lang in LANGS:
        assert not any(banned.search(s) for s in _col(lang)), lang
