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


ROWS_DIR = SRC.parent / "i18n"
ROW = re.compile(r"^\s*R\((.*)\),\s*$", re.M)


def _rows():
    for path in sorted(ROWS_DIR.glob("*.ts")):
        for m in ROW.finditer(path.read_text(encoding="utf-8")):
            yield path.name, re.findall(STR, m.group(1))


def test_every_screen_row_has_english_plus_ten_languages():
    rows = list(_rows())
    assert len(rows) > 80
    for name, row in rows:
        assert len(row) == 11, (name, row[0])
        assert all(len(s.strip("'")) > 0 for s in row), (name, row[0])


def test_placeholders_survive_translation():
    for name, row in _rows():
        want = sorted(re.findall(r"\{\w+\}", row[0]))
        for s in row[1:]:
            assert sorted(re.findall(r"\{\w+\}", s)) == want, (name, row[0], s)


def test_english_keys_are_unique_across_catalogs():
    keys = [row[0] for _, row in _rows()] + _order()
    assert len(keys) == len(set(keys))


def test_the_password_rule_label_matches_the_minimum_length():
    pw = (SRC.parent / "password.ts").read_text(encoding="utf-8")
    assert "MIN_LENGTH = 12" in pw
    assert any(row[0] == "'12+ characters'" for _, row in _rows())


def test_screen_copy_keeps_estimate_not_verdict():
    """SP-06: the sample-data note must say 'not Amazon's decision' in every language."""
    row = next(r for _, r in _rows() if r[0].startswith("'Sample data."))
    assert all("Amazon" in s or "亚马逊" in s for s in row)
    banned = re.compile(r"guarantee|garant|гаранти|保证|保証|ضمان|\bprevent(s|ed|ing)?\b", re.I)  # \b: Italian "preventivo" is a quote
    for _, r in _rows():
        assert not any(banned.search(s) for s in r), r[0]
