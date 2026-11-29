"""Site i18n phase 2 (docs/i18n-plan.md): FR/DE/ES/IT copies of the seller routes.

The build (`site/i18n/translate.mjs`, run from astro.config.mjs) refuses to
publish a page with one untranslated string, so completeness against the
English pages is enforced where the HTML exists. These checks guard what the
build cannot see: the catalogs agreeing with each other, placeholders surviving
translation, and the Claims Rule holding in every language — a translated
sentence is a public claim (CLAUDE.md, SP-06).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

_SITE = Path(__file__).resolve().parents[2] / "site"
_I18N = _SITE / "i18n"
_LANGS = ("fr", "de", "es", "it")


def _catalog(lang: str) -> dict[str, str]:
    return json.loads((_I18N / "catalog" / f"{lang}.json").read_text(encoding="utf-8"))


def _routes() -> list[str]:
    src = (_I18N / "engine.mjs").read_text(encoding="utf-8")
    m = re.search(r"export const ROUTES = \[([^\]]*)\]", src)
    assert m, "ROUTES not found in site/i18n/engine.mjs"
    return re.findall(r"'([^']+)'", m.group(1))


# SP-06 / SP-01 / certification phrases of the matrix's banned-claims block, in
# the four site languages. Phrased so the site's own denials ("not endorsed by
# Amazon", "no tool can promise") do not match.
_BANNED = {
    "fr": ["empêche la suspension", "empêche les suspensions", "anti-suspension",
           "réintégration garantie", "garantit la réintégration", "surveille votre compte Amazon",
           "intégration Seller Central", "conforme SOC 2", "certifié ISO 27001"],
    "de": ["verhindert Sperrungen", "verhindert die Sperrung", "sperrsicher",
           "garantierte Wiederherstellung", "garantierte Reaktivierung", "überwacht Ihr Amazon-Konto",
           "Seller-Central-Integration", "SOC-2-konform", "ISO-27001-zertifiziert"],
    "es": ["evita la suspensión", "evita suspensiones", "a prueba de suspensiones",
           "reactivación garantizada", "garantiza la reactivación", "supervisa su cuenta de Amazon",
           "integración con Seller Central", "conforme con SOC 2", "certificado ISO 27001"],
    "it": ["previene la sospensione", "previene le sospensioni", "a prova di sospensione",
           "riattivazione garantita", "garantisce la riattivazione", "monitora il tuo account Amazon",
           "integrazione con Seller Central", "conforme SOC 2", "certificato ISO 27001"],
}


def test_the_four_catalogs_translate_the_same_strings():
    keys = {lang: set(_catalog(lang)) for lang in _LANGS}
    for lang in _LANGS[1:]:
        assert keys[lang] == keys["fr"], (
            f"{lang} differs from fr: missing {sorted(keys['fr'] - keys[lang])[:5]}, "
            f"extra {sorted(keys[lang] - keys['fr'])[:5]}"
        )


@pytest.mark.parametrize("lang", _LANGS)
def test_placeholders_survive_translation(lang):
    bad = [k for k, v in _catalog(lang).items()
           if sorted(re.findall(r"\{\d\}", k)) != sorted(re.findall(r"\{\d\}", v))]
    assert not bad, f"{lang}: placeholders changed in {bad[:5]}"


@pytest.mark.parametrize("lang", _LANGS)
def test_no_translation_is_empty(lang):
    assert not [k for k, v in _catalog(lang).items() if not v.strip()]


def test_every_string_a_page_script_draws_is_translated():
    runtime = json.loads((_I18N / "runtime.json").read_text(encoding="utf-8"))
    assert "*" in runtime, "the shared shell's runtime strings ('*') are missing"
    keys = [k for spec in runtime.values() for k in spec["strings"] + spec["patterns"]]
    for lang in _LANGS:
        cat = _catalog(lang)
        missing = [k for k in keys if k not in cat]
        assert not missing, f"{lang}: runtime strings not translated: {missing[:5]}"


def test_routes_are_real_pages():
    routes = _routes()
    assert routes == ["/", "/sellers", "/fraud-score", "/price"], (
        "a route added to ROUTES needs every one of its strings translated and its "
        "owner sign-off (docs/i18n-plan.md); update this list with that change"
    )
    pages = _SITE / "src" / "pages"
    for r in routes:
        name = "index" if r == "/" else r.strip("/")
        assert (pages / f"{name}.astro").is_file(), r


@pytest.mark.parametrize("lang", _LANGS)
def test_no_banned_claim_in_any_language(lang):
    text = "\n".join(_catalog(lang).values()).lower()
    hits = [p for p in _BANNED[lang] if p.lower() in text]
    assert not hits, f"{lang}: banned claim(s) {hits}"


def test_estimates_stay_estimates():
    """SP-06: the FraudScore disclaimer keeps "estimate" and "not an Amazon metric"."""
    disclaimer = ("An estimate from the numbers you enter — not an Amazon metric and not a "
                  "prediction of Amazon's decisions. Nothing leaves your browser, and we never "
                  "connect to Seller Central.")
    words = {"fr": ("estimation", "amazon"), "de": ("schätzung", "amazon"),
             "es": ("estimación", "amazon"), "it": ("stima", "amazon")}
    for lang in _LANGS:
        v = _catalog(lang)[disclaimer].lower()
        assert all(w in v for w in words[lang]), lang
        assert "seller central" in v, lang


def test_the_build_publishes_fail_closed():
    cfg = (_SITE / "astro.config.mjs").read_text(encoding="utf-8")
    assert "publishLocales" in cfg and "astro:build:done" in cfg
    src = (_I18N / "translate.mjs").read_text(encoding="utf-8")
    assert "refusing to publish half-translated pages" in src


def test_the_layout_names_every_language_version():
    layout = (_SITE / "src" / "layouts" / "BaseLayout.astro").read_text(encoding="utf-8-sig")
    assert 'hreflang={a.lang}' in layout and 'hreflang="x-default"' in layout
    assert 'data-lang-link=' in layout


def test_the_runtime_translator_is_shipped():
    assert (_SITE / "public" / "i18n-runtime.js").is_file()
