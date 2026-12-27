# Multilingual Shadow Warden — plan (owner request 2026-11-27)

The owner asked for every page of the project in foreign languages, using the
translation engine built into the Listing Preflight artifact
(https://claude.ai/artifact/CCBRDhq3QZimtQp8pX8WSB). This document records what
that engine is, where it fits, and the order of work.

## The engine (artifact v1795760397-c74c)

A client-side runtime translator, ~240 KB of dictionaries for one tool:

- `EN` — every UI string, numbered; `{0}`-style placeholders for dynamic text.
- `T[lang]` — the same ids in 10 languages: ru, zh, ja, de, fr, es, pt, it, pl, ar.
  Arabic (added 2026-11-27) is right-to-left: `setLang` sets `html[dir]`, the score
  scale and numeric inputs stay left-to-right, letter-spacing and monospace are
  switched off for `:lang(ar)` (they break Arabic letter joining), lists join with `،`.
- A DOM walker + `MutationObserver` replaces text nodes and the `placeholder`,
  `aria-label`, `title`, `data-l` attributes by exact match or pattern; it skips
  `script/style/textarea/code` and anything under `translate="no"`.
- A language picker (`localStorage` `pf-lang`, else `navigator.language`),
  `html[lang]` kept in step.

## Where it fits — and where it does not

| Surface | Fit | Why |
|---|---|---|
| Portal tools (Listing Preflight, FraudScore in `portal/public/preflight/sim.html`) | **Yes — done in phase 1** | Interactive, signed-in, not indexed; the engine ships inside the tool |
| Portal screens (`portal/src/app/*`) | Yes, with a catalog | Client app behind login; a typed `i18n` catalog per screen (the storefront's `lib/storefront/i18n.ts` pattern) beats DOM rewriting |
| Public site (`site/`) | **No — use static locales** | Runtime rewriting is invisible to crawlers that run no JavaScript (most AI crawlers), gives no per-language URL or `hreflang`, and would ship megabytes of dictionaries to every visitor. Astro i18n routing (`/de/…`) with `hreflang` and per-locale markdown twins keeps SEO/GEO intact |
| Storefront `/s/*` | EN/FR/DE/ES/IT, plus PL/PT/RU/ZH/JA/AR since 2026-12-01 (Arabic right-to-left) | Extend the catalog, not the mechanism |
| SOC dashboard | Last, if at all | Operator tool, English is acceptable |

## Rules that hold in every language

- **Claims Rule** — a translated sentence is a public claim. Translations come
  only from copy that already passed `docs/capability-matrix.md`; the
  `banned-claims` phrases are checked per language (the list needs translated
  equivalents before a locale ships).
- **SP-06 / SP-07** — "risk, never a verdict" and dated thresholds survive
  translation; a translator may not soften "estimate" into "result".
- **Legal pages** (terms, privacy, DPA, refund) are translated only with a
  notice that the English text prevails, and only after review by someone who
  can sign for them.
- **Source stays English.** Code, comments and the source strings are English;
  other languages live in catalogs keyed to them.

## Phases

1. **Portal tools (this PR)** — `sim.html` replaced by the artifact's
   multilingual build: 10 languages (11 with Arabic), picker in the tools bar. Verified in a
   browser (de/ru/ja/fr switch the UI; brand names stay).
2. **Public site, seller pages (done, 2026-11-28)** — `/`, `/sellers`,
   `/fraud-score`, `/price` in EN, FR, DE, ES, IT (owner's choice: the
   storefront's set). Instead of Astro i18n routing, the same idea as the engine
   above applied at build time: `site/i18n/translate.mjs` copies each built
   English page to `/fr/…` etc., translating text nodes and reader-facing
   attributes from a catalog keyed by the English string, and sets `lang`,
   canonical, `og:locale` and the JSON-LD `inLanguage`. Every version lists all
   five as `hreflang` alternates plus `x-default`; the sitemap lists them; a
   switcher sits in the top bar. Text the page scripts draw after load
   (FraudScore results, the pricing summary, the theme label) is translated by
   `public/i18n-runtime.js` from the strings and `{n}` patterns in
   `i18n/runtime.json`, embedded only in translated pages. The build fails on
   any untranslated string. The English markdown twin is not linked from a
   translated page; translated markdown twins are not built yet.
   `warden/tests/test_site_i18n.py` keeps the catalogs aligned, placeholders
   intact and the banned-claims phrases out of every language. The
   translations are machine-written: a native-speaker review is still owed.
3. **Portal screens** — typed catalog per screen (login/register first: the
   only screens every seller sees), same five languages.
4. **Remaining site pages and the other languages** (ru, zh, ja, pt, pl, ar — ar needs RTL layouts on the site) —
   after phase 2 proves the review loop; legal pages last.

## Open owner decisions

- Final language list for the site: **11** — EN, FR, DE, ES, IT (2026-11-28), then PT,
  PL, RU, ZH, JA, AR (owner, 2026-11-30). AR is right-to-left: `translate.mjs` sets
  `dir="rtl"` and the mirrored rules live in `site/src/styles/global.css`, because
  `shell.css` is a byte copy shared with the portal.
- Who reviews translations of claims and legal pages.

## Portal chrome (2026-12-02, owner request)

`portal/src/lib/ui-i18n.ts` translates the signed-in portal's frame into the same
eleven languages (en, fr, de, es, it, pt, pl, ru, zh, ja, ar; Arabic sets `dir=rtl`):
menu, section names, breadcrumb, top bar, screen titles, theme and sign-out. A picker
sits in the sidebar foot; the choice is kept on the device. English is the key, so a
label without an entry reads in English. **Sign-in screens (2026-12-03):** login, sign-up,
password reset and authenticator setup, from `portal/src/lib/i18n/auth.ts` (one row per
English string, with its own picker on the page; server error messages stay English).
**Account Health (2026-12-03):** the calculator, from
`portal/src/lib/i18n/health.ts`; the Seller Central menu path stays in English.
**Catalog Check (2026-12-03):** from `portal/src/lib/i18n/catalog.ts`; counts read
"Label: {n}" so no plural forms are needed. The claim basis and barcode errors come
from English sources and stay English; the downloaded CSV stays English.
**Assistant (2026-12-03):** from `portal/src/lib/i18n/assistant.ts`; a starter question
is sent in the chosen language, so the reply comes in it too.
**Overview (2026-12-03):** `portal/src/lib/i18n/overview.ts`; gateway flag names stay as sent.
**API Keys (2026-12-03):** `portal/src/lib/i18n/keys.ts`; code samples stay as they are.
**SDK & API (2026-12-03):** `portal/src/lib/i18n/sdk.ts`; code, paths and headers stay as they are.
**Settings (2026-12-03):** `portal/src/lib/i18n/settings.ts`, plus a Language row under
Preferences; portal dates (`formatWhen`) now follow the chosen language. "DELETE" stays
English (the server checks it).
**Store Builder, part 1 (2026-12-03):** store list, new store, sections, store settings,
categories and shipping (`portal/src/lib/i18n/store1.ts`).
**Store Builder, part 2 (2026-12-03):** products, photos, GPSR fields, the listing check and
labels (`portal/src/lib/i18n/store2.ts`); unit names in the unit picker, barcodes and the
server's claim basis stay English.
**Store Builder, part 3 (2026-12-03):** order requests, customers and the journal
(`portal/src/lib/i18n/store3.ts`). Every money sentence keeps "this platform does not process
or hold payments", and drafts are still sent from the seller's own email (SP-03).
**US Patents (2026-12-03, R8.5e):** a new screen, written in all eleven languages from the
start (`portal/src/lib/i18n/patent.ts`). APEX, USPTO, DOCX, Brand Registry, "Patent Pending"
and fee codes stay as written in English; the claim-chart CSV stays English.
**Packaging & Pallets (2026-12-23):** English only for now, like Trademark & IP; the menu label is translated except in Russian, where it stays English (owner, 2026-12-23).

**Cargo Documents (2026-12-26):** English only for now; the menu label is translated except in Russian, where it stays English.
All signed-in portal screens now have their own text in the eleven languages. Still English:
server error and claim-basis text, barcode errors, unit names in the unit picker, and
the labels/CSV files the portal generates. Those follow screen by screen. Machine-assisted drafts, no
native-speaker review; `warden/tests/test_portal_ui_i18n.py` keeps all languages on the
same keys. Legal texts are not translated here.
