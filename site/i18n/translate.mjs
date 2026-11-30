// Publishes one copy per language in engine.TRANSLATED of the routes in engine.ROUTES from the
// built English pages. Runs from astro.config.mjs after the build; also runnable
// by hand: `node i18n/translate.mjs [distDir]`.
//
// Fail-closed: a page with one untranslated string is not published half in
// English — the build stops and names the strings. Change English copy on these
// pages and you translate it here too (docs/i18n-plan.md).
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { LOCALES, LOCALE_NAMES, RTL, ROUTES, TRANSLATED, OG_LOCALE, localePath, mapStrings } from './engine.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const SITE_URL = 'https://shadow-warden-ai.com';

export const pageFile = (dist, route) =>
  route === '/' ? join(dist, 'index.html') : join(dist, route.slice(1), 'index.html');

export const RUNTIME = JSON.parse(readFileSync(join(HERE, 'runtime.json'), 'utf8'));
// '*' holds what the shared shell's own script draws (the theme label), on every route.
const rtFor = (route) => ({
  strings: [...RUNTIME['*'].strings, ...(RUNTIME[route]?.strings ?? [])],
  patterns: [...RUNTIME['*'].patterns, ...(RUNTIME[route]?.patterns ?? [])],
});
export const runtimeKeys = (route) => { const r = rtFor(route); return [...r.strings, ...r.patterns]; };

export function loadCatalog(lang) {
  return JSON.parse(readFileSync(join(HERE, 'catalog', `${lang}.json`), 'utf8'));
}

const abs = (path) => new URL(path, SITE_URL).href;

export function translatePage(html, route, lang, catalog) {
  const missing = new Set();
  let out = mapStrings(html, (t) => {
    if (Object.hasOwn(catalog, t)) return catalog[t];
    missing.add(t);
    return undefined;
  });
  // Strings the page's own scripts draw after load: shipped to /i18n-runtime.js.
  const rt = rtFor(route);
  {
    for (const k of runtimeKeys(route)) if (!Object.hasOwn(catalog, k)) missing.add(k);
    const pick = (keys) => Object.fromEntries(keys.filter((k) => Object.hasOwn(catalog, k)).map((k) => [k, catalog[k]]));
    const data = { x: pick(rt.strings ?? []), p: Object.entries(pick(rt.patterns ?? [])) };
    const json = JSON.stringify(data).replace(/</g, '\\u003c');
    out = out.replace('</head>', `<script type="application/json" id="sw-i18n">${json}</script><script src="/i18n-runtime.js" defer></script></head>`);
  }
  const enUrl = abs(route);
  const url = abs(localePath(lang, route));
  // Each rewrite must land. A miss is silent in the output — a French page whose
  // canonical still names the English URL is dropped by search engines as a
  // duplicate — so a layout change that breaks one stops the build instead.
  const must = (from, to, what) => {
    const next = out.replace(from, to);
    if (next === out) throw new Error(`i18n: ${lang}${route}: could not set ${what} — BaseLayout markup changed?`);
    out = next;
  };
  must(/<html lang="en"/, `<html lang="${lang}"${RTL.includes(lang) ? ' dir="rtl"' : ''}`, 'html[lang]');
  must(`<link rel="canonical" href="${enUrl}"`, `<link rel="canonical" href="${url}"`, 'canonical');
  must(`<meta property="og:url" content="${enUrl}"`, `<meta property="og:url" content="${url}"`, 'og:url');
  must('<meta property="og:locale" content="en_US"', `<meta property="og:locale" content="${OG_LOCALE[lang]}"`, 'og:locale');
  // JSON-LD WebPage node: this URL, this language.
  must(`"@id":"${enUrl}#webpage","url":"${enUrl}"`, `"@id":"${url}#webpage","url":"${url}","inLanguage":"${lang}"`, 'JSON-LD WebPage');
  // Current language in the switcher.
  must(/(data-lang-link="en"[^>]*?) aria-current="true"/, '$1', 'switcher (en)');
  must(new RegExp(`(data-lang-link="${lang}")`), '$1 aria-current="true"', `switcher (${lang})`);
  // The switcher's closed state names the page's language.
  must(/(data-lang-current[^>]*>)English</, `$1${LOCALE_NAMES[lang]}<`, 'switcher label');
  // The markdown twin is English; a French page must not point at it as itself.
  // (Optional: not every route has a twin.)
  out = out.replace(/<link rel="alternate" type="text\/markdown"[^>]*>/, '');
  // Links to translated routes stay in the visitor's language.
  // The whole tag is matched, so the switcher's own links (data-lang-link comes
  // after href) are recognised and left alone — they must keep naming each
  // language's own URL, English included.
  out = out.replace(/<a\b[^>]*>/g, (tag) => {
    if (/\bdata-lang-link=/.test(tag)) return tag;
    return tag.replace(/(\bhref=")(\/[^"#?]*)([#?][^"]*)?"/, (whole, pre, path, rest = '') => {
      const p = path.length > 1 ? path.replace(/\/$/, '') : path;
      return ROUTES.includes(p) ? `${pre}${localePath(lang, p)}${rest}"` : whole;
    });
  });
  // Every switcher link must still name its own language's page.
  for (const l of LOCALES) {
    const want = `href="${localePath(l, route)}"`;
    const link = out.match(new RegExp(`<a\\b[^>]*\\bdata-lang-link="${l}"[^>]*>`));
    if (!link || !link[0].includes(want)) {
      throw new Error(`i18n: ${lang}${route}: the ${l} switcher link does not point at ${localePath(l, route)}`);
    }
  }
  return { html: out, missing: [...missing] };
}

export function publishLocales(dist) {
  const problems = [];
  const written = [];
  for (const lang of TRANSLATED) {
    const catalog = loadCatalog(lang);
    for (const route of ROUTES) {
      const src = pageFile(dist, route);
      if (!existsSync(src)) { problems.push(`${route}: no built page at ${src}`); continue; }
      const { html, missing } = translatePage(readFileSync(src, 'utf8'), route, lang, catalog);
      if (missing.length) {
        problems.push(`${lang}${route}: ${missing.length} untranslated\n    ` + missing.slice(0, 15).map((m) => JSON.stringify(m)).join('\n    '));
        continue;
      }
      const dest = pageFile(dist, localePath(lang, route));
      mkdirSync(dirname(dest), { recursive: true });
      writeFileSync(dest, html);
      written.push(localePath(lang, route));
    }
  }
  if (problems.length && !process.env.I18N_ALLOW_MISSING) {
    throw new Error('i18n: refusing to publish half-translated pages.\n  ' + problems.join('\n  ')
      + '\n  Run `node i18n/extract.mjs` to list the strings, translate them in i18n/catalog/*.json.');
  }
  return { written, problems };
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const dist = process.argv[2] ?? join(HERE, '..', 'dist');
  const { written, problems } = publishLocales(dist);
  console.log(`i18n: ${written.length} pages written`);
  if (problems.length) console.log(problems.join('\n'));
}
