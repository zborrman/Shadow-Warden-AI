// Build-time translator for the public site (i18n phase 2, docs/i18n-plan.md).
//
// The same idea as the Listing Preflight engine — a catalog keyed by the English
// string — but applied to the *built* HTML, once, at build time. A crawler that
// runs no JavaScript (most AI crawlers) therefore reads a real French page at a
// real URL, with hreflang alternates, and the English .astro sources stay the
// single source of the copy.
//
// What is translated: text nodes, and the attributes a person or a search
// engine reads (title, alt, aria-label, placeholder, meta description/og/twitter
// text). What is never touched: <script>, <style>, <code>, <pre>, <kbd>,
// <samp>, <textarea>, <svg>, and anything under translate="no".

export const LOCALES = ['en', 'fr', 'de', 'es', 'it', 'pt', 'pl', 'ru', 'zh', 'ja', 'ar'];
export const TRANSLATED = LOCALES.filter((l) => l !== 'en');
export const RTL = ['ar'];
export const LOCALE_NAMES = { en: 'English', fr: 'Français', de: 'Deutsch', es: 'Español', it: 'Italiano',
  pt: 'Português', pl: 'Polski', ru: 'Русский', zh: '中文', ja: '日本語', ar: 'العربية' };
export const OG_LOCALE = { en: 'en_US', fr: 'fr_FR', de: 'de_DE', es: 'es_ES', it: 'it_IT',
  pt: 'pt_BR', pl: 'pl_PL', ru: 'ru_RU', zh: 'zh_CN', ja: 'ja_JP', ar: 'ar_AR' };

// Routes that exist in every locale. Adding one means translating every string
// `node i18n/extract.mjs` lists for it, in all four catalogs.
export const ROUTES = ['/', '/sellers', '/fraud-score', '/price'];

export function localePath(lang, route) {
  if (lang === 'en') return route;
  return route === '/' ? `/${lang}` : `/${lang}${route}`;
}

const SKIP_TAGS = ['script', 'style', 'code', 'pre', 'kbd', 'samp', 'textarea', 'svg', 'template'];
const TEXT_ATTRS = ['title', 'alt', 'aria-label', 'placeholder', 'data-tip'];
const META_NAMES = ['description', 'og:title', 'og:description', 'twitter:title', 'twitter:description', 'og:image:alt'];

export function decode(s) {
  return s
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => String.fromCodePoint(parseInt(h, 16)))
    .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(Number(d)))
    .replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'")
    .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&nbsp;/g, ' ')
    .replace(/&amp;/g, '&');
}
const escText = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const escAttr = (s) => escText(s).replace(/"/g, '&quot;');
export const norm = (s) => s.replace(/[\s ]+/g, ' ').trim();

// A string worth translating has a letter in it and is not a bare URL or token.
export function translatable(s) {
  if (!/\p{L}/u.test(s)) return false;
  // Not a bare path either — but "/mo" after a price is a word, so a path needs a second segment.
  if (/^(https?:\/\/|\/[\w-]+\/|[\w.-]+@[\w.-]+$)/.test(s)) return false;
  return true;
}

// Mask regions that must not change, so the text-node pass cannot see them.
function mask(html) {
  const saved = [];
  const keep = (m) => { saved.push(m); return `\u0000${saved.length - 1}\u0000`; };
  for (const tag of SKIP_TAGS) {
    html = html.replace(new RegExp(`<${tag}\\b[\\s\\S]*?</${tag}>`, 'gi'), keep);
  }
  html = html.replace(/<!--[\s\S]*?-->/g, keep);
  // translate="no" on a non-void element: kept up to the first matching close tag,
  // so it must not nest an element of its own tag name. Its one use today is the
  // language switcher <nav>, which holds only <a>.
  html = html.replace(/<(\w+)\b[^>]*\btranslate="no"[^>]*>[\s\S]*?<\/\1>/gi, keep);
  return { html, unmask: (h) => h.replace(/\u0000(\d+)\u0000/g, (_, i) => saved[Number(i)]) };
}

// Walk every translatable string of a page; `fn(text)` returns a replacement or
// undefined. Returns the new HTML. Used by both extract and translate.
export function mapStrings(html, fn) {
  const m = mask(html);
  let out = m.html;
  // Tags: attributes.
  out = out.replace(/<(\w+)\b([^>]*)>/g, (whole, tag, attrs) => {
    let a = attrs.replace(/\s([\w:-]+)="([^"]*)"/g, (pair, name, val) => {
      const lower = name.toLowerCase();
      const isMetaContent = lower === 'content' && tag.toLowerCase() === 'meta'
        && META_NAMES.some((n) => new RegExp(`(name|property)="${n}"`).test(attrs));
      if (!TEXT_ATTRS.includes(lower) && !isMetaContent) return pair;
      const text = norm(decode(val));
      if (!translatable(text)) return pair;
      const r = fn(text);
      return r === undefined ? pair : ` ${name}="${escAttr(r)}"`;
    });
    return `<${tag}${a}>`;
  });
  // Text nodes (the <title> text included).
  const node = (raw) => {
    const text = norm(decode(raw));
    if (!translatable(text)) return raw;
    const r = fn(text);
    if (r === undefined) return raw;
    const lead = /^[\s ]/.test(raw) ? ' ' : '';
    const trail = /[\s ]$/.test(raw) ? ' ' : '';
    return `${lead}${escText(r)}${trail}`;
  };
  // A masked region (inline <code>, say) splits a node; each side is its own string.
  out = out.replace(/>([^<]+)</g, (whole, raw) =>
    `>${raw.split(/(\u0000\d+\u0000)/).map((p) => (p.startsWith('\u0000') ? p : node(p))).join('')}<`);
  return m.unmask(out);
}

export function extractStrings(html) {
  const seen = new Set();
  mapStrings(html, (t) => { seen.add(t); return undefined; });
  return [...seen];
}
