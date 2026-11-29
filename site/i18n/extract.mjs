// Lists every string on the translated routes that a catalog still lacks.
// `node i18n/extract.mjs [distDir]` after `npm run build` (with I18N_ALLOW_MISSING=1
// if the build stopped on missing strings). Writes i18n/missing.json:
// { "<lang>": ["English string", ...] } — fill those into i18n/catalog/<lang>.json.
import { readFileSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ROUTES, TRANSLATED, extractStrings } from './engine.mjs';
import { pageFile, loadCatalog, runtimeKeys } from './translate.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const dist = process.argv[2] ?? join(HERE, '..', 'dist');

const all = new Set();
for (const route of ROUTES) for (const s of extractStrings(readFileSync(pageFile(dist, route), 'utf8'))) all.add(s);
for (const route of ROUTES) for (const k of runtimeKeys(route)) all.add(k);
const out = {};
for (const lang of TRANSLATED) {
  const cat = loadCatalog(lang);
  out[lang] = [...all].filter((s) => !Object.hasOwn(cat, s));
}
writeFileSync(join(HERE, 'missing.json'), JSON.stringify(out, null, 1) + '\n');
console.log(`${all.size} strings on ${ROUTES.length} routes;`, Object.entries(out).map(([l, m]) => `${l} missing ${m.length}`).join(', '));
