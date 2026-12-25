#!/usr/bin/env node
// Wada colour combinations, measured against Shadow Warden's own surfaces.
// Dependency-free. Reads data/colors.json (vendored, MIT, see
// .claude/skills/LICENSE.dictionary-of-colour-combinations) and never fetches.
//
//   node wada.mjs build [--out f]            cache data/palettes.json (git-ignored)
//   node wada.mjs show <id> [--theme dark]   one combination, every check, CSS
//   node wada.mjs search [filters]           list combinations that pass
//   node wada.mjs near <hex> [--n 8]         Wada colours closest to a colour
//
// search filters: --size 2|3|4  --theme light|dark  --hue <family>
//   --with <hex>   (a member within dE 12 of that colour)
//   --brand        (a member near the theme's --acc-blue, or a neutral)
//   --graphic      (every member reaches 3:1 on both surfaces of the theme)
//   --cvd <n>      (adjacent pairs at least n apart for all three CVD types)
//   --limit <n>
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dataDir = path.join(here, '..', 'data');

// The project's real surfaces, ink and accents (portal/src/styles/tokens.css,
// a copy of site/src/styles/global.css). Change these when the tokens change.
export const THEMES = {
  light: {
    bg: '#f6f7f9', surf: '#ffffff', ink: '#0b1220', brand: '#1d4ed8',
    status: { good: '#047857', critical: '#be123c', warning: '#b45309' },
  },
  dark: {
    bg: '#070910', surf: '#0c1020', ink: '#f1f5f9', brand: '#80b4fd',
    status: { good: '#34d399', critical: '#f87171', warning: '#fbbf24' },
  },
};

// ---- colour maths ---------------------------------------------------------
const hexToRgb = (h) => {
  const m = /^#?([0-9a-f]{6})$/i.exec(String(h).trim());
  if (!m) throw new Error(`not a #rrggbb colour: ${h}`);
  const n = parseInt(m[1], 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
};
const toLin = (v) => { v /= 255; return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; };
const lum = (rgb) => { const [r, g, b] = rgb.map(toLin); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
export const contrast = (a, b) => {
  const x = lum(hexToRgb(a)), y = lum(hexToRgb(b));
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
};
const oklabLin = ([r, g, b]) => {
  const l = Math.cbrt(0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b);
  const m = Math.cbrt(0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b);
  const s = Math.cbrt(0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b);
  return [
    0.2104542553 * l + 0.793617785 * m - 0.0040720468 * s,
    1.9779984951 * l - 2.428592205 * m + 0.4505937099 * s,
    0.0259040371 * l + 0.7827717662 * m - 0.808675766 * s,
  ];
};
const oklab = (hex) => oklabLin(hexToRgb(hex).map(toLin));
export const oklch = (hex) => {
  const [L, a, b] = oklab(hex);
  return [L, Math.hypot(a, b), (Math.atan2(b, a) * 180 / Math.PI + 360) % 360];
};
// OKLab distance x100: the scale the bundled dataviz validator uses.
const dE = (p, q) => Math.hypot(p[0] - q[0], p[1] - q[1], p[2] - q[2]) * 100;
export const deltaE = (a, b) => dE(oklab(a), oklab(b));

// Machado, Oliveira & Fernandes (2009), severity 1.0, applied in linear RGB.
const CVD = {
  protan: [[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]],
  deutan: [[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.01182, 0.04294, 0.968881]],
  tritan: [[1.255528, -0.076749, -0.178779], [-0.078411, 0.930809, 0.147602], [0.004733, 0.691367, 0.3039]],
};
const simulate = (hex, kind) => {
  const v = hexToRgb(hex).map(toLin);
  const m = CVD[kind];
  return oklabLin(m.map((row) => Math.min(1, Math.max(0, row[0] * v[0] + row[1] * v[1] + row[2] * v[2]))));
};
export const cvdDeltaE = (a, b) =>
  Math.min(...Object.keys(CVD).map((k) => dE(simulate(a, k), simulate(b, k))));

// OKLCH hue bands (degrees): blue sits near 255, not 225 as in HSL.
const FAMILIES = [[45, 'red'], [75, 'orange'], [115, 'yellow'], [170, 'green'],
  [225, 'cyan'], [275, 'blue'], [315, 'violet'], [350, 'magenta'], [361, 'red']];
export const family = (hex) => {
  const [, C, h] = oklch(hex);
  if (C < 0.03) return 'neutral';
  return FAMILIES.find(([end]) => h < end)[1];
};

// ---- per-theme verdicts ---------------------------------------------------
// role: 'graphic' = can stand alone as a mark, icon or border (3:1 on both
// surfaces, WCAG 1.4.11); 'fill' = needs a label of ink on it; label = the
// ink (theme ink or #ffffff) that reaches 4.5:1 on the fill, or null.
export function colourIn(hex, themeName) {
  const t = THEMES[themeName];
  const onBg = contrast(hex, t.bg), onSurf = contrast(hex, t.surf);
  const graphic = Math.min(onBg, onSurf) >= 3;
  const inks = [t.ink, '#ffffff', '#0b1220'].filter((v, i, a) => a.indexOf(v) === i);
  let label = null, best = 0;
  for (const ink of inks) { const c = contrast(hex, ink); if (c >= 4.5 && c > best) { best = c; label = ink; } }
  const looksLike = Object.entries(t.status).filter(([, s]) => deltaE(hex, s) < 10).map(([k]) => k);
  return {
    onBg: +onBg.toFixed(2), onSurf: +onSurf.toFixed(2),
    role: graphic ? 'graphic' : 'fill', label, labelContrast: +best.toFixed(2),
    nearBrand: deltaE(hex, t.brand) < 15, looksLikeStatus: looksLike,
  };
}

function loadColours() {
  return JSON.parse(fs.readFileSync(path.join(dataDir, 'colors.json'), 'utf8'));
}

export function buildPalettes(colours = loadColours()) {
  const byId = new Map();
  colours.forEach((c, i) => c.combinations.forEach((id) => {
    if (!byId.has(id)) byId.set(id, []);
    byId.get(id).push(i);
  }));
  return [...byId.entries()].sort((a, b) => a[0] - b[0]).map(([id, idx]) => {
    const members = idx.map((i) => {
      const c = colours[i];
      const [L, C, h] = oklch(c.hex);
      return {
        name: c.name, hex: c.hex, chapter: c.swatch + 1, family: family(c.hex),
        oklch: [+L.toFixed(3), +C.toFixed(3), +h.toFixed(1)],
        light: colourIn(c.hex, 'light'), dark: colourIn(c.hex, 'dark'),
      };
    });
    let cvdMin = Infinity, normalMin = Infinity;
    for (let i = 0; i < members.length; i++) for (let j = i + 1; j < members.length; j++) {
      cvdMin = Math.min(cvdMin, cvdDeltaE(members[i].hex, members[j].hex));
      normalMin = Math.min(normalMin, deltaE(members[i].hex, members[j].hex));
    }
    const per = (th) => ({
      allGraphic: members.every((m) => m[th].role === 'graphic'),
      everyFillLabelled: members.every((m) => m[th].label !== null),
      brandOrNeutral: members.some((m) => m[th].nearBrand || m.family === 'neutral'),
      statusLookalikes: members.filter((m) => m[th].looksLikeStatus.length).map((m) => m.name),
    });
    return {
      id, size: members.length, members,
      // Exact values: thresholds compare these; only output rounds them.
      cvdMinDeltaE: cvdMin, normalMinDeltaE: normalMin,
      light: per('light'), dark: per('dark'),
    };
  });
}

// ---- CLI ------------------------------------------------------------------
function args(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const k = a.slice(2), v = argv[i + 1];
      if (v === undefined || v.startsWith('--')) out[k] = true; else { out[k] = v; i++; }
    } else out._.push(a);
  }
  return out;
}

// show and search always recompute from the current THEMES, so a cache written
// before a token change can never report stale verdicts (about 0.5 s).
const loadPalettes = () => buildPalettes();
const dE1 = (v) => v.toFixed(2);

function line(p, th) {
  const t = p[th];
  const flags = [
    t.allGraphic ? 'graphic' : 'fills',
    t.everyFillLabelled ? 'labelled' : 'unlabelled',
    t.brandOrNeutral ? 'brand/neutral' : '',
    t.statusLookalikes.length ? `status-like: ${t.statusLookalikes.join(', ')}` : '',
  ].filter(Boolean).join(' · ');
  return `#${String(p.id).padStart(3, '0')}  ${p.members.map((m) => `${m.hex} ${m.name}`).join('  |  ')}\n      cvd dE ${dE1(p.cvdMinDeltaE)}  normal dE ${dE1(p.normalMinDeltaE)}  ${flags}`;
}

function show(p, th) {
  console.log(`Combination ${p.id} (${p.size} colours), ${th} theme — surfaces ${THEMES[th].bg} / ${THEMES[th].surf}`);
  for (const m of p.members) {
    const v = m[th];
    console.log(`  ${m.hex}  ${m.name.padEnd(24)} ch.${m.chapter} ${m.family.padEnd(8)} oklch(${m.oklch[0]} ${m.oklch[1]} ${m.oklch[2]})`
      + `  bg ${v.onBg}:1 surf ${v.onSurf}:1  ${v.role}`
      + `  label ${v.label ? `${v.label} ${v.labelContrast}:1` : 'NONE'}`
      + (v.nearBrand ? '  near-brand' : '') + (v.looksLikeStatus.length ? `  LOOKS LIKE ${v.looksLikeStatus.join('/')}` : ''));
  }
  const t = p[th];
  console.log(`  adjacent CVD dE (worst of protan/deutan/tritan): ${dE1(p.cvdMinDeltaE)} ${p.cvdMinDeltaE >= 8 ? 'pass' : p.cvdMinDeltaE >= 6 ? 'needs secondary encoding' : 'FAIL'}`);
  console.log(`  normal-vision dE: ${dE1(p.normalMinDeltaE)} ${p.normalMinDeltaE >= 15 ? 'pass' : 'FAIL'}`);
  if (t.statusLookalikes.length) console.log(`  reserved: ${t.statusLookalikes.join(', ')} read as a status colour; do not use them next to status UI`);
  console.log('\n  /* CSS: scope to the element that uses it, never :root */');
  p.members.forEach((m, i) => {
    console.log(`  --wada-${i + 1}: ${m.hex}; /* ${m.name}, Wada #${p.id}; ${m[th].role}${m[th].label ? `, label ${m[th].label}` : ''} */`);
  });
}

function main() {
  const a = args(process.argv.slice(2));
  const cmd = a._[0];
  const th = a.theme === 'dark' ? 'dark' : 'light';
  if (cmd === 'build') {
    const out = a.out || path.join(dataDir, 'palettes.json');
    const pal = buildPalettes();
    fs.writeFileSync(out, `${JSON.stringify(pal)}\n`);
    console.log(`wrote ${pal.length} combinations to ${out}`);
    return;
  }
  const pal = loadPalettes();
  if (cmd === 'show') {
    const p = pal.find((x) => x.id === Number(a._[1]));
    if (!p) throw new Error('combination ids run from 1 to 348');
    show(p, th);
    return;
  }
  if (cmd === 'search') {
    let r = pal;
    if (a.size) r = r.filter((p) => p.size === Number(a.size));
    if (a.hue) r = r.filter((p) => p.members.some((m) => m.family === a.hue));
    if (a.with) r = r.filter((p) => p.members.some((m) => deltaE(m.hex, a.with) < 12));
    if (a.brand) r = r.filter((p) => p[th].brandOrNeutral);
    if (a.graphic) r = r.filter((p) => p[th].allGraphic);
    if (a.cvd) r = r.filter((p) => p.cvdMinDeltaE >= Number(a.cvd));
    r = r.filter((p) => !p[th].statusLookalikes.length || a['allow-status']);
    r = [...r].sort((x, y) => y.cvdMinDeltaE - x.cvdMinDeltaE);
    console.log(`${r.length} combinations (${th} theme, status look-alikes ${a['allow-status'] ? 'kept' : 'dropped'})`);
    r.slice(0, Number(a.limit) || 15).forEach((p) => console.log(line(p, th)));
    return;
  }
  if (cmd === 'near') {
    const target = a._[1];
    const colours = loadColours();
    colours.map((c) => ({ c, d: deltaE(c.hex, target) })).sort((x, y) => x.d - y.d)
      .slice(0, Number(a.n) || 8)
      .forEach(({ c, d }) => console.log(`${c.hex}  ${c.name.padEnd(24)} dE ${d.toFixed(1)}  in ${c.combinations.length} combinations: ${c.combinations.join(', ')}`));
    return;
  }
  console.log('usage: wada.mjs build | show <id> [--theme dark] | search [filters] | near <hex>');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
