// Ready designs: whatever the package, every piece stays on its side and every word can be read.
// Run: node --test e2e/pack-designs.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import ts from 'typescript'

const url = js => `data:text/javascript;base64,${Buffer.from(js).toString('base64')}`
const built = {}
/** Compiles a module of src/lib with its own imports, each one once. */
function lib(name) {
  if (built[name]) return built[name]
  const js = ts.transpileModule(readFileSync(new URL(`../src/lib/${name}.ts`, import.meta.url), 'utf8'), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText
  return (built[name] = url(js.replace(/(['"])jsbarcode\1/, () => JSON.stringify(import.meta.resolve('jsbarcode'))).replace(/from (['"])\.\/(\w+)\1/g, (_, q, n) => `from ${JSON.stringify(lib(n))}`)))
}
const P = await import(lib('packStyles')), A = await import(lib('packArt')), D = await import(lib('packDesigns')), O = await import(lib('packShapes')), K = await import(lib('packLook')), M = await import(lib('packMarks'))

const WORDS = [{ brand: 'Your brand', product: '', line: '' }, { brand: 'A much longer name of a company', product: 'With a long name of the product as well', line: 'and more' }, { brand: 'Ab', product: '', line: '' }]
const pack = (s, size, t) => { const parts = s.build(size, t); return P.zones(parts, parts.map(P.flatOf)) }
const light = hex => { const [r, g, b] = K.rgb(hex).map(v => { const c = v / 255; return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4 }); return 0.2126 * r + 0.7152 * g + 0.0722 * b }
const contrast = (a, b) => { const [x, y] = [light(a), light(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05) }

test('twenty designs, each on a package and a material that exist', () => {
  assert.equal(D.DESIGNS.length, 20)
  assert.equal(new Set(D.DESIGNS.map(d => d.id)).size, 20)
  for (const d of D.DESIGNS) {
    const s = P.PACK_STYLES.find(x => x.id === d.style)
    assert.ok(s?.materials.includes(d.material), d.id)
    assert.ok(O.ORNAMENTS.some(o => o.id === d.motif), d.id)
    assert.equal(s.problem?.(d.size) ?? null, null)
  }
})

test('words can be read on their colours', () => {
  const board = '#c99e70'
  for (const d of D.DESIGNS) {
    assert.ok(contrast(d.ink, d.ground ?? board) >= 4.5, `${d.id}: ink ${contrast(d.ink, d.ground ?? board).toFixed(1)}`)
    assert.ok(contrast(d.on, d.accent) >= 4.5, `${d.id}: on ${contrast(d.on, d.accent).toFixed(1)}`)
  }
})

test('every design stays on its sides, on every package', () => {
  let n = 0
  for (const s of P.PACK_STYLES) {
    const t = P.MATERIALS.find(m => m.id === s.materials[0]).t
    const small = { l: s.start.l * 0.45, w: s.start.w * 0.45, h: s.start.h * 0.45 }
    for (const size of [s.start, small]) {
      if (s.problem?.(size)) continue
      const zones = pack(s, size, t)
      for (const d of D.DESIGNS) for (const w of WORDS) {
        const c = D.compose(d, zones, w), msg = `${d.id} on ${s.id} ${size.l}`
        assert.ok(c.art.every(A.artOk) && c.marks.every(M.sizeOk) && K.lookOk(c.look), msg)
        const placed = A.placeArt(c.art, zones)
        assert.ok(placed.every(p => p.fits), msg)
        assert.ok(M.placeMarks(c.marks, zones, 'bottom').every(p => p.fits), msg)
        for (const k of Object.keys(c.look.sides)) assert.ok(zones.some(z => P.zoneKey(z) === k), msg)
        n++
      }
    }
  }
  assert.ok(n > 3000)
})

test('on its own package a design shows the brand, the product and a motif in front', () => {
  for (const d of D.DESIGNS) {
    const s = P.PACK_STYLES.find(x => x.id === d.style), zones = pack(s, d.size, P.MATERIALS.find(m => m.id === d.material).t)
    const c = D.compose(d, zones, WORDS[0]), main = P.zoneKey(D.roles(zones).main), front = c.art.filter(a => a.zone === main)
    const words = front.filter(a => a.kind === 'text').map(a => a.text.toLowerCase())
    assert.ok(words.includes('your brand') && words.includes(d.product.toLowerCase()), `${d.id}: ${words}`)
    assert.ok(front.some(a => a.kind === 'shape' && a.shape === d.motif) || d.motif === 'peaks', d.id)
    // Lines of text on one side never run into each other.
    const lines = A.placeArt(front.filter(a => a.kind === 'text'), zones)
    lines.forEach((p, i) => lines.slice(i + 1).forEach(q => assert.ok(!A.touch(p, q), `${d.id}: text over text`)))
  }
})

test('a window or a missing package leaves nothing broken', () => {
  assert.deepEqual(D.compose(D.DESIGNS[0], [], WORDS[0]).art, [])
  const s = P.PACK_STYLES.find(x => x.id === 'window'), zones = pack(s, s.start, 0.5)
  for (const d of D.DESIGNS) assert.ok(D.compose(d, zones, WORDS[0]).art.length > 0, d.id)
})

test('ornaments stay in their box and keep to it when stretched', () => {
  assert.equal(new Set(O.ORNAMENTS.map(o => o.id)).size, O.ORNAMENTS.length)
  for (const o of O.ORNAMENTS) for (const w of o.stretch ? [40, o.w, 900] : [o.w]) {
    const shapes = o.art(w)
    assert.ok(shapes.length, o.id)
    for (const s of shapes) for (const [x, y] of s.pts) assert.ok(x >= -1.5 && x <= w + 1.5 && y >= -1.5 && y <= 101.5, `${o.id} ${w}: ${x.toFixed(1)}, ${y.toFixed(1)}`)
  }
})

test('no words on a tray where its sleeve would cut them off', () => {
  const s = P.PACK_STYLES.find(x => x.id === 'drawer'), zones = pack(s, s.start, 0.5)
  const long = zones.filter(z => z.part === 1 && /^(Front|Back)$/.test(z.side)).map(P.zoneKey), end = zones.find(z => z.part === 1 && z.side === 'Right')
  assert.equal(long.length, 2)
  for (const d of D.DESIGNS) {
    const c = D.compose(d, zones, WORDS[0])
    assert.ok(!c.art.some(a => long.includes(a.zone)), d.id)
    assert.ok(c.art.some(a => a.zone === P.zoneKey(end)), d.id)
  }
})
