// Every style of the package designer must lie flat without overlaps and fold to the size asked for.
// Run: node --test e2e/pack-styles.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import ts from 'typescript'

const src = readFileSync(new URL('../src/lib/packStyles.ts', import.meta.url), 'utf8')
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText
const P = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`)
const load = async f => import(`data:text/javascript;base64,${Buffer.from(ts.transpileModule(readFileSync(new URL(f, import.meta.url), 'utf8'), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText).toString('base64')}`)
const M = await load('../src/lib/packMarks.ts')
const near = (got, want, tol, msg = '') => assert.ok(Math.abs(got - want) <= tol, `${msg} ${got} is not within ${tol} of ${want}`)
const mat = id => P.MATERIALS.find(m => m.id === id)
const style = id => P.PACK_STYLES.find(s => s.id === id)

// Distance-aware point in polygon: true only when clearly inside.
function inside(p, poly, eps = 0.05) {
  let odd = false
  for (let i = 0; i < poly.length; i++) {
    const a = poly[i], b = poly[(i + 1) % poly.length]
    const n = Math.hypot(b[0] - a[0], b[1] - a[1])
    if (n > 1e-9) {
      const k = Math.max(0, Math.min(1, ((p[0] - a[0]) * (b[0] - a[0]) + (p[1] - a[1]) * (b[1] - a[1])) / n / n))
      if (Math.hypot(p[0] - a[0] - k * (b[0] - a[0]), p[1] - a[1] - k * (b[1] - a[1])) < eps) return false
    }
    if ((a[1] > p[1]) !== (b[1] > p[1]) && p[0] < ((b[0] - a[0]) * (p[1] - a[1])) / (b[1] - a[1]) + a[0]) odd = !odd
  }
  return odd
}

function sizes(s) {
  const k = [s.start]
  for (const [l, w, h] of [[1.6, 0.6, 0.5], [0.6, 1.4, 1.5], [1, 1, 0.3], [1, 1, 2.5]]) k.push({ l: s.start.l * l, w: s.start.w * w, h: s.start.h * h })
  // The smallest and largest sizes the screen accepts, and very long and flat ones.
  k.push({ l: 20, w: 20, h: 20 }, { l: 1500, w: 1500, h: 1500 }, { l: 1500, w: 20, h: 20 }, { l: 20, w: 1500, h: 20 }, { l: 20, w: 20, h: 1500 })
  return k
}
const each = fn => { for (const s of P.PACK_STYLES) for (const m of s.materials) for (const z of sizes(s)) if (!s.problem?.(z)) fn(s, mat(m), z, `${s.id} ${m} ${JSON.stringify(z)}`) }

test('there are thirty different styles', () => {
  assert.equal(P.PACK_STYLES.length, 30)
  assert.equal(new Set(P.PACK_STYLES.map(s => s.id)).size, 30)
  assert.equal(new Set(P.PACK_STYLES.map(s => s.name)).size, 30)
})

test('no two panels of a blank overlap when flat', () => {
  each((s, m, z, msg) => {
    for (const part of s.build(z, m.t)) {
      if (part.flat) continue
      const faces = P.foldParts([{ ...part, frame: { o: [0, 0, 0], x: [1, 0, 0], y: [0, 1, 0] } }], 0).map(f => f.pts.map(p => [p[0], p[1]]))
      faces.forEach((f, i) => {
        const xs = f.map(p => p[0]), ys = f.map(p => p[1]), x0 = Math.min(...xs), y0 = Math.min(...ys), dx = Math.max(...xs) - x0, dy = Math.max(...ys) - y0
        for (let a = 0; a < 7; a++) for (let b = 0; b < 7; b++) {
          const p = [x0 + (dx * (a + 0.5)) / 7, y0 + (dy * (b + 0.5)) / 7]
          if (!inside(p, f)) continue
          faces.forEach((g, j) => assert.ok(j === i || !inside(p, g), `${msg} ${part.name}: panels ${i} and ${j} overlap`))
        }
      })
    }
  })
})

test('every blank is one piece with finite lines', () => {
  each((s, m, z, msg) => {
    for (const part of s.build(z, m.t)) {
      const f = P.flatten(part)
      assert.ok(f.cut.length > 3 && f.crease.length > 0 && f.area > 0, msg)
      for (const g of [...f.cut, ...f.crease]) {
        assert.ok(g.every(Number.isFinite), msg)
        assert.ok(Math.min(g[0], g[2]) >= -1e-6 && Math.max(g[0], g[2]) <= f.width + 1e-6 && Math.min(g[1], g[3]) >= -1e-6 && Math.max(g[1], g[3]) <= f.height + 1e-6, msg)
      }
      // The outline is closed: every end of a cut meets another cut.
      const ends = f.cut.flatMap(g => [[g[0], g[1]], [g[2], g[3]]])
      for (const [i, e] of ends.entries()) assert.ok(f.cut.some((g, j) => j !== i >> 1 && onSeg(e, g)), `${msg} ${part.name}: loose cut at ${e}`)
    }
  })
})
function onSeg([x, y], [a, b, c, d]) {
  const n2 = (c - a) ** 2 + (d - b) ** 2
  const k = Math.max(0, Math.min(1, ((x - a) * (c - a) + (y - b) * (d - b)) / n2))
  return Math.hypot(x - a - k * (c - a), y - b - k * (d - b)) < 0.01
}

test('tubes close: the glue tab lands on the first panel', () => {
  for (const [id, n] of [['ste', 4], ['tri', 3], ['pent', 5], ['hex', 6], ['oct', 8]]) {
    const s = style(id), [part] = s.build(s.start, 0.5)
    let p = part.root, pts = []
    const faces = P.foldParts([part])
    // The last panel's far edge must meet the first panel's near edge.
    const first = faces[0].pts
    const hit = faces.slice(1).filter(f => [first[0], first[1]].every(a => f.pts.some(b => Math.hypot(a[0] - b[0], a[1] - b[1], a[2] - b[2]) < 1e-6)))
    assert.ok(hit.length >= 1, `${id} with ${n} sides does not close`)
  }
})

test('the folded size is the inside size plus board', () => {
  const bad = []
  each((s, m, z, msg) => {
    const o = P.outsideSize(s.build(z, m.t), m.t)
    // Rolled walls and sleeves add several layers; nothing adds more than ten plus a few millimetres of ease.
    const slack = 10 * m.t + 6
    const want = { ...z }
    if (s.id === 'hang' || s.id === 'display' || s.id === 'envelope') want.h = null
    if (s.id === 'double') want.l = 2 * z.l
    if (['tri', 'pent', 'hex', 'oct', 'hexlid', 'pyramid'].includes(s.id)) want.l = null
    if (s.id === 'tri') want.w = (z.w * Math.sqrt(3)) / 2
    if (s.id === 'pent') want.w = null
    if (s.id === 'hexdrawer') want.h = z.w, want.w = (z.w * 2) / Math.sqrt(3)
    if (s.id === 'hexlid') { want.w = z.w; want.l = (z.w * 2) / Math.sqrt(3) }
    for (const k of ['l', 'w', 'h']) if (want[k] !== null && s.id !== 'envelope') {
      if (!(o[k] >= want[k] - 1e-6 && o[k] <= want[k] + slack * (k === 'l' && s.id === 'double' ? 2 : 1))) bad.push(`${msg}: ${k} is ${o[k]}, wanted about ${want[k]}`)
    }
  })
  assert.deepEqual(bad, [])
})

test('a pyramid meets in one point and a drawer clears its sleeve', () => {
  const s = style('pyramid'), faces = P.foldParts(s.build(s.start, 0.5))
  const top = faces.map(f => f.pts.reduce((a, b) => (b[2] > a[2] ? b : a))).filter(p => p[2] > 50)
  for (const p of top) near(Math.hypot(p[0] - top[0][0], p[1] - top[0][1]), 0, 12, 'apex')
  for (const id of ['drawer', 'notch', 'ribbon', 'double', 'hexdrawer']) {
    const parts = style(id).build(style(id).start, 1.6), a = P.outsideSize([parts[0]], 0), b = P.outsideSize([parts[1]], 0)
    assert.ok(a.w - b.w >= 1.6 + 0.5 && a.h - b.h >= (id === 'hexdrawer' ? 0 : 1.6 + 0.5), `${id}: drawer ${JSON.stringify(b)} in ${JSON.stringify(a)}`)
  }
})

test('blanks share one sheet without touching', () => {
  const s = style('gift'), flats = s.build(s.start, 0.5).map(P.flatten), all = P.sheet(flats)
  near(all.width, flats[0].width + flats[1].width + 10, 1e-6)
  near(all.area, flats[0].area + flats[1].area, 1e-6)
})

test('every mark stays in its frame and never draws a licensed logo', () => {
  assert.ok(M.MARKS.length >= 25)
  assert.equal(new Set(M.MARKS.map(m => m.id)).size, M.MARKS.length)
  for (const m of M.MARKS) for (const s of m.art(m.text?.[1] ?? '')) {
    if (s.k === 'text') { assert.ok(s.x > 0 && s.x < m.w && s.y <= 100, m.id); continue }
    for (const [x, y] of s.pts) assert.ok(x >= -1 && x <= m.w + 1 && y >= -1 && y <= 101, `${m.id}: ${x}, ${y}`)
  }
  for (const m of M.MARKS.filter(m => m.rule === 'licence')) assert.ok(m.art('').some(s => s.k === 'text' && /official artwork/.test(s.text)), m.id)
  assert.equal(M.MARKS.find(m => m.id === 'ce').min, 5)
  assert.equal(M.MARKS.find(m => m.id === 'est').min, 3)
})

test('marks stand upright and outside on every style', () => {
  for (const s of P.PACK_STYLES) {
    const parts = s.build(s.start, 0.5), flats = parts.map(P.flatten), zones = P.zones(parts, flats)
    assert.ok(zones.length, s.id)
    const placed = M.placeMarks(zones.map((_, i) => ({ key: i, id: 'up', value: '', mm: 5, zone: P.zoneKey(zones[i]) })), zones)
    assert.equal(placed.length, zones.length)
    const faces = P.foldParts(parts)
    for (const p of placed) {
      const z = zones[p.zone]
      if (s.id !== 'pillow') assert.ok(p.fits || z.holes.length, `${s.id} panel ${p.zone + 1}`)
      if (!z.toPanel) continue
      const { o, x, y } = faces.find(f => f.part === z.part && f.panel === z.panel).frame
      const at = q => { const [a, b] = z.toPanel(p.at(q)); return [0, 1, 2].map(i => o[i] + a * x[i] + b * y[i]) }
      const c = at([0, 0]), right = at([1, 0]).map((v, i) => v - c[i]), down = at([0, 1]).map((v, i) => v - c[i])
      near(Math.hypot(...right), 0.05, 1e-9, s.id)
      // Seen from outside, right x down points into the package, which is the panel's inside normal.
      const cross = (a, b) => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]]
      const n = cross(right, down), inner = cross(x, y)
      assert.ok(n[0] * inner[0] + n[1] * inner[1] + n[2] * inner[2] > 0, `${s.id} panel ${p.zone + 1} is mirrored`)
      if (Math.hypot(x[2], y[2]) > 0.9) near(down[2], -0.05 * Math.hypot(x[2], y[2]), 1e-3, `${s.id} panel ${p.zone + 1} is not upright`)
      if (Math.hypot(x[2], y[2]) < 0.01) near(down[1], -0.05, 1e-6, `${s.id} panel ${p.zone + 1} does not read from the front`)
    }
  }
})

test('equal panels print on the front one', () => {
  for (const id of ['ste', 'hex', 'rsc', 'window']) {
    const parts = style(id).build(style(id).start, 0.5), z = P.zones(parts, parts.map(P.flatten))
    assert.equal(z[M.bestZone(z)].panel, 0, id)
  }
})

test('a mark that is too large or sits on a hole is reported', () => {
  const s = style('window'), parts = s.build(s.start, 0.5), zones = P.zones(parts, parts.map(P.flatten))
  const holed = zones.findIndex(z => z.holes.length), free = zones.findIndex(z => !z.holes.length && z.poly.length === 4)
  const fit = (zone, mm) => M.placeMarks([{ key: 1, id: 'ce', value: '', mm, zone: P.zoneKey(zones[zone]) }], zones)[0].fits
  assert.equal(fit(holed, 10), false)
  assert.equal(fit(free, 10), true)
  assert.equal(fit(free, 300), false)
})

test('a mark over a notch in the panel edge is reported', () => {
  const l = 90, w = 70
  const poly = [[0, 0], [l, 0], [l, 52.5], [68.4, 52.5], [68.4, 35], [21.6, 35], [21.6, 52.5], [0, 52.5]]
  const zone = { part: 0, panel: 0, poly, holes: [], angle: 0, score: 1 }
  const fits = (id, mm) => M.placeMarks([{ key: 1, id, value: 'China', mm, zone: null }], [zone])[0].fits
  assert.equal(fits('origin', 30), false)
  assert.equal(fits('origin', 10), true)
})

test('a mark with no usable height is left out', () => {
  const s = style('ste'), parts = s.build(s.start, 0.5), zones = P.zones(parts, parts.map(P.flatten))
  for (const mm of [null, 0, 2, 301, NaN]) {
    const c = { key: 1, id: 'lot', value: 'LOT', mm, zone: null }
    assert.equal(M.sizeOk(c), false)
    assert.deepEqual(M.placeMarks([c], zones), [])
  }
})

test('a mark stays on its panel when the size changes the list of panels', () => {
  const s = style('ste'), at = z => { const parts = s.build(z, 0.5); return P.zones(parts, parts.map(P.flatten)) }
  const all = at(s.start), few = at({ ...s.start, w: 20, h: 400 })
  assert.notEqual(all.length, few.length)
  for (const z of all) {
    const key = P.zoneKey(z), [p] = M.placeMarks([{ key: 1, id: 'up', value: '', mm: 5, zone: key }], few)
    const kept = few.some(f => P.zoneKey(f) === key)
    assert.equal(P.zoneKey(few[p.zone]), kept ? key : P.zoneKey(few[M.bestZone(few)]))
  }
})

test('thumb cuts leave board between them', () => {
  for (const z of [{ l: 20, w: 200, h: 20 }, { l: 20, w: 1500, h: 20 }, style('notch').start]) {
    const [sleeve] = style('notch').build(z, 0.5), poly = sleeve.root.poly, len = Math.max(...poly.map(p => p[0])), mid = poly.reduce((a, p) => Math.max(a, p[1]), 0) / 2
    const near = poly.filter(p => Math.abs(p[1] - mid) < 0.01).map(p => p[0])
    assert.equal(near.length, 2)
    assert.ok(Math.abs(near[0] - near[1]) >= len * 0.29, JSON.stringify(z))
  }
})

test('drawn blanks weigh their cut shape and stay inside it', () => {
  each((s, m, z, msg) => {
    for (const part of s.build(z, m.t).filter(p => p.flat)) {
      const f = P.flatten(part), N = 4000
      let area = 0
      for (let i = 0; i < N; i++) {
        const y = ((i + 0.5) * f.height) / N
        const xs = f.cut.filter(g => g[1] > y !== g[3] > y).map(g => g[0] + ((y - g[1]) / (g[3] - g[1])) * (g[2] - g[0])).sort((a, b) => a - b)
        for (let k = 0; k + 1 < xs.length; k += 2) area += ((xs[k + 1] - xs[k]) * f.height) / N
      }
      near(f.area / area, 1, 0.005, msg)
      const ys = f.cut.flatMap(g => [g[1], g[3]])
      near(Math.min(...ys), 0, 1e-6, msg)
      near(Math.max(...ys), f.height, 1e-6, msg)
    }
  })
  assert.ok(style('bag').problem({ l: 180, w: 80, h: 20 }))
  assert.equal(style('bag').problem(style('bag').start), null)
})

test('a blank larger than a PDF page is refused', () => {
  const flat = z => P.flatten(style('rsc').build(z, 4)[0])
  assert.equal(P.fitsPdf(flat(style('rsc').start)), true)
  assert.equal(P.fitsPdf(flat({ l: 1500, w: 1500, h: 1500 })), false)
})
