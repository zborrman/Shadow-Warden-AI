// Numbers behind the Packaging & Pallets screen, checked against published worked examples.
// Run: node --test e2e/packaging.test.mjs   (the TypeScript module is transpiled on the fly)
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import ts from 'typescript'

const src = readFileSync(new URL('../src/lib/packaging.ts', import.meta.url), 'utf8')
const js = ts.transpileModule(src, { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText
const P = await import(`data:text/javascript;base64,${Buffer.from(js).toString('base64')}`)
const { IN, LB, LBF_IN } = P

const near = (got, want, tol) => assert.ok(Math.abs(got - want) <= tol, `${got} is not within ${tol} of ${want}`)
const board = id => P.BOARDS.find(b => b.id === id)
const pallet = id => P.PALLETS.find(b => b.id === id)
const cont = id => P.CONTAINERS.find(b => b.id === id)
const market = id => P.MARKETS.find(b => b.id === id)
const env = { storage: 0.6, humidity: 0.68, interlocked: false, margin: 2 }

const box = (over = {}) => P.designBox({
  product: { l: 200, w: 150, h: 100 }, productKg: 0.5, count: { l: 2, w: 2, h: 2 }, padding: 3,
  style: '0201', caliper: board('eu-c').caliper, gsm: board('eu-c').gsm, ...over,
})
const input = (over = {}) => ({
  pallet: pallet('epal1'), container: cont('40hc'), maxH: 1800, maxKg: 500, doubleStack: false, gap: 0, doorGap: 0, wallGap: 0,
  ect: board('eu-c').ect, caliper: board('eu-c').caliper, env, ...over,
})

function assertLayout(rects, L, W) {
  for (const r of rects) {
    assert.ok(r.x >= -1e-6 && r.y >= -1e-6 && r.x + r.w <= L + 1e-6 && r.y + r.h <= W + 1e-6, `outside the floor: ${JSON.stringify(r)}`)
  }
  for (let i = 0; i < rects.length; i++) for (let j = i + 1; j < rects.length; j++) {
    const a = rects[i], b = rects[j]
    const apart = a.x + a.w <= b.x + 1e-6 || b.x + b.w <= a.x + 1e-6 || a.y + a.h <= b.y + 1e-6 || b.y + b.h <= a.y + 1e-6
    assert.ok(apart, `boxes overlap: ${JSON.stringify([a, b])}`)
  }
}

test('McKee matches published worked examples', () => {
  const lbf = (ect, cal, per) => P.mckee(ect * LBF_IN, cal * IN, per * IN) / LB
  near(lbf(32, 0.156, 48), 514, 2)
  near(lbf(32, 0.157, 72), 631, 2)
})

test('the 14 x 12 x 8 in B-flute blank is close to a box maker\'s template', () => {
  const d = P.dieline({ l: 14 * IN, w: 12 * IN, h: 8 * IN }, 0.125 * IN, '0201')
  near(d.width / IN, 53.5, 0.4)
  near(d.height / IN, 20.04, 0.4)
})

test('outside size adds the walls and the closed flaps', () => {
  const b = P.designBox({ product: { l: 100, w: 300, h: 50 }, productKg: 1, count: { l: 1, w: 1, h: 1 }, padding: 0, style: '0201', caliper: 4, gsm: 500 })
  assert.deepEqual(b.inside, { l: 300, w: 100, h: 50 })
  assert.deepEqual(b.outside, { l: 308, w: 108, h: 66 })
  near(b.emptyPct, 0, 1e-9)
})

test('every dieline stays inside its blank and minor flaps never overlap', () => {
  for (const style of Object.keys(P.STYLES)) {
    const d = P.dieline({ l: 300, w: 200, h: 150 }, 4, style)
    for (const [x1, y1, x2, y2] of [...d.cut, ...d.crease]) {
      for (const x of [x1, x2]) assert.ok(x >= -1e-6 && x <= d.width + 1e-6, `${style} x ${x}`)
      for (const y of [y1, y2]) assert.ok(y >= -1e-6 && y <= d.height + 1e-6, `${style} y ${y}`)
    }
    assert.ok(2 * d.minor <= d.panels[0] + 1e-6)
  }
})

test('the cut line of every dieline is one closed outline', () => {
  for (const style of Object.keys(P.STYLES)) {
    const ends = new Map()
    const d = P.dieline({ l: 300, w: 200, h: 150 }, 4, style)
    for (const [x1, y1, x2, y2] of d.cut) for (const k of [`${x1.toFixed(3)},${y1.toFixed(3)}`, `${x2.toFixed(3)},${y2.toFixed(3)}`]) {
      ends.set(k, (ends.get(k) ?? 0) + 1)
    }
    assert.ok([...ends.values()].every(n => n === 2), `${style} has a loose end`)
  }
})

test('pallet floors: the counts forwarders quote', () => {
  const count = (c, p, gap = 0) => P.pack(cont(c).l + gap, cont(c).doorW + gap, pallet(p).l + gap, pallet(p).w + gap).length
  assert.equal(count('20', 'epal1'), 11)
  assert.equal(count('40', 'epal1'), 25)
  assert.equal(count('20', 'epal3'), 10)
  assert.equal(count('20', 'us'), 10)
  assert.ok(count('40', 'us') >= 20 && count('40', 'us') <= 21)
  assert.ok(count('40', 'epal1', 10) >= 23)
})

test('layouts never overlap or leave the floor', () => {
  for (const [l, w] of [[400, 300], [600, 400], [380, 270], [457, 305], [250, 190], [333, 111], [120, 80], [40, 30]]) {
    for (const p of P.PALLETS) {
      const r = P.pack(p.l, p.w, l, w)
      assertLayout(r, p.l, p.w)
      const oneWay = Math.max(Math.floor(p.l / l) * Math.floor(p.w / w), Math.floor(p.l / w) * Math.floor(p.w / l))
      assert.ok(r.length >= oneWay, `${l}x${w} on ${p.id}`)
    }
  }
})

test('modular 600 x 400 boxes fill a Euro pallet; a box larger than the pallet does not fit', () => {
  assert.equal(P.pack(1200, 800, 600, 400).length, 4)
  assert.equal(P.pack(1200, 800, 400, 300).length, 8)
  assert.equal(P.pack(1200, 800, 1300, 900).length, 0)
})

test('a pallet respects height, weight and strength, and says which one stopped it', () => {
  const b = box()
  const tall = P.planPallet(b, input({ maxH: 1000, maxKg: 5000 }))
  assert.equal(tall.limitedBy, 'height')
  assert.ok(tall.height <= 1000 && tall.height + b.outside.h > 1000)
  const heavy = P.planPallet(b, input({ maxKg: 130 }))
  assert.equal(heavy.limitedBy, 'weight')
  assert.ok(heavy.grossKg <= 130)
  const weak = P.planPallet(box({ productKg: 2.5 }), input({ maxKg: 5000, ect: 2 }))
  assert.equal(weak.limitedBy, 'strength')
  assert.ok(weak.loadOnBottom <= weak.strength.safe)
})

test('an even grid does not interlock, a mixed layer does', () => {
  const at = (l, w) => P.pack(1200, 800, l, w)
  assert.equal(P.alternateLayer(at(600, 400), 1200, 800), null)
  const mixed = at(380, 270)
  const other = P.alternateLayer(mixed, 1200, 800)
  assert.equal(other.length, mixed.length)
  assertLayout(other, 1200, 800)
})

test('tiny boxes keep their count but are drawn as one block', () => {
  const layer = P.pack(1219.2, 1016, 6, 6)
  assert.ok(layer.length > 30_000)
  const drawn = P.forDrawing(layer)
  assert.equal(drawn.length, 1)
  assertLayout(drawn, 1219.2, 1016)
})

test('board too thick for the box gives no blank instead of a broken one', () => {
  const tiny = { product: { l: 5, w: 5, h: 5 }, productKg: 0.001, padding: 0, style: '0201', caliper: 20, gsm: 500 }
  assert.equal(P.blankWorks(P.designBox({ ...tiny, count: { l: 1, w: 1, h: 1 } }).dieline), false)
  assert.deepEqual(P.suggest(1, tiny, null, input({ caliper: 20 }), false), [])
  assert.ok(P.blankWorks(box().dieline))
})

test('interlocking halves the usable strength', () => {
  const o = box().outside
  const a = P.strength(o, 5.5, 4, env), b = P.strength(o, 5.5, 4, { ...env, interlocked: true })
  near(b.safe / a.safe, 0.5, 1e-9)
})

test('a container respects payload, and the door height decides double stacking', () => {
  const dense = box({ productKg: 2.8 })
  const p = input({ maxKg: 1500, container: cont('20'), ect: 12 })
  const plan = P.planPallet(dense, p)
  const heavy = P.planContainer(dense, { ...plan, grossKg: 4000 }, p)
  assert.equal(heavy.limitedBy, 'weight')
  assert.equal(heavy.pallets, 7)
  const two = input({ doubleStack: true, container: cont('40hc') })
  const pp = P.planPallet(box(), two)
  assert.ok(pp.height * 2 <= P.stackHeight(cont('40hc')))
  assert.equal(P.planContainer(box(), pp, two).tiers, 2)
})

test('door and wall clearances stay free', () => {
  const m = market('amz-us'), c = cont('40hc')
  const p = input({ pallet: pallet('us'), gap: 10, doorGap: m.doorGap, wallGap: m.wallGap, maxH: m.palletH, maxKg: m.palletKg })
  const { floor } = P.planContainer(box(), P.planPallet(box(), p), p)
  assert.ok(floor.length >= 18)
  assertLayout(floor, c.l, c.w)
  near(Math.min(...floor.map(r => r.x)), 0, 1e-6)
  const { layer } = P.planPallet(box(), p)
  assertLayout(layer, p.pallet.l, p.pallet.w)
  near(Math.min(...layer.map(r => r.x)), p.pallet.l - Math.max(...layer.map(r => r.x + r.w)), 1e-6)
  for (const r of floor) {
    assert.ok(r.x + r.w <= c.l - m.doorGap + 1e-6)
    assert.ok(r.y >= m.wallGap - 1e-6 && r.y + r.h <= c.w - m.wallGap + 1e-6)
  }
})

test('marketplace checks flag what is over the limit', () => {
  const f = { len: v => v.toFixed(0), kg: v => v.toFixed(1) }
  const big = box({ count: { l: 4, w: 2, h: 2 }, productKg: 2 })
  const c = P.checks(big, P.planPallet(big, input()), market('amz-eu'), input(), f)
  assert.ok(c.some(x => x.ok === false && x.text.startsWith('Box size')))
  assert.ok(c.some(x => x.ok === false && x.text.startsWith('Packed box')))
  const fine = P.checks(box(), P.planPallet(box(), input()), market('amz-eu'), input(), f)
  assert.ok(!fine.some(x => x.ok === false))
})

test('suggestions keep the unit count, prefer boxes inside the limits, and stay fast', () => {
  const i = { product: { l: 120, w: 80, h: 60 }, productKg: 0.4, padding: 3, style: '0201', caliper: 4, gsm: 520 }
  const t0 = performance.now()
  const s = P.suggest(24, i, market('amz-eu'), input(), false)
  assert.ok(performance.now() - t0 < 3000)
  assert.ok(s.length > 1 && s[0].ok && s[0].steady)
  assert.equal(P.isSteady({ l: 243, w: 167, h: 835 }), false)
  for (const x of s) assert.equal(x.count.l * x.count.w * x.count.h, 24)
  assert.ok(P.suggest(24, i, null, input(), true).every(x => x.product.h === 60))
})

test('the DXF is a complete R12 file with both layers', () => {
  const d = box().dieline
  const dxf = P.dielineDxf(d)
  assert.ok(dxf.endsWith('0\r\nEOF\r\n') && dxf.includes('AC1009'))
  assert.equal(dxf.split('\r\nLINE\r\n').length - 1, d.cut.length + d.crease.length)
  assert.ok(!/NaN|Infinity/.test(dxf))
})

const air = id => P.AIR.find(a => a.id === id)

test('volume weight matches the published formulas', () => {
  const one = (l, w, h, kg, id, count = 1) => P.chargeable([{ size: { l, w, h }, kg, count }], air(id))
  // 120 x 100 x 80 cm = 960,000 cm3: 160 kg as air cargo, 192 kg with a courier.
  near(one(1200, 1000, 800, 45, 'loose').chargeableKg, 160, 1e-6)
  near(one(1200, 1000, 800, 45, 'courier-kg').chargeableKg, 192, 1e-6)
  // Heavy goods pay for their real weight, rounded up to half a kilogram.
  near(one(400, 300, 200, 20.1, 'loose').chargeableKg, 20.5, 1e-6)
  // 11.2 x 10 x 10 in is billed as 12 x 10 x 10 / 139 = 8.6, so 9 lb.
  near(one(11.2 * IN, 10 * IN, 10 * IN, 1, 'courier-lb').chargeableKg / LB, 9, 1e-6)
})

test('couriers round every box, air cargo rounds the shipment', () => {
  const g = [{ size: { l: 100, w: 100, h: 100 }, kg: 1.1, count: 10 }]
  near(P.chargeable(g, air('courier-kg')).chargeableKg, 15, 1e-6)
  near(P.chargeable(g, air('loose')).chargeableKg, 11, 1e-6)
})

test('air pallets respect the aircraft and lose no box', () => {
  const b = box()
  for (const id of ['belly', 'freighter']) for (const pieces of [1, 799, 5000]) {
    const p = input({ maxH: 3000, maxKg: 1500 })
    const a = P.planAir(b, p, pieces, air(id))
    assert.ok(a.palletHeight <= air(id).maxH)
    assert.ok(a.lastHeight <= a.palletHeight)
    assert.equal(a.boxes, Math.ceil(pieces / b.units))
    assert.equal(a.packages, Math.ceil(a.boxes / a.perPallet))
    near(a.realKg, a.boxes * b.grossKg + a.packages * p.pallet.tare, 1e-6)
    assert.ok(a.chargeableKg >= Math.max(a.realKg, a.volumeKg) - 1e-6)
  }
  // The seller's own lower limit wins, and a sea container never limits an air pallet.
  assert.ok(P.planAir(b, input({ maxH: 1000 }), 5000, air('freighter')).palletHeight <= 1000)
  const low = { ...cont('40hc'), h: 900, doorH: 900 }
  assert.ok(P.planAir(b, input({ container: low }), 5000, air('belly')).palletHeight > 900)
  assert.equal(P.planAir(b, input({ maxH: 200 }), 5000, air('belly')), null)
})

test('freight is the rate per chargeable kilogram plus the fees', () => {
  near(P.airCost(160, 4.5, 80), 800, 1e-9)
})

test('loose boxes fly even when no box fits the sea pallet', () => {
  const goods = { product: { l: 1400, w: 200, h: 200 }, productKg: 5, padding: 3, style: '0201', caliper: board('eu-c').caliper, gsm: board('eu-c').gsm }
  assert.deepEqual(P.suggest(1, goods, null, input(), true), [])
  const b = P.looseBox(1, goods, null, true)
  assert.ok(b.outside.l > 1400)
  assert.equal(P.planAir(b, input(), 10, air('loose')).packages, 10)
  assert.equal(P.planAir(b, input(), 10, air('belly')), null)
})
