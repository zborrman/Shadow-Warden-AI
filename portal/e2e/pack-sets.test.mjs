// Packages inside packages: whatever the set, the contents must fit and must not overlap.
// Run: node --test e2e/pack-sets.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import ts from 'typescript'

const compile = f => ts.transpileModule(readFileSync(new URL(f, import.meta.url), 'utf8'), { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } }).outputText
const url = js => `data:text/javascript;base64,${Buffer.from(js).toString('base64')}`
const styles = url(compile('../src/lib/packStyles.ts'))
const P = await import(styles)
const looks = url(compile('../src/lib/packLook.ts'))
const K = await import(looks)
const marks = url(compile('../src/lib/packMarks.ts'))
const swap = (js, name, to) => js.replace(new RegExp(`(['"])\\./${name}\\1`), JSON.stringify(to))
const gtin = url(compile('../src/lib/gtin.ts'))
const codes = url(swap(compile('../src/lib/packBarcode.ts'), 'gtin', gtin).replace(/(['"])jsbarcode\1/, JSON.stringify(import.meta.resolve('jsbarcode'))))
const B = await import(codes)
const shapes = url(compile('../src/lib/packShapes.ts'))
const arts = url(swap(swap(swap(swap(compile('../src/lib/packArt.ts'), 'packShapes', shapes), 'packStyles', styles), 'packMarks', marks), 'packBarcode', codes))
const A = await import(arts)
const S = await import(url(swap(compile('../src/lib/packSets.ts'), 'packArt', arts).replace(/(['"])\.\/packStyles\1/, JSON.stringify(styles)).replace(/(['"])\.\/packLook\1/, JSON.stringify(looks))))

let key = 0
const make = d => S.make(d, () => ++key)
const holders = P.PACK_STYLES.filter(s => S.canHold(s.id))
const range = (pts, k) => [Math.min(...pts.map(p => p[k])), Math.max(...pts.map(p => p[k]))]
const SIDES = { tri: 3, pent: 5, hex: 6, oct: 8, hexlid: 6 }
const LIES = ['up', 'turned', 'side', 'end']

/** Checks one level: contents inside the walls, groups apart, room kept. */
function check(s, msg) {
  if (!s.groups.length) return
  const all = []
  for (const g of s.groups) {
    const n = g.pack.pack.count, own = P.foldParts(g.pack.parts).flatMap(f => f.pts).map(g.pack.place)
    for (const k of [0, 1, 2]) {
      const [lo, hi] = range(own, k), d = ['l', 'w', 'h'][k]
      assert.ok(lo >= g.pack.t / 2 - 1e-6 && hi <= g.pack.lying[d] - g.pack.t / 2 + 1e-6, `${msg}: size as it lies, ${d}`)
    }
    for (const i of [0, n.l - 1]) for (const j of [0, n.w - 1]) for (const k of [0, n.h - 1])
      all.push(...own.map(p => [p[0] + g.at[0] + i * g.step.l + s.corner[0], p[1] + g.at[1] + j * g.step.w + s.corner[1], p[2] + g.at[2] + k * g.step.h + s.corner[2]]))
  }
  const shell = P.foldParts(s.parts).flatMap(f => f.pts), gap = s.pack.gap
  const [X0, X1] = range(shell, 0), [Y0, Y1] = range(shell, 1), [Z0] = range(shell, 2)
  const sides = SIDES[s.style.id]
  if (sides) {
    const r = sides < 6 ? s.size.w / 2 / Math.tan(Math.PI / sides) : s.size.w / 2
    const cx = (X0 + X1) / 2, cy = sides % 2 ? Y0 + r + s.t / 2 : (Y0 + Y1) / 2
    for (const [x, y] of all) for (let i = 0; i < sides; i++) {
      const a = -Math.PI / 2 + (2 * Math.PI * i) / sides
      assert.ok((x - cx) * Math.cos(a) + (y - cy) * Math.sin(a) <= r - gap + 1e-3, `${msg}: through side ${i}`)
    }
  } else {
    const [x0, x1] = range(all, 0), [y0, y1] = range(all, 1)
    assert.ok(x1 - x0 + 2 * gap <= s.size.l + 1e-6 && y1 - y0 + 2 * gap <= s.size.w + 1e-6, `${msg}: too wide`)
    assert.ok(x0 >= X0 + gap - 1e-6 && x1 <= X1 - gap + 1e-6 && y0 >= Y0 + gap - 1e-6 && y1 <= Y1 - gap + 1e-6, `${msg}: off centre`)
  }
  const [z0, z1] = range(all, 2)
  assert.ok(z0 >= Z0 + gap && z1 - z0 + 2 * gap <= s.size.h + 1e-6, `${msg}: too high`)
  s.groups.forEach((a, i) => s.groups.slice(i + 1).forEach(b => {
    const apart = ['l', 'w', 'h'].some((d, k) => a.at[k] + a.size[d] <= b.at[k] + 1e-6 || b.at[k] + b.size[d] <= a.at[k] + 1e-6)
    assert.ok(apart, `${msg}: groups overlap`)
  }))
  s.groups.forEach(g => check(g.pack, msg))
}

test('every style that can hold others holds every style, however it lies', () => {
  assert.ok(holders.length >= 20)
  for (const h of holders) for (const c of P.PACK_STYLES) for (const lies of LIES) for (const material of [h.materials[0], h.materials.at(-1)]) {
    const s = S.solve(make({ style: h.id, material, gap: 2, items: [{ style: c.id, lies }] }))
    check(s, `${c.id} ${lies} in ${h.id} ${material}`)
  }
})

test('mixed contents fit in every arrangement, and automatic is never larger', () => {
  const items = [{ style: 'ste', count: [3, 2, 2] }, { style: 'hexlid', size: [0, 90, 40] }, { style: 'tri', lies: 'end', count: [1, 2, 1] }]
  for (const h of holders) {
    const v = layout => {
      const s = S.solve(make({ style: h.id, gap: 3, between: 2, layout, items }))
      check(s, `${h.id} ${layout}`)
      return (s.size.l || s.size.w) * s.size.w * s.size.h
    }
    const each = ['row', 'depth', 'stack'].map(v)
    assert.ok(Math.abs(v('auto') - Math.min(...each)) < 1e-3, h.id)
  }
})

test('ready sets fit, and the counts multiply through the levels', () => {
  assert.equal(new Set(S.SETS.map(s => s.id)).size, S.SETS.length)
  for (const d of S.SETS) {
    const s = S.solve(make(d.pack))
    check(s, d.id)
    assert.ok(S.rows(s).every(r => r.grams > 0 && r.each >= 1), d.id)
  }
  const shelf = S.rows(S.solve(make(S.SETS.find(s => s.id === 'shelf').pack)))
  assert.deepEqual(shelf.map(r => r.each), [1, 4, 48])
})

test('six-sided boxes nest closer than their square outline', () => {
  const s = S.solve(make({ style: 'hexlid', gap: 1, items: [{ style: 'hexlid', size: [0, 100, 40] }] }))
  const inner = s.groups[0].pack.outside.w
  assert.ok(s.size.w >= inner && s.size.w < inner + 4, `${s.size.w} around ${inner}`)
})

test('lifting the contents out keeps every face and clears the box', () => {
  for (const d of S.SETS) {
    const s = S.solve(make(d.pack))
    for (const pull of [0, 0.5, 1]) for (const f of S.scene(s, true, pull)) assert.ok(f.pts.flat().every(Number.isFinite), d.id)
    const own = P.foldParts(s.parts, 1, true), up = S.scene(s, true, 1).slice(own.length)
    assert.ok(range(up.flatMap(f => f.pts), 2)[0] > range(own.flatMap(f => f.pts), 2)[1], d.id)
  }
})

test('mistakes name the package at fault', () => {
  const at = (p, k, re) => assert.throws(() => S.solve(p), e => e.key === k && re.test(e.message))
  const wrong = make({ style: 'rsc', items: [{ style: 'ste', size: [5, 40, 40] }] })
  at(wrong, wrong.items[0].key, /size/)
  const huge = make({ style: 'rsc', items: [{ style: 'gift', count: [20, 1, 1] }] })
  at(huge, huge.key, /1500 mm/)
  const pillow = make({ style: 'pillow', items: [{ style: 'ste' }] })
  at(pillow, pillow.key, /cannot hold/)
  const many = make({ style: 'rsc', items: [{ style: 'ste', count: [20, 20, 20] }] })
  at(many, many.items[0].key, /500 pieces/)
  let deep = { style: 'ste', size: [30, 30, 30] }
  for (let i = 0; i < 5; i++) deep = { style: 'gift', items: [deep] }
  assert.throws(() => S.solve(make(deep)), /levels/)
})

test('editing changes one package only', () => {
  const p = make(S.SETS[0].pack), leaf = p.items[0].items[1]
  assert.equal(S.flat(S.change(p, leaf.key, () => null)).length, S.flat(p).length - 1)
  const other = S.change(p, leaf.key, x => ({ ...x, material: 'white' }))
  assert.equal(S.flat(other).filter((x, i) => x.material !== S.flat(p)[i].material).length, 1)
  for (const x of S.flat(S.recolour(p, ['white', 'we']))) assert.ok(P.PACK_STYLES.find(s => s.id === x.style).materials.includes(x.material))
})

const inside = ([x, y], poly) => poly.reduce((odd, [a, b], i) => { const [c, d] = poly[(i + 1) % poly.length]; return b > y !== d > y && x < ((c - a) * (y - b)) / (d - b) + a ? !odd : odd }, false)

test('a pattern is the same in the picture and in the file', () => {
  const f = { width: 130, height: 90, x0: -37, y0: -61 }, s = 14
  for (const [p] of K.PATTERNS) {
    const shapes = K.patternShapes(p, f, s)
    let on = 0
    for (let i = 0; i < 3000; i++) {
      const x = (i * 0.754877) % 1 * f.width, y = (i * 0.569840) % 1 * f.height
      const want = K.accentAt(p, x + f.x0, y + f.y0, s)
      // A dot is drawn as a twenty-sided shape, so its very edge may differ.
      const edge = [[0.05, 0], [-0.05, 0], [0, 0.05], [0, -0.05]].some(([a, b]) => K.accentAt(p, x + a + f.x0, y + b + f.y0, s) !== want)
      if (!edge) assert.equal(shapes.some(q => inside([x, y], q)), want, `${p} at ${x}, ${y}`)
      on += want
    }
    assert.equal(on > 0, p !== 'none', p)
  }
})

test('print follows the panels: the picture and the blank agree on every style', () => {
  for (const s of P.PACK_STYLES) for (const part of s.build(s.start, 0.5)) {
    const f = P.flatOf(part), out = P.outlines(part)
    // Outlines cover the blank: their area is the area that is weighed, a bag's cord holes aside.
    const area = p => p.reduce((a, [x, y], i) => { const [u, v] = p[(i + 1) % p.length]; return a + x * v - u * y }, 0) / 2
    if (part.flat) assert.ok(Math.abs(Math.abs(area(out[0])) / f.area - 1) < 0.005, s.id)
    for (const [x, y] of out.flat()) assert.ok(x > -0.01 && y > -0.01 && x < f.width + 0.01 && y < f.height + 0.01, s.id)
    if (part.flat) continue
    const faces = P.foldParts([part]), loops = faces.flatMap(q => [q.pts, ...q.holes].map(l => ({ l, q })))
    loops.forEach(({ l, q }, i) => l.forEach((p, j) => {
      const { o, x, y } = q.frame, d = p.map((v, k) => v - o[k]), a = d[0] * x[0] + d[1] * x[1] + d[2] * x[2], b = d[0] * y[0] + d[1] * y[1] + d[2] * y[2]
      const at = [0, 1].map(k => q.ink.o[k] + a * q.ink.x[k] + b * q.ink.y[k] - [f.x0, f.y0][k])
      assert.ok(Math.hypot(at[0] - out[i][j][0], at[1] - out[i][j][1]) < 1e-6, s.id)
    }))
  }
})

test('a blank gets a print page only when something is printed', () => {
  const bare = K.PLAIN, red = { ...bare, outside: '#b91c1c' }, dots = { ...bare, pattern: 'dots' }
  assert.equal(K.needsPrint(bare, [], 0), false)
  // A side set apart but left bare is still bare board.
  assert.equal(K.needsPrint(bare, [{ look: bare }], 0), false)
  for (const [l, sides, n] of [[bare, [], 1], [red, [], 0], [red, [{ look: bare }], 0], [bare, [{ look: red }], 0], [bare, [{ look: bare }, { look: dots }], 0]]) assert.equal(K.needsPrint(l, sides, n), true)
  // The inside has its own page.
  assert.equal(K.needsPrint({ ...bare, inside: '#b91c1c' }, [], 0), false)
})

test('colour schemes are valid and change every package of a set', () => {
  for (const t of K.THEMES) for (const c of [t.look.outside, t.look.inside, t.look.accent]) assert.ok(c === null || K.isColour(c), t.id)
  const p = S.paint(make(S.SETS[1].pack), K.THEMES.find(t => t.id === 'night').look), [a, b, c] = S.flat(p).map(x => x.look.outside)
  assert.ok(a === c && a !== b)
  assert.equal(K.inkOn(K.rgb('#14213d')), '#ffffff')
  assert.equal(K.inkOn(K.rgb('#f5f5f2')), '#1c1917')
  // A half-typed pattern size must not take the set, and with it the field, off the screen.
  const half = { ...p, look: { ...p.look, pattern: 'dots', pitch: null } }
  assert.ok(!K.lookOk(half.look) && S.scene(S.solve(half), true, 1).every(f => f.pitch > 0))
  assert.ok(K.patternShapes('dots', { width: 5000, height: 5000 }, K.pitchOn({ ...K.PLAIN, pattern: 'dots', pitch: 2 }, { width: 5000, height: 5000 })).length < 5000)
})

const picture = { name: 'logo.png', src: 'data:image/png;base64,', w: 300, h: 100 }
const piece = (o = {}) => ({ key: 1, kind: 'image', picture, zone: null, mm: 10, x: 50, y: 50, turn: 0, ...o })

test('text and pictures stay on their panel wherever they are moved', () => {
  for (const s of P.PACK_STYLES) {
    const parts = s.build(s.start, 0.5), zones = P.zones(parts, parts.map(P.flatOf))
    zones.forEach((z, i) => {
      // Only a plain rectangle promises room in its corners.
      if (z.poly.length !== 4 || z.holes.length) return
      const sides = z.poly.map(([x, y], j) => { const [u, v] = z.poly[(j + 1) % 4]; return [u - x, v - y] })
      if (Math.abs(sides[0][0] * sides[1][0] + sides[0][1] * sides[1][1]) > 1e-6 || Math.abs(sides[1][0] * sides[2][0] + sides[1][1] * sides[2][1]) > 1e-6) return
      for (const turn of [0, 90, 180, 270]) for (const share of [0.4, 1]) for (const [x, y] of [[0, 0], [50, 50], [100, 0], [0, 100], [100, 100]]) {
        const a = piece({ zone: P.zoneKey(z), turn, x, y })
        const [p] = A.placeArt([{ ...a, mm: A.sizeFor(a, zones, share) }], zones)
        assert.ok(p.zone === i && p.part === z.part && p.fits, `${s.id} panel ${i + 1}, turn ${turn}, ${x} ${y}`)
        // Never mirrored, and the drawing keeps its proportions.
        const [o, r, d] = [[0, 0], [1, 0], [0, 1]].map(p.at), u = [r[0] - o[0], r[1] - o[1]], v = [d[0] - o[0], d[1] - o[1]]
        assert.ok(Math.abs(u[0] * v[1] - u[1] * v[0] - (p.mm / 100) ** 2) < 1e-9)
        const lean = Math.atan2(u[1], u[0]) - p.angle
        assert.ok(Math.abs(Math.sin(lean)) < 1e-9 && Math.cos(lean) > 0)
      }
    })
  }
})

test('a piece that is too large is reported, and one without a size is left out', () => {
  const parts = P.PACK_STYLES.find(s => s.id === 'ste').build({ l: 60, w: 40, h: 90 }, 0.5), zones = P.zones(parts, parts.map(P.flatOf))
  assert.equal(A.placeArt([piece({ mm: 300 })], zones)[0].fits, false)
  for (const mm of [null, 0, 1501]) assert.deepEqual(A.placeArt([piece({ mm })], zones), [])
  assert.deepEqual(S.solve({ ...make({ style: 'ste' }), art: [piece({ mm: null })] }).prints, [])
  const text = { ...piece(), kind: 'text', text: 'One\n\nThree', font: 'sans', bold: true, italic: false, colour: null }
  assert.equal(A.boxOf(text).h, 300)
  assert.deepEqual(A.placeArt([text], zones)[0].shapes.map(s => s.y), [76, 276])
})

test('print lands on the folded bag and pillow box where the blank has it', () => {
  for (const id of ['bag', 'pillow']) {
    const s = P.PACK_STYLES.find(x => x.id === id), [part] = s.build(s.start, 0.2), f = P.flatOf(part), zones = P.zones([part], [f])
    const faces = P.foldParts([part]).filter(q => q.ink && !q.inner)
    for (const [zi, z] of zones.entries()) {
      const [p] = A.placeArt([piece({ zone: P.zoneKey(z) })], zones), mid = p.at([150, 50])
      const hit = faces.filter(q => {
        const c = P.printOn(q, f)(mid), { o, x, y } = q.frame, on = v => [x, y].map(a => a.reduce((t, w, k) => t + w * (v[k] - o[k]), 0))
        const [a, b] = on(c), pts = q.pts.map(on)
        return a > Math.min(...pts.map(v => v[0])) - 0.01 && a < Math.max(...pts.map(v => v[0])) + 0.01 && b > Math.min(...pts.map(v => v[1])) - 0.01 && b < Math.max(...pts.map(v => v[1])) + 0.01
      })
      assert.ok(hit.length >= 1 && hit.length <= 2, `${id} panel ${zi + 1}: ${hit.length}`)
      if (id === 'bag') {
        // The middle of the print is the middle of the side of the bag, to the thickness of the paper.
        const c = P.printOn(hit[0], f)(mid), k = zi % 2 ? 1 : 0, r = range(hit[0].pts, k)
        assert.ok(Math.abs(c[k] - (r[0] + r[1]) / 2) < 1, `bag panel ${zi + 1}`)
      }
    }
  }
})

test('a set carries the print of each package', () => {
  const set = make(S.SETS[1].pack), inner = S.flat(set)[1]
  const s = S.solve(S.change(set, inner.key, p => ({ ...p, art: [piece()] })))
  assert.equal(s.prints.length, 0)
  assert.equal(s.groups[0].pack.prints.length, 1)
  const faces = S.scene(s, true, 1).filter(f => f.prints.length)
  assert.ok(faces.length && faces.every(f => P.printOn(f, f.blank) || !f.ink))
})

test('every side has a name of its own, as the closed package shows it', () => {
  const names = id => { const p = P.PACK_STYLES.find(s => s.id === id), parts = p.build(p.start, 0.5); return P.zones(parts, parts.map(P.flatOf)).map(z => z.name) }
  for (const s of P.PACK_STYLES) { const n = names(s.id); assert.equal(new Set(n).size, n.length, `${s.id}: ${n}`); assert.ok(n.every(x => /(Front|Back|Left|Right|Top|Bottom)/i.test(x)), s.id) }
  for (const x of ['Front', 'Right', 'Back', 'Left', 'Top', 'Bottom']) assert.ok(names('ste').includes(x), x)
  assert.deepEqual(names('bag'), ['Front', 'Left', 'Back', 'Right'])
  for (const x of ['Front', 'Front right', 'Back right', 'Back', 'Back left', 'Front left']) assert.ok(names('hex').includes(x), x)
})

test('each side can have its own look, in the picture and on the blank', () => {
  const area = p => Math.abs(p.reduce((a, [x, y], i) => { const [u, v] = p[(i + 1) % p.length]; return a + x * v - u * y }, 0)) / 2
  for (const s of P.PACK_STYLES) {
    const parts = s.build(s.start, 0.5), zones = P.zones(parts, parts.map(P.flatOf))
    zones.forEach((z, i) => {
      const key = P.zoneKey(z), look = { ...K.PLAIN, outside: '#ffffff', sides: { [key]: { outside: '#112233', pattern: 'dots', accent: '#445566', pitch: 9 } } }
      const faces = S.dress(P.foldParts(parts), parts, [1, 2, 3], look, 100, [])
      const own = faces.filter(f => f.look.outside === '#112233')
      assert.ok(own.length && own.every(f => f.id === S.faceId(0, key)), `${s.id} side ${i}`)
      assert.ok(faces.some(f => f.look.outside === '#ffffff'), s.id)
      const [r, ...none] = K.ownSides(look, zones, z.part)
      assert.ok(none.length === 0 && r.look.pattern === 'dots')
      assert.ok(area(r.region[0]) >= area(z.poly) - 1e-6, s.id)
      // The filled outline is as large as the folded side.
      if (s.id !== 'pillow') assert.ok(Math.abs(area(r.region[0]) - own.reduce((a, f) => { const { o, x, y } = f.frame, on = f.pts.map(p => [x, y].map(q => q.reduce((t, w, k) => t + w * (p[k] - o[k]), 0))); return a + area(on) }, 0)) / area(r.region[0]) < 0.02, `${s.id} side ${i}`)
    })
  }
  assert.equal(K.lookOk({ ...K.PLAIN, sides: { '0:0': { outside: null, pattern: 'dots', accent: '#445566', pitch: null } } }), false)
})

/** Reads EAN-13 or UPC-A back from the drawn bars, the way a scanner measures them. */
function scan(shapes) {
  const [field, ...bars] = shapes.filter(s => s.k === 'fill'), mod = 0.33 / 25.93 * 100
  const at = bars.map(b => [b.pts[0][0], b.pts[1][0]].map(v => v / mod)), start = at[0][0]
  const bit = i => (at.some(([a, b]) => a - start < i + 0.5 && b - start > i + 0.5) ? '1' : '0')
  const L = ['0001101', '0011001', '0010011', '0111101', '0100011', '0110001', '0101111', '0111011', '0110111', '0001011']
  const R = L.map(s => [...s].map(c => 1 - c).join('')), G = R.map(s => [...s].reverse().join(''))
  const take = i => Array.from({ length: 7 }, (_, j) => bit(i + j)).join('')
  const left = Array.from({ length: 6 }, (_, i) => take(3 + 7 * i)), first = ['LLLLLL', 'LLGLGG', 'LLGGLG', 'LLGGGL', 'LGLLGG', 'LGGLLG', 'LGGGLL', 'LGLGLG', 'LGLGGL', 'LGGLGL']
  return {
    text: first.indexOf(left.map(s => (L.includes(s) ? 'L' : 'G')).join('')) + left.map(s => (L.includes(s) ? L.indexOf(s) : G.indexOf(s))).join('') + Array.from({ length: 6 }, (_, i) => R.indexOf(take(50 + 7 * i))).join(''),
    left: start, right: field.pts[1][0] / mod - at.at(-1)[1],
  }
}

test('shop barcodes read back as typed, with their empty margins', () => {
  for (const [n, left, right] of [['4006381333931', 11, 7], ['5901234123457', 11, 7], ['036000291452', 9, 9]]) {
    const got = scan(B.barcodeShapes('gtin', n))
    assert.equal(got.text, n.padStart(13, '0'))
    assert.ok(got.left >= left - 1e-6 && got.right >= right - 1e-6, n)
    assert.equal(B.barcodeShapes('gtin', n).filter(s => s.k === 'text').map(s => s.text).join(''), n)
    assert.ok(Math.abs(B.barcodeWidth('gtin', n) * 0.2593 - 37.29) < 0.01)
  }
  for (const bad of ['', '4006381333932', '40063813', 'abc', '000000000000']) assert.ok('error' in B.encode('gtin', bad), bad)
  for (const bad of ['', 'x'.repeat(41), 'caf\u00e9']) assert.ok('error' in B.encode('code128', bad), bad)
  const f = B.encode('code128', 'X001ABCDEF')
  assert.ok(f.bits.endsWith('1100011101011') && f.bits.length % 11 === 2)
})

test('a barcode is printed last, only with a good number, and a mark on it is noticed', () => {
  const parts = P.PACK_STYLES.find(s => s.id === 'ste').build({ l: 90, w: 60, h: 120 }, 0.5), zones = P.zones(parts, parts.map(P.flatOf))
  const back = P.zoneKey(zones.find(z => z.name === 'Back'))
  const code = { ...piece({ zone: back, mm: 25.93 }), key: 2, kind: 'barcode', code: 'gtin', value: '4006381333931', picture: undefined }
  const put = A.placeArt([code, piece({ zone: back })], zones)
  assert.deepEqual(put.map(p => p.key), [1, 2])
  assert.ok(put[1].fits && put[1].side === back && A.touch(put[0], put[1]))
  assert.equal(A.touch(A.placeArt([piece({ zone: back, y: 0 })], zones)[0], A.placeArt([{ ...code, y: 100 }], zones)[0]), false)
  assert.equal(A.artOk({ ...code, value: '4006381333932' }), false)
  assert.deepEqual(A.placeArt([{ ...code, value: '' }], zones), [])
})

test('a many-sided package is the smallest one, also around long flat contents', () => {
  const long = [[0, 0], [1100, 0], [1100, 20], [0, 20]]
  assert.ok(Math.abs(S.around(3, long).r - 324.21) < 0.01)
  // No other centre on the axis does better.
  for (const n of [3, 5, 6, 8]) for (const pts of [long, long.map(([x, y]) => [y, x]), long.map(([x, y]) => [x + 40, y - 900])]) {
    const { c, r } = S.around(n, pts)
    for (let y = -2500; y <= 2500; y += 5) {
      const need = Math.max(...Array.from({ length: n }, (_, i) => { const a = -Math.PI / 2 + (2 * Math.PI * i) / n; return Math.max(...pts.map(p => (p[0] - c[0]) * Math.cos(a) + (p[1] - y) * Math.sin(a))) }))
      assert.ok(need >= r - 1e-6, `${n} sides, centre ${y}`)
    }
  }
})

test('automatic skips an arrangement that is over the size limit', () => {
  const two = layout => make({ style: 'rsc', gap: 0, between: 0, layout, items: [{ style: 'ste', size: [800, 100, 100] }, { style: 'ste', size: [800, 100, 100] }] })
  assert.throws(() => S.solve(two('row')), /1500 mm/)
  assert.notEqual(S.solve(two('auto')).layout, 'row')
})

test('contents of a package without a lid stay in view when it is closed', () => {
  const faces = style => { const s = S.solve(make({ style, items: [{ style: 'ste' }] })); return [S.scene(s, false).length, P.foldParts(s.parts).length] }
  for (const id of ['tray', 'hsc', 'bag', 'display']) { const [all, own] = faces(id); assert.ok(all > own, id) }
  for (const id of ['rsc', 'gift', 'drawer']) { const [all, own] = faces(id); assert.equal(all, own, id) }
  // Closed means packed, wherever the lifting slider stands; a tray in a set shows its goods too.
  const tray = S.solve(make({ style: 'tray', items: [{ style: 'ste' }] }))
  assert.deepEqual(S.scene(tray, false, 1).map(f => f.pts), S.scene(tray, false, 0).map(f => f.pts))
  const set = S.solve(make({ style: 'rsc', items: [{ style: 'tray', count: [2, 1, 1], items: [{ style: 'ste' }] }] })), goods = set.groups[0].pack.groups[0].pack.pack.key
  assert.ok(S.scene(set, true, 0).filter(f => f.id.startsWith(`${goods}/`)).length > 0)
})

test('barcodes side by side on a slanted wall do not touch', () => {
  const s = P.PACK_STYLES.find(x => x.id === 'hexlid'), parts = s.build(s.start, 0.5), zones = P.zones(parts, parts.map(P.flatOf))
  const slanted = zones.find(z => Math.abs(Math.sin(2 * z.angle)) > 0.5)
  const code = (key, x) => ({ key, kind: 'barcode', code: 'gtin', value: '4006381333931', zone: P.zoneKey(slanted), mm: 25.93, x, y: 50, turn: 0 })
  const hit = (a, b) => { const p = A.placeArt([code(1, a), code(2, b)], zones); return A.touch(p[0], p[1]) }
  assert.equal(hit(0, 100), false)
  assert.ok(hit(0, 50) && hit(40, 60) && hit(50, 50))
})

test('print that no side can take is reported', () => {
  const [part] = P.PACK_STYLES.find(s => s.id === 'bag').build({ l: 30, w: 30, h: 30 }, 0.2), zones = P.zones([part], [P.flatOf(part)])
  assert.equal(zones.length, 0)
  assert.equal(A.dropped([piece()], A.placeArt([piece()], zones)), true)
  assert.equal(A.dropped([], []), false)
})

test('the pillow box is one unbroken sheet around its curve', () => {
  const s = P.PACK_STYLES.find(x => x.id === 'pillow'), [part] = s.build(s.start, 0.2), f = P.flatOf(part)
  const skins = P.foldParts([part]).filter(q => q.ink)
  for (const q of skins) {
    // Both ink and panel face the same way, so nothing is printed in mirror writing.
    const { x, y } = q.ink, n = [q.frame.x[1] * q.frame.y[2] - q.frame.x[2] * q.frame.y[1], 0, q.frame.x[0] * q.frame.y[1] - q.frame.x[1] * q.frame.y[0]]
    assert.ok(x[0] * y[1] - x[1] * y[0] < 0 && (q.panel ? n[2] > 0 : n[2] < 0))
  }
  // Walk down the blank: the place on the box never jumps, and at the shared crease it is the far edge.
  const at = v => { const q = skins.find(k => v >= k.ink.o[1] - 1e-9 && v <= k.ink.o[1] + k.ink.y[1] * Math.hypot(k.pts[2][1] - k.pts[1][1], k.pts[2][2] - k.pts[1][2]) + 1e-9); return P.printOn(q, f)([f.width / 2, v - f.y0]) }
  const total = Math.max(...skins.map(q => q.ink.o[1] + q.ink.y[1] * Math.hypot(q.pts[2][1] - q.pts[1][1], q.pts[2][2] - q.pts[1][2])))
  // Print on the top reads from the front: its upper edge points to the back.
  const zones = P.zones([part], [f]), top = zones.find(z => z.side === 'Top'), [p] = A.placeArt([piece({ zone: P.zoneKey(top) })], zones)
  assert.ok(at(p.at([150, 0])[1] + f.y0)[1] > at(p.at([150, 100])[1] + f.y0)[1])
  let last = at(0)
  for (let i = 1; i <= 400; i++) { const p = at((total * i) / 400); assert.ok(Math.hypot(p[1] - last[1], p[2] - last[2]) < (total / 400) * 1.5, `jump at ${i}`); last = p }
  assert.ok(Math.abs(at(total / 2)[1] - s.start.w) < 1e-6 && Math.abs(at(total)[1]) < 1e-6)
})
