// Thirty common package styles as parametric blanks. Pure geometry: no imports, millimetres.
// A blank is a tree of panels joined at creases. Laid flat it gives the cut and crease lines,
// folded it gives the 3D view, so the drawing and the preview cannot disagree.
// Sizes between creases are the inside size plus one board thickness: a first draft for the
// maker, not a finished tool. Design notes: docs/packaging-planner-plan.md.

export type Pt = [number, number]
export type V3 = [number, number, number]
export type Seg = [number, number, number, number]
/** A child sits on `at`, a segment of the parent with the outside on its left. In the child's own
 *  coordinates that segment runs along x from 0 and the panel lies at y > 0. */
export type Kid = { at: [Pt, Pt]; fold: number; p: Panel; lid?: boolean }
export type Panel = { poly: Pt[]; holes?: Pt[][]; kids?: Kid[]; /** Tucked or glued out of sight: no print. */ inner?: boolean }
/** Where a panel lies on the blank: its corner and its two directions, for print that runs across creases. */
export type Ink = { o: Pt; x: Pt; y: Pt }
type Frame = { o: V3; x: V3; y: V3 }
export type Face = { pts: V3[]; holes: V3[][]; edges: boolean; inner?: boolean; frame?: Frame; part?: number; panel?: number; ink?: Ink }
export type Part = {
  name: string
  root: Panel
  /** Where the part stands when assembled, and how far it moves when the package is opened. */
  frame: Frame; open?: V3
  /** Turn the flat drawing a quarter so a tube reads left to right. */
  turn?: boolean
  /** Blanks that a rigid fold tree cannot describe: curved creases, folded gussets. */
  flat?: { cut: Seg[]; crease: Seg[]; area: number; outline: Pt[] }
  /** How far the panels of `root` lie from their place on a `flat` blank. */
  inkAt?: number
  mesh?: (fold: number) => Face[]
  /** Printable areas of a `flat` blank, in its own coordinates, upright as drawn. */
  areas?: Pt[][]
  /** The whole side around each of those areas. */
  regions?: Pt[][]
}
export type Size = { l: number; w: number; h: number }
export type Group = 'Shipping' | 'Cartons' | 'Drawer boxes' | 'Many-sided' | 'Kraft and gift'
export type PackStyle = {
  id: string; name: string; group: Group; note: string
  /** Fields the seller fills in. A missing one is not used by this style. */
  fields: Partial<Record<keyof Size, string>>
  start: Size
  materials: string[]
  build: (s: Size, t: number) => Part[]
  /** Why this size cannot be made, when it cannot. */
  problem?: (s: Size) => string | null
}

export type Material = { id: string; name: string; t: number; gsm: number; color: [number, number, number] }
const KRAFT: [number, number, number] = [201, 158, 112]
const WHITE: [number, number, number] = [240, 236, 228]
/** Typical thickness and weight. The supplier's data sheet wins. */
export const MATERIALS: Material[] = [
  { id: 'paper', name: 'Kraft paper, 120 g/m²', t: 0.16, gsm: 120, color: KRAFT },
  { id: 'kraft', name: 'Kraft card, 350 g/m²', t: 0.5, gsm: 350, color: KRAFT },
  { id: 'white', name: 'White card, 350 g/m²', t: 0.45, gsm: 350, color: WHITE },
  { id: 'e', name: 'Kraft corrugated, E flute', t: 1.6, gsm: 450, color: KRAFT },
  { id: 'we', name: 'White corrugated, E flute', t: 1.6, gsm: 450, color: WHITE },
  { id: 'b', name: 'Kraft corrugated, B flute', t: 3, gsm: 550, color: KRAFT },
  { id: 'c', name: 'Kraft corrugated, C flute', t: 4, gsm: 600, color: KRAFT },
]

// ---------------------------------------------------------------- building blocks

const clamp = (v: number, lo: number, hi: number) => Math.max(lo, Math.min(hi, v))
const rect = (a: number, b: number): Pt[] => [[0, 0], [a, 0], [a, b], [0, b]]
type Side = 'top' | 'right' | 'bottom' | 'left'
/** Edge of an a × b panel, shortened by `i` at both ends. */
const edge = (a: number, b: number, side: Side, i = 0): [Pt, Pt] =>
  side === 'top' ? [[i, b], [a - i, b]] : side === 'right' ? [[a, b - i], [a, i]]
    : side === 'bottom' ? [[a - i, 0], [i, 0]] : [[0, i], [0, b - i]]
const kid = (at: [Pt, Pt], fold: number, p: Panel, lid = false): Kid => ({ at, fold, p, lid })
/** Tab of depth d on an edge of length n, cut back by c0 and c1 at its ends. */
const tab = (n: number, d: number, c0 = Math.min(n / 4, d * 0.4), c1 = c0): Panel => ({ inner: true, poly: [[0, 0], [n, 0], [n - c1, d], [c0, d]] })
const circle = (x: number, y: number, r: number, k = 24): Pt[] =>
  Array.from({ length: k }, (_, i) => [x + r * Math.cos((2 * Math.PI * i) / k), y + r * Math.sin((2 * Math.PI * i) / k)])
const slotHole = (x: number, y: number, len: number, r: number): Pt[] =>
  Array.from({ length: 26 }, (_, i) => {
    const a = (Math.PI * (i % 13)) / 12 + (i < 13 ? 0 : Math.PI)
    return [x + r * Math.cos(a), y + (i < 13 ? 1 : -1) * (len / 2 - r) + r * Math.sin(a)]
  })
const glue = (n: number) => clamp(n * 0.4, 8, 30)

const LYING: Frame = { o: [0, 0, 0], x: [1, 0, 0], y: [0, 1, 0] }
const STANDING: Frame = { o: [0, 0, 0], x: [0, 0, -1], y: [-1, 0, 0] }
const at = (x: number, y: number, z: number): Frame => ({ ...LYING, o: [x, y, z] })
/** Upside down, so a tray becomes a lid. */
const over = (x: number, y: number, z: number): Frame => ({ o: [x, y, z], x: [1, 0, 0], y: [0, -1, 0] })

type End = Panel | null
/** A tube: panels side by side, closed by a glue tab. x runs along the tube, x = 0 is its top. */
function tube(sides: number[], len: number, fold: number, make: (i: number) => {
  poly?: Pt[]; holes?: Pt[][]; top?: End; bottom?: End; inset?: number
} = () => ({})): Panel {
  const build = (i: number): Panel => {
    const b = sides[i], m = make(i), inset = m.inset ?? 0
    const kids: Kid[] = [i + 1 < sides.length
      ? kid(edge(len, b, 'top'), fold, build(i + 1))
      : kid(edge(len, b, 'top'), fold, tab(len, clamp(sides[0] * 0.3, 6, 35)))]
    if (m.top) kids.push(kid(edge(len, b, 'left', inset), 90, m.top, true))
    if (m.bottom) kids.push(kid(edge(len, b, 'right', inset), 90, m.bottom))
    return { poly: m.poly ?? rect(len, b), holes: m.holes, kids }
  }
  return build(0)
}

const tongue = (a: number, d: number): Panel => ({ inner: true, poly: [[0, 0], [a, 0], [a, d * 0.4], [a - Math.min(d * 0.6, a * 0.3), d], [Math.min(d * 0.6, a * 0.3), d], [0, d * 0.4]] })
const tuckLid = (a: number, d: number): Panel => ({ poly: rect(a, d), kids: [kid(edge(a, d, 'top', 0.5), 90, tongue(a - 1, clamp(d * 0.35, 5, 20)))] })
const dust = (a: number, half: number): Panel => tab(a, Math.min(half * 0.9, a * 0.75), a * 0.08, a * 0.08)

/** Tray with glued corners. Walls may differ in height. */
function tray(l: number, w: number, h: number, extra: { holes?: Pt[][]; frontHoles?: Pt[][]; back?: Kid[] } = {}): Panel {
  const g = Math.min(glue(h), w * 0.45)
  const long = (more: Kid[] = [], holes?: Pt[][]): Panel => ({
    poly: rect(l, h), holes, kids: [kid(edge(l, h, 'left'), 90, tab(h, g)), kid(edge(l, h, 'right'), 90, tab(h, g)), ...more],
  })
  return {
    poly: rect(l, w), holes: extra.holes, kids: [
      kid(edge(l, w, 'top'), 90, long(extra.back)), kid(edge(l, w, 'bottom'), 90, long()),
      kid(edge(l, w, 'left'), 90, { poly: rect(w, h) }), kid(edge(l, w, 'right'), 90, { poly: rect(w, h), holes: extra.frontHoles }),
    ],
  }
}

/** Regular polygon, counter-clockwise, first side on the x axis. */
export function polygon(n: number, s: number): Pt[] {
  const out: Pt[] = [[0, 0]]
  for (let i = 0; i < n - 1; i++) {
    const a = (2 * Math.PI * i) / n, [x, y] = out[i]
    out.push([x + s * Math.cos(a), y + s * Math.sin(a)])
  }
  return out
}
const sideOf = (n: number, across: number) => across * Math.tan(Math.PI / n)

function polyTray(n: number, s: number, h: number): Panel {
  const v = polygon(n, s), g = Math.min(glue(s), h * 0.8)
  // The gap between two flat walls is 360/n wide, so the tab is cut back at the base.
  const back = Math.min(h * 0.6, (g / Math.tan((2 * Math.PI) / n)) * 1.15)
  return {
    poly: v,
    kids: v.map((p, i) => kid([v[(i + 1) % n], p], 90, {
      poly: rect(s, h), kids: [kid(edge(s, h, 'right'), 360 / n, tab(h, Math.min(g, (h * 0.6 * Math.tan((2 * Math.PI) / n)) / 1.15), h * 0.08, back))],
    })),
  }
}

/** Many-sided tube with a polygon lid at both ends. */
function polyBox(n: number, s: number, len: number): Panel {
  const v = polygon(n, s), mid = Math.floor(n / 2), d = clamp(s * 0.35, 5, 18)
  const far = n % 2 ? [(n - 1) / 2, (n + 1) / 2] : [n / 2]
  const cap = (): Panel => ({ poly: v, kids: far.map(i => kid([v[(i + 1) % n], v[i]], 90, tab(s, d, d * 0.8, d * 0.8))) })
  return tube(Array(n).fill(s), len, 360 / n, i => {
    if (i === mid) return { top: cap(), bottom: cap() }
    const gap = Math.min((i - mid + n) % n, (mid - i + n) % n)
    if (gap < 2 || far.includes((i - mid + n) % n)) return {}
    return { top: tab(s, d * 1.5, s * 0.2), bottom: tab(s, d * 1.5, s * 0.2) }
  })
}

/** Wall that rolls over into a second, inner wall. */
const rolled = (a: number, h: number, r: number, t: number, inset: number, kids: Kid[] = [], inner?: Pt[]): Panel => ({
  poly: rect(a, h), kids: [...kids, kid(edge(a, h, 'top'), 90, {
    poly: rect(a, r), kids: [kid(edge(a, r, 'top', inset), 90, { inner: true, poly: inner ?? rect(a - 2 * inset, h - t) })],
  })],
})

const four = (l: number, w: number) => [l, w, l, w]
function carton(s: Size, t: number, make: Parameters<typeof tube>[3], len = s.h + 2 * t): Part[] {
  return [{ name: 'Box', root: tube(four(s.l + t, s.w + t), len, 90, make), frame: STANDING, turn: true }]
}
/** Slotted box: every panel ends in a flap. */
const slotted = (s: Size, t: number, top: boolean, bottom: boolean, reach: number, len: number) => {
  const slot = t + 3
  return carton(s, t, i => {
    const a = (i % 2 ? s.w : s.l) + t - slot
    // End flaps never reach past the opposite end.
    const flap = () => ({ poly: rect(a, Math.min((s.w + t) * reach, i % 2 ? s.l : Infinity)) })
    return { inset: slot / 2, top: top ? flap() : null, bottom: bottom ? flap() : null }
  }, len)
}
/** Tuck carton. Lids sit on panel `a` at the top and panel `b` at the bottom. */
const tuck = (s: Size, t: number, a: number, b: number, front: { poly?: Pt[]; holes?: Pt[][] } = {}, back: { poly?: Pt[]; holes?: Pt[][] } = {}, bottom?: (i: number) => End) => {
  const l = s.l + t, w = s.w + t
  return carton(s, t, i => ({
    ...(i === 0 ? front : i === 2 ? back : {}),
    top: i % 2 ? dust(w, l / 2) : i === a ? tuckLid(l, w) : null,
    bottom: bottom ? bottom(i) : i % 2 ? dust(w, l / 2) : i === b ? tuckLid(l, w) : null,
  }))
}

/** Sleeve and tray sizes that slide into each other. */
function drawer(s: Size, t: number, o: { notch?: boolean; pull?: boolean; rolledWalls?: boolean; two?: boolean }): Part[] {
  const r = o.rolledWalls ? 2 * t : 0
  const l = s.l + 2 * r + t, w = s.w + 2 * r + t, h = s.h + t
  const ease = 1 + t, W = w + 2 * ease, H = h + 2 * ease, len = (o.two ? 2 : 1) * (l + t)
  // Opposite cuts always leave at least 30% of the sleeve between them.
  const n = Math.min(clamp(W * 0.13, 6, 15), len * 0.35)
  const arc = (x: number, y: number, dir: 1 | -1): Pt[] =>
    Array.from({ length: 13 }, (_, i) => { const a = (Math.PI * i) / 12; return [x + dir * n * Math.sin(a), y - dir * n * Math.cos(a)] as Pt })
  // Half circles at both open ends of the top and bottom panels.
  const notched: Pt[] = [[0, 0], [len, 0], ...arc(len, W / 2, -1).reverse(), [len, W], [0, W], ...arc(0, W / 2, 1).reverse()]
  const base = (): Panel => {
    const hole = o.pull ? [circle(w / 2, h / 2, clamp(h * 0.12, 2, 8))] : undefined
    if (!o.rolledWalls) return tray(l, w, h, { frontHoles: hole })
    const g = Math.min(glue(h), w * 0.45)
    const ends = [kid(edge(l, h, 'left'), 90, tab(h, g)), kid(edge(l, h, 'right'), 90, tab(h, g))]
    return { poly: rect(l, w), kids: [
      kid(edge(l, w, 'top'), 90, rolled(l, h, r, t, r + t, ends)), kid(edge(l, w, 'bottom'), 90, rolled(l, h, r, t, r + t, ends)),
      kid(edge(l, w, 'left'), 90, rolled(w, h, r, t, t)), kid(edge(l, w, 'right'), 90, rolled(w, h, r, t, t)),
    ] }
  }
  const sleeve = tube([W, H, W, H], len, 90, i => (o.notch && i % 2 === 0 ? { poly: notched } : {}))
  const parts: Part[] = [{ name: 'Sleeve', root: sleeve, frame: LYING, turn: true }]
  if (o.two) parts.push({ name: 'Left drawer', root: base(), frame: at(t / 2, ease, ease), open: [-l * 0.5, 0, 0] })
  parts.push({ name: o.two ? 'Right drawer' : 'Drawer', root: base(), frame: at(len - l - t / 2, ease, ease), open: [l * 0.5, 0, 0] })
  return parts
}

function lidAndBase(s: Size, t: number, lidH: number): Part[] {
  const l = s.l + t, w = s.w + t, h = s.h + t / 2, e = t + 0.5
  return [
    { name: 'Base', root: tray(l, w, h), frame: LYING },
    { name: 'Lid', root: tray(l + 2 * e, w + 2 * e, lidH + t), frame: over(-e, w + e, h + t), open: [0, 0, lidH + s.h * 0.35] },
  ]
}

function pillow(s: Size, t: number): Part[] {
  // The flat side is the arc over a lens of width w and height h.
  const k = Math.max(s.h / 2, 1), R = (s.w * s.w) / 4 / (2 * k) + k / 2
  const arcW = k >= s.w / 2 ? (Math.PI * s.w) / 2 : 2 * R * Math.asin(Math.min(1, s.w / 2 / R))
  const d = k + t, N = 24, l = s.l + t
  const bow = (x: number, dir: number, y0: number): Seg[] => Array.from({ length: N }, (_, i) => {
    const p = (j: number): Pt => [x + dir * d * 4 * (j / N) * (1 - j / N), y0 + (arcW * j) / N]
    return [...p(i), ...p(i + 1)] as Seg
  })
  const g = clamp(arcW * 0.15, 8, 15), cut: Seg[] = [], crease: Seg[] = []
  for (const y of [0, arcW]) {
    cut.push(...bow(d, -1, y), ...bow(d + l, 1, y))
    crease.push(...bow(d, 1, y), ...bow(d + l, -1, y))
  }
  crease.push([d, arcW, d + l, arcW], [d, 2 * arcW, d + l, 2 * arcW])
  cut.push([d, 0, d + l, 0], [d, 2 * arcW, d + 5, 2 * arcW + g], [d + 5, 2 * arcW + g, d + l - 5, 2 * arcW + g], [d + l - 5, 2 * arcW + g, d + l, 2 * arcW])
  // Two panels with bowed ends (a parabola covers two thirds of its box) and the glue flap.
  const area = 2 * arcW * (l + (4 / 3) * d) + g * (l - 5)
  const curve = (x: number, dir: number, y0: number) => bow(x, dir, y0).map(([a, b]): Pt => [a, b])
  const outline: Pt[] = [...curve(d + l, 1, 0), ...curve(d + l, 1, arcW), [d + l, 2 * arcW], [d + l - 5, 2 * arcW + g], [d + 5, 2 * arcW + g],
    ...[...curve(d, -1, 0), ...curve(d, -1, arcW), [d, 2 * arcW] as Pt].reverse()]
  const mesh = (f: number): Face[] => {
    const faces: Face[] = [], q = (j: number) => 4 * (j / N) * (1 - j / N)
    const pt = (j: number, end: number, up: number): V3 => [end ? l - d * q(j) : d * q(j), (s.w * j) / N, k + up * k * f * q(j)]
    // Print follows the curve: each strip knows its place on the blank.
    const skin = (j: number, up: number): Pick<Face, 'frame' | 'ink' | 'panel'> => {
      const a = pt(j, 0, up), b = pt(j + 1, 0, up), n = Math.hypot(b[1] - a[1], b[2] - a[2])
      // The bottom hangs on the far edge of the top, so there the blank runs back towards the front.
      const from = up > 0 ? a : b, dir = up / n
      return { panel: up > 0 ? 0 : 1, frame: { o: [0, from[1], from[2]], x: [-1, 0, 0], y: [0, (b[1] - a[1]) * dir, (b[2] - a[2]) * dir] },
        ink: { o: [d, up > 0 ? (arcW * j) / N : arcW + (arcW * (N - 1 - j)) / N], x: [-1, 0], y: [0, arcW / N / n] } }
    }
    for (let j = 0; j < N; j++) {
      for (const up of [1, -1]) faces.push({ pts: [pt(j, 0, up), pt(j, 1, up), pt(j + 1, 1, up), pt(j + 1, 0, up)], holes: [], edges: false, ...skin(j, up) })
      for (const end of [0, 1]) faces.push({ pts: [pt(j, end, 1), pt(j, end, -1), pt(j + 1, end, -1), pt(j + 1, end, 1)], holes: [], edges: false })
    }
    return faces
  }
  return [{ name: 'Box', root: { poly: rect(l, 2 * arcW) }, frame: LYING, flat: { cut, crease, area, outline }, mesh,
    regions: [0, arcW].map(y => [...curve(d + l, 1, y), [d + l, y + arcW], [d, y + arcW], ...curve(d, -1, y).reverse()] as Pt[]),
    areas: [0, 1].map(i => rect(l - 2 * d, arcW * 0.8).map(([x, y]) => [x + 2 * d, y + arcW * (i + 0.1)] as Pt)) }]
}

function bag(s: Size, t: number): Part[] {
  const { l, w, h } = s, base = w / 2 + 15, g = 20, sheet = h + base
  const xs = [g, g + l, g + l + w, g + 2 * l + w, g + 2 * (l + w)]
  const cut: Seg[] = [[0, 0, xs[4], 0], [xs[4], 0, xs[4], sheet], [xs[4], sheet, 0, sheet], [0, sheet, 0, 0]]
  const crease: Seg[] = [...xs.slice(0, 4).map(x => [x, 0, x, sheet] as Seg), [0, h, xs[4], h], [0, h - w / 2, xs[4], h - w / 2]]
  for (const x of [xs[1], xs[3]]) crease.push([x + w / 2, 0, x + w / 2, sheet], [x, h, x + w / 2, h - w / 2], [x + w / 2, h - w / 2, x + w, h])
  const y = clamp(h * 0.12, 6, 30), gap = l * 0.18
  const holes = [circle(y, l / 2 - gap, 3), circle(y, l / 2 + gap, 3)]
  for (const x0 of [xs[0], xs[2]]) for (const c of [l / 2 - gap, l / 2 + gap]) {
    const p = circle(x0 + c, y, 3)
    p.forEach((a, i) => cut.push([...a, ...p[(i + 1) % p.length]] as Seg))
  }
  const root = tube(four(l + t, w + t), h, 90, i => ({
    holes: i % 2 ? undefined : holes, bottom: { poly: rect((i % 2 ? w : l) + t, Math.min((w + t) / 2, i % 2 ? l : Infinity)) },
  }))
  return [{ name: 'Bag', root, frame: STANDING, turn: true, inkAt: g, flat: { cut, crease, area: xs[4] * sheet - 4 * polyArea(circle(0, 0, 3)), outline: rect(xs[4], sheet) },
    regions: [0, 1, 2, 3].map(i => [[xs[i], 0], [xs[i + 1], 0], [xs[i + 1], h], [xs[i], h]] as Pt[]),
    areas: [0, 1, 2, 3].map(i => [[xs[i], 40], [xs[i + 1], 40], [xs[i + 1], h], [xs[i], h]] as Pt[]) }]
}

// ---------------------------------------------------------------- the styles

const LWH = { l: 'Inside length', w: 'Inside width', h: 'Inside height' }
const CARD = ['kraft', 'white', 'e', 'we']
const BOX = ['b', 'c', 'e', 'we']
const def = (id: string, group: Group, name: string, note: string, start: [number, number, number], materials: string[],
  build: PackStyle['build'], fields: PackStyle['fields'] = LWH, problem?: PackStyle['problem']): PackStyle =>
  ({ id, group, name, note, start: { l: start[0], w: start[1], h: start[2] }, materials, build, fields, problem })

export const PACK_STYLES: PackStyle[] = [
  def('rsc', 'Shipping', 'Slotted shipping box', 'FEFCO 0201. Outer flaps meet in the middle. Tape or glue it shut.', [300, 200, 150], BOX,
    (s, t) => slotted(s, t, true, true, 0.5, s.h + 2 * t)),
  def('fol', 'Shipping', 'Full overlap box', 'FEFCO 0203. Outer flaps cover the whole box, for a stronger top and bottom.', [350, 150, 200], BOX,
    (s, t) => slotted(s, t, true, true, 1, s.h + 3 * t)),
  def('hsc', 'Shipping', 'Half slotted box', 'FEFCO 0200. Open top, for a separate lid or for picking.', [300, 200, 150], BOX,
    (s, t) => slotted(s, t, false, true, 0.5, s.h + t)),
  def('telescope', 'Shipping', 'Telescope box', 'Two trays, the lid as deep as the base. Good for flat, heavy goods.', [300, 220, 60], BOX,
    (s, t) => lidAndBase(s, t, s.h)),
  def('mailer', 'Shipping', 'Mailer box', 'Rolled double side walls and a front tuck. Needs no tape or glue.', [250, 180, 70], ['e', 'we', 'b'], (s, t) => {
    const r = 2 * t, l = s.l + 2 * r + t, w = s.w + t, h = s.h + t, a = w - 2 * t, d = h - t
    const inner: Pt[] = [[0, 0], [a, 0], [a, d], [a * 0.75, d], [a * 0.75, d + t], [a * 0.6, d + t], [a * 0.6, d], [a * 0.4, d], [a * 0.4, d + t], [a * 0.25, d + t], [a * 0.25, d], [0, d]]
    const slot = (x: number, y0: number, y1: number): Pt[] => [[x, y0], [x + t * 1.2, y0], [x + t * 1.2, y1], [x, y1]]
    const slots = [r - 0.6 * t, l - r - 0.6 * t].flatMap(x => [[0.25, 0.4], [0.6, 0.75]].map(([p, q]) => slot(x, t + a * p - 0.5, t + a * q + 0.5)))
    const g = Math.min(glue(h) * 1.3, w * 0.4)
    const ends = () => [kid(edge(l, h, 'left'), 90, tab(h, g)), kid(edge(l, h, 'right'), 90, tab(h, g))]
    const lid: Panel = { poly: rect(l, w + t), kids: [kid(edge(l, w + t, 'top', r + t), 90, tongue(l - 2 * (r + t), h * 0.85))] }
    return [{ name: 'Box', frame: LYING, root: { poly: rect(l, w), holes: slots, kids: [
      kid(edge(l, w, 'top'), 90, { poly: rect(l, h), kids: [...ends(), kid(edge(l, h, 'top'), 90, lid, true)] }),
      kid(edge(l, w, 'bottom'), 90, { poly: rect(l, h), kids: ends() }),
      kid(edge(l, w, 'left'), 90, rolled(w, h, r, t, t, [], inner)), kid(edge(l, w, 'right'), 90, rolled(w, h, r, t, t, [], inner)),
    ] } }]
  }),
  def('wrap', 'Shipping', 'Cross wrap folder', 'One piece folds around a book, a frame or a flat product.', [300, 220, 30], ['e', 'we', 'b'], (s, t) => {
    const l = s.l + t, w = s.w + t, h = s.h + t
    const arm = (a: number, d: number, lid: boolean): Panel => ({ poly: rect(a, h), kids: [kid(edge(a, h, 'top'), 90, { poly: rect(a, d) }, lid)] })
    return [{ name: 'Folder', frame: LYING, root: { poly: rect(l, w), kids: [
      kid(edge(l, w, 'left'), 90, arm(w, l * 0.3, true)), kid(edge(l, w, 'right'), 90, arm(w, l * 0.3, true)),
      kid(edge(l, w, 'top'), 90, arm(l, w / 2, true)), kid(edge(l, w, 'bottom'), 90, arm(l, w / 2, true)),
    ] } }]
  }),
  def('tray', 'Shipping', 'Open tray', 'Glued corners and no lid. For shelf-ready packs under film.', [380, 250, 60], [...BOX, 'kraft'],
    (s, t) => [{ name: 'Tray', root: tray(s.l + t, s.w + t, s.h + t / 2), frame: LYING }]),

  def('ste', 'Cartons', 'Straight tuck carton', 'Both lids close from the same side, so the front shows no edge.', [70, 40, 130], CARD, (s, t) => tuck(s, t, 2, 2)),
  def('rte', 'Cartons', 'Reverse tuck carton', 'Lids close from opposite sides. Usually nests better on the sheet.', [70, 40, 130], CARD, (s, t) => tuck(s, t, 2, 0)),
  def('seal', 'Cartons', 'Seal end carton', 'Glued top and bottom, for food and machine filling.', [140, 50, 200], CARD, (s, t) => {
    const l = s.l + t, w = s.w + t
    return carton(s, t, i => { const f = () => (i % 2 ? dust(w, l / 2) : { poly: rect(l, w * (i ? 0.95 : 0.75)) }); return { top: f(), bottom: f() } })
  }),
  def('snap', 'Cartons', 'Snap-lock bottom carton', 'The bottom locks by hand and carries more weight than a tuck.', [90, 70, 160], CARD, (s, t) => {
    const l = s.l + t, w = s.w + t
    const ears: Pt[] = [[0, 0], [l, 0], [l, w * 0.75], [l * 0.76, w * 0.75], [l * 0.76, w * 0.5], [l * 0.24, w * 0.5], [l * 0.24, w * 0.75], [0, w * 0.75]]
    const key: Pt[] = [[0, 0], [l, 0], [l * 0.97, w * 0.5], [l * 0.74, w * 0.5], [l * 0.74, w * 0.75], [l * 0.26, w * 0.75], [l * 0.26, w * 0.5], [l * 0.03, w * 0.5]]
    return tuck(s, t, 2, 0, {}, {}, i => (i % 2 ? tab(w, Math.min(l * 0.45, w * 0.5), w * 0.05, w * 0.4) : { poly: i ? key : ears }))
  }),
  def('hang', 'Cartons', 'Hang tab carton', 'The back panel runs up into a header with a slot for a shop hook.', [70, 30, 120], ['kraft', 'white'], (s, t) => {
    const len = s.h + 2 * t, l = s.l + t, up = clamp(s.l * 0.45, 22, 45)
    return tuck(s, t, 0, 0, {}, { poly: [[-up + 6, 0], [0, 0], [len, 0], [len, l], [0, l], [-up + 6, l], [-up, l - 6], [-up, 6]], holes: [slotHole(-up / 2, l / 2, Math.min(32, l * 0.6), 4)] })
  }),
  def('window', 'Cartons', 'Window carton', 'A straight tuck carton with an opening in front. Film is glued inside.', [100, 50, 150], ['kraft', 'white'], (s, t) => {
    const len = s.h + 2 * t, l = s.l + t, m = clamp(Math.min(l, len) * 0.18, 5, 25)
    return tuck(s, t, 2, 2, { holes: [[[m, m], [len - m, m], [len - m, l - m], [m, l - m]]] })
  }),
  def('display', 'Cartons', 'Counter display', 'Low front, sloping sides and a header for your print.', [160, 120, 100], ['kraft', 'white', 'e', 'we'], (s, t) => {
    const l = s.l + t, w = s.w + t, h = s.h + t, lo = h * 0.4, up = h + clamp(h * 0.6, 20, 120)
    const g = Math.min(glue(lo), w * 0.3), drop = (g * (h - lo)) / w + 1
    const front: Panel = { poly: rect(l, lo), kids: [kid(edge(l, lo, 'left'), 90, tab(lo, g)), kid(edge(l, lo, 'right'), 90, tab(lo, g))] }
    const back: Panel = { poly: [[0, 0], [l, 0], [l, h], [l, up - 10], [l - 10, up], [10, up], [0, up - 10], [0, h]],
      kids: [kid([[0, 0], [0, h]], 90, tab(h, g, 2, drop)), kid([[l, h], [l, 0]], 90, tab(h, g, drop, 2))] }
    return [{ name: 'Display', frame: LYING, root: { poly: rect(l, w), kids: [
      kid(edge(l, w, 'top'), 90, back), kid(edge(l, w, 'bottom'), 90, front),
      kid(edge(l, w, 'left'), 90, { poly: [[0, 0], [w, 0], [w, h], [0, lo]] }), kid(edge(l, w, 'right'), 90, { poly: [[0, 0], [w, 0], [w, lo], [0, h]] }),
    ] } }]
  }),

  def('drawer', 'Drawer boxes', 'Drawer box', 'A tray that slides out of a sleeve, like a matchbox.', [120, 80, 30], CARD, (s, t) => drawer(s, t, {})),
  def('notch', 'Drawer boxes', 'Drawer box with thumb cut', 'Half-round cuts in the sleeve let a finger push the tray.', [120, 80, 30], CARD, (s, t) => drawer(s, t, { notch: true })),
  def('ribbon', 'Drawer boxes', 'Drawer box with ribbon pull', 'Double walls for a gift feel. The ribbon goes through the hole in front.', [140, 100, 45], CARD, (s, t) => {
    const parts = drawer(s, t, { rolledWalls: true })
    // The hole goes through both layers of the front wall.
    const outer = parts[1].root.kids![3].p, inner = outer.kids![0].p.kids![0].p
    const W = outer.poly[1][0], H = outer.poly[2][1], c = clamp(H * 0.1, 2, 6)
    outer.holes = [circle(W / 2, H * 0.55, c)]
    inner.holes = [circle(inner.poly[1][0] / 2, H * 0.45, c)]
    return parts
  }),
  def('double', 'Drawer boxes', 'Double drawer box', 'Two trays open from both ends of one sleeve.', [80, 80, 30], CARD, (s, t) => drawer(s, t, { two: true }),
    { l: 'Inside length, each drawer', w: 'Inside width', h: 'Inside height' }),
  def('hexdrawer', 'Drawer boxes', 'Hexagonal drawer box', 'A six-sided sleeve with a half-hexagon drawer.', [160, 80, 0], CARD, (s, t) => {
    const a = sideOf(6, s.w + t), b = sideOf(6, s.w + 3 * t + 2), l = s.l + t, h = (a * Math.sqrt(3)) / 2, g = Math.min(glue(a), l * 0.4)
    const end = (): Panel => ({ poly: [[0, 0], [a, 0], [1.5 * a, h], [-0.5 * a, h]], kids: [
      kid([[1.5 * a, h], [a, 0]], 90, tab(a, g * 0.7, 2, g * 0.55)), kid([[0, 0], [-0.5 * a, h]], 90, tab(a, g * 0.7, g * 0.55, 2))] })
    const box: Panel = { poly: rect(l, a), kids: [
      kid(edge(l, a, 'top'), 60, { poly: rect(l, a) }), kid(edge(l, a, 'bottom'), 60, { poly: rect(l, a) }),
      kid(edge(l, a, 'left'), 90, end()), kid(edge(l, a, 'right'), 90, end())] }
    return [{ name: 'Sleeve', root: tube(Array(6).fill(b), l + t, 60), frame: LYING, turn: true },
      { name: 'Drawer', root: box, frame: at(t / 2, (b - a) / 2, t + 1), open: [l * 0.5, 0, 0] }]
  }, { l: 'Inside length', w: 'Width between flat sides' }),

  def('tri', 'Many-sided', 'Triangular box', 'Three sides, for bars, posters and gifts.', [0, 60, 200], CARD,
    (s, t) => [{ name: 'Box', root: polyBox(3, s.w + t * Math.tan(Math.PI / 3), s.h + 2 * t), frame: STANDING, turn: true }], { w: 'Inside side', h: 'Inside height' }),
  def('pent', 'Many-sided', 'Five-sided box', 'Five sides, for candles and cosmetics.', [0, 50, 120], CARD,
    (s, t) => [{ name: 'Box', root: polyBox(5, s.w + t * Math.tan(Math.PI / 5), s.h + 2 * t), frame: STANDING, turn: true }], { w: 'Inside side', h: 'Inside height' }),
  def('hex', 'Many-sided', 'Hexagonal box', 'Six sides, for jars, tea and honey.', [0, 80, 120], CARD,
    (s, t) => [{ name: 'Box', root: polyBox(6, sideOf(6, s.w + t), s.h + 2 * t), frame: STANDING, turn: true }], { w: 'Width between flat sides', h: 'Inside height' }),
  def('oct', 'Many-sided', 'Octagonal box', 'Eight sides, close to round, for sweets and bottles.', [0, 90, 120], CARD,
    (s, t) => [{ name: 'Box', root: polyBox(8, sideOf(8, s.w + t), s.h + 2 * t), frame: STANDING, turn: true }], { w: 'Width between flat sides', h: 'Inside height' }),
  def('hexlid', 'Many-sided', 'Hexagonal box with lid', 'A six-sided base and a lift-off lid.', [0, 140, 60], CARD, (s, t) => {
    const a = sideOf(6, s.w + t), b = sideOf(6, s.w + 3 * t + 1), h = s.h + t / 2, lid = clamp(s.h * 0.4, 12, 60)
    const mid = (b * Math.sqrt(3)) / 2 + (a * Math.sqrt(3)) / 2
    return [{ name: 'Base', root: polyTray(6, a, h), frame: LYING },
      { name: 'Lid', root: polyTray(6, b, lid), frame: over((a - b) / 2, mid, h + t), open: [0, 0, lid + s.h * 0.35] }]
  }, { w: 'Width between flat sides', h: 'Inside height' }),
  def('pyramid', 'Many-sided', 'Pyramid box', 'Four sides that meet in a point, for favours and tea.', [0, 80, 100], ['kraft', 'white'], (s, t) => {
    const b = s.w + 2 * t, h = s.h + 2 * t, slant = Math.hypot(h, b / 2), a = Math.atan2(h, b / 2), rad = 180 / Math.PI
    const side = Math.hypot(slant, b / 2), g = clamp(b * 0.12, 5, 12)
    const face = (): Panel => ({ poly: [[0, 0], [b, 0], [b / 2, slant]], kids: [kid([[b / 2, slant], [b, 0]], Math.acos(Math.cos(a) ** 2) * rad, tab(side, g, g * 1.5, g * 1.5))] })
    return [{ name: 'Box', frame: LYING, root: { poly: rect(b, b), kids: (['top', 'right', 'bottom', 'left'] as const).map((e, i) => kid(edge(b, b, e), 180 - a * rad, face(), i === 0)) } }]
  }, { w: 'Side of the base', h: 'Inside height' }),

  def('gift', 'Kraft and gift', 'Gift box with lid', 'A base and a shallow lift-off lid.', [150, 150, 60], CARD, (s, t) => lidAndBase(s, t, clamp(s.h * 0.35, 15, 80))),
  def('bakery', 'Kraft and gift', 'Hinged lid box', 'Tray and lid in one piece, for cakes, takeaway and gifts.', [200, 200, 80], CARD, (s, t) => {
    const l = s.l + t, w = s.w + t, h = s.h + t, e = t + 0.5, W = w + e, d = clamp(h * 0.4, 12, 60), g = Math.min(glue(d), W * 0.4)
    const lid: Panel = { poly: [[-e, 0], [l + e, 0], [l + e, W], [-e, W]], kids: [
      kid([[-e, W], [l + e, W]], 90, { poly: rect(l + 2 * e, d), kids: [kid(edge(l + 2 * e, d, 'left'), 90, tab(d, g)), kid(edge(l + 2 * e, d, 'right'), 90, tab(d, g))] }),
      kid([[-e, 1], [-e, W]], 90, { poly: rect(W - 1, d) }), kid([[l + e, W], [l + e, 1]], 90, { poly: rect(W - 1, d) })] }
    return [{ name: 'Box', root: tray(l, w, h, { back: [kid(edge(l, h, 'top'), 90, lid, true)] }), frame: LYING }]
  }),
  def('pillow', 'Kraft and gift', 'Pillow box', 'Curved ends close without glue, for scarves, soap and jewellery.', [140, 90, 30], ['kraft', 'white'], pillow,
    { l: 'Length', w: 'Width', h: 'Thickness in the middle' }, s => (s.h > s.w * 0.6 || s.h > s.l * 0.6 ? 'A pillow box must stay flat: keep the thickness under 60% of the length and the width.' : null)),
  def('bag', 'Kraft and gift', 'Paper bag', 'Side gussets, a flat bottom and holes for a cord.', [180, 80, 240], ['paper'], bag, { l: 'Width', w: 'Depth', h: 'Height' },
    s => (s.h < s.w / 2 + 10 ? 'Make the bag taller or less deep: the bottom folds need half the depth, with room left for the handle holes.' : null)),
  def('envelope', 'Kraft and gift', 'Envelope', 'Side and bottom flaps are glued, the top flap closes it.', [230, 160, 0], ['paper', 'kraft', 'white'], (s, t) => {
    const l = s.l + 4 + t, w = s.w + 4 + t, g = clamp(l * 0.1, 10, 25)
    const flap = (d: number, c: number): Panel => ({ poly: [[0, 0], [l, 0], [l - c, d], [c, d]] })
    return [{ name: 'Envelope', frame: LYING, root: { poly: rect(l, w), kids: [
      kid(edge(l, w, 'left'), 179, tab(w, g)), kid(edge(l, w, 'right'), 179, tab(w, g)),
      kid(edge(l, w, 'bottom'), 178, flap(w * 0.65, l * 0.06)), kid(edge(l, w, 'top'), 177, flap(w * 0.45, l * 0.12), true)] } }]
  }, { l: 'Inside length', w: 'Inside width' }),
]

// ---------------------------------------------------------------- folding and flattening

const add = (a: V3, b: V3, k = 1): V3 => [a[0] + k * b[0], a[1] + k * b[1], a[2] + k * b[2]]
const cross = (a: V3, b: V3): V3 => [a[1] * b[2] - a[2] * b[1], a[2] * b[0] - a[0] * b[2], a[0] * b[1] - a[1] * b[0]]

function walk(p: Panel, f: Frame, turn: (k: Kid) => number, face: (f: Face) => void, hinge: (a: V3, b: V3) => void) {
  const pos = ([x, y]: Pt): V3 => add(add(f.o, f.x, x), f.y, y)
  face({ pts: p.poly.map(pos), holes: (p.holes ?? []).map(h => h.map(pos)), edges: true, inner: p.inner, frame: f })
  const z = cross(f.x, f.y)
  for (const k of p.kids ?? []) {
    const [[x1, y1], [x2, y2]] = k.at, n = Math.hypot(x2 - x1, y2 - y1), c = (x2 - x1) / n, s = (y2 - y1) / n
    const x = add([0, 0, 0], add([f.x[0] * c, f.x[1] * c, f.x[2] * c], f.y, s))
    const out = add([-f.x[0] * s, -f.x[1] * s, -f.x[2] * s], f.y, c)
    const a = (turn(k) * Math.PI) / 180
    const y = add([out[0] * Math.cos(a), out[1] * Math.cos(a), out[2] * Math.cos(a)], z, Math.sin(a))
    hinge(pos(k.at[0]), pos(k.at[1]))
    walk(k.p, { o: pos(k.at[0]), x, y }, turn, face, hinge)
  }
}

const drawn = (part: Part) => ([x, y]: V3 | Pt): Pt => (part.turn ? [y, x] : [x, -y])
const lyingFaces = (part: Part): Face[] => { const out: Face[] = []; walk(part.root, LYING, () => 0, f => out.push(f), () => {}); return out }
const inks = (part: Part): Ink[] => {
  const put = drawn(part), { inkAt = 0 } = part
  return lyingFaces(part).map(f => { const { o, x, y } = f.frame!, [a, b] = put(o); return { o: [a + inkAt, b], x: put(x), y: put(y) } })
}

/** Faces of the assembled package. fold runs from 0 (flat) to 1; open lifts lids and pulls drawers. */
export function foldParts(parts: Part[], fold = 1, open = false): Face[] {
  const out: Face[] = []
  let aside = 0
  for (const [i, part] of parts.entries()) {
    const shift: V3 = open && part.open ? part.open : [0, 0, 0]
    const faces: Face[] = part.mesh ? part.mesh(fold) : []
    if (!part.mesh) walk(part.root, part.frame, k => k.fold * fold * (open && k.lid ? 0.45 : 1), f => faces.push(f), () => {})
    if (!part.mesh) inks(part).forEach((ink, i) => { faces[i].ink = ink })
    const xs = faces.flatMap(f => f.pts.map(p => p[0])), lo = Math.min(...xs), hi = Math.max(...xs)
    // Half-folded parts would pass through each other, so they stand side by side until folded.
    const spread = parts.length > 1 ? (aside - lo) * (1 - fold) : 0
    aside += hi - lo + 20
    const move = (p: V3): V3 => add(add(p, shift, fold), [spread, 0, 0])
    out.push(...faces.map((f, panel) => ({ ...f, pts: f.pts.map(move), holes: f.holes.map(h => h.map(move)), frame: f.frame && { ...f.frame, o: move(f.frame.o) }, part: i, panel: f.panel ?? panel })))
  }
  return out
}

/** Outside size of the closed package. */
export function outsideSize(parts: Part[], t: number): Size {
  const p = foldParts(parts).flatMap(f => f.pts)
  const span = (k: 0 | 1 | 2) => Math.max(...p.map(v => v[k])) - Math.min(...p.map(v => v[k])) + t
  return { l: span(0), w: span(1), h: span(2) }
}

const EPS = 1e-3
/** Parts of s that do not lie on any segment of `list`. */
function minus(s: Seg, list: Seg[]): Seg[] {
  const [x1, y1, x2, y2] = s, n = Math.hypot(x2 - x1, y2 - y1)
  if (n < EPS) return []
  const ux = (x2 - x1) / n, uy = (y2 - y1) / n
  const along = (x: number, y: number) => (x - x1) * ux + (y - y1) * uy
  const off = (x: number, y: number) => Math.abs((x - x1) * uy - (y - y1) * ux)
  let left: [number, number][] = [[0, n]]
  for (const [a, b, c, d] of list) {
    if (off(a, b) > EPS || off(c, d) > EPS) continue
    const p = Math.min(along(a, b), along(c, d)), q = Math.max(along(a, b), along(c, d))
    left = left.flatMap(([u, v]) => ([[u, Math.min(v, p)], [Math.max(u, q), v]] as [number, number][]).filter(([g, h]) => h - g > EPS))
  }
  return left.map(([u, v]) => [x1 + ux * u, y1 + uy * u, x1 + ux * v, y1 + uy * v])
}

export type Flat = { width: number; height: number; cut: Seg[]; crease: Seg[]; area: number; x0?: number; y0?: number }
const polyArea = (p: Pt[]) => Math.abs(p.reduce((a, [x, y], i) => { const [u, v] = p[(i + 1) % p.length]; return a + x * v - u * y }, 0)) / 2
const panelArea = (p: Panel): number =>
  polyArea(p.poly) - (p.holes ?? []).reduce((a, h) => a + polyArea(h), 0) + (p.kids ?? []).reduce((a, k) => a + panelArea(k.p), 0)

/** The flat blank of one part, seen from the inside, y pointing down. */
export function flatten(part: Part): Flat {
  let cut: Seg[] = [], crease: Seg[] = []
  if (part.flat) ({ cut, crease } = part.flat)
  else {
    const put = ([x, y]: V3): Pt => (part.turn ? [y, x] : [x, -y])
    const faces: Face[] = []
    walk(part.root, LYING, () => 0, f => faces.push(f), (a, b) => crease.push([...put(a), ...put(b)] as Seg))
    for (const f of faces) for (const loop of [f.pts, ...f.holes]) loop.forEach((a, i) => {
      cut.push(...minus([...put(a), ...put(loop[(i + 1) % loop.length])] as Seg, [...crease, ...cut]))
    })
  }
  const all = [...cut, ...crease], xs = all.flatMap(s => [s[0], s[2]]), ys = all.flatMap(s => [s[1], s[3]])
  const x0 = Math.min(...xs), y0 = Math.min(...ys)
  const move = ([a, b, c, d]: Seg): Seg => [a - x0, b - y0, c - x0, d - y0]
  const width = Math.max(...xs) - x0, height = Math.max(...ys) - y0
  return { width, height, cut: cut.map(move), crease: crease.map(move), x0, y0, area: part.flat ? part.flat.area : panelArea(part.root) }
}

const flats = new WeakMap<Part, Flat>()
/** `flatten`, worked out once per part. */
export const flatOf = (part: Part): Flat => { let f = flats.get(part); if (!f) flats.set(part, f = flatten(part)); return f }
/** Outlines and holes of all panels on the blank, to fill with colour (even-odd). */
export function outlines(part: Part): Pt[][] {
  const { x0 = 0, y0 = 0 } = flatOf(part), put = drawn(part)
  const loops: Pt[][] = part.flat ? [part.flat.outline] : lyingFaces(part).flatMap(f => [f.pts, ...f.holes].map(l => l.map(put)))
  return loops.map(l => l.map(([x, y]): Pt => [x - x0, y - y0]))
}

/** jsPDF cuts a page off at 14,400 pt without a word, so a larger blank must not be exported. */
export const PDF_MAX = 5080
export const PDF_MARGIN = 15, PDF_HEAD = 14
export const fitsPdf = (f: Flat) => Math.max(f.width, f.height + PDF_HEAD) + 2 * PDF_MARGIN <= PDF_MAX

/** All blanks side by side on one sheet, for one drawing file. */
export function sheet(flats: Flat[], gap = 10): Flat {
  let x = 0
  const out: Flat = { width: 0, height: Math.max(...flats.map(f => f.height)), cut: [], crease: [], area: 0 }
  for (const f of flats) {
    const move = ([a, b, c, d]: Seg): Seg => [a + x, b, c + x, d]
    out.cut.push(...f.cut.map(move)); out.crease.push(...f.crease.map(move))
    out.area += f.area; out.width = x + f.width; x += f.width + gap
  }
  return out
}

// ---------------------------------------------------------------- printing

/** A panel that can carry print, on the outside of the blank: the flat drawing mirrored. */
export type Zone = {
  part: number; panel: number; poly: Pt[]; holes: Pt[][]
  /** The whole side with its holes, to fill with colour. */
  region: Pt[][]
  /** Where the side ends up: Front, Top, Back left. `name` adds the piece when there are several. */
  side: string; name: string
  /** Turn, clockwise in radians, that makes print stand upright on the finished package. */
  angle: number
  /** Higher is a better place for print: large, outside and in view. */
  score: number
}

/** From the mirrored drawing to a folded panel. Null for a panel that carries no print. */
export function printOn({ ink, frame }: Pick<Face, 'ink' | 'frame'>, { width, x0 = 0, y0 = 0 }: Flat): ((p: Pt) => V3) | null {
  if (!ink || !frame) return null
  const { o, x, y } = ink, det = x[0] * y[1] - x[1] * y[0]
  return ([X, Y]) => {
    const u = width - X + x0 - o[0], v = Y + y0 - o[1], a = (u * y[1] - v * y[0]) / det, b = (v * x[0] - u * x[1]) / det
    return [0, 1, 2].map(i => frame.o[i] + a * frame.x[i] + b * frame.y[i]) as V3
  }
}

/** Names a panel whatever its place in the list, which changes with the size. */
export const zoneKey = (z: Zone) => `${z.part}:${z.panel}`

/** Names a side by the way its outside looks on the closed package. */
function sideName({ x, y }: Frame): string {
  const [a, b, c] = cross(x, y).map(v => -v)
  if (Math.abs(c) > 0.8) return c > 0 ? 'Top' : 'Bottom'
  const n = Math.hypot(a, b) || 1, words = [b < -0.2 * n ? 'Front' : b > 0.2 * n ? 'Back' : '', a < -0.2 * n ? 'left' : a > 0.2 * n ? 'right' : ''].filter(Boolean).join(' ')
  return words[0].toUpperCase() + words.slice(1)
}

export function zones(parts: Part[], flats: Flat[]): Zone[] {
  const out: Omit<Zone, 'name'>[] = []
  parts.forEach((part, i) => {
    const { width, x0 = 0, y0 = 0 } = flats[i]
    const mirror = ([x, y]: Pt): Pt => [width - (x - x0), y - y0]
    if (part.flat) {
      const stood: Face[] = []
      walk(part.root, part.frame, k => k.fold, f => stood.push(f), () => {})
      part.areas?.forEach((a, panel) => out.push({ part: i, panel, region: [part.regions![panel].map(mirror)],
        side: part.mesh ? ['Top', 'Bottom'][panel] : sideName(stood[panel].frame!), poly: a.map(mirror), holes: [],
        // The top of a pillow box starts at the front, so its print is turned to read from there.
        angle: part.mesh && !panel ? Math.PI : 0, score: polyArea(a) * (panel ? 0.9 : 1) }))
      return
    }
    const put = ([x, y]: V3 | Pt): Pt => (part.turn ? [y, x] : [x, -y])
    const flat: Face[] = [], stood: Face[] = []
    walk(part.root, LYING, () => 0, f => flat.push(f), () => {})
    walk(part.root, part.frame, k => k.fold, f => stood.push(f), () => {})
    flat.forEach((f, panel) => {
      if (f.inner) return
      const a = f.frame!, b = stood[panel].frame!, poly = f.pts.map(p => mirror(put(p)))
      const upright = Math.hypot(b.x[2], b.y[2]) > 0.3
      // On a lid or a base, print reads from the front of the package.
      const up = upright ? 2 : 1, ux = b.x[up], uy = b.y[up]
      const o = put(a.o), tip = put([a.o[0] + ux * a.x[0] + uy * a.y[0], a.o[1] + ux * a.x[1] + uy * a.y[1]])
      // The inside of a panel faces its z axis, so print looks up when z points down.
      const top = cross(b.x, b.y)[2] < -0.5
      const holes = f.holes.map(h => h.map(p => mirror(put(p))))
      out.push({
        part: i, panel, poly, holes, region: [poly, ...holes], side: sideName(b),
        angle: Math.atan2(-(tip[0] - o[0]), -(tip[1] - o[1])),
        score: polyArea(poly) * (upright ? 1 : top ? 0.95 : 0.2),
      })
    })
  })
  const wide = (z: Omit<Zone, 'name'>) => { const xs = z.poly.map(p => p[0]), ys = z.poly.map(p => p[1]); return Math.min(Math.max(...xs) - Math.min(...xs), Math.max(...ys) - Math.min(...ys)) }
  const most = Math.max(...out.map(z => polyArea(z.poly)))
  const seen = new Map<string, number>()
  return out.filter(z => wide(z) >= 12 && polyArea(z.poly) >= most * 0.08).map(z => {
    const full = parts.length > 1 ? `${parts[z.part].name}: ${z.side}` : z.side, n = (seen.get(full) ?? 0) + 1
    seen.set(full, n)
    return { ...z, side: n > 1 ? `${z.side} ${n}` : z.side, name: n > 1 ? `${full} ${n}` : full }
  })
}
