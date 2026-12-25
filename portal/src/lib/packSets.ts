// Packages inside packages. The seller sizes only the innermost ones: every package around them
// takes its size from what it holds. Pure geometry in millimetres, built on lib/packStyles.ts.
import { placeArt, type Art } from './packArt'
import { PLAIN, lookAt, pitchOn, type Look, type Rgb, type Theme } from './packLook'
import type { Placed } from './packMarks'
import { MATERIALS, PACK_STYLES, flatOf, foldParts, outsideSize, zones, type Face, type Flat, type Material, type PackStyle, type Part, type Pt, type Size, type V3 } from './packStyles'

export type Layout = 'auto' | 'row' | 'depth' | 'stack'
export type Lies = 'up' | 'turned' | 'side' | 'end'
type Maybe = Record<keyof Size, number | null>
export type Pack = {
  key: number; style: string; material: string; t: number | null
  /** Inside size. Used only while the package is empty. */
  size: Maybe
  /** How many of these lie along the length, the width and the height of the package around them. */
  count: Maybe; lies: Lies
  /** Room between the contents and the walls, and between the pieces. */
  gap: number | null; between: number | null
  layout: Layout
  look: Look; art: Art[]
  items: Pack[]
}
export const MIN = 20, MAX = 1500, MAX_COUNT = 20, MAX_PIECES = 500, MAX_DEPTH = 5, MAX_PACKS = 12

/** Many-sided styles that stand on one flat side. The others hold a plain length, width and height. */
const SIDES: Record<string, number> = { tri: 3, pent: 5, hex: 6, oct: 8, hexlid: 6 }
const CLOSED_SHAPES = ['double', 'hexdrawer', 'pyramid', 'pillow', 'envelope']
/** Styles that can hold other packages. */
export const canHold = (style: string) => !CLOSED_SHAPES.includes(style)
export const styleOf = (id: string) => PACK_STYLES.find(s => s.id === id)!
export const materialOf = (id: string) => MATERIALS.find(m => m.id === id)!

export type Group = {
  pack: Solved; at: V3; size: Size; step: Size
}
export type Solved = {
  pack: Pack; style: PackStyle; material: Material; t: number
  /** Inside size, outside size as made, and the outside size as it lies in the package around it. */
  size: Size; outside: Size; lying: Size
  parts: Part[]; prints: Placed[]
  /** From the package's own coordinates to its corner in the package around it. */
  place: (p: V3) => V3; hull: Pt[]
  groups: Group[]; layout: Exclude<Layout, 'auto'>
  /** Corner of the contents in the package's own coordinates. */
  corner: V3
}
export class PackError extends Error { constructor(public key: number, text: string) { super(text) } }

export const lie: Record<Lies, (p: V3) => V3> = {
  up: p => p, turned: ([x, y, z]) => [-y, x, z], side: ([x, y, z]) => [x, -z, y], end: ([x, y, z]) => [z, y, -x],
}
const lieSize = ({ l, w, h }: Size, how: Lies): Size => (how === 'up' ? { l, w, h } : how === 'turned' ? { l: w, w: l, h } : how === 'side' ? { l, w: h, h: w } : { l: h, w, h: l })
const low = (p: V3[], k: number) => p.reduce((a, v) => Math.min(a, v[k]), Infinity)
const high = (p: V3[], k: number) => p.reduce((a, v) => Math.max(a, v[k]), -Infinity)
const points = (f: Face[]) => f.flatMap(x => x.pts)
const up = (v: number) => Math.max(MIN, Math.ceil(v * 10 - 1e-6) / 10)
const within = (v: number | null, lo: number, hi: number): v is number => v !== null && v >= lo && v <= hi

/** Smallest regular polygon, one side in front, around a set of points: its centre and inner radius. */
export function around(n: number, pts: Pt[]): { c: Pt; r: number } {
  const x = (Math.min(...pts.map(p => p[0])) + Math.max(...pts.map(p => p[0]))) / 2
  const normals = Array.from({ length: n }, (_, i): Pt => { const a = -Math.PI / 2 + (2 * Math.PI * i) / n; return [Math.cos(a), Math.sin(a)] })
  // How far the points reach towards each side is all that matters.
  const reach = normals.map(([a, b]) => pts.reduce((m, p) => Math.max(m, (p[0] - x) * a + p[1] * b), -Infinity))
  const r = (y: number) => Math.max(...normals.map(([, b], i) => reach[i] - y * b))
  let lo = Math.min(...pts.map(p => p[1])), hi = Math.max(...pts.map(p => p[1]))
  // The centre can lie far outside flat contents: widen until the radius grows at both ends.
  let step = Math.max(hi - lo, 1)
  while (r(lo - step) < r(lo)) { lo -= step; step *= 2 }
  lo -= step; step = Math.max(hi - lo, 1)
  while (r(hi + step) < r(hi)) { hi += step; step *= 2 }
  hi += step
  for (let i = 0; i < 80; i++) { const a = lo + (hi - lo) / 3, b = hi - (hi - lo) / 3; if (r(a) < r(b)) hi = b; else lo = a }
  return { c: [x, (lo + hi) / 2], r: r((lo + hi) / 2) }
}

function arrange(solved: Solved[], how: Exclude<Layout, 'auto'>, between: number): { groups: Group[]; total: Size } {
  const all = solved.map(pack => {
    const n = pack.pack.count as Size, u = pack.lying
    const step = { l: u.l + between, w: u.w + between, h: u.h + between }
    return { pack, at: [0, 0, 0] as V3, step, size: { l: n.l * step.l - between, w: n.w * step.w - between, h: n.h * step.h - between } }
  })
  // The widest group goes to the bottom of a stack.
  if (how === 'stack') all.sort((a, b) => b.size.l * b.size.w - a.size.l * a.size.w)
  const dim = (['l', 'w', 'h'] as const), axis = how === 'row' ? 0 : how === 'depth' ? 1 : 2
  const total = Object.fromEntries(dim.map((k, i) => [k, i === axis ? all.reduce((s, g) => s + g.size[k], between * (all.length - 1)) : Math.max(...all.map(g => g.size[k]))])) as Size
  let along = 0
  for (const g of all) {
    g.at = [(total.l - g.size.l) / 2, (total.w - g.size.w) / 2, 0]
    g.at[axis] = along
    along += g.size[dim[axis]] + between
  }
  return { groups: all, total }
}

/** Inside size of a package around these groups, and where the middle of the contents lies in them. */
function sizeAround(style: string, groups: Group[], total: Size, gap: number): { size: Size; c: Pt } {
  const h = up(total.h + 2 * gap)
  const n = SIDES[style]
  if (n) {
    const pts = groups.flatMap(g => [0, g.size.l - g.pack.lying.l].flatMap(x => [0, g.size.w - g.pack.lying.w].flatMap(y =>
      g.pack.hull.map(([a, b]): Pt => [g.at[0] + x + a, g.at[1] + y + b]))))
    // The outline runs through the middle of the board, so half of it is added.
    const { c, r } = around(n, pts), R = r + gap + Math.max(...groups.map(g => g.pack.t)) / 2
    return { size: { l: 0, w: up(n < 6 ? 2 * R * Math.tan(Math.PI / n) : 2 * R), h }, c }
  }
  const l = up(total.l + 2 * gap), w = up(total.w + 2 * gap)
  // A bag needs room above the contents for its handles and its bottom folds.
  return { size: { l, w, h: style === 'bag' ? up(Math.max(h + 40, w / 2 + 10)) : h }, c: [total.l / 2, total.w / 2] }
}

/** Works out a package and everything inside it. Throws a PackError that names the package at fault. */
export function solve(pack: Pack, depth = 1): Solved {
  const style = styleOf(pack.style), material = materialOf(pack.material), { t } = pack
  const bad = (text: string) => new PackError(pack.key, text)
  if (!within(t, 0.05, 5)) throw bad('Fix the thickness.')
  if (!(['l', 'w', 'h'] as const).every(k => within(pack.count[k], 1, MAX_COUNT) && Number.isInteger(pack.count[k]))) throw bad('Fix the number of pieces.')
  if (pack.count.l! * pack.count.w! * pack.count.h! > MAX_PIECES) throw bad(`Use ${MAX_PIECES} pieces or fewer in one group.`)
  let size: Size, groups: Group[] = [], layout: Solved['layout'] = 'row', c: Pt = [0, 0]
  if (pack.items.length) {
    if (!canHold(pack.style)) throw bad('This style cannot hold other packages.')
    if (depth >= MAX_DEPTH) throw bad(`Use ${MAX_DEPTH} levels or fewer.`)
    if (!within(pack.gap, 0, 200) || !within(pack.between, 0, 200)) throw bad('Fix the room around the contents.')
    const solved = pack.items.map(p => solve(p, depth + 1)), { gap, between } = pack
    const tries = (pack.layout === 'auto' ? (['row', 'depth', 'stack'] as const) : [pack.layout]).map(how => {
      const a = arrange(solved, how, between)
      return { how, ...a, ...sizeAround(pack.style, a.groups, a.total, gap) }
    })
    const volume = (s: Size) => (s.l || s.w) * s.w * s.h
    // An arrangement that is too large gives way to one that can be made.
    const good = tries.filter(a => Math.max(a.size.l, a.size.w, a.size.h) <= MAX && !style.problem?.(a.size))
    const best = (good.length ? good : tries).reduce((a, b) => (volume(b.size) < volume(a.size) - 1e-6 ? b : a))
    ;({ size, groups, c } = best); layout = best.how
    if (Math.max(size.l, size.w, size.h) > MAX) throw bad(`This package would be over ${MAX} mm inside. Use fewer or smaller pieces.`)
  } else {
    if (!(['l', 'w', 'h'] as const).every(k => !style.fields[k] || within(pack.size[k], MIN, MAX))) throw bad('Fix the size.')
    size = { l: pack.size.l ?? 0, w: pack.size.w ?? 0, h: pack.size.h ?? 0 }
  }
  const problem = style.problem?.(size)
  if (problem) throw bad(problem)

  const parts = style.build(size, t), made = points(foldParts(parts)), outside = outsideSize(parts, t)
  const turn = lie[pack.lies], turned = made.map(turn), min = [0, 1, 2].map(k => low(turned, k) - t / 2)
  const place = (p: V3): V3 => { const q = turn(p); return [q[0] - min[0], q[1] - min[1], q[2] - min[2]] }
  const n = SIDES[pack.style], x0 = low(made, 0), y0 = low(made, 1)
  const middle: Pt = [(x0 + high(made, 0)) / 2, n && n % 2 ? y0 + (size.w / 2 / Math.tan(Math.PI / n)) + t / 2 : (y0 + high(made, 1)) / 2]
  const floor = low(made, 2) + (style.group === 'Drawer boxes' ? 1 + 2.5 * t : t / 2)
  return {
    pack, style, material, t, size, outside, lying: lieSize(outside, pack.lies), parts, place,
    prints: pack.art.length ? placeArt(pack.art, zones(parts, parts.map(flatOf))) : [],
    hull: turned.map((p): Pt => [p[0] - min[0], p[1] - min[1]]), groups, layout,
    corner: [middle[0] - c[0], middle[1] - c[1], floor + (pack.items.length ? pack.gap! : 0)],
  }
}

export type SceneFace = Face & { color: Rgb; span: number; look: Look; pitch: number; blank: Flat; prints: Placed[]
  /** The package it belongs to and its side. */
  id: string }
export const faceId = (pack: number, side: string) => `${pack}/${side}`
/** Faces with the board, the design, the print and the scale they are drawn with. */
export function dress(faces: Face[], parts: Part[], color: Rgb, look: Look, span: number, prints: Placed[], pack = 0): SceneFace[] {
  const each = parts.map((p, i) => ({ blank: flatOf(p), prints: prints.filter(m => m.part === i) }))
  return faces.map(f => {
    const side = `${f.part ?? 0}:${f.panel ?? 0}`, own = lookAt(look, side), part = each[f.part ?? 0]
    return { ...f, color, look: own, span, ...part, pitch: pitchOn(own, part.blank), id: faceId(pack, side) }
  })
}
const shifted = (f: SceneFace, how: (p: V3) => V3, by: V3 = [0, 0, 0]): SceneFace => {
  const go = (p: V3): V3 => { const q = how(p); return [q[0] + by[0], q[1] + by[1], q[2] + by[2]] }
  const o = f.frame && go(f.frame.o), dir = (v: V3): V3 => { const a = how(v), b = how([0, 0, 0]); return [a[0] - b[0], a[1] - b[1], a[2] - b[2]] }
  return { ...f, pts: f.pts.map(go), holes: f.holes.map(h => h.map(go)), frame: f.frame && { o: o!, x: dir(f.frame.x), y: dir(f.frame.y) } }
}

/** No lid: the contents are in view even when nothing is opened. */
const OPEN_TOP = new Set(['hsc', 'tray', 'display', 'bag'])
/** The package with its contents. `pull` lifts the contents out, from 0 (packed) to 1; one piece of every group is opened. */
export function scene(s: Solved, open: boolean, pull = 0): SceneFace[] {
  const span = Math.max(s.outside.l, s.outside.w, s.outside.h)
  const own = dress(foldParts(s.parts, 1, open), s.parts, s.material.color, s.pack.look, span, s.prints, s.pack.key)
  if (!s.groups.length || (!open && !OPEN_TOP.has(s.style.id))) return own
  if (!open) pull = 0
  const out = own.slice(), top = high(points(own), 2)
  // What lies in a drawer moves with it.
  const slide = s.style.group === 'Drawer boxes' ? s.parts[1].open![0] : 0
  const base: V3 = [s.corner[0] + slide, s.corner[1], s.corner[2] + pull * (top - s.corner[2] + span * 0.1)]
  const axis = s.layout === 'row' ? 0 : s.layout === 'depth' ? 1 : 2
  let edge = -Infinity
  for (const g of s.groups) {
    const n = g.pack.pack.count as Size, one = n.l * n.w * n.h === 1, here: SceneFace[] = []
    const shut = scene(g.pack, false).map(f => shifted(f, g.pack.place))
    const opened = pull > 0 && g.pack.groups.length > 0
    for (let i = 0; i < n.l; i++) for (let j = 0; j < n.w; j++) for (let k = 0; k < n.h; k++) {
      // Pieces in the middle of a block are never seen.
      if (pull === 0 ? k < n.h - 1 : i && j && k && i < n.l - 1 && j < n.w - 1 && k < n.h - 1) continue
      const at: V3 = [g.at[0] + i * g.step.l, g.at[1] + j * g.step.w, g.at[2] + k * g.step.h]
      if (opened && !i && !j && k === n.h - 1) {
        // The opened piece rises clear of its neighbours.
        if (!one) at[2] += pull * g.pack.lying.h * 1.2
        here.push(...scene(g.pack, true, pull).map(f => shifted(f, g.pack.place, at)))
      } else here.push(...shut.map(f => shifted(f, p => p, at)))
    }
    // Groups move apart as they rise, so opened lids do not run into the next one.
    const pts = points(here), by: V3 = [0, 0, 0]
    if (edge > -Infinity) by[axis] = pull * Math.max(0, edge + span * 0.06 - low(pts, axis))
    edge = Math.max(edge, high(pts, axis) + by[axis])
    out.push(...here.map(f => shifted(f, p => p, [base[0] + by[0], base[1] + by[1], base[2] + by[2]])))
  }
  return out
}

export type Row = { s: Solved; flats: Flat[]; depth: number; each: number; grams: number }
/** Every package of the set, outermost first, with how many one set needs. */
export function rows(s: Solved, depth = 0, times = 1): Row[] {
  const n = depth ? s.pack.count.l! * s.pack.count.w! * s.pack.count.h! * times : 1
  const flats = s.parts.map(flatOf), grams = (flats.reduce((a, f) => a + f.area, 0) / 1e6) * s.material.gsm
  return [{ s, flats, depth, each: n, grams }, ...s.groups.slice().sort((a, b) => s.pack.items.indexOf(a.pack.pack) - s.pack.items.indexOf(b.pack.pack)).flatMap(g => rows(g.pack, depth + 1, n))]
}

// ---------------------------------------------------------------- editing

type Draft = Partial<Omit<Pack, 'size' | 'count' | 'items' | 'key'>> & { style: string; size?: [number, number, number]; count?: [number, number, number]; items?: Draft[] }
const three = (v: [number, number, number]): Size => ({ l: v[0], w: v[1], h: v[2] })

/** Fills in a short description, giving every package a new key. */
export function make(d: Draft, next: () => number): Pack {
  const style = styleOf(d.style), material = d.material && style.materials.includes(d.material) ? d.material : style.materials[0]
  return {
    key: next(), style: d.style, material, t: d.t ?? materialOf(material).t, size: d.size ? three(d.size) : { ...style.start },
    count: three(d.count ?? [1, 1, 1]), lies: d.lies ?? 'up', gap: d.gap ?? 1, between: d.between ?? 0.5, layout: d.layout ?? 'auto', look: d.look ?? { ...PLAIN }, art: d.art ?? [],
    items: (d.items ?? []).map(i => make(i, next)),
  }
}
export const flat = (p: Pack): Pack[] => [p, ...p.items.flatMap(flat)]
export const depthOf = (p: Pack): number => 1 + Math.max(0, ...p.items.map(depthOf))
/** Replaces one package. Returning null removes it. */
export function change(p: Pack, key: number, f: (p: Pack) => Pack | null): Pack | null {
  if (p.key === key) return f(p)
  return { ...p, items: p.items.map(i => change(i, key, f)).filter((i): i is Pack => i !== null) }
}
/** Another material for every package that can be made of it: the first allowed one of the list. */
export const recolour = (p: Pack, wanted: string[]): Pack => {
  const m = wanted.find(id => styleOf(p.style).materials.includes(id))
  return { ...p, ...(m ? { material: m, t: materialOf(m).t } : {}), items: p.items.map(i => recolour(i, wanted)) }
}

/** One colour scheme for the whole set: every second level swaps the two colours. */
export const paint = (p: Pack, look: Theme, level = 0): Pack => {
  const swap = level % 2 === 1 && look.outside !== null
  const mine = swap ? { ...look, outside: look.accent, accent: look.outside!, inside: look.outside } : look
  return { ...p, look: { ...mine, pitch: p.look.pitch ?? PLAIN.pitch }, items: p.items.map(i => paint(i, look, level + 1)) }
}

export const SETS: { id: string; name: string; note: string; pack: Draft }[] = [
  { id: 'gift', name: 'Gift set', note: 'Three different packages in a gift box, in a mailer.', pack: { style: 'mailer', material: 'e', gap: 2, items: [
    { style: 'gift', material: 'white', gap: 2, between: 2, layout: 'depth', items: [
      { style: 'hexlid', material: 'kraft', size: [0, 80, 45] }, { style: 'drawer', material: 'kraft', size: [110, 70, 30] }, { style: 'pillow', material: 'white', size: [110, 70, 24] }] }] } },
  { id: 'nest', name: 'Box in a box in a box', note: 'Three gift boxes, one in another.', pack: { style: 'gift', material: 'white', gap: 3, items: [
    { style: 'gift', material: 'kraft', gap: 3, items: [{ style: 'gift', material: 'white', size: [80, 80, 40] }] }] } },
  { id: 'shelf', name: 'Shelf-ready pack', note: 'Twelve cartons in a tray, four trays in a shipping box.', pack: { style: 'rsc', material: 'b', gap: 2, between: 1, items: [
    { style: 'tray', material: 'e', count: [2, 1, 2], items: [{ style: 'ste', material: 'white', size: [60, 35, 110], count: [4, 3, 1] }] }] } },
  { id: 'cushion', name: 'Fragile goods, double boxed', note: 'An inner box with 50 mm for cushioning on every side.', pack: { style: 'rsc', material: 'c', gap: 50, items: [
    { style: 'rsc', material: 'b', gap: 5, items: [{ style: 'snap', material: 'e', size: [90, 90, 140] }] }] } },
  { id: 'hexnest', name: 'Hexagon in a hexagon', note: 'Six-sided boxes, one in another, in a paper bag.', pack: { style: 'bag', gap: 4, items: [
    { style: 'hexlid', material: 'white', gap: 2, items: [{ style: 'hexlid', material: 'kraft', size: [0, 90, 45] }] }] } },
  { id: 'drawers', name: 'Drawers in a sleeve box', note: 'Small drawer boxes stacked in a larger drawer box.', pack: { style: 'ribbon', material: 'white', gap: 2, between: 1, items: [
    { style: 'drawer', material: 'kraft', size: [90, 60, 22], count: [1, 2, 2] }, { style: 'tri', material: 'kraft', size: [0, 40, 90], lies: 'end' }] } },
]
