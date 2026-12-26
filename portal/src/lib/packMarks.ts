// Marks printed on packages: handling, recycling, regulatory and seller data. Pure drawing data in
// a box 100 units high, y pointing down, so screen, canvas and PDF draw the same shapes.
// Our own simplified drawings: final print uses the official artwork. Marks that belong to
// someone (FSC, Green Dot and others) are only reserved as a frame, never drawn.
// Sources: docs/packaging-planner-plan.md.
import type { Font } from './packArt'
import type { Pt, Zone } from './packStyles'

export const MARKS_CHECKED = '2026-12-24'
export type Shape =
  | { k: 'fill'; pts: Pt[]; colour?: string }
  | { k: 'line'; pts: Pt[]; w: number; closed?: boolean; colour?: string }
  /** Centred on x. Marks are bold and plain; the seller's own text sets the rest. */
  | { k: 'text'; text: string; x: number; y: number; size: number; font?: Font; bold?: boolean; italic?: boolean; colour?: string }
  /** From 0, 0. `src` is a data URL. */
  | { k: 'image'; src: string; el?: HTMLImageElement; w: number; h: number }
export type MarkGroup = 'Handling' | 'Recycling' | 'Regulatory' | 'Seller data' | 'Licensed logos'
/** info: general handling or product data. applies: only when the statement is true. licence: ask the owner first. */
export type Rule = 'info' | 'applies' | 'licence'
export type Mark = {
  id: string; group: MarkGroup; name: string; note: string; rule: Rule
  /** Width of the drawing when it is 100 high. */
  w: number
  /** Usual height in mm, and the smallest one a rule allows. */
  mm: number; min?: number
  /** Label and first value of the text the seller can change. */
  text?: [label: string, start: string]
  art: (value: string) => Shape[]
}

const F = (...pts: Pt[]): Shape => ({ k: 'fill', pts })
const L = (w: number, ...pts: Pt[]): Shape => ({ k: 'line', pts, w })
const C = (w: number, ...pts: Pt[]): Shape => ({ k: 'line', pts, w, closed: true })
const box = (x0: number, y0: number, x1: number, y1: number): Pt[] => [[x0, y0], [x1, y0], [x1, y1], [x0, y1]]
/** Arc in degrees, clockwise from the right, because y points down. */
const arc = (x: number, y: number, r: number, a: number, b: number): Pt[] => {
  const n = Math.max(2, Math.ceil(Math.abs(b - a) / 9))
  return Array.from({ length: n + 1 }, (_, i) => { const t = ((a + ((b - a) * i) / n) * Math.PI) / 180; return [x + r * Math.cos(t), y + r * Math.sin(t)] })
}
const ring = (x: number, y: number, R: number, r: number, a: number, b: number) => F(...arc(x, y, R, a, b), ...arc(x, y, r, b, a))
/** Text shrunk to stay within `room`. */
const T = (text: string, x: number, y: number, size: number, room: number): Shape => ({ k: 'text', text, x, y, size: Math.min(size, room / (0.58 * Math.max(text.length, 1))) })
const X = (x0: number, y0: number, x1: number, y1: number, w = 6): Shape[] => [L(w, [x0, y0], [x1, y1]), L(w, [x1, y0], [x0, y1])]

/** Three arrows chasing each other around (50, cy). */
function loop(cy: number, R: number, w: number): Shape[] {
  const v = [0, 1, 2].map(i => arc(50, cy, R, -90 + 120 * i, -90 + 120 * i + 1)[0])
  return v.flatMap((a, i) => {
    const b = v[(i + 1) % 3], at = (k: number, off = 0): Pt => [a[0] + (b[0] - a[0]) * k - ((b[1] - a[1]) * off) / (R * 1.732), a[1] + (b[1] - a[1]) * k + ((b[0] - a[0]) * off) / (R * 1.732)]
    return [L(w, at(0.14), at(0.68)), F(at(0.64, -w * 1.15), at(0.93), at(0.64, w * 1.15))]
  })
}
const code = (id: string, n: string, name: string, note: string): Mark => ({
  id, group: 'Recycling', name, note, rule: 'applies', w: 100, mm: 12,
  art: () => [...loop(44, 42, 7), T(n, 50, 55, 26, 60), T('PAP', 50, 98, 22, 60)],
})
const frame = (id: string, name: string, note: string): Mark => ({
  id, group: 'Licensed logos', name, note, rule: 'licence', w: 130, mm: 15,
  art: () => [C(3, ...box(2, 2, 128, 98)), T(name, 65, 50, 22, 112), T('official artwork here', 65, 74, 13, 112)],
})
const half = (x: number): Shape => F([x + 5, 0], ...arc(x, 50, 50, 270, 90), [x + 5, 100], [x + 5, 85], ...arc(x, 50, 35, 90, 270), [x + 5, 15])

export const MARKS: Mark[] = [
  { id: 'up', group: 'Handling', name: 'This way up', note: 'ISO 780. Upright sides, near the upper corners.', rule: 'info', w: 84, mm: 100,
    art: () => [0, 44].map(d => F([20 + d, 2], [38 + d, 30], [27 + d, 30], [27 + d, 80], [13 + d, 80], [13 + d, 30], [2 + d, 30])).concat(F(...box(2, 88, 82, 97))) },
  { id: 'fragile', group: 'Handling', name: 'Fragile', note: 'ISO 780. All four upright sides, near an upper corner.', rule: 'info', w: 60, mm: 100,
    art: () => [C(5, [8, 4], [52, 4], ...arc(30, 34, 22, 0, 180)), L(5, [30, 56], [30, 93]), L(6, [10, 94], [50, 94]), L(3.5, [32, 6], [25, 18], [35, 26], [28, 40])] },
  { id: 'dry', group: 'Handling', name: 'Keep away from rain', note: 'ISO 780. The package must stay dry.', rule: 'info', w: 90, mm: 100,
    art: () => [F(...arc(45, 56, 38, 180, 360)), L(5, [45, 56], ...arc(36, 86, 9, 0, 180)), ...[14, 34, 56, 76].map(x => L(4, [x + 3, 1], [x - 1, 12]))] },
  { id: 'sun', group: 'Handling', name: 'Keep away from sunlight', note: 'ISO 780. For goods that heat or light can harm.', rule: 'info', w: 90, mm: 100,
    art: () => [F(...arc(45, 22, 10, 0, 351)), ...[0, 45, 90, 135, 180, 225, 270, 315].map(a => L(4, arc(45, 22, 14, a, a + 1)[0], arc(45, 22, 21, a, a + 1)[0])), L(6, [6, 68], [45, 49], [84, 68]), C(5, ...box(26, 70, 64, 96))] },
  { id: 'hooks', group: 'Handling', name: 'Use no hooks', note: 'ISO 780. For bags and soft packs.', rule: 'info', w: 90, mm: 100,
    art: () => [L(7, [28, 12], [66, 12]), L(7, [47, 12], ...arc(31, 62, 16, 0, 190)), ...X(5, 5, 85, 95)] },
  { id: 'nostack', group: 'Handling', name: 'Do not stack', note: 'ISO 780. Nothing may stand on this package.', rule: 'info', w: 90, mm: 100,
    art: () => [F(...box(20, 60, 70, 95)), C(5, ...box(22, 20, 68, 52)), ...X(5, 5, 85, 95)] },
  { id: 'stackn', group: 'Handling', name: 'Stacking limit, number', note: 'ISO 780. How many of the same packages may stand on top.', rule: 'info', w: 80, mm: 100, text: ['Packages on top', '5'],
    art: v => [F(...box(12, 70, 68, 97)), C(5, ...box(14, 37, 66, 65)), T(v, 40, 59, 24, 44), C(4, ...box(14, 5, 66, 31)), ...X(14, 5, 66, 31, 4)] },
  { id: 'stackkg', group: 'Handling', name: 'Stacking limit, weight', note: 'ISO 780. The most weight allowed on top.', rule: 'info', w: 90, mm: 100, text: ['Weight on top', '50 kg max'],
    art: v => [T(v, 45, 17, 18, 86), L(6, [45, 24], [45, 42]), F([33, 40], [57, 40], [45, 56]), L(6, [5, 61], [85, 61]), F(...box(15, 67, 75, 97))] },
  { id: 'temp', group: 'Handling', name: 'Temperature limits', note: 'ISO 780. Storage and transport range.', rule: 'info', w: 110, mm: 100, text: ['Range', '2-8 °C'],
    art: v => [C(5, ...arc(22, 14, 9, 180, 360), [31, 66], ...arc(22, 80, 16, -55, 235), [13, 66]), F(...arc(22, 80, 9, 0, 351)), L(5, [22, 80], [22, 34]), L(4, [40, 24], [104, 24]), L(4, [40, 66], [104, 66]), T(v, 72, 51, 20, 64)] },
  { id: 'cog', group: 'Handling', name: 'Centre of gravity', note: 'ISO 780. Printed where the centre really is.', rule: 'info', w: 100, mm: 100,
    art: () => [C(5, ...arc(50, 50, 32, 0, 351)), L(5, [50, 3], [50, 97]), L(5, [3, 50], [97, 50])] },
  { id: 'clamp', group: 'Handling', name: 'Clamp as shown', note: 'ISO 780. Sides where a clamp truck may hold it.', rule: 'info', w: 110, mm: 100,
    art: () => [C(5, ...box(34, 10, 76, 90)), F(...box(22, 25, 28, 75)), F(...box(82, 25, 88, 75)), F([4, 38], [20, 50], [4, 62]), F([106, 38], [90, 50], [106, 62])] },
  { id: 'noroll', group: 'Handling', name: 'Do not roll', note: 'ISO 780. The package must not be rolled or tipped over.', rule: 'info', w: 100, mm: 100,
    art: () => [C(5, [50, 30], [76, 56], [50, 82], [24, 56]), L(5, ...arc(50, 56, 42, 215, 315)), F([90, 34], [70, 30], [84, 16]), ...X(5, 8, 95, 95)] },

  { id: 'mobius', group: 'Recycling', name: 'Recyclable', note: 'The Möbius loop, ISO 7000-1135. In the US the claim must hold where you sell (FTC Green Guides).', rule: 'applies', w: 100, mm: 12, art: () => loop(56, 50, 15) },
  code('pap20', '20', 'Corrugated board, PAP 20', 'Decision 97/129/EC. Italy asks for the material code on packaging.'),
  code('pap21', '21', 'Card, PAP 21', 'Decision 97/129/EC. For folding cartons that are not corrugated.'),
  code('pap22', '22', 'Paper, PAP 22', 'Decision 97/129/EC. For paper bags and wrap.'),

  { id: 'ce', group: 'Regulatory', name: 'CE', note: 'Only for products that an EU rule requires to carry it, after the conformity steps. At least 5 mm high. Forbidden on anything else.', rule: 'applies', w: 140, mm: 10, min: 5,
    art: () => [half(50), half(135), F(...box(97, 42.5, 130, 57.5))] },
  { id: 'weee', group: 'Regulatory', name: 'Separate collection', note: 'EU rules on waste electrical equipment (EN 50419). Belongs on the product; on the packaging only when the product is too small.', rule: 'applies', w: 80, mm: 12, min: 7,
    art: () => [C(4, [18, 22], [60, 22], [55, 68], [23, 68]), L(5, [12, 20], [66, 20]), L(4, [30, 13], [48, 13]), F(...arc(27, 73, 5, 0, 351)), ...X(5, 4, 75, 78, 4), F(...box(12, 86, 68, 98))] },
  { id: 'food', group: 'Regulatory', name: 'Food contact', note: 'Glass and fork, Regulation (EC) 1935/2004. Only for materials approved to touch food.', rule: 'applies', w: 90, mm: 12,
    art: () => [C(5, [6, 6], [44, 6], [41, 34], ...arc(25, 38, 15, 0, 180), [9, 34]), L(5, [25, 53], [25, 92]), L(6, [9, 94], [41, 94]), L(4.5, [60, 5], [60, 28], ...arc(71, 28, 11, 180, 0), [82, 5]), L(4.5, [71, 5], [71, 40]), L(7, [71, 38], [71, 97])] },
  { id: 'est', group: 'Regulatory', name: 'Estimated sign', note: 'Prepacked goods filled to the EU average quantity rules (76/211/EEC). At least 3 mm high.', rule: 'applies', w: 100, mm: 6, min: 3,
    art: () => [ring(50, 50, 50, 33, 38, 360), F(...box(20, 42, 98, 56))] },
  { id: 'pao', group: 'Regulatory', name: 'Period after opening', note: 'EU cosmetics that keep for more than 30 months (Regulation (EC) 1223/2009).', rule: 'applies', w: 90, mm: 10, text: ['Months', '12M'],
    art: v => [C(5, ...box(12, 44, 78, 96)), L(5, [18, 36], [72, 36]), C(5, [14, 24], [70, 4], [75, 16], [19, 34]), T(v, 45, 80, 28, 56)] },

  { id: 'origin', group: 'Seller data', name: 'Country of origin', note: 'US Customs asks for it in English on imported goods (19 U.S.C. 1304).', rule: 'applies', w: 260, mm: 8, text: ['Country', 'China'],
    art: v => [T('MADE IN', 130, 42, 40, 250), T(v.toUpperCase(), 130, 92, 44, 250)] },
  { id: 'barcode', group: 'Seller data', name: 'Barcode area', note: 'Room for an EAN-13 or UPC-A at full size, 37.3 × 25.9 mm with quiet zones. For a real one, use Add barcode under Text, logo and pictures.', rule: 'info', w: 144, mm: 25.93, min: 20.7,
    art: () => [C(2, ...box(1, 1, 143, 99)), T('Barcode', 72, 50, 20, 120), T('EAN-13 or UPC-A', 72, 72, 13, 120)] },
  { id: 'lot', group: 'Seller data', name: 'Batch and date area', note: 'Empty field for a printer or a stamp.', rule: 'info', w: 240, mm: 14, text: ['Heading', 'LOT / EXP'],
    art: v => [C(2.5, ...box(2, 2, 238, 98)), T(v, 120, 28, 20, 220)] },
  { id: 'maker', group: 'Seller data', name: 'Maker or importer', note: 'Room for a name and address. EU product safety rules ask for the maker and an EU contact.', rule: 'info', w: 300, mm: 14, text: ['First line', 'Company name'],
    art: v => [C(2.5, ...box(2, 2, 298, 98)), T(v, 150, 36, 22, 280), T('address and contact', 150, 68, 16, 280)] },

  frame('fsc', 'FSC', 'Needs a supplier with an FSC certificate, or a promotional licence from FSC.'),
  frame('dot', 'Green Dot', 'Needs a contract with the national licence holder.'),
  frame('h2r', 'How2Recycle', 'US label, for members of the programme only.'),
  frame('triman', 'Triman', 'France, with sorting instructions from the eco-organisation.'),
  frame('ukca', 'UKCA', 'Great Britain, after the conformity steps. Use the government artwork.'),
]

export type Chosen = { key: number; id: string; value: string
  /** Null while the field is empty. */
  mm: number | null
  /** `zoneKey` of the panel the seller picked, or null for the best one. */
  zone: string | null
}
const MM_MIN = 3
export const MM_MAX = 300
export const minMm = (m: Mark) => m.min ?? MM_MIN
export const sizeOk = (c: Chosen): c is Chosen & { mm: number } => c.mm !== null && c.mm >= minMm(MARKS.find(m => m.id === c.id)!) && c.mm <= MM_MAX
export type Placed = {
  key: number; shapes: Shape[]; mm: number; part: number
  /** `zoneKey` of its side, and the width and height of the drawing. */
  side: string; w: number; h: number
  /** Maps the drawing to millimetres on the mirrored blank. */
  at: (p: Pt) => Pt
  zone: number; angle: number; fits: boolean
}

const inPoly = ([x, y]: Pt, poly: Pt[]) => {
  let odd = false
  poly.forEach(([a, b], i) => { const [c, d] = poly[(i + 1) % poly.length]; if (b > y !== d > y && x < ((c - a) * (y - b)) / (d - b) + a) odd = !odd })
  return odd
}
/** True when the segment runs through the inside of the box; touching its edge is fine. */
const crosses = ([ax, ay]: Pt, [bx, by]: Pt, x0: number, y0: number, x1: number, y1: number) => {
  let from = 0, to = 1
  for (const [a, d, lo, hi] of [[ax, bx - ax, x0 + 1e-6, x1 - 1e-6], [ay, by - ay, y0 + 1e-6, y1 - 1e-6]]) {
    if (Math.abs(d) < 1e-12) { if (a <= lo || a >= hi) return false; continue }
    from = Math.max(from, Math.min((lo - a) / d, (hi - a) / d)); to = Math.min(to, Math.max((lo - a) / d, (hi - a) / d))
  }
  return from < to
}
/** Is this box, upright on the panel, clear of its edges and holes? */
export function clearOn(z: Zone, left: number, top: number, w: number, h: number): boolean {
  const cos = Math.cos(z.angle), sin = Math.sin(z.angle), x = left + w / 2, y = top + h / 2
  const centre: Pt = [x * cos - y * sin, x * sin + y * cos]
  // Inside when the centre is, and no edge of the panel or of a hole runs through the box.
  const clear = (loop: Pt[]) => { const q = loop.map(([a, b]): Pt => [a * cos + b * sin, -a * sin + b * cos]); return !q.some((a, i) => crosses(a, q[(i + 1) % q.length], left, top, left + w, top + h)) }
  return inPoly(centre, z.poly) && !z.holes.some(l => inPoly(centre, l)) && [z.poly, ...z.holes].every(clear)
}
/** The first of equal panels wins: it is the front one. */
export const bestZone = (z: Zone[]) => z.reduce((b, v, i) => (v.score > z[b].score * 1.02 ? i : b), 0)

/** Lays the marks of every panel in centred rows, upright on the finished package. A mark with a size out of range is left out. */
export function placeMarks(chosen: Chosen[], zones: Zone[], where: 'top' | 'middle' | 'bottom' = 'middle'): Placed[] {
  const out: Placed[] = [], best = zones.length ? bestZone(zones) : -1
  const names = zones.map(z => `${z.part}:${z.panel}`), sized = chosen.filter(sizeOk)
  const target = (c: Chosen) => { const i = c.zone === null ? -1 : names.indexOf(c.zone); return i < 0 ? best : i }
  zones.forEach((z, zi) => {
    const own = sized.filter(c => target(c) === zi).map(c => ({ c, m: MARKS.find(m => m.id === c.id)! }))
    if (!own.length) return
    const cos = Math.cos(z.angle), sin = Math.sin(z.angle)
    const back = ([x, y]: Pt): Pt => [x * cos + y * sin, -x * sin + y * cos], turn = ([x, y]: Pt): Pt => [x * cos - y * sin, x * sin + y * cos]
    const p = z.poly.map(back), xs = p.map(q => q[0]), ys = p.map(q => q[1])
    const x0 = Math.min(...xs), x1 = Math.max(...xs), y0 = Math.min(...ys), y1 = Math.max(...ys)
    const edge = Math.min(5, (x1 - x0) * 0.05), gap = Math.min(...own.map(o => o.c.mm)) * 0.3
    const rows: { items: { o: (typeof own)[number]; w: number }[]; w: number; h: number }[] = []
    for (const o of own) {
      const w = (o.m.w * o.c.mm) / 100, last = rows[rows.length - 1]
      if (last && last.w + gap + w <= x1 - x0 - 2 * edge) { last.items.push({ o, w }); last.w += gap + w; last.h = Math.max(last.h, o.c.mm) } else rows.push({ items: [{ o, w }], w, h: o.c.mm })
    }
    const total = rows.reduce((a, r) => a + r.h, 0) + gap * (rows.length - 1)
    let y = where === 'top' ? y0 + edge : where === 'bottom' ? y1 - edge - total : (y0 + y1 - total) / 2
    for (const r of rows) {
      let x = (x0 + x1 - r.w) / 2
      for (const { o, w } of r.items) {
        const left = x, top = y + (r.h - o.c.mm) / 2, k = o.c.mm / 100
        out.push({
          key: o.c.key, mm: o.c.mm, zone: zi, part: z.part, side: `${z.part}:${z.panel}`, w: o.m.w, h: 100, angle: z.angle, shapes: o.m.art(o.c.value),
          at: ([a, b]) => turn([left + a * k, top + b * k]),
          fits: clearOn(z, left, top, w, o.c.mm),
        })
        x += w + gap
      }
      y += r.h + gap
    }
  })
  return out
}
