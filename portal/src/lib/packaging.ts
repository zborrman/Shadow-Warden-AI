// Packaging & Pallets: box, pallet and container arithmetic. Pure functions, no imports and
// no network: everything runs in the seller's browser. Millimetres and kilograms inside;
// inches and pounds exist only at the edges. Sources: docs/packaging-planner-plan.md.
// Tested by portal/e2e/packaging.test.mjs.

export const IN = 25.4
export const LB = 0.45359237
/** 1 lbf/in of edge crush in kN/m. */
export const LBF_IN = 0.1751268
export const CHECKED = '2026-12-23'

export type Dims = { l: number; w: number; h: number }
export type Rect = { x: number; y: number; w: number; h: number }

// ---------------------------------------------------------------- reference data

export type StyleId = '0201' | '0203' | '0200'
/** `ends`: board layers added to the height by the closed flaps, top and bottom together. */
export const STYLES: Record<StyleId, { name: string; ends: number; top: boolean; note: string }> = {
  '0201': { name: 'FEFCO 0201 / RSC (regular slotted)', ends: 4, top: true, note: 'The standard shipping box: the outer flaps meet in the middle.' },
  '0203': { name: 'FEFCO 0203 / FOL (full overlap)', ends: 6, top: true, note: 'The outer flaps overlap fully: stronger ends, more board.' },
  '0200': { name: 'FEFCO 0200 / HSC (half slotted, open top)', ends: 2, top: false, note: 'No top flaps: needs a separate lid or a tray.' },
}

export type Board = { id: string; region: 'US' | 'EU'; name: string; wall: 1 | 2; caliper: number; ect: number; gsm: number }
const us = (id: string, name: string, wall: 1 | 2, caliperIn: number, ectLbIn: number, lbMsf: number): Board =>
  ({ id, region: 'US', name, wall, caliper: caliperIn * IN, ect: ectLbIn * LBF_IN, gsm: lbMsf * 4.8824 })
/** US calipers and weights: a box maker's published table. EU rows are typical starting
 *  values, not a standard: mills differ, so the screen lets the seller overwrite them. */
export const BOARDS: Board[] = [
  us('us-32b', '32 ECT, B flute, single wall', 1, 0.114, 32, 110),
  us('us-32c', '32 ECT, C flute, single wall', 1, 0.159, 32, 110),
  us('us-44c', '44 ECT, C flute, single wall', 1, 0.168, 44, 150),
  us('us-48bc', '48 ECT, BC flute, double wall', 2, 0.263, 48, 188),
  us('us-51bc', '51 ECT, BC flute, double wall', 2, 0.265, 51, 192),
  us('us-61bc', '61 ECT, BC flute, double wall', 2, 0.273, 61, 225),
  { id: 'eu-e', region: 'EU', name: 'E flute, single wall (typical)', wall: 1, caliper: 1.6, ect: 4.0, gsm: 420 },
  { id: 'eu-b', region: 'EU', name: 'B flute, single wall (typical)', wall: 1, caliper: 3.0, ect: 4.8, gsm: 480 },
  { id: 'eu-c', region: 'EU', name: 'C flute, single wall (typical)', wall: 1, caliper: 4.0, ect: 5.5, gsm: 520 },
  { id: 'eu-eb', region: 'EU', name: 'EB flute, double wall (typical)', wall: 2, caliper: 4.5, ect: 7.0, gsm: 750 },
  { id: 'eu-bc', region: 'EU', name: 'BC flute, double wall (typical)', wall: 2, caliper: 6.8, ect: 8.5, gsm: 850 },
]

/** `maxLoad`: working load on the pallet, kg. EPAL figures are EPAL's; the 48 x 40 in height,
 *  tare and load are common values, not a standard, and the seller can overwrite them. */
export type Pallet = { id: string; name: string; l: number; w: number; h: number; tare: number; maxLoad: number }
export const PALLETS: Pallet[] = [
  { id: 'us', name: 'US 48 × 40 in (GMA)', l: 48 * IN, w: 40 * IN, h: 5.5 * IN, tare: 17, maxLoad: 1000 },
  { id: 'epal1', name: 'Euro pallet EPAL 1, 1200 × 800 mm', l: 1200, w: 800, h: 144, tare: 25, maxLoad: 1500 },
  { id: 'epal3', name: 'EPAL 3, 1200 × 1000 mm', l: 1200, w: 1000, h: 144, tare: 30, maxLoad: 1500 },
]

export type Container = Dims & { id: string; name: string; doorW: number; doorH: number; payload: number }
/** Hapag-Lloyd's own fleet examples; other carriers differ by a few millimetres and kilograms. */
export const CONTAINERS: Container[] = [
  { id: '20', name: '20 ft standard', l: 5900, w: 2352, h: 2395, doorW: 2340, doorH: 2292, payload: 28130 },
  { id: '40', name: '40 ft standard', l: 12032, w: 2352, h: 2395, doorW: 2340, doorH: 2292, payload: 28750 },
  { id: '40hc', name: '40 ft high cube', l: 12032, w: 2350, h: 2700, doorW: 2340, doorH: 2597, payload: 28600 },
  { id: '45hc', name: '45 ft high cube', l: 13556, w: 2352, h: 2700, doorW: 2340, doorH: 2597, payload: 27700 },
]
/** Amazon asks for 6 in between the top of the load and the container roof. */
export const ROOF_CLEARANCE = 6 * IN

export type Market = {
  id: string; name: string; url: string; pallets: string[]
  boxMax: [number, number, number]; boxMin: [number, number, number]
  boxKg: number; boxMinKg: number; heavyKg: number | null; palletKg: number; palletH: number
  /** Space the marketplace wants free before the container doors and along each side wall. */
  doorGap: number; wallGap: number
}
const AMZ_EU = 'https://sellercentral.amazon.es/help/hub/reference/external/G200141510?mons_sel_locale=en_ES'
/** Amazon's published inbound limits, longest side first, checked on CHECKED. */
export const MARKETS: Market[] = [
  { id: 'amz-us', name: 'Amazon FBA, United States', url: 'https://sellercentral.amazon.com/help/hub/reference/external/G200141510', pallets: ['us'],
    boxMax: [36 * IN, 25 * IN, 25 * IN], boxMin: [6 * IN, 4 * IN, 1 * IN], boxKg: 50 * LB, boxMinKg: 1 * LB, heavyKg: null, palletKg: 1500 * LB, palletH: 72 * IN, doorGap: 8 * IN, wallGap: 3 * IN },
  { id: 'amz-eu', name: 'Amazon FBA, EU (not UK)', url: AMZ_EU, pallets: ['epal1'],
    boxMax: [635, 635, 635], boxMin: [152, 100, 25], boxKg: 23, boxMinKg: 0.15, heavyKg: 15, palletKg: 500, palletH: 1800, doorGap: 0, wallGap: 0 },
  { id: 'amz-uk', name: 'Amazon FBA, United Kingdom', url: AMZ_EU, pallets: ['epal3', 'epal1'],
    boxMax: [635, 635, 635], boxMin: [152, 100, 25], boxKg: 23, boxMinKg: 0.15, heavyKg: 15, palletKg: 500, palletH: 1800, doorGap: 0, wallGap: 0 },
]

/** Strength kept after storage, from the Fibre Box Association's published loss factors. */
export const STORAGE: [days: number, keep: number][] = [[10, 0.63], [30, 0.60], [90, 0.55], [180, 0.50]]
export const HUMIDITY: [rh: number, keep: number][] = [[50, 1], [60, 0.90], [70, 0.80], [80, 0.68], [90, 0.48]]
/** Middle of the 40-60 % loss the FBA lists for interlocked layers. */
export const INTERLOCK_KEEP = 0.5

// ---------------------------------------------------------------- box

export type BoxInput = {
  product: Dims; productKg: number
  /** Units along the product's own length, width and height. */
  count: Dims
  /** Free space or cushioning on every side of the packed block. */
  padding: number
  style: StyleId; caliper: number; gsm: number
}

export type Dieline = {
  width: number; height: number; tab: number; slot: number
  panels: [number, number, number, number]; depth: number; major: number; minor: number
  cut: [number, number, number, number][]; crease: [number, number, number, number][]
}

export type Box = {
  units: number; inside: Dims; outside: Dims; dieline: Dieline
  blankArea: number; tareKg: number; grossKg: number; emptyPct: number
}

/** Glue flap: 35 mm, the usual 1 3/8 in. */
const TAB = 35

/** One-piece blank, millimetres, y down. A first draft for the box maker, who sets the final
 *  scoring allowances: each crease takes about one board thickness here. */
export function dieline(inside: Dims, t: number, style: StyleId): Dieline {
  const s = STYLES[style]
  const { l: L, w: W, h: H } = inside
  const panels: Dieline['panels'] = [L + t, W + t, L + t, W + t / 2]
  const depth = H + (s.ends / 2) * t
  const major = style === '0203' ? W + t : (W + t) / 2
  // Two minor flaps lie end to end along the length, so they can never pass its middle.
  const minor = Math.min(major, (L + t) / 2)
  const slot = Math.max(6, 2 * t)
  const top = s.top ? major : 0
  const width = TAB + panels.reduce((a, b) => a + b, 0)
  const height = top + depth + major
  const y0 = top, y1 = top + depth
  const cut: Dieline['cut'] = [], crease: Dieline['crease'] = []

  const xs = [TAB]
  for (const p of panels) xs.push(xs[xs.length - 1] + p)
  // Glue flap, chamfered so it clears the flaps when the box is folded.
  const ch = Math.min(12, depth / 4)
  cut.push([TAB, y0, 0, y0 + ch], [0, y0 + ch, 0, y1 - ch], [0, y1 - ch, TAB, y1])
  crease.push([TAB, y0, TAB, y1])
  for (let i = 0; i < 4; i++) {
    const a = xs[i] + (i === 0 ? 0 : slot / 2)
    const b = xs[i + 1] - (i === 3 ? 0 : slot / 2)
    const f = i % 2 === 0 ? major : minor
    if (s.top) {
      cut.push([a, y0, a, y0 - f], [a, y0 - f, b, y0 - f], [b, y0 - f, b, y0])
      crease.push([a, y0, b, y0])
      if (i < 3) cut.push([b, y0, xs[i + 1] + slot / 2, y0])
    }
    cut.push([a, y1, a, y1 + f], [a, y1 + f, b, y1 + f], [b, y1 + f, b, y1])
    crease.push([a, y1, b, y1])
    if (i < 3) {
      cut.push([b, y1, xs[i + 1] + slot / 2, y1])
      crease.push([xs[i + 1], y0, xs[i + 1], y1])
    }
  }
  if (!s.top) cut.push([TAB, y0, width, y0])
  cut.push([width, y0, width, y1])
  return { width, height, tab: TAB, slot, panels, depth, major, minor, cut, crease }
}

/** False when the slots would eat a whole flap: board too thick for so small a box. */
export const blankWorks = (d: Dieline) => Math.min(...d.panels) > d.slot

export function designBox(i: BoxInput): Box {
  const a = i.product.l * i.count.l + 2 * i.padding
  const b = i.product.w * i.count.w + 2 * i.padding
  // Length is the longer side of the opening, as FEFCO and US box makers both write it.
  const inside = { l: Math.max(a, b), w: Math.min(a, b), h: i.product.h * i.count.h + 2 * i.padding }
  const t = i.caliper
  const outside = { l: inside.l + 2 * t, w: inside.w + 2 * t, h: inside.h + STYLES[i.style].ends * t }
  const d = dieline(inside, t, i.style)
  const units = i.count.l * i.count.w * i.count.h
  const blankArea = (d.width * d.height) / 1e6
  const tareKg = (blankArea * i.gsm) / 1000
  const used = i.product.l * i.product.w * i.product.h * units
  return {
    units, inside, outside, dieline: d, blankArea, tareKg,
    grossKg: units * i.productKg + tareKg,
    emptyPct: 100 * (1 - used / (inside.l * inside.w * inside.h)),
  }
}

// ---------------------------------------------------------------- floor patterns

const fits = (space: number, side: number) => Math.max(0, Math.floor((space + 1e-6) / side))
const block = (x: number, y: number, nx: number, ny: number, w: number, h: number): Rect[] =>
  Array.from({ length: nx * ny }, (_, k) => ({ x: x + (k % nx) * w, y: y + Math.floor(k / nx) * h, w, h }))

/** Most l x w rectangles found on a PL x PW floor: every four-block (pinwheel) layout, which
 *  includes single-block and two-block ones. A strong heuristic, not a proof of the maximum.
 *  Very small boxes, where the search would be slow, get the best two-block layout. */
export function pack(PL: number, PW: number, l: number, w: number): Rect[] {
  if (!(l > 0 && w > 0)) return []
  const bound = Math.floor((PL * PW + 1e-6) / (l * w))
  const nL = fits(PL, l), nW = fits(PW, w)
  let best = 0
  let pick: [number, number, number, number, number, number, number, number] = [0, 0, 0, 0, 0, 0, 0, 0]
  const small = nL * nW * fits(PW, l) * nL > 400_000
  outer:
  for (let a = 0; a <= nL; a++) {                      // block 1: a x b flat boxes, bottom left
    const c = fits(PL - a * l, w)                      // block 2: c x d turned, bottom right
    for (let b = small ? nW : 0; b <= nW; b++) {
      const h = fits(PW - b * w, l)                    // block 4: g x h turned, top left
      for (let d = small ? fits(PW, l) : 0; d <= fits(PW, l); d++) {
        const f = fits(PW - d * l, w)                  // block 3: e x f flat, top right
        for (let e = 0; e <= (small ? 0 : nL); e++) {
          const g = fits(PL - e * l, w)
          // Opposite blocks may only meet at the centre, never overlap.
          if (a && b && e && f && a * l + e * l > PL + 1e-6 && b * w + f * w > PW + 1e-6) continue
          if (c && d && g && h && c * w + g * w > PL + 1e-6 && d * l + h * l > PW + 1e-6) continue
          const n = a * b + c * d + e * f + g * h
          if (n > best) {
            best = n
            pick = [a, b, c, d, e, f, g, h]
            if (best === bound) break outer
          }
        }
      }
    }
  }
  const [a, b, c, d, e, f, g, h] = pick
  return [
    ...block(0, 0, a, b, l, w),
    ...block(PL - c * w, 0, c, d, w, l),
    ...block(PL - e * l, PW - f * w, e, f, l, w),
    ...block(0, PW - h * l, g, h, w, l),
  ]
}

/** Moves a layout as one block: its left edge to `x`, or centred when `x` is null; centred across `W`. */
function place(rects: Rect[], L: number, W: number, x: number | null): Rect[] {
  if (!rects.length) return rects
  const x0 = Math.min(...rects.map(r => r.x)), x1 = Math.max(...rects.map(r => r.x + r.w))
  const y0 = Math.min(...rects.map(r => r.y)), y1 = Math.max(...rects.map(r => r.y + r.h))
  const dx = (x ?? (L - (x1 - x0)) / 2) - x0, dy = (W - (y1 - y0)) / 2 - y0
  return rects.map(r => ({ ...r, x: r.x + dx, y: r.y + dy }))
}

/** The same layer turned or mirrored so that its joints move: what goes on every second layer
 *  of an interlocked stack. `null` when every turn gives the same grid, so nothing interlocks. */
export function alternateLayer(rects: Rect[], L: number, W: number): Rect[] | null {
  const key = (r: Rect) => [r.x, r.y, r.w, r.h].map(v => Math.round(v)).join()
  const same = new Set(rects.map(key))
  const turns: ((r: Rect) => Rect)[] = [
    r => ({ ...r, x: L - r.x - r.w, y: W - r.y - r.h }),
    r => ({ ...r, x: L - r.x - r.w }),
    r => ({ ...r, y: W - r.y - r.h }),
  ]
  for (const turn of turns) {
    const out = rects.map(turn)
    if (out.some(r => !same.has(key(r)))) return out
  }
  return null
}

/** For drawings only: a layout with more than `max` boxes becomes one block of the same extent. */
export function forDrawing(rects: Rect[], max = 400): Rect[] {
  if (rects.length <= max) return rects
  const b = rects.reduce((a, r) => ({ x: Math.min(a.x, r.x), y: Math.min(a.y, r.y), X: Math.max(a.X, r.x + r.w), Y: Math.max(a.Y, r.y + r.h) }),
    { x: Infinity, y: Infinity, X: -Infinity, Y: -Infinity })
  return [{ x: b.x, y: b.y, w: b.X - b.x, h: b.Y - b.y }]
}

// ---------------------------------------------------------------- strength

/** Simplified McKee formula: compression strength in kgf. ECT in kN/m, lengths in mm. */
export function mckee(ect: number, caliper: number, perimeter: number): number {
  return ((5.874 * ect * Math.sqrt(caliper * perimeter)) / 9.80665)
}

export type Strength = { bct: number; keep: number; safe: number; inRange: boolean }
/** `safe`: load one box may carry on top of it, kg, after storage, humidity, pattern and margin. */
export function strength(o: Dims, ect: number, caliper: number, env: { storage: number; humidity: number; interlocked: boolean; margin: number }): Strength {
  const per = 2 * (o.l + o.w)
  const bct = mckee(ect, caliper, per)
  const keep = env.storage * env.humidity * (env.interlocked ? INTERLOCK_KEEP : 1)
  return { bct, keep, safe: (bct * keep) / env.margin, inRange: o.h >= per / 7 && o.l <= 3 * o.w }
}

// ---------------------------------------------------------------- pallet and container

export type PlanInput = {
  pallet: Pallet; container: Container
  /** Highest loaded pallet and heaviest gross weight allowed, pallet included. */
  maxH: number; maxKg: number
  doubleStack: boolean
  /** Space kept between pallets on the container floor. */
  gap: number
  doorGap: number; wallGap: number
  ect: number; caliper: number
  env: { storage: number; humidity: number; interlocked: boolean; margin: number }
}

export type LimitedBy = 'height' | 'weight' | 'strength'
export type PalletPlan = {
  layer: Rect[]; layers: number; boxes: number; height: number; grossKg: number; loadKg: number
  areaPct: number; limitedBy: LimitedBy; loadOnBottom: number; strength: Strength
}

/** Highest stack that passes the door and leaves the roof clearance. */
export const stackHeight = (c: Container) => Math.min(c.doorH, c.h - ROOF_CLEARANCE)

export function planPallet(box: Box, p: PlanInput): PalletPlan | null {
  const o = box.outside
  const layer = place(pack(p.pallet.l, p.pallet.w, o.l, o.w), p.pallet.l, p.pallet.w, null)
  const per = layer.length
  if (!per) return null
  const top = Math.min(p.maxH, stackHeight(p.container) / (p.doubleStack ? 2 : 1))
  const byHeight = fits(top - p.pallet.h, o.h)
  const byWeight = fits(Math.min(p.maxKg - p.pallet.tare, p.pallet.maxLoad), per * box.grossKg)
  const s = strength(o, p.ect, p.caliper, p.env)
  // Weight on one bottom box: the boxes above it plus its share of a second, identical pallet.
  const onBottom = (n: number) =>
    (n - 1) * box.grossKg + (p.doubleStack ? (p.pallet.tare + n * per * box.grossKg) / per : 0)
  let layers = Math.min(byHeight, byWeight)
  let limitedBy: LimitedBy = byHeight <= byWeight ? 'height' : 'weight'
  while (layers > 0 && onBottom(layers) > s.safe) { layers--; limitedBy = 'strength' }
  const boxes = layers * per
  const loadKg = boxes * box.grossKg
  return {
    layer, layers, boxes, height: p.pallet.h + layers * o.h, grossKg: loadKg + p.pallet.tare, loadKg,
    areaPct: (100 * per * o.l * o.w) / (p.pallet.l * p.pallet.w),
    limitedBy, loadOnBottom: layers ? onBottom(layers) : 0, strength: s,
  }
}

export type ContainerPlan = {
  floor: Rect[]; tiers: number; pallets: number; boxes: number; units: number; kg: number
  volumePct: number; limitedBy: 'space' | 'weight'
}

export function planContainer(box: Box, plan: PalletPlan, p: PlanInput, c: Container = p.container): ContainerPlan {
  const g = p.gap
  const width = Math.min(c.doorW, c.w - 2 * p.wallGap)
  // Loaded from the front wall back, centred between the side walls.
  const floor = place(pack(c.l - p.doorGap + g, width + g, p.pallet.l + g, p.pallet.w + g)
    .map(r => ({ x: r.x, y: r.y, w: r.w - g, h: r.h - g })), c.l, c.w, 0)
  const room = stackHeight(c)
  const tiers = plan.height > room ? 0 : p.doubleStack && plan.height * 2 <= room ? 2 : 1
  const bySpace = plan.layers ? floor.length * tiers : 0
  const pallets = Math.min(bySpace, fits(c.payload, plan.grossKg))
  const boxes = pallets * plan.boxes
  const o = box.outside
  return {
    floor, tiers, pallets, boxes, units: boxes * box.units, kg: pallets * plan.grossKg,
    volumePct: (100 * boxes * o.l * o.w * o.h) / (c.l * c.w * c.h),
    limitedBy: pallets < bySpace ? 'weight' : 'space',
  }
}

// ---------------------------------------------------------------- air freight

export const AIR_CHECKED = '2026-12-24'
export type AirService = {
  id: string; name: string; packages: 'pallets' | 'boxes'
  /** Highest package the aircraft takes, shipping pallet included. Pallets only. */
  maxH: number | null
  /** Volume that is charged as one kilogram (cm3) or one pound (in3). */
  divisor: number; bill: 'kg' | 'lb'
  /** Couriers round every package up, air cargo rounds the whole shipment. */
  perPackage: boolean
}
export const AIR: AirService[] = [
  { id: 'belly', name: 'Air cargo on pallets, passenger plane', packages: 'pallets', maxH: 1600, divisor: 6000, bill: 'kg', perPackage: false },
  { id: 'freighter', name: 'Air cargo on pallets, cargo plane', packages: 'pallets', maxH: 2440, divisor: 6000, bill: 'kg', perPackage: false },
  { id: 'loose', name: 'Air cargo, loose boxes', packages: 'boxes', maxH: null, divisor: 6000, bill: 'kg', perPackage: false },
  { id: 'courier-kg', name: 'Express courier, billed in kg', packages: 'boxes', maxH: null, divisor: 5000, bill: 'kg', perPackage: true },
  { id: 'courier-lb', name: 'Express courier, billed in lb', packages: 'boxes', maxH: null, divisor: 139, bill: 'lb', perPackage: true },
]

const roundUp = (v: number, step: number) => Math.ceil(v / step - 1e-9) * step

/** What a carrier charges for: the heavier of real and volume weight, rounded up. In kilograms. */
export function chargeable(groups: { size: Dims; kg: number; count: number }[], s: AirService): { volumeKg: number; chargeableKg: number } {
  const lb = s.bill === 'lb'
  const unit = lb ? LB : 1
  const step = lb ? 1 : 0.5
  let real = 0, volume = 0, billed = 0
  for (const g of groups) {
    // Couriers that bill in pounds count every started inch.
    const side = (mm: number) => (lb ? Math.ceil(mm / IN - 1e-6) : mm / 10)
    const v = (side(g.size.l) * side(g.size.w) * side(g.size.h)) / s.divisor
    const r = g.kg / unit
    real += r * g.count
    volume += v * g.count
    billed += roundUp(Math.max(r, v), step) * g.count
  }
  return { volumeKg: volume * unit, chargeableKg: (s.perPackage ? billed : roundUp(Math.max(real, volume), step)) * unit }
}

export type AirPlan = {
  boxes: number; packages: number; perPallet: number; palletHeight: number
  /** Height of the last pallet when it is not full, else 0. */
  lastHeight: number
  realKg: number; volumeKg: number; chargeableKg: number; m3: number
}

/** The shipment by air. Null when the pallet cannot be loaded under the height limit.
 *  A last box that is not full counts as a full one. */
export function planAir(box: Box, p: PlanInput, pieces: number, s: AirService): AirPlan | null {
  const boxes = Math.ceil(pieces / box.units)
  let groups: { size: Dims; kg: number; count: number }[]
  let perPallet = 0, palletHeight = 0, lastHeight = 0
  if (s.packages === 'boxes') groups = [{ size: box.outside, kg: box.grossKg, count: boxes }]
  else {
    // The sea container does not limit this pallet, and nothing is stacked on it.
    const open = { ...p.container, h: Infinity, doorH: Infinity }
    const pp = planPallet(box, { ...p, container: open, doubleStack: false, maxH: Math.min(p.maxH, s.maxH ?? Infinity) })
    if (!pp?.layers) return null
    perPallet = pp.boxes
    palletHeight = pp.height
    const size = (h: number) => ({ l: p.pallet.l, w: p.pallet.w, h })
    const full = Math.floor(boxes / perPallet)
    const rest = boxes % perPallet
    groups = full ? [{ size: size(pp.height), kg: pp.grossKg, count: full }] : []
    if (rest) {
      lastHeight = p.pallet.h + Math.ceil(rest / pp.layer.length) * box.outside.h
      groups.push({ size: size(lastHeight), kg: p.pallet.tare + rest * box.grossKg, count: 1 })
    }
  }
  const sum = (f: (g: { size: Dims; kg: number }) => number) => groups.reduce((t, g) => t + f(g) * g.count, 0)
  return {
    boxes, packages: sum(() => 1), perPallet, palletHeight, lastHeight,
    realKg: sum(g => g.kg), m3: sum(g => g.size.l * g.size.w * g.size.h) / 1e9, ...chargeable(groups, s),
  }
}

/** Freight for the shipment: a rate per chargeable kilogram plus fixed fees. */
export const airCost = (chargeableKg: number, ratePerKg: number, fees: number) => chargeableKg * ratePerKg + fees

// ---------------------------------------------------------------- checks

export type Check = { ok: boolean | null; text: string }
const sorted = (d: Dims) => [d.l, d.w, d.h].sort((a, b) => b - a)

/** Compares the design with the marketplace's published limits. `ok: null` = worth a look. */
export function checks(box: Box, plan: PalletPlan | null, m: Market | null, p: PlanInput, fmt: { len: (mm: number) => string; kg: (kg: number) => string }): Check[] {
  const out: Check[] = []
  if (m) {
    const s = sorted(box.outside)
    out.push({ ok: s.every((v, i) => v <= m.boxMax[i] + 0.05), text: `Box size within ${m.boxMax.map(fmt.len).join(' × ')}` })
    out.push({ ok: s.every((v, i) => v >= m.boxMin[i] - 0.05), text: `Box not smaller than ${m.boxMin.map(fmt.len).join(' × ')}` })
    out.push({ ok: box.grossKg <= m.boxKg + 1e-6, text: `Packed box ${fmt.kg(box.grossKg)}, limit ${fmt.kg(m.boxKg)}` })
    if (box.grossKg < m.boxMinKg) out.push({ ok: null, text: `Packed box is lighter than ${fmt.kg(m.boxMinKg)}` })
    if (m.heavyKg !== null && box.grossKg > m.heavyKg) {
      out.push({ ok: null, text: `Over ${fmt.kg(m.heavyKg)}: put a “Heavy Package” label on the top and all four sides` })
    }
    out.push({ ok: m.pallets.includes(p.pallet.id), text: 'Pallet size this marketplace accepts' })
    if (plan?.layers) {
      out.push({ ok: plan.height <= m.palletH + 0.05, text: `Loaded pallet ${fmt.len(plan.height)} high, limit ${fmt.len(m.palletH)}` })
      out.push({ ok: plan.grossKg <= m.palletKg + 1e-6, text: `Loaded pallet ${fmt.kg(plan.grossKg)}, limit ${fmt.kg(m.palletKg)}` })
    }
  }
  if (plan) {
    if (!plan.strength.inRange) {
      out.push({ ok: null, text: 'This box is very flat or very long, so the strength formula is less reliable: ask for a compression test' })
    }
    if (plan.areaPct < 80) {
      out.push({ ok: null, text: `Boxes cover ${plan.areaPct.toFixed(0)}% of the pallet: a different box size would use it better` })
    }
  }
  return out
}

// ---------------------------------------------------------------- arrangements

export type Suggestion = { count: Dims; product: Dims; box: Box; perPallet: number; perContainer: number; ok: boolean; steady: boolean }

/** Our own rule of thumb: a taller or longer box tips over or sags easily. */
export const isSteady = (o: Dims) => o.h <= 2 * o.w && o.l <= 3 * o.w

type Packed = Pick<Suggestion, 'count' | 'product' | 'box' | 'ok' | 'steady'>

/** Every box that holds `units` pieces and can be made, whether or not it suits a pallet. */
function boxesFor(units: number, i: Omit<BoxInput, 'count'>, m: Market | null, upright: boolean): Packed[] {
  const { l, w, h } = i.product
  const lies: Dims[] = upright ? [{ l, w, h }] : [{ l, w, h }, { l, w: h, h: w }, { l: w, w: h, h: l }]
  const seen = new Set<string>()
  const out: Packed[] = []
  for (const product of lies) for (let a = 1; a <= units; a++) {
    if (units % a) continue
    for (let b = 1; b <= units / a; b++) {
      if ((units / a) % b) continue
      const count = { l: a, w: b, h: units / a / b }
      const box = designBox({ ...i, product, count })
      if (!blankWorks(box.dieline)) continue
      const key = [box.outside.l, box.outside.w, box.outside.h].map(v => v.toFixed(1)).join('x')
      if (seen.has(key)) continue
      seen.add(key)
      const s = sorted(box.outside)
      const ok = !m || (s.every((v, k) => v <= m.boxMax[k] + 0.05 && v >= m.boxMin[k] - 0.05) && box.grossKg <= m.boxKg)
      out.push({ count, product, box, ok, steady: isSteady(box.outside) })
    }
  }
  return out
}

/** The box for loose air freight when none works on the sea pallet: the smallest one, steady boxes first. */
export function looseBox(units: number, i: Omit<BoxInput, 'count'>, m: Market | null, upright: boolean): Box | null {
  const size = (o: Dims) => o.l * o.w * o.h
  return boxesFor(units, i, m, upright).sort((x, y) => Number(y.ok) - Number(x.ok) || Number(y.steady) - Number(x.steady)
    || size(x.box.outside) - size(y.box.outside))[0]?.box ?? null
}

/** Ways to pack `units` pieces in one box, boxes that stand steadily first, then best container use. `product` is the piece as
 *  it lies in the box; with `upright` it only turns on its base. */
export function suggest(units: number, i: Omit<BoxInput, 'count'>, m: Market | null, p: PlanInput, upright: boolean, top = 5): Suggestion[] {
  const out: Suggestion[] = []
  for (const c of boxesFor(units, i, m, upright)) {
    const plan = planPallet(c.box, p)
    if (plan?.layers) out.push({ ...c, perPallet: plan.boxes * units, perContainer: planContainer(c.box, plan, p).units })
  }
  return out.sort((x, y) => Number(y.ok) - Number(x.ok) || Number(y.steady) - Number(x.steady) || y.perContainer - x.perContainer
    || y.perPallet - x.perPallet || x.box.blankArea - y.box.blankArea).slice(0, top)
}

// ---------------------------------------------------------------- files

/** R12 DXF of the blank, 1:1 in millimetres, on layers CUT and CREASE. */
export function dielineDxf(d: Pick<Dieline, 'cut' | 'crease' | 'height'>): string {
  const line = (layer: string, [x1, y1, x2, y2]: number[]) =>
    ['0', 'LINE', '8', layer, '10', x1.toFixed(3), '20', (d.height - y1).toFixed(3), '30', '0',
      '11', x2.toFixed(3), '21', (d.height - y2).toFixed(3), '31', '0']
  const layer = (name: string, color: string) => ['0', 'LAYER', '2', name, '70', '0', '62', color, '6', 'CONTINUOUS']
  return ['0', 'SECTION', '2', 'HEADER', '9', '$ACADVER', '1', 'AC1009', '9', '$INSUNITS', '70', '4', '0', 'ENDSEC',
    '0', 'SECTION', '2', 'TABLES', '0', 'TABLE', '2', 'LAYER', '70', '2', ...layer('CUT', '1'), ...layer('CREASE', '5'), '0', 'ENDTAB', '0', 'ENDSEC',
    '0', 'SECTION', '2', 'ENTITIES', ...d.cut.flatMap(s => line('CUT', s)), ...d.crease.flatMap(s => line('CREASE', s)),
    '0', 'ENDSEC', '0', 'EOF'].join('\r\n') + '\r\n'
}
