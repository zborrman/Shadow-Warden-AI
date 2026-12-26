// Ready package designs: colours, ornaments and words set out on whatever sides a package has.
// A design is laid out in shares of a side, so it suits any style and any size. Our own work; the
// words are placeholders for the seller's. Pure functions, no network.
import { ART_COUNT, boxOf, nextKey, placeArt, room, type Art, type Base, type Font, type Turn } from './packArt'
import { PLAIN, type Look, type Pattern } from './packLook'
import { MARKS, bestZone, placeMarks, type Chosen } from './packMarks'
import { ornament } from './packShapes'
import { zoneKey, type Size, type Zone } from './packStyles'

export type Words = { brand: string; product: string; line: string }
export type DesignGroup = 'Food and drink' | 'Beauty and care' | 'Gifts and home' | 'Shipping'
export const DESIGN_GROUPS: DesignGroup[] = ['Food and drink', 'Beauty and care', 'Gifts and home', 'Shipping']
type Layout = 'classic' | 'band' | 'badge' | 'bold' | 'scene' | 'split' | 'quiet' | 'label' | 'arch'
export type Design = {
  id: string; name: string; group: DesignGroup
  /** The package it is shown on, millimetres. */
  style: string; size: Size; material: string
  product: string; line: string
  layout: Layout; motif: string; font: Font; upper?: boolean
  /** Null leaves the board bare. `ink` is read on it, `on` is read on `accent`. */
  ground: string | null; ink: string; accent: string; on: string
  inside: string | null
  /** Narrow sides, or the second piece of a set, in the accent colour. */
  second?: boolean
  pattern?: Pattern; pitch?: number; dots?: string
}
const S = (l: number, w: number, h: number): Size => ({ l, w, h })

export const DESIGNS: Design[] = [
  { id: 'roast', name: 'Dark roast', group: 'Food and drink', style: 'seal', size: S(90, 60, 190), material: 'white', product: 'Ground coffee', line: '250 g', layout: 'classic', motif: 'bean', font: 'serif', upper: true, ground: '#2b1d16', ink: '#f0dfc4', accent: '#c98a4b', on: '#2b1d16', inside: null },
  { id: 'tea', name: 'Tea garden', group: 'Food and drink', style: 'hex', size: S(0, 90, 130), material: 'white', product: 'Green tea', line: '100 g', layout: 'arch', motif: 'sprig', font: 'serif', ground: '#e9efe0', ink: '#1f4a35', accent: '#1f4a35', on: '#e9efe0', inside: null },
  { id: 'cocoa', name: 'Cocoa drawer', group: 'Food and drink', style: 'drawer', size: S(160, 80, 25), material: 'white', product: 'Dark chocolate', line: '12 pieces', layout: 'split', motif: 'leaf', font: 'serif', ground: '#5a1f2b', ink: '#f7e6d8', accent: '#e0a458', on: '#3b131b', inside: '#e0a458', second: true },
  { id: 'citrus', name: 'Citrus press', group: 'Food and drink', style: 'ste', size: S(70, 70, 200), material: 'white', product: 'Orange and lemon', line: '500 ml', layout: 'scene', motif: 'citrus', font: 'sans', upper: true, ground: '#ffd95a', ink: '#7a2e0b', accent: '#f0641e', on: '#2a1006', inside: null },
  { id: 'bakery', name: 'Corner bakery', group: 'Food and drink', style: 'bakery', size: S(220, 220, 90), material: 'kraft', product: 'Baked today', line: 'Cakes and pastry', layout: 'badge', motif: 'cup', font: 'serif', ground: null, ink: '#2c1a10', accent: '#fbf3e4', on: '#5a2d16', inside: null },
  { id: 'spice', name: 'Spice market', group: 'Food and drink', style: 'rte', size: S(60, 40, 110), material: 'white', product: 'Smoked paprika', line: '80 g', layout: 'band', motif: 'flame', font: 'sans', upper: true, ground: '#b3321f', ink: '#fff1de', accent: '#f4b942', on: '#4a130b', inside: null, second: true },

  { id: 'serum', name: 'Quiet serum', group: 'Beauty and care', style: 'rte', size: S(45, 45, 140), material: 'white', product: 'Face serum', line: '30 ml', layout: 'quiet', motif: 'drop', font: 'sans', ground: '#f4f1ec', ink: '#2d2a26', accent: '#b9a88f', on: '#1f1b16', inside: '#b9a88f' },
  { id: 'night', name: 'Midnight gold', group: 'Beauty and care', style: 'ste', size: S(80, 45, 115), material: 'white', product: 'Eau de parfum', line: '50 ml', layout: 'classic', motif: 'spark', font: 'serif', upper: true, ground: '#11182b', ink: '#ecd9a8', accent: '#c9a45c', on: '#11182b', inside: '#c9a45c' },
  { id: 'soap', name: 'Botanical soap', group: 'Beauty and care', style: 'pillow', size: S(150, 95, 32), material: 'white', product: 'Hand soap', line: '120 g', layout: 'split', motif: 'sprig', font: 'serif', ground: '#f3e9dd', ink: '#33503d', accent: '#7fa08a', on: '#13251a', inside: null },
  { id: 'candle', name: 'Candle glow', group: 'Beauty and care', style: 'oct', size: S(0, 90, 110), material: 'white', product: 'Scented candle', line: '180 g', layout: 'arch', motif: 'flame', font: 'serif', ground: '#d9b8a6', ink: '#48231c', accent: '#7c3a2d', on: '#fbe9dc', inside: null },
  { id: 'bloom', name: 'In bloom', group: 'Beauty and care', style: 'ribbon', size: S(150, 110, 45), material: 'white', product: 'Body care set', line: '3 pieces', layout: 'badge', motif: 'flower', font: 'serif', ground: '#f1c6cf', ink: '#6d1f3a', accent: '#6d1f3a', on: '#ffeaf0', inside: '#6d1f3a', second: true, pattern: 'dots', pitch: 14, dots: '#f7dbe1' },

  { id: 'gift', name: 'Ribbon and red', group: 'Gifts and home', style: 'gift', size: S(180, 180, 80), material: 'white', product: 'A gift for you', line: 'With love', layout: 'label', motif: 'bow', font: 'serif', ground: '#a51c2d', ink: '#fff3e6', accent: '#fff3e6', on: '#8a1424', inside: '#fff3e6', second: true },
  { id: 'jewel', name: 'Fine jewellery', group: 'Gifts and home', style: 'drawer', size: S(90, 90, 30), material: 'white', product: 'Fine jewellery', line: 'Handle with care', layout: 'quiet', motif: 'gem', font: 'serif', upper: true, ground: '#0f4c4a', ink: '#f1e7d0', accent: '#d8b974', on: '#0b2f2e', inside: '#d8b974', second: true },
  { id: 'party', name: 'Confetti party', group: 'Gifts and home', style: 'mailer', size: S(260, 200, 80), material: 'we', product: 'Party box', line: 'Open and enjoy', layout: 'label', motif: 'confetti', font: 'sans', ground: '#26307a', ink: '#ffd84d', accent: '#ff7a59', on: '#26060a', inside: '#ff7a59' },
  { id: 'toy', name: 'Little rocket', group: 'Gifts and home', style: 'ste', size: S(140, 70, 180), material: 'white', product: 'Building set', line: '64 pieces', layout: 'scene', motif: 'rocket', font: 'sans', upper: true, ground: '#c9e6f5', ink: '#12355b', accent: '#c9301d', on: '#ffffff', inside: null, second: true },
  { id: 'pets', name: 'Happy paws', group: 'Gifts and home', style: 'snap', size: S(130, 80, 200), material: 'kraft', product: 'Dog treats', line: '400 g', layout: 'band', motif: 'paw', font: 'sans', ground: null, ink: '#2b1a0f', accent: '#1f5f5b', on: '#fff6e6', inside: null },
  { id: 'boutique', name: 'Boutique bag', group: 'Gifts and home', style: 'bag', size: S(240, 100, 310), material: 'paper', product: 'Boutique', line: 'Since today', layout: 'bold', motif: 'star', font: 'serif', ground: '#f3ede3', ink: '#1c1c1c', accent: '#d2683f', on: '#120702', inside: null, second: true },

  { id: 'crate', name: 'One-ink kraft', group: 'Shipping', style: 'rsc', size: S(300, 220, 180), material: 'b', product: 'Packed with care', line: 'Thank you for your order', layout: 'classic', motif: 'leaf', font: 'sans', upper: true, ground: null, ink: '#231509', accent: '#231509', on: '#f6e7d2', inside: null },
  { id: 'loud', name: 'Loud mailer', group: 'Shipping', style: 'mailer', size: S(300, 220, 90), material: 'we', product: 'Your order is here', line: 'Open here', layout: 'bold', motif: 'bolt', font: 'sans', upper: true, ground: '#ff5a36', ink: '#1a0b06', accent: '#1a0b06', on: '#ffd7cc', inside: '#1a0b06' },
  { id: 'peak', name: 'Mountain post', group: 'Shipping', style: 'mailer', size: S(260, 180, 70), material: 'we', product: 'Outdoor gear', line: 'Made for the trail', layout: 'scene', motif: 'peaks', font: 'sans', upper: true, ground: '#e8e4d8', ink: '#23413b', accent: '#23413b', on: '#f2efe6', inside: '#d98841' },
]
export const designOf = (id: string) => DESIGNS.find(d => d.id === id)!

const OPPOSITE: Record<string, string> = { Front: 'Back', Back: 'Front', Top: 'Bottom', Bottom: 'Top', Left: 'Right', Right: 'Left' }
const lying = (z: Zone) => /^(Top|Bottom)/.test(z.side)

/** Which side does what: the main one, the one for the small print, the narrow ones, the lid. */
export function roles(zones: Zone[]) {
  const main = zones[bestZone(zones)], size = (z: Zone) => { const r = room(z); return r.w * r.h }
  const back = zones.filter(z => z !== main && z.side.startsWith(OPPOSITE[main.side.split(' ')[0]])).sort((a, b) => size(b) - size(a))[0] ?? null
  const rest = zones.filter(z => z !== main && z !== back), tops = rest.filter(z => z.side.startsWith('Top'))
  return { main, back, sides: rest.filter(z => !lying(z)), top: tops.length === 1 ? tops[0] : null }
}

/** Where a piece goes: its middle, and the most room it may take, as shares of the side. */
type Spot = { x?: number; y?: number; w: number; h: number; turn?: Turn; /** An exact width and height, for blocks and frames. */ full?: boolean }

export function compose(d: Design, zones: Zone[], words: Words): { look: Look; art: Art[]; marks: Chosen[] } {
  const base: Look = { ...PLAIN, outside: d.ground, inside: d.inside, pattern: d.pattern ?? 'none', accent: d.dots ?? d.accent, pitch: d.pitch ?? 20, sides: {} }
  if (!zones.length) return { look: base, art: [], marks: [] }
  const { main, back, sides, top } = roles(zones), art: Art[] = [], marks: Chosen[] = []
  const brand = d.upper ? words.brand.toUpperCase() : words.brand, product = words.product || d.product, line = words.line || d.line

  /** Adds a piece as large as its spot allows, made smaller until it clears edges and holes, or leaves it out. */
  const add = (z: Zone, s: Spot, make: (b: Base) => Art, least = 2) => {
    const { w: W, h: H } = room(z), turn = s.turn ?? 0
    let a = make({ key: nextKey(), zone: zoneKey(z), mm: 100, x: 50, y: 50, turn })
    if (s.full && a.kind === 'shape') a = { ...a, wide: (100 * s.w * W) / (s.h * H) }
    const b = boxOf(a), lines = a.kind === 'text' ? b.h / 100 : 1
    const across = turn % 180 ? b.h : b.w, down = turn % 180 ? b.w : b.h
    let mm = 100 * Math.min((s.w * W) / across, (s.h * H) / down)
    for (let i = 0; i < 24; i++, mm *= 0.92) {
      mm = Math.floor(mm * 100) / 100
      if (mm < least || mm * lines < 2) return
      const share = (c: number, room: number, size: number) => { const free = room - size; return free < 0.01 ? 50 : Math.min(100, Math.max(0, (100 * (c * room - size / 2)) / free)) }
      a = { ...a, mm, x: share(s.x ?? 0.5, W, (across * mm) / 100), y: share(s.y ?? 0.5, H, (down * mm) / 100) }
      if (placeArt([a], zones)[0]?.fits) { art.push(a); return }
      // A block that cannot fill its place would look broken when smaller.
      if (s.full) return
    }
  }
  const text = (z: Zone, t: string, colour: string, s: Spot, o: { bold?: boolean; italic?: boolean; font?: Font } = {}) => {
    if (t.trim()) add(z, s, b => ({ ...b, kind: 'text', text: t, font: o.font ?? d.font, bold: o.bold ?? true, italic: o.italic ?? false, colour }), 2.2)
  }
  const shape = (z: Zone, id: string, colour: string, s: Spot) => add(z, s, b => ({ ...b, kind: 'shape', shape: id, colour, wide: ornament(id).w }))

  // ---------------------------------------------------------------- the main side
  const { w: W, h: H } = room(main), tall = H > W * 1.25, least = Math.min(W, H), { ink, accent, on } = d
  // The motif takes a second colour where that one shows on the ground.
  const mark = d.ground === null || accent === ink ? ink : accent
  if (main.holes.length) {
    // A window leaves only its rim.
    text(main, brand, ink, { y: 0.03, w: 0.8, h: 0.12 })
    text(main, product, ink, { y: 0.97, w: 0.7, h: 0.09 }, { bold: false })
  } else switch (d.layout) {
    case 'classic':
      shape(main, 'double', mark, { w: 1 - (0.1 * least) / W, h: 1 - (0.1 * least) / H, full: true })
      shape(main, d.motif, mark, { y: 0.27, w: 0.3, h: 0.22 })
      text(main, brand, ink, { y: 0.52, w: 0.72, h: 0.18 })
      shape(main, 'rule', mark, { y: 0.645, w: 0.24, h: 0.05 })
      text(main, product, ink, { y: 0.74, w: 0.62, h: 0.085 }, { bold: false })
      text(main, line, ink, { y: 0.84, w: 0.5, h: 0.055 }, { bold: false, font: 'sans' })
      break
    case 'band':
      shape(main, 'bar', accent, { y: 0.74, w: 1, h: 0.3, full: true })
      shape(main, d.motif, ink, { y: 0.17, w: 0.34, h: 0.2 })
      text(main, brand, ink, { y: 0.43, w: 0.82, h: 0.2 })
      text(main, product, on, { y: 0.7, w: 0.82, h: 0.12 })
      text(main, line, on, { y: 0.82, w: 0.5, h: 0.07 }, { bold: false })
      break
    case 'badge': {
      const r = (k: number) => (k * least) / W, v = (k: number) => (k * least) / H
      shape(main, 'seal', accent, { w: r(0.86), h: v(0.86) })
      shape(main, 'ring', on, { w: r(0.75), h: v(0.75) })
      shape(main, d.motif, on, { y: 0.5 - v(0.19), w: r(0.26), h: v(0.18) })
      text(main, brand, on, { y: 0.5 + v(0.01), w: r(0.58), h: v(0.16) })
      text(main, product, on, { y: 0.5 + v(0.14), w: r(0.48), h: v(0.075) }, { bold: false })
      text(main, line, on, { y: 0.5 + v(0.23), w: r(0.34), h: v(0.055) }, { bold: false })
      break
    }
    case 'bold':
      if (tall) {
        text(main, brand, ink, { x: 0.4, y: 0.46, w: 0.62, h: 0.8, turn: 270 })
        shape(main, d.motif, accent, { x: 0.86, y: 0.09, w: 0.16, h: 0.1 })
      } else {
        text(main, brand, ink, { y: 0.44, w: 0.9, h: 0.5 })
        shape(main, d.motif, accent, { x: 0.9, y: 0.14, w: 0.12, h: 0.18 })
      }
      text(main, product, ink, { y: tall ? 0.94 : 0.82, w: 0.7, h: tall ? 0.05 : 0.1 }, { bold: false })
      break
    case 'scene': {
      const land = d.motif === 'peaks'
      shape(main, land ? 'peaks' : 'waves', accent, { y: 0.8, w: 1, h: 0.4, full: true })
      if (!land) shape(main, d.motif, ink, { y: tall ? 0.46 : 0.42, w: 0.5, h: tall ? 0.24 : 0.28 })
      text(main, brand, ink, { y: tall ? 0.14 : land ? 0.22 : 0.15, w: 0.84, h: land ? 0.24 : 0.16 })
      text(main, product, ink, { y: tall ? 0.26 : land ? 0.42 : 0.265, w: 0.7, h: 0.07 }, { bold: false })
      text(main, line, on, { y: 0.9, w: 0.6, h: 0.08 })
      break
    }
    case 'split':
      if (tall) {
        shape(main, 'bar', accent, { y: 0.24, w: 1, h: 0.48, full: true })
        shape(main, d.motif, on, { y: 0.24, w: 0.6, h: 0.34 })
        text(main, brand, ink, { y: 0.63, w: 0.8, h: 0.16 })
        text(main, product, ink, { y: 0.77, w: 0.7, h: 0.08 }, { bold: false })
        text(main, line, ink, { y: 0.88, w: 0.5, h: 0.055 }, { bold: false, font: 'sans' })
      } else {
        shape(main, 'bar', accent, { x: 0.16, w: 0.32, h: 1, full: true })
        shape(main, d.motif, on, { x: 0.16, w: 0.22, h: 0.64 })
        text(main, brand, ink, { x: 0.66, y: 0.38, w: 0.56, h: 0.32 })
        text(main, product, ink, { x: 0.66, y: 0.63, w: 0.46, h: 0.13 }, { bold: false })
        text(main, line, ink, { x: 0.66, y: 0.8, w: 0.36, h: 0.09 }, { bold: false, font: 'sans' })
      }
      break
    case 'quiet':
      shape(main, d.motif, mark, { y: 0.2, w: 0.24, h: 0.15 })
      text(main, brand, ink, { y: 0.47, w: 0.74, h: 0.16 }, { bold: d.font === 'serif' })
      shape(main, 'rule', mark, { y: 0.6, w: 0.16, h: 0.05 })
      text(main, product, ink, { y: 0.72, w: 0.6, h: 0.07 }, { bold: false })
      text(main, line, ink, { y: 0.88, w: 0.44, h: 0.05 }, { bold: false })
      break
    case 'label':
      if (d.motif === 'confetti') shape(main, 'confetti', ink, { w: 1, h: 1, full: true })
      else {
        // Ribbon both ways, under the label.
        shape(main, 'bar', accent, { w: 1, h: (0.1 * least) / H, full: true })
        shape(main, 'bar', accent, { w: (0.1 * least) / W, h: 1, full: true })
      }
      shape(main, 'bar', accent, { w: 0.72, h: 0.42, full: true })
      shape(main, 'frame', on, { w: 0.67, h: 0.36, full: true })
      if (d.motif !== 'confetti') shape(main, d.motif, accent, { y: 0.17, w: 0.28, h: 0.2 })
      text(main, brand, on, { y: 0.46, w: 0.58, h: 0.17 })
      text(main, product, on, { y: 0.6, w: 0.48, h: 0.075 }, { bold: false })
      break
    case 'arch': {
      shape(main, 'arch', accent, { y: 0.71, w: 0.76, h: 0.58 })
      shape(main, d.motif, on, { y: 0.62, w: 0.4, h: 0.26 })
      text(main, brand, ink, { y: 0.16, w: 0.84, h: 0.13 })
      text(main, product, ink, { y: 0.29, w: 0.74, h: 0.07 }, { bold: false })
      text(main, line, on, { y: 0.88, w: 0.4, h: 0.06 })
      break
    }
  }

  // ---------------------------------------------------------------- the other sides
  const tint = (z: Zone) => {
    if (!d.second) return ink
    base.sides![zoneKey(z)] = { outside: accent, pattern: 'none', accent: d.accent, pitch: base.pitch }
    return on
  }
  // A side by the sides of the main one shares its colour when nothing sets it apart.
  for (const z of sides) {
    const colour = tint(z), { w, h } = room(z)
    // A tray inside a sleeve shows only its ends: words on its long sides would be cut off by the sleeve.
    if (z.holes.length || (z.part !== main.part && zones.some(o => o.part === main.part && o.side === z.side && room(o).h >= h * 0.9))) continue
    if (h > w * 1.5) {
      text(z, brand, colour, { y: 0.54, w: 0.42, h: 0.66, turn: 270 })
      shape(z, d.motif === 'confetti' ? 'star' : d.motif, colour, { y: 0.1, w: 0.46, h: 0.11 })
    } else text(z, brand, colour, { y: d.group === 'Shipping' ? 0.36 : 0.5, w: 0.66, h: 0.34 })
  }
  // Pieces that slide out or lift off: every side they show takes the second colour.
  if (d.second && back && back.part !== main.part) tint(back)
  if (top) shape(top, d.motif === 'confetti' || d.motif === 'peaks' ? 'star' : d.motif, tint(top), { w: 0.5, h: 0.5 })
  if (back && !back.holes.length) {
    const colour = base.sides![zoneKey(back)] ? on : ink, r = room(back)
    text(back, product, colour, { y: 0.13, w: 0.7, h: 0.09 })
    text(back, 'What is in the package,\nhow to use it and\nhow to keep it.', colour, { y: 0.3, w: 0.66, h: 0.2 }, { bold: false, font: 'sans' })
    // Room for the barcode and the maker in the lower half, when they fit.
    let used = 0
    for (const id of ['maker', 'barcode']) {
      const m = MARKS.find(x => x.id === id)!, c: Chosen = { key: marks.length + 1, id, value: m.text?.[1] ?? '', mm: m.mm, zone: zoneKey(back) }
      if (used + m.mm > r.h * 0.45 || !placeMarks([...marks, c], zones, 'bottom').every(p => p.fits)) continue
      marks.push(c); used += m.mm * 1.3
    }
  }
  if (d.group === 'Shipping') for (const z of sides.slice(0, 2)) for (const id of ['up', 'fragile', 'dry']) {
    const { w, h } = room(z), c: Chosen = { key: marks.length + 1, id, value: '', mm: Math.floor(Math.min(100, w * 0.2, h * 0.28)), zone: zoneKey(z) }
    if (c.mm! >= 10 && placeMarks([...marks, c], zones, 'bottom').every(p => p.fits)) marks.push(c)
  }
  return { look: base, art: art.slice(0, ART_COUNT), marks }
}
