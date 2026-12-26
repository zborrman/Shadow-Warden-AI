// The seller's own print: words, a logo, pictures. A piece keeps its place as a share of the free
// room on its panel, so it stays put when the package changes size. Pictures are read, scaled and
// re-encoded in the browser and never leave it.
import { barcodeShapes, barcodeWidth, encode, type CodeKind } from './packBarcode'
import { bestZone, clearOn, type Placed, type Shape } from './packMarks'
import { WIDE_MAX, WIDE_MIN, ornament } from './packShapes'
import { zoneKey, type Pt, type Zone } from './packStyles'

export type Font = 'sans' | 'serif' | 'mono'
export const FONTS: Record<Font, { name: string; css: string; pdf: string }> = {
  sans: { name: 'Plain', css: 'Arial, Helvetica, sans-serif', pdf: 'helvetica' },
  serif: { name: 'Classic', css: '"Times New Roman", Times, serif', pdf: 'times' },
  mono: { name: 'Typewriter', css: '"Courier New", Courier, monospace', pdf: 'courier' },
}
/** `w` and `h` are pixels of the stored picture. */
export type Picture = { name: string; src: string; w: number; h: number; el?: HTMLImageElement }
export type Turn = 0 | 90 | 180 | 270
export type Base = {
  key: number
  /** `zoneKey` of the panel, or null for the best one. */
  zone: string | null
  /** Height of a picture, or of one line of text. Null while the field is empty. */
  mm: number | null
  /** 0 is the left or upper edge of the panel, 50 the middle, 100 the right or lower edge. */
  x: number; y: number; turn: Turn
}
export type TextArt = Base & { kind: 'text'; text: string; font: Font; bold: boolean; italic: boolean; /** Null follows the panel: dark on light, white on dark. */ colour: string | null }
export type ImageArt = Base & { kind: 'image'; picture: Picture }
export type CodeArt = Base & { kind: 'barcode'; code: CodeKind; value: string }
/** One of our ornaments. `wide` is its width as a share of its height, in percent. */
export type ShapeArt = Base & { kind: 'shape'; shape: string; wide: number; colour: string | null }
export type Art = TextArt | ImageArt | CodeArt | ShapeArt
let lastKey = 0
/** Never used twice, so a file that is still being read cannot land on another piece. */
export const nextKey = () => ++lastKey

export const ART_MIN = 2, ART_MAX = 1500, TEXT_MAX = 200, LINES_MAX = 6, ART_COUNT = 40
export const artOk = (a: Art): a is Art & { mm: number } => a.mm !== null && a.mm >= ART_MIN && a.mm <= ART_MAX && (a.kind !== 'shape' || (a.wide >= WIDE_MIN && a.wide <= WIDE_MAX)) && (a.kind !== 'barcode' || !('error' in encode(a.code, a.value)))

// One line of text is a band 100 units high.
const SIZE = 78, BASE = 76
export const fontCss = (s: { size: number; font?: Font; bold?: boolean; italic?: boolean }) =>
  `${s.italic ? 'italic ' : ''}${s.bold === false ? 400 : 600} ${s.size}px ${FONTS[s.font ?? 'sans'].css}`
let pen: CanvasRenderingContext2D | null | undefined
const widthOf = (text: string, a: TextArt) => {
  if (pen === undefined) pen = typeof document === 'undefined' ? null : document.createElement('canvas').getContext('2d')
  if (!pen) return text.length * SIZE * 0.6
  pen.font = fontCss({ ...a, size: SIZE })
  return pen.measureText(text).width
}
const linesOf = (a: TextArt) => a.text.split('\n').slice(0, LINES_MAX)
/** Size of the drawing when `mm` is 100. */
export const boxOf = (a: Art): { w: number; h: number } => {
  if (a.kind === 'image') return { w: (100 * a.picture.w) / a.picture.h, h: 100 }
  if (a.kind === 'barcode') return { w: barcodeWidth(a.code, a.value), h: 100 }
  if (a.kind === 'shape') return { w: Math.max(1, a.wide), h: 100 }
  const lines = linesOf(a)
  return { w: Math.max(1, ...lines.map(l => widthOf(l, a))), h: 100 * lines.length }
}
function shapesOf(a: Art, w: number): Shape[] {
  if (a.kind === 'image') return [{ k: 'image', src: a.picture.src, el: a.picture.el, w, h: 100 }]
  if (a.kind === 'barcode') return barcodeShapes(a.code, a.value)
  if (a.kind === 'shape') return ornament(a.shape).art(w).map(s => (a.colour && s.k !== 'image' ? { ...s, colour: a.colour } : s))
  return linesOf(a).flatMap((text, i): Shape[] => (text.trim()
    ? [{ k: 'text', text, x: w / 2, y: 100 * i + BASE, size: SIZE, font: a.font, bold: a.bold, italic: a.italic, colour: a.colour ?? undefined }] : []))
}

const zoneOf = (a: Art, zones: Zone[]) => { const i = a.zone === null ? -1 : zones.findIndex(z => zoneKey(z) === a.zone); return i < 0 ? bestZone(zones) : i }
/** The panel's box, upright, and the way back to the blank. */
function upright(z: Zone) {
  const cos = Math.cos(z.angle), sin = Math.sin(z.angle)
  const p = z.poly.map(([x, y]): Pt => [x * cos + y * sin, -x * sin + y * cos]), xs = p.map(q => q[0]), ys = p.map(q => q[1])
  const x0 = Math.min(...xs), y0 = Math.min(...ys)
  return { x0, y0, w: Math.max(...xs) - x0, h: Math.max(...ys) - y0, turn: ([x, y]: Pt): Pt => [x * cos - y * sin, x * sin + y * cos] }
}

/** Width and height of a side as the buyer sees it. */
export const room = (z: Zone) => { const { w, h } = upright(z); return { w, h } }

/** Height that makes a piece fill this share of its panel. */
export function sizeFor(a: Art, zones: Zone[], share: number): number {
  if (!zones.length) return 20
  const z = upright(zones[zoneOf(a, zones)]), b = boxOf(a), [w, h] = a.turn % 180 ? [b.h, b.w] : [b.w, b.h]
  return Math.min(ART_MAX, Math.max(ART_MIN, Math.floor(1000 * share * Math.min(z.w / w, z.h / h)) / 10))
}

/** Is there print that no side of the package can take? */
export const dropped = (art: Art[], placed: Placed[]) => art.filter(artOk).length > placed.length

export function placeArt(art: Art[], zones: Zone[]): Placed[] {
  if (!zones.length) return []
  // Barcodes go on top, so nothing the seller adds covers their white field.
  const ready = art.filter(artOk), code = (a: Art) => a.kind === 'barcode'
  return [...ready.filter(a => !code(a)), ...ready.filter(code)].map(a => {
    const zone = zoneOf(a, zones), z = upright(zones[zone]), k = a.mm / 100, box = boxOf(a), w = box.w * k, h = box.h * k
    const [across, down] = a.turn % 180 ? [h, w] : [w, h]
    const left = z.x0 + ((z.w - across) * a.x) / 100, top = z.y0 + ((z.h - down) * a.y) / 100
    const t = (a.turn * Math.PI) / 180, cos = Math.round(Math.cos(t)), sin = Math.round(Math.sin(t))
    return {
      key: a.key, mm: a.mm, zone, part: zones[zone].part, side: zoneKey(zones[zone]), w: box.w, h: box.h, angle: zones[zone].angle + t, shapes: shapesOf(a, box.w),
      at: ([x, y]: Pt): Pt => {
        const u = x * k - w / 2, v = y * k - h / 2
        return z.turn([left + across / 2 + u * cos - v * sin, top + down / 2 + u * sin + v * cos])
      },
      fits: clearOn(zones[zone], left, top, across, down),
    }
  })
}

/** Do two pieces of print share a place on the blank? */
export function touch(a: Placed, b: Placed): boolean {
  if (a.part !== b.part) return false
  const [p, q] = [a, b].map(({ at, w, h }) => ([[0, 0], [w, 0], [w, h], [0, h]] as Pt[]).map(at))
  // Two rectangles are apart when a line along one of their edges runs between them.
  return [p, q].flatMap(r => [1, 3].map((i): Pt => [r[i][0] - r[0][0], r[i][1] - r[0][1]])).every(([x, y]) => {
    const n = Math.hypot(x, y) || 1, [s, t] = [p, q].map(r => r.map(v => (v[0] * x + v[1] * y) / n))
    return Math.min(...s) < Math.max(...t) - 1e-6 && Math.min(...t) < Math.max(...s) - 1e-6
  })
}

/** Dots per inch at the size it is printed. */
export const dpi = (a: ImageArt) => (a.mm ? a.picture.h / (a.mm / 25.4) : 0)

// ---------------------------------------------------------------- reading a file, browser only

export const PICTURE_TYPES = ['image/png', 'image/jpeg', 'image/webp', 'image/svg+xml']
const FILE_MAX = 10 * 1024 * 1024, PX = 2400
const load = (src: string) => new Promise<HTMLImageElement>((ok, no) => {
  const el = new Image()
  el.onload = () => ok(el)
  el.onerror = () => no(new Error('This file cannot be read as a picture.'))
  el.src = src
})
/** Draws the file anew, so only pixels are kept: no scripts of an SVG, no camera data of a photo. */
export async function readPicture(file: File): Promise<Picture> {
  if (!PICTURE_TYPES.includes(file.type)) throw new Error('Use a PNG, JPG, WebP or SVG file.')
  if (file.size > FILE_MAX) throw new Error('Use a file of 10 MB or less.')
  const url = URL.createObjectURL(file)
  try {
    const raw = await load(url), long = Math.max(raw.naturalWidth, raw.naturalHeight)
    if (!raw.naturalWidth || !raw.naturalHeight) throw new Error('This picture has no size of its own. Save it as a PNG file.')
    // An SVG is drawn large whatever size it names.
    const k = file.type === 'image/svg+xml' ? PX / long : Math.min(1, PX / long)
    const w = Math.max(1, Math.round(raw.naturalWidth * k)), h = Math.max(1, Math.round(raw.naturalHeight * k))
    const canvas = document.createElement('canvas')
    canvas.width = w; canvas.height = h
    const ctx = canvas.getContext('2d')
    if (!ctx) throw new Error('This browser cannot read the picture.')
    ctx.drawImage(raw, 0, 0, w, h)
    const { data } = ctx.getImageData(0, 0, w, h)
    let clear = false
    for (let i = 3; i < data.length && !clear; i += 4) clear = data[i] < 255
    const src = clear || file.type !== 'image/jpeg' ? canvas.toDataURL('image/png') : canvas.toDataURL('image/jpeg', 0.92)
    return { name: file.name, src, w, h, el: await load(src) }
  } finally { URL.revokeObjectURL(url) }
}
