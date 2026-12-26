// Colours and patterns of a package. One pattern is described twice, as a test for a point and as
// shapes, so the folded preview, the print side and the PDF show the same design. Millimetres, in
// the coordinates of the blank as drawn from the inside.
import type { Flat, Pt, Zone } from './packStyles'

export type Pattern = 'none' | 'stripes' | 'diagonal' | 'checks' | 'dots'
export type Look = {
  /** Null leaves the board as it is. */
  outside: string | null; inside: string | null
  pattern: Pattern; accent: string
  /** Distance from one stripe or dot to the next. Null while the field is empty. */
  pitch: number | null
  /** Sides that differ from the rest, by `zoneKey`. The inside colour is one for the whole package. */
  sides?: Record<string, SideLook>
}
export type SideLook = Pick<Look, 'outside' | 'pattern' | 'accent' | 'pitch'>
export const PITCH_MIN = 2, PITCH_MAX = 200
export const PLAIN: Look = { outside: null, inside: null, pattern: 'none', accent: '#1f3a5f', pitch: 20 }
export const PATTERNS: [Pattern, string][] = [['none', 'No pattern'], ['stripes', 'Stripes'], ['diagonal', 'Diagonal stripes'], ['checks', 'Checks'], ['dots', 'Dots']]

export type Theme = Omit<Look, 'pitch' | 'sides'>
export const THEMES: { id: string; name: string; look: Theme }[] = [
  { id: 'bare', name: 'Bare board', look: { outside: null, inside: null, pattern: 'none', accent: '#1f3a5f' } },
  { id: 'snow', name: 'Snow and slate', look: { outside: '#f5f5f2', inside: '#475569', pattern: 'none', accent: '#475569' } },
  { id: 'night', name: 'Navy and gold', look: { outside: '#14213d', inside: '#d9a441', pattern: 'dots', accent: '#d9a441' } },
  { id: 'forest', name: 'Forest', look: { outside: '#24513a', inside: '#e8dfc8', pattern: 'none', accent: '#e8dfc8' } },
  { id: 'blush', name: 'Blush', look: { outside: '#f2c9c9', inside: '#8c3b4a', pattern: 'stripes', accent: '#fbeeee' } },
  { id: 'ocean', name: 'Ocean', look: { outside: '#0f6e84', inside: '#cfeaea', pattern: 'diagonal', accent: '#1c8aa3' } },
  { id: 'citrus', name: 'Citrus', look: { outside: '#f6c33b', inside: '#ffffff', pattern: 'checks', accent: '#f08a24' } },
  { id: 'berry', name: 'Berry', look: { outside: '#6b2148', inside: '#f3d9e5', pattern: 'none', accent: '#f3d9e5' } },
  { id: 'mono', name: 'Black and white', look: { outside: '#1a1a1a', inside: '#ffffff', pattern: 'none', accent: '#ffffff' } },
  { id: 'stamp', name: 'Kraft with green', look: { outside: null, inside: null, pattern: 'dots', accent: '#2f6b46' } },
]

export type Rgb = [number, number, number]
export const isColour = (s: string) => /^#[0-9a-f]{6}$/i.test(s)
export const rgb = (hex: string): Rgb => [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16)) as Rgb
const patternOk = (l: SideLook) => l.pattern === 'none' || (l.pitch !== null && l.pitch >= PITCH_MIN && l.pitch <= PITCH_MAX)
export const lookOk = (l: Look) => [l, ...Object.values(l.sides ?? {})].every(patternOk)
/** The look of one side: its own, or that of the package. */
export const lookAt = (l: Look, side: string): Look => ({ ...l, ...l.sides?.[side] })
/** The sides of one blank that are printed differently, with the outline to fill. */
export const ownSides = (l: Look, zones: Zone[], part: number) =>
  zones.filter(z => z.part === part && l.sides?.[`${z.part}:${z.panel}`]).map(z => ({ region: z.region, look: lookAt(l, `${z.part}:${z.panel}`) }))
/** Is the outside printed? The inside has a page of its own. */
export const isPrinted = (l: Look) => l.outside !== null || l.pattern !== 'none'
/** Does a blank need a page for its outside? A side set apart but left bare prints nothing. */
export const needsPrint = (l: Look, sides: { look: Look }[], pieces: number) => pieces > 0 || isPrinted(l) || sides.some(s => isPrinted(s.look))
/** Marks print dark on light colours and white on dark ones. */
export const inkOn = ([r, g, b]: Rgb): string => (0.299 * r + 0.587 * g + 0.114 * b > 120 ? '#1c1917' : '#ffffff')
/** Colours to agree with the printer. */
export const colours = (l: Look): string[] => [...new Set([...[l, ...Object.values(l.sides ?? {})].flatMap(s => [s.outside, s.pattern === 'none' ? null : s.accent]), l.inside].filter((c): c is string => c !== null))]

/** A very fine pattern on a large blank is drawn coarser, or a file would hold a million dots. */
export const pitchOn = (l: SideLook, f: Pick<Flat, 'width' | 'height'>) => Math.max(patternOk(l) ? l.pitch ?? 20 : 20, Math.max(f.width, f.height) / 60)

const DOT = 0.22, part = (v: number) => v - Math.floor(v)
/** Is this point of the blank printed in the second colour? */
export function accentAt(p: Pattern, x: number, y: number, s: number): boolean {
  switch (p) {
    case 'none': return false
    case 'stripes': return part(x / s) < 0.5
    case 'diagonal': return part((x + y) / (s * Math.SQRT2)) < 0.5
    case 'checks': return (Math.floor((2 * x) / s) + Math.floor((2 * y) / s)) % 2 === 0
    case 'dots': {
      const row = Math.floor(y / s), u = part(x / s + (row & 1) / 2) - 0.5, v = part(y / s) - 0.5
      return u * u + v * v < DOT * DOT
    }
  }
}

/** The same pattern as shapes covering the blank, with the blank's corner at 0, 0. */
export function patternShapes(p: Pattern, f: Pick<Flat, 'width' | 'height' | 'x0' | 'y0'>, s: number): Pt[][] {
  const { width: w, height: h, x0 = 0, y0 = 0 } = f, x1 = x0 + w, y1 = y0 + h, out: Pt[][] = []
  const box = (a: number, b: number, c: number, d: number): Pt[] => [[a, b], [c, b], [c, d], [a, d]]
  if (p === 'stripes') for (let i = Math.floor(x0 / s); i * s < x1; i++) out.push(box(i * s, y0, (i + 0.5) * s, y1))
  if (p === 'diagonal') {
    const d = s * Math.SQRT2
    for (let i = Math.floor((x0 + y0) / d); i * d < x1 + y1; i++) out.push([[i * d - y0, y0], [(i + 0.5) * d - y0, y0], [(i + 0.5) * d - y1, y1], [i * d - y1, y1]])
  }
  if (p === 'checks') {
    const c = s / 2
    for (let j = Math.floor(y0 / c); j * c < y1; j++) for (let i = Math.floor(x0 / c); i * c < x1; i++) if ((i + j) % 2 === 0) out.push(box(i * c, j * c, (i + 1) * c, (j + 1) * c))
  }
  if (p === 'dots') for (let j = Math.floor(y0 / s); j * s < y1; j++) for (let i = Math.floor(x0 / s) - 1; (i - 0.5) * s < x1; i++) {
    const cx = (i + 0.5 - (j & 1) / 2) * s, cy = (j + 0.5) * s
    out.push(Array.from({ length: 20 }, (_, k): Pt => [cx + DOT * s * Math.cos((k * Math.PI) / 10), cy + DOT * s * Math.sin((k * Math.PI) / 10)]))
  }
  return out.map(q => q.map(([x, y]): Pt => [x - x0, y - y0]))
}
