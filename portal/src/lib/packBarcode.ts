// Real barcodes for a package, as bars in a drawing 100 units high. EAN-13 and UPC-A follow the
// proportions of the GS1 General Specifications: 0.330 mm bars and 25.93 mm in all at 100%.
// Only the shape of a number is checked: a matching check digit does not make it the seller's.
import JsBarcode from 'jsbarcode'
import { checkGtin } from './gtin'
import type { Shape } from './packMarks'
import type { Pt } from './packStyles'

export type CodeKind = 'gtin' | 'code128'
export const FULL_MM = 25.93, CODE_MAX = 40
/** Width of the thinnest bar in units. */
const MOD = (0.33 / FULL_MM) * 100
/** Thinnest bar in mm when the whole barcode is `mm` high. */
export const barMm = (mm: number) => (mm * MOD) / 100
export const BAR_MIN = { gtin: 0.264, code128: 0.25 }, BAR_MAX = 0.66

export type Encoded = { bits: string; text: string; left: number; right: number } | { error: string }
export function encode(kind: CodeKind, raw: string): Encoded {
  const bits = (text: string, format: string) => {
    const out: { encodings?: { data: string }[] } = {}
    try { JsBarcode(out, text, { format, flat: true }) } catch { return null }
    return out.encodings?.map(e => e.data).join('') ?? null
  }
  if (kind === 'gtin') {
    const { value, error } = checkGtin(raw)
    if (!value) return { error: 'Type the number from GS1: 12 digits for UPC-A, 13 for EAN-13.' }
    if (/^\d+$/.test(value) && value.length !== 12 && value.length !== 13) return { error: 'Use 12 digits for UPC-A or 13 for EAN-13.' }
    if (error) return { error: `${error}.` }
    const b = bits(value, value.length === 12 ? 'UPC' : 'EAN13')
    return b ? { bits: b, text: value, ...(value.length === 12 ? { left: 9, right: 9 } : { left: 11, right: 7 }) } : { error: 'This number cannot be drawn.' }
  }
  const value = raw.trim()
  if (!value) return { error: 'Type the FNSKU, SKU or another code.' }
  if (!/^[\x20-\x7e]+$/.test(value) || value.length > CODE_MAX) return { error: `Use up to ${CODE_MAX} plain Latin letters, digits and signs.` }
  const b = bits(value, 'CODE128')
  return b ? { bits: b, text: value, left: 10, right: 10 } : { error: 'This code cannot be drawn.' }
}

const widthOf = (e: Encoded) => ('error' in e ? 113 : e.left + e.bits.length + e.right) * MOD
export const barcodeWidth = (kind: CodeKind, value: string) => widthOf(encode(kind, value))

/** Black bars on a white field that includes the empty margins a scanner needs. */
export function barcodeShapes(kind: CodeKind, value: string): Shape[] {
  const e = encode(kind, value)
  if ('error' in e) return []
  const box = (x0: number, y0: number, x1: number, y1: number): Pt[] => [[x0, y0], [x1, y0], [x1, y1], [x0, y1]]
  const out: Shape[] = [{ k: 'fill', pts: box(0, 0, widthOf(e), 100), colour: '#ffffff' }]
  const upc = kind === 'gtin' && e.text.length === 12
  // Guard bars reach lower. On UPC-A the first and the last digit have long bars too.
  const long = (i: number) => kind === 'gtin' && (i < (upc ? 10 : 3) || i >= e.bits.length - (upc ? 10 : 3) || (i >= 45 && i < 50))
  for (const { index, 0: run } of e.bits.matchAll(/1+/g)) {
    out.push({ k: 'fill', pts: box((e.left + index) * MOD, 0, (e.left + index + run.length) * MOD, kind === 'code128' ? 83 : long(index) ? 94.5 : 88.1), colour: '#000000' })
  }
  const text = (s: string, module: number, size: number): Shape => ({ k: 'text', text: s, x: module * MOD, y: 99.3, size, bold: false, colour: '#000000' })
  if (kind === 'code128') return [...out, text(e.text, e.left + e.bits.length / 2, Math.min(15, (e.bits.length * MOD) / (0.6 * e.text.length)))]
  const d = [...e.text]
  if (upc) return [...out, ...d.map((c, i) => (i === 0 ? text(c, 4.5, 11) : i === 11 ? text(c, 9 + 95 + 4.5, 11) : text(c, 9 + (i < 6 ? 3 + 7 * i : 50 + 7 * (i - 6)) + 3.5, 14.5)))]
  return [...out, ...d.map((c, i) => (i === 0 ? text(c, 6, 14.5) : text(c, 11 + (i < 7 ? 3 + 7 * (i - 1) : 50 + 7 * (i - 7)) + 3.5, 14.5)))]
}
