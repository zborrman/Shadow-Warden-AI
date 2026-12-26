'use client'
// The packing plan as a PDF, made in the browser with vector lines. Three pages: the
// numbers and checks, the flat blank, the pallet layer with the container floor.
import { jsPDF } from 'jspdf'
import { forDrawing, type Dieline, type Rect } from '@/lib/packaging'
import { FONTS, fontCss } from '@/lib/packArt'
import type { Placed, Shape } from '@/lib/packMarks'
import { inkOn, needsPrint, lookAt, patternShapes, pitchOn, rgb, type Look, type Rgb } from '@/lib/packLook'
import { PDF_HEAD, PDF_MARGIN, fitsPdf, type Flat, type Pt } from '@/lib/packStyles'

export type PlanPdf = {
  title: string; made: string; note: string
  sections: { title: string; rows: [string, string][] }[]
  checks: { mark: string; text: string }[]
  steps: string[]
  dieline: Dieline; dielineCaption: string
  floors: { caption: string; l: number; w: number; rects: Rect[] }[]
}

const M = PDF_MARGIN, W = 210, H = 297
/** Colour runs this far past the cut, so a cut that is a little off shows no white edge. */
const BLEED = 3
// jsPDF's built-in fonts are WinAnsi only.
const ascii = (s: string) => s.replace(/[^\x20-\xff“”’–—•]/g, '?')

/** Other alphabets are not in those fonts, so such a line goes in as a sharp picture. */
function asPicture(s: Extract<Shape, { k: 'text' }>, mmHigh: number, ink: string): { src: string; w: number; left: number; top: number; h: number } | null {
  if (ascii(s.text) === s.text || typeof document === 'undefined') return null
  const canvas = document.createElement('canvas'), pen = canvas.getContext('2d')
  if (!pen) return null
  pen.font = fontCss(s)
  // Room around the letters for slanted and accented ones. 400 dots per inch, within what a canvas can hold.
  const pad = s.size * 0.3, w = pen.measureText(s.text).width + 2 * pad, h = s.size * 1.6
  const k = Math.min(((mmHigh * h) / 100 / 25.4) * 400 / h, 6000 / w)
  canvas.width = Math.max(1, Math.ceil(w * k)); canvas.height = Math.max(1, Math.ceil(h * k))
  pen.scale(k, k)
  pen.font = fontCss(s); pen.textAlign = 'center'; pen.fillStyle = s.colour ?? ink
  pen.fillText(s.text, w / 2, s.size * 1.15)
  return { src: canvas.toDataURL('image/png'), w, h, left: s.x - w / 2, top: s.y - s.size * 1.15 }
}

/** The line under a page title, wrapped so a narrow page does not cut it off. Three lines fit above the bleed. */
const caption = (doc: jsPDF, text: string) => {
  doc.setFont('helvetica', 'normal').setFontSize(7)
  doc.text(doc.splitTextToSize(text, doc.internal.pageSize.getWidth() - 2 * M), M, M + 4, { lineHeightFactor: 1.15 })
}

/** One blank per page at full size, to print, cut out and fold. */
export function blankPdf(title: string, note: string, blanks: { name: string; flat: Flat; marks: Placed[]; look: Look; board: Rgb; outline: Pt[][]
  /** Sides with a look of their own, outlined as seen from the outside. */
  sides: { region: Pt[][]; look: Look }[] }[]): jsPDF {
  if (!blanks.every(b => fitsPdf(b.flat))) throw new Error('This blank is larger than a PDF page can be.')
  const size = (f: Flat): [number, number] => [Math.max(f.width + 2 * M, 150), f.height + 2 * M + PDF_HEAD]
  const turn = ([w, h]: [number, number]) => (w > h ? 'landscape' as const : 'portrait' as const)
  const first = size(blanks[0].flat)
  const doc = new jsPDF({ unit: 'mm', format: first, orientation: turn(first) })
  blanks.forEach(({ name, flat }, i) => {
    if (i) { const s = size(flat); doc.addPage(s, turn(s)) }
    doc.setFont('helvetica', 'bold').setFontSize(10).text(ascii(`${title}: ${name}`), M, M)
    caption(doc, ascii(note))
    const y = M + PDF_HEAD
    doc.setDrawColor(0).setLineWidth(0.25).setLineDashPattern([], 0)
    for (const s of flat.cut) doc.line(M + s[0], y + s[1], M + s[2], y + s[3])
    doc.setLineDashPattern([2, 1.5], 0).setLineWidth(0.2)
    for (const s of flat.crease) doc.line(M + s[0], y + s[1], M + s[2], y + s[3])
  })
  // Print on the inside covers the whole sheet in one colour, so it needs no artwork, only its page.
  for (const { name, flat, look, outline } of blanks) {
    if (!look.inside) continue
    const s = size(flat), y = M + PDF_HEAD
    doc.addPage(s, turn(s))
    doc.setTextColor(0).setFont('helvetica', 'bold').setFontSize(10).text(ascii(`${title}: ${name}, inside`), M, M)
    caption(doc, 'Full size, seen from the inside, not mirrored. Agree the colour with the printer and leave the glue areas free of ink. Colour runs 3 mm past the cut lines.')
    const trace = () => { for (const l of outline) { l.forEach(([a, b], i) => (i ? doc.lineTo(M + a, y + b) : doc.moveTo(M + a, y + b))); doc.close() } }
    doc.setDrawColor(...rgb(look.inside)).setLineWidth(2 * BLEED).setLineJoin('round').setLineDashPattern([], 0)
    trace(); doc.stroke()
    doc.setFillColor(...rgb(look.inside))
    trace(); doc.fillEvenOdd()
    doc.setDrawColor(170).setLineDashPattern([], 0).setLineWidth(0.2)
    for (const c of flat.cut) doc.line(M + c[0], y + c[1], M + c[2], y + c[3])
    doc.setLineDashPattern([2, 1.5], 0)
    for (const c of flat.crease) doc.line(M + c[0], y + c[1], M + c[2], y + c[3])
    doc.setLineDashPattern([], 0)
  }
  const names = new Map<string, string>()
  for (const { name, flat, marks, look, board, outline, sides } of blanks.filter(b => needsPrint(b.look, b.sides, b.marks.length))) {
    const s = size(flat)
    doc.addPage(s, turn(s))
    doc.setTextColor(0).setFont('helvetica', 'bold').setFontSize(10).text(ascii(`${title}: ${name}, print side`), M, M)
    caption(doc, 'Full size, seen from the outside, so the blank is mirrored. Agree the colours with the printer, replace the marks with official artwork and send logos as separate files. Ground colours run 3 mm past the cut lines, patterns and pictures do not.')
    const y = M + PDF_HEAD, flip = (x: number) => M + flat.width - x
    const trace = (loops: Pt[][]) => loops.forEach(l => { l.forEach(([a, b], i) => (i ? doc.lineTo(flip(a), y + b) : doc.moveTo(flip(a), y + b))); doc.close() })
    // The whole blank first, then the sides that differ, over it.
    const fields = [{ loops: outline, look, own: false }, ...sides.map(s => ({ loops: s.region.map(r => r.map(([x, v]): Pt => [flat.width - x, v])), look: s.look, own: true }))]
    // Every bleed goes under every fill, so none of them runs onto the next side.
    for (const { loops, look: l } of fields) if (l.outside) {
      doc.setDrawColor(...rgb(l.outside)).setLineWidth(2 * BLEED).setLineJoin('round').setLineDashPattern([], 0)
      trace(loops); doc.stroke()
    }
    for (const { loops, look: l, own } of fields) {
      // Bare board is not printed: an unprinted side is left white.
      if (l.outside || own) { doc.setFillColor(...rgb(l.outside ?? '#ffffff')); trace(loops); doc.fillEvenOdd() }
      if (l.pattern === 'none') continue
      doc.saveGraphicsState()
      trace(loops); doc.clip('evenodd'); doc.discardPath()
      doc.setFillColor(...rgb(l.accent))
      for (const s of patternShapes(l.pattern, flat, pitchOn(l, flat))) { trace([s]); doc.fill() }
      doc.restoreGraphicsState()
    }
    doc.setDrawColor(170).setLineDashPattern([], 0).setLineWidth(0.2)
    for (const c of flat.cut) doc.line(flip(c[0]), y + c[1], flip(c[2]), y + c[3])
    doc.setLineDashPattern([2, 1.5], 0)
    for (const c of flat.crease) doc.line(flip(c[0]), y + c[1], flip(c[2]), y + c[3])
    doc.setLineDashPattern([], 0)
    for (const m of marks) for (const shape of m.shapes) {
      const under = lookAt(look, m.side).outside, inkHex = inkOn(under ? rgb(under) : board), ink = rgb(inkHex)
      doc.setDrawColor(...(shape.k === 'line' && shape.colour ? rgb(shape.colour) : ink)).setFillColor(...(shape.k === 'fill' && shape.colour ? rgb(shape.colour) : ink))
      const k = m.mm / 100, deg = (-m.angle * 180) / Math.PI
      const picture = (src: string, left: number, top: number, w: number, h: number) => {
        // jsPDF turns a picture around its lower left corner.
        const [a, b] = m.at([left, top + h])
        if (!names.has(src)) names.set(src, `print${names.size}`)
        doc.addImage(src, src.startsWith('data:image/png') ? 'PNG' : 'JPEG', M + a, y + b - h * k, w * k, h * k, names.get(src), 'FAST', deg)
      }
      if (shape.k === 'image') { picture(shape.src, 0, 0, shape.w, shape.h); continue }
      if (shape.k === 'text') {
        const drawn = asPicture(shape, m.mm, inkHex)
        if (drawn) { picture(drawn.src, drawn.left, drawn.top, drawn.w, drawn.h); continue }
        const pt = (shape.size * k * 72) / 25.4, text = ascii(shape.text)
        const heavy = shape.bold !== false, style = shape.italic ? (heavy ? 'bolditalic' : 'italic') : heavy ? 'bold' : 'normal'
        doc.setFont(FONTS[shape.font ?? 'sans'].pdf, style).setFontSize(pt).setTextColor(shape.colour ?? inkHex)
        const [a, b] = m.at([shape.x - doc.getTextWidth(text) / 2 / k, shape.y])
        doc.text(text, M + a, y + b, { angle: deg })
        continue
      }
      const p = shape.pts.map(m.at), closed = shape.k === 'fill' || !!shape.closed
      if (shape.k === 'line') doc.setLineWidth(shape.w * k)
      doc.lines(p.slice(1).map(([a, b], i) => [a - p[i][0], b - p[i][1]]), M + p[0][0], y + p[0][1], [1, 1], shape.k === 'fill' ? 'F' : 'S', closed)
    }
  }
  return doc
}

export function planPdf(p: PlanPdf): jsPDF {
  const doc = new jsPDF({ unit: 'mm', format: 'a4' })
  let y = M
  const need = (h: number) => { if (y + h > H - M) { doc.addPage(); y = M } }
  const head = (s: string) => { need(14); y += 4; doc.setFont('helvetica', 'bold').setFontSize(11).text(ascii(s), M, y); y += 6 }
  const para = (s: string, x = M) => {
    doc.setFont('helvetica', 'normal').setFontSize(9)
    const lines: string[] = doc.splitTextToSize(ascii(s), W - M - x)
    need(lines.length * 4.4)
    doc.text(lines, x, y)
    y += lines.length * 4.4 + 0.8
  }

  doc.setFont('helvetica', 'bold').setFontSize(16).text(ascii(p.title), M, y + 3)
  y += 9
  para(p.made)
  for (const s of p.sections) {
    head(s.title)
    for (const [k, v] of s.rows) { need(5); doc.setFont('helvetica', 'normal').setFontSize(9).text(ascii(k), M, y); para(v, 85) }
  }
  if (p.checks.length) { head('Checks'); for (const c of p.checks) { need(5); doc.setFont('helvetica', 'bold').setFontSize(9).text(c.mark, M, y); para(c.text, M + 18) } }
  head('Before it ships')
  for (const s of p.steps) para(`• ${s}`)
  y += 3
  para(p.note)

  doc.addPage(); y = M
  head('Flat blank'); para(p.dielineCaption)
  const d = p.dieline
  const k = Math.min((W - 2 * M) / d.width, (H - y - M) / d.height)
  doc.setDrawColor(0).setLineWidth(0.3)
  for (const s of d.cut) doc.line(M + s[0] * k, y + s[1] * k, M + s[2] * k, y + s[3] * k)
  doc.setLineDashPattern([1.5, 1], 0).setLineWidth(0.2)
  for (const s of d.crease) doc.line(M + s[0] * k, y + s[1] * k, M + s[2] * k, y + s[3] * k)
  doc.setLineDashPattern([], 0)

  doc.addPage(); y = M
  for (const f of p.floors) {
    const s = Math.min((W - 2 * M) / f.l, 105 / f.w)
    need(f.w * s + 16)
    head(f.caption)
    doc.setLineWidth(0.4).rect(M, y, f.l * s, f.w * s)
    doc.setLineWidth(0.15).setFillColor(233, 212, 186)
    for (const r of forDrawing(f.rects)) doc.rect(M + r.x * s, y + r.y * s, r.w * s, r.h * s, 'FD')
    y += f.w * s + 6
  }
  return doc
}
