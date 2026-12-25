'use client'
// The packing plan as a PDF, made in the browser with vector lines. Three pages: the
// numbers and checks, the flat blank, the pallet layer with the container floor.
import { jsPDF } from 'jspdf'
import { forDrawing, type Dieline, type Rect } from '@/lib/packaging'
import type { Placed } from '@/lib/packMarks'
import { PDF_HEAD, PDF_MARGIN, fitsPdf, type Flat } from '@/lib/packStyles'

export type PlanPdf = {
  title: string; made: string; note: string
  sections: { title: string; rows: [string, string][] }[]
  checks: { mark: string; text: string }[]
  steps: string[]
  dieline: Dieline; dielineCaption: string
  floors: { caption: string; l: number; w: number; rects: Rect[] }[]
}

const M = PDF_MARGIN, W = 210, H = 297
// jsPDF's built-in fonts are WinAnsi only.
const ascii = (s: string) => s.replace(/[^\x20-\xff“”’–—•]/g, '?')

/** One blank per page at full size, to print, cut out and fold. */
export function blankPdf(title: string, note: string, blanks: { name: string; flat: Flat; marks: Placed[] }[]): jsPDF {
  if (!blanks.every(b => fitsPdf(b.flat))) throw new Error('This blank is larger than a PDF page can be.')
  const size = (f: Flat): [number, number] => [Math.max(f.width + 2 * M, 150), f.height + 2 * M + PDF_HEAD]
  const turn = ([w, h]: [number, number]) => (w > h ? 'landscape' as const : 'portrait' as const)
  const first = size(blanks[0].flat)
  const doc = new jsPDF({ unit: 'mm', format: first, orientation: turn(first) })
  blanks.forEach(({ name, flat }, i) => {
    if (i) { const s = size(flat); doc.addPage(s, turn(s)) }
    doc.setFont('helvetica', 'bold').setFontSize(10).text(ascii(`${title}: ${name}`), M, M)
    doc.setFont('helvetica', 'normal').setFontSize(7).text(ascii(note), M, M + 5)
    const y = M + PDF_HEAD
    doc.setDrawColor(0).setLineWidth(0.25).setLineDashPattern([], 0)
    for (const s of flat.cut) doc.line(M + s[0], y + s[1], M + s[2], y + s[3])
    doc.setLineDashPattern([2, 1.5], 0).setLineWidth(0.2)
    for (const s of flat.crease) doc.line(M + s[0], y + s[1], M + s[2], y + s[3])
  })
  for (const { name, flat, marks } of blanks.filter(b => b.marks.length)) {
    const s = size(flat)
    doc.addPage(s, turn(s))
    doc.setTextColor(0).setFont('helvetica', 'bold').setFontSize(10).text(ascii(`${title}: ${name}, print side`), M, M)
    doc.setFont('helvetica', 'normal').setFontSize(7).text('Full size, seen from the outside, so the blank is mirrored. Replace the marks with official artwork before printing.', M, M + 5)
    const y = M + PDF_HEAD, flip = (x: number) => M + flat.width - x
    doc.setDrawColor(170).setLineDashPattern([], 0).setLineWidth(0.2)
    for (const c of flat.cut) doc.line(flip(c[0]), y + c[1], flip(c[2]), y + c[3])
    doc.setLineDashPattern([2, 1.5], 0)
    for (const c of flat.crease) doc.line(flip(c[0]), y + c[1], flip(c[2]), y + c[3])
    doc.setLineDashPattern([], 0).setDrawColor(0).setFillColor(0, 0, 0)
    for (const m of marks) for (const shape of m.shapes) {
      const k = m.mm / 100
      if (shape.k === 'text') {
        const pt = (shape.size * k * 72) / 25.4, text = ascii(shape.text)
        doc.setFont('helvetica', 'bold').setFontSize(pt)
        const [a, b] = m.at([shape.x - doc.getTextWidth(text) / 2 / k, shape.y])
        doc.text(text, M + a, y + b, { angle: (-m.angle * 180) / Math.PI })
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
