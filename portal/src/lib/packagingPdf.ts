'use client'
// The packing plan as a PDF, made in the browser with vector lines. Three pages: the
// numbers and checks, the flat blank, the pallet layer with the container floor.
import { jsPDF } from 'jspdf'
import { forDrawing, type Dieline, type Rect } from '@/lib/packaging'

export type PlanPdf = {
  title: string; made: string; note: string
  sections: { title: string; rows: [string, string][] }[]
  checks: { mark: string; text: string }[]
  steps: string[]
  dieline: Dieline; dielineCaption: string
  floors: { caption: string; l: number; w: number; rects: Rect[] }[]
}

const M = 15, W = 210, H = 297
// jsPDF's built-in fonts are WinAnsi only.
const ascii = (s: string) => s.replace(/[^\x20-\xff“”’–—•]/g, '?')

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
