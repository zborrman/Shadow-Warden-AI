'use client'
// Trade documents as PDF, made in the browser. Nothing is cut to fit: text wraps, tables run over
// pages with their heading repeated, and every page is numbered. jsPDF's built-in fonts hold
// Western European letters only, so a line in another alphabet goes in as a sharp picture.
import { jsPDF } from 'jspdf'
import type { Doc, Table } from './cargoDocs'

const W = 210, H = 297, M = 15, FOOT = 14, PT = 25.4 / 72
const EXTRA = new Set(Array.from('€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸ'))
export const printable = (s: string) => Array.from(s).every(c => { const n = c.charCodeAt(0); return (n >= 0x20 && n <= 0x7e) || (n >= 0xa0 && n <= 0xff) || EXTRA.has(c) })
const FACE = 'Arial, "Segoe UI", "Noto Sans", "Noto Sans CJK SC", "Microsoft YaHei", sans-serif'
const DOTS = 300

let pen: CanvasRenderingContext2D | null = null
const canvasPen = () => (pen ??= typeof document === 'undefined' ? null : document.createElement('canvas').getContext('2d'))
const face = (px: number, bold: boolean) => `${bold ? 'bold ' : ''}${px}px ${FACE}`

class Sheet {
  y = M
  constructor(readonly doc: jsPDF) {}

  width(s: string, size: number, bold = false): number {
    if (printable(s)) return this.doc.setFont('helvetica', bold ? 'bold' : 'normal').setFontSize(size).getTextWidth(s)
    const c = canvasPen()
    if (!c) return s.length * size * PT
    c.font = face(100, bold)
    return (c.measureText(s).width / 100) * size * PT
  }

  /** Lines no wider than `w`. A word that is too long, or text without spaces, breaks inside. */
  wrap(text: string, w: number, size: number, bold = false): string[] {
    return text.split('\n').flatMap(par => {
      const out: string[] = []
      let line = ''
      for (const word of par.split(' ')) {
        const next = line ? `${line} ${word}` : word
        if (this.width(next, size, bold) <= w) { line = next; continue }
        if (line) out.push(line)
        line = ''
        for (const ch of Array.from(word)) {
          if (line && this.width(line + ch, size, bold) > w) { out.push(line); line = '' }
          line += ch
        }
      }
      out.push(line)
      return out
    })
  }

  /** One line with its baseline at y. */
  print(s: string, x: number, y: number, size: number, o: { bold?: boolean; right?: boolean; grey?: boolean } = {}) {
    if (!s) return
    const left = o.right ? x - this.width(s, size, o.bold) : x, shade = o.grey ? 95 : 20
    if (printable(s)) {
      this.doc.setFont('helvetica', o.bold ? 'bold' : 'normal').setFontSize(size).setTextColor(shade).text(s, left, y)
      return
    }
    if (typeof document === 'undefined') throw new Error('Text in this alphabet needs a browser.')
    const mm = size * PT, wide = this.width(s, size, o.bold) + mm * 0.4, tall = mm * 1.5, k = DOTS / 25.4
    const canvas = document.createElement('canvas'), c = canvas.getContext('2d')
    if (!c) throw new Error('This browser cannot draw text in this alphabet.')
    canvas.width = Math.ceil(wide * k); canvas.height = Math.ceil(tall * k)
    c.font = face(mm * k, !!o.bold)
    c.fillStyle = `rgb(${shade},${shade},${shade})`
    // Right-to-left text is ordered by the browser. The left edge stays ours.
    c.textAlign = 'left'
    c.fillText(s, mm * 0.2 * k, mm * 1.1 * k)
    this.doc.addImage(canvas.toDataURL('image/png'), 'PNG', left - mm * 0.2, y - mm * 1.1, wide, tall, undefined, 'FAST')
  }

  page() { this.doc.addPage('a4', 'portrait'); this.y = M }
  room(mm: number) { if (this.y + mm > H - FOOT) this.page() }

  text(s: string, size: number, o: { bold?: boolean; grey?: boolean; after?: number } = {}) {
    const step = size * PT * 1.3
    for (const l of this.wrap(s, W - 2 * M, size, o.bold)) { this.room(step); this.print(l, M, this.y + size * PT, size, o); this.y += step }
    this.y += o.after ?? 0
  }
}

/** Column widths: the narrow columns take what their longest word needs, the text column takes the rest. */
export function columns(t: Table, width: (s: string, bold: boolean) => number, full: number): number[] {
  const pad = 3
  const want = t.head.map((h, i) => {
    const cells = t.rows.flatMap(r => r[i].split('\n'))
    const longest = (list: string[], bold: boolean) => Math.max(0, ...list.map(s => width(s, bold)))
    // Numbers stay on one line. Other narrow columns may wrap between words.
    const body = t.right.includes(i) ? longest(cells, false) : Math.min(longest(cells, false), Math.max(longest(cells.flatMap(c => c.split(' ')), false), 18))
    return Math.max(body, longest(h.split(' '), true)) + pad
  })
  const least = 38, rest = full - want.reduce((a, w, i) => (i === t.wide ? a : a + w), 0)
  if (rest >= least) return want.map((w, i) => (i === t.wide ? rest : w))
  const k = (full - least) / want.reduce((a, w, i) => (i === t.wide ? a : a + w), 0)
  return want.map((w, i) => (i === t.wide ? least : w * k))
}

function table(s: Sheet, t: Table) {
  const size = 8, step = size * PT * 1.25, full = W - 2 * M
  const cols = columns(t, (x, b) => s.width(x, size, b), full)
  const at = cols.map((_, i) => M + cols.slice(0, i).reduce((a, b) => a + b, 0))
  const line = (y: number, dark: boolean) => s.doc.setDrawColor(dark ? 60 : 205).setLineWidth(0.2).line(M, y, W - M, y)
  const cells = (row: string[], bold: boolean) => row.map((c, i) => s.wrap(c, cols[i] - 2.5, size, bold))
  const paint = (c: string[][], from: number, n: number, bold: boolean) => {
    c.forEach((ls, i) => ls.slice(from, from + n).forEach((l, j) => {
      const right = t.right.includes(i)
      s.print(l, right ? at[i] + cols[i] - 1.25 : at[i] + 1.25, s.y + 1.2 + size * PT + j * step, size, { bold, right })
    }))
    s.y += n * step + 2.4
  }
  const head = cells(t.head, true), tall = Math.max(...head.map(c => c.length))
  const top = () => {
    s.doc.setFillColor(238, 238, 238).rect(M, s.y, full, tall * step + 2.4, 'F')
    paint(head, 0, tall, true)
    line(s.y, true)
  }
  if (t.title) { s.room(6 + tall * step + 12); s.text(t.title, 10, { bold: true, after: 1 }) }
  s.room(tall * step + 12)
  top()
  const lines = (free: number) => Math.floor((free - 2.4) / step)
  for (const row of t.rows) {
    const c = cells(row, false), n = Math.max(...c.map(x => x.length))
    const fresh = lines(H - FOOT - M - tall * step - 2.4)
    // A row moves to the next page whole. Only one taller than a page is split.
    if (n > lines(H - FOOT - s.y) && n <= fresh) { s.page(); top() }
    for (let from = 0; from < n;) {
      let fit = lines(H - FOOT - s.y)
      if (fit < 1) { s.page(); top(); fit = fresh }
      const take = Math.min(fit, n - from)
      paint(c, from, take, false)
      from += take
      if (from < n) { s.page(); top() }
    }
    line(s.y, false)
  }
  s.y += 4
}

function pairs(s: Sheet, rows: [string, string][], label: number, bold = false) {
  const size = 9, step = size * PT * 1.3
  for (const [k, v] of rows) {
    const a = s.wrap(k, label - 3, size), b = s.wrap(v, W - 2 * M - label, size, bold), n = Math.max(a.length, b.length)
    // A row stays whole. Only one taller than a page is split.
    const whole = n * step + 1 <= H - FOOT - M
    if (whole) s.room(n * step + 1)
    for (let i = 0; i < n; i++) {
      if (!whole) s.room(step)
      s.print(a[i] ?? '', M, s.y + size * PT, size, { grey: true })
      s.print(b[i] ?? '', M + label, s.y + size * PT, size, { bold })
      s.y += step
    }
    s.y += 0.8
  }
  s.y += 3
}

function one(s: Sheet, d: Doc, draft: boolean, made: string) {
  const first = s.doc.getNumberOfPages()
  s.text(d.title.toUpperCase(), 16, { bold: true })
  if (d.number) s.text(/^(to|for|invoice)\b/.test(d.number) ? d.number : `No. ${d.number}`, 11)
  s.y += 1
  if (draft) s.text(`DRAFT of ${made}. Not signed and not valid as a document.`, 9, { bold: true })
  if (d.notice) s.text(d.notice, 9, { grey: true })
  s.y += 3

  // Parties side by side, two in a row.
  const size = 9, step = size * PT * 1.3, wide = (W - 2 * M - 6) / 2
  for (let i = 0; i < d.parties.length; i += 2) {
    const row = d.parties.slice(i, i + 2).map(p => ({ label: p.label, lines: p.lines.flatMap(l => s.wrap(l, wide, size)) }))
    const tall = Math.max(...row.map(p => p.lines.length)) * step + 6
    // Two very long addresses in one row are the only thing that can outgrow a page: then they stack.
    if (tall > H - M - FOOT) { for (const p of row) { s.text(p.label, 8, { grey: true }); p.lines.forEach(l => s.text(l, size)); s.y += 2 } continue }
    s.room(tall)
    row.forEach((p, j) => {
      const x = M + j * (wide + 6)
      s.print(p.label, x, s.y + 3, 8, { grey: true })
      p.lines.forEach((l, k) => s.print(l, x, s.y + 7.5 + k * step, size, { bold: k === 0 }))
    })
    s.y += tall + 2
  }
  if (d.facts.length) pairs(s, d.facts, 52)
  for (const t of d.tables) table(s, t)
  if (d.sums.length) pairs(s, d.sums, 72, true)
  for (const c of d.clauses) { s.room(12); s.text(c.title, 10, { bold: true, after: 0.5 }); c.text.forEach(p => s.text(p, 9, { after: 1 })); s.y += 2 }
  if (d.sign.length) {
    const labels = d.sign.slice(0, 2).map(l => s.wrap(l, wide, 8)), n = Math.max(...labels.map(l => l.length)), tall = 20 + n * 3.7
    s.room(tall <= H - FOOT - M ? Math.max(26, tall) : 26)
    s.y += 16
    labels.forEach((_, i) => { const x = M + i * (wide + 6); s.doc.setDrawColor(60).setLineWidth(0.2).line(x, s.y, x + wide, s.y) })
    s.y += 4
    for (let k = 0; k < n; k++) {
      s.room(3.7)
      labels.forEach((l, i) => s.print(l[k] ?? '', M + i * (wide + 6), s.y, 8, { grey: true }))
      s.y += 3.7
    }
  }
  const last = s.doc.getNumberOfPages(), end = s.y
  for (let p = first; p <= last; p++) {
    s.doc.setPage(p)
    const name = s.wrap(`${draft ? 'DRAFT. ' : ''}${d.title}${d.number ? `, ${d.number}` : ''}`, W - 2 * M - 30, 8)[0]
    s.print(name, M, H - 7, 8, { grey: true })
    s.print(`Page ${p - first + 1} of ${last - first + 1}`, W - M, H - 7, 8, { grey: true, right: true })
  }
  s.y = end
}

/** One PDF with every document given, each starting on a new page with its own page numbers. */
export function cargoPdf(docs: { doc: Doc; draft: boolean }[], made: string): jsPDF {
  const pdf = new jsPDF({ unit: 'mm', format: 'a4', compress: true }), s = new Sheet(pdf)
  docs.forEach(({ doc, draft }, i) => { if (i) s.page(); one(s, doc, draft, made) })
  return pdf
}
