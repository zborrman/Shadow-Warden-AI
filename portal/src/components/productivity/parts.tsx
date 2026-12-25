'use client'
import { useRef, useState } from 'react'
import clsx from 'clsx'
import { errorMessage } from '@/lib/storeApi'
import type { ProductRow, ScoreBreakdown } from '@/lib/productivityApi'

export const card = 'rounded-xl border border-white/10 bg-dark-800'
export const quiet = 'rounded-lg border border-white/10 px-3 py-1.5 text-xs font-medium text-slate-300 ' +
  'hover:border-white/20 hover:text-slate-100 disabled:opacity-50'
export const control = 'rounded-lg border border-white/10 bg-dark-800 px-3 py-1.5 text-sm text-slate-100 ' +
  'focus:border-brand-500 focus:outline-none focus:ring-2 focus:ring-brand-500/20'

export function Loading() {
  return <p role="status" className="text-sm text-slate-400">Loading…</p>
}

export function Failed({ error }: { error: unknown }) {
  return <p role="alert" className="text-sm text-red-300">{errorMessage(error)}</p>
}

// ABC is a rank (A sells most), not a state: one brand hue at falling strength. Green and amber
// belong to status (DESIGN.md, Verdict Reservation Rule), so a C product must not read as a warning.
const GRADE = {
  A: 'border-[rgba(var(--acc-blue-rgb),0.55)] bg-[rgba(var(--acc-blue-rgb),0.16)] text-[color:var(--ink-1)]',
  B: 'border-[rgba(var(--acc-blue-rgb),0.30)] bg-[rgba(var(--acc-blue-rgb),0.07)] text-[color:var(--ink-2)]',
  C: 'border-[color:var(--sw-border-strong)] bg-transparent text-[color:var(--ink-4)]',
}

export function Grade({ grade }: { grade: ProductRow['abc_grade'] }) {
  return (
    <span className={clsx('inline-flex h-5 min-w-5 items-center justify-center rounded-[4px] border px-1.5 font-mono text-[11px] font-semibold', GRADE[grade])}
          title={`Class ${grade}`}>
      {grade}
    </span>
  )
}

export function Meter({ pct, label }: { pct: number | null; label: string }) {
  if (pct === null) return <span className="text-slate-400">Unknown</span>
  return (
    <span className="flex items-center gap-2" title={`${label} ${pct}%`}>
      <span className="h-1.5 w-16 overflow-hidden rounded-full bg-[rgba(var(--ink-rgb),0.10)]" aria-hidden>
        <span className="block h-full rounded-full bg-[var(--acc-blue)]" style={{ width: `${Math.max(0, Math.min(100, pct))}%` }} />
      </span>
      <span className="tabular-nums">{pct}%</span>
    </span>
  )
}

export function Cover({ row, windowDays }: { row: ProductRow; windowDays: number }) {
  const days = row.days_of_inventory
  if (days === null) return <span className="whitespace-nowrap text-slate-400">No sales ({windowDays}d)</span>
  return (
    <span className={clsx('whitespace-nowrap rounded-full border px-2 py-0.5 text-xs tabular-nums',
      days <= row.supplier_lead_time_days ? 'border-amber-400/40 bg-amber-400/10 text-amber-300' : 'border-white/10 text-slate-300')}>
      {days} d
    </span>
  )
}

export function Ring({ score }: { score: number }) {
  return (
    <span className="inline-flex h-9 w-9 items-center justify-center rounded-full"
          style={{ background: `conic-gradient(var(--acc-blue) ${Math.max(0, Math.min(100, score)) * 3.6}deg, rgba(var(--ink-rgb),0.12) 0deg)` }}
          role="img" aria-label={`AI readiness ${score} of 100`}>
      <span className="flex h-7 w-7 items-center justify-center rounded-full bg-[var(--sw-surf-1)] font-mono text-[11px] tabular-nums text-[color:var(--ink-1)]">{score}</span>
    </span>
  )
}

/** A product with no SKU: a muted amber pill that opens the product. */
export function NoSku({ onOpen }: { onOpen: () => void }) {
  return (
    <button type="button" onClick={onOpen} aria-label="No SKU: open the product to add one"
            className="rounded-full border border-amber-400/40 bg-amber-400/10 px-2 py-0.5 text-[11px] font-medium text-amber-300 hover:bg-amber-400/20">
      No SKU
    </button>
  )
}

// English catalog rule: the title should be English. A letter outside Latin script is the tell;
// symbols and punctuation (arrows, currency, trademark signs) are not.
const LETTER = new RegExp('\\p{L}', 'u')
const LATIN = new RegExp('\\p{Script=Latin}', 'u')
export const notEnglish = (title: string) => Array.from(title).some(ch => LETTER.test(ch) && !LATIN.test(ch))

/** The score's four parts, in a popover that opens on click and does not scroll away with a table. */
export function ScorePop({ score, parts }: { score: number; parts: ScoreBreakdown }) {
  const [at, setAt] = useState<{ top: number; left: number } | null>(null)
  const button = useRef<HTMLButtonElement>(null)
  const rows: [string, number, number][] = [
    ['Sell-through (velocity)', parts.velocity_pts, 40], ['AI readiness', parts.ai_readiness_pts, 30],
    ['Stock health', parts.stock_health_pts, 20], ['Quality', parts.quality_pts, 10],
  ]
  const open = () => {
    const r = button.current?.getBoundingClientRect()
    const h = 190  // the panel's height, close enough to decide whether it fits below
    if (r) setAt({ top: r.bottom + 6 + h > window.innerHeight ? Math.max(8, r.top - h - 6) : r.bottom + 6, left: Math.max(8, Math.min(r.left, window.innerWidth - 300)) })
  }
  return (
    <span onKeyDown={e => { if (e.key === 'Escape') { setAt(null); button.current?.focus() } }}>
      <button ref={button} type="button" aria-expanded={at !== null} aria-haspopup="dialog"
              aria-label={`Score ${score} of 100: show how it is made up`}
              className="tabular-nums underline decoration-dotted underline-offset-4"
              onClick={() => (at ? setAt(null) : open())} onBlur={e => { if (!e.currentTarget.parentElement?.contains(e.relatedTarget)) setAt(null) }}>
        {score}
      </button>
      {at && (
        <div role="dialog" aria-label="Score breakdown" style={{ top: at.top, left: at.left }}
             className="fixed z-50 w-72 rounded-lg border border-white/15 bg-dark-800 p-3 text-xs text-slate-300 shadow-xl">
          <dl className="space-y-1">
            {rows.map(([label, pts, max]) => (
              <div key={label} className="flex justify-between gap-3"><dt>{label}</dt><dd className="tabular-nums">{pts} / {max}</dd></div>
            ))}
            <div className="flex justify-between gap-3 border-t border-white/10 pt-1 font-semibold text-slate-100">
              <dt>Total</dt><dd className="tabular-nums">{parts.total_score} / 100</dd>
            </div>
          </dl>
          {!parts.returns_tracked && <p className="mt-2 text-slate-400">Quality: 10/10 default (returns not tracked yet)</p>}
        </div>
      )}
    </span>
  )
}
