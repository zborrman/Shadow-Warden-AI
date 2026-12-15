'use client'
import clsx from 'clsx'
import { errorMessage } from '@/lib/storeApi'
import type { ProductRow } from '@/lib/productivityApi'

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

const GRADE = {
  A: 'border-emerald-400/40 bg-emerald-400/10 text-emerald-300',
  B: 'border-amber-400/40 bg-amber-400/10 text-amber-300',
  C: 'border-white/15 bg-white/[0.04] text-slate-300',
}

export function Grade({ grade }: { grade: ProductRow['abc_grade'] }) {
  return <span className={clsx('rounded-md border px-2 py-0.5 text-xs font-semibold', GRADE[grade])}>{grade}</span>
}

export function Meter({ pct, label }: { pct: number | null; label: string }) {
  if (pct === null) return <span className="text-slate-400">Unknown</span>
  return (
    <span className="flex items-center gap-2" title={`${label} ${pct}%`}>
      <span className="h-1.5 w-16 overflow-hidden rounded-full bg-white/10" aria-hidden>
        <span className="block h-full rounded-full bg-brand-500" style={{ width: `${Math.min(100, pct)}%` }} />
      </span>
      <span className="tabular-nums">{pct}%</span>
    </span>
  )
}

export function Cover({ row }: { row: ProductRow }) {
  const days = row.days_of_inventory
  if (days === null) return <span className="text-slate-400">No sales</span>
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
          style={{ background: `conic-gradient(#6366f1 ${score * 3.6}deg, rgba(127,127,127,0.25) 0deg)` }}
          role="img" aria-label={`AI readiness ${score} of 100`}>
      <span className="flex h-7 w-7 items-center justify-center rounded-full bg-dark-800 text-[11px] tabular-nums text-slate-200">{score}</span>
    </span>
  )
}
