'use client'
// The daily pulse on the assistant page: what needs attention, and the model's reading of it on
// request. Owners and admins only; anyone else, and a seller with no store, sees no card.
import { useMutation, useQuery } from '@tanstack/react-query'
import clsx from 'clsx'
import { errorMessage } from '@/lib/storeApi'
import { ATTENTION_FLAGS, ATTENTION_LABEL, pulseApi } from '@/lib/pulseApi'
import { card, quiet } from './parts'

const DAYS = 30
const DOT = { critical: 'bg-red-400', warning: 'bg-amber-400', info: 'bg-brand-500' }

function refusal(error: unknown): string {
  const response = (error as { response?: { status?: number; data?: { detail?: unknown } } }).response
  const detail = response?.data?.detail as { error?: string } | undefined
  if (detail?.error === 'ai_budget') return 'Your plan\'s AI allowance for this month is used.'
  return errorMessage(error)
}

export function DailyPulse() {
  const pulse = useQuery({ queryKey: ['executive-pulse', DAYS], queryFn: () => pulseApi.get(DAYS), retry: false })
  const explain = useMutation({ mutationFn: () => pulseApi.explain(DAYS) })
  const data = pulse.data
  if (!data?.stores.length) return null
  const name = (id: string) => (data.stores.length > 1 ? data.stores.find(s => s.id === id)?.name : '')
  return (
    <section className={clsx(card, 'mb-6 p-4')} aria-label="Daily pulse">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-sm font-semibold text-slate-100">Today in your store · last {DAYS} days</h2>
        <span className="flex-1" />
        <button type="button" className={quiet} disabled={explain.isPending} onClick={() => explain.mutate()}>
          {explain.isPending ? 'Reading…' : 'Explain with AI'}
        </button>
      </div>
      {data.urgent_action_count > 0 && (
        <p className="mt-3 text-sm text-slate-300">
          Urgent product actions: <span className="tabular-nums text-slate-100">{data.urgent_action_count}</span> (see Shop Productivity)
        </p>
      )}
      {data.launch.store_ids.length > 0 && (
        <p className="mt-3 text-sm text-slate-400">
          Fewer than {data.launch.order_floor} paid or seller-confirmed orders in the last {data.launch.window_days} days
          {data.stores.length > 1 ? ` (${data.launch.store_ids.map(name).join(', ')})` : ''}, so the setup checklist is shown too.
        </p>
      )}
      {data.attention.length === 0
        ? data.urgent_action_count > 0 ? null : <p className="mt-3 text-sm text-slate-400">Nothing needs attention right now.</p>
        : (
          <ul className="mt-3 space-y-1.5">
            {data.attention.map(a => (
              <li key={`${a.kind}:${a.store_id}:${a.meter ?? ''}`} className="flex items-center gap-2 text-sm text-slate-300">
                <span aria-hidden className={clsx('h-2 w-2 shrink-0 rounded-full', DOT[a.severity])} />
                <span className="sr-only">{a.severity}:</span>
                <span>{ATTENTION_LABEL[a.kind] ?? a.kind}{a.meter ? ` (${a.meter})` : ''}</span>
                {name(a.store_id) && <span className="text-slate-400">· {name(a.store_id)}</span>}
                <span className="ml-auto tabular-nums text-slate-100">{ATTENTION_FLAGS.has(a.kind) ? '' : a.limit ? `${a.count} of ${a.limit}` : a.count}</span>
              </li>
            ))}
          </ul>
        )}
      {explain.isError && <p role="alert" className="mt-3 text-sm text-red-300">{refusal(explain.error)}</p>}
      {explain.data && (
        <p className="mt-3 whitespace-pre-line border-t border-white/10 pt-3 text-sm text-slate-200">{explain.data}</p>
      )}
      <p className="mt-3 text-xs text-slate-400">Estimate from your own store data. The assistant changes nothing.</p>
    </section>
  )
}
