'use client'
import { ACTIONS, ACTION_LABEL, money, type Action, type QueueRow, type Summary } from '@/lib/productivityApi'
import { card, quiet } from './parts'

export type Jump = (to: 'profile' | 'category' | 'economics', row: QueueRow) => void

function delta(now: number, before: number): string {
  if (before === 0) return 'No sales in the previous period'
  const pct = Math.round(((now - before) / before) * 1000) / 10
  return `${pct > 0 ? '+' : ''}${pct}% vs previous period`
}

export function OverviewTab({ data, onAction, onClear, onJump }: {
  data: Summary; onAction: (a: Action) => void; onClear: () => void; onJump: Jump
}) {
  // Each tile counts what its click opens. Clear dead stock opens the Replenishment list, which also holds
  // dead products whose first action is another one; those are named, not hidden.
  const flags = data.risk_flag_counts
  const tile = (a: Action) => {
    const primary = data.primary_action_counts[a]
    if (a === 'CLEAR_DEAD_STOCK') {
      const listed = flags.clear_dead_stock_list_total
      return { count: listed, extra: listed > primary ? `${listed - primary} also queued under another action` : '' }
    }
    const flagged = a === 'FIX_AI_BLOCKER' ? flags.ai_blocker_total : a === 'REORDER_URGENT' ? flags.reorder_urgent_total : primary
    return { count: primary, extra: flagged > primary ? `+${flagged - primary} overlapping` : '' }
  }
  return (
    <div className="space-y-5">
      {Object.entries(data.money).map(([c, m]) => {
        const tiles = [
          { label: `Sales (${c})`, value: money(m.revenue_minor, c), note: delta(m.revenue_minor, m.previous.revenue_minor) },
          { label: 'Units sold', value: m.units_sold, note: delta(m.units_sold, m.previous.units_sold) },
          { label: 'Orders', value: m.orders, note: delta(m.orders, m.previous.orders) },
          { label: 'Gross margin', value: money(m.gross_margin_minor, c), note: m.gross_margin_minor === null ? 'Needs sales, and a cost for every product sold' : 'Sales less product cost' },
          { label: 'AI-ready SKUs', value: data.ai_ready_pct === null ? 'Unknown' : `${data.ai_ready_pct}%`, note: `${data.ai_ready_skus} of ${data.active_skus} products` },
        ]
        return (
          <dl key={c} className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
            {tiles.map(t => (
              <div key={t.label} className={`${card} p-4`}>
                <dt className="text-xs uppercase tracking-wide text-slate-400">{t.label}</dt>
                <dd className="mt-1.5 font-mono text-xl font-semibold tabular-nums tracking-tight text-white">{t.value}</dd>
                <dd className="mt-1 text-xs text-slate-400">{t.note}</dd>
              </div>
            ))}
          </dl>
        )
      })}

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {ACTIONS.map(a => (
          <button key={a} type="button" onClick={() => (a === 'CLEAR_DEAD_STOCK' ? onClear() : onAction(a))}
                  className={`${card} p-4 text-left transition-[border-color,background-color] duration-150 hover:border-[rgba(var(--acc-blue-rgb),0.45)] hover:bg-[rgba(var(--acc-blue-rgb),0.04)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[rgba(var(--acc-blue-rgb),0.5)]`}>
            <span className="block font-mono text-2xl font-semibold tabular-nums tracking-tight text-white">{tile(a).count}</span>
            <span className="block text-sm text-slate-300">{ACTION_LABEL[a]}</span>
            {tile(a).extra && <span className="mt-1 block text-xs text-slate-400">{tile(a).extra}</span>}
          </button>
        ))}
      </div>

      <section className={card} aria-label="Priority action queue">
        <h3 className="border-b border-white/10 px-4 py-3 text-sm font-semibold text-slate-100">Priority action queue</h3>
        {data.priority_queue.length === 0
          ? <p className="px-4 py-6 text-sm text-slate-400">Nothing needs action in this period.</p>
          : (
            <ul className="divide-y divide-white/[0.06]">
              {data.priority_queue.map(r => (
                <li key={`${r.store_id}:${r.product_id}`} className="flex flex-wrap items-center gap-3 px-4 py-3">
                  <span className="min-w-0 basis-full sm:flex-1 sm:basis-0">
                    <span className="block truncate text-sm font-medium text-slate-100">{r.title}</span>
                    <span className="block text-xs text-slate-400">{ACTION_LABEL[r.recommended_action]} · {r.action_reason}</span>
                  </span>
                  {r.at_risk_kind === 'revenue_at_stake'
                    ? <span className="text-xs tabular-nums text-slate-400">At stake: {money(r.at_risk_minor, r.currency)}</span>
                    : <span className="text-xs tabular-nums text-slate-400" title="Retail value of current stock on hand; not projected lost revenue">
                        Inventory value: {money(r.at_risk_minor, r.currency)}
                      </span>}
                  {r.recommended_action === 'FIX_AI_BLOCKER' && <button type="button" className={quiet} onClick={() => onJump('profile', r)}>Fix Profile →</button>}
                  {r.recommended_action === 'CLEAR_DEAD_STOCK' && <button type="button" className={quiet} onClick={() => onJump('category', r)}>Open Category →</button>}
                  <button type="button" className={quiet} onClick={() => onJump('economics', r)}>Edit Economics</button>
                </li>
              ))}
            </ul>
          )}
      </section>
    </div>
  )
}
