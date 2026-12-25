'use client'
// The seller's own store, last 24 hours. The counterpart of the operator's Grafana dashboard,
// built only from this store's rows: counts, never buyer text or contacts. English only.
import { useQuery } from '@tanstack/react-query'
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { errorMessage, storeApi, type AgentSalesHour, type Store } from '@/lib/storeApi'

// One hue: each chart holds one series, so colour carries no identity. Chart chrome reads the theme
// tokens, so axis labels and the tooltip follow light and dark instead of a fixed grey and white.
const BAR = 'var(--acc-blue)'
const TICK = { fontSize: 10, fill: 'var(--ink-4)', fontFamily: 'var(--font-mono)' }
const TOOLTIP = {
  background: 'var(--sw-surf-1)', color: 'var(--ink-1)', border: '1px solid var(--sw-border-strong)',
  borderRadius: 8, fontSize: 12, boxShadow: 'var(--sw-shadow-md)',
}

const CHARTS: { key: keyof Omit<AgentSalesHour, 'hour_start_unix'>; label: string }[] = [
  { key: 'search', label: 'Agent searches' },
  { key: 'handoff', label: 'Handoff links' },
  { key: 'native_quote', label: 'Native quotes' },
  { key: 'mcp', label: 'MCP calls' },
  { key: 'conversions', label: 'Conversions reported by client sites' },
]

const hourLabel = (unix: number) => new Date(unix * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })

export function LiveTab({ store }: { store: Store }) {
  const stats = useQuery({
    queryKey: ['m2m-agent-sales', store.id],
    queryFn: () => storeApi.agentSalesSummary(store.id),
    refetchInterval: 30_000,
  })
  const sites = useQuery({
    queryKey: ['m2m-sites', store.id],
    queryFn: () => storeApi.connectedSites(store.id),
    refetchInterval: 30_000,
  })
  const s = stats.data
  const hours = s?.hourly ?? []
  const byStatus = (sites.data ?? []).reduce<Record<string, number>>(
    (acc, x) => ({ ...acc, [x.status]: (acc[x.status] ?? 0) + 1 }), {})
  const tiles = [
    { label: 'Agent sessions (24 h)', value: s?.active_sessions_24h },
    { label: 'Order requests (24 h)', value: s?.order_requests_24h },
    { label: 'Waiting for your answer', value: s?.orders_waiting },
    { label: 'Connected sites', value: sites.data ? Object.entries(byStatus).map(([k, v]) => `${v} ${k.toLowerCase()}`).join(', ') || 'none' : undefined },
  ]

  return (
    <div className="space-y-4">
      <p className="max-w-2xl text-sm text-slate-400">
        What happened in this store in the last 24 hours. The page refreshes every 30 seconds.
      </p>
      {(stats.isError || sites.isError) && (
        <p role="alert" className="text-sm text-amber-300">
          {errorMessage(stats.error ?? sites.error)} Figures shown may be out of date.
        </p>
      )}

      <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {tiles.map(c => (
          <div key={c.label} className="rounded-xl border border-white/10 bg-dark-800 p-4">
            <dt className="text-xs uppercase tracking-wide text-slate-400">{c.label}</dt>
            <dd className="mt-1.5 font-mono text-2xl font-semibold tabular-nums tracking-tight text-white">{c.value ?? '–'}</dd>
          </div>
        ))}
      </dl>

      <div className="grid gap-3 lg:grid-cols-2">
        {CHARTS.map(c => (
          <figure key={c.key} className="rounded-xl border border-white/10 bg-dark-800 p-4">
            <figcaption className="flex items-baseline justify-between gap-3 text-sm text-slate-300">
              <span>{c.label}</span>
              <span className="font-mono text-lg font-semibold tabular-nums text-white">{s ? hours.reduce((n, h) => n + h[c.key], 0) : '–'}</span>
            </figcaption>
            <div className="mt-2 h-28" aria-hidden>
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={hours} margin={{ top: 4, right: 0, bottom: 0, left: 0 }} barCategoryGap={2}>
                  <XAxis dataKey="hour_start_unix" tickFormatter={hourLabel} tick={TICK} tickLine={false} axisLine={false} interval={5} />
                  <YAxis allowDecimals={false} width={28} tick={TICK} tickLine={false} axisLine={false} />
                  <Tooltip labelFormatter={hourLabel} cursor={{ fill: 'rgba(var(--ink-rgb),0.06)' }} contentStyle={TOOLTIP} labelStyle={{ color: 'var(--ink-3)' }} itemStyle={{ color: 'var(--ink-1)' }} />
                  <Bar dataKey={c.key} name={c.label} fill={BAR} radius={[4, 4, 0, 0]} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </figure>
        ))}
      </div>

      <details className="rounded-xl border border-white/10 bg-dark-800 p-4 text-sm text-slate-300">
        <summary className="cursor-pointer">Show the numbers as a table</summary>
        <div className="mt-3 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr><th className="py-1 pr-3">Hour</th>{CHARTS.map(c => <th key={c.key} className="py-1 pr-3">{c.label}</th>)}</tr>
            </thead>
            <tbody>
              {hours.map(h => (
                <tr key={h.hour_start_unix} className="border-t border-white/10">
                  <td className="py-1 pr-3">{hourLabel(h.hour_start_unix)}</td>
                  {CHARTS.map(c => <td key={c.key} className="py-1 pr-3">{h[c.key]}</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>

      <p className="text-xs text-slate-400">
        Counts only, from this store. Conversions are reported by your own site and are estimates, not proof of revenue.
      </p>
    </div>
  )
}
