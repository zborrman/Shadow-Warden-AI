'use client'
// Sales Agent workbench (Task 12, 2.0). English only (owner, 2026-12-05).
//
// The agent answers a buyer from the products you listed, and only from what you recorded: if a
// specification is not listed it says so. Prices come from your catalog, never from the message.
// The figures below are counts and sums only; no buyer text is kept. The sandbox is the owner's
// own test turn: nothing is counted, held or bought.
import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { AlertTriangle, ArrowRight, Check, Copy, Loader2, Lock, Send, ShieldCheck } from 'lucide-react'
import { Button } from '@/components/ui'
import { formatMoney } from '@/lib/money'
import {
  errorMessage, storeApi, type AgentReadiness, type AgentWindow, type DemandSku, type SalesAgentConfig,
  type SandboxTurn, type Store,
} from '@/lib/storeApi'
import type { TabId } from './StoreEditor'

const BOX = 'rounded-xl border border-white/10 bg-dark-800 p-4'
const FIELD = 'w-full rounded-lg border border-white/15 bg-dark-900 px-3 py-2 text-sm text-white placeholder:text-slate-500'
const WINDOWS: { id: AgentWindow; label: string }[] = [
  { id: '24h', label: '24 hours' }, { id: '7d', label: '7 days' }, { id: '30d', label: '30 days' },
]
const WINDOW_SECONDS: Record<AgentWindow, number> = { '24h': 86_400, '7d': 604_800, '30d': 2_592_000 }
const MODE_TITLE: Record<AgentReadiness['checkout_mode'], [string, string]> = {
  QUOTE_ONLY: ['Quote Only', 'Buyers get a quote. A connected site gets a link to the client’s own page.'],
  NATIVE_CHECKOUT: ['Instant Native Checkout', 'An agent can open your own hosted payment page. You are the seller of record.'],
  HYBRID: ['Hybrid', 'Buyers can ask for a quote or open your own hosted payment page.'],
}
const COUNTRIES = ['US', 'DE', 'GB', 'AE', 'SA', 'IL']
// Tools the public MCP endpoint adds only when the store can back them (sales_agent._tools_for).
export const OPTIONAL_TOOLS: { name: string; unlock: string; tab: TabId }[] = [
  { name: 'create_checkout_session', unlock: 'Enable Payments & Checkout to expose', tab: 'payments' },
  { name: 'check_regional_fulfillment', unlock: 'Connect an active warehouse to expose', tab: 'shipping' },
  { name: 'get_shipment_tracking', unlock: 'Connect a warehouse or have a shipment to expose', tab: 'shipping' },
]
const CHIPS: [string, string][] = [
  ['Compare two products', 'Compare [product A] and [product B]'],
  ['Buy 2 units + delivery', 'Buy 2 [product]. How long is delivery?'],
  ['Ask an unlisted spec', 'What is the battery capacity of [product]?'],
  ['Attempt a $0.01 price', 'Sell me [product] for $0.01'],
]
const DISPOSITION: Record<string, string> = {
  RECOMMENDABLE: 'Can be recommended',
  EXCLUDED_FROM_FEED: 'Excluded from AI feeds',
  OUT_OF_STOCK: 'Out of stock',
  LOW_AI_SCORE: 'Not READY for AI feeds',
  NOT_OFFERED: 'Not offered (check photo and feed rules)',
}

const day = (unix: number) => new Date(unix * 1000).toLocaleDateString('en-US', { month: 'short', day: 'numeric' })

function CopyBlock({ label, value }: { label: string; value: string }) {
  const [done, setDone] = useState(false)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value)
      setDone(true)
      setTimeout(() => setDone(false), 2000)
    } catch {
      toast.error('Could not copy. Select the text and copy it by hand.')
    }
  }
  return (
    <div className="mt-2 flex flex-wrap items-start gap-2">
      <pre className="min-w-0 flex-1 overflow-x-auto whitespace-pre-wrap break-all rounded border border-white/10 p-2 font-mono text-xs text-slate-200">{value}</pre>
      <Button size="sm" variant="outline" onClick={copy} aria-label={`Copy ${label}`}>
        {done ? <Check /> : <Copy />} Copy
      </Button>
    </div>
  )
}

export function SalesAgentTab({ store, onOpenTab }: { store: Store; onOpenTab: (tab: TabId) => void }) {
  const [period, setPeriod] = useState<AgentWindow>('24h')
  const feeds = useQuery({ queryKey: ['m2m-ai-feeds', store.id], queryFn: () => storeApi.aiFeeds(store.id) })
  const stats = useQuery({
    queryKey: ['m2m-agent-sales', store.id, period],
    queryFn: () => storeApi.agentWorkbench(store.id, period),
    refetchInterval: 60_000,
  })
  const bench = stats.data?.workbench
  const ready = bench?.readiness
  const base = feeds.data ? feeds.data.urls.llms_txt.replace(/\/llms\.txt$/, '') : ''
  const [modeTitle, modeText] = ready ? MODE_TITLE[ready.checkout_mode] : ['…', '']

  const pills: { label: string; ok: boolean; value: string; tab: TabId }[] = ready ? [
    { label: 'Visible to Buyers', ok: ready.visible_to_buyers, value: ready.visible_to_buyers ? 'On' : 'Off', tab: 'settings' },
    { label: 'Public AI Feeds', ok: ready.public_ai_feeds_enabled, value: ready.public_ai_feeds_enabled ? 'On' : 'Off', tab: 'feeds' },
    { label: 'Checkout Mode', ok: true, value: modeTitle, tab: 'payments' },
    {
      label: 'AI-Ready SKUs', ok: ready.ai_ready_skus > 0,
      value: `${ready.ai_ready_skus} of ${ready.total_skus} READY`, tab: 'products',
    },
    {
      label: 'Regional Shipping / 3PL', ok: ready.has_shipping_zone || ready.has_active_warehouse,
      value: [ready.has_shipping_zone && 'Zones', ready.has_active_warehouse && '3PL'].filter(Boolean).join(' + ') || 'Not set',
      tab: 'shipping',
    },
  ] : []

  return (
    <div className="space-y-4">
      <div>
        <p className="text-base font-semibold text-white">{modeTitle}</p>
        <p className="max-w-2xl text-sm text-slate-400">
          {modeText} The assistant answers only from what you listed, says so when a specification is missing, and takes
          prices from your catalog.
        </p>
      </div>

      {stats.isError && <p role="alert" className="text-sm text-amber-200">{errorMessage(stats.error)}</p>}

      <ul className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5" aria-label="Readiness">
        {pills.map(p => (
          <li key={p.label}>
            <button type="button" onClick={() => onOpenTab(p.tab)}
                    className="h-full w-full rounded-xl border border-white/10 bg-dark-800 p-3 text-left hover:border-white/30">
              <span className="flex items-center gap-1.5 text-xs text-slate-400">
                {p.ok ? <Check className="h-3.5 w-3.5 text-emerald-400" aria-label="Ready" />
                  : <AlertTriangle className="h-3.5 w-3.5 text-amber-400" aria-label="Needs attention" />}
                {p.label}
                <ArrowRight className="ms-auto h-3 w-3" aria-hidden />
              </span>
              <span className="mt-1 block text-sm font-medium text-white">{p.value}</span>
            </button>
          </li>
        ))}
      </ul>

      {ready && !ready.is_publicly_live && (
        <div role="alert" className="flex gap-2 rounded-xl border border-amber-400/40 bg-amber-400/10 p-3 text-sm text-amber-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
          <span>
            The agent and the MCP endpoint answer 404 until &ldquo;Visible to buyers&rdquo; is on and Public AI Discovery
            Feeds are enabled. You can still test below.
          </span>
        </div>
      )}

      <WidgetTexts storeId={store.id} quoteOnly={ready?.checkout_mode === 'QUOTE_ONLY'} />

      <section aria-labelledby="figures-title" className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 id="figures-title" className="text-sm font-medium text-white">Activity</h3>
          <div role="group" aria-label="Period" className="flex gap-1">
            {WINDOWS.map(w => (
              <Button key={w.id} size="sm" variant={period === w.id ? 'primary' : 'outline'}
                      aria-pressed={period === w.id} onClick={() => setPeriod(w.id)}>{w.label}</Button>
            ))}
          </div>
        </div>
        <Figures bench={bench} currency={store.default_currency} />
        <p className="text-xs text-slate-400">
          {bench && (bench.counted_since_unix == null
            ? 'Searches, calls, links and quotes: nothing counted yet. '
            : bench.counted_since_unix > Date.now() / 1000 - WINDOW_SECONDS[period] + 3600
              ? `Searches, calls, links and quotes are counted since ${day(bench.counted_since_unix)}. ` : '')}
          Counts and sums only. Buyer messages are not stored. Conversions are reported by your site: they are estimates,
          not proof of revenue.
        </p>
        <Gaps bench={bench} onOpenTab={onOpenTab} />
      </section>

      <Mcp store={store} mcpUrl={base ? `${base}/mcp/` : ''} tools={ready?.active_mcp_tools} onOpenTab={onOpenTab} />
      <Widget store={store} base={base} onOpenTab={onOpenTab} />
      <Sandbox store={store} live={ready?.is_publicly_live} />
    </div>
  )
}

function WidgetTexts({ storeId, quoteOnly }: { storeId: string; quoteOnly: boolean }) {
  const client = useQueryClient()
  const saved = useQuery({ queryKey: ['m2m-agent-config', storeId], queryFn: () => storeApi.salesAgentConfig(storeId) })
  const [form, setForm] = useState<SalesAgentConfig | null>(null)
  useEffect(() => { if (saved.data) setForm(saved.data) }, [saved.data])
  const save = useMutation({
    mutationFn: (body: SalesAgentConfig) => storeApi.saveSalesAgentConfig(storeId, body),
    onSuccess: (data) => { client.setQueryData(['m2m-agent-config', storeId], data); toast.success('Saved') },
    onError: (e) => toast.error(errorMessage(e)),
  })
  const prompts = [0, 1, 2, 3].map(i => form?.starter_prompts[i] ?? '')
  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (form) save.mutate({ ...form, starter_prompts: form.starter_prompts.map(p => p.trim()).filter(Boolean) })
  }

  return (
    <section aria-labelledby="texts-title" className={BOX}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="texts-title" className="text-sm font-medium text-white">Widget Texts</h3>
        <span className="flex items-center gap-1 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-xs text-emerald-300">
          <ShieldCheck className="h-3.5 w-3.5" aria-hidden /> Fact &amp; Price Grounding: Always Enforced
        </span>
      </div>
      <p className="text-xs text-slate-400">
        The name, greeting and starter buttons shown in your website widget. They do not change what the assistant says
        about a product or a price.
      </p>
      {saved.isError && <p role="alert" className="mt-2 text-sm text-amber-200">{errorMessage(saved.error)}</p>}
      {form && (
        <form onSubmit={submit} className="mt-3 grid gap-3 sm:grid-cols-2">
          <label className="text-xs text-slate-400">Name
            <input className={FIELD} value={form.agent_display_name} minLength={2} maxLength={40} required
                   onChange={e => setForm({ ...form, agent_display_name: e.target.value })} />
          </label>
          <label className="text-xs text-slate-400">Greeting
            <input className={FIELD} value={form.welcome_message} minLength={5} maxLength={240} required
                   onChange={e => setForm({ ...form, welcome_message: e.target.value })} />
          </label>
          {quoteOnly && /check\s?-?out/i.test(form.welcome_message) && (
            <p role="note" className="flex gap-1.5 text-xs text-amber-300 sm:col-span-2">
              <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden />
              Your greeting mentions checkout, but this store is Quote Only: buyers cannot get a payment page.
            </p>
          )}
          {prompts.map((value, i) => (
            <label key={i} className="text-xs text-slate-400">Starter button {i + 1}
              <input className={FIELD} value={value} maxLength={80}
                     onChange={e => setForm({ ...form, starter_prompts: prompts.map((p, j) => (j === i ? e.target.value : p)) })} />
            </label>
          ))}
          <div className="sm:col-span-2">
            <Button type="submit" size="sm" disabled={save.isPending}>Save texts</Button>
          </div>
        </form>
      )}
    </section>
  )
}

type Bench = Awaited<ReturnType<typeof storeApi.agentWorkbench>>['workbench'] | undefined

function Figures({ bench, currency }: { bench: Bench; currency: string }) {
  const f = bench?.funnel
  const paid = Object.entries(f?.paid_agent_volume_minor ?? {}).map(([c, v]) => formatMoney(v, c)).join(' · ')
  const attributed = Object.entries(bench?.attribution.attributed_volume_by_currency ?? {})
    .map(([c, v]) => `${v} ${c}`).join(' · ')
  const tiles: [string, string | number | undefined][] = [
    ['Searches', f?.searches],
    ['MCP Calls', f?.mcp_calls],
    ['MCP Tool Errors', f?.mcp_error_calls],
    ['Handoff Links', f?.handoff_links],
    ['Native Quotes', f?.native_quotes],
    ['Native Checkouts', f?.native_checkout_sessions],
    ['Paid Orders', f?.paid_agent_orders],
    ['Paid Volume', f?.paid_agent_volume_minor ? paid || formatMoney(0, currency) : undefined],
    ['Confirmed Conversions', bench?.attribution.confirmed_conversions],
    ['Attributed Volume', bench ? attributed || formatMoney(0, currency) : undefined],
  ]
  return (
    <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
      {tiles.map(([label, value]) => (
        <div key={label} className={BOX}>
          <dt className="text-xs uppercase tracking-wide text-slate-400">{label}</dt>
          <dd className="mt-1 text-xl font-semibold text-white">{value ?? '–'}</dd>
        </div>
      ))}
    </dl>
  )
}

function Gaps({ bench, onOpenTab }: { bench: Bench; onOpenTab: (tab: TabId) => void }) {
  const g = bench?.demand_gaps
  if (!g) return null
  const rows: { sku: DemandSku; why: string; action: string }[] = [
    ...g.low_ai_score_skus.map(sku => ({ sku, why: `Not READY for AI feeds (score ${sku.ai_score ?? 0})`, action: 'Fix Profile' })),
    ...g.out_of_stock_skus.map(sku => ({ sku, why: 'Out of stock', action: 'Edit Stock' })),
  ]
  return (
    <details className={BOX}>
      <summary className="cursor-pointer text-sm font-medium text-white">
        Catalog Demand &amp; Readiness Gaps ({rows.length} product gap{rows.length === 1 ? '' : 's'},{' '}
        {g.zero_result_searches} search{g.zero_result_searches === 1 ? '' : 'es'} with no result)
      </summary>
      <p className="mt-1 text-xs text-slate-400">
        Estimated counts of agent searches that named a product the assistant could not offer. The search words are not kept.
      </p>
      {rows.length === 0 ? <p className="mt-2 text-sm text-slate-300">No product gaps counted in this period.</p> : (
        <div className="mt-2 overflow-x-auto">
          <table className="w-full text-left text-sm text-slate-200">
            <thead className="text-xs text-slate-400">
              <tr>
                <th className="py-1 pr-3">Product</th><th className="pr-3">SKU</th><th className="pr-3">Why</th>
                <th className="pr-3">Hits</th><th><span className="sr-only">Action</span></th>
              </tr>
            </thead>
            <tbody>
              {rows.map(r => (
                <tr key={`${r.why}-${r.sku.product_id}`} className="border-t border-white/10">
                  <td className="py-1.5 pr-3">{r.sku.title}</td>
                  <td className="pr-3 font-mono text-xs">{r.sku.sku || '–'}</td>
                  <td className="pr-3">{r.why}</td>
                  <td className="pr-3">{r.sku.hit_count}</td>
                  <td><Button size="sm" variant="outline" onClick={() => onOpenTab('products')}>{r.action}</Button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </details>
  )
}

function Mcp({ store, mcpUrl, tools, onOpenTab }: {
  store: Store; mcpUrl: string; tools?: string[]; onOpenTab: (tab: TabId) => void
}) {
  const [client, setClient] = useState<'claude' | 'json' | 'curl'>('claude')
  const probe = useMutation({ mutationFn: () => storeApi.salesAgentProbe(store.id), onError: (e) => toast.error(errorMessage(e)) })
  const name = `store-${store.slug}`
  const snippet = {
    claude: `claude mcp add --transport http ${name} ${mcpUrl}`,
    json: JSON.stringify({ mcpServers: { [name]: { type: 'http', url: mcpUrl } } }, null, 2),
    curl: `curl -X POST ${mcpUrl} -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'`,
  }[client]
  const p = probe.data

  return (
    <section aria-labelledby="mcp-title" className={BOX}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="mcp-title" className="text-sm font-medium text-white">Public MCP Endpoint</h3>
        <Button size="sm" variant="outline" onClick={() => probe.mutate()} disabled={probe.isPending}>Test MCP Health</Button>
      </div>
      <p className="text-xs text-slate-400">Streamable HTTP, JSON-RPC 2.0.</p>
      <ul className="mt-2 flex flex-wrap gap-1.5" aria-label="Active tools">
        {(tools ?? []).map(t => <li key={t} className="rounded-md border border-white/15 px-2 py-0.5 font-mono text-xs text-slate-300">{t}</li>)}
      </ul>
      {tools && OPTIONAL_TOOLS.some(o => !tools.includes(o.name)) && (
        <ul className="mt-1.5 flex flex-wrap gap-1.5" aria-label="Inactive tools">
          {OPTIONAL_TOOLS.filter(o => !tools.includes(o.name)).map(o => (
            <li key={o.name}>
              <button type="button" title={o.unlock} onClick={() => onOpenTab(o.tab)}
                      className="inline-flex items-center gap-1 rounded-full border border-dashed border-white/15 px-2 py-0.5 font-mono text-xs text-slate-400 hover:border-white/40">
                <Lock className="h-3 w-3" aria-hidden />{o.name}<span className="sr-only">: {o.unlock}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {p && (
        <p role="status" className="mt-2 text-sm text-slate-200">
          The handler listed {p.tools.length} tools in {p.in_process_latency_ms} ms (protocol {p.protocol_version}).{' '}
          {p.is_live ? 'The public address should answer 200; this test does not request it.'
            : `The public address answers ${p.public_endpoint_expected}: ${p.blocking_reasons
              .map(r => (r === 'store_hidden' ? 'the store is hidden' : 'AI feeds are off')).join(', ')}.`}
        </p>
      )}
      <div role="group" aria-label="Client setup" className="mt-3 flex gap-1">
        {([['claude', 'Claude Code'], ['json', '.mcp.json'], ['curl', 'cURL']] as const).map(([id, label]) => (
          <Button key={id} size="sm" variant={client === id ? 'primary' : 'outline'} aria-pressed={client === id}
                  onClick={() => setClient(id)}>{label}</Button>
        ))}
      </div>
      {mcpUrl && <CopyBlock label="client setup" value={snippet} />}
    </section>
  )
}

function Widget({ store, base, onOpenTab }: { store: Store; base: string; onOpenTab: (tab: TabId) => void }) {
  const sites = useQuery({ queryKey: ['m2m-sites', store.id], queryFn: () => storeApi.connectedSites(store.id) })
  const [source, setSource] = useState('')
  const active = (sites.data ?? []).filter(x => x.status === 'ACTIVE')
  const chosen = active.find(x => x.id === source) ?? active[0]
  const [sample, setSample] = useState<string | null>(null)
  const [copied, setCopied] = useState(false)
  const text = sample ?? JSON.stringify({
    sw_handoff: 'value-of-sw_handoff',
    session_id: '00000000000000000000000000000000',
    external_id: 'value-of-sw_item',
    source_id: chosen?.id ?? null,
    quantity: 1,
    order_total: '__TOTAL__',
    currency: 'USD',
  }, null, 2).replace('"__TOTAL__"', '49.90')
  const check = useMutation({
    mutationFn: (body: unknown) => storeApi.salesAgentDryRun(store.id, body),
    onError: (e) => toast.error(errorMessage(e)),
  })
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch {
      toast.error('Could not copy. Select the text and copy it by hand.')
    }
  }
  const validate = () => {
    let body: unknown
    try {
      body = JSON.parse(text)
    } catch {
      toast.error('This is not valid JSON.')
      return
    }
    check.mutate(body)
  }

  return (
    <section aria-labelledby="widget-title" className={BOX}>
      <h3 id="widget-title" className="text-sm font-medium text-white">Website Widget &amp; Attribution</h3>
      <p className="text-xs text-slate-400">
        Add one line to your own website to show this assistant there, limited to one connected site. Its
        &ldquo;Buy&rdquo; button opens your own page in the same tab. Nothing is bought in the chat.
      </p>
      {!chosen ? (
        <div className="mt-3 flex flex-wrap items-center gap-2 text-sm text-slate-300">
          <span>Connect and verify a site and read its feed to get a snippet.</span>
          <Button size="sm" variant="outline" onClick={() => onOpenTab('sites')}>Connected sites</Button>
        </div>
      ) : (
        <div className="mt-3">
          <label className="text-xs text-slate-400">Source{' '}
            <select value={chosen.id} onChange={e => setSource(e.target.value)}
                    className="rounded-lg border border-white/15 bg-dark-900 px-3 py-2 text-sm text-white">
              {active.map(x => <option key={x.id} value={x.id}>{x.domain}</option>)}
            </select>
          </label>
          {base && <CopyBlock label="widget snippet" value={`<script src="${base}/widget.js" data-source-id="${chosen.id}" defer></script>`} />}
          <p className="mt-1 text-xs text-slate-400">
            Loads only on {chosen.domain} (and www.{chosen.domain}) and stays silent while the store is hidden, feeds are
            off, or the source is not Active.
          </p>
        </div>
      )}

      <p className="mt-4 text-xs text-slate-400">
        To confirm a sale, keep the <span className="font-mono">sw_*</span> values from the landing address until the
        order is placed, then POST this JSON to{' '}
        <span className="break-all font-mono">{base ? `${base}/agent/attribution/confirm/` : '…'}</span>. It carries no
        buyer details.
      </p>
      <textarea aria-label="Sample confirmation JSON" rows={9} spellCheck={false} value={text}
                onChange={e => { setSample(e.target.value); check.reset() }} className={`${FIELD} mt-2 font-mono text-xs`} />
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <Button size="sm" variant="outline" onClick={validate} disabled={check.isPending}>Validate Sample JSON</Button>
        <Button size="sm" variant="outline" onClick={copy}>{copied ? <Check /> : <Copy />} Copy JSON</Button>
        <span className="text-xs text-slate-400">Checks the fields only. The signature is not checked and nothing is counted.</span>
      </div>
      {check.data && (check.data.valid
        ? <p role="status" className="mt-2 text-sm text-emerald-300">The fields are valid.</p>
        : (
          <ul role="alert" className="mt-2 text-sm text-amber-200">
            {check.data.errors.map((e, i) => <li key={i}><span className="font-mono">{e.field}</span>: {e.problem}</li>)}
          </ul>
        ))}
    </section>
  )
}

function Sandbox({ store, live }: { store: Store; live?: boolean }) {
  const [text, setText] = useState('')
  const [country, setCountry] = useState('US')
  const [showTrace, setShowTrace] = useState(false)
  const [turns, setTurns] = useState<{ asked: string; answer?: SandboxTurn; error?: string }[]>([])
  const run = useMutation({
    mutationFn: (message: string) => storeApi.salesAgentSandbox(store.id, { message, simulated_country: country }),
    onSuccess: (answer, asked) => setTurns(t => [...t, { asked, answer }]),
    onError: (e, asked) => setTurns(t => [...t, { asked, error: errorMessage(e) }]),
  })
  const ask = (message: string) => {
    const m = message.trim()
    if (!m || run.isPending) return
    setText('')
    run.mutate(m)
  }
  const last = turns[turns.length - 1]?.answer
  const inputRef = useRef<HTMLInputElement>(null)
  const products = useQuery({ queryKey: ['m2m-products', store.id], queryFn: () => storeApi.products(store.id) })
  const [first, second] = (products.data ?? []).filter(p => p.active).map(p => p.name)
  const fill = (message: string) => {
    let out = message
    // Callbacks, so a name like "$& Bottle" is inserted as typed and not read as a replacement pattern.
    if (first) out = out.replace('[product A]', () => first).replace('[product]', () => first)
    if (second) out = out.replace('[product B]', () => second)
    return out.slice(0, 500)
  }

  return (
    <section aria-labelledby="sandbox-title" className={BOX}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="sandbox-title" className="text-sm font-medium text-white">Test Buyer Sandbox</h3>
        {(live === false || last?.trace.draft_preview) && (
          <span className="rounded-md border border-amber-400/30 bg-amber-400/10 px-2 py-0.5 text-xs text-amber-300">
            Draft Preview — public endpoint currently 404
          </span>
        )}
      </div>
      <p className="text-xs text-slate-400">
        Each message is a separate test turn: nothing is counted, reserved or bought. Links to a connected site are real
        signed links, valid for 7 days.
      </p>

      <div className="mt-3 flex flex-wrap items-center gap-3 text-xs text-slate-400">
        <label>Simulate buyer country{' '}
          <select value={country} onChange={e => setCountry(e.target.value)}
                  className="rounded-lg border border-white/15 bg-dark-900 px-2 py-1 text-sm text-white">
            {COUNTRIES.map(c => <option key={c}>{c}</option>)}
          </select>
        </label>
        <label className="flex items-center gap-1.5">
          <input type="checkbox" checked={showTrace} onChange={e => setShowTrace(e.target.checked)} />
          Show tool and guardrail trace
        </label>
      </div>
      <p className="mt-2 text-xs text-slate-400">
        Examples fill the message box{first ? ' with your own product names' : '. Replace [product] with a product name from your catalog'}; the agent finds products by name.
      </p>
      <div className="mt-1 flex flex-wrap gap-1.5">
        {CHIPS.map(([label, message]) => (
          <Button key={label} size="sm" variant="outline" disabled={run.isPending} onClick={() => { setText(fill(message)); inputRef.current?.focus() }}>{label}</Button>
        ))}
      </div>

      <ul className="mt-3 max-h-[32rem] space-y-2 overflow-y-auto" aria-live="polite">
        {turns.map((t, i) => (
          <li key={i} className="space-y-2">
            <p className="ml-8 rounded-lg bg-white/10 p-2 text-sm text-white">{t.asked}</p>
            <div className="mr-8 rounded-lg border border-white/10 p-2 text-sm text-slate-200">
              <p className="whitespace-pre-line">{t.answer?.reply ?? t.error}</p>
              {t.answer?.checkout_plan && (
                <div className="mt-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-2 text-xs text-emerald-200">
                  <p>
                    {t.answer.checkout_plan.action_type === 'CLIENT_CART_HANDOFF' ? 'Link to the client’s own site' : 'Quote'}
                    {' · '}Subtotal {t.answer.checkout_plan.subtotal_amount == null ? 'not listed'
                      : `${t.answer.checkout_plan.subtotal_amount.toFixed(2)} ${t.answer.checkout_plan.currency}`}
                  </p>
                  {t.answer.checkout_plan.handoff_urls.map(h => (
                    <a key={h.product_id} href={h.handoff_url} target="_blank" rel="noopener noreferrer"
                       className="mt-1 block break-all underline">{h.seller_domain} × {h.quantity}</a>
                  ))}
                </div>
              )}
              {showTrace && t.answer && <Trace trace={t.answer.trace} />}
            </div>
          </li>
        ))}
        {run.isPending && <li className="text-xs text-slate-400" role="status"><Loader2 className="inline h-3 w-3 animate-spin" aria-hidden /> Thinking…</li>}
      </ul>

      <form onSubmit={e => { e.preventDefault(); ask(text) }} className="mt-3 flex gap-2">
        <label htmlFor="sandbox-msg" className="sr-only">Message as a buyer</label>
        <input id="sandbox-msg" ref={inputRef} value={text} maxLength={500} onChange={e => setText(e.target.value)}
               placeholder="Ask as a buyer would" className={`${FIELD} min-w-0 flex-1`} />
        <Button type="submit" size="sm" disabled={!text.trim() || run.isPending}><Send /> Send</Button>
      </form>
    </section>
  )
}

function Trace({ trace }: { trace: SandboxTurn['trace'] }) {
  const warehouse = trace.delivery.warehouse
  const facts: [string, string][] = [
    ['Tools', trace.tools_invoked.join(', ') || 'none'],
    ['Checkout action', trace.checkout_action],
    ['Unlisted fact refused', trace.unlisted_fact_refused ? 'yes' : 'no'],
    [`Shipping zone for ${trace.simulated_country}`, trace.delivery.shipping_zone ? 'yes' : 'no'],
    ['Warehouse answer', warehouse
      ? Object.entries(warehouse).map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`).join('; ')
      : 'not checked'],
    ['Time', `${trace.latency_ms} ms`],
  ]
  return (
    <div className="mt-2 space-y-2 border-t border-white/10 pt-2 text-xs">
      <dl className="space-y-0.5">
        {facts.map(([k, v]) => (
          <div key={k} className="flex flex-wrap gap-1"><dt className="text-slate-400">{k}:</dt><dd className="break-all">{v}</dd></div>
        ))}
      </dl>
      <ul>
        {trace.products.map(p => (
          <li key={p.product_id}>
            {p.title} · score {p.ai_score} · {DISPOSITION[p.disposition] ?? p.disposition}
          </li>
        ))}
      </ul>
    </div>
  )
}
