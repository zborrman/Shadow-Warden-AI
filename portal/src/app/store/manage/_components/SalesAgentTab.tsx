'use client'
// Public sales agent and MCP endpoint (Task 12). English only (owner, 2026-12-05).
//
// The agent answers a buyer from the products you listed, and only from what you recorded: if a
// specification is not listed it says so. Prices come from your catalog, never from the message.
// It sells nothing: a quote is a quote, and a link for a connected site opens the client's own page.
// The counters below are counts only; no buyer text is kept.
import { useRef, useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { AlertTriangle, Check, Copy, Loader2, Send } from 'lucide-react'
import { Button } from '@/components/ui'
import { errorMessage, storeApi, type AgentChatReply, type Store } from '@/lib/storeApi'

interface Turn { role: 'buyer' | 'agent'; text: string; reply?: AgentChatReply }

function newSession(): string {
  return crypto.randomUUID()
}

const money = (amount: number | null, cur: string) => (amount == null ? 'no price listed' : `${amount.toFixed(2)} ${cur}`)

export function SalesAgentTab({ store }: { store: Store }) {
  const feeds = useQuery({ queryKey: ['m2m-ai-feeds', store.id], queryFn: () => storeApi.aiFeeds(store.id) })
  const stats = useQuery({
    queryKey: ['m2m-agent-sales', store.id],
    queryFn: () => storeApi.agentSalesSummary(store.id),
    refetchInterval: 60_000,
  })
  const sites = useQuery({ queryKey: ['m2m-sites', store.id], queryFn: () => storeApi.connectedSites(store.id) })
  const [source, setSource] = useState('')
  const [snippetCopied, setSnippetCopied] = useState(false)
  const session = useRef(newSession())
  const [turns, setTurns] = useState<Turn[]>([])
  const [text, setText] = useState('')
  const [copied, setCopied] = useState(false)

  const send = useMutation({
    mutationFn: (message: string) => storeApi.agentChat(store.slug, { session_id: session.current, message }),
    onSuccess: (reply) => {
      setTurns(t => [...t, { role: 'agent', text: reply.reply_text, reply }])
      stats.refetch()
    },
    onError: (e) => {
      const msg = errorMessage(e)
      setTurns(t => [...t, { role: 'agent', text: /not found/i.test(msg)
        ? 'The agent is off: switch on Public AI Discovery Feeds and make the store visible to buyers.' : msg }])
    },
  })

  const live = feeds.data?.public_live === true
  const base = feeds.data ? feeds.data.urls.llms_txt.replace(/\/llms\.txt$/, '') : ''
  const mcpUrl = base ? `${base}/mcp` : ''
  const s = stats.data
  const active = (sites.data ?? []).filter(x => x.status === 'ACTIVE')
  const chosen = active.find(x => x.id === source) ?? active[0]
  const snippet = base && chosen
    ? `<script src="${base}/widget.js" data-source-id="${chosen.id}" defer></script>` : ''
  const volume = s ? Object.entries(s.attributed_revenue_by_currency ?? {}).map(([c, v]) => `${v} ${c}`).join(' · ') : ''
  const copySnippet = async () => {
    try {
      await navigator.clipboard.writeText(snippet)
      setSnippetCopied(true)
      setTimeout(() => setSnippetCopied(false), 2000)
    } catch {
      toast.error('Could not copy. Select the snippet and copy it by hand.')
    }
  }

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(mcpUrl)
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    } catch {
      toast.error('Could not copy. Select the address and copy it by hand.')
    }
  }
  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    const m = text.trim()
    if (!m || send.isPending) return
    setTurns(t => [...t, { role: 'buyer', text: m }])
    setText('')
    send.mutate(m)
  }
  const reset = () => { session.current = newSession(); setTurns([]) }

  const cards = [
    { label: 'Sessions (24 h)', value: s?.active_sessions_24h },
    { label: 'Searches (24 h)', value: s?.searches_24h },
    { label: 'Handoff Links (24 h)', value: s?.handoffs_generated_24h },
    { label: 'Native Quotes (24 h)', value: s?.native_quotes_24h },
    { label: 'MCP Calls (24 h)', value: s?.mcp_calls_24h },
  ]

  return (
    <div className="space-y-4">
      <p className="max-w-2xl text-sm text-slate-400">
        A sales assistant for your public storefront and for AI agents. It answers only from what you listed, says so when
        a specification is missing, and takes prices from your catalog. It sells nothing and takes no payment: a native
        product gets a quote, and a connected site gets a link to the client&rsquo;s own page.
      </p>

      {feeds.data && !live && (
        <div role="alert" className="flex gap-2 rounded-xl border border-amber-400/40 bg-amber-400/10 p-3 text-sm text-amber-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
          <span>
            The agent and the MCP endpoint answer 404 until &ldquo;Visible to buyers&rdquo; is on and Public AI Discovery
            Feeds are enabled.
          </span>
        </div>
      )}

      <div className="rounded-xl border border-white/10 bg-dark-800 p-4">
        <p className="text-sm font-medium text-white">Public MCP Endpoint</p>
        <p className="text-xs text-slate-400">Streamable HTTP, JSON-RPC 2.0. Tools: search_catalog, compare_products, prepare_checkout_plan.</p>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <p className="min-w-0 flex-1 break-all font-mono text-xs text-slate-300">{mcpUrl || '…'}</p>
          <Button size="sm" variant="outline" onClick={copy} disabled={!mcpUrl}>
            {copied ? <Check /> : <Copy />} Copy URL
          </Button>
        </div>
      </div>

      <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {cards.map(c => (
          <div key={c.label} className="rounded-xl border border-white/10 bg-dark-800 p-4">
            <dt className="text-xs uppercase tracking-wide text-slate-400">{c.label}</dt>
            <dd className="mt-1 text-2xl font-semibold text-white">{c.value ?? '–'}</dd>
          </div>
        ))}
      </dl>
      <p className="text-xs text-slate-400">Counts only. Buyer messages are not stored.</p>

      <section aria-labelledby="widget-title" className="rounded-xl border border-white/10 bg-dark-800 p-4">
        <h3 id="widget-title" className="text-sm font-medium text-white">Embed Widget &amp; Attribution</h3>
        <p className="text-xs text-slate-400">
          Add one line to your own website to show this assistant there, limited to one connected site. It answers from
          that site&rsquo;s products and its &ldquo;Buy&rdquo; button opens your own page in the same tab. Nothing is
          bought in the chat.
        </p>
        {active.length === 0 ? (
          <p className="mt-3 text-sm text-slate-300">Connect and verify a site (Connected Sites tab) and read its feed to get a snippet.</p>
        ) : (
          <div className="mt-3 space-y-2">
            <label htmlFor="widget-source" className="block text-xs text-slate-400">Source</label>
            <select id="widget-source" value={chosen?.id ?? ''} onChange={e => setSource(e.target.value)}
                    className="rounded-lg border border-white/15 bg-dark-900 px-3 py-2 text-sm text-white">
              {active.map(x => <option key={x.id} value={x.id}>{x.domain}</option>)}
            </select>
            <div className="flex flex-wrap items-center gap-2">
              <code className="min-w-0 flex-1 break-all rounded border border-white/10 px-2 py-1 font-mono text-xs text-slate-200">{snippet || '…'}</code>
              <Button size="sm" variant="outline" onClick={copySnippet} disabled={!snippet}>
                {snippetCopied ? <Check /> : <Copy />} Copy snippet
              </Button>
            </div>
            <p className="text-xs text-slate-400">
              The widget loads only on {chosen?.domain} (and www.{chosen?.domain}) and stays silent while the store is hidden,
              feeds are off, or the source is not Active.
            </p>
          </div>
        )}
        <dl className="mt-4 grid gap-3 sm:grid-cols-3">
          {[
            { label: 'Signed Handoffs 24h', value: s?.handoffs_generated_24h },
            { label: 'Confirmed Conversions', value: s?.attributed_orders_24h },
            { label: 'Attributed Volume', value: s ? (volume || '–') : undefined },
          ].map(c => (
            <div key={c.label} className="rounded-xl border border-white/10 p-3">
              <dt className="text-xs uppercase tracking-wide text-slate-400">{c.label}</dt>
              <dd className="mt-1 text-lg font-semibold text-white">{c.value ?? '–'}</dd>
            </div>
          ))}
        </dl>
        <p className="mt-2 text-xs text-slate-400">
          Conversions are reported by your site. The shopper&rsquo;s landing address carries <span className="font-mono">sw_handoff</span>,
          <span className="font-mono"> sw_session</span>, <span className="font-mono">sw_item</span>, <span className="font-mono">sw_qty</span> and
          <span className="font-mono"> sw_src</span>; keep them until the order is placed, then POST JSON to{' '}
          <span className="font-mono">{base ? `${base}/agent/attribution/confirm/` : '…'}</span>:{' '}
          <span className="break-all font-mono">{'{"sw_handoff", "session_id": sw_session, "external_id": sw_item, "source_id": sw_src, "quantity": sw_qty, "order_total", "currency"}'}</span>.
          They are counts and sums only, never buyer details, and they are estimates, not proof of revenue. Last 24 hours.
        </p>
      </section>

      <section aria-labelledby="sandbox-title" className="rounded-xl border border-white/10 bg-dark-800 p-4">
        <div className="flex items-center justify-between gap-3">
          <h3 id="sandbox-title" className="text-sm font-medium text-white">Test Buyer Sandbox</h3>
          <Button size="sm" variant="outline" onClick={reset} disabled={!turns.length || send.isPending}>New session</Button>
        </div>
        <p className="text-xs text-slate-400">
          Talk to your own agent as a buyer would: ask about a product, compare two, or say &ldquo;I want to buy 2&rdquo; to get
          a quote or a link. A session allows 20 messages an hour.
        </p>
        <ul className="mt-3 max-h-96 space-y-2 overflow-y-auto" aria-live="polite">
          {turns.map((t, i) => (
            <li key={i} className={t.role === 'buyer' ? 'ml-8 rounded-lg bg-white/10 p-2 text-sm text-white'
              : 'mr-8 rounded-lg border border-white/10 p-2 text-sm text-slate-200'}>
              <p className="whitespace-pre-line">{t.text}</p>
              {t.reply?.checkout_plan && (
                <div className="mt-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-2 text-xs text-emerald-200">
                  <p>
                    {t.reply.checkout_plan.action_type === 'CLIENT_CART_HANDOFF' ? 'Link to the client’s own site' : 'Quote'}
                    {' · '}Subtotal {money(t.reply.checkout_plan.subtotal_amount, t.reply.checkout_plan.currency)}
                  </p>
                  {t.reply.checkout_plan.handoff_urls.map(h => (
                    <a key={h.product_id} href={h.handoff_url} target="_blank" rel="noopener noreferrer"
                       className="mt-1 block break-all underline">{h.seller_domain} × {h.quantity}</a>
                  ))}
                </div>
              )}
            </li>
          ))}
          {send.isPending && <li className="text-xs text-slate-400" role="status"><Loader2 className="inline h-3 w-3 animate-spin" aria-hidden /> Thinking…</li>}
        </ul>
        <form onSubmit={submit} className="mt-3 flex gap-2">
          <label htmlFor="sandbox-msg" className="sr-only">Message as a buyer</label>
          <input id="sandbox-msg" value={text} maxLength={500} onChange={e => setText(e.target.value)}
                 placeholder="e.g. Compare your two best-selling products"
                 className="min-w-0 flex-1 rounded-lg border border-white/15 bg-dark-900 px-3 py-2 text-sm text-white placeholder:text-slate-500" />
          <Button type="submit" size="sm" disabled={!text.trim() || send.isPending}><Send /> Send</Button>
        </form>
      </section>
    </div>
  )
}
