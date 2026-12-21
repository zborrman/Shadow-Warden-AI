'use client'
// Public AI discovery feeds (Task 11). English only (owner, 2026-12-05).
//
// The seller switches four public files on or off together: a UCP profile and catalog, an OpenAI-style
// product feed and an llms.txt index. They list only products that are ready (score 70 or more, in
// stock, with a photo and no flagged wording) and items of connected sites that are active and verified.
// A listing in a feed is discovery only: it is not an order, and the platform takes no payment.
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import clsx from 'clsx'
import { AlertTriangle, Check, CheckCircle2, ChevronLeft, ChevronRight, Copy, ExternalLink, Eye, Loader2, RefreshCw, XCircle } from 'lucide-react'
import { Button } from '@/components/ui'
import { Modal } from '@/components/ui/Modal'
import {
  errorMessage, storeApi,
  type AiFeedsStatus, type CheckStatus, type FeedCheck, type FeedKind, type FixTab, type Store,
} from '@/lib/storeApi'

const ROWS: { key: keyof AiFeedsStatus['urls']; kind: FeedKind; label: string; note: string }[] = [
  { key: 'ucp_profile', kind: 'ucp-profile', label: 'UCP Discovery Profile', note: 'Who the store is and where its catalog is.' },
  { key: 'ucp_catalog', kind: 'ucp-catalog', label: 'UCP Product Catalog', note: 'Eligible products with attributes and answers.' },
  { key: 'openai_feed', kind: 'openai-products', label: 'OpenAI Product Feed', note: 'Products with a price, for shopping search.' },
  { key: 'llms_txt', kind: 'llms-txt', label: 'llms.txt Index', note: 'A short Markdown index for AI crawlers.' },
]

const BOT_LABEL: Record<string, string> = {
  OAI_SEARCHBOT: 'OpenAI SearchBot', GPTBOT: 'GPTBot', GOOGLE_EXTENDED: 'Google-Extended', CLAUDEBOT: 'ClaudeBot',
  PERPLEXITYBOT: 'PerplexityBot', OTHER_AGENT: 'Other bots and scripts', BROWSER_OR_UNKNOWN: 'Browsers and unknown',
}

const STATUS: Record<CheckStatus, { word: string; icon: React.ElementType; tone: string }> = {
  pass: { word: 'Pass', icon: CheckCircle2, tone: 'text-emerald-300' },
  warn: { word: 'Warn', icon: AlertTriangle, tone: 'text-amber-300' },
  fail: { word: 'Fail', icon: XCircle, tone: 'text-red-300' },
}

const kb = (n: number) => (n < 1024 ? `${n} B` : `${(n / 1024).toFixed(1)} KB`)
const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : 'never')

function Checks({ title, checks, summary, onFix }: {
  title: string; checks: FeedCheck[]; summary: Record<CheckStatus, number>; onFix: (tab: FixTab) => void
}) {
  return (
    <section aria-label={title} className="rounded-xl border border-white/10 bg-dark-800 p-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h4 className="text-sm font-semibold text-white">{title}</h4>
        <p className="text-xs text-slate-400">{summary.pass} pass · {summary.warn} warn · {summary.fail} fail</p>
      </div>
      <ul className="mt-3 space-y-2">
        {checks.map(c => {
          const st = STATUS[c.status]
          return (
            <li key={c.id} className="flex gap-2 text-sm">
              <st.icon className={clsx('mt-0.5 h-4 w-4 shrink-0', st.tone)} aria-hidden />
              <div className="min-w-0 flex-1">
                <p className="text-slate-100"><span className="sr-only">{st.word}: </span>{c.label}</p>
                <p className="text-xs text-slate-400">{c.detail}</p>
                {c.examples && c.examples.length > 0 && (
                  <p className="break-all font-mono text-xs text-slate-500">e.g. {c.examples.join(', ')}</p>
                )}
              </div>
              {c.fix && c.status !== 'pass' && (
                <button type="button" onClick={() => onFix(c.fix!.tab)}
                        className="shrink-0 self-start rounded-md border border-white/15 px-2 py-1 text-xs text-slate-200 hover:bg-white/5">
                  Open {c.fix.label} →
                </button>
              )}
            </li>
          )
        })}
      </ul>
    </section>
  )
}

export function AiFeedsTab({ store, onOpen }: { store: Store; onOpen?: (tab: 'products' | 'settings' | 'categories' | 'documents', productId?: string) => void }) {
  const qc = useQueryClient()
  const key = ['m2m-ai-feeds', store.id]
  const status = useQuery({ queryKey: key, queryFn: () => storeApi.aiFeeds(store.id) })
  const [copied, setCopied] = useState('')
  const [showExcluded, setShowExcluded] = useState(false)
  const [page, setPage] = useState(1)
  const [window7, setWindow7] = useState(false)
  const [preview, setPreview] = useState<FeedKind | null>(null)
  const diagKey = ['m2m-ai-feed-diag', store.id, page]
  const diag = useQuery({ queryKey: diagKey, queryFn: () => storeApi.aiFeedDiagnostics(store.id, page), placeholderData: prev => prev })
  const previewQ = useQuery({
    queryKey: ['m2m-ai-feed-preview', store.id, preview], enabled: preview !== null,
    queryFn: () => storeApi.aiFeedPreview(store.id, preview!),
  })
  const refresh = useMutation({
    mutationFn: () => storeApi.refreshAiFeeds(store.id),
    onSuccess: r => {
      qc.invalidateQueries({ queryKey: key })
      qc.invalidateQueries({ queryKey: ['m2m-ai-feed-diag', store.id] })
      qc.invalidateQueries({ queryKey: ['m2m-ai-feed-preview', store.id] })
      toast.success(r.rebuilt ? 'Feeds rebuilt.' : 'Feeds are off, so there is nothing to rebuild. The report was refreshed.')
    },
    onError: e => toast.error(errorMessage(e)),
  })
  const toggle = useMutation({
    mutationFn: (on: boolean) => storeApi.setAiFeeds(store.id, on),
    onMutate: () => qc.cancelQueries({ queryKey: key }),
    onSuccess: (s, on) => {
      qc.setQueryData(key, s)
      qc.invalidateQueries({ queryKey: ['m2m-ai-feed-diag', store.id] })
      toast.success(on ? 'Public AI feeds are on.' : 'Public AI feeds are off.')
    },
    onError: e => toast.error(errorMessage(e)),
  })

  const s = status.data
  const copy = async (id: string, url: string) => {
    try {
      await navigator.clipboard.writeText(url)
      setCopied(id)
      setTimeout(() => setCopied(''), 2000)
    } catch {
      toast.error('Could not copy. Select the address and copy it by hand.')
    }
  }

  if (status.isLoading) return <p className="text-sm text-slate-400" role="status">Loading…</p>
  if (!s) return <p className="text-sm text-red-300" role="alert">{errorMessage(status.error)}</p>

  const cards = [
    { label: 'Eligible Native SKUs', value: s.counts.eligible_native, hint: 'Ready, in stock, with a photo' },
    { label: 'Eligible Connected SKUs', value: s.counts.eligible_external, hint: 'From active, verified sites' },
    { label: 'Excluded (Score < 70 / OOS)', value: s.counts.excluded_not_ready, hint: 'Not ready or out of stock' },
    { label: 'Quarantined / Paused SKUs', value: s.counts.excluded_quarantined_or_paused, hint: 'Held back until a clean read' },
  ]

  return (
    <div className="space-y-4">
      <p className="max-w-2xl text-sm text-slate-400">
        Publish a machine-readable view of your ready products so AI assistants and shopping crawlers can find them.
        Nothing is sold through these files: each listing points to a product page, and the score is your own checklist,
        not a promise that any assistant will show or recommend a product.
      </p>

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/10 bg-dark-800 p-4">
        <div>
          <p className="text-sm font-medium text-white" id="ai-feeds-label">Enable Public AI Discovery Feeds</p>
          <p className="text-xs text-slate-400">
            {s.ai_feeds_enabled ? (s.public_live ? 'Live: the four files below answer anyone who asks.' : 'Switched on, but not live yet.') : 'Off: the four files answer 404.'}
          </p>
        </div>
        <button type="button" role="switch" aria-checked={s.ai_feeds_enabled} aria-labelledby="ai-feeds-label"
                disabled={toggle.isPending} onClick={() => toggle.mutate(!s.ai_feeds_enabled)}
                className={clsx('relative h-6 w-11 rounded-full border transition-colors disabled:opacity-60',
                  s.ai_feeds_enabled ? 'border-emerald-500/60 bg-emerald-500/30' : 'border-white/20 bg-white/10')}>
          <span className={clsx('absolute top-0.5 h-4 w-4 rounded-full bg-white transition-all',
            s.ai_feeds_enabled ? 'left-6' : 'left-1')} />
          {toggle.isPending && <Loader2 className="absolute -right-6 top-1 h-4 w-4 animate-spin text-slate-400" aria-hidden />}
        </button>
      </div>

      {!s.store_visible_to_buyers && (
        <div role="alert" className="flex gap-2 rounded-xl border border-amber-400/40 bg-amber-400/10 p-3 text-sm text-amber-200">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
          <span>
            &ldquo;Visible to buyers&rdquo; is off in Settings, so every feed answers 404 while the storefront is hidden,
            even with the switch on.
          </span>
        </div>
      )}

      <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {cards.map((c, i) => (
          <div key={c.label} className="rounded-xl border border-white/10 bg-dark-800 p-4">
            <dt className="text-xs uppercase tracking-wide text-slate-400">{c.label}</dt>
            <dd className="mt-1 text-2xl font-semibold text-white">{c.value}</dd>
            <p className="mt-1 text-xs text-slate-400">{c.hint}</p>
            {i === 2 && (
              <button type="button" aria-expanded={showExcluded} aria-controls="excluded-skus"
                      onClick={() => setShowExcluded(v => !v)}
                      className="mt-2 text-xs text-sky-300 underline underline-offset-2">
                {showExcluded ? 'Hide the list' : 'Show which products and why'}
              </button>
            )}
          </div>
        ))}
      </dl>

      {showExcluded && (
        <section id="excluded-skus" aria-label="Excluded products" className="rounded-xl border border-white/10 bg-dark-800 p-4">
          {diag.data && diag.isError && (
            <p className="mb-2 text-sm text-red-300" role="alert">Could not load that page. <button type="button" className="underline" onClick={() => diag.refetch()}>Retry</button></p>
          )}
          {!diag.data ? (diag.isError
            ? <p className="text-sm text-red-300" role="alert">Could not load the excluded products. <button type="button" className="underline" onClick={() => diag.refetch()}>Retry</button></p>
            : <p className="text-sm text-slate-400" role="status">Loading…</p>) : diag.data.excluded.total === 0 ? (
            <p className="text-sm text-slate-300">Every live native product is in the feeds. Connected-site items are counted above but not listed here.</p>
          ) : (
            <>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <caption className="sr-only">Live products that are not in the public feeds, with the reasons</caption>
                  <thead className="text-xs uppercase tracking-wide text-slate-400">
                    <tr><th scope="col" className="py-2 pr-3">Product</th><th scope="col" className="py-2 pr-3">AI Score</th>
                      <th scope="col" className="py-2 pr-3">Stock</th><th scope="col" className="py-2 pr-3">Why it is left out</th>
                      <th scope="col" className="py-2"><span className="sr-only">Action</span></th></tr>
                  </thead>
                  <tbody className="divide-y divide-white/10 align-top">
                    {diag.data.excluded.items.map(r => (
                      <tr key={r.product_id}>
                        <td className="py-2 pr-3 text-slate-100">{r.title}</td>
                        <td className="py-2 pr-3 font-mono text-slate-300">{r.ai_score === null ? '—' : `${r.ai_score}/100`}</td>
                        <td className="py-2 pr-3 font-mono text-slate-300">{r.stock_qty}</td>
                        <td className="py-2 pr-3">
                          <ul className="space-y-0.5 text-xs text-slate-300">{r.missing_reasons.map(m => <li key={m}>{m}</li>)}</ul>
                        </td>
                        <td className="py-2 text-right">
                          <button type="button" onClick={() => onOpen?.('products', r.product_id)}
                                  className="whitespace-nowrap rounded-md border border-white/15 px-2 py-1 text-xs text-slate-100 hover:bg-white/5">
                            Fix Profile →
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <div className="mt-3 flex items-center justify-between text-xs text-slate-400">
                <span>{diag.data.excluded.total} product{diag.data.excluded.total === 1 ? '' : 's'} · page {diag.data.excluded.page} of {diag.data.excluded.pages}</span>
                <span className="flex gap-1">
                  <Button size="sm" variant="outline" disabled={page <= 1} onClick={() => setPage(p => p - 1)}><ChevronLeft /> Prev</Button>
                  <Button size="sm" variant="outline" disabled={page >= diag.data.excluded.pages} onClick={() => setPage(p => p + 1)}>Next <ChevronRight /></Button>
                </span>
              </div>
            </>
          )}
        </section>
      )}

      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-white/10 bg-dark-800 p-3">
        <p className="text-sm text-slate-300">
          <span className="text-slate-400">Last refreshed: </span>{when(diag.data?.last_refreshed_at ?? s.last_cache_refresh_at)}
        </p>
        <Button size="sm" variant="outline" disabled={refresh.isPending} onClick={() => refresh.mutate()}>
          {refresh.isPending ? <Loader2 className="animate-spin" /> : <RefreshCw />} Refresh feeds now
        </Button>
      </div>

      <ul className="divide-y divide-white/10 rounded-xl border border-white/10 bg-dark-800">
        {ROWS.map(r => (
          <li key={r.key} className="flex flex-wrap items-center justify-between gap-3 p-3">
            <div className="min-w-0">
              <p className="text-sm font-medium text-white">{r.label}</p>
              <p className="text-xs text-slate-400">{r.note}</p>
              <p className="mt-1 break-all font-mono text-xs text-slate-300">{s.urls[r.key]}</p>
              {diag.data && (() => {
                const f = diag.data.feeds.find(x => x.kind === r.kind)
                return f ? <p className="mt-0.5 text-xs text-slate-400">{kb(f.bytes)} · {f.items} {r.kind === 'ucp-profile' ? 'profile' : r.kind === 'llms-txt' ? 'listed' : 'item'}{f.items === 1 ? '' : 's'}</p> : null
              })()}
            </div>
            <div className="flex gap-2">
              <Button size="sm" variant="outline" onClick={() => setPreview(r.kind)}><Eye /> Preview</Button>
              <Button size="sm" variant="outline" onClick={() => copy(r.key, s.urls[r.key])}>
                {copied === r.key ? <Check /> : <Copy />} Copy URL
              </Button>
              <a href={s.urls[r.key]} target="_blank" rel="noopener noreferrer"
                 className="inline-flex items-center gap-1 rounded-lg border border-white/15 px-3 py-1.5 text-xs text-slate-200 hover:bg-white/5">
                <ExternalLink className="h-3.5 w-3.5" aria-hidden /> Open
              </a>
            </div>
          </li>
        ))}
      </ul>
      <p className="text-xs text-slate-400">Files refresh within 5 minutes of a change, or at once with Refresh feeds now.</p>

      {diag.data && (
        <>
          <h3 className="pt-2 text-sm font-semibold text-slate-100">Protocol Readiness Checks</h3>
          <div className="grid gap-3 lg:grid-cols-2">
            <Checks title="OpenAI ACP" checks={diag.data.checks.openai_acp} summary={diag.data.checks.summary.openai_acp}
                    onFix={tab => onOpen?.(tab)} />
            <Checks title="Google UCP" checks={diag.data.checks.google_ucp} summary={diag.data.checks.summary.google_ucp}
                    onFix={tab => onOpen?.(tab)} />
          </div>
          <p className="text-xs text-slate-400">{diag.data.note}</p>

          <section aria-label="AI crawler telemetry" className="rounded-xl border border-white/10 bg-dark-800 p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h4 className="text-sm font-semibold text-white">AI Crawler Telemetry ({window7 ? '7d' : '24h'})</h4>
              <div role="group" aria-label="Time window" className="flex gap-1">
                <Button size="sm" variant={window7 ? 'outline' : 'secondary'} aria-pressed={!window7} onClick={() => setWindow7(false)}>24h</Button>
                <Button size="sm" variant={window7 ? 'secondary' : 'outline'} aria-pressed={window7} onClick={() => setWindow7(true)}>7d</Button>
              </div>
            </div>
            {(window7 ? diag.data.crawlers['7d'] : diag.data.crawlers['24h']).length === 0 ? (
              <p className="mt-3 text-sm text-slate-400">
                No requests counted in this window{diag.data.crawlers.counting_since ? '' : ' (counting starts with the first request)'}.
              </p>
            ) : (
              <div className="mt-3 overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <caption className="sr-only">Requests for the four public files by crawler family</caption>
                  <thead className="text-xs uppercase tracking-wide text-slate-400">
                    <tr><th scope="col" className="py-2 pr-3">Crawler</th><th scope="col" className="py-2 pr-3">Requests</th>
                      <th scope="col" className="py-2 pr-3">2xx</th><th scope="col" className="py-2 pr-3">4xx</th>
                      <th scope="col" className="py-2">Last seen</th></tr>
                  </thead>
                  <tbody className="divide-y divide-white/10">
                    {(window7 ? diag.data.crawlers['7d'] : diag.data.crawlers['24h']).map(r => (
                      <tr key={r.bot_family}>
                        <td className="py-2 pr-3 text-slate-100">{BOT_LABEL[r.bot_family] ?? r.bot_family}</td>
                        <td className="py-2 pr-3 font-mono text-slate-300">{r.requests}</td>
                        <td className="py-2 pr-3 font-mono text-slate-300">{r.status_2xx}</td>
                        <td className="py-2 pr-3 font-mono text-slate-300">{r.status_4xx}</td>
                        <td className="py-2 text-xs text-slate-400">{when(r.last_seen_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <p className="mt-2 text-xs text-slate-400">{diag.data.crawlers.note}</p>
          </section>
        </>
      )}

      {preview && (
        <Modal title={`Preview: ${ROWS.find(r => r.kind === preview)?.label ?? preview}`} onClose={() => setPreview(null)}>
          {previewQ.isLoading ? <p className="text-sm text-slate-400" role="status">Loading…</p>
            : previewQ.data ? (
              <>
                <p className="text-xs text-slate-400">
                  What the public address would serve now ({kb(previewQ.data.bytes)}{previewQ.data.truncated ? ', first part shown' : ''}).
                  {!s.public_live ? ' The feeds are off, so the public address still answers 404.' : ''}
                </p>
                <pre tabIndex={0} aria-label="Feed contents" className="max-h-[50vh] overflow-auto rounded-lg border border-white/10 p-3 text-xs">{previewQ.data.body}</pre>
              </>
            ) : <p className="text-sm text-red-300" role="alert">{errorMessage(previewQ.error)}</p>}
        </Modal>
      )}
    </div>
  )
}
