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
import { AlertTriangle, Check, Copy, ExternalLink, Loader2 } from 'lucide-react'
import { Button } from '@/components/ui'
import { errorMessage, storeApi, type AiFeedsStatus, type Store } from '@/lib/storeApi'

const ROWS: { key: keyof AiFeedsStatus['urls']; label: string; note: string }[] = [
  { key: 'ucp_profile', label: 'UCP Discovery Profile', note: 'Who the store is and where its catalog is.' },
  { key: 'ucp_catalog', label: 'UCP Product Catalog', note: 'Eligible products with attributes and answers.' },
  { key: 'openai_feed', label: 'OpenAI Product Feed', note: 'Products with a price, for shopping search.' },
  { key: 'llms_txt', label: 'llms.txt Index', note: 'A short Markdown index for AI crawlers.' },
]

export function AiFeedsTab({ store }: { store: Store }) {
  const qc = useQueryClient()
  const key = ['m2m-ai-feeds', store.id]
  const status = useQuery({ queryKey: key, queryFn: () => storeApi.aiFeeds(store.id) })
  const [copied, setCopied] = useState('')
  const toggle = useMutation({
    mutationFn: (on: boolean) => storeApi.setAiFeeds(store.id, on),
    onMutate: () => qc.cancelQueries({ queryKey: key }),
    onSuccess: (s, on) => {
      qc.setQueryData(key, s)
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
        {cards.map(c => (
          <div key={c.label} className="rounded-xl border border-white/10 bg-dark-800 p-4">
            <dt className="text-xs uppercase tracking-wide text-slate-400">{c.label}</dt>
            <dd className="mt-1 text-2xl font-semibold text-white">{c.value}</dd>
            <p className="mt-1 text-xs text-slate-400">{c.hint}</p>
          </div>
        ))}
      </dl>

      <ul className="divide-y divide-white/10 rounded-xl border border-white/10 bg-dark-800">
        {ROWS.map(r => (
          <li key={r.key} className="flex flex-wrap items-center justify-between gap-3 p-3">
            <div className="min-w-0">
              <p className="text-sm font-medium text-white">{r.label}</p>
              <p className="text-xs text-slate-400">{r.note}</p>
              <p className="mt-1 break-all font-mono text-xs text-slate-300">{s.urls[r.key]}</p>
            </div>
            <div className="flex gap-2">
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
      <p className="text-xs text-slate-400">
        Files refresh within 5 minutes of a change.
        {s.last_cache_refresh_at ? ` Last built ${new Date(s.last_cache_refresh_at).toLocaleString()}.` : ''}
      </p>
    </div>
  )
}
