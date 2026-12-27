'use client'
// Help Assistant step 2a (PR-HA2a): read-only guidance for Payments, Shipping & 3PL, Connected sites
// and AI Feeds. English only. Nothing here changes an order, a refund, a shipment, a quarantine or a
// feed: each item explains what the screen shows and links to the screen that handles it. Cargo
// Documents is the one view that asks no assistant route: HelpCargoPanel works it out in the browser.
import { useState } from 'react'
import Link from 'next/link'
import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, ArrowRight, Loader2, ShieldAlert } from 'lucide-react'
import { Button } from '@/components/ui'
import { errorMessage, storeApi, type HelpContextRubric, type Store } from '@/lib/storeApi'
import { HelpCargoPanel } from './HelpCargoPanel'
import type { TabId } from './StoreEditor'

const BOX = 'rounded-xl border border-white/10 bg-dark-800 p-4'
const FIELD = 'w-full rounded-lg border border-white/15 bg-dark-900 px-3 py-2 text-sm text-white placeholder:text-slate-500'
export type HelpView = HelpContextRubric | 'cargo'
const VIEWS: { id: HelpView; label: string; tab?: TabId }[] = [
  { id: 'payments_checkout', label: 'Payments & Checkout', tab: 'payments' },
  { id: 'shipping_3pl', label: 'Shipping & 3PL', tab: 'shipping' },
  { id: 'connected_sites', label: 'Connected sites', tab: 'sites' },
  { id: 'ai_feeds', label: 'AI Feeds', tab: 'feeds' },
  { id: 'cargo', label: 'Cargo Documents' },
]

type Row = Record<string, unknown>
const list = (v: unknown): Row[] => (Array.isArray(v) ? (v as Row[]) : [])
const text = (v: unknown): string => (typeof v === 'string' ? v : v === null || v === undefined ? '' : String(v))

export function HelpGuidancePanel({ store, onOpenTab, initialView = 'payments_checkout' }: { store: Store; onOpenTab: (tab: TabId) => void; initialView?: HelpView }) {
  const [view, setView] = useState<HelpView>(initialView)
  const [url, setUrl] = useState('')
  const [asked, setAsked] = useState('')
  const q = useQuery({
    queryKey: ['help-context', store.id, view, view === 'connected_sites' ? asked : ''],
    queryFn: () => storeApi.helpContext(store.id, view as HelpContextRubric, view === 'connected_sites' ? asked : ''),
    enabled: view !== 'cargo',
  })
  const d = q.data as Row | undefined
  const { tab, label } = VIEWS.find(v => v.id === view)!

  return (
    <section aria-labelledby="guidance" className={BOX}>
      <h3 id="guidance" className="scroll-mt-32 text-sm font-medium text-white">Explain a screen</h3>
      <p className="mt-1 text-xs text-slate-400">Read-only. The Assistant explains these screens; you act on them there.</p>
      <div className="mt-3 flex flex-wrap gap-2" role="tablist" aria-label="Screen to explain">
        {VIEWS.map(v => (
          <button key={v.id} role="tab" aria-selected={view === v.id} onClick={() => setView(v.id)}
                  className={`rounded-lg border px-2.5 py-1 text-xs ${view === v.id
                    ? 'border-brand-400/50 bg-brand-400/10 text-white' : 'border-white/10 text-slate-400 hover:text-slate-200'}`}>
            {v.label}
          </button>
        ))}
      </div>
      {view === 'connected_sites' && (
        <form className="mt-3 flex flex-wrap items-end gap-2" onSubmit={e => { e.preventDefault(); setAsked(url.trim()) }}>
          <label className="min-w-[16rem] flex-1 text-xs text-slate-400">Paste a shop or feed address
            <input className={`${FIELD} mt-1`} value={url} maxLength={500} placeholder="https://shop.example.com/products.json"
                   onChange={e => setUrl(e.target.value)} />
          </label>
          <Button size="sm" variant="outline" type="submit">Read address</Button>
        </form>
      )}
      <div className="mt-3 space-y-2 text-sm text-slate-300">
        {view === 'cargo' ? <HelpCargoPanel /> : q.isPending ? (
          <p className="flex items-center gap-2 text-xs text-slate-400"><Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> Reading…</p>
        ) : q.isError ? (
          <p className="text-xs text-red-300">{errorMessage(q.error)}</p>
        ) : d && view === 'payments_checkout' ? (
          <>
            {d.payplus_gate_active ? (
              <p className="flex gap-2 rounded-lg border border-amber-400/30 bg-amber-400/10 p-2 text-xs text-amber-200" role="note">
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />{text(d.payplus_gate)}
              </p>
            ) : (
              <p className="text-xs text-slate-500">{text(d.payplus_gate)}</p>
            )}
            {list(d.markers).length === 0 ? <p className="text-xs text-slate-400">No order carries a refund or dispute note.</p>
              : list(d.markers).map(m => (
                <p key={text(m.note)}><strong className="text-slate-100">{text(m.label)} ({text(m.count)})</strong>: {text(m.explanation)}</p>
              ))}
            <details className="text-xs text-slate-400">
              <summary className="cursor-pointer">What counts as an unread payment event</summary>
              <ul className="mt-1 list-disc pl-5">{list(d.unread_explained).map(u => <li key={text(u)}>{text(u)}</li>)}</ul>
            </details>
          </>
        ) : d && view === 'shipping_3pl' ? (
          <>
            {list(d.reviews).length === 0 ? <p className="text-xs text-slate-400">No shipment is waiting for you.</p>
              : list(d.reviews).map(r => <p key={text(r.code)} className="flex gap-1"><AlertTriangle className="mt-1 h-3 w-3 shrink-0 text-amber-300" aria-hidden />{text(r.message)}</p>)}
            {list((d.simulation as Row | undefined)?.findings).map(f => <p key={text(f.message)} className="text-xs text-amber-300">{text(f.message)}</p>)}
            <p className="text-xs text-slate-500">{text(d.note)}</p>
          </>
        ) : d && view === 'connected_sites' ? (
          <>
            {d.normalized ? (
              (d.normalized as Row).input_ok ? (
                <p className="text-xs">Client domain: <span className="font-mono text-slate-100">{text((d.normalized as Row).domain)}</span>
                  {(d.normalized as Row).suggested_connector ? <> · feed format: <span className="font-mono">{text((d.normalized as Row).suggested_connector)}</span></> : null}</p>
              ) : <p className="text-xs text-red-300">{text((d.normalized as Row).error)}</p>
            ) : null}
            {list(d.sites).length === 0 ? <p className="text-xs text-slate-400">No connected site yet.</p> : list(d.sites).map(s => (
              <div key={text(s.site_id)} className="rounded-lg border border-white/10 bg-dark-900 p-2 text-xs">
                <p><span className="font-mono text-slate-100">{text(s.domain)}</span> · {text(s.status).toLowerCase()}</p>
                {list(s.fixes).map(f => <p key={`${text(f.field)}-${text(f.reason)}`} className="text-slate-400">{text(f.fix)} ({text(f.count)})</p>)}
                {text(s.next_step) && <p className="text-amber-300">{text(s.next_step)}</p>}
              </div>
            ))}
          </>
        ) : d && view === 'ai_feeds' ? (
          <>
            <p className="text-xs text-slate-400">{text(d.excluded_total)} product(s) not in the feeds.</p>
            {list(d.excluded_groups).map(g => <p key={text(g.reason)} className="text-xs">{text(g.reason)} ({text(g.count)})</p>)}
            {list(d.blockers).map(b => <p key={`${text(b.protocol)}-${text(b.id)}`} className="text-xs text-amber-300">{text(b.label)}: {text(b.detail)}</p>)}
            <p className="text-xs text-slate-500">{text(d.note)}</p>
          </>
        ) : null}
      </div>
      {tab ? (
        <Button className="mt-3" size="sm" variant="outline" onClick={() => onOpenTab(tab)}>
          Open {label} <ArrowRight className="ml-1 h-3.5 w-3.5" aria-hidden />
        </Button>
      ) : (
        <Link href="/cargo-documents/" className="mt-3 inline-flex items-center gap-1 rounded-lg border border-white/15 px-3 py-1.5 text-xs text-slate-200 hover:border-brand-400/50">
          Open {label} <ArrowRight className="h-3.5 w-3.5" aria-hidden />
        </Link>
      )}
    </section>
  )
}
