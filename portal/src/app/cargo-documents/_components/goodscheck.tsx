'use client'
// Before money is paid: does the description say enough, does the HS code go with it, is the invoice complete.
// The rules are in lib/hsCheck.ts. Nothing is sent: the request to the broker is copied by hand.
import { useMemo, useState } from 'react'
import { AlertTriangle, CheckCircle2, Copy, HelpCircle } from 'lucide-react'
import { Panel } from '@/components/ui/settings'
import type { Deal, Line } from '@/lib/cargoDocs'
import { HS_CHECKED, HS_EDITION, brokerRequest, precheck, type Verdict } from '@/lib/hsCheck'

const SAYS: Record<Verdict, [string, 'bad' | 'ask' | 'good']> = {
  none: ['No code', 'ask'], broken: ['This code does not exist', 'bad'], unlikely: ['The code may not fit the goods', 'bad'],
  near: ['Ask about this code', 'ask'], unknown: ['We cannot compare this one', 'ask'], fits: ['No contradiction found', 'good'],
}
const ICON = { bad: AlertTriangle, ask: HelpCircle, good: CheckCircle2 }, TINT = { bad: 'text-amber-200', ask: 'text-slate-200', good: 'text-emerald-300' }

export function GoodsCheck({ deal, change, openDetails }: { deal: Deal; change: (f: (d: Deal) => Deal) => void; openDetails: () => void }) {
  const [copied, setCopied] = useState('')
  const found = useMemo(() => precheck(deal), [deal]), letter = useMemo(() => brokerRequest(deal), [deal])
  const set = (id: string, patch: Partial<Line>) => change(d => ({ ...d, lines: d.lines.map(l => (l.id === id ? { ...l, ...patch } : l)) }))
  const bad = found.lines.filter(x => SAYS[x.verdict][1] === 'bad').length, ask = found.lines.filter(x => x.ask.length).length
  const invoice = [...found.wrong, ...found.empty.map(x => `Empty: ${x}`)]
  async function copy() {
    try { await navigator.clipboard.writeText(letter); setCopied('Copied. Paste it into an email and attach the draft invoice.') }
    catch { setCopied('The browser did not allow copying. Select the text and copy it.') }
  }
  return (
    <div className="space-y-5">
      <p className="text-sm text-slate-200" role="status">
        {[bad ? `${bad} ${bad === 1 ? 'code needs' : 'codes need'} a second look` : 'No code contradicts its description', ask ? `${ask} ${ask === 1 ? 'description is' : 'descriptions are'} too short` : 'the descriptions answer the usual questions', invoice.length ? `${invoice.length} open ${invoice.length === 1 ? 'point' : 'points'} in the ${found.paper.toLowerCase()}` : `the ${found.paper.toLowerCase()} is complete`].join('; ')}.
      </p>
      <Panel title="Goods and HS codes">
        <ul>
          {found.lines.map(x => {
            const [title, kind] = SAYS[x.verdict], Icon = ICON[kind]
            return (
              <li key={x.line.id} className={`space-y-3 border-t border-white/[0.06] px-5 py-4 text-sm first:border-t-0 ${kind === 'bad' ? 'shadow-[inset_4px_0_0_#f59e0b]' : ''}`}>
                <div className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_11rem]">
                  <label className="block"><span className="text-xs text-slate-400">Item {x.row}, description</span>
                    <textarea className="input mt-1 w-full" maxLength={2000} rows={2} dir="auto" value={x.line.name} onChange={e => set(x.line.id, { name: e.target.value })} /></label>
                  <label className="block"><span className="text-xs text-slate-400">HS code of item {x.row}</span>
                    <input className="input mt-1 w-full" maxLength={2000} inputMode="numeric" value={x.line.hs} onChange={e => set(x.line.id, { hs: e.target.value })} /></label>
                </div>
                <div className="flex gap-2">
                  <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${TINT[kind]}`} aria-hidden />
                  <div className="max-w-3xl space-y-1"><p className={`font-semibold ${TINT[kind]}`}>{title}</p><p className="text-slate-300">{x.why}</p>
                    {x.short && <p className="text-xs text-slate-400">Six digits are the international part. Ask the broker for the longer code{deal.importCountry.trim() ? ` of ${deal.importCountry.trim()}` : ' of the country of import'}.</p>}</div>
                </div>
                {!!x.ask.length && <div className="text-slate-200"><p>The description does not say yet:</p><ul className="list-disc space-y-0.5 pl-5">{x.ask.map(q => <li key={q}>{q}</li>)}</ul></div>}
              </li>
            )
          })}
        </ul>
      </Panel>
      <Panel title={`The ${found.paper.toLowerCase()}, before you pay on it`}>
        <div className="space-y-3 px-5 py-4 text-sm text-slate-200">
          {invoice.length ? <><ul className="list-disc space-y-1 pl-5">{invoice.map(x => <li key={x}>{x}</li>)}</ul><button type="button" className="btn-secondary" onClick={openDetails}>Open shipment details</button></> : <p>Nothing is empty or contradictory.</p>}
          <p className="text-xs text-slate-400">Compare the invoice you received in “Check a received draft”, and its bank details in “Fraud check”.</p>
        </div>
      </Panel>
      <Panel title="Request to the customs broker">
        <div className="space-y-3 px-5 py-4">
          <textarea className="input w-full text-sm" rows={12} readOnly dir="auto" aria-label="Text of the request" value={letter} />
          <div className="flex flex-wrap items-center gap-3"><button type="button" className="btn-primary" onClick={copy}><Copy className="h-4 w-4" aria-hidden />Copy the request</button><p className="text-sm text-slate-300" role="status">{copied}</p></div>
          <p className="text-xs text-slate-400">It holds no prices, bank details or contact names. When the broker has answered, tick the step in “Warnings”.</p>
        </div>
      </Panel>
      <p className="max-w-3xl text-xs text-slate-400">This check finds codes that do not exist and codes that do not go with the words. It cannot confirm a code: only customs or your broker can, and some countries give a binding ruling in advance. Headings of {HS_EDITION}, checked on {HS_CHECKED}. The usual headings are our own list of everyday goods.</p>
    </div>
  )
}
