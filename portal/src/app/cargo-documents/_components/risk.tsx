'use client'
// Fraud check: signals for the buyer and the seller, from the shipment and from a pasted message.
// The rules are in lib/dealRisk.ts. The pasted text stays in this tab and is neither saved nor sent.
import { useDeferredValue, useMemo, useState } from 'react'
import { AlertTriangle, Search } from 'lucide-react'
import { Panel } from '@/components/ui/settings'
import type { Deal, Role } from '@/lib/cargoDocs'
import { MAX_PASTE, SCHEMES, dealSignals, marked, readable, textSignals, weight, type Signal } from '@/lib/dealRisk'
import { Box } from './fields'

const whom = (hurts: Role | 'both', role: Role) => (hurts === 'both' ? 'Can cost both sides' : hurts === role ? 'Can cost you' : `Can cost the ${hurts}`)

function Signals({ list, role, none, source = 'The shipment says' }: { list: Signal[]; role: Role; none: string; source?: string }) {
  if (!list.length) return <p className="px-5 py-4 text-sm text-slate-300">{none}</p>
  return (
    <ol>
      {list.map((s, i) => (
        <li key={s.id} className="space-y-1 border-t border-white/[0.06] px-5 py-3 text-sm first:border-t-0">
          <div className="flex flex-wrap items-baseline justify-between gap-x-3">
            <p className="flex min-w-0 gap-2 font-semibold text-slate-100">
              {s.level === 'high' ? <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-red-300" aria-hidden /> : <Search className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" aria-hidden />}
              <span>{i + 1}. {s.title}</span>
            </p>
            <p className="text-xs text-slate-400"><span className={s.level === 'high' ? 'text-red-300' : ''}>{s.level === 'high' ? 'Stop and check' : 'Worth checking'}</span>. {whom(s.hurts, role)}</p>
          </div>
          {s.seen && (
            <dl className="grid gap-x-3 rounded-lg border border-white/10 bg-dark-900 px-3 py-2 sm:grid-cols-[10rem_minmax(0,1fr)]">
              <dt className="text-slate-400">{source}</dt><dd className="break-words font-medium text-red-300">“{s.seen}”</dd>
              {s.against && <><dt className="text-slate-400">{s.against[0]}</dt><dd className="break-words text-slate-100">{s.against[1]}</dd></>}
            </dl>
          )}
          <p className="max-w-3xl text-slate-300"><span className="font-semibold">Why it matters:</span> {s.why}</p>
          <p className="max-w-3xl text-slate-200"><span className="font-semibold">What to do:</span> {s.act}</p>
        </li>
      ))}
    </ol>
  )
}

const HEAD = {
  strong: ['Strong signs of fraud', 'Do not pay, ship or answer until you have checked the points below. Only the other side, reached on a known number, or the bank can settle it.'],
  some: ['Signs to check', 'Each of them can have an ordinary reason. Check them before you pay or ship.'],
} as const

/** The pasted document in a frame, with the suspicious places marked and numbered, and the proof below it. */
function Verdict({ text, list, role, cut }: { text: string; list: Signal[]; role: Role; cut: boolean }) {
  const heavy = weight(list)
  if (heavy === 'none') return <p className="px-5 py-4 text-sm text-slate-300">No known signs in {cut ? 'the part that was checked' : 'this text'}. That does not prove that it is genuine: confirm bank details by phone anyway.</p>
  const strong = heavy === 'strong', [title, advice] = HEAD[heavy]
  return (
    <div className="space-y-4 px-5 py-4">
      <article className={`rounded-xl border-2 ${strong ? 'border-red-500' : 'border-amber-400'}`} aria-label={`Checked document: ${title.toLowerCase()}`}>
        <div className={`flex gap-2 rounded-t-[10px] px-4 py-3 text-sm ${strong ? 'bg-red-500/10' : 'bg-amber-400/10'}`}>
          <AlertTriangle className={`mt-0.5 h-5 w-5 shrink-0 ${strong ? 'text-red-300' : 'text-amber-300'}`} aria-hidden />
          <div><h3 className="font-semibold text-slate-100">{title}</h3><p className="text-slate-300">{advice}</p></div>
        </div>
        <p className="max-h-96 overflow-y-auto whitespace-pre-wrap break-words px-4 py-3 text-sm text-slate-300" tabIndex={0} role="region" aria-label="Text of the document">
          {marked(text, list).map((x, i) => (x.signal < 0 ? x.text : <mark key={i} className="rounded bg-red-500/20 px-0.5 font-semibold text-red-300">{x.text}<sup> {x.signal + 1}</sup></mark>))}
        </p>
      </article>
      <h3 className="text-sm font-semibold text-slate-100">Proof, point by point</h3>
      <div className="-mx-5"><Signals list={list} role={role} source="The document says" none="" /></div>
    </div>
  )
}

export function Risk({ deal }: { deal: Deal }) {
  const [text, setText] = useState('')
  const asked = useDeferredValue(text), cut = text.length > MAX_PASTE
  const own = useMemo(() => dealSignals(deal), [deal]), found = useMemo(() => textSignals(deal, asked), [deal, asked])
  return (
    <div className="space-y-5">
      <Panel title="Check a message or document">
        <Box>
          <label htmlFor="risk-text" className="block text-sm text-slate-300">Paste the text of an email, an invoice or a payment instruction, with the sender’s address. It is compared with this shipment.</label>
          <textarea id="risk-text" className="input w-full" rows={7} aria-describedby={cut ? 'risk-cut' : undefined} value={text} placeholder="From: … We have changed our bank account …" onChange={e => setText(e.target.value)} />
          {cut && <p id="risk-cut" className="text-sm text-amber-200" role="alert">Only the first {MAX_PASTE.toLocaleString('en-US')} characters are checked. The rest was not looked at: paste it separately, above all the part with the bank details.</p>}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <p className="text-xs text-slate-400">The text stays in this tab: it is not saved, not sent and not read by an AI. Phrases are recognised in English only. Account numbers, addresses and amounts are compared in any language.</p>
            {text && <button type="button" className="btn-secondary" onClick={() => setText('')}>Clear</button>}
          </div>
        </Box>
        <div aria-live="polite">{!!asked.trim() && <div className="border-t border-white/[0.06]"><Verdict text={readable(asked)} list={found} role={deal.role} cut={asked.length > MAX_PASTE} /></div>}</div>
      </Panel>
      <Panel title="What this shipment shows">
        <Signals list={own} role={deal.role} none="No signs in what you filled in. The more details the shipment has, the more can be checked." />
      </Panel>
      <Panel title="How fraud in trade usually works">
        <div className="px-5 py-2">
          {(['both', 'buyer', 'seller'] as const).map(h => (
            <details key={h} className="py-2 text-sm" open={h === 'both' || h === deal.role}>
              <summary className="cursor-pointer font-semibold text-slate-100">{h === 'both' ? 'Against both sides' : `Against the ${h}`}</summary>
              <dl className="mt-2 space-y-3">
                {SCHEMES.filter(s => s.hurts === h).map(s => (
                  <div key={s.name}><dt className="text-slate-100">{s.name}</dt><dd className="max-w-3xl text-slate-300">{s.how} <span className="text-slate-200">{s.guard}</span></dd></div>
                ))}
              </dl>
            </details>
          ))}
        </div>
      </Panel>
      <p className="text-xs text-slate-400">These are signals to check, not a finding that anybody is dishonest, and an empty list does not mean that a deal is safe. If you have already paid, call your bank at once and ask for the transfer to be recalled, then report it to the police.</p>
    </div>
  )
}
