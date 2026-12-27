'use client'
// Help Assistant, Cargo Documents: what each shipment still needs, worked out in this browser by the
// same checks as the Cargo Documents screen (lib/cargoDocs.ts). Read-only. The shipments hold partners'
// and bank details, so nothing here goes to a model or to the assistant's routes.
import { useEffect, useMemo, useSyncExternalStore } from 'react'
import Link from 'next/link'
import { AlertTriangle, ArrowRight } from 'lucide-react'
import { Button } from '@/components/ui'
import { cargo } from '@/lib/cargoStore'
import { NO_BOOK } from '@/lib/cargoSync'
import { TERMS, adviceOf, shipmentName, termText, type Advice } from '@/lib/cargoDocs'
import { dealSignals } from '@/lib/dealRisk'
import { mine, warnings } from '@/lib/docWarnings'
import { useToday } from '@/lib/useToday'

const SHOWN = 6
const ORDER: Advice['step'][] = ['correct', 'fill', 'agree', 'start', 'done']
const NEXT: Record<Advice['step'], string> = {
  start: 'Nothing is filled in yet. Start with the seller, the buyer and the goods, or copy the goods from your store.',
  correct: 'Correct what contradicts itself first: these details go into several documents.',
  fill: 'Fill in the empty fields. The number shows how many documents wait for each.',
  agree: 'Send each draft to whoever has to check it: your partner, the carrier or the broker. When they agree, tick it under Documents to get the final version.',
  done: 'Every document you make is agreed. Print the final versions, and send the data sheets to those who issue the rest.',
}

function Few({ items, tone = '' }: { items: string[]; tone?: string }) {
  if (!items.length) return null
  return (
    <ul className={`list-disc space-y-1 pl-5 ${tone}`}>
      {items.slice(0, SHOWN).map(t => <li key={t}>{t}</li>)}
      {items.length > SHOWN && <li>and {items.length - SHOWN} more</li>}
    </ul>
  )
}

export function HelpCargoPanel() {
  const { book, status, dirty } = useSyncExternalStore(cargo.subscribe, cargo.get, cargo.empty)
  useEffect(() => { void cargo.open() }, [])
  const today = useToday()
  const rows = useMemo(() => (book?.shipments ?? []).map(s => ({
    id: s.id, deal: s.deal, project: book?.projects.find(p => p.id === s.project)?.name ?? '', advice: adviceOf(s.deal),
    urgent: mine(warnings(s.deal, today), s.deal.role).filter(w => w.urgent).map(w => w.title),
    signals: dealSignals(s.deal).filter(x => x.level === 'high' && (x.hurts === 'both' || x.hurts === s.deal.role)).map(x => x.title),
  })).sort((a, b) => ORDER.indexOf(a.advice.step) - ORDER.indexOf(b.advice.step)), [book, today])

  if (!book) {
    return (
      <div className="space-y-2 text-sm">
        <p className={status === 'loading' || status === 'forbidden' ? 'text-slate-300' : 'text-amber-300'} role="status">{NO_BOOK[status]}</p>
        {(status === 'failed' || status === 'unreadable') && <Button size="sm" variant="outline" onClick={() => void cargo.load()}>Try again</Button>}
      </div>
    )
  }
  return (
    <div className="space-y-3 text-sm text-slate-300">
      <p className="text-xs text-slate-400">
        Shipments belong to your account, not to one store. They are checked in this browser and are not sent to an AI. These are drafts to check, not legal or customs advice.
        {' '}<Link href="/cargo-documents/?view=dictionary" className="underline">Look up a trade term</Link>
      </p>
      {dirty && (status === 'conflict' || status === 'refused' || status === 'offline') && (
        <p className="text-xs text-amber-300" role="alert">Some changes in this tab are not saved yet. Open Cargo Documents to deal with them.</p>
      )}
      {rows.map(({ id, deal, project, advice, signals, urgent }) => {
        const name = shipmentName(deal)
        return (
          <article key={id} className="space-y-2 rounded-lg border border-white/10 bg-dark-900 p-3" aria-label={name}>
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div className="min-w-0">
                <h4 className="break-words font-medium text-slate-100">{name}</h4>
                <p className="text-xs text-slate-400">{project ? `${project}. ` : ''}{advice.ready} of {advice.documents} documents ready.</p>
              </div>
              <Link href={`/cargo-documents/?shipment=${encodeURIComponent(id)}&view=${advice.step === 'agree' || advice.step === 'done' ? 'documents' : 'details'}`}
                    className="inline-flex items-center gap-1 rounded-lg border border-white/15 px-2.5 py-1 text-xs text-slate-200 hover:border-brand-400/50" aria-label={`Open ${name}`}>
                Open <ArrowRight className="h-3.5 w-3.5" aria-hidden />
              </Link>
            </div>
            <p className="flex gap-1.5">{advice.step === 'correct' && <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden />}{NEXT[advice.step]}</p>
            {advice.step === 'correct' && <Few items={advice.errors} tone="text-amber-300" />}
            {advice.step === 'fill' && <Few items={advice.missing.map(([field, n]) => `${field} (${n})`)} />}
            {advice.step === 'agree' && <Few items={advice.agree} />}
            {!!urgent.length && (
              <div className="text-xs text-amber-300">
                <p>Mistakes to avoid now. <Link className="underline" href={`/cargo-documents/?shipment=${encodeURIComponent(id)}&view=warnings`}>Open the warnings</Link></p>
                <Few items={urgent} />
              </div>
            )}
            {!!signals.length && (
              <div className="text-xs text-red-300">
                <p>Signs to check before you pay or ship. <Link className="underline" href={`/cargo-documents/?shipment=${encodeURIComponent(id)}&view=risk`}>Open the fraud check</Link></p>
                <Few items={signals} />
              </div>
            )}
            {advice.step !== 'start' && (
              <details className="text-xs text-slate-400">
                <summary className="cursor-pointer">Delivery terms: {termText(deal)}</summary>
                <p className="mt-1">{TERMS[deal.term].does} {TERMS[deal.term].risk}</p>
                <div className="mt-1"><Few items={advice.notes} /></div>
              </details>
            )}
          </article>
        )
      })}
    </div>
  )
}
