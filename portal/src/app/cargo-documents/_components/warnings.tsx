'use client'
// Warnings against common mistakes in trade documents, and the checklist that answers some of them.
// The rules are in lib/docWarnings.ts. Ticks are saved with the shipment.
import { useState } from 'react'
import { AlertTriangle, ArrowRight, Check, Info } from 'lucide-react'
import { Panel } from '@/components/ui/settings'
import type { Deal, Role } from '@/lib/cargoDocs'
import { STAGES, checklist, mine, tick, type Place, type Warning } from '@/lib/docWarnings'
import { Tick } from './fields'

const WHERE: Record<Exclude<Place, 'warnings'>, string> = { details: 'Open shipment details', documents: 'Open documents', check: 'Open the received draft', code: 'Open the check of goods and HS code' }

export function Warnings({ deal, list, change, go }: { deal: Deal; list: Warning[]; change: (f: (d: Deal) => Deal) => void; go: (to: Place) => void }) {
  const [side, setSide] = useState<Role>(deal.role)
  const shown = mine(list, side), urgent = shown.filter(w => w.urgent).length
  const steps = checklist(deal).filter(s => s.who === 'both' || s.who === side), left = steps.filter(s => s.state !== 'yes').length
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex gap-1" role="group" aria-label="Whose warnings to show">
          {(['seller', 'buyer'] as const).map(r => (
            <button key={r} type="button" aria-pressed={side === r} className={side === r ? 'btn-primary' : 'btn-secondary'} onClick={() => setSide(r)}>
              For the {r}{r === deal.role ? ' (you)' : ''}: {mine(list, r).length}
            </button>
          ))}
        </div>
        <p className="text-sm text-slate-300" role="status">{!shown.length ? 'Nothing to warn about in what you filled in.' : urgent ? `${urgent} to deal with now, ${shown.length - urgent} to keep in mind.` : `${shown.length} to keep in mind.`}</p>
      </div>
      <Panel title={`Checklist: ${left ? `${left} of ${steps.length} open` : 'all done'}`}>
        <ul className="px-5 py-3">
          {steps.map(s => (
            <li key={s.id} className="py-1">
              <Tick label={s.text} checked={s.state === 'yes'} onChange={on => change(d => tick(d, s.id, on))} />
              <p className="pl-6 text-xs text-slate-400">{s.help}</p>
              {s.state === 'changed' && <p className="pl-6 text-xs text-amber-200">You had ticked this, but the shipment has changed since. Check it again.</p>}
            </li>
          ))}
        </ul>
      </Panel>
      {STAGES.map(([stage, title]) => {
        const here = shown.filter(w => w.stage === stage)
        if (!here.length) return null
        return (
          <Panel key={stage} title={title}>
            <ul>
              {here.map(w => (
                <li key={w.id} className={`space-y-1 border-t border-white/[0.06] px-5 py-3 text-sm first:border-t-0 ${w.urgent ? 'shadow-[inset_4px_0_0_#f59e0b]' : ''}`}>
                  <p className="flex gap-2 font-semibold text-slate-100">
                    {w.urgent ? <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden /> : <Info className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" aria-hidden />}
                    <span>{w.urgent && <span className="sr-only">Now: </span>}{w.title}</span>
                  </p>
                  <p className="max-w-3xl text-slate-300">{w.why}</p>
                  <p className="max-w-3xl text-slate-200"><span className="font-semibold">How to avoid it:</span> {w.fix}</p>
                  {w.go !== 'warnings' && <button type="button" className="inline-flex items-center gap-1 text-xs text-slate-200 underline" onClick={() => go(w.go)}>{WHERE[w.go]}<ArrowRight className="h-3.5 w-3.5" aria-hidden /></button>}
                </li>
              ))}
            </ul>
          </Panel>
        )
      })}
      <p className="flex gap-2 text-xs text-slate-400"><Check className="h-4 w-4 shrink-0" aria-hidden />These rules know the usual mistakes, not the law of each country. No warnings does not mean that customs or a bank will accept the documents.</p>
    </div>
  )
}
