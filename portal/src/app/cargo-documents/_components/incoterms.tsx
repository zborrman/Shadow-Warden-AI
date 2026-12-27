'use client'
// Incoterms 2020: what the chosen rule means for this shipment, and all eleven side by side.
import { CHECKED, TERMS, termText, unfit, type Deal, type Term } from '@/lib/cargoDocs'

const cap = (v: string) => v[0].toUpperCase() + v.slice(1)
const insurer = (t: Term) => (t.insures ? `Seller, clauses (${t.insures})` : 'No duty, agree it')
const unloader = (t: Term) => (t.unloads === 'carriage' ? 'See the carriage contract' : cap(t.unloads))

export function Incoterms({ deal, choose }: { deal: Deal; choose: (term: string) => void }) {
  const t = TERMS[deal.term], against = unfit(deal.term, deal)
  const facts: [string, string][] = [
    ['The seller', t.does], ['Risk', `Passes to the buyer ${t.risk}.`],
    ['Main carriage', cap(t.carriage)], ['Insurance', insurer(t)], ['Export clearance', cap(t.exports)], ['Import clearance and duty', cap(t.imports)], ['Unloading at destination', unloader(t)],
  ]
  return (
    <section aria-label="Your delivery terms" className="space-y-3 border-t border-white/[0.06] pt-4">
      <p className="text-xs text-slate-400">Your documents will say</p>
      <p className="break-words text-base font-medium text-slate-100" role="status">{termText(deal)}</p>
      {against && <p className="text-sm text-amber-200">{against}. FCA, CPT or CIP usually fits better.</p>}
      {!against && t.seaOnly && <p className="text-sm text-slate-300">Sending a container? It is handed over at a terminal before it is on the ship, so FCA, CPT or CIP usually fits better.</p>}
      <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
        {facts.map(([k, v]) => <div key={k} className="min-w-0"><dt className="text-xs text-slate-400">{k}</dt><dd className="text-slate-200">{v}</dd></div>)}
      </dl>
      <details>
        <summary className="cursor-pointer py-2 text-sm font-medium text-slate-100">Compare all 11 rules</summary>
        <div className="mt-2 space-y-3">
          <ul className="list-disc space-y-1 pl-5 text-sm text-slate-300">
            <li>Buying, and the seller should arrange the transport: ask for DAP, or CIF for cargo by sea that is not in a container.</li>
            <li>Buying, and you want your own forwarder and control of the freight: ask for FCA, or FOB for cargo by sea that is not in a container.</li>
            <li>Under CPT, CIP, CFR and CIF the seller pays to the destination, but the buyer carries the risk from the start of the journey.</li>
          </ul>
          <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="All Incoterms 2020 rules">
            <table className="w-full min-w-[60rem] text-sm">
              <thead className="text-left text-xs text-slate-400"><tr>{['Rule', 'Main carriage', 'Insurance', 'Export', 'Import and duty', 'Unloading', 'Risk passes to the buyer', 'For this shipment'].map(h => <th key={h} scope="col" className="py-1 pr-3 font-medium">{h}</th>)}</tr></thead>
              <tbody className="text-slate-200">{Object.entries(TERMS).map(([k, v]) => {
                const no = unfit(k, deal)
                return (
                  <tr key={k} className="border-t border-white/[0.06] align-top">
                    <th scope="row" className="py-2 pr-3 text-left font-medium">{k}<span className="block text-xs font-normal text-slate-400">{v.name}</span></th>
                    <td className="py-2 pr-3">{cap(v.carriage)}</td><td className="py-2 pr-3">{insurer(v)}</td><td className="py-2 pr-3">{cap(v.exports)}</td><td className="py-2 pr-3">{cap(v.imports)}</td>
                    <td className="py-2 pr-3">{unloader(v)}</td><td className="py-2 pr-3">{cap(v.risk)}</td>
                    <td className="py-2 pr-3">{k === deal.term ? <span className="font-medium">Chosen</span> : no ? <span className="text-amber-200">{no}</span>
                      : <button type="button" className="btn-secondary" aria-label={`Use ${k}`} onClick={() => choose(k)}>Use</button>}</td>
                  </tr>)
              })}</tbody>
            </table>
          </div>
        </div>
      </details>
      <p className="text-xs text-slate-400">Incoterms do not decide who owns the goods or when they are paid for: the contract does. This is our short summary, checked on {CHECKED}. The rules themselves are published by the ICC.</p>
    </section>
  )
}
