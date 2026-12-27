'use client'
// Checks a draft that somebody else made (carrier, chamber, bank) against the shipment.
import { Panel } from '@/components/ui/settings'
import { compare, type Compared, type Deal, type Received } from '@/lib/cargoDocs'
import { Area, Box, Field, Grid } from './fields'

const RESULT: Record<Compared['result'], [string, string]> = {
  same: ['Matches', 'text-emerald-300'], case: ['Matches, but capitals differ', 'text-emerald-300'], differs: ['Different', 'text-red-300'],
  unread: ['Cannot read this number. Use a point for decimals and no commas', 'text-amber-200'], nothing: ['Not filled in on your side', 'text-amber-200'],
}

export function Compare({ deal, change }: { deal: Deal; change: (f: (d: Deal) => Deal) => void }) {
  const rows = compare(deal), wrong = rows.filter(r => r.result === 'differs').length, open = rows.filter(r => r.result === 'unread' || r.result === 'nothing').length
  const field = (k: keyof Received, label: string, numeric = false) => (
    <Field label={label} numeric={numeric} value={deal.received[k]} max={600} onChange={v => change(d => ({ ...d, received: { ...d.received, [k]: v } }))} />
  )
  return (
    <div className="space-y-5">
      <Panel title="What the received draft says">
        <Box>
          <p className="max-w-3xl text-sm text-slate-300">Type what you see in the draft bill of lading, waybill, certificate or letter of credit, exactly as printed. Skip what it does not show.</p>
          <Grid>
            {field('source', 'Which document is it')}{field('consignee', 'Consignee name')}{field('invoiceNo', 'Invoice no.')}
            {field('packages', 'Packages', true)}{field('gross', 'Gross weight, kg', true)}{field('net', 'Net weight, kg', true)}
            {field('volume', 'Volume, m³', true)}{field('amount', 'Total amount', true)}{field('currency', 'Currency')}
            {field('container', 'Container no.')}{field('hs', 'HS codes, with commas between them')}
          </Grid>
          <Area label="Goods description, one item per line" value={deal.received.description} onChange={v => change(d => ({ ...d, received: { ...d.received, description: v } }))} />
          <button type="button" className="btn-secondary" onClick={() => change(d => ({ ...d, received: Object.fromEntries(Object.keys(d.received).map(k => [k, ''])) as Received }))}>Clear for the next draft</button>
        </Box>
      </Panel>
      <Panel title={deal.received.source.trim() ? `Result: ${deal.received.source.trim()}` : 'Result'}>
        <Box>
          <p className="text-sm text-slate-200" role="status">
            {!rows.length ? 'Fill in at least one field above.' : wrong ? `${wrong} of ${rows.length} fields differ. Ask for a correction before the document is issued.` : open ? `No differences found, but ${open} of ${rows.length} fields could not be compared.` : `All ${rows.length} fields you typed match. Fields you skipped are not checked.`}
          </p>
          {!!rows.length && (
            <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Comparison">
              <table className="w-full text-sm">
                <thead className="text-left text-xs text-slate-400"><tr>{['Field', 'Your shipment', 'Received draft', 'Result'].map(h => <th key={h} scope="col" className="py-1 pr-3 font-medium">{h}</th>)}</tr></thead>
                <tbody className="text-slate-200">{rows.map(r => (
                  <tr key={r.label} className="border-t border-white/[0.06] align-top">
                    <th scope="row" className="py-2 pr-3 text-left font-medium">{r.label}</th><td className="break-words py-2 pr-3">{r.ours || '–'}</td><td className="break-words py-2 pr-3">{r.theirs}</td>
                    <td className={`py-2 pr-3 font-medium ${RESULT[r.result][1]}`}>{RESULT[r.result][0]}</td>
                  </tr>))}</tbody>
              </table>
            </div>
          )}
        </Box>
      </Panel>
    </div>
  )
}
