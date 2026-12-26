'use client'
// The list of documents: what each one is, who issues it, what is still missing, and the files.
import { useState } from 'react'
import { AlertTriangle, Check, Download, Eye } from 'lucide-react'
import { Panel } from '@/components/ui/settings'
import { DOCS, GROUPS, MAKER, fingerprint, stateOf, suitsMode, wanted, type Deal, type Doc, type Entry, type Problem, type State } from '@/lib/cargoDocs'
import { Tick } from './fields'

function Preview({ doc }: { doc: Doc }) {
  return (
    <div className="space-y-4 rounded-xl border border-white/10 p-4 text-sm text-slate-200" dir="auto">
      <div>
        <p className="text-base font-semibold text-slate-100">{doc.title}{doc.number && `, ${doc.number}`}</p>
        {doc.notice && <p className="text-slate-300">{doc.notice}</p>}
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        {doc.parties.map(p => <div key={p.label}><p className="text-xs text-slate-400">{p.label}</p>{p.lines.map((l, i) => <p key={i} className="break-words">{l}</p>)}</div>)}
      </div>
      <dl className="space-y-1">{doc.facts.map(([k, v], i) => <div key={i} className="grid gap-x-3 sm:grid-cols-[12rem_minmax(0,1fr)]"><dt className="text-slate-400">{k}</dt><dd className="break-words">{v}</dd></div>)}</dl>
      {doc.tables.map((t, i) => (
        <div key={i} className="overflow-x-auto" tabIndex={0} role="region" aria-label={t.title ?? 'Goods'}>
          <table className="w-full text-xs">
            <thead className="text-left text-slate-400"><tr>{t.head.map((h, j) => <th key={j} scope="col" className={`py-1 pr-3 font-medium ${t.right.includes(j) ? 'text-right' : ''}`}>{h}</th>)}</tr></thead>
            <tbody>{t.rows.map((r, j) => <tr key={j} className="border-t border-white/[0.06] align-top">{r.map((c, k) => <td key={k} className={`whitespace-pre-line py-1.5 pr-3 ${t.right.includes(k) ? 'text-right tabular-nums' : ''} ${k === t.wide ? 'min-w-[12rem]' : ''}`}>{c}</td>)}</tr>)}</tbody>
          </table>
        </div>
      ))}
      {!!doc.sums.length && <dl className="space-y-1">{doc.sums.map(([k, v], i) => <div key={i} className="flex flex-wrap justify-between gap-x-3"><dt className="text-slate-400">{k}</dt><dd className="font-medium tabular-nums">{v}</dd></div>)}</dl>}
      {doc.clauses.map((c, i) => <div key={i}><p className="font-medium text-slate-100">{c.title}</p>{c.text.map((x, j) => <p key={j} className="break-words">{x}</p>)}</div>)}
    </div>
  )
}

const slug = (s: string) => s.replace(/[^0-9A-Za-z]+/g, '-').replace(/^-|-$/g, '').toLowerCase()

export function Documents({ deal, change, list }: { deal: Deal; change: (f: (d: Deal) => Deal) => void; list: Problem[] }) {
  const [open, setOpen] = useState('')
  const [failed, setFailed] = useState('')
  const states = new Map(DOCS.flatMap(e => { const s = stateOf(deal, e.id, list); return s ? [[e.id, s] as const] : [] }))
  const set = DOCS.filter(e => states.has(e.id) && wanted(e, deal))

  async function save(ids: string[], draft: boolean, name: string) {
    setFailed('')
    try {
      const { cargoPdf } = await import('@/lib/cargoDocsPdf')
      const now = new Date(), day = [now.getFullYear(), now.getMonth() + 1, now.getDate()].map(n => String(n).padStart(2, '0')).join('-')
      cargoPdf(ids.map(id => ({ doc: states.get(id)!.doc, draft })), day).save(`${name}${draft ? '-draft' : ''}.pdf`)
    } catch { setFailed('The PDF could not be made. Reload the page and try again. Your shipment is kept in this tab.') }
  }

  function Card({ e, s }: { e: Entry; s?: State }) {
    const why = wanted(e, deal), title = `doc-${e.id}`
    return (
      <article className="space-y-3 px-5 py-4" aria-labelledby={title}>
        <div>
          <h3 id={title} className="text-sm font-semibold text-slate-100">{e.name}</h3>
          <p className="text-xs text-slate-400">{MAKER[e.maker]}{e.gives === 'data' && `. You get: ${s!.doc.title.toLowerCase()}`}</p>
        </div>
        <p className="max-w-3xl text-sm text-slate-300">{e.what}</p>
        {why && <p className="text-sm text-slate-200">{why}</p>}
        {s && (
          <>
            {(!!s.errors.length || !!s.doc.missing.length) && (
              <details className="text-sm text-amber-200">
                <summary className="cursor-pointer">{[s.errors.length && `${s.errors.length} to correct`, s.doc.missing.length && `${s.doc.missing.length} still empty`].filter(Boolean).join(', ')}</summary>
                <ul className="mt-2 list-disc space-y-1 pl-5">{s.errors.map(x => <li key={x}>{x}</li>)}{s.doc.missing.map(x => <li key={x}>Empty: {x}</li>)}</ul>
              </details>
            )}
            {s.agreed === 'changed' && <p className="flex gap-2 text-sm text-amber-200"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />The shipment has changed since this draft was agreed. Send the new draft.</p>}
            {s.theirs
              ? <p className="text-sm text-slate-300">The {e.maker} issues this document. Send your draft as a sample, and do not sign it for them.</p>
              : <Tick label={e.gives === 'data' ? 'I have checked this draft' : 'The other side agreed to this draft'} checked={s.agreed === 'yes'}
                      onChange={on => change(d => { const agreed = { ...d.agreed }; if (on) agreed[e.id] = fingerprint(s.doc); else delete agreed[e.id]; return { ...d, agreed } })} />}
            <div className="flex flex-wrap gap-2">
              <button type="button" className="btn-secondary" aria-expanded={open === e.id} onClick={() => setOpen(open === e.id ? '' : e.id)}><Eye className="h-4 w-4" aria-hidden />{open === e.id ? 'Hide' : 'Preview'}</button>
              <button type="button" className="btn-secondary" onClick={() => save([e.id], true, slug(`${e.name} ${s.doc.number}`))}><Download className="h-4 w-4" aria-hidden />Draft PDF</button>
              {!s.theirs && <button type="button" className="btn-primary" disabled={!s.final} aria-describedby={s.final ? undefined : `${title}-why`} onClick={() => save([e.id], false, slug(`${e.name} ${s.doc.number}`))}><Download className="h-4 w-4" aria-hidden />Final PDF</button>}
            </div>
            {!s.theirs && !s.final && <p id={`${title}-why`} className="text-xs text-slate-400">The final version opens when nothing is empty or contradictory and the draft is ticked above.</p>}
            {open === e.id && <Preview doc={s.doc} />}
          </>
        )}
      </article>
    )
  }

  const other = DOCS.filter(e => !suitsMode(e, deal))
  return (
    <div className="space-y-5">
      <Panel title="Order of work">
        <div className="space-y-3 px-5 py-4 text-sm text-slate-200">
          <ol className="list-decimal space-y-1 pl-5">
            <li>Send the other side drafts of all documents and agree on them.</li>
            <li>Then make, sign and send the final versions. A mistake in an issued bill of lading or certificate of origin is slow and expensive to correct.</li>
            <li>When the carrier or the chamber sends you their draft, compare it in “Check a received draft”.</li>
          </ol>
          <button type="button" className="btn-primary" onClick={() => save(set.map(e => e.id), true, `${slug(deal.invoiceNo || deal.contractNo) || 'shipment'}-documents`)}>
            <Download className="h-4 w-4" aria-hidden />All drafts for this deal ({set.length})
          </button>
          <p className="text-xs text-slate-400">In the set: {set.map(e => e.name).join(', ')}.</p>
          <p className="text-red-400" role="alert">{failed}</p>
        </div>
      </Panel>
      {GROUPS.map(g => {
        const mine = DOCS.filter(e => e.group === g && suitsMode(e, deal))
        return <Panel key={g} title={g}>{mine.length ? mine.map(e => <div key={e.id}>{Card({ e, s: states.get(e.id) })}</div>) : <p className="px-5 py-4 text-sm text-slate-300">None for this kind of transport.</p>}</Panel>
      })}
      {!!other.length && <p className="text-xs text-slate-400">Not shown because of the chosen transport: {other.map(e => e.name).join(', ')}.</p>}
      <p className="flex gap-2 text-xs text-slate-400"><Check className="h-4 w-4 shrink-0" aria-hidden />Every document is made from the same form, so names, weights, quantities and sums match in all of them.</p>
    </div>
  )
}
