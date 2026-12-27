'use client'
// Shared containers: several shipments packed together, what does not fit, and the documents for the whole container.
import { useMemo, useState } from 'react'
import { AlertTriangle, ArrowDown, ArrowUp, Download, Eye, Plus } from 'lucide-react'
import { Panel } from '@/components/ui/settings'
import { BOOK, BOX_SIZES, CURRENCIES, FREIGHT, SPLITS, addContainer, blankContainer, count, cubic, editContainer, kilos, moveItem, putIn, removeContainer, scaled, takeOut, type Book, type Container } from '@/lib/cargoDocs'
import { BOXES, BOX_DOCS, boxName, boxProblems, boxState, copyToShipments, loads, others, splitCosts, sums } from '@/lib/consolidation'
import { Preview } from './documents'
import { Area, Box, Field, Grid, PartyFields, Pick, Tick } from './fields'
import { savePdf, slug } from './files'

const wrong = (v: string, digits: number) => !!v.trim() && scaled(v, digits) === null
const unread = (digits: number) => `Not a number we can read. Use ${digits ? 'a point for decimals' : 'whole numbers'} and no spaces or commas.`

type Change = (f: (b: Book) => Book) => void
type TextKey = { [K in keyof Container]: Container[K] extends string ? K : never }[keyof Container]

function Editor({ c, book, change, open }: { c: Container; book: Book; change: Change; open: (id: string) => void }) {
  const set = (f: (c: Container) => Container) => change(b => editContainer(b, c.id, f))
  const text = (k: TextKey, label: string, more: { type?: 'date'; help?: string; kg?: boolean } = {}) => (
    <Field label={label} value={c[k]} type={more.type} numeric={more.kg} help={more.kg && wrong(c[k], 3) ? unread(3) : more.help} bad={more.kg && wrong(c[k], 3)} onChange={v => set(x => ({ ...x, [k]: v }))} />
  )
  const [seen, setSeen] = useState('')
  const [failed, setFailed] = useState('')
  const list = useMemo(() => loads(c, book), [c, book]), found = useMemo(() => boxProblems(c, book), [c, book])
  const docs = BOX_DOCS.map(e => ({ e, s: boxState(c, book, e.id, found) }))
  const parts = splitCosts(c, list), digits = CURRENCIES[c.currency]
  const s = sums(c, list), room = BOXES[c.size], free = others(c, book)
  const errors = found.filter(p => p.level === 'error'), notes = found.filter(p => p.level === 'note')
  const typical = (g: number | undefined) => (g ? `Often about ${kilos(BigInt(g))} kg for this kind.` : undefined)

  async function save(ids: string[], draft: boolean, name: string) {
    setFailed('')
    try {
      await savePdf(docs.filter(d => ids.includes(d.e.id)).map(d => ({ doc: d.s.doc, draft })), `${slug(`${name} ${c.container}`)}${draft ? '-draft' : ''}`)
    } catch { setFailed('The PDF could not be made. Reload the page and try again.') }
  }
  return (
    <div className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_20rem]">
      <div className="min-w-0 space-y-5">
        <Panel title="Shipments in this container">
          <Box>
            <p className="max-w-3xl text-sm text-slate-300">Goods, packages and weights come from each shipment. The order here is the order of loading: the first goes in at the far end and comes out last.</p>
            <div className="max-w-md">
              <Pick label="Add a shipment" value="" options={[['', free.length ? 'Choose a shipment' : 'All your shipments are here'], ...free.map(x => [x.id, x.name] as const)]} onChange={v => { if (v) change(b => putIn(b, c.id, v)) }} />
            </div>
            {!!list.length && (
              <ol className="space-y-4">
                {list.map((l, i) => {
                  const id = l.item.shipment, item = (v: Partial<typeof l.item>) => set(x => ({ ...x, items: x.items.map(y => (y.shipment === id ? { ...y, ...v } : y)) }))
                  const who = (l.deal.consigneeIsBuyer ? l.deal.buyer : l.deal.consignee).name.trim()
                  return (
                    <li key={id} className="space-y-3 border-t border-white/[0.06] pt-4">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0">
                          <h3 className="break-words text-sm font-semibold text-slate-100">{i + 1}. {l.ref}{who && `, to ${who}`}</h3>
                          <p className="text-xs tabular-nums text-slate-400">
                            {l.packed.packages === null ? 'Packages missing' : `${count(l.packed.packages)} packages`}, {l.packed.gross === null ? 'weight missing' : `${kilos(l.packed.gross)} kg`}, {l.packed.volume === null ? 'sizes missing' : `${cubic(l.packed.volume)} m³`}
                          </p>
                        </div>
                        <div className="flex flex-wrap gap-1">
                          <button type="button" className="btn-secondary" aria-label={`Load ${l.ref} earlier`} disabled={!i} onClick={() => set(x => moveItem(x, x.items.findIndex(y => y.shipment === id), -1))}><ArrowUp className="h-4 w-4" aria-hidden /></button>
                          <button type="button" className="btn-secondary" aria-label={`Load ${l.ref} later`} disabled={i === list.length - 1} onClick={() => set(x => moveItem(x, x.items.findIndex(y => y.shipment === id), 1))}><ArrowDown className="h-4 w-4" aria-hidden /></button>
                          <button type="button" className="btn-secondary" aria-label={`Open ${l.ref}`} onClick={() => open(id)}>Open</button>
                          <button type="button" className="btn-secondary" aria-label={`Take ${l.ref} out`} onClick={() => change(b => takeOut(b, id))}>Take out</button>
                        </div>
                      </div>
                      <div className="grid items-end gap-3 sm:grid-cols-2">
                        <Field label={`House bill number, ${l.ref}`} value={l.item.house} onChange={v => item({ house: v })} help="The forwarder gives it." />
                        <Tick label="Has dangerous goods" checked={l.item.danger} onChange={v => item({ danger: v })} />
                      </div>
                    </li>
                  )
                })}
              </ol>
            )}
          </Box>
        </Panel>
        <Panel title="Container and voyage">
          <Box>
            <Grid>
              {text('label', 'Your name for it (not printed)')}
              <Pick label="Kind of container" value={c.size} options={BOX_SIZES} onChange={v => set(x => ({ ...x, size: v as Container['size'] }))} />
              {text('container', 'Container no.')}{text('seal', 'Seal no.')}{text('booking', 'Booking no.')}{text('masterNo', 'Master bill no.')}
              {text('carrier', 'Carrier')}{text('vessel', 'Vessel and voyage')}{text('shipDate', 'Departure', { type: 'date' })}
              {text('loading', 'Place of loading')}{text('discharge', 'Place of discharge')}{text('cutoff', 'Last day to bring the goods in', { type: 'date' })}
              <Pick label="Freight on the master bill" value={c.freight} options={FREIGHT} onChange={v => set(x => ({ ...x, freight: v }))} />
            </Grid>
            <button type="button" className="btn-secondary" disabled={!list.length} onClick={() => { if (window.confirm('Write the container number, seal and vessel into all shipments here? The carrier, places and departure are filled in only where a shipment has none. Drafts that change have to be agreed again.')) change(b => copyToShipments(b, c.id)) }}>Copy these details to the shipments</button>
          </Box>
        </Panel>
        <Panel title="Weight of the packed container">
          <Box>
            <Pick label="How the verified gross mass is found" value={c.method} options={[['sum', 'Add up cargo, dunnage and the empty container (method 2)'], ['scale', 'Weigh the packed container (method 1)']]} onChange={v => set(x => ({ ...x, method: v === 'scale' ? 'scale' : 'sum' }))} />
            <Grid>
              {text('tare', 'Empty container, kg', { kg: true, help: `Read it from the door. ${typical(room?.tare) ?? ''}`.trim() })}
              {text('maxGross', 'Highest gross weight, kg', { kg: true, help: `Read it from the door. ${typical(room?.maxGross) ?? ''}`.trim() })}
              {text('dunnage', 'Dunnage and securing, kg', { kg: true, help: 'Wood, straps, air bags. Type 0 if there is none.' })}
              {c.method === 'scale' && text('weighed', 'Weight on the scale, kg', { kg: true })}
            </Grid>
          </Box>
        </Panel>
        <Panel title="Who packs and who receives">
          <Box>
            <div className="grid gap-6 xl:grid-cols-2">
              <PartyFields title="Consolidator, the shipper on the master bill" party={c.shipper} put={(k, v) => set(x => ({ ...x, shipper: { ...x.shipper, [k]: v } }))} />
              <PartyFields title="Agent at destination, the consignee on the master bill" party={c.agent} put={(k, v) => set(x => ({ ...x, agent: { ...x.agent, [k]: v } }))} />
            </div>
            <Area label="Where the container is packed: name and address" rows={2} value={c.stuffing} onChange={v => set(x => ({ ...x, stuffing: v }))} />
            <Area label="Remarks (printed)" rows={2} value={c.remarks} onChange={v => set(x => ({ ...x, remarks: v }))} />
          </Box>
        </Panel>
        <Panel title="Split of the freight">
          <Box>
            <p className="max-w-3xl text-sm text-slate-300">Only for you: this is in no document of the container or of a shipment, and nothing is sent to your customers. Room that stays empty is paid for by all shipments in the same proportion.</p>
            <Grid>
              {([['cost', 'Freight for the container'], ['costOther', 'Other shared costs (optional)']] as const).map(([k, label]) => (
                <Field key={k} label={label} value={c[k]} numeric bad={wrong(c[k], digits)} help={wrong(c[k], digits) ? unread(digits) : k === 'costOther' ? 'Terminal, packing, papers.' : undefined} onChange={v => set(x => ({ ...x, [k]: v }))} />
              ))}
              <Pick label="Currency of these costs" value={c.currency} options={Object.keys(CURRENCIES).map(x => [x, x] as const)} onChange={v => set(x => ({ ...x, currency: v }))} />
            </Grid>
            <div className="max-w-xl"><Pick label="Split by" value={c.split} options={SPLITS} onChange={v => set(x => ({ ...x, split: v as Container['split'] }))} /></div>
            {parts.problem ? <p className="text-sm text-slate-300">{parts.problem}</p> : (
              <div className="overflow-x-auto" tabIndex={0} role="region" aria-label="Shares of the shipments">
                <table className="w-full text-sm text-slate-200">
                  <thead className="text-left text-xs text-slate-400"><tr>{['Shipment', 'Counts as', 'Share', `Amount, ${c.currency}`].map((h, i) => <th key={h} scope="col" className={`py-1 pr-3 font-medium ${i ? 'text-right' : ''}`}>{h}</th>)}</tr></thead>
                  <tbody className="tabular-nums">
                    {parts.shares.map(x => <tr key={x.load.item.shipment} className="border-t border-white/[0.06]"><th scope="row" className="break-words py-1.5 pr-3 text-left font-normal">{x.load.ref}</th>{[x.units, x.percent, x.amount].map((v, i) => <td key={i} className="py-1.5 pr-3 text-right">{v}</td>)}</tr>)}
                    <tr className="border-t border-white/10 font-medium text-slate-100"><th scope="row" className="py-1.5 pr-3 text-left font-medium">Total</th><td /><td className="py-1.5 pr-3 text-right">100.00%</td><td className="py-1.5 pr-3 text-right">{parts.total}</td></tr>
                  </tbody>
                </table>
              </div>
            )}
            <p className="text-xs text-slate-400">A calculation from your weights and sizes, not the forwarder’s bill. Pallets add weight here, but not volume. A forwarder may use another weight for 1 m³ or a minimum charge.</p>
          </Box>
        </Panel>
        <Panel title="Documents of the container">
          <div className="space-y-3 px-5 py-4 text-sm text-slate-200">
            <p>Each shipment also keeps its own invoice, packing list and other documents. No document here shows a price.</p>
            <button type="button" className="btn-primary" disabled={!list.length} onClick={() => save(BOX_DOCS.map(d => d.id), true, 'container-documents')}><Download className="h-4 w-4" aria-hidden />All drafts of the container ({BOX_DOCS.length})</button>
            <p className="text-red-400" role="alert">{failed}</p>
          </div>
          {docs.map(({ e, s: st }) => (
            <article key={e.id} className="space-y-3 px-5 py-4" aria-labelledby={`box-${e.id}`}>
              <div><h3 id={`box-${e.id}`} className="text-sm font-semibold text-slate-100">{e.name}</h3><p className="text-xs text-slate-400">{e.to}</p></div>
              <p className="max-w-3xl text-sm text-slate-300">{e.what}</p>
              {(!!st.errors.length || !!st.doc.missing.length) && (
                <details className="text-sm text-amber-200">
                  <summary className="cursor-pointer">{[st.errors.length && `${st.errors.length} to correct`, st.doc.missing.length && `${st.doc.missing.length} still empty`].filter(Boolean).join(', ')}</summary>
                  <ul className="mt-2 list-disc space-y-1 pl-5">{st.errors.map(x => <li key={x}>{x}</li>)}{st.doc.missing.map(x => <li key={x}>Empty: {x}</li>)}</ul>
                </details>
              )}
              {st.agreed === 'changed' && <p className="flex gap-2 text-sm text-amber-200"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />Something in the container has changed since you checked this draft.</p>}
              <Tick label="I have checked this draft" checked={st.agreed === 'yes'} onChange={on => set(x => { const agreed = { ...x.agreed }; if (on) agreed[e.id] = st.mark; else delete agreed[e.id]; return { ...x, agreed } })} />
              <div className="flex flex-wrap gap-2">
                <button type="button" className="btn-secondary" aria-expanded={seen === e.id} onClick={() => setSeen(seen === e.id ? '' : e.id)}><Eye className="h-4 w-4" aria-hidden />{seen === e.id ? 'Hide' : 'Preview'}</button>
                <button type="button" className="btn-secondary" onClick={() => save([e.id], true, e.name)}><Download className="h-4 w-4" aria-hidden />Draft PDF</button>
                <button type="button" className="btn-primary" disabled={!st.final} aria-describedby={st.final ? undefined : `box-${e.id}-why`} onClick={() => save([e.id], false, e.name)}><Download className="h-4 w-4" aria-hidden />Final PDF</button>
              </div>
              {!st.final && <p id={`box-${e.id}-why`} className="text-xs text-slate-400">The final version opens when nothing is empty or contradictory and the draft is ticked above.</p>}
              {seen === e.id && <Preview doc={st.doc} />}
            </article>
          ))}
        </Panel>
      </div>
      <aside className="space-y-5 lg:sticky lg:top-20" aria-label="Container summary">
        <Panel title="In the container">
          <dl className="space-y-2 px-5 py-4 text-sm">
            {([['Shipments', String(list.length)], ['Packages', s.packages === null ? '–' : count(s.packages)], ['Cargo, gross', s.gross === null ? '–' : `${kilos(s.gross)} kg`],
              ['Volume', `${s.volume === null ? '–' : cubic(s.volume)}${room ? ` of about ${(room.volume / 1000).toFixed(1)}` : ''} m³`], ['Verified gross mass', s.vgm === null ? '–' : `${kilos(s.vgm)} kg`]] as const)
              .map(([k, v]) => <div key={k} className="flex justify-between gap-3"><dt className="text-slate-400">{k}</dt><dd className="text-right tabular-nums text-slate-100">{v}</dd></div>)}
          </dl>
        </Panel>
        <Panel title="Checks">
          <div className="space-y-3 px-5 py-4 text-sm">
            {!errors.length && <p className="text-slate-200">{list.length ? 'No contradictions found between the shipments and the container.' : 'Add a shipment to start.'}</p>}
            {errors.map((p, i) => <p key={i} className="flex gap-2 text-red-300"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /><span>{p.text}</span></p>)}
            {notes.map((p, i) => <p key={i} className="text-slate-300">{p.text}</p>)}
          </div>
        </Panel>
        <p className="text-xs text-slate-400">Sizes and weights of containers are examples from one carrier, read on 2026-12-27. The plate on the door and the road limits of each country decide. Confirm the rest with your forwarder.</p>
      </aside>
    </div>
  )
}

export function Containers({ book, change, open }: { book: Book; change: Change; open: (id: string) => void }) {
  const [id, setId] = useState(''), chosen = book.containers.find(c => c.id === id) ?? book.containers[0]
  const full = book.containers.length >= BOOK.containers
  return (
    <div className="space-y-5">
      <Panel title="Shared containers">
        <Box>
          <p className="max-w-3xl text-sm text-slate-300">
            Put several of your shipments into one container and get the documents for the whole of it. Each shipment keeps its own invoice, packing list and house bill, and the carrier issues one master bill.
          </p>
          <div className="flex flex-wrap items-end gap-3">
            {book.containers.length > 1 && <div className="w-full sm:w-72"><Pick label="Container" value={chosen.id} options={book.containers.map((c, i) => [c.id, `${i + 1}. ${boxName(c)}`] as const)} onChange={setId} /></div>}
            <button type="button" className="btn-primary" disabled={full} onClick={() => { const c = blankContainer(); change(b => addContainer(b, c)); setId(c.id) }}><Plus className="h-4 w-4" aria-hidden />New container</button>
            {chosen && <button type="button" className="btn-secondary" onClick={() => { if (window.confirm(`Delete the container “${boxName(chosen)}” and its documents? Its shipments stay.`)) change(b => removeContainer(b, chosen.id)) }}>Delete this container</button>}
          </div>
          {full && <p className="text-sm text-slate-300">There is room for {BOOK.containers} containers.</p>}
        </Box>
      </Panel>
      {chosen && <Editor key={chosen.id} c={chosen} book={book} change={change} open={open} />}
    </div>
  )
}
