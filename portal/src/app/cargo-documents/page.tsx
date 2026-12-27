'use client'
// Cargo Documents: one form for a shipment, every trade document from it, shipments grouped by
// project. The work is saved to the seller's account by lib/cargoSync.ts and nowhere else. Only
// _components/store.tsx reads the seller's store. Facts and sources: docs/cargo-documents-plan.md.
import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react'
import Link from 'next/link'
import { AlertTriangle, FolderOpen, LifeBuoy, Save } from 'lucide-react'
import { TopBar } from '@/components/layout/TopBar'
import { Panel } from '@/components/ui/settings'
import { cargo } from '@/lib/cargoStore'
import { NO_BOOK, type Status } from '@/lib/cargoSync'
import { BOOK, CHECKED, addShipment, count, cubic, editShipment, joinBooks, kilos, money, moveShipment, overLimit, packing, problems, readBook, shipmentName, shipmentOf, totals, type Book, type Deal } from '@/lib/cargoDocs'
import { Details } from './_components/details'
import { Documents } from './_components/documents'
import { Compare } from './_components/compare'
import { Containers } from './_components/containers'
import { Dictionary } from './_components/dictionary'
import { Pick } from './_components/fields'
import { Projects } from './_components/projects'
import { Risk } from './_components/risk'
import { FromStore } from './_components/store'
import { GoodsCheck } from './_components/goodscheck'
import { Warnings } from './_components/warnings'
import { mine, warnings } from '@/lib/docWarnings'
import { useToday } from '@/lib/useToday'

const VIEWS = [['projects', 'Projects'], ['containers', 'Shared containers'], ['details', 'Shipment details'], ['documents', 'Documents'], ['code', 'Goods and HS code'], ['warnings', 'Warnings'], ['check', 'Check a received draft'], ['risk', 'Fraud check'], ['dictionary', 'Dictionary']] as const
const MAX_FILE = 20_000_000
const SAID: Partial<Record<Status, string>> = { saved: 'All changes saved', waiting: 'Saving…', saving: 'Saving…', offline: 'Not saved yet', refused: 'Not saved', conflict: 'Not saved' }

function Alert({ text, button, act }: { text: string; button?: string; act?: () => void }) {
  return (
    <div className="flex flex-wrap items-center gap-3" role="alert">
      <p className="flex max-w-3xl gap-2 text-sm text-amber-200"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />{text}</p>
      {button && <button type="button" className="btn-secondary" onClick={act}>{button}</button>}
    </div>
  )
}

export default function CargoDocumentsPage() {
  const { book, status, dirty } = useSyncExternalStore(cargo.subscribe, cargo.get, cargo.empty)
  const [view, setView] = useState<(typeof VIEWS)[number][0]>('details')
  const [said, setSaid] = useState('')
  const file = useRef<HTMLInputElement>(null)

  useEffect(() => { void cargo.open(); return () => { void cargo.flush() } }, [])
  useEffect(() => {
    if (!dirty) return
    const warn = (e: BeforeUnloadEvent) => e.preventDefault()
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [dirty])

  // ?shipment=…&view=… is how the Help Assistant opens a shipment. Used once, on the book as it is now:
  // opening the screen drops the one the assistant showed and loads it again.
  const linked = useRef(false)
  useEffect(() => { if (new URLSearchParams(window.location.search).get('view') === 'dictionary') setView('dictionary') }, [])
  useEffect(() => {
    const now = cargo.get().book
    if (!now || linked.current) return
    linked.current = true
    const query = new URLSearchParams(window.location.search), to = query.get('shipment'), v = query.get('view')
    if (!to) return
    window.history.replaceState(window.history.state, '', window.location.pathname)
    if (!now.shipments.some(s => s.id === to)) { setView('projects'); setSaid('That shipment is no longer here. It may have been deleted.'); return }
    cargo.edit(b => ({ ...b, current: to }))
    if (v === 'documents' || v === 'risk' || v === 'warnings' || v === 'code') setView(v)
  }, [book])

  const shipment = book && shipmentOf(book), deal = shipment && shipment.deal, id = shipment?.id ?? ''
  const changeBook = cargo.edit
  // Tied to one shipment: products still loading for it cannot land in the next one opened.
  const change = useCallback((f: (d: Deal) => Deal) => changeBook(b => editShipment(b, id, f)), [changeBook, id])
  const open = useCallback((to: string) => { if (to) changeBook(b => ({ ...b, current: to })); setView('details'); setSaid('') }, [changeBook])
  const list = useMemo(() => (deal ? problems(deal) : []), [deal])
  const today = useToday()
  const alerts = useMemo(() => (deal ? warnings(deal, today) : []), [deal, today])
  const urgent = deal ? mine(alerts, deal.role).filter(w => w.urgent).length : 0

  async function openFile(f: File | undefined) {
    if (!f || !book) return
    let next: Book | null = null, over = ''
    try { if (f.size <= MAX_FILE) { const raw: unknown = JSON.parse(await f.text()); over = overLimit(raw); next = readBook(raw) } } catch { /* said below */ }
    if (over) { setSaid(`The file has ${over}. Nothing was changed.`); return }
    if (!next) { setSaid('This is not a file saved from this screen. Nothing was changed.'); return }
    // Joined with the book as it is now, not as it was before the file was read.
    const more = next
    let both = null as Book | null, asked = false
    changeBook(b => { asked = true; both = joinBooks(b, more); return both ?? b })
    if (!asked) { setSaid('Your shipments are not loaded, so the file was not added. Open it again when they are.'); return }
    if (!both) { setSaid(`The file does not fit: there is room for ${BOOK.shipments} shipments, ${BOOK.projects} projects and ${BOOK.containers} containers. Nothing was changed.`); return }
    setView('projects')
    setSaid(`Added from ${f.name}: ${next.shipments.length === 1 ? '1 shipment' : `${next.shipments.length} shipments`}.`)
  }
  function saveFile() {
    if (!book) return
    const a = document.createElement('a'), url = URL.createObjectURL(new Blob([JSON.stringify(book)], { type: 'application/json' }))
    a.href = url
    a.download = 'cargo-documents.json'
    a.click()
    URL.revokeObjectURL(url)
    setSaid('All projects, shipments and containers are saved to your downloads. The file holds company and bank details, so keep it safe.')
  }

  const onShipment = view !== 'projects' && view !== 'containers' && view !== 'dictionary'
  const sums = deal && totals(deal), work = deal && packing(deal)
  const errors = list.filter(p => p.level === 'error'), notes = list.filter(p => p.level === 'note')
  return (
    <>
      <TopBar title="Cargo Documents" />
      <div className="mx-auto w-full max-w-7xl space-y-5 p-4 sm:p-6">
        <p className="max-w-3xl text-sm text-slate-300">
          Fill in the shipment once and get the contract, invoices, packing list and the data that carriers, brokers, insurers and banks ask for. These are drafts to check, not legal or customs advice.
        </p>
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-1" role="group" aria-label="What to work on">
            {VIEWS.map(([v, t]) => <button key={v} type="button" className={view === v ? 'btn-primary' : 'btn-secondary'} aria-pressed={view === v} onClick={() => setView(v)}>{t}{v === 'warnings' && !!urgent && ` (${urgent})`}</button>)}
          </div>
          <div className="flex flex-wrap gap-1">
            <Link href="/store/manage/?tab=help&view=cargo" className="btn-secondary"><LifeBuoy className="h-4 w-4" aria-hidden />Help Assistant</Link>
            <button type="button" className="btn-secondary" disabled={!deal} onClick={saveFile}><Save className="h-4 w-4" aria-hidden />Save all to a file</button>
            <button type="button" className="btn-secondary" disabled={!deal} onClick={() => file.current?.click()}><FolderOpen className="h-4 w-4" aria-hidden />Open a file</button>
            <button type="button" className="btn-secondary" disabled={!book || book.shipments.length >= BOOK.shipments} onClick={() => { changeBook(b => addShipment(b, shipment?.project)); open('') }}>New shipment</button>
            <input ref={file} type="file" accept="application/json,.json" className="hidden" aria-label="Saved file" onChange={e => { void openFile(e.target.files?.[0]); e.target.value = '' }} />
          </div>
        </div>
        <div className="flex flex-wrap justify-between gap-x-4 gap-y-1 text-sm">
          <p className="text-slate-200" role="status">{said}</p>
          <p className="text-slate-400">{SAID[status]}</p>
        </div>
        {status === 'offline' && <Alert text="Your last changes are not saved: the server did not answer. We keep trying while this tab is open." button="Try now" act={() => void cargo.flush()} />}
        {status === 'refused' && <Alert text="Your last changes are not saved: the server did not accept them, most likely because there is too much text. Save them to a file, then delete shipments you no longer need." />}
        {status === 'conflict' && <Alert text="These shipments were changed in another tab or by a colleague, so your last changes are not saved. Save them to a file if you need them, then load the saved version." button="Load the saved version" act={() => { if (window.confirm('Load the saved version? The changes on this screen that are not saved will be lost.')) void cargo.load() }} />}
        {!book && (status === 'loading' || status === 'forbidden'
          ? <p className="text-sm text-slate-300">{NO_BOOK[status]}</p>
          : <Alert text={NO_BOOK[status] ?? ''} button="Try again" act={() => void cargo.load()} />)}
        {view === 'dictionary' && <Dictionary />}
        {book && view === 'projects' && <Projects book={book} change={changeBook} open={open} />}
        {book && view === 'containers' && <Containers book={book} change={changeBook} open={open} />}
        {book && shipment && deal && onShipment && (
          <div className="flex flex-wrap items-end justify-between gap-3">
            <h2 className="min-w-0 break-words text-base font-semibold text-slate-100">{shipmentName(deal)}</h2>
            {!!book.projects.length && <div className="w-full sm:w-64"><Pick label="Project" value={shipment.project} options={[['', 'No project'], ...book.projects.map(p => [p.id, p.name] as const)]} onChange={v => changeBook(b => moveShipment(b, id, v))} /></div>}
          </div>
        )}
        {deal && onShipment && (
          <div key={id} className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_20rem]">
            <div className="min-w-0">
              {view === 'details' && <div className="space-y-5"><FromStore deal={deal} change={change} /><Details deal={deal} change={change} /></div>}
              {view === 'code' && <GoodsCheck key={id} deal={deal} change={change} openDetails={() => setView('details')} />}
              {view === 'warnings' && <Warnings deal={deal} list={alerts} change={change} go={to => { setView(to); window.scrollTo({ top: 0 }) }} />}
              {view === 'documents' && !!urgent && (
                <div className="mb-5"><Alert text={`${urgent} ${urgent === 1 ? 'warning is' : 'warnings are'} open. Look at ${urgent === 1 ? 'it' : 'them'} before you issue originals.`} button="Show warnings" act={() => setView('warnings')} /></div>
              )}
              {view === 'documents' && <Documents deal={deal} change={change} list={list} />}
              {view === 'check' && <Compare deal={deal} change={change} />}
              {view === 'risk' && <Risk deal={deal} />}
            </div>
            <aside className="space-y-5 lg:sticky lg:top-20" aria-label="Summary">
              <Panel title="Totals in every document">
                <dl className="space-y-2 px-5 py-4 text-sm">
                  {([['Total', sums!.total === null ? '–' : `${money(sums!.total, deal)} ${deal.currency}`], ['Packages', work!.packages === null ? '–' : count(work!.packages)],
                    ['Net weight', work!.net === null ? '–' : `${kilos(work!.net)} kg`], ['Gross weight', work!.gross === null ? '–' : `${kilos(work!.gross)} kg`], ['Volume', work!.volume === null ? '–' : `${cubic(work!.volume)} m³`]] as const)
                    .map(([k, v]) => <div key={k} className="flex justify-between gap-3"><dt className="text-slate-400">{k}</dt><dd className="text-right tabular-nums text-slate-100">{v}</dd></div>)}
                </dl>
              </Panel>
              <Panel title="Checks">
                <div className="space-y-3 px-5 py-4 text-sm">
                  {!errors.length && <p className="text-slate-200">No contradictions found in what you filled in.</p>}
                  {errors.map((p, i) => <p key={i} className="flex gap-2 text-red-300"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden /><span>{p.text}</span></p>)}
                  {notes.map((p, i) => <p key={i} className="text-slate-300">{p.text}</p>)}
                </div>
              </Panel>
              <p className="text-xs text-slate-400">
                Your projects and shipments are saved to your account, encrypted, until you delete them or close the account. Trade rules were checked on {CHECKED}. Customs, banks and carriers may ask for more: confirm with your broker, and have a lawyer check the contract.
              </p>
            </aside>
          </div>
        )}
      </div>
    </>
  )
}
