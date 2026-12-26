'use client'
// Cargo Documents: one form for a shipment, every trade document from it, shipments grouped by
// project. Everything stays in
// this browser tab (session storage, cleared at sign-out) or in a file the seller saves. Only
// _components/store.tsx reads the seller's store. Facts and sources: docs/cargo-documents-plan.md.
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { AlertTriangle, FolderOpen, Save } from 'lucide-react'
import { TopBar } from '@/components/layout/TopBar'
import { Panel } from '@/components/ui/settings'
import { api } from '@/lib/api'
import { CARGO_DRAFT } from '@/lib/auth'
import { readStored, writeStored } from '@/lib/sessionDraft'
import { BOOK, CHECKED, addShipment, blankBook, count, cubic, editShipment, joinBooks, kilos, money, moveShipment, packing, problems, readBook, shipmentName, shipmentOf, totals, type Book, type Deal } from '@/lib/cargoDocs'
import { Details } from './_components/details'
import { Documents } from './_components/documents'
import { Compare } from './_components/compare'
import { Pick } from './_components/fields'
import { Projects } from './_components/projects'
import { FromStore } from './_components/store'

const VIEWS = [['projects', 'Projects'], ['details', 'Shipment details'], ['documents', 'Documents'], ['check', 'Check a received draft']] as const
const MAX_FILE = 20_000_000

export default function CargoDocumentsPage() {
  const [book, setBook] = useState<Book | null>(null)
  const [stored, setStored] = useState(true)
  const [view, setView] = useState<(typeof VIEWS)[number][0]>('details')
  const [said, setSaid] = useState('')
  const file = useRef<HTMLInputElement>(null)
  // The draft belongs to one account: another one signing in on this tab starts empty.
  const me = useQuery({ queryKey: ['me'], queryFn: () => api.get('/me').then(r => r.data), staleTime: 60_000 })
  const owner: string = me.data?.tenant_id ?? ''

  useEffect(() => {
    if (!owner) return
    let kept: Book | null = null
    try {
      const raw = JSON.parse(readStored(CARGO_DRAFT) ?? 'null')
      if (raw?.owner === owner) kept = readBook(raw.book)
    } catch { /* a broken entry starts afresh */ }
    setBook(kept ?? blankBook())
  }, [owner])
  useEffect(() => {
    if (!book || !owner) return
    const timer = setTimeout(() => setStored(writeStored(CARGO_DRAFT, { owner, book })), 300)
    return () => clearTimeout(timer)
  }, [book, owner])

  const shipment = book && shipmentOf(book), deal = shipment && shipment.deal, id = shipment?.id ?? ''
  const changeBook = useCallback((f: (b: Book) => Book) => setBook(b => (b ? f(b) : b)), [])
  // Tied to one shipment: products still loading for it cannot land in the next one opened.
  const change = useCallback((f: (d: Deal) => Deal) => changeBook(b => editShipment(b, id, f)), [changeBook, id])
  const open = useCallback((to: string) => { if (to) changeBook(b => ({ ...b, current: to })); setView('details'); setSaid('') }, [changeBook])
  const list = useMemo(() => (deal ? problems(deal) : []), [deal])

  async function openFile(f: File | undefined) {
    if (!f || !book) return
    let next: Book | null = null
    try { if (f.size <= MAX_FILE) next = readBook(JSON.parse(await f.text())) } catch { /* said below */ }
    if (!next) { setSaid('This is not a file saved from this screen. Nothing was changed.'); return }
    const both = joinBooks(book, next)
    if (!both) { setSaid(`The file does not fit: there is room for ${BOOK.shipments} shipments and ${BOOK.projects} projects. Nothing was changed.`); return }
    setBook(both)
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
    setSaid('All projects and shipments are saved to your downloads. The file holds company and bank details, so keep it safe.')
  }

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
            {VIEWS.map(([v, t]) => <button key={v} type="button" className={view === v ? 'btn-primary' : 'btn-secondary'} aria-pressed={view === v} onClick={() => setView(v)}>{t}</button>)}
          </div>
          <div className="flex flex-wrap gap-1">
            <button type="button" className="btn-secondary" disabled={!deal} onClick={saveFile}><Save className="h-4 w-4" aria-hidden />Save all to a file</button>
            <button type="button" className="btn-secondary" disabled={!deal} onClick={() => file.current?.click()}><FolderOpen className="h-4 w-4" aria-hidden />Open a file</button>
            <button type="button" className="btn-secondary" disabled={!book || book.shipments.length >= BOOK.shipments} onClick={() => { changeBook(b => addShipment(b, shipment?.project)); open('') }}>New shipment</button>
            <input ref={file} type="file" accept="application/json,.json" className="hidden" aria-label="Saved file" onChange={e => { void openFile(e.target.files?.[0]); e.target.value = '' }} />
          </div>
        </div>
        <p className="text-sm text-slate-200" role="status">{said}</p>
        {!stored && <p className="flex gap-2 text-sm text-amber-200" role="alert"><AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />This browser cannot keep your shipments: its storage is full or blocked. Save them to a file before you reload or close this tab.</p>}
        {!deal && <p className="text-sm text-slate-300">{me.isError ? 'Your account did not load. Reload the page to try again.' : 'Loading…'}</p>}
        {book && view === 'projects' && <Projects book={book} change={changeBook} open={open} />}
        {book && shipment && deal && view !== 'projects' && (
          <div className="flex flex-wrap items-end justify-between gap-3">
            <h2 className="min-w-0 break-words text-base font-semibold text-slate-100">{shipmentName(deal)}</h2>
            {!!book.projects.length && <div className="w-full sm:w-64"><Pick label="Project" value={shipment.project} options={[['', 'No project'], ...book.projects.map(p => [p.id, p.name] as const)]} onChange={v => changeBook(b => moveShipment(b, id, v))} /></div>}
          </div>
        )}
        {deal && view !== 'projects' && (
          <div key={id} className="grid items-start gap-5 lg:grid-cols-[minmax(0,1fr)_20rem]">
            <div className="min-w-0">
              {view === 'details' && <div className="space-y-5"><FromStore deal={deal} change={change} /><Details deal={deal} change={change} /></div>}
              {view === 'documents' && <Documents deal={deal} change={change} list={list} />}
              {view === 'check' && <Compare deal={deal} change={change} />}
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
                Your projects and shipments stay in this browser tab and are cleared when you close it or sign out. Save them to a file to keep them. Trade rules were checked on {CHECKED}. Customs, banks and carriers may ask for more: confirm with your broker, and have a lawyer check the contract.
              </p>
            </aside>
          </div>
        )}
      </div>
    </>
  )
}
