'use client'
// Projects: shipments grouped under a name, each with its documents and what is left to do in them.
import { memo, useId, useMemo, useState } from 'react'
import { Download, FolderPlus, Plus } from 'lucide-react'
import { Panel } from '@/components/ui/settings'
import { BOOK, addProject, addShipment, documentsOf, money, moveShipment, nameProblem, removeProject, removeShipment, renameProject, shipmentName, totals, type Book, type Project, type Shipment, type State } from '@/lib/cargoDocs'
import { Field, Pick } from './fields'
import { savePdf, slug } from './files'

type Change = (f: (b: Book) => Book) => void

function status(s: State): string {
  if (s.errors.length) return `${s.errors.length} to correct`
  if (s.doc.missing.length) return `${s.doc.missing.length} still empty`
  if (s.theirs) return 'Draft for the other side'
  return s.final ? 'Ready for the final version' : s.agreed === 'changed' ? 'Changed since it was agreed' : 'Draft to agree on'
}

const Card = memo(function Card({ s, current, projects, change, open }: { s: Shipment; current: boolean; projects: Project[]; change: Change; open: (id: string) => void }) {
  const docs = useMemo(() => documentsOf(s.deal), [s.deal])
  const total = totals(s.deal).total, name = shipmentName(s.deal), ready = docs.filter(d => d.state.final).length, title = useId()
  return (
    <article className="space-y-3 px-5 py-4" aria-labelledby={title}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 id={title} className="break-words text-sm font-semibold text-slate-100">{name}{current && <span className="font-normal text-slate-400"> (open now)</span>}</h3>
          <p className="text-xs tabular-nums text-slate-400">{total === null ? 'No total yet' : `${money(total, s.deal)} ${s.deal.currency}`}. {ready} of {docs.length} documents ready.</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn-secondary" aria-describedby={title} onClick={() => open(s.id)}>Open</button>
          <button type="button" className="btn-secondary" aria-describedby={title} onClick={() => { if (window.confirm(`Delete the shipment “${name}” and its documents? This cannot be undone.`)) change(b => removeShipment(b, s.id)) }}>Delete</button>
        </div>
      </div>
      <details className="text-sm text-slate-200">
        <summary className="cursor-pointer">Documents ({docs.length})</summary>
        <ul className="mt-2 space-y-1">
          {docs.map(({ entry, state }) => <li key={entry.id} className="flex flex-wrap justify-between gap-x-3 border-t border-white/[0.06] py-1.5"><span>{entry.name}</span><span className="text-slate-400">{status(state)}</span></li>)}
        </ul>
      </details>
      {!!projects.length && <div className="max-w-xs"><Pick label="Project" value={s.project} options={[['', 'No project'], ...projects.map(p => [p.id, p.name] as const)]} onChange={v => change(b => moveShipment(b, s.id, v))} /></div>}
    </article>
  )
})

function Group({ project, book, change, open }: { project: Project | null; book: Book; change: Change; open: (id: string) => void }) {
  const mine = book.shipments.filter(s => s.project === (project?.id ?? ''))
  const [name, setName] = useState<string | null>(null)
  const [failed, setFailed] = useState('')
  const full = book.shipments.length >= BOOK.shipments
  const wrong = name !== null && project ? nameProblem(book, name, project.id) : ''

  async function drafts() {
    setFailed('')
    try {
      await savePdf(mine.flatMap(s => documentsOf(s.deal).map(d => ({ doc: d.state.doc, draft: true }))), `${slug(project?.name ?? '') || 'project'}-documents-draft`)
    } catch { setFailed('The PDF could not be made. Reload the page and try again.') }
  }
  return (
    <Panel title={project?.name ?? 'No project'}>
      <div className="space-y-3 px-5 py-4">
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn-secondary" disabled={full} onClick={() => { change(b => addShipment(b, project?.id)); open('') }}><Plus className="h-4 w-4" aria-hidden />New shipment</button>
          {project && <button type="button" className="btn-secondary" disabled={!mine.length} onClick={drafts}><Download className="h-4 w-4" aria-hidden />All drafts of the project</button>}
          {project && name === null && <button type="button" className="btn-secondary" onClick={() => setName(project.name)}>Rename</button>}
          {project && <button type="button" className="btn-secondary" onClick={() => { if (window.confirm(`Delete the project “${project.name}”? Its shipments stay, under “No project”.`)) change(b => removeProject(b, project.id)) }}>Delete project</button>}
        </div>
        {project && name !== null && (
          <form className="flex max-w-md flex-wrap items-end gap-2" onSubmit={e => { e.preventDefault(); if (!wrong) { change(b => renameProject(b, project.id, name)); setName(null) } }}>
            <div className="min-w-[12rem] flex-1"><Field label="New name" value={name} max={BOOK.name} onChange={setName} bad={!!wrong} help={wrong || undefined} /></div>
            <button type="submit" className="btn-primary" disabled={!!wrong}>Save</button>
            <button type="button" className="btn-secondary" onClick={() => setName(null)}>Cancel</button>
          </form>
        )}
        {!mine.length && <p className="text-sm text-slate-300">No shipments here yet. Start a new one, or move one here from its “Project” list.</p>}
        {failed && <p className="text-sm text-red-400" role="alert">{failed}</p>}
      </div>
      {mine.map(s => <Card key={s.id} s={s} current={s.id === book.current} projects={book.projects} change={change} open={open} />)}
    </Panel>
  )
}

/** `open('')` shows the shipment that is current by then; any other value makes that one current. */
export function Projects({ book, change, open }: { book: Book; change: Change; open: (id: string) => void }) {
  const [name, setName] = useState('')
  const [wrong, setWrong] = useState('')
  return (
    <div className="space-y-5">
      <Panel title="New project">
        <form className="flex max-w-xl flex-wrap items-end gap-2 px-5 py-4" onSubmit={e => {
          e.preventDefault()
          const why = nameProblem(book, name)
          setWrong(why)
          if (!why) { change(b => addProject(b, name)); setName('') }
        }}>
          <div className="min-w-[12rem] flex-1"><Field label="Project name" value={name} max={BOOK.name} onChange={v => { setName(v); setWrong('') }} bad={!!wrong} help={wrong || 'For example a customer, a season or an order. It is not printed in the documents.'} /></div>
          <button type="submit" className="btn-primary"><FolderPlus className="h-4 w-4" aria-hidden />Create project</button>
        </form>
      </Panel>
      {book.projects.map(p => <Group key={p.id} project={p} book={book} change={change} open={open} />)}
      {(!book.projects.length || book.shipments.some(s => !s.project)) && <Group project={null} book={book} change={change} open={open} />}
      {book.shipments.length >= BOOK.shipments && <p className="text-sm text-slate-300">There is room for {BOOK.shipments} shipments. Save to a file and delete the ones you no longer need.</p>}
    </div>
  )
}
