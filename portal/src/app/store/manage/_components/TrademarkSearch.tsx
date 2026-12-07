'use client'
// Trademark search helpers. English only (owner, 2026-12-05).
//
// The USPTO has no keyword-search API and tmsearch.uspto.gov may not be driven by a
// program, so this does two things around it: it writes the query strings you paste
// there yourself, then looks up the serial numbers you found through the USPTO's TSDR
// record service. Technical signals only, never legal advice (SP-06).
import { useRef, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { Check, Copy, ExternalLink, FileUp, Loader2, Search } from 'lucide-react'
import clsx from 'clsx'
import { Button } from '@/components/ui'
import { errorMessage, storeApi, type Store, type TmCandidateRow } from '@/lib/storeApi'
import { TextInput } from './fields'
import { Section } from './TrademarkPanels'
import { parseTable } from './CatalogCheckTab'

const MAX_CANDIDATES = 10

const LEVEL: Record<NonNullable<TmCandidateRow['overlap_level']>, { label: string; tone: string }> = {
  HIGH: { label: 'High', tone: 'border-red-500/40 text-red-300' },
  MEDIUM: { label: 'Medium', tone: 'border-amber-400/40 text-amber-300' },
  LOW: { label: 'Low', tone: 'border-white/10 text-slate-300' },
  DEAD_MARK: { label: 'Not live', tone: 'border-white/10 text-slate-500' },
}

function classList(text: string): number[] {
  return Array.from(new Set(text.split(/[\s,;]+/).filter(Boolean).map(Number)))
}
const badClasses = (text: string) => classList(text).some(n => !Number.isInteger(n) || n < 1 || n > 45)
const wordList = (text: string) => text.split(/[,;\n]+/).map(w => w.trim()).filter(Boolean)

/** Serial numbers from a pasted list: 8 digits each, in order, no repeats. */
export function serialsFrom(text: string): string[] {
  const out: string[] = []
  for (const tok of text.split(/[\s,;]+/)) {
    const d = tok.replace(/\D/g, '')
    if (d.length === 8 && !out.includes(d)) out.push(d)
  }
  return out
}

/** The Serial Number column of a tmsearch CSV export, read in the browser. */
export function serialsFromCsv(text: string): string[] {
  const rows = parseTable(text)
  const key = rows.length ? Object.keys(rows[0]).find(k => /serial/i.test(k)) : undefined
  return key ? serialsFrom(rows.map(r => r[key] ?? '').join('\n')) : []
}

export function TrademarkSearch({ store }: { store: Store }) {
  const [brand, setBrand] = useState('')
  const [classes, setClasses] = useState('')
  const [goods, setGoods] = useState('')
  const [design, setDesign] = useState('')
  const [live, setLive] = useState(true)
  const [copied, setCopied] = useState('')
  const [ids, setIds] = useState('')
  const fileRef = useRef<HTMLInputElement>(null)

  const build = useMutation({
    mutationFn: () => storeApi.tmBuildQueries(store.id, {
      brand_name: brand.trim(), nice_classes: classList(classes), coordinated_classes: [],
      goods_keywords: wordList(goods), design_codes: wordList(design), live_only: live,
    }),
    onError: e => toast.error(errorMessage(e)),
  })
  const serials = serialsFrom(ids)
  const check = useMutation({
    mutationFn: () => storeApi.tmCheckCandidates(store.id, {
      candidate_brand: brand.trim(), candidate_classes: classList(classes),
      identifiers: serials.slice(0, MAX_CANDIDATES),
    }),
    onError: e => toast.error(errorMessage(e)),
  })

  const classesBad = badClasses(classes)
  const canBuild = brand.trim() !== '' && !classesBad && !build.isPending

  async function copy(id: string, text: string) {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(id)
      setTimeout(() => setCopied(c => (c === id ? '' : c)), 1500)
    } catch { toast.error('Copy is blocked here. Select the text and copy it by hand.') }
  }

  async function onFile(file: File | undefined) {
    if (!file) return
    if (file.size > 2_000_000) { toast.error('That file is over 2 MB.'); return }
    const found = serialsFromCsv(await file.text())
    if (!found.length) { toast.error('No Serial Number column found. Export a CSV from tmsearch, or paste the numbers.'); return }
    setIds(found.slice(0, MAX_CANDIDATES).join('\n'))
    if (found.length > MAX_CANDIDATES) toast(`Only the first ${MAX_CANDIDATES} serials were taken.`)
  }

  const result = check.data
  return (
    <>
      <Section title="Trademark search: query builder"
        hint="Writes search strings for the USPTO's own tool. We never send anything to it: you paste the string there.">
        <div className="grid gap-3 sm:grid-cols-2">
          <TextInput label="Brand name" value={brand} maxLength={120} onChange={e => setBrand(e.target.value)} placeholder="Photon Skies" />
          <TextInput label="Nice classes" value={classes} onChange={e => setClasses(e.target.value)}
            placeholder="9, 42" error={classesBad ? 'Numbers from 1 to 45' : undefined} />
          <TextInput label="Goods or services (optional)" value={goods} onChange={e => setGoods(e.target.value)} placeholder="software, apps" />
          <TextInput label="Design code (optional)" value={design} onChange={e => setDesign(e.target.value)} placeholder="26.17.13" />
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <label className="flex items-center gap-2 text-sm text-slate-300">
            <input type="checkbox" checked={live} onChange={e => setLive(e.target.checked)} /> Live marks only
          </label>
          <a href="https://tmdesigncodes.uspto.gov/" target="_blank" rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-xs text-brand-400 hover:underline">
            Find a design code <ExternalLink className="h-3 w-3" aria-hidden />
          </a>
          <Button type="button" className="ml-auto" disabled={!canBuild} onClick={() => build.mutate()}>
            {build.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />} Build queries
          </Button>
        </div>
        {build.data && (
          <div className="space-y-3">
            {build.data.queries.map(q => (
              <div key={q.id} className="rounded-lg border border-white/10 p-3">
                <div className="mb-1 flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold text-slate-100">{q.label}</span>
                  <span className="ml-auto flex gap-1">
                    <Button type="button" variant="ghost" onClick={() => copy(q.id, q.query)} aria-label={`Copy query: ${q.label}`}>
                      {copied === q.id ? <Check className="h-4 w-4" /> : <Copy className="h-4 w-4" />} {copied === q.id ? 'Copied' : 'Copy'}
                    </Button>
                    <a href={build.data.launcher_url} target="_blank" rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 px-2 text-xs text-brand-400 hover:underline">
                      Open tmsearch <ExternalLink className="h-3 w-3" aria-hidden />
                    </a>
                  </span>
                </div>
                <code className="block break-all rounded bg-black/20 p-2 font-mono text-xs text-slate-200">{q.query}</code>
              </div>
            ))}
            {build.data.warnings.map(w => <p key={w} className="text-xs text-amber-300">{w}</p>)}
            <p className="text-xs text-slate-500">
              Paste a string into tmsearch.uspto.gov (Expert Mode), then copy the serial numbers you find into the box below.
              {' '}{build.data.note}
            </p>
          </div>
        )}
      </Section>

      <Section title="Trademark search: check the marks you found"
        hint={`Paste up to ${MAX_CANDIDATES} serial numbers, or load a CSV exported from tmsearch. Each is looked up in the USPTO record (TSDR) and compared with your name and classes.`}>
        <div>
          <label htmlFor="tm-ids" className="mb-1 block text-xs font-medium text-slate-400">Serial numbers</label>
          <textarea id="tm-ids" rows={3} value={ids} onChange={e => setIds(e.target.value)} spellCheck={false}
            placeholder={'97123456\n90000001'}
            className="w-full rounded-lg border border-white/10 bg-transparent p-2 font-mono text-sm text-slate-100" />
          <p className="mt-1 text-xs text-slate-500">
            {serials.length} valid{serials.length > MAX_CANDIDATES ? `; only the first ${MAX_CANDIDATES} are checked` : ''}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input ref={fileRef} type="file" accept=".csv,.tsv,.txt" className="sr-only" aria-label="Load a CSV exported from tmsearch"
            onChange={e => { onFile(e.target.files?.[0]); e.target.value = '' }} />
          <Button type="button" variant="ghost" onClick={() => fileRef.current?.click()}>
            <FileUp className="h-4 w-4" /> Load CSV
          </Button>
          <Button type="button" className="ml-auto" disabled={!brand.trim() || classesBad || serials.length === 0 || check.isPending}
            onClick={() => check.mutate()}>
            {check.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />} Check in USPTO records
          </Button>
        </div>
        {!brand.trim() && serials.length > 0 && <p className="text-xs text-slate-500">Enter your brand name above to compare against.</p>}
        {result && (
          <div className="space-y-2">
            {result.quota_exceeded && (
              <p className="text-xs text-amber-300" role="status">
                The lookup allowance for this store is used up. Showing what was read; try again in {result.retry_after ?? 60} seconds.
              </p>
            )}
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="text-xs text-slate-500">
                  <tr><th className="py-1 pr-3">Serial</th><th className="pr-3">Mark</th><th className="pr-3">Status</th>
                    <th className="pr-3">Classes</th><th className="pr-3">Same name</th><th className="pr-3">Overlap</th><th /></tr>
                </thead>
                <tbody>
                  {result.results.map(r => {
                    const lvl = r.overlap_level ? LEVEL[r.overlap_level] : null
                    return (
                      <tr key={r.serial} className="border-t border-white/10 align-top">
                        <td className="py-2 pr-3 font-mono">{r.serial}</td>
                        <td className="pr-3 text-slate-100">{r.mark || (r.status === 'not_found' ? 'Not in the USPTO record' : '—')}</td>
                        <td className="pr-3 text-slate-400">{r.status_text || (r.status === 'unavailable' ? 'Unavailable' : '—')}</td>
                        <td className="pr-3 font-mono text-slate-300">{r.classes_known ? r.classes?.join(', ') : '—'}</td>
                        <td className="pr-3">{r.exact_name_match ? 'Yes' : r.substring_overlap ? 'Part of it' : r.status === 'found' ? 'No' : '—'}</td>
                        <td className="pr-3">
                          {lvl && <span className={clsx('rounded border px-2 py-0.5 text-xs', lvl.tone)}>{lvl.label}</span>}
                        </td>
                        <td>
                          <a href={r.tsdr_url} target="_blank" rel="noopener noreferrer"
                            className="inline-flex items-center gap-1 text-xs text-brand-400 hover:underline">
                            USPTO record <ExternalLink className="h-3 w-3" aria-hidden />
                          </a>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
            <p className="text-xs text-slate-500">{result.note}</p>
          </div>
        )}
      </Section>
    </>
  )
}
