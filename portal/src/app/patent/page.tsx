'use client'
// R8.5e: US patents for Amazon sellers. A worksheet, not a search service: nothing the
// seller types leaves the browser (no fetch, no API, no AI). Patent search opens Google
// Patents or the USPTO in a new tab. Facts and sources: docs/us-patent-screen-plan.md.
import { useState } from 'react'
import { ExternalLink, Plus, Trash2 } from 'lucide-react'
import { TopBar } from '@/components/layout/TopBar'
import { Panel, Row } from '@/components/ui/settings'
import { fmt, useUi } from '@/lib/ui-i18n'
import {
  FEES, FEES_CHECKED, FEES_SOURCE, PPUBS_URL, chartCsv, googlePatentsUrl, parseDay,
  provisionalDates, termEnd, type Element, type Mark,
} from '@/lib/patent'

const TYPES = [
  { name: 'Utility patent', protects: 'How the product works: its mechanism, structure or method',
    term: '20 years from the US filing date', apex: 'Yes' },
  { name: 'Design patent', protects: 'How the product looks: its shape and surface ornament',
    term: '15 years from grant if filed on or after 13 May 2015; 14 years if filed earlier', apex: 'No — use Amazon’s Report Infringement form' },
  { name: 'Provisional application', protects: 'Holds a filing date and lets you mark the product “Patent Pending”. Utility inventions only: there is no provisional application for a design.',
    term: '12 months, and it cannot be extended', apex: 'No' },
]

function useDay() {
  const { lang } = useUi()
  return (d: Date) => d.toLocaleDateString(lang, { timeZone: 'UTC', year: 'numeric', month: 'long', day: 'numeric' })
}

function Deadline() {
  const { t } = useUi()
  const day = useDay()
  const [filed, setFiled] = useState('')
  const d = parseDay(filed)
  const r = d && provisionalDates(d)
  return (
    <Panel title={t('Provisional deadline')}>
      <Row label={t('Provisional filing date')} htmlFor="pv-filed"
           help={t('If that day is a Saturday, Sunday or US federal holiday, the deadline moves to the next business day.')}>
        <div className="space-y-2">
          <input id="pv-filed" type="date" className="input w-full" value={filed} onChange={e => setFiled(e.target.value)} />
          {r && <p className="text-sm text-amber-200" role="status">
            {fmt(t('File the non-provisional application by {date}. Brief an attorney by {start}, about month 10.'),
              { date: day(r.due), start: day(r.brief) })}
          </p>}
        </div>
      </Row>
    </Panel>
  )
}

function TermEnd() {
  const { t } = useUi()
  const day = useDay()
  const [kind, setKind] = useState<'utility' | 'design'>('utility')
  const [from, setFrom] = useState('')
  const d = parseDay(from)
  return (
    <Panel title={t('When does a patent end?')}>
      <Row label={t('Filing date (utility) or grant date (design)')} htmlFor="term-from"
           help={t('Patent term adjustment can extend it, and an unpaid maintenance fee can end a utility patent early. Check the patent’s status at the USPTO before relying on this date.')}>
        <div className="space-y-2">
          <div className="grid grid-cols-2 gap-2">
            <select aria-label={t('Type')} className="input w-full" value={kind}
                    onChange={e => setKind(e.target.value as 'utility' | 'design')}>
              <option value="utility">{t('Utility patent')}</option>
              <option value="design">{t('Design patent')}</option>
            </select>
            <input id="term-from" type="date" className="input w-full" value={from} onChange={e => setFrom(e.target.value)} />
          </div>
          {kind === 'design' && <p className="text-xs text-slate-400">{t('A design granted before 13 May 2015 is counted at 14 years. One granted later is counted at 15, but if it was filed before that date it is 14.')}</p>}
          {d && <p className="text-sm text-slate-200" role="status">
            {fmt(t('It ends no later than about {date}.'), { date: day(termEnd(kind, d)) })}
          </p>}
        </div>
      </Row>
    </Panel>
  )
}

function Fees() {
  const { lang, t } = useUi()
  const usd = (n: number) => n.toLocaleString(lang, { style: 'currency', currency: 'USD', maximumFractionDigits: 0 })
  const checked = new Date(`${FEES_CHECKED}T00:00:00Z`).toLocaleDateString(lang, { timeZone: 'UTC', dateStyle: 'long' })
  return (
    <Panel title={t('USPTO fees')}>
      <div className="overflow-x-auto px-5 py-4">
        <table className="w-full text-sm">
          <thead className="text-start text-xs text-slate-400">
            <tr><th className="py-1 pe-3 font-medium">{t('Fee')}</th><th className="py-1 pe-3 font-medium">{t('Standard')}</th>
              <th className="py-1 pe-3 font-medium">{t('Small entity')}</th><th className="py-1 font-medium">{t('Micro entity')}</th></tr>
          </thead>
          <tbody className="text-slate-200">
            {FEES.map(f => (
              <tr key={f.code} className="border-t border-white/[0.06]">
                <td className="py-2 pe-3">{t(f.label)} <span className="text-xs text-slate-400">({f.code})</span></td>
                {f.usd.map((n, i) => <td key={i} className="py-2 pe-3 tabular-nums"><bdi>{usd(n)}</bdi></td>)}
              </tr>
            ))}
          </tbody>
        </table>
        <p className="mt-3 text-xs text-slate-400">
          {fmt(t('From the USPTO fee schedule, checked on {date}. Fees change; confirm them at uspto.gov before you pay.'), { date: checked })}{' '}
          <a href={FEES_SOURCE} target="_blank" rel="noopener noreferrer" className="text-brand-400 hover:underline">uspto.gov</a>
        </p>
      </div>
    </Panel>
  )
}

const BLANK: Element = { claim: '', product: '', mark: 'unsure' }

function ClaimChart() {
  const { lang, t } = useUi()
  const [patent, setPatent] = useState('')
  const [rows, setRows] = useState<Element[]>([{ ...BLANK }, { ...BLANK }, { ...BLANK }])
  const set = (i: number, p: Partial<Element>) => setRows(rs => rs.map((r, j) => (j === i ? { ...r, ...p } : r)))
  const filled = rows.filter(r => r.claim.trim())
  const yes = filled.filter(r => r.mark === 'yes').length
  const no = filled.filter(r => r.mark === 'no').length
  const marks: [Mark, string][] = [['yes', 'Yes'], ['no', 'No'], ['unsure', 'Unsure']]

  const download = () => {
    const blob = new Blob([chartCsv(patent.trim(), filled)], { type: 'text/csv;charset=utf-8' })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = `claim-chart-${patent.replace(/[^0-9A-Za-z]/g, '') || 'patent'}.csv`
    a.click()
    URL.revokeObjectURL(a.href)
  }

  return (
    <Panel title={t('Claim chart worksheet')}>
      <div className="space-y-3 px-5 py-4">
        <p className="text-sm text-slate-300">{t('Copy each element of one independent claim from the patent, then say whether your product has it.')}</p>
        <label className="block text-xs text-slate-400">{t('Patent number')}
          <input className="input mt-1 w-full sm:w-60" value={patent} maxLength={20} placeholder="US 11,234,567"
                 onChange={e => setPatent(e.target.value)} />
        </label>
        <ol className="space-y-3">
          {rows.map((r, i) => (
            <li key={i} className="grid gap-2 rounded-lg border border-white/[0.06] p-3 sm:grid-cols-[2rem_1fr_1fr_auto_auto] sm:items-start">
              <span className="text-xs tabular-nums text-slate-400 sm:pt-2">{i + 1}.</span>
              <textarea aria-label={`${t('Claim element')} ${i + 1}`} placeholder={t('Claim element')} rows={2} maxLength={1000}
                        className="input w-full" value={r.claim} onChange={e => set(i, { claim: e.target.value })} />
              <textarea aria-label={`${t('Your product')} ${i + 1}`} placeholder={t('Your product')} rows={2} maxLength={1000}
                        className="input w-full" value={r.product} onChange={e => set(i, { product: e.target.value })} />
              <select aria-label={`${t('Present?')} ${i + 1}`} className="input" value={r.mark}
                      onChange={e => set(i, { mark: e.target.value as Mark })}>
                {marks.map(([v, l]) => <option key={v} value={v}>{t(l)}</option>)}
              </select>
              <button type="button" className="btn-secondary" aria-label={`${t('Remove')} ${i + 1}`} disabled={rows.length === 1}
                      onClick={() => setRows(rs => rs.filter((_, j) => j !== i))}>
                <Trash2 width={16} height={16} aria-hidden />
              </button>
            </li>
          ))}
        </ol>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn-secondary" disabled={rows.length >= 30} onClick={() => setRows(rs => [...rs, { ...BLANK }])}>
            <Plus width={16} height={16} aria-hidden /> {t('Add element')}
          </button>
          <button type="button" className="btn-primary" disabled={!filled.length} onClick={download}>{t('Download CSV')}</button>
        </div>
        {filled.length > 0 && (
          <div role="status" className="space-y-1 text-sm">
            <p className="text-slate-200">{fmt(t('{n} of {total} elements marked as present.'),
              { n: yes.toLocaleString(lang), total: filled.length.toLocaleString(lang) })}</p>
            {yes === filled.length && <p className="text-amber-200">{t('Every element is marked as present. Show this chart to a patent attorney before you sell.')}</p>}
            {no > 0 && <p className="text-slate-300">{fmt(t('Marked as absent: {n}. A missing element usually means no literal infringement, but a court can still find an equivalent, so this is not a clearance.'), { n: no.toLocaleString(lang) })}</p>}
          </div>
        )}
      </div>
    </Panel>
  )
}

function Search() {
  const { t } = useUi()
  const [words, setWords] = useState('')
  const link = 'inline-flex items-center gap-1 text-sm text-brand-400 hover:underline'
  return (
    <Panel title={t('Search US patents')}>
      <Row label={t('Technical words, in English')} htmlFor="pt-words"
           help={t('These open in a new tab. Your words go to that site, not to us.')}>
        <div className="space-y-2">
          <input id="pt-words" className="input w-full" value={words} maxLength={200} placeholder="collapsible silicone bottle valve"
                 onChange={e => setWords(e.target.value)} />
          <div className="flex flex-wrap gap-x-4 gap-y-1">
            {words.trim()
              ? <a className={link} href={googlePatentsUrl(words)} target="_blank" rel="noopener noreferrer">
                  {t('Open Google Patents')} <ExternalLink width={12} height={12} aria-hidden /></a>
              : <span className="text-sm text-slate-400">{t('Open Google Patents')}</span>}
            <a className={link} href={PPUBS_URL} target="_blank" rel="noopener noreferrer">
              {t('Open USPTO Patent Public Search')} <ExternalLink width={12} height={12} aria-hidden /></a>
          </div>
        </div>
      </Row>
    </Panel>
  )
}

export default function PatentPage() {
  const { t } = useUi()
  return (
    <>
      <TopBar title="US Patents" />
      <div className="max-w-4xl space-y-5 p-6">
        <Panel title={t('US patents for Amazon sellers')}>
          <p className="px-5 py-4 text-sm text-slate-300">
            {t('A worksheet for the patent questions an Amazon seller meets. It runs in your browser; nothing you type is sent to us. It is general information, not legal advice: whether a product is free to sell, or can be patented, is for a USPTO-registered patent attorney or agent to decide.')}
          </p>
        </Panel>
        <Panel title={t('Patent types')}>
          {/* Below 640px a four-column table does not fit: the same rows as cards. */}
          <dl className="divide-y divide-white/[0.06] sm:hidden">
            {TYPES.map(r => (
              <div key={r.name} className="space-y-1 px-5 py-4 text-sm">
                <dt className="font-medium text-slate-100">{t(r.name)}</dt>
                <dd className="text-slate-300">{t(r.protects)}</dd>
                <dd className="text-slate-300"><span className="text-xs text-slate-400">{t('How long it lasts')}: </span>{t(r.term)}</dd>
                <dd className="text-slate-300"><span className="text-xs text-slate-400">{t('Usable in Amazon APEX')}: </span>{t(r.apex)}</dd>
              </div>
            ))}
          </dl>
          <div className="hidden overflow-x-auto px-5 py-4 sm:block">
            <table className="w-full text-sm">
              <thead className="text-start text-xs text-slate-400">
                <tr>{['Type', 'What it protects', 'How long it lasts', 'Usable in Amazon APEX'].map(h =>
                  <th key={h} className="py-1 pe-3 font-medium">{t(h)}</th>)}</tr>
              </thead>
              <tbody className="align-top text-slate-200">
                {TYPES.map(r => (
                  <tr key={r.name} className="border-t border-white/[0.06]">
                    <td className="py-2 pe-3 font-medium">{t(r.name)}</td><td className="py-2 pe-3">{t(r.protects)}</td>
                    <td className="py-2 pe-3">{t(r.term)}</td><td className="py-2">{t(r.apex)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
        <Panel title={t('Amazon Patent Evaluation Express (APEX)')}>
          <div className="space-y-2 px-5 py-4 text-sm text-slate-300">
            <p>{t('A neutral patent attorney chosen by Amazon compares one claim of a US utility patent with the accused listings. The patent owner and each seller who takes part deposit $4,000 with the evaluator; the winner’s deposit is returned. A seller who does not take part has the listing removed.')}</p>
            <p>{t('Only a US patent counts on amazon.com. A patent granted in China or elsewhere gives no rights in the United States, and a factory listing on Alibaba says nothing about US patents.')}</p>
          </div>
        </Panel>
        <Search />
        <ClaimChart />
        <Deadline />
        <TermEnd />
        <Fees />
      </div>
    </>
  )
}
