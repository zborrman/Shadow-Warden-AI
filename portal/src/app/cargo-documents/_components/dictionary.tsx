'use client'
// The dictionary of trade terms: search as you type, a topic filter and links between related terms.
// It works without a shipment and sends nothing. The words are in lib/tradeTerms.ts.
import { useDeferredValue, useId, useMemo, useRef, useState } from 'react'
import { Search, X } from 'lucide-react'
import { Panel } from '@/components/ui/settings'
import { DOCS, TERMS } from '@/lib/cargoDocs'
import { TOPICS, dictionary, look } from '@/lib/tradeTerms'

const ALL = dictionary(TERMS, DOCS)

export function Dictionary() {
  const [query, setQuery] = useState('')
  const [topic, setTopic] = useState('')
  const asked = useDeferredValue(query), id = useId(), box = useRef<HTMLInputElement>(null)
  const { found, typo } = useMemo(() => look(ALL, asked), [asked])
  const shown = topic ? found.filter(x => x.topic === topic) : found
  const go = (name: string) => { setTopic(''); setQuery(name); box.current?.focus(); box.current?.scrollIntoView({ block: 'center' }) }
  return (
    <Panel title="Dictionary of trade terms">
      <div className="space-y-3 px-5 py-4" role="search">
        <label htmlFor={id} className="block text-xs text-slate-400">Find a term, a short form or a word from its explanation</label>
        <div className="relative max-w-xl">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400" aria-hidden />
          <input ref={box} id={id} type="text" className="input w-full !px-10" value={query} maxLength={80} autoComplete="off" spellCheck={false} placeholder="B/L, demurrage, who pays freight"
                 onChange={e => setQuery(e.target.value)} onKeyDown={e => { if (e.key === 'Escape') setQuery('') }} />
          {query && <button type="button" className="absolute right-1 top-1/2 -translate-y-1/2 p-2 text-slate-400 hover:text-slate-200" aria-label="Clear the search" onClick={() => { setQuery(''); box.current?.focus() }}><X className="h-4 w-4" aria-hidden /></button>}
        </div>
        <div className="flex flex-wrap gap-1" role="group" aria-label="Topic">
          {['', ...TOPICS].map(t => (
            <button key={t} type="button" aria-pressed={topic === t} onClick={() => setTopic(t)}
                    className={`rounded-lg border px-2.5 py-1 text-xs ${topic === t ? 'border-brand-400/50 bg-brand-400/10 text-white' : 'border-white/10 text-slate-400 hover:text-slate-200'}`}>
              {t || 'All topics'} ({t ? found.filter(x => x.topic === t).length : found.length})
            </button>
          ))}
        </div>
        <p className="text-xs text-slate-400" role="status">
          {!shown.length ? '' : `${shown.length} ${shown.length === 1 ? 'term' : 'terms'}.`}{typo ? ' Nothing matches exactly, so these are the closest names.' : ''}
        </p>
        {!shown.length && (
          <p className="text-sm text-slate-300">
            {found.length ? 'Nothing in this topic. ' : 'No such term here. Try the full name or a shorter word. '}
            {!!found.length && <button type="button" className="underline" onClick={() => setTopic('')}>Show it in all topics</button>}
          </p>
        )}
      </div>
      <dl>
        {shown.map(x => (
          <div key={x.name} className="border-t border-white/[0.06] px-5 py-3 text-sm">
            <dt className="flex flex-wrap items-baseline justify-between gap-x-3">
              <span className="font-semibold text-slate-100">{x.name}{!!x.also.length && <span className="font-normal text-slate-400"> ({x.also.slice(0, 4).join(', ')})</span>}</span>
              <span className="text-xs text-slate-400">{x.topic}</span>
            </dt>
            <dd className="mt-1 max-w-3xl text-slate-300">
              {x.text}
              {!!x.see.length && <span className="mt-1 block text-xs text-slate-400">See also: {x.see.map((s, i) => <span key={s}>{i ? ', ' : ''}<button type="button" className="underline hover:text-slate-200" onClick={() => go(s)}>{s}</button></span>)}</span>}
            </dd>
          </div>
        ))}
      </dl>
      <p className="border-t border-white/[0.06] px-5 py-3 text-xs text-slate-400">Short explanations in our own words, for orientation. They are not legal or customs advice, and rules differ between countries.</p>
    </Panel>
  )
}
