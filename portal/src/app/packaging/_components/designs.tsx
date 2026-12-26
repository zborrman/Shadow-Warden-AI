'use client'
// Gallery of ready designs, shown with the seller's own words. Data: lib/packDesigns.ts.
import { memo, useDeferredValue, useMemo, useState } from 'react'
import { placeArt } from '@/lib/packArt'
import { DESIGNS, DESIGN_GROUPS, compose, type Design, type DesignGroup, type Words } from '@/lib/packDesigns'
import { placeMarks } from '@/lib/packMarks'
import { MATERIALS, PACK_STYLES, flatOf, zones } from '@/lib/packStyles'
import { FoldView } from './fold'

export const EMPTY_WORDS: Words = { brand: 'Your brand', product: '', line: '' }

/** The package a design is shown on. */
const SHOWN = DESIGNS.map(d => {
  const material = MATERIALS.find(m => m.id === d.material)!, parts = PACK_STYLES.find(s => s.id === d.style)!.build(d.size, material.t)
  return { d, material, parts, zones: zones(parts, parts.map(flatOf)) }
})
// Drawers stand open a little; a carton looks best shut.
export const OPEN = new Set(['drawer', 'ribbon', 'gift', 'notch'])

const Card = memo(function Card({ at, words, on, onPick }: { at: number; words: Words; on: boolean; onPick: (d: Design) => void }) {
  const { d, material, parts, zones: z } = SHOWN[at]
  const { look, prints } = useMemo(() => {
    const c = compose(d, z, words)
    return { look: c.look, prints: [...placeArt(c.art, z), ...placeMarks(c.marks, z, 'bottom')] }
  }, [d, z, words])
  return (
    <button type="button" aria-pressed={on} onClick={() => onPick(d)}
            className={`flex h-full w-full flex-col rounded-lg border p-2 text-center text-xs text-slate-200 transition-colors hover:border-brand-400 ${on ? 'border-brand-400 ring-1 ring-brand-400' : 'border-white/[0.06]'}`}>
      <FoldView parts={parts} color={material.color} look={look} prints={prints} open={OPEN.has(d.style)} width={360} height={280} />
      <span className="mt-1 block text-sm font-medium text-slate-100">{d.name}</span>
      <span className="block text-slate-400">{PACK_STYLES.find(s => s.id === d.style)!.name}</span>
    </button>
  )
})

export function WordFields({ words, onChange, narrow = false }: { words: Words; onChange: (w: Words) => void; narrow?: boolean }) {
  const field = (k: keyof Words, label: string, max: number, hint?: string) => (
    <label className="block min-w-0 text-xs text-slate-400">{label}
      <input className="input mt-1 w-full" autoComplete="off" maxLength={max} placeholder={hint} value={words[k]} onChange={e => onChange({ ...words, [k]: e.target.value })} />
    </label>
  )
  return (
    <div className={`grid gap-3 ${narrow ? '' : 'sm:grid-cols-3'}`}>
      {field('brand', 'Brand', 40)}
      {field('product', 'Product', 60, 'As in the design')}
      {field('line', 'Short line', 60, 'As in the design')}
    </div>
  )
}

export function DesignGallery({ words, picked, onPick }: { words: Words; picked: string | null; onPick: (d: Design) => void }) {
  const [group, setGroup] = useState<DesignGroup | 'All'>('All')
  const shown = useDeferredValue(words)
  return (
    <>
      <div className="flex flex-wrap gap-1" role="group" aria-label="Filter designs">
        {(['All', ...DESIGN_GROUPS] as const).map(g => (
          <button key={g} type="button" className={group === g ? 'btn-primary' : 'btn-secondary'} aria-pressed={group === g} onClick={() => setGroup(g)}>{g === 'All' ? `All ${DESIGNS.length}` : g}</button>
        ))}
      </div>
      <ul className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-5">
        {DESIGNS.map((d, i) => (group === 'All' || d.group === group) && <li key={d.id}><Card at={i} words={shown} on={picked === d.id} onPick={onPick} /></li>)}
      </ul>
    </>
  )
}
