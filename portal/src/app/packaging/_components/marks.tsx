'use client'
// Catalogue of package marks and the print side of the blank. Data: lib/packMarks.ts.
import { useState } from 'react'
import { Trash2 } from 'lucide-react'
import { MARKS, MARKS_CHECKED, MM_MAX, minMm, type Chosen, type Mark, type MarkGroup, type Placed, type Rule, type Shape } from '@/lib/packMarks'
import { zoneKey, type Flat, type Part, type Pt, type Zone } from '@/lib/packStyles'
import { NumField, Pick, type Units } from './fields'

const GROUPS: MarkGroup[] = ['Handling', 'Recycling', 'Regulatory', 'Seller data', 'Licensed logos']
const RULE: Record<Rule, [string, string]> = {
  info: ['General information', 'text-slate-400'], applies: ['Only if it applies', 'text-amber-400'], licence: ['Licence needed', 'text-red-400'],
}
export type Where = 'top' | 'middle' | 'bottom'
const path = (pts: Pt[], closed: boolean) => pts.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(2)} ${y.toFixed(2)}`).join('') + (closed ? 'Z' : '')

function Art({ shapes }: { shapes: Shape[] }) {
  return (
    <>
      {shapes.map((s, i) => s.k === 'text'
        ? <text key={i} x={s.x} y={s.y} fontSize={s.size} fontWeight={600} fontFamily="Arial, sans-serif" textAnchor="middle" fill="currentColor">{s.text}</text>
        : s.k === 'fill' ? <path key={i} d={path(s.pts, true)} fill="currentColor" />
          : <path key={i} d={path(s.pts, !!s.closed)} fill="none" stroke="currentColor" strokeWidth={s.w} />)}
    </>
  )
}
const markOf = (id: string) => MARKS.find(m => m.id === id)!

export function MarkCatalogue({ chosen, onChange, zones, placed, units, big, where, onWhere }: {
  chosen: Chosen[]; onChange: (c: Chosen[]) => void; zones: Zone[]; placed: Placed[]; units: Units
  /** Shipping boxes start with large handling marks. */
  big: boolean
  where: Where; onWhere: (w: Where) => void
}) {
  const [group, setGroup] = useState<MarkGroup>('Handling')
  const add = (m: Mark) => onChange([...chosen, {
    key: Math.max(0, ...chosen.map(c => c.key)) + 1, id: m.id, value: m.text?.[1] ?? '', zone: null,
    mm: m.group === 'Handling' ? (big ? 50 : 12) : m.mm,
  }])
  const patch = (key: number, p: Partial<Chosen>) => onChange(chosen.map(c => (c.key === key ? { ...c, ...p } : c)))
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-1" role="group" aria-label="Filter marks">
        {GROUPS.map(g => <button key={g} type="button" className={group === g ? 'btn-primary' : 'btn-secondary'} aria-pressed={group === g} onClick={() => setGroup(g)}>{g}</button>)}
      </div>
      <ul className="grid grid-cols-2 gap-2 sm:grid-cols-3 xl:grid-cols-4">
        {MARKS.filter(m => m.group === group).map(m => (
          <li key={m.id}>
            <button type="button" onClick={() => add(m)} aria-label={`Add ${m.name}`} className="flex h-full w-full flex-col items-center gap-1 rounded-lg border border-white/[0.06] p-3 text-center text-xs text-slate-200">
              <svg viewBox={`-2 -2 ${m.w + 4} 104`} className="h-14 max-w-full" aria-hidden><Art shapes={m.art(m.text?.[1] ?? '')} /></svg>
              <span className="font-medium">{m.name}</span>
              <span className={RULE[m.rule][1]}>{RULE[m.rule][0]}</span>
            </button>
          </li>
        ))}
      </ul>

      {chosen.length > 0 && (
        <>
          <ul className="space-y-3" aria-label="Marks on this package">
            {chosen.map(c => {
              const m = markOf(c.id), spot = placed.find(p => p.key === c.key)
              return (
                <li key={c.key} className="space-y-2 rounded-lg border border-white/[0.06] p-3">
                  <div className="flex items-start justify-between gap-3">
                    <p className="text-sm text-slate-100"><span className="font-medium">{m.name}</span> <span className={`text-xs ${RULE[m.rule][1]}`}>{RULE[m.rule][0]}</span></p>
                    <button type="button" className="btn-secondary" aria-label={`Remove ${m.name}`} onClick={() => onChange(chosen.filter(x => x.key !== c.key))}><Trash2 width={16} height={16} aria-hidden /></button>
                  </div>
                  <p className="text-xs text-slate-400">{m.note}</p>
                  <div className="grid gap-2 sm:grid-cols-3">
                    <NumField label="Height" kind="len" units={units} value={c.mm} onChange={v => patch(c.key, { mm: v })} min={minMm(m)} max={MM_MAX} />
                    <Pick label="Panel" value={zones.some(z => zoneKey(z) === c.zone) ? c.zone! : ''} onChange={v => patch(c.key, { zone: v || null })}
                          options={[['', 'Best panel'], ...zones.map((z, i): [string, string] => [zoneKey(z), `Panel ${i + 1}`])]} />
                    {m.text && (
                      <label className="block text-xs text-slate-400">{m.text[0]}
                        <input className="input mt-1 w-full" maxLength={24} value={c.value} onChange={e => patch(c.key, { value: e.target.value })} />
                      </label>
                    )}
                  </div>
                  {spot && !spot.fits && <p className="text-xs text-red-400" role="status">Does not fit on this panel. Make it smaller or pick another panel.</p>}
                </li>
              )
            })}
          </ul>
          <Pick label="Place on the panel" value={where} onChange={v => onWhere(v as Where)} options={[['top', 'Top'], ['middle', 'Middle'], ['bottom', 'Bottom']]} />
        </>
      )}
      <p className="text-xs text-slate-400">
        You decide whether you may use a mark: a wrong CE, recycling or food mark can break the law. The drawings are simplified, so give the printer the official artwork. Rules checked on {MARKS_CHECKED}. ISO 780 marks are normally 100, 150 or 200 mm high, and smaller on small packs. Dangerous goods labels are not included.
      </p>
    </div>
  )
}

/** The outside of every blank, with numbered panels and the marks in place. */
export function PrintView({ parts, flats, zones, placed, fill }: { parts: Part[]; flats: Flat[]; zones: Zone[]; placed: Placed[]; fill: string }) {
  return (
    <div className={parts.length > 1 ? 'grid gap-4 md:grid-cols-2' : ''}>
      {parts.map((p, i) => {
        const f = flats[i], m = Math.max(f.width, f.height) * 0.02, fs = Math.max(f.width, f.height) / 32
        const here = placed.filter(x => zones[x.zone].part === i)
        return (
          <figure key={i} className="space-y-2">
            <svg viewBox={`${-m} ${-m} ${f.width + 2 * m} ${f.height + 2 * m}`} className="mx-auto block h-auto max-h-[28rem] w-full rounded-md" style={{ background: fill, color: '#1c1917' }}
                 role="img" aria-label={`${p.name}, print side: ${here.length} marks`}>
              <g transform={`translate(${f.width} 0) scale(-1 1)`} fill="none" stroke="#3b2a1a" strokeWidth={1.2}>
                {f.crease.map((s, j) => <line key={`c${j}`} x1={s[0]} y1={s[1]} x2={s[2]} y2={s[3]} strokeDasharray="6 4" vectorEffect="non-scaling-stroke" />)}
                {f.cut.map((s, j) => <line key={j} x1={s[0]} y1={s[1]} x2={s[2]} y2={s[3]} vectorEffect="non-scaling-stroke" />)}
              </g>
              {zones.map((z, j) => {
                if (z.part !== i) return null
                const xs = z.poly.map(q => q[0]), ys = z.poly.map(q => q[1])
                return <text key={j} x={Math.min(...xs) + fs * 0.8} y={Math.min(...ys) + fs * 1.3} fontSize={fs} fill="#1d4ed8" fontWeight={600}>{j + 1}</text>
              })}
              {here.map(x => {
                const o = x.at([0, 0]), u = x.at([1, 0]), v = x.at([0, 1])
                return <g key={x.key} transform={`matrix(${u[0] - o[0]} ${u[1] - o[1]} ${v[0] - o[0]} ${v[1] - o[1]} ${o[0]} ${o[1]})`}><Art shapes={x.shapes} /></g>
              })}
            </svg>
            <figcaption className="text-center text-xs text-slate-400">{p.name}, seen from the outside. Numbers name the panels and are not printed.</figcaption>
          </figure>
        )
      })}
    </div>
  )
}
