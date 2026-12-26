'use client'
// Catalogue of package marks and the print side of the blank. Data: lib/packMarks.ts.
import { useId, useState } from 'react'
import { Trash2 } from 'lucide-react'
import { MARKS, MARKS_CHECKED, MM_MAX, minMm, type Chosen, type Mark, type MarkGroup, type Placed, type Rule } from '@/lib/packMarks'
import { inkOn, lookAt, ownSides, patternShapes, pitchOn, rgb, type Look, type Rgb } from '@/lib/packLook'
import { outlines, zoneKey, type Flat, type Part, type Pt, type Zone } from '@/lib/packStyles'
import { NumField, Pick, type Units } from './fields'
import { Drawing, path } from './shapes'

const GROUPS: MarkGroup[] = ['Handling', 'Recycling', 'Regulatory', 'Seller data', 'Licensed logos']
const RULE: Record<Rule, [string, string]> = {
  info: ['General information', 'text-slate-400'], applies: ['Only if it applies', 'text-amber-400'], licence: ['Licence needed', 'text-red-400'],
}
export type Where = 'top' | 'middle' | 'bottom'
const markOf = (id: string) => MARKS.find(m => m.id === id)!

export function MarkCatalogue({ chosen, onChange, zones, placed, units, big, where, onWhere, side }: {
  chosen: Chosen[]; onChange: (c: Chosen[]) => void; zones: Zone[]; placed: Placed[]; units: Units
  /** Shipping boxes start with large handling marks. */
  big: boolean
  where: Where; onWhere: (w: Where) => void
  /** New marks go here. Null is the best side. */
  side: string | null
}) {
  const [group, setGroup] = useState<MarkGroup>('Handling')
  const add = (m: Mark) => onChange([...chosen, {
    key: Math.max(0, ...chosen.map(c => c.key)) + 1, id: m.id, value: m.text?.[1] ?? '', zone: side,
    mm: m.group === 'Handling' ? (big ? 50 : 12) : m.mm,
  }])
  const patch = (key: number, p: Partial<Chosen>) => onChange(chosen.map(c => (c.key === key ? { ...c, ...p } : c)))
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-1" role="group" aria-label="Filter marks">
        {GROUPS.map(g => <button key={g} type="button" className={group === g ? 'btn-primary' : 'btn-secondary'} aria-pressed={group === g} onClick={() => setGroup(g)}>{g}</button>)}
      </div>
      <ul className="grid grid-cols-2 gap-2 sm:grid-cols-3">
        {MARKS.filter(m => m.group === group).map(m => (
          <li key={m.id}>
            <button type="button" onClick={() => add(m)} aria-label={`Add ${m.name}`} className="flex h-full w-full flex-col items-center gap-1 rounded-lg border border-white/[0.06] p-3 text-center text-xs text-slate-200">
              <svg viewBox={`-2 -2 ${m.w + 4} 104`} className="h-14 max-w-full" aria-hidden><Drawing shapes={m.art(m.text?.[1] ?? '')} /></svg>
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
                  <div className="grid gap-2 sm:grid-cols-2">
                    <NumField label="Height" kind="len" units={units} value={c.mm} onChange={v => patch(c.key, { mm: v })} min={minMm(m)} max={MM_MAX} />
                    <Pick label="Side" value={zones.some(z => zoneKey(z) === c.zone) ? c.zone! : ''} onChange={v => patch(c.key, { zone: v || null })}
                          options={[['', 'Best side'], ...zones.map((z): [string, string] => [zoneKey(z), z.name])]} />
                    {m.text && (
                      <label className="block text-xs text-slate-400">{m.text[0]}
                        <input className="input mt-1 w-full" maxLength={24} value={c.value} onChange={e => patch(c.key, { value: e.target.value })} />
                      </label>
                    )}
                  </div>
                  {spot && !spot.fits && <p className="text-xs text-red-400" role="status">Does not fit on this side. Make it smaller or pick another side.</p>}
                </li>
              )
            })}
          </ul>
          <Pick label="Place on the side" value={where} onChange={v => onWhere(v as Where)} options={[['top', 'Top'], ['middle', 'Middle'], ['bottom', 'Bottom']]} />
        </>
      )}
      <p className="text-xs text-slate-400">
        You decide whether you may use a mark: a wrong CE, recycling or food mark can break the law. The drawings are simplified, so give the printer the official artwork. Rules checked on {MARKS_CHECKED}. ISO 780 marks are normally 100, 150 or 200 mm high, and smaller on small packs. Dangerous goods labels are not included.
      </p>
    </div>
  )
}

/** The outside of every blank, with named sides and the print in place. A click picks a side. */
export function PrintView({ parts, flats, zones, placed, board, look, side, onSide }: { parts: Part[]; flats: Flat[]; zones: Zone[]; placed: Placed[]; board: Rgb; look: Look; side: string | null; onSide: (s: string) => void }) {
  const id = useId(), inkOf = (l: Look) => inkOn(l.outside ? rgb(l.outside) : board), ink = inkOf(look)
  const d = (loops: Pt[][]) => loops.map(l => path(l, true)).join('')
  return (
    <div className={parts.length > 1 ? 'grid gap-4 md:grid-cols-2' : ''}>
      {parts.map((p, i) => {
        const f = flats[i], m = Math.max(f.width, f.height) * 0.02, fs = Math.max(f.width, f.height) / 32
        const here = placed.filter(x => x.part === i)
        return (
          <figure key={i} className="space-y-2">
            <svg viewBox={`${-m} ${-m} ${f.width + 2 * m} ${f.height + 2 * m}`} className="mx-auto block h-auto max-h-[32rem] w-full" style={{ color: ink }}
                 role="img" aria-label={`${p.name}, print side: ${here.length} pieces of print`}>
              <path transform={`translate(${f.width} 0) scale(-1 1)`} d={d(outlines(p))} fill={`rgb(${board.join(',')})`} fillRule="evenodd" />
              {(look.outside || look.pattern !== 'none') && (
                <g transform={`translate(${f.width} 0) scale(-1 1)`}>
                  <clipPath id={`${id}${i}`}><path d={d(outlines(p))} clipRule="evenodd" /></clipPath>
                  {look.outside && <path d={d(outlines(p))} fill={look.outside} fillRule="evenodd" />}
                  <path d={d(patternShapes(look.pattern, f, pitchOn(look, f)))} fill={look.accent} clipPath={`url(#${id}${i})`} />
                </g>
              )}
              {ownSides(look, zones, i).map((s, j) => (
                <g key={`s${j}`}>
                  <clipPath id={`${id}${i}s${j}`}><path d={d(s.region)} clipRule="evenodd" /></clipPath>
                  <path d={d(s.region)} fill={s.look.outside ?? `rgb(${board.join(',')})`} fillRule="evenodd" />
                  <g clipPath={`url(#${id}${i}s${j})`}><path transform={`translate(${f.width} 0) scale(-1 1)`} d={d(patternShapes(s.look.pattern, f, pitchOn(s.look, f)))} fill={s.look.accent} /></g>
                </g>
              ))}
              <g transform={`translate(${f.width} 0) scale(-1 1)`} fill="none" stroke={ink === '#ffffff' ? '#94a3b8' : '#3b2a1a'} strokeWidth={1.2}>
                {f.crease.map((s, j) => <line key={`c${j}`} x1={s[0]} y1={s[1]} x2={s[2]} y2={s[3]} strokeDasharray="6 4" vectorEffect="non-scaling-stroke" />)}
                {f.cut.map((s, j) => <line key={j} x1={s[0]} y1={s[1]} x2={s[2]} y2={s[3]} vectorEffect="non-scaling-stroke" />)}
              </g>
              {here.map((x, j) => {
                const o = x.at([0, 0]), u = x.at([1, 0]), v = x.at([0, 1])
                return <g key={`p${j}`} transform={`matrix(${u[0] - o[0]} ${u[1] - o[1]} ${v[0] - o[0]} ${v[1] - o[1]} ${o[0]} ${o[1]})`} color={inkOf(lookAt(look, x.side))}><Drawing shapes={x.shapes} /></g>
              })}
              {zones.map((z, j) => {
                if (z.part !== i) return null
                const xs = z.poly.map(q => q[0]), ys = z.poly.map(q => q[1]), x0 = Math.min(...xs), room = Math.max(...xs) - x0, on = zoneKey(z) === side
                const size = Math.min(fs * 0.75, (room * 0.9) / (0.62 * z.side.length + 0.8)), y = Math.min(...ys) + size * 0.4
                return (
                  <g key={j} className="cursor-pointer" onClick={() => onSide(zoneKey(z))}>
                    <path d={d(z.region)} fillRule="evenodd" fill="transparent" stroke={on ? '#2563eb' : 'none'} strokeWidth={4} vectorEffect="non-scaling-stroke" />
                    <rect x={x0 + size * 0.4} y={y} width={size * (0.62 * z.side.length + 0.8)} height={size * 1.5} rx={size * 0.35} fill={on ? '#2563eb' : '#ffffff'} fillOpacity={on ? 1 : 0.88} />
                    <text x={x0 + size * (0.8 + 0.31 * z.side.length)} y={y + size * 1.1} textAnchor="middle" fontSize={size} fill={on ? '#ffffff' : '#1d4ed8'} fontWeight={600}>{z.side}</text>
                  </g>
                )
              })}
            </svg>
            <figcaption className="text-center text-xs text-slate-400">{p.name}, seen from the outside. The names of the sides are not printed.</figcaption>
          </figure>
        )
      })}
    </div>
  )
}
