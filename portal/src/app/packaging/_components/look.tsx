'use client'
// Colours and pattern of one package. Data: lib/packLook.ts.
import { PATTERNS, PITCH_MAX, PITCH_MIN, THEMES, type Look, type Pattern, type Theme } from '@/lib/packLook'
import { NumField, Pick, Tick, type Units } from './fields'

/** Ready colour schemes. */
export function Themes({ onPick, current, one = false }: { onPick: (look: Theme) => void; current?: Look; one?: boolean }) {
  return (
    <div className="grid grid-cols-2 gap-2" role="group" aria-label="Colour schemes">
      {THEMES.map(({ id, name, look }) => {
        const on = !!current && (['outside', 'inside', 'pattern', 'accent'] as const).every(k => (one && k === 'inside') || current[k] === look[k])
        return (
          <button key={id} type="button" aria-pressed={current ? on : undefined} onClick={() => onPick(look)}
                  className={`flex items-center gap-2 rounded-lg border p-2 text-left text-xs text-slate-200 ${on ? 'border-brand-400 ring-1 ring-brand-400' : 'border-white/[0.06]'}`}>
            <span className="flex shrink-0 overflow-hidden rounded" aria-hidden>
              {[look.outside ?? '#c99e70', look.accent, look.inside ?? '#c99e70'].map((c, i) => <span key={i} className="block h-5 w-2.5" style={{ background: c }} />)}
            </span>
            {name}
          </button>
        )
      })}
    </div>
  )
}

export function Colour({ label, value, onChange }: { label: string; value: string; onChange: (v: string) => void }) {
  return (
    <label className="flex min-h-[2.5rem] items-center justify-between gap-3 text-xs text-slate-400">{label}
      <span className="flex items-center gap-2 tabular-nums text-slate-200">{value}
        <input type="color" className="h-9 w-12 cursor-pointer rounded border border-white/[0.06] bg-transparent p-0.5" value={value} onChange={e => onChange(e.target.value)} />
      </span>
    </label>
  )
}

export function LookFields({ look, onChange, units, one = false }: {
  look: Look; onChange: (l: Look) => void; units: Units
  /** One side only: the inside belongs to the whole package. */
  one?: boolean
}) {
  const set = (p: Partial<Look>) => onChange({ ...look, ...p })
  return (
    <div className="space-y-3">
      <Themes one={one} current={look} onPick={t => onChange({ ...look, ...t })} />
      <div>
        <Tick label="Print the outside" checked={look.outside !== null} onChange={on => set({ outside: on ? '#f5f5f2' : null })} />
        {look.outside !== null && <Colour label="Outside colour" value={look.outside} onChange={outside => set({ outside })} />}
        {!one && <Tick label="Print the inside" checked={look.inside !== null} onChange={on => set({ inside: on ? look.accent : null })} />}
        {!one && look.inside !== null && <Colour label="Inside colour" value={look.inside} onChange={inside => set({ inside })} />}
      </div>
      <Pick label="Pattern" value={look.pattern} onChange={v => set({ pattern: v as Pattern })} options={PATTERNS} />
      {look.pattern !== 'none' && (
        <>
          <Colour label="Pattern colour" value={look.accent} onChange={accent => set({ accent })} />
          <NumField label="Pattern size" kind="len" units={units} value={look.pitch} onChange={pitch => set({ pitch })} min={PITCH_MIN} max={PITCH_MAX}
                    help="From one stripe or dot to the next. Drawn coarser on very large blanks." />
        </>
      )}
      <p className="text-xs text-slate-400">A screen shows colours only roughly, and print on kraft board looks darker. Agree a Pantone or CMYK colour and a proof with the printer.</p>
    </div>
  )
}
