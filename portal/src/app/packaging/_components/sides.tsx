'use client'
// Which side of the package is being designed, and the look of that side.
import { lookAt, type Look, type SideLook } from '@/lib/packLook'
import { zoneKey, type Zone } from '@/lib/packStyles'
import { Tick, type Units } from './fields'
import { LookFields } from './look'

/** `side` is a `zoneKey`, or null for the whole package. */
export function SideFields({ zones, side, onSide, look, onLook, units }: {
  zones: Zone[]; side: string | null; onSide: (s: string | null) => void
  look: Look; onLook: (l: Look) => void; units: Units
}) {
  const zone = zones.find(z => zoneKey(z) === side), own = side !== null && !!look.sides?.[side]
  const put = (s: SideLook | null) => {
    if (side === null) return
    const { [side]: _old, ...rest } = look.sides ?? {}
    onLook({ ...look, sides: s ? { ...rest, [side]: s } : rest })
  }
  const four = ({ outside, pattern, accent, pitch }: Look): SideLook => ({ outside, pattern, accent, pitch })
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap gap-1" role="group" aria-label="Side to design">
        {[{ key: null, name: 'Whole package' }, ...zones.map(z => ({ key: zoneKey(z), name: z.name }))].map(o => {
          const on = zone ? o.key === side : o.key === null
          return (
            <button key={o.key ?? 'all'} type="button" className={on ? 'btn-primary' : 'btn-secondary'} aria-pressed={on} onClick={() => onSide(o.key)}>
              {o.name}{o.key !== null && look.sides?.[o.key] && <span className="text-xs font-normal">own look</span>}
            </button>
          )
        })}
      </div>
      <p className="text-xs text-slate-400">You can also click a side on the pictures. New text, pictures, barcodes and marks go on the chosen side. Narrow flaps are not listed.</p>
      {zone
        ? (
          <>
            <Tick label={`${zone.name}: its own colour and pattern`} checked={own} onChange={on => put(on ? four(lookAt(look, side!)) : null)} />
            {own && <LookFields key={side} one look={lookAt(look, side!)} onChange={l => put(four(l))} units={units} />}
          </>
        )
        : <LookFields look={look} onChange={onLook} units={units} />}
    </div>
  )
}
