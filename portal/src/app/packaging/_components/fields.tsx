'use client'
// Inputs of the packaging planner. State is always millimetres and kilograms; a field
// shows and reads inches and pounds when the seller works in US units.
import { useEffect, useId, useState } from 'react'
import { IN, LB, LBF_IN } from '@/lib/packaging'

export type Units = 'us' | 'eu'
type Kind = 'len' | 'kg' | 'ect' | 'int' | 'num' | 'rate' | 'money'

const FACTOR = { len: IN, kg: LB, ect: LBF_IN, int: 1, num: 1, rate: 1 / LB, money: 1 } as const
const UNIT: Record<Units, Record<Kind, string>> = {
  us: { len: 'in', kg: 'lb', ect: 'lbf/in', int: '', num: '', rate: 'per lb', money: '' },
  eu: { len: 'mm', kg: 'kg', ect: 'kN/m', int: '', num: '', rate: 'per kg', money: '' },
}
const DIGITS: Record<Units, Record<Kind, number>> = {
  us: { len: 3, kg: 2, ect: 1, int: 0, num: 1, rate: 3, money: 2 },
  eu: { len: 1, kg: 3, ect: 2, int: 0, num: 1, rate: 3, money: 2 },
}
const factor = (u: Units, k: Kind) => (u === 'us' ? FACTOR[k] : 1)
const show = (v: number | null, u: Units, k: Kind) => (v === null ? '' : String(+(v / factor(u, k)).toFixed(DIGITS[u][k])))

/** Text for the seller, in the units they chose. */
export const len = (mm: number, u: Units) => (u === 'us' ? `${+(mm / IN).toFixed(2)} in` : `${Math.round(mm)} mm`)
export const mass = (kg: number, u: Units) => {
  const v = u === 'us' ? kg / LB : kg
  return `${v.toLocaleString('en-US', { maximumFractionDigits: v < 1000 ? 1 : 0 })} ${u === 'us' ? 'lb' : 'kg'}`
}
/** Weight of a light thing, in grams or ounces. */
export const light = (g: number, u: Units) => (u === 'us' ? `${(g / 28.3495).toFixed(g < 283 ? 2 : 1)} oz` : `${g.toFixed(g < 10 ? 1 : 0)} g`)
export const dims = (d: { l: number; w: number; h: number }, u: Units) =>
  [d.l, d.w, d.h].map(v => (u === 'us' ? +(v / IN).toFixed(2) : Math.round(v))).join(' × ') + (u === 'us' ? ' in' : ' mm')

function parse(s: string, u: Units, k: Kind): number | null {
  // "1,000" is a thousand in a count and in US units, never one: ask again instead of guessing.
  if (s.includes(',') && (k === 'int' || u === 'us')) return null
  const t = s.trim().replace(',', '.')
  if (!/^\d*\.?\d+$|^\d+\.$/.test(t)) return null
  const n = Number(t)
  return k === 'int' ? (Number.isInteger(n) ? n : null) : n * factor(u, k)
}

export function NumField({ label, value, onChange, kind, units, help, min = 0, max, optional = false }: {
  label: string; value: number | null; onChange: (v: number | null) => void
  kind: Kind; units: Units; help?: string; min?: number; max?: number
  /** An empty field is fine and reads as null. */
  optional?: boolean
}) {
  const id = useId()
  const [text, setText] = useState(() => show(value, units, kind))
  // Follow outside changes (unit switch, a new board or marketplace), not our own typing.
  useEffect(() => {
    const mine = parse(text, units, kind)
    if (value === null) {
      // Refused text can be a good number in the other units: "25,4" is 25.4 mm.
      if (mine !== null) onChange(mine)
    } else if (mine === null || Math.abs(mine - value) >= 1e-9) {
      setText(show(value, units, kind))
    }
    // Typing is handled by onChange below; this runs only when the value or its units change.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value, units, kind])
  const bad = value === null ? !(optional && !text.trim()) : value < min || (max !== undefined && value > max)
  const unit = UNIT[units][kind]
  return (
    <div className="min-w-0">
      <label htmlFor={id} className="block text-xs text-slate-400">{label}{unit && ` (${unit})`}</label>
      <input id={id} className="input mt-1 w-full tabular-nums" inputMode="decimal" autoComplete="off" value={text}
             aria-invalid={bad} aria-describedby={bad || help ? `${id}-h` : undefined}
             onChange={e => { setText(e.target.value); onChange(parse(e.target.value, units, kind)) }} />
      {(bad || help) && (
        <p id={`${id}-h`} className={`mt-1 text-xs ${bad ? 'text-red-400' : 'text-slate-400'}`}>
          {bad ? (max !== undefined ? `Enter a number from ${show(min, units, kind)} to ${show(max, units, kind)}.` : 'Enter a number.') + (text.includes(',') ? ' Leave out the comma.' : '') : help}
        </p>
      )}
    </div>
  )
}

export function Pick({ label, value, onChange, options, help }: {
  label: string; value: string; onChange: (v: string) => void; options: [string, string][]; help?: string
}) {
  const id = useId()
  return (
    <div className="min-w-0">
      <label htmlFor={id} className="block text-xs text-slate-400">{label}</label>
      <select id={id} className="input mt-1 w-full" value={value} onChange={e => onChange(e.target.value)}
              aria-describedby={help ? `${id}-h` : undefined}>
        {options.map(([v, t]) => <option key={v} value={v}>{t}</option>)}
      </select>
      {help && <p id={`${id}-h`} className="mt-1 text-xs text-slate-400">{help}</p>}
    </div>
  )
}

export function Tick({ label, checked, onChange }: { label: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="flex min-h-[2.5rem] cursor-pointer items-center gap-2 text-sm text-slate-200">
      <input type="checkbox" className="h-4 w-4" checked={checked} onChange={e => onChange(e.target.checked)} />
      {label}
    </label>
  )
}
