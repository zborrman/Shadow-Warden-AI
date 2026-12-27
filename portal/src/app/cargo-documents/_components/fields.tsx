'use client'
// Inputs of the Cargo Documents screen. Every value is kept as the text that was typed.
import { useId } from 'react'
import type { Party } from '@/lib/cargoDocs'

type Base = { label: string; value: string; onChange: (v: string) => void; help?: string }

export function Field({ label, value, onChange, help, type = 'text', numeric, max = 200, list, bad }: Base & {
  type?: 'text' | 'date' | 'email' | 'tel'; numeric?: boolean; max?: number; list?: string; bad?: boolean
}) {
  const id = useId()
  return (
    <div className="min-w-0">
      <label htmlFor={id} className="block text-xs text-slate-400">{label}</label>
      <input id={id} type={type} className={`input mt-1 w-full ${numeric ? 'tabular-nums' : ''}`} value={value} maxLength={max} list={list}
             inputMode={numeric ? 'decimal' : undefined} autoComplete="off" aria-invalid={bad || undefined} aria-describedby={help ? `${id}-h` : undefined}
             onChange={e => onChange(e.target.value)} />
      {help && <p id={`${id}-h`} className={`mt-1 text-xs ${bad ? 'text-red-400' : 'text-slate-400'}`}>{help}</p>}
    </div>
  )
}

export function Area({ label, value, onChange, help, rows = 3 }: Base & { rows?: number }) {
  const id = useId()
  return (
    <div className="min-w-0">
      <label htmlFor={id} className="block text-xs text-slate-400">{label}</label>
      <textarea id={id} className="input mt-1 w-full" rows={rows} value={value} maxLength={2000} aria-describedby={help ? `${id}-h` : undefined}
                onChange={e => onChange(e.target.value)} />
      {help && <p id={`${id}-h`} className="mt-1 text-xs text-slate-400">{help}</p>}
    </div>
  )
}

export function Pick({ label, value, onChange, help, options }: Base & { options: readonly (readonly [string, string])[] }) {
  const id = useId()
  return (
    <div className="min-w-0">
      <label htmlFor={id} className="block text-xs text-slate-400">{label}</label>
      <select id={id} className="input mt-1 w-full" value={value} aria-describedby={help ? `${id}-h` : undefined} onChange={e => onChange(e.target.value)}>
        {options.map(([v, t]) => <option key={v} value={v}>{t}</option>)}
      </select>
      {help && <p id={`${id}-h`} className="mt-1 text-xs text-slate-400">{help}</p>}
    </div>
  )
}

export function Tick({ label, checked, onChange, disabled }: { label: string; checked: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  return (
    <label className={`flex min-h-[2.5rem] items-center gap-2 text-sm text-slate-200 ${disabled ? 'opacity-60' : 'cursor-pointer'}`}>
      <input type="checkbox" className="h-4 w-4 shrink-0" checked={checked} disabled={disabled} onChange={e => onChange(e.target.checked)} />
      {label}
    </label>
  )
}

export function PartyFields({ title, party: p, put }: { title: string; party: Party; put: (k: keyof Party, v: string) => void }) {
  const on = (k: keyof Party) => (v: string) => put(k, v)
  return (
    <fieldset className="min-w-0 space-y-3">
      <legend className="text-sm font-medium text-slate-100">{title}</legend>
      <Field label="Full legal name" value={p.name} onChange={on('name')} />
      <Area label="Address" rows={2} value={p.address} onChange={on('address')} />
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Country" value={p.country} onChange={on('country')} />
        <Field label="Tax or registration no." value={p.taxId} onChange={on('taxId')} />
        <Field label="Contact person" value={p.contact} onChange={on('contact')} />
        <Field label="Phone" type="tel" value={p.phone} onChange={on('phone')} />
      </div>
      <Field label="Email" type="email" value={p.email} onChange={on('email')} />
    </fieldset>
  )
}

export const Box = ({ children }: { children: React.ReactNode }) => <div className="space-y-4 px-5 py-4">{children}</div>
export const Grid = ({ children }: { children: React.ReactNode }) => <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">{children}</div>
