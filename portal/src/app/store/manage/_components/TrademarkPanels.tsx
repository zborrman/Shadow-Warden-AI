'use client'
// Trademark & IP: past checks, the seller's own marks and Amazon Brand
// Registry case numbers. English only (owner, 2026-12-05). Nothing here is
// published: a serial number a seller types proves nothing about ownership.
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { ExternalLink, Loader2, Plus, RefreshCw, Trash2 } from 'lucide-react'
import clsx from 'clsx'
import { Button } from '@/components/ui'
import {
  BRAND_CASE_KINDS, BRAND_CASE_STATUSES, errorMessage, storeApi,
  type BrandCase, type Store,
} from '@/lib/storeApi'
import { EmptyState, SelectInput, TextInput } from './fields'

const RISK_LABEL: Record<string, string> = {
  likely_scam: 'Strong signs of a scam', suspicious: 'Suspicious', no_red_flags_found: 'No red flags found',
}
const RISK_TONE: Record<string, string> = {
  likely_scam: 'text-red-300', suspicious: 'text-amber-300', no_red_flags_found: 'text-emerald-300',
}
const human = (v: string) => v.replace(/_/g, ' ').replace(/^\w/, c => c.toUpperCase())

function Section({ title, hint, children }: { title: string; hint: string; children: React.ReactNode }) {
  return (
    <section className="space-y-3 rounded-xl border border-white/10 bg-dark-800 p-4 sm:p-6">
      <div>
        <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
        <p className="text-xs text-slate-500">{hint}</p>
      </div>
      {children}
    </section>
  )
}

export function CheckHistory({ store }: { store: Store }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['tm-checks', store.id], queryFn: () => storeApi.trademarkChecks(store.id) })
  const remove = useMutation({
    mutationFn: storeApi.deleteTrademarkCheck,
    onSuccess: () => qc.invalidateQueries({ queryKey: ['tm-checks', store.id] }),
    onError: e => toast.error(errorMessage(e)),
  })
  const rows = q.data ?? []
  return (
    <Section title="Past checks" hint="Each past check: our risk estimate from what you entered (not a legal opinion), flag codes and the file's SHA-256. No notice text or amounts are kept.">
      {q.isLoading ? <Loader2 className="h-4 w-4 animate-spin text-slate-500" />
        : rows.length === 0 ? <p className="text-sm text-slate-500">No checks yet.</p> : (
          <ul className="divide-y divide-white/[0.06] text-sm">
            {rows.map(r => (
              <li key={r.id} className="flex flex-wrap items-center gap-x-4 gap-y-1 py-2">
                <span className="font-mono text-xs text-slate-500">{r.created_at.slice(0, 16).replace('T', ' ')}</span>
                <span className={clsx('font-semibold', RISK_TONE[r.risk])}>{RISK_LABEL[r.risk]}</span>
                <span className="text-slate-400">{human(r.channel)}{r.serial_number && ` · ${r.serial_number}`}</span>
                <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-slate-500" title={r.flag_codes.join(', ')}>
                  {r.flag_codes.join(', ') || 'no flags'}
                </span>
                <Button variant="ghost" size="icon-sm" aria-label={`Delete check from ${r.created_at.slice(0, 10)}`}
                  disabled={remove.isPending} onClick={() => remove.mutate(r.id)}>
                  <Trash2 className="h-4 w-4" />
                </Button>
              </li>
            ))}
          </ul>
        )}
    </Section>
  )
}

export function MarksPanel({ store }: { store: Store }) {
  const qc = useQueryClient()
  const key = ['tm-marks', store.id]
  const q = useQuery({ queryKey: key, queryFn: () => storeApi.trademarks(store.id) })
  const [serial, setSerial] = useState('')
  const bad = serial.trim() !== '' && !/^\d{8}$/.test(serial.trim())
  const refresh = () => qc.invalidateQueries({ queryKey: key })
  const add = useMutation({
    mutationFn: () => storeApi.addTrademark(store.id, serial.trim()),
    onSuccess: () => { setSerial(''); refresh(); toast.success('Serial added') },
    onError: e => toast.error(errorMessage(e)),
  })
  const reload = useMutation({ mutationFn: storeApi.refreshTrademark, onSuccess: refresh, onError: e => toast.error(errorMessage(e)) })
  const remove = useMutation({ mutationFn: storeApi.deleteTrademark, onSuccess: refresh, onError: e => toast.error(errorMessage(e)) })
  const rows = q.data ?? []

  return (
    <Section title="Marks you watch" hint="Serial numbers you keep an eye on. We show the USPTO's public record and the next maintenance filing window. Being in this list does not show you own a mark.">
      <form className="flex flex-wrap items-end gap-2" onSubmit={e => { e.preventDefault(); if (!bad && serial.trim()) add.mutate() }}>
        <div className="w-48">
          <TextInput label="Serial to watch" placeholder="97123456" inputMode="numeric" maxLength={8}
            value={serial} onChange={e => setSerial(e.target.value)} error={bad ? '8 digits' : undefined} />
        </div>
        <Button type="submit" disabled={!serial.trim() || bad || add.isPending}>
          {add.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />} Watch serial
        </Button>
      </form>
      {q.isLoading ? <Loader2 className="h-4 w-4 animate-spin text-slate-500" />
        : rows.length === 0 ? <EmptyState title="No marks yet" body="Add a US serial number to keep its status and filing dates in view." />
          : (
            <ul className="space-y-2">
              {rows.map(m => (
                <li key={m.id} className="rounded-lg border border-white/10 p-3 text-sm">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono">{m.serial_number}</span>
                    <span className="font-semibold text-slate-100">{m.mark || '—'}</span>
                    <span className="text-slate-400">{m.status_text || (m.tsdr_status === 'not_configured'
                      ? 'USPTO record lookup not switched on' : human(m.tsdr_status))}</span>
                    <span className="ml-auto flex gap-1">
                      <a href={m.tsdr_link} target="_blank" rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 px-2 text-xs text-brand-400 hover:underline">
                        TSDR <ExternalLink className="h-3 w-3" />
                      </a>
                      <Button variant="ghost" size="icon-sm" aria-label={`Refresh ${m.serial_number}`}
                        disabled={reload.isPending} onClick={() => reload.mutate(m.id)}>
                        <RefreshCw className="h-4 w-4" />
                      </Button>
                      <Button variant="ghost" size="icon-sm" aria-label={`Delete ${m.serial_number}`}
                        disabled={remove.isPending} onClick={() => remove.mutate(m.id)}>
                        <Trash2 className="h-4 w-4" />
                      </Button>
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-500">
                    {m.registration_date ? `Registered ${m.registration_date}` : 'No registration date on record'}
                    {m.owner && ` · Owner on record: ${m.owner}`}
                    {m.next_maintenance && ` · Next Section 8/9 window: ${m.next_maintenance.opens} to ${m.next_maintenance.closes_with_grace} (grace included; confirm the dates in TSDR)`}
                  </p>
                </li>
              ))}
            </ul>
          )}
    </Section>
  )
}

export function BrandCasesPanel({ store }: { store: Store }) {
  const qc = useQueryClient()
  const key = ['tm-cases', store.id]
  const cases = useQuery({ queryKey: key, queryFn: () => storeApi.brandCases(store.id) })
  const marks = useQuery({ queryKey: ['tm-marks', store.id], queryFn: () => storeApi.trademarks(store.id) })
  const today = new Date().toISOString().slice(0, 10)
  const [f, setF] = useState({ case_number: '', kind: 'enrollment' as BrandCase['kind'], opened_on: today, trademark_id: '' })
  const bad = f.case_number.trim() !== '' && !/^[A-Za-z0-9-]{4,32}$/.test(f.case_number.trim())
  const refresh = () => qc.invalidateQueries({ queryKey: key })
  const add = useMutation({
    mutationFn: () => storeApi.addBrandCase(store.id, { ...f, case_number: f.case_number.trim(), status: 'open' }),
    onSuccess: () => { setF(p => ({ ...p, case_number: '' })); refresh(); toast.success('Case added') },
    onError: e => toast.error(errorMessage(e)),
  })
  const patch = useMutation({
    mutationFn: ({ id, status }: { id: string; status: BrandCase['status'] }) => storeApi.patchBrandCase(id, { status }),
    onSuccess: refresh, onError: e => toast.error(errorMessage(e)),
  })
  const remove = useMutation({ mutationFn: storeApi.deleteBrandCase, onSuccess: refresh, onError: e => toast.error(errorMessage(e)) })
  const markName = (id: string) => marks.data?.find(m => m.id === id)?.serial_number ?? ''
  const rows = cases.data ?? []

  return (
    <Section title="Amazon Brand Registry cases" hint="Case IDs you copy from Amazon, so you can follow them in one place. We never open Seller Central or contact Amazon for you.">
      <form className="grid gap-3 sm:grid-cols-[1fr_1fr_10rem_1fr_auto] sm:items-end"
        onSubmit={e => { e.preventDefault(); if (!bad && f.case_number.trim()) add.mutate() }}>
        <TextInput label="Case ID" placeholder="1234567890" maxLength={32} value={f.case_number}
          onChange={e => setF(p => ({ ...p, case_number: e.target.value }))} error={bad ? 'Letters, digits or dashes' : undefined} />
        <SelectInput label="Kind" value={f.kind} onChange={e => setF(p => ({ ...p, kind: e.target.value as BrandCase['kind'] }))}>
          {BRAND_CASE_KINDS.map(k => <option key={k} value={k}>{human(k)}</option>)}
        </SelectInput>
        <TextInput label="Opened on" type="date" value={f.opened_on} max={today}
          onChange={e => setF(p => ({ ...p, opened_on: e.target.value }))} />
        <SelectInput label="Mark" value={f.trademark_id} onChange={e => setF(p => ({ ...p, trademark_id: e.target.value }))}>
          <option value="">None</option>
          {(marks.data ?? []).map(m => <option key={m.id} value={m.id}>{m.serial_number}{m.mark && ` · ${m.mark}`}</option>)}
        </SelectInput>
        <Button type="submit" disabled={!f.case_number.trim() || bad || !f.opened_on || add.isPending}>
          <Plus className="h-4 w-4" /> Add case
        </Button>
      </form>
      {cases.isLoading ? <Loader2 className="h-4 w-4 animate-spin text-slate-500" />
        : rows.length === 0 ? <p className="text-sm text-slate-500">No cases yet.</p> : (
          <ul className="divide-y divide-white/[0.06] text-sm">
            {rows.map(c => (
              <li key={c.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 py-2">
                <span className="font-mono">{c.case_number}</span>
                <span className="text-slate-400">{human(c.kind)}</span>
                <span className="text-xs text-slate-500">opened {c.opened_on}{c.trademark_id && ` · mark ${markName(c.trademark_id)}`}</span>
                <span className="ml-auto flex items-center gap-1">
                  <select aria-label={`Status of case ${c.case_number}`} value={c.status}
                    onChange={e => patch.mutate({ id: c.id, status: e.target.value as BrandCase['status'] })}
                    className="rounded-md border border-white/10 bg-dark-800 px-2 py-1 text-xs text-slate-200">
                    {BRAND_CASE_STATUSES.map(s => <option key={s} value={s}>{human(s)}</option>)}
                  </select>
                  <Button variant="ghost" size="icon-sm" aria-label={`Delete case ${c.case_number}`}
                    disabled={remove.isPending} onClick={() => remove.mutate(c.id)}>
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </span>
              </li>
            ))}
          </ul>
        )}
    </Section>
  )
}
