'use client'
// Plan & Usage: the current plan, real meters, 30 days of agent activity and the
// billing details. Prices and limits all come from the server's one price list.
import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import clsx from 'clsx'
import { Modal } from '@/components/ui/Modal'
import { Panel, PanelActions, Row } from '@/components/ui/settings'
import { api, API_URL } from '@/lib/api'
import { fmt, useUi } from '@/lib/ui-i18n'

interface Meter {
  key: string; label: string; used: number; limit: number | null
  percent: number; alert_level: 'ok' | 'warning_80' | 'exceeded_100'
}
interface Plan {
  id: string; name: string; usd_per_month: number; usd_per_year: number
  requests_per_month: number | null; retention_days: number | null
}
type Profile = Record<'legal_company_name' | 'billing_email' | 'country_code' | 'billing_address' | 'tax_id', string | null>
interface Summary {
  plan_id: string; plan_name: string; billing_cycle_start: string; billing_cycle_end: string
  days_remaining: number; meters: Meter[]
  activity_30d: { agent_searches: number; signed_handoffs: number; confirmed_conversions: number }
  tax_profile: Profile; plans: Plan[]
}

const BAR = { ok: 'bg-emerald-500', warning_80: 'bg-amber-500', exceeded_100: 'bg-red-500' }
const usd = (n: number) => `$${Number.isInteger(n) ? n : n.toFixed(2)}`

function ComparePlans({ plans, current, onClose }: { plans: Plan[]; current: string; onClose: () => void }) {
  const { t, lang } = useUi()
  const [annual, setAnnual] = useState(false)
  const num = (v: number | null) => (v == null ? '—' : v.toLocaleString(lang))
  return (
    <Modal title={t('Compare plans')} onClose={onClose}>
      <div role="group" aria-label={t('Billing period')} className="flex gap-2">
        {([[false, 'Monthly'], [true, 'Annual']] as const).map(([v, text]) => (
          <button key={text} type="button" aria-pressed={annual === v} onClick={() => setAnnual(v)}
                  className={annual === v ? 'btn-primary' : 'btn-secondary'}>{t(text)}</button>
        ))}
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-white/[0.06] text-left">
              <th className="py-2 pr-3"><span className="sr-only">{t('Feature')}</span></th>
              {plans.map(p => (
                <th key={p.id} className="px-2 py-2 text-slate-100">
                  {p.name}
                  {p.id === current && <span className="badge-active mt-1 block w-fit">{t('Current')}</span>}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="text-slate-300">
            <tr className="border-b border-white/[0.04]">
              <th scope="row" className="py-2 pr-3 text-left font-normal text-slate-400">
                {annual ? t('Price per year') : t('Price per month')}
              </th>
              {plans.map(p => <td key={p.id} className="px-2 py-2">{usd(annual ? p.usd_per_year : p.usd_per_month)}</td>)}
            </tr>
            <tr className="border-b border-white/[0.04]">
              <th scope="row" className="py-2 pr-3 text-left font-normal text-slate-400">{t('Filter API requests per month')}</th>
              {plans.map(p => <td key={p.id} className="px-2 py-2">{num(p.requests_per_month)}</td>)}
            </tr>
            <tr>
              <th scope="row" className="py-2 pr-3 text-left font-normal text-slate-400">{t('Data retention, days')}</th>
              {plans.map(p => <td key={p.id} className="px-2 py-2">{num(p.retention_days)}</td>)}
            </tr>
          </tbody>
        </table>
      </div>
    </Modal>
  )
}

const FIELDS: { id: keyof Profile; label: string; max: number; type?: string }[] = [
  { id: 'legal_company_name', label: 'Legal company name', max: 160 },
  { id: 'billing_email', label: 'Billing email', max: 254, type: 'email' },
  { id: 'country_code', label: 'Country code (2 letters)', max: 2 },
  { id: 'billing_address', label: 'Billing address', max: 400 },
  { id: 'tax_id', label: 'Tax / VAT ID', max: 40 },
]

function TaxForm({ initial }: { initial: Profile }) {
  const { t } = useUi()
  const qc = useQueryClient()
  const [form, setForm] = useState<Record<string, string>>(
    () => Object.fromEntries(FIELDS.map(f => [f.id, initial[f.id] ?? ''])))
  const save = useMutation({
    mutationFn: () => api.put<Profile>(`${API_URL}/m2m-store/billing/tax-profile`,
      Object.fromEntries(FIELDS.map(f => [f.id, form[f.id].trim() || null]))).then(r => r.data),
    onSuccess: saved => {
      setForm(Object.fromEntries(FIELDS.map(f => [f.id, saved[f.id] ?? ''])))
      qc.invalidateQueries({ queryKey: ['billing-summary'] })
    },
  })
  const detail = (save.error as { response?: { data?: { detail?: unknown } } } | null)?.response?.data?.detail
  // One message per field, so a second bad field is not found on the next save.
  const fieldErrors: Record<string, string> = {}
  let message = typeof detail === 'string' ? detail : ''
  if (Array.isArray(detail)) {
    for (const d of detail as { loc?: unknown[]; msg?: unknown }[]) {
      const field = String(d.loc?.[d.loc.length - 1] ?? '')
      const text = String(d.msg ?? '').replace(/^Value error, /, '')
      if (FIELDS.some(f => f.id === field)) fieldErrors[field] = fieldErrors[field] ? `${fieldErrors[field]}; ${text}` : text
      else if (text) message = message ? `${message}; ${text}` : text
    }
  }
  return (
    <form onSubmit={e => { e.preventDefault(); save.mutate() }}>
      <Panel title={t('Billing & tax details')}>
        {FIELDS.map(f => (
          <Row key={f.id} label={t(f.label)} htmlFor={`tax-${f.id}`}
               help={fieldErrors[f.id] && <span id={`tax-${f.id}-error`} role="alert" className="text-red-400">{fieldErrors[f.id]}</span>}>
            <input id={`tax-${f.id}`} className="input" aria-invalid={fieldErrors[f.id] ? true : undefined}
                   aria-describedby={fieldErrors[f.id] ? `tax-${f.id}-error` : undefined} type={f.type ?? 'text'} maxLength={f.max}
                   pattern={f.id === 'country_code' ? '[A-Z]{2}' : undefined}
                   value={form[f.id]}
                   onChange={e => {
                     const v = f.id === 'country_code' || f.id === 'tax_id' ? e.target.value.toUpperCase() : e.target.value
                     save.reset()
                     setForm(s => ({ ...s, [f.id]: v }))
                   }} />
          </Row>
        ))}
        <PanelActions>
          {save.isSuccess && <span role="status" className="self-center text-sm text-green-400">{t('Saved')}</span>}
          {save.isError && <span role="alert" className="self-center text-sm text-red-400">{message || t('Could not save.')}</span>}
          <button type="submit" className="btn-primary" disabled={save.isPending}>{t('Save')}</button>
        </PanelActions>
      </Panel>
    </form>
  )
}

export function PlanUsage() {
  const { t, lang } = useUi()
  const [comparing, setComparing] = useState(false)
  const summary = useQuery({
    queryKey: ['billing-summary'],
    queryFn: () => api.get<Summary>(`${API_URL}/m2m-store/billing/summary`).then(r => r.data),
  })
  if (summary.isLoading) return <p className="text-sm text-slate-400">{t('Loading…')}</p>
  const s = summary.data
  if (!s) {
    return (
      <div role="alert" className="card p-5 text-sm text-red-400">
        {t('Could not load your plan.')}
        <button type="button" className="btn-secondary mt-3" onClick={() => summary.refetch()}>{t('Try again')}</button>
      </div>
    )
  }
  const day = (iso: string) => new Date(`${iso}T00:00:00Z`).toLocaleDateString(
    lang === 'en' ? 'en-GB' : lang, { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' })
  const strip: [string, number][] = [
    ['Searches', s.activity_30d.agent_searches],
    ['Signed handoffs', s.activity_30d.signed_handoffs],
    ['Confirmed conversions', s.activity_30d.confirmed_conversions],
  ]
  return (
    <>
      <Panel title={t('Subscription')}>
        <Row label={t('Plan')}>
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="badge-active">{s.plan_name}</span>
            <button type="button" className="btn-secondary" onClick={() => setComparing(true)}>{t('Compare plans')}</button>
          </div>
        </Row>
        <Row label={t('Billing period')}>
          <p className="text-sm text-slate-100">
            {day(s.billing_cycle_start)} – {day(s.billing_cycle_end)} · {fmt(t('resets in {n} days'), { n: s.days_remaining })}
          </p>
        </Row>
      </Panel>

      <Panel title={t('Resource quotas')}>
        {s.meters.map(m => (
          <Row key={m.key} label={t(m.label)}>
            <div className="space-y-2">
              <p className="text-sm text-slate-100">
                {m.used.toLocaleString(lang)}{m.limit != null && ` / ${m.limit.toLocaleString(lang)}`}
              </p>
              {m.limit != null && (
                <div className="h-2 overflow-hidden rounded-full bg-white/[0.06]" role="progressbar"
                     aria-valuenow={m.percent} aria-valuemin={0} aria-valuemax={100} aria-label={t(m.label)}>
                  <div className={clsx('h-full rounded-full', BAR[m.alert_level])} style={{ width: `${m.percent}%` }} />
                </div>
              )}
            </div>
          </Row>
        ))}
      </Panel>

      <Panel title={t('Agent activity, last 30 days')}>
        <dl className="grid grid-cols-3 gap-4 px-5 py-4">
          {strip.map(([label, n]) => (
            <div key={label}>
              <dt className="text-xs text-slate-400">{t(label)}</dt>
              <dd className="mt-1 text-xl font-semibold text-slate-100">{n.toLocaleString(lang)}</dd>
            </div>
          ))}
        </dl>
        <p className="px-5 py-3 text-xs text-slate-400">
          {t('Conversions are reported by the connected site, so treat them as estimates.')}
        </p>
      </Panel>

      <TaxForm initial={s.tax_profile} />
      {comparing && <ComparePlans plans={s.plans} current={s.plan_id} onClose={() => setComparing(false)} />}
    </>
  )
}
