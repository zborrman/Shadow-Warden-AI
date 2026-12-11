'use client'
// Scoped API keys: each key is limited to chosen scopes, optionally to one store.
// The secret is returned once by the server and held only in this page's memory.
import { useState } from 'react'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, Key, Plus, RefreshCw, Trash2 } from 'lucide-react'
import { TopBar } from '@/components/layout/TopBar'
import { Modal } from '@/components/ui/Modal'
import { CopyField } from '@/components/ui/settings'
import { api } from '@/lib/api'
import { storeApi } from '@/lib/storeApi'
import { fill, fmt, useUi } from '@/lib/ui-i18n'

type Status = 'active' | 'rolling_grace' | 'expired' | 'revoked' | 'reissue'
interface ApiKey {
  id: string; name: string; env: string; key_prefix: string; scopes: string[]
  restricted_store_id: string | null; restricted_store_name: string | null
  created_at: string; last_used_at: string | null; expires_at: string | null
  grace_expires_at: string | null; status: Status
}

const SCOPES: [string, string][] = [
  ['preflight:write', 'Run listing and catalog checks'],
  ['catalog:read', 'Read stores and products'],
  ['store:write', 'Change stores, and read orders and customers'],
  ['ip_shield:read', 'Read trademark checks'],
]
const STATUS: Record<Status, [string, string]> = {
  active: ['Active', 'badge-active'],
  rolling_grace: ['Rolling', 'badge-medium'],
  expired: ['Expired', 'badge-revoked'],
  revoked: ['Revoked', 'badge-revoked'],
  reissue: ['Reissue needed', 'badge-medium'],
}

const why = (e: unknown, fallback: string) => {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' ? detail : fallback
}

function CreateKeyModal({ onClose, onCreated }: { onClose: () => void; onCreated: (secret: string) => void }) {
  const { t } = useUi()
  const [name, setName] = useState('')
  const [env, setEnv] = useState('live')
  const [scopes, setScopes] = useState<string[]>(['catalog:read'])
  const [storeId, setStoreId] = useState('')
  const [days, setDays] = useState('90')
  const stores = useQuery({ queryKey: ['stores'], queryFn: storeApi.listStores })
  const create = useMutation({
    mutationFn: () => api.post<{ key: string }>('/keys', {
      name: name.trim(), env, scopes,
      restricted_store_id: storeId || null,
      expires_in_days: days ? Number(days) : null,
    }).then(r => r.data),
    onSuccess: d => onCreated(d.key),
  })
  const toggle = (s: string) => setScopes(v => (v.includes(s) ? v.filter(x => x !== s) : [...v, s]))

  return (
    <Modal title={t('Create API Key')} onClose={onClose} busy={create.isPending}>
      <form className="space-y-4" onSubmit={e => { e.preventDefault(); create.mutate() }}>
        <div>
          <label className="label" htmlFor="key-name">{t('Key name')}</label>
          <input id="key-name" className="input" required minLength={2} maxLength={80}
                 value={name} onChange={e => setName(e.target.value)} />
        </div>
        <div>
          <label className="label" htmlFor="key-env">{t('Environment')}</label>
          <select id="key-env" className="input" value={env} onChange={e => setEnv(e.target.value)}>
            <option value="live">{t('Live')}</option>
            <option value="test">{t('Test')}</option>
          </select>
          <p className="mt-1 text-xs text-slate-400">{t('A label only: both kinds of key reach the same data.')}</p>
        </div>
        <fieldset className="space-y-2">
          <legend className="label">{t('Scopes')}</legend>
          {SCOPES.map(([id, text]) => (
            <label key={id} className="flex items-start gap-2 text-sm text-slate-200">
              <input type="checkbox" className="mt-1" checked={scopes.includes(id)} onChange={() => toggle(id)} />
              <span><code className="text-xs text-brand-400">{id}</code><br />
                <span className="text-xs text-slate-400">{t(text)}</span></span>
            </label>
          ))}
        </fieldset>
        <div>
          <label className="label" htmlFor="key-store">{t('Store access')}</label>
          <select id="key-store" className="input" value={storeId} onChange={e => setStoreId(e.target.value)}>
            <option value="">{t('All stores in organization')}</option>
            {stores.data?.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
          {storeId && (
            <p className="mt-1 text-xs text-slate-400">
              {t('A one-store key reaches only that store’s own pages and listing checks, not single-product requests.')}
            </p>
          )}
          {stores.isError && <p className="mt-1 text-xs text-red-400">{t('Could not load your stores.')}</p>}
        </div>
        <div>
          <label className="label" htmlFor="key-expiry">{t('Expiration')}</label>
          <select id="key-expiry" className="input" value={days} onChange={e => setDays(e.target.value)}>
            <option value="30">{t('30 days')}</option>
            <option value="90">{t('90 days')}</option>
            <option value="365">{t('1 year')}</option>
            <option value="">{t('No expiration')}</option>
          </select>
        </div>
        {create.isError && (
          <p role="alert" className="flex items-center gap-1 text-sm text-red-400">
            <AlertTriangle className="h-4 w-4" aria-hidden /> {why(create.error, t('Failed to create key.'))}
          </p>
        )}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose} disabled={create.isPending}>{t('Cancel')}</button>
          <button type="submit" className="btn-primary" disabled={create.isPending || scopes.length === 0}>
            {t('Create Key')}
          </button>
        </div>
      </form>
    </Modal>
  )
}

function RollKeyModal({ target, onClose, onRolled }: {
  target: ApiKey; onClose: () => void; onRolled: (secret: string) => void
}) {
  const { t } = useUi()
  const [hours, setHours] = useState(24)
  const roll = useMutation({
    mutationFn: () => api.post<{ key: string }>(`/keys/${target.id}/roll`, { grace_period_hours: hours }).then(r => r.data),
    onSuccess: d => onRolled(d.key),
  })
  return (
    <Modal title={fmt(t('Roll key "{label}"'), { label: target.name })} onClose={onClose} busy={roll.isPending}>
      <p className="text-sm text-slate-300">
        {t('A new key with the same access is created. Choose how long the old one keeps working.')}
      </p>
      <fieldset className="space-y-2">
        <legend className="label">{t('Old key stops working')}</legend>
        {([[24, 'In 24 hours'], [1, 'In 1 hour'], [0, 'Immediately']] as const).map(([h, text]) => (
          <label key={h} className="flex items-center gap-2 text-sm text-slate-200">
            <input type="radio" name="grace" checked={hours === h} onChange={() => setHours(h)} /> {t(text)}
          </label>
        ))}
      </fieldset>
      {roll.isError && <p role="alert" className="text-sm text-red-400">{why(roll.error, t('Could not roll the key.'))}</p>}
      <div className="flex justify-end gap-2">
        <button type="button" className="btn-secondary" onClick={onClose} disabled={roll.isPending}>{t('Cancel')}</button>
        <button type="button" className="btn-primary" onClick={() => roll.mutate()} disabled={roll.isPending}>{t('Roll key')}</button>
      </div>
    </Modal>
  )
}

export default function ApiKeysPage() {
  const { t, lang } = useUi()
  const qc = useQueryClient()
  const [creating, setCreating] = useState(false)
  const [rolling, setRolling] = useState<ApiKey | null>(null)
  const [secret, setSecret] = useState<string | null>(null)

  const keys = useQuery<ApiKey[]>({ queryKey: ['api-keys'], queryFn: () => api.get('/keys').then(r => r.data) })
  const refresh = () => qc.invalidateQueries({ queryKey: ['api-keys'] })
  const revoke = useMutation({ mutationFn: (id: string) => api.delete(`/keys/${id}`), onSuccess: refresh })
  const show = (value: string) => { setCreating(false); setRolling(null); setSecret(value); refresh() }
  const day = (v: string | null, none: string) => (v ? new Date(v).toLocaleDateString(lang) : none)

  return (
    <>
      <TopBar title="API Keys" />
      <div className="flex-1 space-y-5 p-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <p className="text-sm text-slate-400">
            {fill(t('Keys open your store and listing checks, within the scopes you pick. Send them in the {header} header.'),
              { header: <code className="rounded bg-brand-400/10 px-1 text-brand-400">X-API-Key</code> })}
          </p>
          <button type="button" onClick={() => setCreating(true)} className="btn-primary shrink-0">
            <Plus className="h-4 w-4" aria-hidden /> {t('New Key')}
          </button>
        </div>

        {secret && (
          <div role="status" className="card space-y-3 !border-amber-500/40 p-5">
            <p className="flex items-center gap-2 text-sm font-semibold text-slate-100">
              <AlertTriangle className="h-4 w-4 text-amber-400" aria-hidden />
              {t('Save this now — it will only be shown once')}
            </p>
            <CopyField value={secret} label={t('Key')} />
            <p className="text-xs text-slate-400">
              {t('Anyone who has this key can act on your store. Keep it on a server, never in a web page or a repository.')}
            </p>
            <button type="button" className="btn-secondary" onClick={() => setSecret(null)}>{t('I’ve saved it')}</button>
          </div>
        )}

        {revoke.isError && <p role="alert" className="text-sm text-red-400">{why(revoke.error, t('Could not revoke the key.'))}</p>}

        <div className="card overflow-x-auto">
          {keys.isLoading ? (
            <div className="flex justify-center py-16">
              <div className="h-6 w-6 animate-spin rounded-full border-2 border-brand-400 border-t-transparent" />
            </div>
          ) : keys.isError ? (
            <div className="py-12 text-center">
              <p role="alert" className="text-sm text-red-400">{t('Could not load your keys.')}</p>
              <button type="button" className="btn-secondary mx-auto mt-3" onClick={() => keys.refetch()}>{t('Try again')}</button>
            </div>
          ) : !keys.data?.length ? (
            <div className="py-16 text-center">
              <Key className="mx-auto mb-3 h-10 w-10 text-slate-600" aria-hidden />
              <p className="text-slate-400">{t('No API keys yet')}</p>
            </div>
          ) : (
            <table className="w-full min-w-[48rem] text-sm">
              <thead>
                <tr className="border-b border-white/[0.06] text-left text-xs uppercase tracking-wider text-slate-500">
                  {['Name & prefix', 'Scopes', 'Store scope', 'Last used', 'Expires', 'Status'].map(h => (
                    <th key={h} className="px-4 py-3">{t(h)}</th>
                  ))}
                  <th className="px-4 py-3"><span className="sr-only">{t('Actions')}</span></th>
                </tr>
              </thead>
              <tbody>
                {keys.data.map(k => {
                  const [label, badge] = STATUS[k.status]
                  const revocable = k.status === 'active' || k.status === 'rolling_grace' || k.status === 'reissue'
                  return (
                    <tr key={k.id} className="border-b border-white/[0.04] align-top last:border-0">
                      <td className="px-4 py-3">
                        <p className="font-medium text-slate-100">{k.name}</p>
                        <p className="font-mono text-xs text-brand-400">{k.key_prefix}</p>
                      </td>
                      <td className="px-4 py-3">
                        <div className="flex flex-wrap gap-1">
                          {k.scopes.map(s => <span key={s} className="badge-revoked font-mono">{s}</span>)}
                        </div>
                      </td>
                      <td className="px-4 py-3 text-slate-300">
                        {k.status === 'reissue' ? '—'
                          : k.restricted_store_id ? (k.restricted_store_name ?? t('Deleted store')) : t('All stores')}
                      </td>
                      <td className="px-4 py-3 text-slate-400">{day(k.last_used_at, t('Never'))}</td>
                      <td className="px-4 py-3 text-slate-400">{day(k.expires_at, '—')}</td>
                      <td className="px-4 py-3">
                        <span className={badge}>{t(label)}</span>
                        {k.status === 'reissue' && (
                          <p className="mt-1 max-w-[14rem] text-xs text-slate-400">
                            {t('This older key does not work. Create a new one, then revoke this one.')}
                          </p>
                        )}
                        {k.status === 'rolling_grace' && k.grace_expires_at && (
                          <p className="mt-1 text-xs text-slate-400">
                            {fmt(t('Works until {when}'), { when: new Date(k.grace_expires_at).toLocaleString(lang) })}
                          </p>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 text-right">
                        {k.status === 'active' && (
                          <button type="button" className="btn-secondary mr-2" onClick={() => setRolling(k)}>
                            <RefreshCw className="h-3.5 w-3.5" aria-hidden /> {t('Roll key…')}
                          </button>
                        )}
                        {revocable && (
                          <button type="button" className="btn-danger" disabled={revoke.isPending}
                                  onClick={() => {
                                    if (confirm(fmt(t('Revoke key "{label}"? This cannot be undone.'), { label: k.name })))
                                      revoke.mutate(k.id)
                                  }}>
                            <Trash2 className="h-3.5 w-3.5" aria-hidden /> {t('Revoke')}
                          </button>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          )}
        </div>

        <div className="card p-5">
          <h3 className="mb-3 text-sm font-semibold text-slate-100">{t('Quick start')}</h3>
          <pre className="overflow-x-auto rounded-xl bg-dark-900 p-4 text-xs text-slate-300">
{`# needs the catalog:read scope
curl https://api.shadow-warden-ai.com/m2m-store/stores \\
  -H "X-API-Key: YOUR_API_KEY"`}
          </pre>
        </div>
      </div>

      {creating && <CreateKeyModal onClose={() => setCreating(false)} onCreated={show} />}
      {rolling && <RollKeyModal target={rolling} onClose={() => setRolling(null)} onRolled={show} />}
    </>
  )
}
