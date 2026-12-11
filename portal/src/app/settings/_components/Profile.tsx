'use client'
import { useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { CopyField, Panel, Row, Switch } from '@/components/ui/settings'
import { useTheme, type ThemeMode } from '@/components/ui/ThemeProvider'
import { PREFS_KEY, fetchPrefs, savePrefs, type AccountPrefs, type PrefsAnswer } from '@/lib/account'
import { api } from '@/lib/api'
import { browserTimeZone, formatWhen, usePrefs } from '@/lib/prefs'
import { UI_LANGS, fmt, isLang, useUi } from '@/lib/ui-i18n'
import { detail } from './stepup'

interface Me {
  user_id: string; email: string; display_name: string | null; tenant_id: string; role: string
  created_at: string | null; last_login_at: string | null
}

const ALERTS: { pref: 'notify_site_quarantine' | 'notify_doc_stale_180d' | 'notify_quota_80pct'; label: string; help: string }[] = [
  { pref: 'notify_site_quarantine', label: 'Connected site quarantine', help: 'A partner site feed was set aside.' },
  { pref: 'notify_doc_stale_180d', label: '180-day document expiry', help: 'A compliance document record is older than 180 days.' },
  { pref: 'notify_quota_80pct', label: '80% quota threshold', help: 'A monthly allowance is mostly used.' },
]

function OperationalAlerts() {
  const { t } = useUi()
  const qc = useQueryClient()
  const prefs = useQuery({ queryKey: PREFS_KEY, queryFn: fetchPrefs, staleTime: Infinity })
  const save = useMutation({
    mutationFn: (next: AccountPrefs) => savePrefs(next),
    onSuccess: (data: PrefsAnswer) => qc.setQueryData(PREFS_KEY, data),
    onError: e => toast.error(detail(e, t('Could not save the setting'))),
  })
  const p = prefs.data?.preferences
  return (
    <Panel title={t('Operational alerts (in-portal)')}>
      {prefs.isError && (
        <div role="alert" className="flex flex-wrap items-center gap-3 px-5 py-3 text-sm text-red-400">
          {t('Could not load your settings.')}
          <button type="button" className="btn-secondary" onClick={() => prefs.refetch()}>{t('Try again')}</button>
        </div>
      )}
      {p && ALERTS.map(a => (
        <Row key={a.pref} label={t(a.label)} help={t(a.help)}>
          <Switch checked={p[a.pref]} label={t(a.label)}
                  onChange={v => save.mutate({ ...p, [a.pref]: v })} />
        </Row>
      ))}
      <p className="px-5 py-3 text-xs text-slate-500">
        {t('Your choice is saved with your account. The portal does not show these warnings yet, and nothing is sent by email.')}
      </p>
    </Panel>
  )
}

export function Profile() {
  const { t, lang, setLang } = useUi()
  const qc = useQueryClient()
  const me = useQuery({ queryKey: ['me'], queryFn: () => api.get<Me>('/me').then(r => r.data) })
  const [name, setName] = useState<string | null>(null)
  const save = useMutation({
    mutationFn: (display_name: string) => api.patch('/me', { display_name }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['me'] }); setName(null); toast.success(t('Name saved')) },
    onError: e => toast.error(detail(e, t('Could not save the name'))),
  })
  const { mode, setTheme } = useTheme()
  const [prefs, setPrefs] = usePrefs()
  // Zone list, browser zone and "now" exist only in the browser: reading them during
  // the server render would differ from the client and break hydration.
  const [zones, setZones] = useState<string[]>([])
  const [localZone, setLocalZone] = useState('')
  const [now, setNow] = useState('')
  useEffect(() => {
    const all = (Intl as unknown as { supportedValuesOf?: (k: string) => string[] }).supportedValuesOf
    setZones(all ? all('timeZone') : [browserTimeZone()])
    setLocalZone(browserTimeZone())
  }, [])
  useEffect(() => { setNow(formatWhen(new Date().toISOString(), true, prefs)) }, [prefs])
  const m = me.data

  return (
    <div className="space-y-5">
      <Panel title={t('Account')}>
        <Row label={t('Name')} help={t('Shown in the portal and to your team.')} htmlFor="set-name">
          <form className="flex gap-2" onSubmit={e => { e.preventDefault(); if (name !== null) save.mutate(name.trim()) }}>
            <input id="set-name" className="input" maxLength={80} placeholder={t('Your name')}
                   value={name ?? m?.display_name ?? ''} onChange={e => setName(e.target.value)} />
            <button type="submit" className="btn-secondary shrink-0" disabled={name === null || save.isPending}>{t('Save')}</button>
          </form>
        </Row>
        <Row label={t('Primary sign-in email')} help={t('Your sign-in address. It cannot be changed here.')}>
          <input value={m?.email ?? ''} readOnly aria-label={t('Primary sign-in email')} className="input opacity-70" />
        </Row>
        <Row label={t('Tenant ID')} help={t('Identifies your organization in API calls and support requests.')}>
          <CopyField value={m?.tenant_id ?? ''} label={t('Tenant ID')} />
        </Row>
        <Row label={t('Member since')}>
          <p className="text-sm text-slate-300">
            {m?.created_at ? formatWhen(m.created_at, false, prefs) : '—'}
            {m?.last_login_at && <span className="text-slate-500"> · {fmt(t('last sign-in {when}'), { when: formatWhen(m.last_login_at, true, prefs) })}</span>}
          </p>
        </Row>
      </Panel>

      <Panel title={t('Preferences')}>
        <Row label={t('Language')} help={t('Menus and screens of the portal. Synced across your account.')} htmlFor="set-lang">
          <select id="set-lang" className="input" value={lang}
                  onChange={e => { if (isLang(e.target.value)) setLang(e.target.value) }}>
            {UI_LANGS.map(([c, n]) => <option key={c} value={c}>{n}</option>)}
          </select>
        </Row>
        <Row label={t('Theme')} help={t('Light, dark, or the same as your device.')} htmlFor="set-theme">
          <select id="set-theme" className="input" value={mode}
                  onChange={e => setTheme(e.target.value as ThemeMode)}>
            <option value="light">{t('Light')}</option>
            <option value="dark">{t('Dark')}</option>
            <option value="system">{t('System')}</option>
          </select>
        </Row>
        <Row label={t('Timezone')} help={t('Dates in the portal are shown in this zone.')} htmlFor="set-tz">
          <select id="set-tz" className="input" value={prefs.timeZone}
                  onChange={e => setPrefs({ timeZone: e.target.value })}>
            <option value="">{t('Browser default')}{localZone && ` (${localZone})`}</option>
            {zones.map(z => <option key={z} value={z}>{z.replace(/_/g, ' ')}</option>)}
          </select>
        </Row>
        <Row label={t('Use a 24-hour clock')} help={now ? fmt(t('Now: {now}'), { now }) : undefined}>
          <Switch checked={!prefs.hour12} onChange={v => setPrefs({ hour12: !v })} label={t('Use a 24-hour clock')} />
        </Row>
        <p className="px-5 py-3 text-xs text-slate-500">{t('Synced across your account.')}</p>
      </Panel>

      <OperationalAlerts />
    </div>
  )
}
