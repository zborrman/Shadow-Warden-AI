'use client'
import { UI_LANGS, fmt, isLang, useUi } from '@/lib/ui-i18n'
// Settings: a section list on the left, one panel of labelled rows on the right.
// Every control here is backed by a working endpoint or by this device's own
// storage; nothing is shown that does not do something.
import { useEffect, useState } from 'react'
import Link from 'next/link'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { QRCodeSVG } from 'qrcode.react'
import { MIN_LENGTH, passwordRules } from '@/lib/password'
import clsx from 'clsx'
import { CreditCard, Download, ExternalLink, Key, Lock, ShieldCheck, Trash2, User, UserX } from 'lucide-react'
import { CopyField, Panel, Row, Switch } from '@/components/ui/settings'
import { api, setAccessToken } from '@/lib/api'
import { TopBar } from '@/components/layout/TopBar'
import { useTheme } from '@/components/ui/ThemeProvider'
import { browserTimeZone, formatWhen, usePrefs } from '@/lib/prefs'

type SectionId = 'details' | 'security' | 'billing' | 'close'
type NavItem = { id: SectionId; label: string; icon: React.ElementType } | { href: string; label: string; icon: React.ElementType }

const NAV: { group: string; items: NavItem[] }[] = [
  { group: 'Account', items: [
    { id: 'details',  label: 'Account Details', icon: User },
    { id: 'security', label: 'Security',        icon: Lock },
    { id: 'close',    label: 'Close Account',   icon: UserX },
  ] },
  { group: 'Organization', items: [
    { id: 'billing',     label: 'Plan & Usage', icon: CreditCard },
    { href: '/api-keys/', label: 'API Keys',    icon: Key },
  ] },
]
const SECTION_IDS: SectionId[] = ['details', 'security', 'billing', 'close']

interface Me {
  user_id: string; email: string; display_name: string | null; tenant_id: string; role: string
  created_at: string | null; last_login_at: string | null
}

const detail = (e: unknown, fallback: string) =>
  (e as { response?: { data?: { detail?: string } } })?.response?.data?.detail || fallback

// ── Account Details ──────────────────────────────────────────────────────────

function AccountDetails() {
  const { t, lang, setLang } = useUi()
  const qc = useQueryClient()
  const me = useQuery({ queryKey: ['me'], queryFn: () => api.get<Me>('/me').then(r => r.data) })
  const [name, setName] = useState<string | null>(null)
  const save = useMutation({
    mutationFn: (display_name: string) => api.patch('/me', { display_name }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['me'] }); setName(null); toast.success(t('Name saved')) },
    onError: e => toast.error(detail(e, t('Could not save the name'))),
  })
  const { theme, toggle } = useTheme()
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
        <Row label={t('Email')} help={t('Your sign-in address. It cannot be changed here.')}>
          <input value={m?.email ?? ''} readOnly aria-label={t('Email')} className="input opacity-70" />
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
        <Row label={t('Language')} help={t('Menus and screens of the portal. Kept on this device.')} htmlFor="set-lang">
          <select id="set-lang" className="input" value={lang}
                  onChange={e => { if (isLang(e.target.value)) setLang(e.target.value) }}>
            {UI_LANGS.map(([c, n]) => <option key={c} value={c}>{n}</option>)}
          </select>
        </Row>
        <Row label={t('Theme')} help={t('Light or dark interface.')} htmlFor="set-theme">
          <select id="set-theme" className="input" value={theme}
                  onChange={e => { if (e.target.value !== theme) toggle() }}>
            <option value="dark">{t('Dark')}</option>
            <option value="light">{t('Light')}</option>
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
        <p className="px-5 py-3 text-xs text-slate-500">{t('Preferences are saved on this device.')}</p>
      </Panel>
    </div>
  )
}

// ── Security ─────────────────────────────────────────────────────────────────

function PasswordPanel() {
  const { t, lang } = useUi()
  const [cur, setCur] = useState('')
  const [next, setNext] = useState('')
  const [again, setAgain] = useState('')
  const mismatch = again !== '' && next !== again
  const rules = passwordRules(next)
  const strong = rules.every(r => r.ok)
  const valid = cur !== '' && strong && next === again
  const change = useMutation({
    mutationFn: () => api.post('/me/change-password', { current_password: cur, new_password: next }),
    onSuccess: () => { setCur(''); setNext(''); setAgain(''); toast.success(t('Password changed')) },
    onError: e => toast.error(detail(e, t('Could not change the password'))),
  })
  return (
    <Panel title={t('Password')}>
      <form onSubmit={e => { e.preventDefault(); if (valid) change.mutate() }}>
        <Row label={t('Current password')} htmlFor="pw-cur">
          <input id="pw-cur" type="password" autoComplete="current-password" className="input"
                 value={cur} onChange={e => setCur(e.target.value)} />
        </Row>
        <Row label={t('New password')} htmlFor="pw-new"
             help={next ? fmt(t('Still needed: {list}'), { list: rules.filter(r => !r.ok).map(r => lang === 'en' ? r.label.toLowerCase() : t(r.label)).join(', ') || t('nothing — strong') })
               : fmt(t('{n}+ characters with upper and lower case, a number and a symbol.'), { n: MIN_LENGTH })}>
          <input id="pw-new" type="password" autoComplete="new-password" className="input"
                 value={next} onChange={e => setNext(e.target.value)} />
        </Row>
        <Row label={t('Confirm new password')} htmlFor="pw-again"
             help={mismatch ? <span className="text-red-400">{t('The passwords do not match.')}</span> : undefined}>
          <input id="pw-again" type="password" autoComplete="new-password" className="input"
                 value={again} onChange={e => setAgain(e.target.value)} />
        </Row>
        <div className="flex justify-end px-5 py-3">
          <button type="submit" className="btn-primary" disabled={!valid || change.isPending}>{t('Change password')}</button>
        </div>
      </form>
    </Panel>
  )
}

function TwoFactorPanel() {
  const { t } = useUi()
  const qc = useQueryClient()
  const status = useQuery({
    queryKey: ['totp-status'],
    queryFn: () => api.get<{ totp_enabled: boolean }>('/auth/totp/status').then(r => r.data),
  })
  const [setup, setSetup] = useState<{ secret: string; otpauth_uri: string } | null>(null)
  const [code, setCode] = useState('')
  const [disabling, setDisabling] = useState(false)
  const done = (msg: string) => {
    setSetup(null); setCode(''); setDisabling(false)
    qc.invalidateQueries({ queryKey: ['totp-status'] })
    toast.success(msg)
  }
  const start = useMutation({
    mutationFn: () => api.post<{ secret: string; otpauth_uri: string }>('/auth/totp/setup').then(r => r.data),
    onSuccess: setSetup,
    onError: e => toast.error(detail(e, t('Could not start the setup'))),
  })
  const confirm = useMutation({
    mutationFn: () => api.post('/auth/totp/confirm', { code }),
    onSuccess: () => done(t('Two-factor authentication is on')),
    onError: e => toast.error(detail(e, t('That code did not work'))),
  })
  const disable = useMutation({
    mutationFn: () => api.post('/auth/totp/disable', { code }),
    onSuccess: () => done(t('Two-factor authentication is off')),
    onError: e => toast.error(detail(e, t('That code did not work'))),
  })
  const codeInput = (id: string) => (
    <input id={id} value={code} onChange={e => setCode(e.target.value.replace(/[^0-9]/g, '').slice(0, 6))}
           inputMode="numeric" autoComplete="one-time-code" placeholder="123456"
           className="input w-32 font-mono tracking-[0.25em]" />
  )
  const on = status.data?.totp_enabled

  return (
    <Panel title={t('Two-factor authentication')}>
      <Row label={t('Authenticator app')}
           help={t('After your password, sign-in asks for a 6-digit code from an app such as Google Authenticator, 1Password or Authy.')}>
        {status.isLoading ? <p className="text-sm text-slate-400">{t('Checking…')}</p>
          : on ? (
            <div className="flex flex-wrap items-center gap-3">
              <span className="inline-flex items-center gap-1.5 text-sm text-green-400"><ShieldCheck className="h-4 w-4" /> {t('On')}</span>
              {!disabling && <button type="button" className="btn-secondary" onClick={() => setDisabling(true)}>{t('Turn off')}</button>}
            </div>
          ) : !setup ? (
            <div className="flex flex-wrap items-center gap-3">
              <span className="text-sm text-slate-400">{t('Off')}</span>
              <button type="button" className="btn-primary" disabled={start.isPending} onClick={() => start.mutate()}>
                {t('Set up')}
              </button>
            </div>
          ) : null}
      </Row>

      {setup && (
        <form onSubmit={e => { e.preventDefault(); if (code.length === 6) confirm.mutate() }}>
          <Row label={t('1. Scan this code')} help={t('Or, on the phone, type the key below into the app.')}>
            <div className="space-y-3">
              <div className="inline-block rounded-lg bg-white p-3">
                <QRCodeSVG value={setup.otpauth_uri} size={152} aria-label={t('QR code for the authenticator app')} />
              </div>
              <CopyField value={setup.secret.replace(/(.{4})/g, '$1 ').trim()} label={t('Setup key')} />
            </div>
          </Row>
          <Row label={t('2. Enter the code it shows')} htmlFor="totp-confirm">
            <div className="flex flex-wrap gap-2">
              {codeInput('totp-confirm')}
              <button type="submit" className="btn-primary" disabled={code.length !== 6 || confirm.isPending}>{t('Turn on')}</button>
              <button type="button" className="btn-secondary" onClick={() => { setSetup(null); setCode('') }}>{t('Cancel')}</button>
            </div>
          </Row>
        </form>
      )}

      {on && disabling && (
        <form onSubmit={e => { e.preventDefault(); if (code.length === 6) disable.mutate() }}>
          <Row label={t('Confirm with a current code')} help={t('Turning it off makes your password the only thing protecting the account.')}
               htmlFor="totp-disable">
            <div className="flex flex-wrap gap-2">
              {codeInput('totp-disable')}
              <button type="submit" className="btn-secondary text-red-300" disabled={code.length !== 6 || disable.isPending}>
                {t('Turn off')}
              </button>
              <button type="button" className="btn-secondary" onClick={() => { setDisabling(false); setCode('') }}>{t('Cancel')}</button>
            </div>
          </Row>
        </form>
      )}
    </Panel>
  )
}

// ── Plan & Usage ─────────────────────────────────────────────────────────────

function PlanUsage() {
  const { t, lang } = useUi()
  const billing = useQuery({
    queryKey: ['billing'],
    queryFn: () => api.get<{ plan?: string; requests_used?: number; requests_quota?: number }>('/billing').then(r => r.data),
  })
  const used = billing.data?.requests_used ?? 0
  const quota = billing.data?.requests_quota ?? 0
  const pct = quota > 0 ? Math.min(100, Math.round((used / quota) * 100)) : 0
  return (
    <Panel title={t('Subscription')}>
      <Row label={t('Plan')}>
        <span className="badge badge-active">{billing.data?.plan ?? '—'}</span>
      </Row>
      <Row label={t('API requests this month')} help={quota > 0 ? fmt(t('{n}% of the monthly allowance'), { n: pct }) : undefined}>
        <div className="space-y-2">
          <p className="text-sm text-slate-100">{used.toLocaleString(lang)}{quota > 0 && ` / ${quota.toLocaleString(lang)}`}</p>
          {quota > 0 && (
            <div className="h-2 overflow-hidden rounded-full bg-white/[0.06]" role="progressbar"
                 aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-label={t('Monthly allowance used')}>
              <div className={clsx('h-full rounded-full', pct > 80 ? 'bg-amber-500' : 'bg-brand-400')} style={{ width: `${pct}%` }} />
            </div>
          )}
        </div>
      </Row>
      <Row label={t('Plans and prices')}>
        <a href="https://www.shadow-warden-ai.com/price" target="_blank" rel="noreferrer"
           className="inline-flex items-center gap-1.5 text-sm text-brand-400 hover:underline">
          {t('Compare plans')} <ExternalLink className="h-3.5 w-3.5" />
        </a>
      </Row>
    </Panel>
  )
}

// ── Close Account ────────────────────────────────────────────────────────────

function CloseAccount() {
  const { t } = useUi()
  const totp = useQuery({
    queryKey: ['totp-status'],
    queryFn: () => api.get<{ totp_enabled: boolean }>('/auth/totp/status').then(r => r.data),
  })
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [confirm, setConfirm] = useState('')
  const needsCode = Boolean(totp.data?.totp_enabled)
  const ready = password !== '' && confirm === 'DELETE' && (!needsCode || code.length === 6)

  const exportData = useMutation({
    mutationFn: () => api.get('/me/export').then(r => r.data),
    onSuccess: data => {
      const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }))
      const a = document.createElement('a')
      a.href = url
      a.download = 'shadow-warden-account-export.json'
      a.click()
      URL.revokeObjectURL(url)
    },
    onError: e => toast.error(detail(e, t('Could not prepare the export'))),
  })
  const close = useMutation({
    mutationFn: () => api.post('/me/close', { password, confirm, ...(needsCode ? { totp_code: code } : {}) }),
    onSuccess: () => {
      setAccessToken(null)
      window.location.replace('/login/')
    },
    onError: e => toast.error(detail(e, t('The account was not closed'))),
  })

  return (
    <div className="space-y-5">
      <Panel title={t('Your data')}>
        <Row label={t('Download everything')}
             help={t('Your account, stores, products, shipping zones, order requests and customers (with their notes and journal), as one JSON file.')}>
          <button type="button" className="btn-secondary" disabled={exportData.isPending} onClick={() => exportData.mutate()}>
            <Download className="h-4 w-4" aria-hidden /> {t('Export data')}
          </button>
        </Row>
      </Panel>

      <form onSubmit={e => { e.preventDefault(); if (ready) close.mutate() }}>
        <Panel title={t('Close account')} tone="danger">
          <div className="px-5 py-4 text-sm text-slate-300">
            <p>{t('Closing is immediate and cannot be undone. It deletes:')}</p>
            <ul className="mt-2 list-disc space-y-1 pl-5 text-slate-400">
              <li>{t('your login and API keys;')}</li>
              <li>{t('your stores’ products, photos, categories and shipping zones;')}</li>
              <li>{t('every order request and the buyers’ contact details, customer cards, notes and journal.')}</li>
            </ul>
            <p className="mt-2 text-slate-400">
              {t('Storefronts go offline at once. Their addresses stay reserved so no one else can trade under them. Download your data first if you need your order history.')}
            </p>
          </div>
          <Row label={t('Password')} htmlFor="close-pw">
            <input id="close-pw" type="password" autoComplete="current-password" className="input"
                   value={password} onChange={e => setPassword(e.target.value)} />
          </Row>
          {needsCode && (
            <Row label={t('Authentication code')} help={t('From your authenticator app.')} htmlFor="close-code">
              <input id="close-code" inputMode="numeric" autoComplete="one-time-code" placeholder="123456"
                     className="input w-32 font-mono tracking-[0.25em]" value={code}
                     onChange={e => setCode(e.target.value.replace(/[^0-9]/g, '').slice(0, 6))} />
            </Row>
          )}
          <Row label={t('Type DELETE to confirm')} htmlFor="close-confirm">
            <input id="close-confirm" className="input font-mono" autoComplete="off" spellCheck={false}
                   value={confirm} onChange={e => setConfirm(e.target.value)} placeholder="DELETE" />
          </Row>
          <div className="flex justify-end px-5 py-3">
            <button type="submit" disabled={!ready || close.isPending}
                    className="inline-flex items-center gap-2 rounded-xl bg-red-600 px-5 py-2.5 text-sm font-semibold text-[#fff] hover:bg-red-500 disabled:cursor-not-allowed disabled:opacity-50">
              <Trash2 className="h-4 w-4" aria-hidden /> {t('Close my account')}
            </button>
          </div>
        </Panel>
      </form>
    </div>
  )
}

// ── Page ─────────────────────────────────────────────────────────────────────

export default function SettingsPage() {
  const [section, setSection] = useState<SectionId>('details')
  const { t } = useUi()
  useEffect(() => {
    const read = () => {
      const h = window.location.hash.slice(1) as SectionId
      if (SECTION_IDS.includes(h)) setSection(h)
    }
    read()
    window.addEventListener('hashchange', read)
    return () => window.removeEventListener('hashchange', read)
  }, [])
  const title = NAV.flatMap(g => g.items).find(i => 'id' in i && i.id === section)?.label ?? 'Settings'

  return (
    <>
      <TopBar title="Settings" />
      <div className="flex flex-1 flex-col gap-6 p-6 md:flex-row">
        <nav aria-label={t('Settings sections')} className="shrink-0 md:w-52">
          {NAV.map(g => (
            <div key={g.group} className="mb-4">
              <p className="mb-1 px-3 text-[11px] font-semibold uppercase tracking-wider text-slate-500">{t(g.group)}</p>
              <ul className="space-y-0.5">
                {g.items.map(item => {
                  const Icon = item.icon
                  const cls = 'flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-sm transition-colors'
                  return (
                    <li key={item.label}>
                      {'id' in item ? (
                        <a href={`#${item.id}`} aria-current={section === item.id ? 'page' : undefined}
                           className={clsx(cls, section === item.id
                             ? 'bg-brand-400/10 font-medium text-slate-100'
                             : 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-200')}>
                          <Icon className="h-4 w-4" aria-hidden /> {t(item.label)}
                        </a>
                      ) : (
                        <Link href={item.href} className={clsx(cls, 'text-slate-400 hover:bg-white/[0.04] hover:text-slate-200')}>
                          <Icon className="h-4 w-4" aria-hidden /> {t(item.label)}
                        </Link>
                      )}
                    </li>
                  )
                })}
              </ul>
            </div>
          ))}
        </nav>

        <div className="min-w-0 max-w-3xl flex-1 space-y-5">
          <h1 className="text-lg font-semibold text-slate-100">{t(title)}</h1>
          {section === 'details' && <AccountDetails />}
          {section === 'security' && <div className="space-y-5"><PasswordPanel /><TwoFactorPanel /></div>}
          {section === 'billing' && <PlanUsage />}
          {section === 'close' && <CloseAccount />}
        </div>
      </div>
    </>
  )
}
