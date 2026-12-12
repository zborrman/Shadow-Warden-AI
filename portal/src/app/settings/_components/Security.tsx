'use client'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { QRCodeSVG } from 'qrcode.react'
import { Copy, Download, ShieldCheck } from 'lucide-react'
import { Modal } from '@/components/ui/Modal'
import { CopyField, Panel, PanelActions, Row } from '@/components/ui/settings'
import { api } from '@/lib/api'
import { MIN_LENGTH, passwordRules } from '@/lib/password'
import { formatWhen, usePrefs } from '@/lib/prefs'
import { fmt, useUi } from '@/lib/ui-i18n'
import { Refusal, detail, useSecurityStatus, useStepUp } from './stepup'

/** Everything on this page that an action may change. */
function useRefreshSecurity() {
  const qc = useQueryClient()
  return () => {
    for (const key of ['totp-status', 'sessions', 'security-activity']) qc.invalidateQueries({ queryKey: [key] })
  }
}

// ── Password ─────────────────────────────────────────────────────────────────

function PasswordModal({ onClose }: { onClose: () => void }) {
  const { t, lang } = useUi()
  const refresh = useRefreshSecurity()
  const [cur, setCur] = useState('')
  const [next, setNext] = useState('')
  const [again, setAgain] = useState('')
  const mismatch = again !== '' && next !== again
  const rules = passwordRules(next)
  const valid = cur !== '' && rules.every(r => r.ok) && next === again
  const change = useMutation({
    mutationFn: () => api.post('/me/change-password', { current_password: cur, new_password: next }),
    onSuccess: () => { refresh(); toast.success(t('Password changed. Other devices were signed out.')); onClose() },
  })
  const label = 'block text-sm font-medium text-slate-100'
  return (
    <Modal title={t('Change password')} onClose={onClose}>
      <form className="space-y-4" onSubmit={e => { e.preventDefault(); if (valid) change.mutate() }}>
        <label className={label}>{t('Current password')}
          <input type="password" autoComplete="current-password" className="input mt-1"
                 value={cur} onChange={e => setCur(e.target.value)} />
        </label>
        <label className={label}>{t('New password')}
          <input type="password" autoComplete="new-password" className="input mt-1"
                 value={next} onChange={e => setNext(e.target.value)} />
        </label>
        <p className="text-xs text-slate-400">
          {next ? fmt(t('Still needed: {list}'), { list: rules.filter(r => !r.ok).map(r => lang === 'en' ? r.label.toLowerCase() : t(r.label)).join(', ') || t('nothing — strong') })
            : fmt(t('{n}+ characters with upper and lower case, a number and a symbol.'), { n: MIN_LENGTH })}
        </p>
        <label className={label}>{t('Confirm new password')}
          <input type="password" autoComplete="new-password" className="input mt-1"
                 value={again} onChange={e => setAgain(e.target.value)} />
        </label>
        {mismatch && <p className="text-xs text-red-400">{t('The passwords do not match.')}</p>}
        <Refusal error={change.error} fallback={t('Could not change the password')} />
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose}>{t('Cancel')}</button>
          <button type="submit" className="btn-primary" disabled={!valid || change.isPending}>{t('Change password')}</button>
        </div>
      </form>
    </Modal>
  )
}

function PasswordPanel() {
  const { t } = useUi()
  const [prefs] = usePrefs()
  const status = useSecurityStatus()
  const [open, setOpen] = useState(false)
  const changed = status.data?.password_changed_at
  return (
    <Panel title={t('Password')}>
      <Row label={t('Password')}
           help={changed ? fmt(t('Last changed: {when}'), { when: formatWhen(changed, true, prefs) })
             : t('Last changed: no change recorded.')}>
        <button type="button" className="btn-secondary" onClick={() => setOpen(true)}>{t('Change password')}</button>
      </Row>
      {open && <PasswordModal onClose={() => setOpen(false)} />}
    </Panel>
  )
}

// ── Two-factor ───────────────────────────────────────────────────────────────

function TurnOffModal({ onClose }: { onClose: () => void }) {
  const { t } = useUi()
  const refresh = useRefreshSecurity()
  const stepUp = useStepUp(true)
  const disable = useMutation({
    mutationFn: () => api.post('/auth/totp/disable', stepUp.payload),
    onSuccess: () => { refresh(); toast.success(t('Two-factor authentication is off')); onClose() },
  })
  return (
    <Modal title={t('Turn off two-factor authentication')} onClose={onClose}>
      <p className="text-sm text-slate-400">
        {t('Your recovery codes are deleted, and your next sign-in will ask you to set up an authenticator again.')}
      </p>
      <form className="space-y-4" onSubmit={e => { e.preventDefault(); if (stepUp.ready) disable.mutate() }}>
        {stepUp.fields}
        <Refusal error={disable.error} fallback={t('That code did not work')} />
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose}>{t('Cancel')}</button>
          <button type="submit" className="btn-secondary text-red-300" disabled={!stepUp.ready || disable.isPending}>
            {t('Turn off')}
          </button>
        </div>
      </form>
    </Modal>
  )
}

function TwoFactorPanel() {
  const { t } = useUi()
  const refresh = useRefreshSecurity()
  const status = useSecurityStatus()
  const [setup, setSetup] = useState<{ secret: string; otpauth_uri: string } | null>(null)
  const [code, setCode] = useState('')
  const [turningOff, setTurningOff] = useState(false)
  const start = useMutation({
    mutationFn: () => api.post<{ secret: string; otpauth_uri: string }>('/auth/totp/setup').then(r => r.data),
    onSuccess: setSetup,
    onError: e => toast.error(detail(e, t('Could not start the setup'))),
  })
  const confirm = useMutation({
    mutationFn: () => api.post('/auth/totp/confirm', { code }),
    onSuccess: () => { setSetup(null); setCode(''); refresh(); toast.success(t('Two-factor authentication is on')) },
    onError: e => toast.error(detail(e, t('That code did not work'))),
  })
  const on = status.data?.totp_enabled

  return (
    <Panel title={t('Two-factor authentication')}>
      <Row label={t('Authenticator app')}
           help={t('After your password, sign-in asks for a 6-digit code from an app such as 1Password, Google Authenticator, Microsoft Authenticator, or Aegis.')}>
        {status.isLoading ? <p className="text-sm text-slate-400">{t('Checking…')}</p>
          : on ? (
            <div className="flex flex-wrap items-center gap-3">
              <span className="inline-flex items-center gap-1.5 text-sm text-green-400"><ShieldCheck className="h-4 w-4" aria-hidden /> {t('On')}</span>
              <button type="button" className="btn-secondary" onClick={() => setTurningOff(true)}>{t('Turn off')}</button>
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
              <input id="totp-confirm" value={code} onChange={e => setCode(e.target.value.replace(/[^0-9]/g, '').slice(0, 6))}
                     inputMode="numeric" autoComplete="one-time-code" placeholder="123456"
                     className="input w-32 font-mono tracking-[0.25em]" />
              <button type="submit" className="btn-primary" disabled={code.length !== 6 || confirm.isPending}>{t('Turn on')}</button>
              <button type="button" className="btn-secondary" onClick={() => { setSetup(null); setCode('') }}>{t('Cancel')}</button>
            </div>
          </Row>
        </form>
      )}

      {turningOff && <TurnOffModal onClose={() => setTurningOff(false)} />}
    </Panel>
  )
}

// ── Recovery codes ───────────────────────────────────────────────────────────

function NewCodesModal({ onClose }: { onClose: () => void }) {
  const { t } = useUi()
  const refresh = useRefreshSecurity()
  const stepUp = useStepUp(true, { allowRecovery: false })
  // Held only here: closing the dialog is the last anyone sees of them.
  const [codes, setCodes] = useState<string[] | null>(null)
  const make = useMutation({
    mutationFn: () => api.post<{ recovery_codes: string[] }>('/me/2fa/recovery-codes/regenerate', stepUp.payload)
      .then(r => r.data.recovery_codes),
    onSuccess: c => { setCodes(c); refresh() },
  })
  const [copied, setCopied] = useState('')
  const text = (codes ?? []).join('\n')
  const copy = () => {
    navigator.clipboard?.writeText(text)
      .then(() => setCopied(t('Copied')))
      .catch(() => setCopied(t('Copying is blocked. Download the file instead.')))
  }
  const download = () => {
    const url = URL.createObjectURL(new Blob([text + '\n'], { type: 'text/plain' }))
    const a = document.createElement('a')
    a.href = url
    a.download = 'shadow-warden-recovery-codes.txt'
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <Modal title={t('New recovery codes')} onClose={onClose} busy={make.isPending}>
      {codes ? (
        <>
          <p className="text-sm text-slate-300">
            {t('Save these now. They are shown only this once, and each one works one time.')}
          </p>
          <ul className="grid grid-cols-2 gap-2 font-mono text-sm text-slate-100" aria-label={t('Recovery codes')}>
            {codes.map(c => <li key={c}>{c}</li>)}
          </ul>
          <p role="status" className="text-sm text-slate-300">{copied}</p>
          <div className="flex flex-wrap justify-end gap-2">
            <button type="button" className="btn-secondary" onClick={copy}><Copy className="h-4 w-4" aria-hidden /> {t('Copy')}</button>
            <button type="button" className="btn-secondary" onClick={download}><Download className="h-4 w-4" aria-hidden /> {t('Download .txt')}</button>
            <button type="button" className="btn-primary" onClick={onClose}>{t('Done')}</button>
          </div>
        </>
      ) : (
        <form className="space-y-4" onSubmit={e => { e.preventDefault(); if (stepUp.ready) make.mutate() }}>
          <p className="text-sm text-slate-400">{t('Making new codes cancels all the old ones.')}</p>
          {stepUp.fields}
          <Refusal error={make.error} fallback={t('Could not create new codes')} />
          <div className="flex justify-end gap-2">
            <button type="button" className="btn-secondary" disabled={make.isPending} onClick={onClose}>{t('Cancel')}</button>
            <button type="submit" className="btn-primary" disabled={!stepUp.ready || make.isPending}>{t('Generate')}</button>
          </div>
        </form>
      )}
    </Modal>
  )
}

function RecoveryCodes() {
  const { t } = useUi()
  const status = useSecurityStatus()
  const [open, setOpen] = useState(false)
  if (!status.data?.totp_enabled) return null
  return (
    <Panel title={t('Recovery codes')}>
      <Row label={status.data.recovery_codes_remaining
             ? fmt(t('{n} of 8 codes remaining'), { n: status.data.recovery_codes_remaining })
             : t('No recovery codes left')}
           help={t('A recovery code signs you in when your authenticator is lost.')}>
        <button type="button" className="btn-secondary" onClick={() => setOpen(true)}>{t('Generate new codes')}</button>
      </Row>
      {open && <NewCodesModal onClose={() => setOpen(false)} />}
    </Panel>
  )
}

// ── Sessions and activity ────────────────────────────────────────────────────

interface Session {
  session_id: string; device_label: string; masked_ip: string
  created_at: string; last_active_at: string; is_current: boolean
}

function Sessions() {
  const { t } = useUi()
  const [prefs] = usePrefs()
  const refresh = useRefreshSecurity()
  const list = useQuery({ queryKey: ['sessions'], queryFn: () => api.get<Session[]>('/me/sessions').then(r => r.data) })
  const revoke = useMutation({
    mutationFn: (id: string) => api.delete(`/me/sessions/${encodeURIComponent(id)}`),
    onSuccess: () => { refresh(); toast.success(t('Signed out that device')) },
    onError: e => toast.error(detail(e, t('Could not sign it out'))),
  })
  const others = useMutation({
    mutationFn: () => api.post('/me/sessions/revoke-others'),
    onSuccess: () => { refresh(); toast.success(t('Signed out all other sessions')) },
    onError: e => toast.error(detail(e, t('Could not sign them out'))),
  })
  const rows = list.data ?? []
  return (
    <Panel title={t('Active sessions')}>
      {list.isError && <p className="px-5 py-3 text-sm text-red-400">{t('Could not load the sessions.')}</p>}
      {rows.map(s => (
        <div key={s.session_id} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3">
          <div>
            <p className="text-sm font-medium text-slate-100">
              {s.device_label}
              {s.is_current && <span className="badge badge-active ml-2">{t('This device')}</span>}
            </p>
            <p className="text-xs text-slate-400">
              {s.masked_ip && `${s.masked_ip} · `}{fmt(t('Last active {when}'), { when: formatWhen(s.last_active_at, true, prefs) })}
            </p>
          </div>
          {!s.is_current && (
            <button type="button" className="btn-secondary" disabled={revoke.isPending}
                    onClick={() => revoke.mutate(s.session_id)}>{t('Revoke')}</button>
          )}
        </div>
      ))}
      <PanelActions>
        <button type="button" className="btn-secondary" disabled={others.isPending}
                onClick={() => others.mutate()}>{t('Sign out all other sessions')}</button>
      </PanelActions>
    </Panel>
  )
}

const EVENTS: Record<string, string> = {
  'auth.login_success': 'Signed in',
  'auth.login_failed': 'Failed sign-in',
  'auth.logout': 'Signed out',
  'auth.password_changed': 'Password changed',
  'auth.2fa_enabled': 'Two-factor turned on',
  'auth.2fa_disabled': 'Two-factor turned off',
  'auth.recovery_codes_regenerated': 'New recovery codes created',
  'auth.recovery_code_used': 'Recovery code used',
  'auth.session_revoked': 'A session was signed out',
  'auth.other_sessions_revoked': 'All other sessions signed out',
  'account.export_downloaded': 'Account data downloaded',
  'apikey.created': 'API key created',
  'apikey.rolled': 'API key rolled',
  'apikey.revoked': 'API key revoked',
  'slack.workspace_connected': 'Slack workspace connected',
  'slack.workspace_disconnected': 'Slack workspace disconnected',
  'slack.deal_room_approved': 'Slack deal room invite approved',
}

interface Activity { event_type: string; device_label: string; masked_ip: string; created_at: string }

function RecentActivity() {
  const { t } = useUi()
  const [prefs] = usePrefs()
  const list = useQuery({
    queryKey: ['security-activity'],
    queryFn: () => api.get<Activity[]>('/me/security/audit-log?limit=25').then(r => r.data),
  })
  const rows = list.data ?? []
  return (
    <Panel title={t('Recent security activity')}>
      {list.isError ? <p className="px-5 py-3 text-sm text-red-400">{t('Could not load the activity.')}</p>
        : rows.length === 0 ? <p className="px-5 py-3 text-sm text-slate-400">{t('Nothing recorded yet.')}</p>
        : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead>
                <tr className="text-xs text-slate-400">
                  <th scope="col" className="px-5 py-2 font-medium">{t('Event')}</th>
                  <th scope="col" className="px-3 py-2 font-medium">{t('Device')}</th>
                  <th scope="col" className="px-3 py-2 font-medium">{t('Network')}</th>
                  <th scope="col" className="px-5 py-2 font-medium">{t('When')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {rows.map((a, i) => (
                  <tr key={`${a.created_at}-${i}`}>
                    <td className="px-5 py-2 text-slate-100">{t(EVENTS[a.event_type] ?? a.event_type)}</td>
                    <td className="px-3 py-2 text-slate-400">{a.device_label}</td>
                    <td className="px-3 py-2 font-mono text-xs text-slate-400">{a.masked_ip || '—'}</td>
                    <td className="whitespace-nowrap px-5 py-2 text-slate-400">{formatWhen(a.created_at, true, prefs)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
    </Panel>
  )
}

export function Security() {
  return (
    <div className="space-y-5">
      <PasswordPanel />
      <TwoFactorPanel />
      <RecoveryCodes />
      <Sessions />
      <RecentActivity />
    </div>
  )
}
