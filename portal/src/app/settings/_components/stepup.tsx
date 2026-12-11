'use client'
// Password plus second factor, asked again before something that matters.
import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { api } from '@/lib/api'
import { useUi } from '@/lib/ui-i18n'

export interface SecurityStatus {
  totp_enabled: boolean
  recovery_codes_remaining: number
  password_changed_at: string | null
}

export const useSecurityStatus = () => useQuery({
  queryKey: ['totp-status'],
  queryFn: () => api.get<SecurityStatus>('/auth/totp/status').then(r => r.data),
})

export const detail = (e: unknown, fallback: string) => {
  const d = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof d === 'string' ? d : fallback
}

/** A refusal, said inside the dialog: a toast would sit behind it, unannounced. */
export function Refusal({ error, fallback }: { error: unknown; fallback: string }) {
  if (!error) return null
  return <p role="alert" className="text-sm text-red-400">{detail(error, fallback)}</p>
}

export interface StepUp { password: string; totp_code?: string; recovery_code?: string }

export function useStepUp(needsCode: boolean, { allowRecovery = true } = {}) {
  const { t } = useUi()
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [recovery, setRecovery] = useState(false)
  const codeReady = recovery ? code.replace(/[\s-]/g, '').length === 10 : code.length === 6
  const ready = password !== '' && (!needsCode || codeReady)
  const payload: StepUp = {
    password,
    ...(needsCode ? (recovery ? { recovery_code: code.trim() } : { totp_code: code }) : {}),
  }
  const field = 'block text-sm font-medium text-slate-100'
  const fields = (
    <>
      <label className={field}>{t('Password')}
        {/* new-password: a browser does not fill it in by itself. */}
        <input type="password" autoComplete="new-password" className="input mt-1"
               value={password} onChange={e => setPassword(e.target.value)} />
      </label>
      {needsCode && (
        <div>
          <label className={field}>{recovery ? t('Recovery code') : t('Authentication code')}
            <input className="input mt-1 font-mono tracking-[0.2em]" value={code} spellCheck={false}
                   autoComplete={recovery ? 'off' : 'one-time-code'} inputMode={recovery ? 'text' : 'numeric'}
                   placeholder={recovery ? 'XXXXX-XXXXX' : '123456'}
                   onChange={e => setCode(recovery
                     ? e.target.value.toUpperCase().replace(/\s/g, '').slice(0, 11)
                     : e.target.value.replace(/[^0-9]/g, '').slice(0, 6))} />
          </label>
          {allowRecovery && (
            <button type="button" className="mt-1 text-xs text-brand-400 hover:underline"
                    onClick={() => { setRecovery(!recovery); setCode('') }}>
              {recovery ? t('Use the authenticator app') : t('Use a recovery code')}
            </button>
          )}
        </div>
      )}
    </>
  )
  return { fields, payload, ready }
}
