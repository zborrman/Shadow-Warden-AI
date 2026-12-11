'use client'
import { useState } from 'react'
import Link from 'next/link'
import { useRouter } from 'next/navigation'
import { completeTotp, login } from '@/lib/auth'
import { AuthShell, ErrorNote, Spinner, detailOf, field, labelCls, primary, secondary, textLink } from '@/components/auth/AuthShell'
import { PasswordField } from '@/components/auth/PasswordField'
import { TotpEnroll } from '@/components/auth/TotpEnroll'
import { useUi } from '@/lib/ui-i18n'

const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/

export default function LoginPage() {
  const router = useRouter()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [totpSession, setTotpSession] = useState('')
  const [setupSession, setSetupSession] = useState('')
  const [code, setCode] = useState('')
  const [useRecovery, setUseRecovery] = useState(false)
  const codeReady = useRecovery ? code.replace(/[\s-]/g, '').length === 10 : code.length === 6
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const { t } = useUi()

  async function onSignin(e: React.FormEvent) {
    e.preventDefault()
    setError('')
    if (!EMAIL.test(email.trim())) return setError(t('Enter a valid work email.'))
    if (!password) return setError(t('Enter your password.'))
    setBusy(true)
    try {
      const r = await login(email.trim(), password)
      if ('requires_totp' in r) { setTotpSession(r.totp_session); setPassword(''); return }
      if ('requires_totp_setup' in r) { setSetupSession(r.setup_session); setPassword(''); return }
      router.replace('/dashboard/')
    } catch (err) {
      setError(detailOf(err, t('Sign-in failed. Please try again.')))
    } finally {
      setBusy(false)
    }
  }

  async function onCode(e: React.FormEvent) {
    e.preventDefault()
    setError('')
    if (!codeReady) return setError(useRecovery ? t('Enter all 10 characters of the code.') : t('Enter all 6 digits.'))
    setBusy(true)
    try {
      await completeTotp(totpSession, code, useRecovery)
      router.replace('/dashboard/')
    } catch (err) {
      const msg = detailOf(err, t('That code did not work. Try the current one.'))
      setError(msg)
      // An expired step-one session cannot be retried with another code.
      if (msg.includes('expired')) { setTotpSession(''); setCode('') }
    } finally {
      setBusy(false)
    }
  }

  if (setupSession) {
    return <TotpEnroll setupSession={setupSession} step="Before you continue"
                       lead="Two-step verification is now required for every account. Link an authenticator app once; after that you sign in with a code."
                       onDone={() => router.replace('/dashboard/')} />
  }

  if (totpSession) {
    return (
      <AuthShell step={t('Step 2 of 2')} title={t('Two-step verification')}
                 lead={t('Open your authenticator app and enter the current code for Shadow Warden.')}>
        {error && <ErrorNote>{error}</ErrorNote>}
        <form onSubmit={onCode} className="flex flex-col gap-4">
          {useRecovery ? (
            <label className={labelCls}>{t('Recovery code')}
              <input value={code} onChange={e => setCode(e.target.value.toUpperCase().replace(/\s/g, '').slice(0, 11))}
                     autoComplete="off" spellCheck={false} autoFocus placeholder="XXXXX-XXXXX"
                     className={`${field} min-h-[56px] font-mono text-[20px] tracking-[0.2em] text-center`} />
            </label>
          ) : (
            <label className={labelCls}>{t('6-digit code from your authenticator app')}
              <input value={code} onChange={e => setCode(e.target.value.replace(/[^0-9]/g, '').slice(0, 6))}
                     inputMode="numeric" autoComplete="one-time-code" autoFocus placeholder="000000"
                     className={`${field} min-h-[56px] font-mono text-[24px] tracking-[0.4em] text-center`} />
            </label>
          )}
          <button type="submit" disabled={busy || !codeReady} className={primary}>
            {busy ? <Spinner /> : t('Verify and sign in')}
          </button>
          <button type="button" onClick={() => { setUseRecovery(!useRecovery); setCode(''); setError('') }} className={secondary}>
            {useRecovery ? t('Use the authenticator app') : t('Use a recovery code')}
          </button>
          <button type="button" onClick={() => { setTotpSession(''); setCode(''); setError('') }} className={secondary}>
            {t('Use a different account')}
          </button>
        </form>
      </AuthShell>
    )
  }

  return (
    <AuthShell step={t('Step 1 of 2')} title={t('Sign in')}
               lead={t('Use your work email. A code from your authenticator app comes next.')}
               footer={<p className="m-0 text-[14px] text-[#8b98a8]">{t('New here?')} <Link href="/register/" className={textLink}>{t('Create an account')}</Link></p>}>
      <nav aria-label={t('Account')} className="grid grid-cols-2 gap-1 p-1 rounded-lg border border-[#232c38] bg-[#151b23]">
        <span aria-current="page" className="min-h-[40px] rounded-md bg-[#0d1117] text-[14px] font-semibold flex items-center justify-center shadow-sm">{t('Sign in')}</span>
        <Link href="/register/" className="min-h-[40px] rounded-md text-[14px] font-semibold text-[#8b98a8] flex items-center justify-center no-underline hover:text-[#e6edf3]">{t('Create account')}</Link>
      </nav>
      {error && <ErrorNote>{error}</ErrorNote>}
      <form onSubmit={onSignin} className="flex flex-col gap-4" noValidate>
        <label className={labelCls}>{t('Work email')}
          <input type="email" name="email" autoComplete="username" value={email} onChange={e => setEmail(e.target.value)}
                 placeholder="you@company.com" className={field} />
        </label>
        <div className="flex flex-col gap-1">
          <PasswordField label={t('Password')} value={password} onChange={setPassword} autoComplete="current-password" id="pw-in" name="password" />
          <Link href="/forgot-password/" className={`${textLink} text-[13px] self-end mt-1`}>{t('Forgot password?')}</Link>
        </div>
        <button type="submit" disabled={busy} className={primary}>{busy ? <Spinner /> : t('Continue')}</button>
      </form>
    </AuthShell>
  )
}
