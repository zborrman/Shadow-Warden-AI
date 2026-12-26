import { queryClient } from '@/lib/queryClient'
import { api, setAccessToken } from './api'

export interface LoginResult {
  access_token: string
  expires_in: number
}

/** With two-factor on, the server answers with a short-lived session instead of a token. */
export interface TotpChallenge {
  requires_totp: true
  totp_session: string
}

/** No authenticator yet: two-step sign-in is required, so the password opens enrolment only. */
export interface TotpSetupRequired {
  requires_totp_setup: true
  setup_session: string
}

export type LoginAnswer = LoginResult | TotpChallenge | TotpSetupRequired

export async function login(email: string, password: string): Promise<LoginAnswer> {
  const { data } = await api.post<LoginAnswer>('/auth/login', { email, password })
  if ('requires_totp' in data || 'requires_totp_setup' in data) return data
  setAccessToken(data.access_token)
  return data
}

/** Required enrolment, step 1: a fresh key for the authenticator app. */
export async function enrollStart(setup_session: string): Promise<{ secret: string; otpauth_uri: string }> {
  const { data } = await api.post('/auth/totp/enroll/start', { setup_session })
  return data
}

/** Required enrolment, step 2: the first code turns 2FA on and opens the session. */
export async function enrollFinish(setup_session: string, code: string): Promise<LoginResult> {
  const { data } = await api.post<LoginResult>('/auth/totp/enroll/finish', { setup_session, code })
  setAccessToken(data.access_token)
  return data
}

/** Second step of a two-factor sign-in: a code from the authenticator app, or a recovery code. */
export async function completeTotp(totp_session: string, code: string, recovery = false): Promise<LoginResult> {
  const { data } = await api.post<LoginResult>('/auth/totp/complete',
    recovery ? { totp_session, recovery_code: code.trim() } : { totp_session, code })
  setAccessToken(data.access_token)
  return data
}

export async function register(email: string, password: string, display_name?: string) {
  const { data } = await api.post('/auth/register', { email, password, display_name })
  return data
}

const leaving = new Set<() => Promise<boolean>>()
/** Work to finish while the session still holds, such as a last save. It must end by itself.
 *  False stops the sign-out: the user chose to keep unsaved work. */
export const onSignOut = (f: () => Promise<boolean>) => { leaving.add(f) }

/** False when the user chose to stay. */
export async function logout(): Promise<boolean> {
  const ended = await Promise.allSettled([...leaving].map(f => f()))
  if (ended.some(r => r.status === 'fulfilled' && !r.value)) return false
  await api.post('/auth/logout').catch(() => {})
  setAccessToken(null)
  // Sign-out navigates inside the app, so the query cache would outlive the
  // session: the next account to sign in on this tab would first be shown the
  // previous seller's profile, stores and customers. Drop it with the token.
  queryClient.clear()
  return true
}

export async function refreshSession(): Promise<boolean> {
  try {
    const { data } = await api.post<LoginResult>('/auth/refresh')
    setAccessToken(data.access_token)
    return true
  } catch {
    setAccessToken(null)
    return false
  }
}

export async function forgotPassword(email: string) {
  const { data } = await api.post('/auth/forgot-password', { email })
  return data
}

export async function resetPassword(token: string, new_password: string) {
  const { data } = await api.post('/auth/reset-password', { token, new_password })
  return data
}
