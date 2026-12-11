import axios from 'axios'

export const API_URL = process.env.NEXT_PUBLIC_API_URL || 'https://api.shadow-warden-ai.com'

// Token stored in memory — never localStorage (XSS protection)
let _accessToken: string | null = null

export function setAccessToken(token: string | null) { _accessToken = token }
export function getAccessToken() { return _accessToken }

export const api = axios.create({
  baseURL: `${API_URL}/portal`,
  withCredentials: true,   // sends the HttpOnly refresh cookie
})

// Attach access token to every request
api.interceptors.request.use(cfg => {
  if (_accessToken) cfg.headers['Authorization'] = `Bearer ${_accessToken}`
  return cfg
})

// Auto-refresh on 401
let _refreshing: Promise<string> | null = null

/** One refresh at a time, shared by the axios interceptor and fetch-based callers (the assistant stream). */
export function refreshAccessToken(): Promise<string> {
  if (!_refreshing) {
    _refreshing = axios
      .post(`${API_URL}/portal/auth/refresh`, {}, { withCredentials: true })
      .then(r => {
        const token = r.data.access_token as string
        setAccessToken(token)
        _refreshing = null
        return token
      })
      .catch(e => {
        _refreshing = null
        setAccessToken(null)
        throw e
      })
  }
  return _refreshing
}

// On these a 401 is the answer (wrong password or code), not an expired
// session: refreshing and replaying would spend a second attempt of the five
// the server allows, and reloading /login/ would hide the message.
// Signed-out routes: never refreshed, or a bad cookie would make refresh retry itself.
const SIGNED_OUT = /\/auth\/(login|register|refresh|totp\/complete|forgot-password|reset-password)\/?$/
// Step-up routes: refreshed only when the access token itself has expired.
const STEP_UP = /\/auth\/totp\/disable\/?$|\/me\/(change-password|close|export|2fa\/recovery-codes\/regenerate)\/?$/

api.interceptors.response.use(
  r => r,
  async err => {
    const original = err.config
    const url = original.url ?? ''
    const why = String(err.response?.data?.detail ?? '')
    // A session signed out elsewhere goes through refresh too, which sends the tab to sign-in.
    const expired = why.startsWith('Invalid token') || why === 'This session was signed out.'
    if (err.response?.status === 401 && !original._retry && !SIGNED_OUT.test(url)
        && (expired || !STEP_UP.test(url))) {
      original._retry = true
      try {
        const newToken = await refreshAccessToken()
        original.headers['Authorization'] = `Bearer ${newToken}`
        return axios(original)
      } catch {
        // Refresh failed → redirect to login
        if (typeof window !== 'undefined') window.location.href = '/login/'
      }
    }
    return Promise.reject(err)
  }
)

/** Authorization header for the portal's own /api/* proxies, which check the session. */
export function sessionHeaders(): Record<string, string> {
  return _accessToken ? { Authorization: `Bearer ${_accessToken}` } : {}
}
