// Account preferences held on the server (/portal/me/preferences). This device
// keeps a copy in localStorage so a page paints right before the server answers.
import { api } from './api'

export interface AccountPrefs {
  ui_language: string
  theme: 'light' | 'dark' | 'system'
  /** IANA zone; empty means the browser's own. */
  timezone: string
  use_24h_clock: boolean
  notify_site_quarantine: boolean
  notify_doc_stale_180d: boolean
  notify_quota_80pct: boolean
}

export interface PrefsAnswer { preferences: AccountPrefs; saved: boolean }

export const PREFS_KEY = ['preferences']

export const fetchPrefs = () => api.get<PrefsAnswer>('/me/preferences').then(r => r.data)

export const savePrefs = (p: AccountPrefs) => api.put<PrefsAnswer>('/me/preferences', p).then(r => r.data)
