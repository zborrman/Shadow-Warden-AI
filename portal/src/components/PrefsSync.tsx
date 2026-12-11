'use client'
// Keeps language, theme, time zone and clock the same on every device.
// First answer from the server wins; an account that never saved anything takes
// this device's choices. After that, a change made anywhere in the portal (the
// settings page, the theme button in the menu) is sent up.
import { useEffect, useRef } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { PREFS_KEY, fetchPrefs, savePrefs, type AccountPrefs, type PrefsAnswer } from '@/lib/account'
import { readPrefs, usePrefs } from '@/lib/prefs'
import { isLang, readLang, useUi } from '@/lib/ui-i18n'
import { readThemeMode, useTheme } from '@/components/ui/ThemeProvider'

type DevicePrefs = Pick<AccountPrefs, 'ui_language' | 'theme' | 'timezone' | 'use_24h_clock'>

function onThisDevice(): DevicePrefs {
  const p = readPrefs()
  return { ui_language: readLang(), theme: readThemeMode(), timezone: p.timeZone, use_24h_clock: !p.hour12 }
}

export function PrefsSync() {
  const { lang, setLang } = useUi()
  const { mode, setTheme } = useTheme()
  const [prefs, setPrefs] = usePrefs()
  const qc = useQueryClient()
  const server = useQuery({ queryKey: PREFS_KEY, queryFn: fetchPrefs, staleTime: Infinity })
  /** The device fields the server holds, once known. */
  const synced = useRef<string | null>(null)

  const push = (full: AccountPrefs) => {
    qc.setQueryData<PrefsAnswer>(PREFS_KEY, { preferences: full, saved: true })
    // Offline or refused: this device keeps the choice and the next change retries.
    savePrefs(full).catch(() => { synced.current = '' })
  }

  const first = server.data
  useEffect(() => {
    if (!first || synced.current !== null) return
    const p = first.preferences
    if (first.saved) {
      synced.current = JSON.stringify({
        ui_language: p.ui_language, theme: p.theme, timezone: p.timezone, use_24h_clock: p.use_24h_clock,
      })
      if (isLang(p.ui_language)) setLang(p.ui_language)
      setTheme(p.theme)
      setPrefs({ timeZone: p.timezone, hour12: !p.use_24h_clock })
    } else {
      const device = onThisDevice()
      synced.current = JSON.stringify(device)
      push({ ...p, ...device })
    }
  // Runs once, when the first answer arrives.
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [first])

  useEffect(() => {
    const current = qc.getQueryData<PrefsAnswer>(PREFS_KEY)
    if (synced.current === null || !current) return
    const device = onThisDevice()
    const text = JSON.stringify(device)
    if (text === synced.current) return
    synced.current = text
    push({ ...current.preferences, ...device })
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [lang, mode, prefs])

  return null
}
