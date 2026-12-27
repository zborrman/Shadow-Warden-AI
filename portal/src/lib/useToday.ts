'use client'
// The local date for warnings, kept right while a page stays open: looked at every minute and when the tab
// comes back. The page is drawn again only when the day has changed.
import { useSyncExternalStore } from 'react'
import { todayHere } from './docWarnings'

function watch(tell: () => void) {
  const timer = window.setInterval(tell, 60_000)
  document.addEventListener('visibilitychange', tell)
  window.addEventListener('focus', tell)
  return () => { window.clearInterval(timer); document.removeEventListener('visibilitychange', tell); window.removeEventListener('focus', tell) }
}
export const useToday = () => useSyncExternalStore(watch, () => todayHere(), () => '')
