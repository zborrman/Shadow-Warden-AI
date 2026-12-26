// Drafts kept in this browser tab only. Browser storage may be blocked (SecurityError) or full: then
// every call does nothing, the draft lives in memory, and writeStored says false.
function session(): Storage | null {
  try { return typeof window === 'undefined' ? null : window.sessionStorage } catch { return null }
}
export function readStored(key: string): string | null {
  try { return session()?.getItem(key) ?? null } catch { return null }
}
export function writeStored(key: string, value: unknown): boolean {
  try {
    const store = session()
    store?.setItem(key, JSON.stringify(value))
    return !!store
  } catch { return false }
}
export function removeStored(key: string): void {
  try { session()?.removeItem(key) } catch { /* nothing to remove */ }
}
