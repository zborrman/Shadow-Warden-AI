// Drafts kept in this browser tab only. Browser storage may be blocked (SecurityError) or full: then
// every call quietly does nothing and the draft lives in memory.
function session(): Storage | null {
  try { return typeof window === 'undefined' ? null : window.sessionStorage } catch { return null }
}
export function readStored(key: string): string | null {
  try { return session()?.getItem(key) ?? null } catch { return null }
}
export function writeStored(key: string, value: unknown): void {
  try { session()?.setItem(key, JSON.stringify(value)) } catch { /* keep the draft in memory */ }
}
export function removeStored(key: string): void {
  try { session()?.removeItem(key) } catch { /* nothing to remove */ }
}
