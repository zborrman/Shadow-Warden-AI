// Files the browser makes on this screen. Nothing here is sent anywhere.
import type { Doc } from '@/lib/cargoDocs'

export const slug = (s: string) => s.replace(/[^0-9A-Za-z]+/g, '-').replace(/^-|-$/g, '').toLowerCase()

export async function savePdf(docs: { doc: Doc; draft: boolean }[], name: string) {
  const { cargoPdf } = await import('@/lib/cargoDocsPdf')
  const now = new Date(), day = [now.getFullYear(), now.getMonth() + 1, now.getDate()].map(n => String(n).padStart(2, '0')).join('-')
  cargoPdf(docs, day).save(`${name}.pdf`)
}
