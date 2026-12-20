'use client'
import { fmt, useUi } from '@/lib/ui-i18n'
import { useMemo, useState } from 'react'
import { FileCode2, FileDown, X } from 'lucide-react'
import { Button } from '@/components/ui'
import { errorMessage, formatMoney, storeApi, type Store, type StoreProduct } from '@/lib/storeApi'
import {
  hasNonLatin1, MAX_SKU_LABEL, productLabelsPdf, productLabelsZpl, type LabelKind, type LabelLayout,
} from '@/lib/labels'

const KINDS: { id: LabelKind; label: string; hint: string }[] = [
  { id: 'gtin', label: 'Product barcode', hint: 'EAN / UPC (GTIN), name and price, for your shelf or shop' },
  { id: 'fnsku', label: 'Amazon FBA (FNSKU)', hint: 'Code 128 of the FNSKU, title and "New", for items you send to FBA' },
  { id: 'sku', label: 'Internal SKU (Code 128)', hint: `Your own SKU, up to ${MAX_SKU_LABEL} characters, for items without a manufacturer barcode` },
]
const LAYOUTS: { id: LabelLayout; label: string; hint: string }[] = [
  { id: 'a4-3x8', label: 'A4 sheet, 24 labels', hint: '63.5 × 33.9 mm (Avery L7159)' },
  { id: 'letter-3x10', label: 'US Letter sheet, 30 labels', hint: '2.625 × 1 in (Avery 5160)' },
  { id: 'roll-50x25', label: 'Label printer roll', hint: '50 × 25 mm, one label per page' },
]

const download = (data: Blob, name: string) => {
  const url = URL.createObjectURL(data)
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  URL.revokeObjectURL(url)
}

/** Pick products and copies, download one PDF (or ZPL) of labels. */
export function LabelsPanel({ store, products, onClose }: {
  store: Store; products: StoreProduct[]; onClose: () => void
}) {
  const { t } = useUi()
  const [kind, setKind] = useState<LabelKind>('gtin')
  const code = (p: StoreProduct) => (kind === 'fnsku' ? p.fnsku
    : kind === 'sku' ? (p.sku && p.sku.length <= MAX_SKU_LABEL ? p.sku : '') : p.gtin)
  // A GTIN label still carries the name and price; an FNSKU or SKU label without its code is useless.
  const printableKind = (p: StoreProduct) => kind === 'gtin' || Boolean(code(p))
  // Products that have the code start at one copy; the rest start at zero.
  const [copies, setCopies] = useState<Record<string, number>>({})
  const countOf = (p: StoreProduct) => copies[`${kind}:${p.id}`] ?? (code(p) ? 1 : 0)
  const [layout, setLayout] = useState<LabelLayout>('a4-3x8')
  const [withPrice, setWithPrice] = useState(true)
  const [busy, setBusy] = useState(false)
  const [limitNote, setLimitNote] = useState('')

  // The plan's monthly allowance is counted before anything is drawn.
  const metered = async (make: () => void) => {
    setBusy(true); setLimitNote('')
    try {
      await storeApi.useLabels(total)
      make()
    } catch (e) {
      const d = (e as { response?: { status?: number; data?: { detail?: { limit?: string; max?: number } } } }).response
      setLimitNote(d?.status === 403 && d.data?.detail?.limit === 'labels_month'
        ? fmt(t('Your plan prints {max} labels a month, and this would go past it. A paid plan prints without a monthly limit.'), { max: d.data.detail.max ?? '' })
        : errorMessage(e))
    } finally {
      setBusy(false)
    }
  }

  const priceOf = (p: StoreProduct) => {
    const pr = p.prices.find(x => x.currency === store.default_currency) ?? p.prices[0]
    return pr ? formatMoney(pr.amount_minor, pr.currency) : ''
  }
  const chosen = products.filter(p => countOf(p) > 0 && printableKind(p))
  const total = chosen.reduce((s, p) => s + countOf(p), 0)
  const nonLatin = useMemo(() => chosen.some(p => hasNonLatin1(p.name)), [chosen])
  const items = () => chosen.map(p => ({
    name: p.name, gtin: p.gtin, fnsku: p.fnsku, sku: p.sku, copies: countOf(p),
    price: withPrice && kind !== 'fnsku' ? priceOf(p) : '',
  }))

  return (
    <section className="space-y-4 rounded-xl border border-white/10 bg-dark-800 p-4 sm:p-6" aria-labelledby="labels-title">
      <div className="flex items-center justify-between">
        <h3 id="labels-title" className="text-sm font-bold text-slate-100">{t('Print labels')}</h3>
        <button type="button" onClick={onClose} className="inline-flex items-center gap-1 text-sm text-slate-400 hover:text-slate-200">
          <X className="h-4 w-4" aria-hidden /> {t('Close')}
        </button>
      </div>

      {[{ name: 'label-kind', options: KINDS, value: kind, set: (v: string) => setKind(v as LabelKind), title: 'Label type' },
        { name: 'label-layout', options: LAYOUTS, value: layout, set: (v: string) => setLayout(v as LabelLayout), title: 'Label size' },
      ].map(group => (
        <fieldset key={group.name} className={'grid gap-2 sm:grid-cols-3'}>
          <legend className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-400">{t(group.title)}</legend>
          {group.options.map(o => (
            <label key={o.id} className={`cursor-pointer rounded-lg border p-3 text-sm ${group.value === o.id
              ? 'border-brand-500/60 bg-brand-500/10' : 'border-white/10 hover:border-white/20'}`}>
              <input type="radio" name={group.name} className="sr-only" checked={group.value === o.id}
                     onChange={() => group.set(o.id)} />
              <span className="block font-medium text-slate-100">{t(o.label)}</span>
              <span className="block text-xs text-slate-400">{t(o.hint)}</span>
            </label>
          ))}
        </fieldset>
      ))}

      {kind !== 'fnsku' && (
        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input type="checkbox" checked={withPrice} onChange={e => setWithPrice(e.target.checked)} className="h-4 w-4 accent-sky-500" />
          {fmt(t('Print the price ({c})'), { c: store.default_currency })}
        </label>
      )}

      <div className="flex justify-end">
        <Button variant="outline" size="sm"
                onClick={() => setCopies(c => ({ ...c, ...Object.fromEntries(products.map(p =>
                  [`${kind}:${p.id}`, code(p) ? Math.max(0, Math.min(500, p.available)) : 0])) }))}>
          Fill from stock
        </Button>
      </div>

      <ul className="divide-y divide-white/[0.06] rounded-lg border border-white/10">
        {products.map(p => (
          <li key={p.id} className="flex items-center gap-3 px-3 py-2 text-sm">
            <span className="min-w-0 flex-1 truncate text-slate-100">{p.name}</span>
            <span className="hidden font-mono text-xs text-slate-400 sm:inline">
              {code(p) || (kind === 'fnsku' ? t('no FNSKU') : kind === 'sku' ? (p.sku ? 'SKU too long' : 'no SKU') : t('no barcode'))}
            </span>
            <label className="sr-only" htmlFor={`copies-${p.id}`}>{fmt(t('Copies of {name}'), { name: p.name })}</label>
            <input id={`copies-${p.id}`} type="number" min={0} max={500} value={countOf(p)}
                   disabled={!printableKind(p)}
                   onChange={e => setCopies(c => ({ ...c, [`${kind}:${p.id}`]: Math.max(0, Math.min(500, Number(e.target.value) || 0)) }))}
                   className="h-8 w-20 rounded-md border border-white/10 bg-dark-900 px-2 text-right text-sm text-slate-100 disabled:opacity-40" />
          </li>
        ))}
      </ul>

      {kind === 'fnsku' && (
        <p className="text-xs text-slate-400">
          {t('Copy each FNSKU from Seller Central (Inventory → Print item labels) into the product. Since 1 January 2026 Amazon no longer labels items for you in the US; an unlabelled unit can be refused or lost without reimbursement.')}
        </p>
      )}
      {nonLatin && (
        <p className="text-xs text-amber-300" role="note">
          {t('Some names use letters outside the Latin alphabet; the label prints those letters as “?”.')}
        </p>
      )}
      {limitNote && <p className="text-sm text-amber-300" role="alert">{limitNote}</p>}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-xs text-slate-400">
          {fmt(t('Labels: {n}'), { n: total })}
          {layout !== 'roll-50x25' && total > 0 && (() => {
            const per = layout === 'a4-3x8' ? 24 : 30
            const n = Math.ceil(total / per)
            return ` · ${fmt(t('Sheets: {n}'), { n })}`
          })()}.
          {kind === 'gtin' && ` ${t('Products without a barcode print with name and price only.')}`}
        </p>
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" disabled={total === 0 || busy} title={t('2 × 1 in, 203 dpi, for Zebra-compatible printers')}
                  onClick={() => metered(() => download(new Blob([productLabelsZpl(items(), kind)], { type: 'text/plain' }), `${store.slug}-${kind}-labels.zpl`))}>
            <FileCode2 /> ZPL
          </Button>
          <Button disabled={total === 0 || busy}
                  onClick={() => metered(() => download(productLabelsPdf(items(), layout, kind).output('blob'), `${store.slug}-${kind}-labels.pdf`))}>
            <FileDown /> {t('Download PDF')}
          </Button>
        </div>
      </div>
    </section>
  )
}
