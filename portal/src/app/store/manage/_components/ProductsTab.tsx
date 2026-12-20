'use client'
import { fmt, useUi } from '@/lib/ui-i18n'
import { useEffect, useRef, useState } from 'react'
import type { ChangeEvent } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { ImagePlus, Languages, LayoutGrid, List, Loader2, Package, Plus, Save, Sparkles, Tags, Trash2, X } from 'lucide-react'
import { Button } from '@/components/ui'
import {
  LOCALES, MAX_IMAGE_BYTES, SETTLEMENT_CURRENCY, orderCurrencies, errorMessage, formatMoney, fromMinor, storeApi, toMinor,
  type ProductImage, type Store, type StoreProduct,
} from '@/lib/storeApi'
import { Barcode } from '@/components/ui/Barcode'
import { checkGtin, isRestricted } from '@/lib/gtin'
import { EmptyState, SelectInput, TextArea, TextInput } from './fields'
import { flatten, useCategories } from './CategoriesTab'
import { LabelsPanel } from './LabelsPanel'
import { ListingCheck } from './ListingCheck'
import { AgenticDrawer, ReadinessBadge } from './AgenticDrawer'
import { CardStudio } from './CardStudio'
import { SalesSheetView } from './SalesSheetView'

type Filter = 'all' | 'profile' | 'nocode' | 'out'
const FILTERS: { id: Filter; label: string; match: (p: StoreProduct) => boolean }[] = [
  { id: 'all', label: 'All', match: () => true },
  // The agent offers READY profiles only, so a high score with flagged wording still needs work.
  { id: 'profile', label: 'Needs profile', match: p => p.agentic?.tier !== 'READY' },
  { id: 'nocode', label: 'No SKU/barcode', match: p => !p.sku && !p.gtin },
  { id: 'out', label: 'Out of stock', match: p => p.available <= 0 },
]

const ACCEPT = 'image/jpeg,image/png,image/webp'

export function ProductsTab({ store, openProductId = '', onOpened }: { store: Store; openProductId?: string; onOpened?: () => void }) {
  const { t } = useUi()
  const products = useQuery({ queryKey: ['m2m-products', store.id], queryFn: () => storeApi.products(store.id) })
  const [editing, setEditing] = useState<StoreProduct | 'new' | null>(null)
  const [labels, setLabels] = useState(false)
  const [profileFor, setProfileFor] = useState<StoreProduct | null>(null)
  const [view, setView] = useState<'table' | 'sheet'>('table')
  const [studio, setStudio] = useState<StoreProduct | 'new' | null>(null)
  const [query, setQuery] = useState('')
  const [filter, setFilter] = useState<Filter>('all')
  const categoryNames = new Map(flatten(useCategories(store.id).data ?? []).map(([c]) => [c.id, c.name]))
  const q = query.trim().toLowerCase()
  const match = FILTERS.find(x => x.id === filter)!.match
  const shown = (products.data ?? []).filter(p => match(p)
    && (!q || [p.name, p.sku, p.gtin].some(v => v?.toLowerCase().includes(q))))
  // A link from Shop Productivity names a product: open it once the list is here.
  useEffect(() => {
    if (!openProductId || !products.data) return
    const wanted = products.data.find(p => p.id === openProductId)
    if (wanted) setEditing(wanted)
    onOpened?.()
  }, [openProductId, products.data, onOpened])

  if (studio) {
    return <CardStudio store={store} product={studio === 'new' ? undefined : studio} onClose={() => setStudio(null)}
                       onSaved={() => setStudio(null)} />
  }

  if (editing) {
    const current = editing === 'new' ? null
      : products.data?.find(p => p.id === editing.id) ?? editing
    return <ProductForm store={store} product={current} onDone={() => setEditing(null)}
                        onCreated={p => setEditing(p)} />
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap justify-end gap-2">
        {Boolean(products.data?.length) && (
          <div role="group" aria-label="View" className="me-auto flex overflow-hidden rounded-lg border border-white/10">
            <button type="button" aria-pressed={view === 'table'} onClick={() => setView('table')}
                    className={`flex items-center gap-1.5 px-3 py-1.5 text-xs ${view === 'table' ? 'bg-white/10 text-slate-100' : 'text-slate-400'}`}>
              <List className="h-3.5 w-3.5" aria-hidden />Table
            </button>
            <button type="button" aria-pressed={view === 'sheet'} onClick={() => setView('sheet')}
                    className={`flex items-center gap-1.5 px-3 py-1.5 text-xs ${view === 'sheet' ? 'bg-white/10 text-slate-100' : 'text-slate-400'}`}>
              <LayoutGrid className="h-3.5 w-3.5" aria-hidden />Sales sheet
            </button>
          </div>
        )}
        <Button variant="outline" onClick={() => setStudio('new')}><Sparkles /> New with AI</Button>
        {Boolean(products.data?.length) && (
          <Button variant="outline" onClick={() => setLabels(v => !v)} aria-expanded={labels}><Tags /> {t('Print labels')}</Button>
        )}
        <Button onClick={() => setEditing('new')}><Plus /> {t('New product')}</Button>
      </div>
      {labels && products.data && products.data.length > 0 && (
        <LabelsPanel store={store} products={products.data} onClose={() => setLabels(false)} />
      )}
      {products.isLoading && <p className="text-sm text-slate-500">{t('Loading products…')}</p>}
      {products.isError && <p className="text-sm text-red-400" role="alert">{errorMessage(products.error)}</p>}
      {products.data && products.data.length === 0 && (
        <EmptyState title={t('No products')} body={t('Add a product with a USD price; other currencies are optional.')}
                    action={<Button onClick={() => setEditing('new')}><Plus /> {t('New product')}</Button>} />
      )}
      {Boolean(products.data?.length) && (
        <div className="flex flex-wrap items-center gap-2">
          <input type="search" value={query} onChange={e => setQuery(e.target.value)} aria-label="Search products"
                 placeholder="Search name, SKU or barcode"
                 className="h-9 min-w-0 flex-1 rounded-lg border border-white/10 bg-dark-900 px-3 text-sm text-slate-100 sm:max-w-xs" />
          <div role="group" aria-label="Filter" className="flex flex-wrap gap-1.5">
            {FILTERS.map(x => (
              <button key={x.id} type="button" aria-pressed={filter === x.id} onClick={() => setFilter(x.id)}
                      className={`rounded-full border px-3 py-1 text-xs ${filter === x.id
                        ? 'border-brand-500/60 bg-brand-500/15 text-slate-100' : 'border-white/10 text-slate-400'}`}>
                {x.label} ({(products.data ?? []).filter(x.match).length})
              </button>
            ))}
          </div>
        </div>
      )}
      {Boolean(products.data?.length) && shown.length === 0 && (
        <p className="text-sm text-slate-400" role="status">No product matches this search and filter.</p>
      )}
      {shown.length > 0 && view === 'sheet' && (
        <SalesSheetView store={store} products={shown} onEdit={setEditing} onStudio={setStudio} />
      )}
      {shown.length > 0 && view === 'table' && (
        <ul className="divide-y divide-white/[0.06] rounded-xl border border-white/10 bg-dark-800">
          {shown.map(p => (
            <li key={p.id} className="flex items-center hover:bg-white/[0.03] transition-colors">
              <button onClick={() => setEditing(p)}
                      className="flex min-w-0 flex-1 items-center gap-4 px-4 py-3 text-left">
                <Thumb image={p.images[0]} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-sm font-semibold text-slate-100">{p.name}</span>
                  <span className="block truncate text-xs text-slate-500">
                    {p.prices.map(pr => formatMoney(pr.amount_minor, pr.currency)).join(' · ')}
                  </span>
                </span>
                {categoryNames.get(p.category_id) && (
                  <span className="hidden max-w-[10rem] truncate rounded-md border border-white/10 px-2 py-0.5 text-xs text-slate-400 sm:inline">
                    {categoryNames.get(p.category_id)}
                  </span>
                )}
                <span className="text-xs text-slate-400">{fmt(t('In stock: {n}'), { n: p.available })}</span>
                {!p.active && <span className="text-xs text-slate-500">{t('Hidden')}</span>}
              </button>
              <ReadinessBadge product={p} onOpen={() => setProfileFor(p)} />
            </li>
          ))}
        </ul>
      )}
      {profileFor && <AgenticDrawer store={store} product={profileFor} onClose={() => setProfileFor(null)} />}
    </div>
  )
}

/** A product photo, fetched with the session token (an <img src> cannot carry it). */
function Thumb({ image, size = 40 }: { image?: ProductImage; size?: number }) {
  const [src, setSrc] = useState<string | null>(null)
  useEffect(() => {
    if (!image) return
    let url: string | null = null
    let live = true
    storeApi.imageBlobUrl(image).then(u => { url = u; if (live) setSrc(u) }).catch(() => {})
    return () => { live = false; if (url) URL.revokeObjectURL(url) }
  }, [image])
  return (
    <span className="flex shrink-0 items-center justify-center overflow-hidden rounded-lg bg-dark-700 text-slate-600"
          style={{ width: size, height: size }}>
      {src ? <img src={src} alt="" className="h-full w-full object-cover" /> : <Package className="h-4 w-4" />}
    </span>
  )
}

/** Common selling units; anything else goes through "Other". */
const UNITS: [string, string][] = [
  ['Count', ''], ['unit', 'unit (piece)'], ['pair', 'pair'], ['pack', 'pack'], ['set', 'set'], ['box', 'box'],
  ['Weight', ''], ['g', 'gram (g)'], ['kg', 'kilogram (kg)'], ['oz', 'ounce (oz)'], ['lb', 'pound (lb)'],
  ['Volume', ''], ['ml', 'millilitre (ml)'], ['l', 'litre (l)'], ['fl oz', 'fluid ounce (fl oz)'], ['gal', 'gallon (gal)'],
  ['Length', ''], ['cm', 'centimetre (cm)'], ['m', 'metre (m)'], ['in', 'inch (in)'], ['ft', 'foot (ft)'], ['yd', 'yard (yd)'],
  ['Area', ''], ['m²', 'square metre (m²)'], ['ft²', 'square foot (ft²)'],
  ['Time', ''], ['hour', 'hour'], ['day', 'day'], ['month', 'month'],
]
const UNIT_VALUES = new Set(UNITS.filter(([, l]) => l).map(([v]) => v))
const OTHER = '__other__'

function ProductForm({ store, product, onDone, onCreated }: {
  store: Store; product: StoreProduct | null; onDone: () => void; onCreated: (p: StoreProduct) => void
}) {
  const { t } = useUi()
  const qc = useQueryClient()
  const categories = flatten(useCategories(store.id).data ?? [])
  const priceOf = (c: string) => product?.prices.find(p => p.currency === c)
  const [name, setName] = useState(product?.name ?? '')
  const [description, setDescription] = useState(product?.description ?? '')
  const [categoryId, setCategoryId] = useState(product?.category_id ?? '')
  const [unit, setUnit] = useState(product?.unit ?? 'unit')
  const [otherUnit, setOtherUnit] = useState(!UNIT_VALUES.has(product?.unit ?? 'unit'))
  const [gtinRaw, setGtinRaw] = useState(product?.gtin ?? '')
  const gtin = checkGtin(gtinRaw)
  const [fnsku, setFnsku] = useState(product?.fnsku ?? '')
  const [drafting, setDrafting] = useState(false)
  const [draftNote, setDraftNote] = useState('')
  const [gpsr, setGpsr] = useState<Record<string, string>>(product?.gpsr ?? {})
  const setG = (k: string) => (e: { target: { value: string } }) => setGpsr(g => ({ ...g, [k]: e.target.value }))
  const fnskuError = fnsku && !/^[A-Za-z0-9]{10}$/.test(fnsku.trim()) ? t('10 letters and digits, e.g. X001ABC2DE') : undefined
  const [stock, setStock] = useState(String(product?.stock ?? 0))
  const [active, setActive] = useState(product?.active ?? true)
  const [prices, setPrices] = useState<Record<string, string>>(() => Object.fromEntries(
    store.currencies.map(c => { const p = priceOf(c); return [c, p ? fromMinor(p.amount_minor, c) : ''] }),
  ))
  const otherLocales = store.locales.filter(l => l !== 'en')
  const [i18n, setI18n] = useState<Record<string, { name: string; description: string }>>(() => Object.fromEntries(
    otherLocales.map(l => [l, product?.translations[l] ?? { name: '', description: '' }]),
  ))

  const minor = Object.fromEntries(store.currencies.map(c => [c, prices[c]?.trim() ? toMinor(prices[c], c) : null]))
  const badPrice = store.currencies.filter(c => prices[c]?.trim() && minor[c] === null)
  const stockN = Number(stock)
  const valid = name.trim() && minor[SETTLEMENT_CURRENCY] !== null && badPrice.length === 0
    && Number.isInteger(stockN) && stockN >= 0 && !gtin.error && !fnskuError

  const save = useMutation({
    mutationFn: async () => {
      const saved = await storeApi.saveProduct({
        id: product?.id, store_id: store.id, category_id: categoryId,
        name: name.trim(), description: description.trim(), unit: unit.trim() || 'unit', gtin: gtin.value,
        fnsku: fnsku.trim().toUpperCase(), gpsr,
        stock: stockN, active, price_minor: minor[SETTLEMENT_CURRENCY] as number,
      })
      await storeApi.setPrices(saved.id, store.currencies
        .filter(c => minor[c] !== null)
        .map(c => ({ currency: c, amount_minor: minor[c] as number })))
      for (const l of otherLocales) {
        const t = i18n[l]
        if (t?.name.trim()) {
          await storeApi.setTranslation(saved.id, l, { name: t.name.trim(), description: t.description.trim() })
        }
      }
      return saved.id
    },
    onSuccess: async id => {
      await qc.invalidateQueries({ queryKey: ['m2m-products', store.id] })
      toast.success(t('Product saved'))
      if (!product) {
        const fresh = qc.getQueryData<StoreProduct[]>(['m2m-products', store.id])?.find(p => p.id === id)
        if (fresh) onCreated(fresh)
      }
    },
    onError: e => toast.error(errorMessage(e)),
  })
  const remove = useMutation({
    mutationFn: () => storeApi.deleteProduct(product!.id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['m2m-products', store.id] }); toast.success(t('Product deleted')); onDone() },
    onError: e => toast.error(errorMessage(e)),
  })

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-bold text-slate-100">{product ? t('Edit product') : t('New product')}</h3>
        <Button variant="ghost" size="sm" onClick={onDone}><X /> {t('Close')}</Button>
      </div>

      <form onSubmit={e => { e.preventDefault(); if (valid) save.mutate() }}
            className="space-y-5 rounded-xl border border-white/10 bg-dark-800 p-4 sm:p-6">
        <div className="grid gap-4 sm:grid-cols-2">
          <TextInput label={t('Name')} value={name} onChange={e => setName(e.target.value)} maxLength={200} required />
          <SelectInput label={t('Category')} value={categoryId} onChange={e => setCategoryId(e.target.value)}
                       hint={categories.length ? undefined
                             : t('No categories yet. Add them in the Categories tab, then pick one here.')}>
            <option value="">{t('None')}</option>
            {categories.map(([c, d]) => <option key={c.id} value={c.id}>{'— '.repeat(d)}{c.name}</option>)}
          </SelectInput>
        </div>
        <div className="grid gap-4 sm:grid-cols-2 sm:items-start">
          <TextInput label={t('Barcode (GTIN)')} value={gtinRaw} onChange={e => setGtinRaw(e.target.value)}
                     inputMode="numeric" maxLength={20} spellCheck={false} placeholder={fmt(t('e.g. {x}'), { x: '4006381333931' })}
                     error={gtin.error}
                     hint={!gtin.error && gtin.value && isRestricted(gtin.value)
                       ? t('An in-store number: fine on your own labels, but marketplaces will not accept it.')
                       : t('EAN-13, UPC-A, EAN-8 or GTIN-14 from your GS1 membership or the manufacturer. Optional.')} />
          {gtin.value && !gtin.error && <Barcode gtin={gtin.value} />}
          <TextInput label={t('Amazon FNSKU')} value={fnsku} onChange={e => setFnsku(e.target.value)}
                     maxLength={12} spellCheck={false} placeholder={fmt(t('e.g. {x}'), { x: 'X001ABC2DE' })} error={fnskuError}
                     hint={t('Only if you sell this item through FBA. From Seller Central; never shown to buyers.')} />
        </div>
        <TextArea label={t('Description')} value={description} onChange={e => setDescription(e.target.value)} maxLength={4000} />
        <ListingCheck name={name} description={description} />
        <details className="rounded-lg border border-white/10 p-3" open={Object.values(gpsr).some(Boolean)}>
          <summary className="cursor-pointer text-sm font-medium text-slate-200">
            {t('EU product safety (GPSR)')}{' '}
            <span className="text-xs font-normal text-slate-400">
              {gpsr.manufacturer && gpsr.manufacturer_address && (gpsr.manufacturer_contact || gpsr.eu_rp_contact)
                ? t('· details filled') : t('· needed to sell to EU consumers')}
            </span>
          </summary>
          <p className="mt-2 text-xs text-slate-400">
            {t('Shown to buyers on the product page, as the EU General Product Safety Regulation asks of online offers. A manufacturer outside the EU also needs a responsible person inside it.')}
          </p>
          <div className="mt-3 grid gap-3 sm:grid-cols-2">
            <TextInput label={t('Manufacturer')} value={gpsr.manufacturer ?? ''} onChange={setG('manufacturer')} maxLength={500} />
            <TextInput label={t('Manufacturer address')} value={gpsr.manufacturer_address ?? ''} onChange={setG('manufacturer_address')} maxLength={500} />
            <TextInput label={t('Manufacturer email or website')} value={gpsr.manufacturer_contact ?? ''} onChange={setG('manufacturer_contact')} maxLength={500} />
            <TextInput label={t('EU responsible person')} value={gpsr.eu_rp ?? ''} onChange={setG('eu_rp')} maxLength={500} />
            <TextInput label={t('EU responsible person address')} value={gpsr.eu_rp_address ?? ''} onChange={setG('eu_rp_address')} maxLength={500} />
            <TextInput label={t('EU responsible person email or website')} value={gpsr.eu_rp_contact ?? ''} onChange={setG('eu_rp_contact')} maxLength={500} />
          </div>
          <div className="mt-3">
            <TextArea label={t('Warnings and safety information')} value={gpsr.warnings ?? ''} onChange={setG('warnings')} maxLength={2000} />
          </div>
        </details>
        <div className="grid gap-4 sm:grid-cols-3">
          <TextInput label={t('Stock')} type="number" min={0} step={1} value={stock} onChange={e => setStock(e.target.value)}
                     error={Number.isInteger(stockN) && stockN >= 0 ? undefined : t('A whole number, 0 or more')} />
          <div className="space-y-2">
            <SelectInput label={t('Unit')} value={otherUnit ? OTHER : unit}
                         onChange={e => {
                           if (e.target.value === OTHER) { setOtherUnit(true); setUnit('') }
                           else { setOtherUnit(false); setUnit(e.target.value) }
                         }}>
              {groupUnits().map(([group, items]) => (
                <optgroup key={group} label={t(group)}>
                  {items.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                </optgroup>
              ))}
              <option value={OTHER}>{t('Other…')}</option>
            </SelectInput>
            {otherUnit && (
              <TextInput label={t('Your unit')} value={unit} onChange={e => setUnit(e.target.value)} maxLength={40}
                         placeholder={t('e.g. roll, sheet')} />
            )}
          </div>
          <label className="flex items-center gap-3 self-end pb-2 text-sm text-slate-300">
            <input type="checkbox" checked={active} onChange={e => setActive(e.target.checked)} className="h-4 w-4 accent-sky-500" />
            {t('Visible to buyers')}
          </label>
        </div>

        <fieldset className="space-y-3">
          <legend className="text-xs font-semibold text-slate-400">{t('Prices')}</legend>
          <div className="grid gap-4 sm:grid-cols-4">
            {orderCurrencies(store.currencies).map(c => (
              <TextInput key={c} label={c === SETTLEMENT_CURRENCY ? fmt(t('{c} (required)'), { c }) : c} inputMode="decimal"
                         value={prices[c] ?? ''} onChange={e => setPrices(p => ({ ...p, [c]: e.target.value }))}
                         placeholder={c === 'JPY' ? '0' : '0.00'}
                         error={badPrice.includes(c) ? t('Not an amount') : undefined}
                         required={c === SETTLEMENT_CURRENCY} />
            ))}
          </div>
          <p className="text-xs text-slate-500">{t('Each currency is the price you set. Nothing is converted between them.')}</p>
        </fieldset>

        {otherLocales.length > 0 && (
          <fieldset className="space-y-3">
            <legend className="flex items-center gap-2 text-xs font-semibold text-slate-400">
              <Languages className="h-3.5 w-3.5" /> {t('Translations')}
            </legend>
            <p className="text-xs text-slate-500">{t('Name and description above are the English text. Leave a language empty to show English.')}</p>
            {product?.id && (
              <div className="flex flex-wrap items-center gap-3">
                <Button type="button" size="sm" variant="outline" disabled={drafting}
                        onClick={async () => {
                          setDrafting(true); setDraftNote('')
                          try {
                            const d = await storeApi.translateDraft(product.id, otherLocales)
                            setI18n(x => ({ ...x, ...d }))
                            setDraftNote(t('Drafts filled in. Read them, change what you need, then save.'))
                          } catch (e) {
                            const r = (e as { response?: { status?: number; data?: { detail?: { error?: string } } } }).response
                            setDraftNote(r?.status === 403 && r.data?.detail?.error === 'ai_budget'
                              ? t('This month’s AI allowance on your plan is used up.')
                              : errorMessage(e))
                          } finally {
                            setDrafting(false)
                          }
                        }}>
                  {drafting ? <Loader2 className="animate-spin" /> : <Languages />} {t('Draft translations with AI')}
                </Button>
                {draftNote && <span className="text-xs text-slate-400" role="status">{draftNote}</span>}
              </div>
            )}
            {otherLocales.map(l => (
              <div key={l} className="grid gap-3 rounded-lg border border-white/[0.06] p-3 sm:grid-cols-2">
                <TextInput label={fmt(t('{lang} name'), { lang: LOCALES.find(x => x.code === l)?.label ?? l })} value={i18n[l]?.name ?? ''}
                           onChange={e => setI18n(x => ({ ...x, [l]: { ...x[l], name: e.target.value } }))} maxLength={200} />
                <TextInput label={t('Description')} value={i18n[l]?.description ?? ''}
                           onChange={e => setI18n(x => ({ ...x, [l]: { ...x[l], description: e.target.value } }))} maxLength={4000} />
              </div>
            ))}
          </fieldset>
        )}

        <div className="flex flex-wrap justify-end gap-2">
          <Button type="submit" disabled={!valid || save.isPending}>
            {save.isPending ? <Loader2 className="animate-spin" /> : <Save />} {product ? t('Save') : t('Create product')}
          </Button>
        </div>
      </form>

      {product
        ? <ImagesPanel store={store} product={product} />
        : <p className="text-sm text-slate-500">{t('Photos can be added once the product is created.')}</p>}

      {product && (
        <div className="flex justify-end">
          <Button variant="destructive" size="sm" disabled={remove.isPending}
                  onClick={() => { if (confirm(fmt(t('Delete "{name}"? This cannot be undone.'), { name: product.name }))) remove.mutate() }}>
            <Trash2 /> {t('Delete product')}
          </Button>
        </div>
      )}
    </div>
  )
}

function ImagesPanel({ store, product }: { store: Store; product: StoreProduct }) {
  const { t } = useUi()
  const qc = useQueryClient()
  const input = useRef<HTMLInputElement>(null)
  const refresh = () => qc.invalidateQueries({ queryKey: ['m2m-products', store.id] })

  const upload = useMutation({
    mutationFn: (file: File) => storeApi.uploadImage(product.id, file),
    onSuccess: () => { refresh(); toast.success(t('Photo added')) },
    onError: e => toast.error(errorMessage(e)),
  })
  const remove = useMutation({
    mutationFn: storeApi.deleteImage,
    onSuccess: () => { refresh(); toast.success(t('Photo removed')) },
    onError: e => toast.error(errorMessage(e)),
  })

  const onPick = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file) return
    if (!ACCEPT.split(',').includes(file.type)) { toast.error(t('A photo is JPEG, PNG or WebP')); return }
    if (file.size > MAX_IMAGE_BYTES) { toast.error(t('A photo is at most 2 MB')); return }
    upload.mutate(file)
  }

  return (
    <section className="space-y-3 rounded-xl border border-white/10 bg-dark-800 p-4 sm:p-6">
      <div className="flex items-center justify-between">
        <h4 className="text-xs font-semibold text-slate-400">{fmt(t('Photos ({n}/8)'), { n: product.images.length })}</h4>
        <input ref={input} type="file" accept={ACCEPT} className="hidden" onChange={onPick} />
        <Button variant="secondary" size="sm" disabled={upload.isPending || product.images.length >= 8}
                onClick={() => input.current?.click()}>
          {upload.isPending ? <Loader2 className="animate-spin" /> : <ImagePlus />} {t('Add photo')}
        </Button>
      </div>
      <p className="text-xs text-slate-500">{t('JPEG, PNG or WebP, up to 2 MB. Location and camera data are removed on upload.')}</p>
      {product.images.length > 0 && (
        <ul className="flex flex-wrap gap-3">
          {product.images.map(img => (
            <li key={img.id} className="relative">
              <Thumb image={img} size={96} />
              <button
                aria-label={t('Remove photo')}
                disabled={remove.isPending}
                onClick={() => remove.mutate(img.id)}
                className="absolute -right-2 -top-2 flex h-6 w-6 items-center justify-center rounded-full border border-white/10 bg-dark-700 text-slate-300 hover:text-red-400 transition-colors"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

function groupUnits(): [string, [string, string][]][] {
  const out: [string, [string, string][]][] = []
  for (const [v, l] of UNITS) {
    if (!l) out.push([v, []])
    else out[out.length - 1][1].push([v, l])
  }
  return out
}
