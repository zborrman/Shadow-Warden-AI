'use client'
import { fill, fmt, useUi } from '@/lib/ui-i18n'
import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { Loader2, Save, Trash2 } from 'lucide-react'
import { Button } from '@/components/ui'
import { CopyField, Panel, PanelActions, Row, Switch } from '@/components/ui/settings'
import { LOCALES, errorMessage, storeApi, type Store } from '@/lib/storeApi'
import { ChipSet } from './fields'

export function SettingsTab({ store, onDeleted }: { store: Store; onDeleted: () => void }) {
  const qc = useQueryClient()
  const [name, setName] = useState(store.name)
  const [description, setDescription] = useState(store.description)
  const [active, setActive] = useState(store.active)
  const [confirmSlug, setConfirmSlug] = useState('')
  const [locales, setLocales] = useState(store.locales)
  const { t } = useUi()

  const refresh = () => {
    qc.invalidateQueries({ queryKey: ['m2m-stores'] })
    qc.invalidateQueries({ queryKey: ['m2m-ai-feeds', store.id] })
  }
  const save = useMutation({
    mutationFn: () => storeApi.patchStore(store.id, { name: name.trim(), description: description.trim(), active }),
    onSuccess: () => { refresh(); toast.success(t('Saved')) },
    onError: e => toast.error(errorMessage(e)),
  })
  const saveLocales = useMutation({
    mutationFn: (sent: string[]) => storeApi.patchStore(store.id, { locales: sent }),
    // Take the server's order only if nothing was toggled while the save was in flight.
    onSuccess: (s, sent) => { setLocales(now => (now === sent ? s.locales : now)); refresh(); toast.success(t('Languages saved')) },
    onError: e => toast.error(errorMessage(e)),
  })
  const remove = useMutation({
    mutationFn: () => storeApi.deleteStore(store.id),
    onSuccess: () => { refresh(); toast.success(t('Store deleted')); onDeleted() },
    onError: e => toast.error(errorMessage(e)),
  })

  const dirty = name.trim() !== store.name || description.trim() !== store.description || active !== store.active
  const localesDirty = [...locales].sort().join() !== [...store.locales].sort().join()
  return (
    <div className="space-y-5">
      <form onSubmit={e => { e.preventDefault(); if (name.trim()) save.mutate() }}>
        <Panel title={t('General')}>
          <Row label={t('Name')} help={t('Shown at the top of your storefront.')} htmlFor="store-name">
            <input id="store-name" className="input" value={name} onChange={e => setName(e.target.value)}
                   maxLength={120} required />
          </Row>
          <Row label={t('Description')} help={t('A sentence or two about what you sell.')} htmlFor="store-desc">
            <textarea id="store-desc" className="input min-h-[88px]" value={description}
                      onChange={e => setDescription(e.target.value)} maxLength={2000} />
          </Row>
          <Row label={t('Visible to buyers')} help={t('Off hides the storefront without deleting anything.')}>
            <Switch checked={active} onChange={setActive} label={t('Visible to buyers')} />
          </Row>
          <PanelActions>
            <Button type="submit" disabled={!dirty || !name.trim() || save.isPending}>
              {save.isPending ? <Loader2 className="animate-spin" /> : <Save />} {t('Save')}
            </Button>
          </PanelActions>
        </Panel>
      </form>

      <Panel title={t('Storefront')}>
        <Row label={t('Address')} help={t('Share this link with buyers. It cannot be changed.')}>
          <CopyField value={`${window.location.origin}/s/${store.slug}`} label={t('Store address')} />
        </Row>
        <Row label={t('Currencies')} help={t('Prices you set per product. Nothing is converted.')}>
          <p className="text-sm text-slate-200">{store.currencies.join(', ')}
            <span className="text-slate-500"> · {fmt(t('default {c}'), { c: store.default_currency })}</span></p>
        </Row>
        <Row label={t('Languages')}
             help={t('With two or more, buyers get a language switcher. It translates the store’s buttons and labels; add each product’s translation in the product form.')}>
          <ChipSet
            legend={t('Storefront languages')}
            options={LOCALES.map(l => ({ value: l.code, label: l.label }))}
            value={locales}
            onChange={setLocales}
          />
        </Row>
        <PanelActions>
          <Button type="button" disabled={!localesDirty || !locales.length || saveLocales.isPending}
                  onClick={() => saveLocales.mutate(locales)}>
            {saveLocales.isPending ? <Loader2 className="animate-spin" /> : <Save />} {t('Save languages')}
          </Button>
        </PanelActions>
      </Panel>

      <Panel title={t('Danger zone')} tone="danger">
        <Row label={t('Delete store')} htmlFor="confirm-slug"
             help={fill(t('The store disappears from buyers. Its address stays reserved, so no one else can open a store under it. Type {slug} to confirm.'),
               { slug: <span className="font-mono text-slate-200">{store.slug}</span> })}>
          <div className="flex flex-wrap gap-2">
            <input id="confirm-slug" className="input min-w-[160px] flex-1" value={confirmSlug} spellCheck={false}
                   onChange={e => setConfirmSlug(e.target.value)} placeholder={store.slug} />
            <Button variant="destructive" disabled={confirmSlug !== store.slug || remove.isPending}
                    onClick={() => remove.mutate()}>
              {remove.isPending ? <Loader2 className="animate-spin" /> : <Trash2 />} {t('Delete')}
            </Button>
          </div>
        </Row>
      </Panel>
    </div>
  )
}
