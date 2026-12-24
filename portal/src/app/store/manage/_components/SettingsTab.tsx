'use client'
import { fill, fmt, useUi } from '@/lib/ui-i18n'
import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import toast from 'react-hot-toast'
import { Loader2, Save, Trash2 } from 'lucide-react'
import { Button } from '@/components/ui'
import { api } from '@/lib/api'
import { CopyField, Panel, PanelActions, Row, Switch } from '@/components/ui/settings'
import { LOCALES, errorMessage, storeApi, type AgentMode, type Store, type StoreSettings, type StoreSettingsUpdate } from '@/lib/storeApi'
import { ChipSet } from './fields'
import { SlackSummary } from './SlackSummary'

const toForm = (s: StoreSettings): StoreSettingsUpdate => ({
  store_name: s.store_name, store_description: s.store_description, visible_to_buyers: s.visible_to_buyers,
  ai_feeds_enabled: s.ai_feeds_enabled, default_currency: s.default_currency, storefront_languages: s.storefront_languages,
  legal_business_name: s.legal_business_name, applicant_domicile_country: s.applicant_domicile_country,
  support_email: s.support_email, eu_responsible_person: s.eu_responsible_person, agent_mode: s.agent_mode,
  daily_llm_budget_usd: s.daily_llm_budget_usd, stock_reservation_ttl_seconds: s.stock_reservation_ttl_seconds,
  native_checkout_enabled: s.native_checkout_enabled, custom_return_policy_url: s.custom_return_policy_url,
  custom_shipping_policy_url: s.custom_shipping_policy_url,
})

export function SettingsTab({ store, onDeleted }: { store: Store; onDeleted: () => void }) {
  const qc = useQueryClient()
  const { t } = useUi()
  const [confirmSlug, setConfirmSlug] = useState('')
  const query = useQuery({ queryKey: ['m2m-store-settings', store.id], queryFn: () => storeApi.storeSettings(store.id) })
  const remove = useMutation({
    mutationFn: () => storeApi.deleteStore(store.id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['m2m-stores'] }); toast.success(t('Store deleted')); onDeleted() },
    onError: e => toast.error(errorMessage(e)),
  })

  return (
    <div className="space-y-5">
      {query.isLoading && <p className="text-sm text-slate-400" role="status">{t('Loading…')}</p>}
      {query.isError && <p className="text-sm text-red-300" role="alert">{errorMessage(query.error)}</p>}
      {query.data && <SettingsForm key={store.id} store={store} settings={query.data} />}

      <SlackSummary storeId={store.id} />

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

function SettingsForm({ store, settings }: { store: Store; settings: StoreSettings }) {
  const qc = useQueryClient()
  const { t } = useUi()
  // The form keeps its own state for the life of the editor: a save moves the "saved" baseline to
  // what was sent, so anything typed while the request was in flight is kept and still counts as unsaved.
  const [saved, setSaved] = useState<StoreSettingsUpdate>(() => toForm(settings))
  const [f, setF] = useState<StoreSettingsUpdate>(saved)
  const [budget, setBudget] = useState(String(saved.daily_llm_budget_usd))
  const [ttl, setTtl] = useState(String(saved.stock_reservation_ttl_seconds))
  const set = <K extends keyof StoreSettingsUpdate>(k: K, v: StoreSettingsUpdate[K]) => setF(p => ({ ...p, [k]: v }))
  // Online payment is set up on Payments & Checkout; this row only reports it.
  const pay = useQuery({
    queryKey: ['m2m-payment-config', store.id],
    queryFn: () => api.get<{ checkout_mode: string; provider: string | null; sandbox_mode: boolean }>(
      `/stores/${store.id}/payment-config`).then(r => r.data),
  })
  const nullable = (v: string) => (v.trim() ? v : null)

  const budgetNum = Number(budget)
  const budgetOk = budget.trim() !== '' && Number.isFinite(budgetNum) && budgetNum >= 0 && budgetNum <= 500
  const country = f.applicant_domicile_country
  const ttlNum = Number(ttl)
  const ttlOk = /^\d{1,3}$/.test(ttl.trim()) && ttlNum >= 15 && ttlNum <= 300
  const countryOk = /^([A-Za-z]{2})?$/.test(country)
  // The server's own rule (documents.engine._HTTPS_RE): https:// and a host; a bare "https://" is refused.
  const urlOk = (v: string | null) => !v || /^https:\/\/[A-Za-z0-9.-]+(?:[/?#][^\s<>"'\\]*)?$/.test(v.trim())
  const retOk = urlOk(f.custom_return_policy_url)
  const shipOk = urlOk(f.custom_shipping_policy_url)
  const valid = f.store_name.trim().length >= 2 && budgetOk && ttlOk && countryOk && f.storefront_languages.length > 0
    && retOk && shipOk
  const body: StoreSettingsUpdate = {
    ...f, store_name: f.store_name.trim(), store_description: f.store_description.trim(),
    applicant_domicile_country: country.toUpperCase(), daily_llm_budget_usd: budgetOk ? budgetNum : 0,
    stock_reservation_ttl_seconds: ttlOk ? ttlNum : saved.stock_reservation_ttl_seconds,
  }
  const dirty = JSON.stringify(body) !== JSON.stringify(saved)

  const save = useMutation({
    mutationFn: (sent: StoreSettingsUpdate) => storeApi.putStoreSettings(store.id, sent),
    onSuccess: (s, sent) => {
      setSaved(sent)
      qc.setQueryData(['m2m-store-settings', store.id], s)
      qc.invalidateQueries({ queryKey: ['m2m-stores'] })
      qc.invalidateQueries({ queryKey: ['m2m-ai-feeds', store.id] })
      toast.success(t('Saved'))
    },
    onError: e => toast.error(errorMessage(e)),
  })
  // Tri-state, like the server: empty = not said yet (a neutral prompt), US = no reminder, other = reminder.
  const countrySet = countryOk && country.length === 2
  const usCounsel = countrySet && country.toUpperCase() !== 'US'

  return (
    <form className="space-y-5" onSubmit={e => { e.preventDefault(); if (valid && dirty && !save.isPending) save.mutate(body) }}>
      <Panel title={t('General & visibility')}>
        <Row label={t('Name')} help={t('Shown at the top of your storefront.')} htmlFor="store-name">
          <input id="store-name" className="input" value={f.store_name} maxLength={120} required
                 onChange={e => set('store_name', e.target.value)} />
        </Row>
        <Row label={t('Description')} help={t('A sentence or two about what you sell.')} htmlFor="store-desc">
          <textarea id="store-desc" className="input min-h-[88px]" value={f.store_description} maxLength={2000}
                    onChange={e => set('store_description', e.target.value)} />
        </Row>
        <Row label={t('Visible to buyers')} help={t('Off hides the storefront without deleting anything.')}>
          <Switch checked={f.visible_to_buyers} onChange={v => set('visible_to_buyers', v)} label={t('Visible to buyers')} />
        </Row>
        <Row label={t('Enable AI Discovery Feeds')}
             help={t('Publishes four public files that list your ready products for AI shopping assistants. Discovery only: nothing is ordered or paid through them.')}>
          <Switch checked={f.ai_feeds_enabled} onChange={v => set('ai_feeds_enabled', v)} label={t('Enable AI Discovery Feeds')} />
        </Row>
      </Panel>

      <Panel title={t('Storefront & locales')}>
        <Row label={t('Address')} help={t('Share this link with buyers. It cannot be changed.')}>
          <CopyField value={`${window.location.origin}/s/${store.slug}`} label={t('Store address')} />
        </Row>
        <Row label={t('Default currency')} help={t('Prices you set per product. Nothing is converted. Fixed when the store is created.')}>
          <p className="text-sm text-slate-200">{store.currencies.join(', ')}
            <span className="text-slate-500"> · {fmt(t('default {c}'), { c: store.default_currency })}</span></p>
        </Row>
        <Row label={t('Languages')}
             help={t('With two or more, buyers get a language switcher. It translates the store’s buttons and labels; add each product’s translation in the product form.')}>
          <ChipSet legend={t('Storefront languages')} options={LOCALES.map(l => ({ value: l.code, label: l.label }))}
                   value={f.storefront_languages} onChange={v => set('storefront_languages', v)} />
        </Row>
      </Panel>

      <Panel title={t('Legal & compliance identity')}>
        <Row label={t('Legal business name')} help={t('The name that appears on your contracts and invoices.')} htmlFor="legal-name">
          <input id="legal-name" className="input" maxLength={160} value={f.legal_business_name ?? ''}
                 onChange={e => set('legal_business_name', nullable(e.target.value))} />
        </Row>
        <Row label={t('Applicant domicile country')} htmlFor="domicile"
             help={t('Two letters, such as US, IL or DE. Leave empty if you would rather not say.')}>
          <input id="domicile" className="input w-24 uppercase" maxLength={2} value={country} aria-invalid={!countryOk || undefined}
                 onChange={e => set('applicant_domicile_country', e.target.value)} />
          {!country && (
            <p className="mt-2 text-xs text-slate-400" role="note">
              {t('Add your country of domicile to see whether the U.S.-counsel reminder applies. Nothing is assumed while it is empty.')}
            </p>
          )}
          {usCounsel && (
            <p className="mt-2 text-xs text-amber-300" role="note">
              {t('37 CFR 2.11(a): an applicant domiciled outside the United States must be represented by a U.S.-licensed attorney before the USPTO. This is a reminder, not legal advice.')}
            </p>
          )}
        </Row>
        <Row label={t('Support email')} help={t('Used to fill in the policy templates. Never shown unless you publish a policy that contains it.')} htmlFor="support-email">
          <input id="support-email" type="email" className="input" maxLength={254} value={f.support_email ?? ''}
                 onChange={e => set('support_email', nullable(e.target.value))} />
        </Row>
        <Row label={t('EU responsible person')} help={t('Name and address, for the EU safety notice (GPSR).')} htmlFor="eu-rep">
          <input id="eu-rep" className="input" maxLength={300} value={f.eu_responsible_person ?? ''}
                 onChange={e => set('eu_responsible_person', nullable(e.target.value))} />
          {!f.eu_responsible_person && (
            <p className="mt-1 text-xs text-amber-300">{t('Empty: needed when you sell to buyers in the EU.')}</p>
          )}
        </Row>
      </Panel>

      <Panel title={t('AI sales agent & budget guard')}>
        <Row label={t('Agent mode')} htmlFor="agent-mode"
             help={t('The sales agent answers from your catalog by fixed rules today. LLM-assisted replies are not available yet; the choice is saved for when they are.')}>
          <select id="agent-mode" className="input" value={f.agent_mode} onChange={e => set('agent_mode', e.target.value as AgentMode)}>
            <option value="DETERMINISTIC_ONLY">{t('Deterministic only')}</option>
            <option value="LLM_ASSISTED">{t('LLM-assisted')}</option>
          </select>
        </Row>
        <Row label={t('Daily seller LLM budget cap (USD)')} htmlFor="llm-budget"
             help={budgetOk ? t('Between 0 and 500. It limits only what your own store may spend on LLM replies, once they exist.') : t('Enter a number from 0 to 500.')}>
          <input id="llm-budget" className="input w-32" inputMode="decimal" value={budget} aria-invalid={!budgetOk || undefined}
                 onChange={e => setBudget(e.target.value)} />
        </Row>
        <Row label={t('Stock reservation (seconds)')} htmlFor="ttl"
             help={ttlOk ? t('Stored only. Online checkout does not hold stock while a buyer pays; a sale of stock already gone is flagged as oversold on the order.') : t('Enter a whole number from 15 to 300.')}>
          <input id="ttl" inputMode="numeric" className="input w-32" value={ttl} aria-invalid={!ttlOk || undefined}
                 onChange={e => setTtl(e.target.value)}
                 onBlur={() => { if (!ttlOk) setTtl(String(Math.min(300, Math.max(15, Math.round(ttlNum) || 45)))) }} />
        </Row>
        <Row label={t('Online checkout')} help={t('Set up on Payments & Checkout. Buyers pay on your own Stripe or PayPlus page.')}>
          <p className="text-sm text-slate-300" role="status">
            {pay.isPending ? t('Loading…')
              : pay.isError ? t('Could not be read; see Payments & Checkout.')
              : !pay.data || pay.data.checkout_mode === 'QUOTE_ONLY' || !pay.data.provider ? t('Off: buyers send you order requests')
              : `${t('On')}: ${pay.data.provider === 'stripe' ? 'Stripe' : 'PayPlus'}${pay.data.sandbox_mode ? ` (${t('test mode')})` : ''}`}
          </p>
        </Row>
        <Row label={t('Own return policy link')} help={t('An https page of yours. A published return policy from the Documents tab takes its place.')} htmlFor="ret-url">
          <input id="ret-url" type="url" className="input" maxLength={1024} placeholder="https://your-shop.example/returns"
                 value={f.custom_return_policy_url ?? ''} aria-invalid={!retOk || undefined} aria-describedby={retOk ? undefined : 'ret-url-err'}
                 onChange={e => set('custom_return_policy_url', nullable(e.target.value))} />
          {!retOk && <p id="ret-url-err" className="mt-1 text-xs text-red-300">{t('Enter a full https:// address with a domain, or leave it empty.')}</p>}
        </Row>
        <Row label={t('Own shipping policy link')} help={t('An https page of yours. A published shipping policy from the Documents tab takes its place.')} htmlFor="ship-url">
          <input id="ship-url" type="url" className="input" maxLength={1024} placeholder="https://your-shop.example/shipping"
                 value={f.custom_shipping_policy_url ?? ''} aria-invalid={!shipOk || undefined} aria-describedby={shipOk ? undefined : 'ship-url-err'}
                 onChange={e => set('custom_shipping_policy_url', nullable(e.target.value))} />
          {!shipOk && <p id="ship-url-err" className="mt-1 text-xs text-red-300">{t('Enter a full https:// address with a domain, or leave it empty.')}</p>}
        </Row>
        <Row label={t('Effective return policy URL')} help={t('What the AI feeds and your readiness score use, as last saved.')}>
          {settings.effective_return_policy_url
            ? <CopyField value={settings.effective_return_policy_url} label={t('Effective return policy URL')} />
            : <p className="text-sm text-slate-500">{t('None yet')}</p>}
        </Row>
        <Row label={t('Effective shipping policy URL')} help={t('As last saved.')}>
          {settings.effective_shipping_policy_url
            ? <CopyField value={settings.effective_shipping_policy_url} label={t('Effective shipping policy URL')} />
            : <p className="text-sm text-amber-300">{t('None yet: buyers see no shipping policy. Publish one in Documents or add your own link above.')}</p>}
        </Row>
        <PanelActions>
          <Button type="submit" disabled={!dirty || !valid || save.isPending}>
            {save.isPending ? <Loader2 className="animate-spin" /> : <Save />} {t('Save')}
          </Button>
        </PanelActions>
      </Panel>
    </form>
  )
}
