'use client'
import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Download, Trash2 } from 'lucide-react'
import { Modal } from '@/components/ui/Modal'
import { Panel, Row } from '@/components/ui/settings'
import { api, setAccessToken } from '@/lib/api'
import { useUi } from '@/lib/ui-i18n'
import { Refusal, useSecurityStatus, useStepUp } from './stepup'

function ExportModal({ needsCode, onClose }: { needsCode: boolean; onClose: () => void }) {
  const { t } = useUi()
  const stepUp = useStepUp(needsCode)
  const run = useMutation({
    mutationFn: () => api.post('/me/export', stepUp.payload).then(r => r.data),
    onSuccess: data => {
      const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }))
      const a = document.createElement('a')
      a.href = url
      a.download = 'shadow-warden-account-export.json'
      a.click()
      URL.revokeObjectURL(url)
      onClose()
    },
  })
  return (
    <Modal title={t('Confirm it is you')} onClose={onClose}>
      <p className="text-sm text-slate-400">
        {t('The file holds your customers’ details. You can download it three times an hour.')}
      </p>
      <form className="space-y-4" onSubmit={e => { e.preventDefault(); if (stepUp.ready) run.mutate() }}>
        {stepUp.fields}
        <Refusal error={run.error} fallback={t('Could not prepare the export')} />
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose}>{t('Cancel')}</button>
          <button type="submit" className="btn-primary" disabled={!stepUp.ready || run.isPending}>{t('Download')}</button>
        </div>
      </form>
    </Modal>
  )
}

function CloseModal({ needsCode, onClose }: { needsCode: boolean; onClose: () => void }) {
  const { t } = useUi()
  const stepUp = useStepUp(needsCode)
  const [confirm, setConfirm] = useState('')
  const ready = stepUp.ready && confirm === 'DELETE'
  const close = useMutation({
    mutationFn: () => api.post('/me/close', { ...stepUp.payload, confirm }),
    onSuccess: () => {
      setAccessToken(null)
      window.location.replace('/login/')
    },
  })
  return (
    <Modal title={t('Close account')} onClose={onClose}>
      <div className="text-sm text-slate-300">
        <p>{t('Closing is immediate and cannot be undone. It deletes:')}</p>
        <ul className="mt-2 list-disc space-y-1 pl-5 text-slate-400">
          <li>{t('your login and API keys;')}</li>
          <li>{t('your stores’ products, photos, categories and shipping zones;')}</li>
          <li>{t('every order request and the buyers’ contact details, customer cards, notes and journal.')}</li>
        </ul>
        <p className="mt-2 text-slate-400">
          {t('Storefronts go offline at once. Their addresses stay reserved so no one else can trade under them. Download your data first if you need your order history.')}
        </p>
      </div>
      <form className="space-y-4" onSubmit={e => { e.preventDefault(); if (ready) close.mutate() }}>
        {stepUp.fields}
        <label className="block text-sm font-medium text-slate-100">{t('Type DELETE to confirm')}
          <input className="input mt-1 font-mono" autoComplete="off" spellCheck={false}
                 value={confirm} onChange={e => setConfirm(e.target.value)} placeholder="DELETE" />
        </label>
        <Refusal error={close.error} fallback={t('The account was not closed')} />
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose}>{t('Cancel')}</button>
          <button type="submit" disabled={!ready || close.isPending}
                  className="inline-flex items-center gap-2 rounded-xl bg-red-600 px-5 py-2.5 text-sm font-semibold text-[#fff] hover:bg-red-500 disabled:cursor-not-allowed disabled:opacity-50">
            <Trash2 className="h-4 w-4" aria-hidden /> {t('Close my account')}
          </button>
        </div>
      </form>
    </Modal>
  )
}

export function DataPrivacy() {
  const { t } = useUi()
  const status = useSecurityStatus()
  const [open, setOpen] = useState<'export' | 'close' | null>(null)
  const needsCode = Boolean(status.data?.totp_enabled)
  // Until the status is known the form could not ask for the right things.
  const unknown = !status.data
  return (
    <div className="space-y-5">
      {status.isError && (
        <div role="alert" className="flex flex-wrap items-center gap-3 text-sm text-red-400">
          {t('Could not load your security settings.')}
          <button type="button" className="btn-secondary" onClick={() => status.refetch()}>{t('Try again')}</button>
        </div>
      )}
      <Panel title={t('Your data')}>
        <Row label={t('Download everything')}
             help={t('Your account and preferences, stores, catalog and AI readiness profiles, connected partner sites, published policies, SHA-256 compliance digest records, and order and attribution history, as one JSON file.')}>
          <button type="button" className="btn-secondary" disabled={unknown} onClick={() => setOpen('export')}>
            <Download className="h-4 w-4" aria-hidden /> {t('Export data')}
          </button>
        </Row>
      </Panel>

      <Panel title={t('Danger zone')} tone="danger">
        <Row label={t('Close account')} help={t('Deletes your login and, for the last owner, all store data. It cannot be undone.')}>
          <button type="button" className="btn-secondary text-red-300" disabled={unknown} onClick={() => setOpen('close')}>
            {t('Close account…')}
          </button>
        </Row>
      </Panel>

      {open === 'export' && <ExportModal needsCode={needsCode} onClose={() => setOpen(null)} />}
      {open === 'close' && <CloseModal needsCode={needsCode} onClose={() => setOpen(null)} />}
    </div>
  )
}
