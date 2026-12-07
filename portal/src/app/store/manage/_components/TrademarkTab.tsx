'use client'
// Trademark & IP — is a trademark notice from the USPTO, or a private offer
// dressed up as one? English only, by the owner's decision (2026-12-05).
//
// The notice itself never leaves this page: an .eml file is read here to fill
// the form, its SHA-256 is shown as a receipt, and only the fields below go to
// the gateway. The answer is a risk estimate, not a verdict (SP-06).
import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, ExternalLink, FileUp, Info, Loader2, ShieldAlert, ShieldCheck } from 'lucide-react'
import clsx from 'clsx'
import { Button } from '@/components/ui'
import { errorMessage, storeApi, type Store, type TrademarkNotice, type TrademarkResult } from '@/lib/storeApi'
import { mailtoHref } from '@/lib/mailto'
import { SelectInput, TextInput } from './fields'
import { BrandCasesPanel, BrandRegistryPanel, CheckHistory, MarksPanel } from './TrademarkPanels'
import { TrademarkSearch } from './TrademarkSearch'

const MAX_FILE_BYTES = 2_000_000

const EMPTY = {
  channel: 'email' as TrademarkNotice['channel'],
  sender: '', payment: '', amounts: '', classes: '1', purpose: '', serial: '', regDate: '', docDate: '', country: '',
}

const RISK: Record<TrademarkResult['risk'], { label: string; tone: string; icon: React.ElementType }> = {
  likely_scam: { label: 'Strong signs of a scam', tone: 'border-red-500/40 bg-red-500/10 text-red-300', icon: ShieldAlert },
  suspicious: { label: 'Suspicious', tone: 'border-amber-400/40 bg-amber-400/10 text-amber-300', icon: AlertTriangle },
  no_red_flags_found: { label: 'No red flags found', tone: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300', icon: ShieldCheck },
}

const SEVERITY: Record<string, string> = {
  critical: 'border-red-500/30 text-red-300',
  warning: 'border-amber-400/30 text-amber-300',
  info: 'border-white/10 text-slate-300',
}

/** Header value from a raw RFC 5322 message, unfolded. */
function header(raw: string, name: string): string {
  const head = raw.split(/\r?\n\r?\n/, 1)[0]
  const m = head.match(new RegExp(`^${name}:([^\\n]*(?:\\n[ \\t][^\\n]*)*)`, 'im'))
  return m ? m[1].replace(/\s+/g, ' ').trim() : ''
}

/** Fields read from an .eml or .txt notice, all in the browser. */
export function readNotice(raw: string) {
  const from = header(raw, 'From')
  const addr = from.match(/<([^>]+)>/)?.[1] ?? from.match(/[\w.+-]+@[\w.-]+/)?.[0] ?? ''
  const amounts = Array.from(raw.matchAll(/(?:US)?\$\s?(\d{1,3}(?:,\d{3})*(?:\.\d{2})?|\d+(?:\.\d{2})?)/g))
    .map(m => m[1].replace(/,/g, ''))
  const serial = raw.match(/serial\s*(?:no\.?|number|#)?\s*:?\s*(\d{8})\b/i)?.[1] ?? ''
  const links = Array.from(raw.matchAll(/https?:\/\/([a-z0-9.-]+)/gi)).map(m => m[1].toLowerCase())
  const isUspto = (h: string) => h === 'uspto.gov' || h.endsWith('.uspto.gov')
  const payment = links.find(h => !isUspto(h) && /pay|fee|invoice|checkout|billing/i.test(h)) ?? ''
  return {
    sender: addr,
    amounts: Array.from(new Set(amounts)).slice(0, 10).join(', '),
    serial,
    payment,
    purpose: header(raw, 'Subject').slice(0, 300),
    docDate: emailDate(header(raw, 'Date')),
  }
}

/** The day an email's Date header names, as YYYY-MM-DD (UTC), or ''. */
function emailDate(value: string): string {
  const t = Date.parse(value)
  return Number.isNaN(t) ? '' : new Date(t).toISOString().slice(0, 10)
}

async function sha256(buf: ArrayBuffer): Promise<string> {
  const d = await crypto.subtle.digest('SHA-256', buf)
  return Array.from(new Uint8Array(d)).map(b => b.toString(16).padStart(2, '0')).join('')
}

export function TrademarkTab({ store }: { store: Store }) {
  const qc = useQueryClient()
  const [f, setF] = useState(EMPTY)
  const [receipt, setReceipt] = useState<{ name: string; hash: string } | null>(null)
  const [fileError, setFileError] = useState('')
  const fileRef = useRef<HTMLInputElement>(null)
  const brand = useQuery({ queryKey: ['tm-brand', store.id], queryFn: () => storeApi.brandSettings(store.id) })
  const savedCountry = brand.data?.applicant_country ?? ''
  useEffect(() => { if (savedCountry) setF(p => (p.country ? p : { ...p, country: savedCountry })) }, [savedCountry])
  const set = (k: keyof typeof EMPTY) => (e: { target: { value: string } }) => setF(p => ({ ...p, [k]: e.target.value }))

  const amountList = f.amounts.split(/[\s,;]+/).map(a => a.replace(/^\$/, '')).filter(Boolean)
  const badAmount = amountList.some(a => !/^\d+(\.\d{1,2})?$/.test(a) || Number(a) <= 0)
  const badSerial = f.serial.trim() !== '' && !/^\d{8}$/.test(f.serial.trim())
  const badCountry = f.country.trim() !== '' && !/^[A-Za-z]{2}$/.test(f.country.trim())
  const classes = Number(f.classes)
  const badClasses = !Number.isInteger(classes) || classes < 1 || classes > 45
  const valid = !badAmount && !badSerial && !badCountry && !badClasses

  const check = useMutation({
    mutationFn: () => storeApi.trademarkCheck(store.id, {
      channel: f.channel,
      sender_domain: f.sender.trim(),
      payment_link_domain: f.payment.trim(),
      amounts_usd: amountList.map(Number),
      classes,
      stated_purpose: f.purpose.trim(),
      serial_number: f.serial.trim(),
      registration_date: f.regDate || null,
      document_date: f.docDate || null,
      applicant_country: f.country.trim().toUpperCase(),
      evidence_sha256: receipt?.hash ?? '',
    }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['tm-checks', store.id] }),
  })

  async function onFile(file: File | undefined) {
    setFileError('')
    if (!file) return
    if (file.size > MAX_FILE_BYTES) { setFileError('That file is over 2 MB. Type the details instead.'); return }
    if (!/\.(eml|txt)$/i.test(file.name)) { setFileError('Use an .eml or .txt file. For a PDF or paper letter, type the details.'); return }
    const buf = await file.arrayBuffer()
    const text = new TextDecoder().decode(buf)
    const got = readNotice(text)
    setF(p => ({ ...p, channel: 'email', sender: got.sender || p.sender, amounts: got.amounts || p.amounts,
      serial: got.serial || p.serial, payment: got.payment || p.payment, purpose: got.purpose || p.purpose,
      docDate: got.docDate || p.docDate }))
    setReceipt({ name: file.name, hash: await sha256(buf) })
    check.reset()
  }

  function clear() {
    setF({ ...EMPTY, country: savedCountry }); setReceipt(null); setFileError(''); check.reset()
    if (fileRef.current) fileRef.current.value = ''
  }

  const r = check.data
  const riskView = r ? RISK[r.risk] : null

  return (
    <div className="space-y-6">
      <p className="text-sm text-slate-400">
        Got a letter, email or call about your trademark asking you to pay? Enter what it says. We compare it with
        the USPTO&apos;s published fees and scam warnings. When a serial number is given and the USPTO record lookup is
        switched on, we also compare it with the USPTO&apos;s own record.
      </p>

      <form
        onSubmit={e => { e.preventDefault(); if (valid) check.mutate() }}
        className="space-y-4 rounded-xl border border-white/10 bg-dark-800 p-4 sm:p-6"
      >
        <div className="flex flex-wrap items-center gap-3">
          <input ref={fileRef} type="file" accept=".eml,.txt,message/rfc822,text/plain" className="hidden"
            aria-label="Notice file" onChange={e => void onFile(e.target.files?.[0])} />
          <Button type="button" variant="outline" size="sm" onClick={() => fileRef.current?.click()}>
            <FileUp className="h-4 w-4" /> Read an .eml file
          </Button>
          <span className="text-xs text-slate-500">Read on this page. The file is not uploaded; only its SHA-256 is kept with the result.</span>
        </div>
        {fileError && <p role="alert" className="text-xs text-red-400">{fileError}</p>}
        {receipt && (
          <p className="break-all font-mono text-[11px] text-slate-500">
            {receipt.name} · SHA-256 {receipt.hash}
          </p>
        )}

        <div className="grid gap-4 sm:grid-cols-2">
          <SelectInput label="How did it reach you?" value={f.channel} onChange={set('channel')}>
            <option value="email">Email</option>
            <option value="letter">Letter</option>
            <option value="phone_call">Phone call</option>
            <option value="other">Other</option>
          </SelectInput>
          <TextInput label="Sender address or domain" placeholder="name@example.com"
            value={f.sender} onChange={set('sender')} maxLength={320} />
          <TextInput label="Amounts asked (USD)" placeholder="495, 1290" hint="Separate several with commas."
            value={f.amounts} onChange={set('amounts')} error={badAmount ? 'Enter amounts like 350 or 1290.50' : undefined} />
          <TextInput label="Number of classes" type="number" min={1} max={45}
            value={f.classes} onChange={set('classes')} error={badClasses ? 'Between 1 and 45' : undefined} />
          <TextInput label="Where it asks you to pay" placeholder="pay.example.com"
            hint="The website or link domain, if any." value={f.payment} onChange={set('payment')} maxLength={320} />
          <TextInput label="Serial number" placeholder="97123456" inputMode="numeric"
            value={f.serial} onChange={set('serial')} maxLength={8} error={badSerial ? 'A US serial number is 8 digits' : undefined} />
          <TextInput label="What it says the payment is for" placeholder="Publication fee, Section 8, renewal…"
            value={f.purpose} onChange={set('purpose')} maxLength={300} />
          <TextInput label="Registration date (if registered)" type="date"
            value={f.regDate} onChange={set('regDate')} />
          <TextInput label="Date on the notice" type="date" hint="Compared with the mark's TSDR history when the USPTO record is available."
            value={f.docDate} onChange={set('docDate')} />
          <TextInput label="Your country (owner's domicile)" placeholder="IL" maxLength={2}
            value={f.country} onChange={set('country')} error={badCountry ? 'Two letters, such as IL or DE' : undefined} />
        </div>

        <div className="flex flex-wrap gap-2">
          <Button type="submit" disabled={!valid || check.isPending}>
            {check.isPending && <Loader2 className="h-4 w-4 animate-spin" />} Check this notice
          </Button>
          <Button type="button" variant="ghost" onClick={clear}>Clear</Button>
        </div>
        {check.isError && <p role="alert" className="text-sm text-red-400">{errorMessage(check.error)}</p>}
      </form>

      {r && riskView && (
        <section aria-live="polite" className="space-y-4">
          <div className={clsx('flex items-start gap-3 rounded-xl border p-4', riskView.tone)}>
            <riskView.icon className="mt-0.5 h-5 w-5 shrink-0" />
            <div className="space-y-1">
              <p className="font-semibold">{riskView.label}</p>
              <p className="text-xs text-slate-400">{r.note}</p>
            </div>
          </div>

          {r.flags.length > 0 && (
            <ul className="space-y-2">
              {r.flags.map(fl => (
                <li key={fl.code} className={clsx('rounded-lg border bg-dark-800 p-3 text-sm', SEVERITY[fl.severity])}>
                  <p className="font-mono text-[11px] uppercase tracking-wider">{fl.severity} · {fl.code}</p>
                  <p className="mt-1 text-slate-200">{fl.message}</p>
                  <a href={fl.source} target="_blank" rel="noopener noreferrer"
                    className="mt-1 inline-flex items-center gap-1 text-xs text-brand-400 hover:underline">
                    Source <ExternalLink className="h-3 w-3" />
                  </a>
                </li>
              ))}
            </ul>
          )}

          <TsdrPanel result={r} />

          {r.risk !== 'no_red_flags_found' && <ReportToUspto f={f} hash={receipt?.hash ?? ''} />}

          <details className="rounded-lg border border-white/10 bg-dark-800 p-3 text-sm text-slate-300">
            <summary className="cursor-pointer font-semibold">USPTO fees we compare against (checked {r.fees_checked})</summary>
            <ul className="mt-2 space-y-1">
              {Object.entries(r.official_fees_usd).map(([k, v]) => (
                <li key={k} className="flex justify-between gap-4"><span>{k}</span><span className="font-mono">${v}</span></li>
              ))}
            </ul>
            <a href="https://www.uspto.gov/learning-and-resources/fees-and-payment/uspto-fee-schedule" target="_blank"
              rel="noopener noreferrer" className="mt-2 inline-flex items-center gap-1 text-xs text-brand-400 hover:underline">
              Source: USPTO fee schedule <ExternalLink className="h-3 w-3" />
            </a>
          </details>
        </section>
      )}

      <TrademarkSearch store={store} />
      <CheckHistory store={store} />
      <MarksPanel store={store} />
      <BrandRegistryPanel store={store} />
      <BrandCasesPanel store={store} />
    </div>
  )
}

// The USPTO's own address for scam reports, from
// https://www.uspto.gov/trademarks/protect/what-to-do-if-youve-been-scammed (checked 2026-12-05).
// The seller's mail app sends it (SP-03); the USPTO asks for the original email attached.
const USPTO_SCAM_MAILBOX = 'TMScams@uspto.gov'
const USPTO_SCAM_PAGE = 'https://www.uspto.gov/trademarks/protect/what-to-do-if-youve-been-scammed'

export function scamReportHref(f: typeof EMPTY, hash: string): string {
  const opt = (v: string, label: string) => (v ? [`${label}: ${v}`] : [])
  const lines = [
    'I received a trademark notice that may be a scam.',
    '',
    `How it reached me: ${f.channel.replace(/_/g, ' ')}`,
    ...opt(f.sender.trim(), 'Sender'),
    ...opt(f.payment.trim(), 'Payment link domain'),
    ...opt(f.amounts.trim(), 'Amount asked (USD)'),
    ...opt(f.purpose.trim(), 'What it said the money was for'),
    ...opt(f.serial.trim(), 'Serial number it named'),
    ...opt(f.docDate, 'Date on the notice'),
    ...opt(hash, 'SHA-256 of the file'),
    '',
    'The original email is attached.',
  ]
  const subject = `Suspected trademark scam${f.serial.trim() ? ` - serial ${f.serial.trim()}` : ''}`
  return mailtoHref(USPTO_SCAM_MAILBOX, { subject, body: lines.join('\n') })
}

function ReportToUspto({ f, hash }: { f: typeof EMPTY; hash: string }) {
  return (
    <div className="rounded-lg border border-white/10 bg-dark-800 p-3 text-sm text-slate-300">
      <p className="font-semibold text-slate-200">Report it to the USPTO</p>
      <p className="mt-1 text-xs text-slate-400">
        Opens a draft to {USPTO_SCAM_MAILBOX} in your own mail app. Read it, attach the original email
        (the USPTO asks for it), then send it yourself. We send nothing.
      </p>
      <div className="mt-2 flex flex-wrap items-center gap-3">
        <a href={scamReportHref(f, hash)}
          className="inline-flex items-center gap-1 rounded-lg border border-white/10 px-3 py-1.5 text-xs font-semibold text-slate-200 hover:border-brand-400">
          Draft a report to the USPTO
        </a>
        <a href={USPTO_SCAM_PAGE} target="_blank" rel="noopener noreferrer"
          className="inline-flex items-center gap-1 text-xs text-brand-400 hover:underline">
          Source: USPTO <ExternalLink className="h-3 w-3" />
        </a>
      </div>
    </div>
  )
}

function TsdrPanel({ result }: { result: TrademarkResult }) {
  const t = result.tsdr
  if (!t) return null
  const link = result.tsdr_link
  return (
    <div className="rounded-lg border border-white/10 bg-dark-800 p-3 text-sm text-slate-300">
      <p className="flex items-center gap-1.5 font-semibold text-slate-200"><Info className="h-4 w-4" /> USPTO record (TSDR)</p>
      {t.status === 'found' && t.record && (
        <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1">
          {Object.entries(t.record).filter(([, v]) => typeof v === 'string' && v !== '').map(([k, v]) => (
            <div key={k} className="contents"><dt className="text-slate-500">{k.replace(/_/g, ' ')}</dt><dd>{v as string}</dd></div>
          ))}
        </dl>
      )}
      {t.status === 'found' && Array.isArray(t.record?.events) && t.record.events.length > 0 && (
        <div className="mt-3">
          <p className="text-xs font-semibold text-slate-400">Latest entries in the USPTO file</p>
          <ul className="mt-1 space-y-0.5 text-xs">
            {t.record.events.slice(0, 5).map(ev => (
              <li key={`${ev.date}-${ev.code}-${ev.description}`} className="flex gap-3">
                <span className="font-mono text-slate-500">{ev.date}</span><span>{ev.description}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {t.status === 'not_found' && <p className="mt-1">The USPTO lookup returned no record for this serial number. Open it in TSDR to check.</p>}
      {t.status === 'unavailable' && <p className="mt-1">The USPTO record could not be read just now. Check it yourself.</p>}
      {t.status === 'not_configured' && <p className="mt-1">The USPTO record lookup is not switched on yet. Check it yourself.</p>}
      {link && (
        <a href={link} target="_blank" rel="noopener noreferrer"
          className="mt-2 inline-flex items-center gap-1 text-xs text-brand-400 hover:underline">
          Open this serial number in TSDR <ExternalLink className="h-3 w-3" />
        </a>
      )}
    </div>
  )
}
