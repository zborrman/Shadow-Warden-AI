// Warnings against the mistakes that most often stop goods at customs or a payment at the bank, for the
// seller and for the buyer, each at the moment when it can still be put right cheaply. Fixed rules over the
// shipment, pure and offline. Contradictions in numbers are found by problems() in cargoDocs.ts.
import { DOCS, TERMS, adviceOf, build, compare, fingerprint, hsDigits, problems, scaled, suitsMode, type Deal, type Role } from './cargoDocs'
import { checkLine } from './hsCheck'
import { apart, countryCode } from './dealRisk'

export const STAGES = [['sign', 'Before you sign'], ['pay', 'Before money is paid'], ['ship', 'Before the goods leave'], ['arrive', 'Before the goods arrive']] as const
export type Stage = (typeof STAGES)[number][0]
export type Place = 'details' | 'documents' | 'check' | 'code' | 'warnings'
export type Warning = {
  id: string
  /** Who usually makes this mistake and can put it right. */
  who: Role | 'both'
  stage: Stage; urgent: boolean; title: string; why: string; fix: string
  /** Where on the screen it is put right. */
  go: Place
}

// ── The checklist ────────────────────────────────────────────────────────────

export type Step = { id: string; who: Role | 'both'; text: string; help: string }
const original = (d: Deal) => (d.mode === 'sea' || d.mode === 'multi') && /to order|straight/i.test(d.blKind)
const STEPS: (Step & { when?: (d: Deal) => boolean; basis: (d: Deal) => unknown })[] = [
  { id: 'drafts', who: 'both', text: 'Drafts first: both sides have checked the drafts', help: 'Invoice, packing list, certificate of origin and transport document, before anybody signs or issues an original.', basis: d => DOCS.filter(e => ['invoice', 'packing', 'origin'].includes(e.id) || (e.group === 'Transport' && suitsMode(e, d))).map(e => build(d, e.id)) },
  { id: 'four', who: 'both', text: 'The four things that must match do match', help: 'Goods description, number of packages, net and gross weight, and the names and addresses of the parties, letter by letter in every document, also in those that others issue.', basis: d => [build(d, 'packing')] },
  { id: 'broker', who: 'both', text: 'A customs broker has seen the draft invoice and the description of the goods', help: 'Before the payment. The broker checks the HS codes and says which certificates the border will ask for.', basis: d => [d.lines.map(l => [l.name, l.sku, l.hs, l.origin]), d.importCountry, d.exportCountry] },
  { id: 'value', who: 'seller', text: 'The invoice shows the price that is really paid', help: 'With any discount on it. Customs and the bank compare the invoice with the transfer.', basis: d => [d.lines.map(l => [l.qty, l.price]), d.discount, d.freight, d.insurance, d.currency] },
  { id: 'proforma', who: 'buyer', when: d => d.payment === 'advance', text: 'The proforma was compared with the contract before the advance was paid', help: 'Bank details, currency, Incoterms rule and place, shipment date, prices.', basis: d => [d.bankAccount, d.bankSwift, d.currency, d.term, d.place, d.shipDate, d.advancePct, d.lines.map(l => [l.qty, l.price]), d.discount, d.freight, d.insurance] },
  { id: 'lc', who: 'both', when: d => d.payment === 'lc', text: 'The seller confirmed every line of the draft letter of credit', help: 'Each document it asks for can really be obtained, and the dates leave enough time.', basis: d => [build(d, 'lc'), d.shipDate, d.term, d.place, d.loading, d.discharge, d.papers, d.blKind] },
  { id: 'originals', who: 'seller', when: original, text: 'The original documents are on their way to the buyer or the bank', help: 'By courier, with the tracking number sent to the buyer.', basis: d => [d.shipDate, d.blKind] },
]
const mark = (s: (typeof STEPS)[number], d: Deal) => fingerprint(s.basis(d))
/** The checklist of this shipment. A tick is `changed` when what was checked is no longer the same. */
export function checklist(d: Deal): (Step & { state: 'no' | 'yes' | 'changed' })[] {
  return STEPS.filter(s => !s.when || s.when(d)).map(s => {
    const was = Object.hasOwn(d.steps, s.id) ? d.steps[s.id] : ''
    return { id: s.id, who: s.who, text: s.text, help: s.help, state: !was ? 'no' : was === mark(s, d) ? 'yes' : 'changed' }
  })
}
export function tick(d: Deal, id: string, on: boolean): Deal {
  const s = STEPS.find(x => x.id === id), steps = { ...d.steps }
  if (s && on) steps[id] = mark(s, d); else delete steps[id]
  return { ...d, steps }
}

// ── The rules ────────────────────────────────────────────────────────────────

/** Words that name no product. A description made only of them tells customs nothing. */
const VAGUE = new Set(('part parts spare spares component components clothes clothing garment garments apparel textile textiles fabric equipment machine machines machinery device devices goods good item items product products ' +
  'article articles accessory accessories sample samples gift gifts tool tools electronics electronic electrical hardware toy toys furniture material materials supplies stuff merchandise cargo consumer household general ' +
  'misc miscellaneous various assorted other new used set sets kit kits auto car industrial and of for the with a pcs').split(' '))
const words = (s: string) => s.toLowerCase().split(/[^\p{L}\p{N}]+/u).filter(Boolean)
const day = (s: string) => (/^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(Date.parse(s)) ? Date.parse(s) / 86_400_000 : null)
/** Endings of company names in the countries sellers meet most. A name without one is only worth a look. */
const COMPANY = /\b(?:ltd|limited|llc|llp|lp|inc|incorporated|corp|corporation|company|co|plc|gmbh|ag|kg|ohg|ug|e\.?k|sarl|sas|sasu|sa|eurl|srl|srls|spa|snc|sl|slu|bv|nv|vof|ab|as|asa|aps|oy|oyj|kft|zrt|sro|spol|doo|dd|ood|eood|ad|sp|ooo|oao|pao|zao|ip|tov|llp|pte|pty|sdn|bhd|pvt|kk|jsc|ltda|eireli|sti|fze|fzco|fzc|dmcc|wll|est|group|holding|holdings|trading|industries|international)\b/i

export function warnings(d: Deal, today: string): Warning[] {
  if (adviceOf(d).step === 'start') return []
  const out: Warning[] = [], add = (w: Warning) => { out.push(w) }
  const t = TERMS[d.term], done = new Map(checklist(d).map(s => [s.id, s.state])), open = (id: string) => done.has(id) && done.get(id) !== 'yes'
  const now = day(today), ship = day(d.shipDate), left = now !== null && ship !== null ? ship - now : null
  const soon = (n: number) => left !== null && left <= n
  const list = (rows: number[]) => (rows.length > 5 ? `${rows.slice(0, 5).join(', ')} and ${rows.length - 5} more` : rows.join(', '))
  const rows = (f: (l: Deal['lines'][number]) => boolean) => d.lines.flatMap((l, i) => (f(l) ? [i + 1] : []))

  // Contradictions, and papers that others drew up.
  const wrong = problems(d).filter(p => p.level === 'error').length
  if (wrong) add({ id: 'contradictions', who: 'both', stage: 'ship', urgent: true, title: `The shipment contradicts itself in ${wrong} ${wrong === 1 ? 'place' : 'places'}`,
    why: 'Customs and banks compare the documents with each other. One different weight or name is enough to stop goods or a payment.', fix: 'The list is under “Checks”. Correct the shipment once, and every document follows.', go: 'details' })
  const differs = compare(d).filter(r => r.result === 'differs').map(r => r.label.toLowerCase())
  if (differs.length) add({ id: 'received', who: 'both', stage: 'ship', urgent: true, title: `${d.received.source.trim() || 'The received draft'} differs: ${differs.join(', ')}`,
    why: 'While it is a draft, a correction costs little. An issued bill of lading or certificate is corrected slowly and for a fee.', fix: 'Send the correction to whoever issues it, and ask for a new draft.', go: 'check' })

  // Goods.
  const vague = rows(l => { const w = words(l.name); return !!w.length && w.every(x => VAGUE.has(x)) })
  if (vague.length) add({ id: 'vague', who: 'seller', stage: 'sign', urgent: true, title: `The description says too little: item ${list(vague)}`,
    why: 'Words such as “parts”, “clothing” or “equipment” make customs open the goods or ask questions.', fix: 'Write what it is, what it is made of, what it is for, and the model or article number. For example: “Men’s T-shirt, knitted, 100% cotton, art. T-102”.', go: 'details' })
  const short = rows(l => words(l.name).length === 1 && !VAGUE.has(words(l.name)[0]))
  if (short.length) add({ id: 'short', who: 'seller', stage: 'sign', urgent: false, title: `One word describes the goods: item ${list(short)}`,
    why: 'It may be too little to find the customs code or to recognise the goods in the box.', fix: 'Add the material, the purpose and the model.', go: 'details' })
  const noCode = rows(l => !!l.name.trim() && !hsDigits(l.hs))
  if (noCode.length) add({ id: 'no-hs', who: 'seller', stage: 'sign', urgent: false, title: `No HS code: item ${list(noCode)}`,
    why: 'The duty, the permits and often the whole import depend on the code. If it is found only at the border, the goods wait.', fix: 'Agree on the code with the buyer’s customs broker. It may differ after the sixth digit in the other country.', go: 'code' })
  const doubt = d.lines.filter(l => ['broken', 'unlikely'].includes(checkLine(l, 0).verdict)).map(l => d.lines.indexOf(l) + 1)
  if (doubt.length) add({ id: 'hs-doubt', who: 'both', stage: 'pay', urgent: true, title: `The HS code may not fit the goods: item ${list(doubt)}`,
    why: 'A wrong code means a wrong duty, a missing permit or a fine, and it is usually found when the goods are already at the border.', fix: 'Look at the comparison, then ask the customs broker before the payment.', go: 'code' })
  const free = rows(l => scaled(l.price, 4) === BigInt(0))
  if (free.length) add({ id: 'zero-price', who: 'seller', stage: 'ship', urgent: true, title: `The price is zero: item ${list(free)}`,
    why: 'Customs needs a value for samples, gifts and replacements too, and does not accept zero.', fix: 'Enter the real value of the goods. Write in the extra text that it is not paid for, and why.', go: 'details' })

  // The receiver.
  const to = d.consigneeIsBuyer ? d.buyer : d.consignee, name = to.name.trim()
  if (/\b(?:mr|mrs|ms|dr|attn|attention|c\/o)\b\.?/i.test(name)) add({ id: 'person', who: 'both', stage: 'ship', urgent: true, title: 'The consignee is a person, not a company',
    why: 'Goods named to an employee may not be handed to the company, and the company may not be able to clear them.', fix: 'Enter the company as consignee and the person as contact.', go: 'details' })
  else if (name && !COMPANY.test(name.replace(/\./g, ''))) add({ id: 'legal-name', who: 'both', stage: 'sign', urgent: false, title: 'Check the full legal name of the consignee',
    why: `We see no company form such as Ltd or GmbH in “${name}”. A short or trade name in a bill of lading has to be corrected for a fee.`, fix: 'Copy name and address from the company register or the tax certificate. If the name is complete, nothing needs to be done.', go: 'details' })
  if (name && !to.taxId.trim()) add({ id: 'tax-id', who: 'buyer', stage: 'ship', urgent: false, title: 'The consignee has no tax or registration number',
    why: 'Many countries ask for it in the declaration or in the bill of lading (VAT, EORI, EIN and others).', fix: 'Ask the consignee for the number that its customs broker uses.', go: 'details' })
  const buyer = d.buyer.name.trim()
  if (!d.consigneeIsBuyer && name && buyer && name !== buyer && apart(name.toLowerCase(), buyer.toLowerCase()) <= 2) add({ id: 'two-spellings', who: 'both', stage: 'ship', urgent: true, title: 'Buyer and consignee are almost the same name',
    why: `“${buyer}” and “${name}” look like one company in two spellings. In the documents they are two.`, fix: 'If it is one company, tick that the consignee is the buyer.', go: 'details' })

  // Delivery terms.
  const from = countryCode(d.seller.country), at = countryCode(d.buyer.country)
  if (d.term === 'EXW' && (!from || !at || from !== at)) add({ id: 'exw', who: 'buyer', stage: 'sign', urgent: true, title: 'Under EXW the buyer has to clear the goods for export',
    why: 'In many countries a foreign company cannot lodge the export declaration, and the goods stay at the seller’s door.', fix: 'Agree on FCA with the same place: the seller then clears the export.', go: 'details' })
  if (t.seaOnly && d.container.trim()) add({ id: 'sea-container', who: 'buyer', stage: 'sign', urgent: true, title: `${d.term} does not suit a container`,
    why: 'The container is handed over at a terminal days before it is on board, and it is unclear who carries a loss in between.', fix: `Agree on ${t.carriage === 'buyer' ? 'FCA' : t.insures ? 'CIP' : 'CPT'} in place of ${d.term}.`, go: 'details' })

  // Payment.
  const valid = day(d.proformaValid)
  if (valid !== null && now !== null && valid < now && d.payment === 'advance' && (left === null || left > 0)) add({ id: 'proforma-old', who: 'buyer', stage: 'pay', urgent: true, title: `The proforma was valid until ${d.proformaValid}`,
    why: 'Price, shipment date or bank details may no longer hold.', fix: 'Ask for a new proforma before you pay.', go: 'details' })
  if (open('proforma')) add({ id: 'proforma', who: 'buyer', stage: 'pay', urgent: d.role === 'buyer', title: 'Compare the proforma with the contract before you pay the advance',
    why: 'After the transfer a wrong account, currency, delivery term or date is hard to put right.', fix: 'Go through the points in the checklist and tick it.', go: 'warnings' })
  if (d.payment === 'lc') {
    if (left !== null && left >= 0 && left < 21) add({ id: 'lc-time', who: 'buyer', stage: 'pay', urgent: true, title: `Only ${left} ${left === 1 ? 'day' : 'days'} are left until shipment under the letter of credit`,
      why: 'The bank has to issue it, and the seller has to check it, make the goods and get the documents. If the date is missed, the bank does not have to pay.', fix: 'Agree on a later shipment date now. Changing an issued letter of credit costs a fee and time.', go: 'details' })
    if (open('lc')) add({ id: 'lc', who: 'both', stage: 'pay', urgent: true, title: 'The draft letter of credit is not confirmed by the seller',
      why: 'One document that the carrier or an authority does not issue in that form is enough for the bank to refuse the payment.', fix: 'Send the draft to the seller before the bank issues it, and tick the checklist when every line is confirmed.', go: 'warnings' })
  }

  // Permits and customs.
  if (open('broker')) add({ id: 'broker', who: 'both', stage: 'pay', urgent: soon(14), title: 'No customs broker has checked the goods yet',
    why: 'A wrong code or a missing permit usually comes to light when the goods already stand at the border and storage is counted by the day.', fix: 'Send the draft invoice and the description to the broker before the payment.', go: 'warnings' })
  if (!d.papers.length && open('broker')) add({ id: 'permits-unknown', who: 'buyer', stage: 'pay', urgent: soon(30), title: 'Nobody has said yet which certificates the goods need',
    why: 'Food, cosmetics, electronics, toys, plants, wood and many other goods are not released without them, and may be sent back at the importer’s cost.', fix: 'Ask the broker for the list and choose the papers in the shipment.', go: 'details' })
  else if (d.papers.length && left !== null && left >= 0 && left <= 30) add({ id: 'permits-time', who: 'both', stage: 'ship', urgent: left <= 14, title: `${left} ${left === 1 ? 'day' : 'days'} until shipment: are the certificates ready?`,
    why: 'Some can be issued only while the goods are still in the country of export, so they cannot be made up for later.', fix: `Make sure that these are ready before loading: ${d.papers.join('; ')}.`, go: 'documents' })

  // Drafts and originals.
  if (open('drafts')) add({ id: 'drafts', who: 'both', stage: 'ship', urgent: done.get('drafts') === 'changed' || soon(7), title: done.get('drafts') === 'changed' ? 'The shipment has changed since the drafts were checked' : 'The drafts have not been checked by both sides',
    why: 'A mistake in a draft is corrected with one message. In an issued original it costs a fee and days in the port.', fix: 'Send all drafts, wait for the answer, then make the originals.', go: 'documents' })
  if (open('originals') && left !== null && left <= 0) add({ id: 'originals', who: 'seller', stage: 'arrive', urgent: true, title: left === 0 ? 'The goods leave today: send the original documents' : `The goods left ${-left} ${left === -1 ? 'day' : 'days'} ago: are the originals on their way?`,
    why: 'Without the original bill of lading the buyer cannot collect the container, and every day in the port is charged.', fix: 'Send them by courier as soon as the carrier issues them. If they will be late, ask the carrier for a telex release, once you have your money.', go: 'warnings' })
  else if (original(d) && (left === null || left > 0)) add({ id: 'originals-plan', who: 'seller', stage: 'arrive', urgent: false, title: 'The buyer needs the original bill of lading on paper',
    why: 'On short routes the ship can arrive before the courier.', fix: 'Agree now who sends the originals, where and how. Partners who trust each other can use a sea waybill, which needs no originals.', go: 'details' })

  const order = STAGES.map(s => s[0] as string)
  return out.sort((a, b) => Number(b.urgent) - Number(a.urgent) || order.indexOf(a.stage) - order.indexOf(b.stage))
}
/** Those that this side can put right. */
export const mine = (list: Warning[], role: Role) => list.filter(w => w.who === 'both' || w.who === role)
/** The date on the user's own calendar. */
export const todayHere = (now = new Date()) => `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}-${String(now.getDate()).padStart(2, '0')}`
