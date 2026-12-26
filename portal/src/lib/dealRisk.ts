// Fraud signals for one shipment, for the buyer and for the seller. Fixed rules over the shipment and over
// text the user pastes from an email or a document. Pure and offline: nothing is stored or sent.
// A signal is a reason to check, never a verdict about a person, and no signals do not mean it is safe.
import { CURRENCIES, adviceOf, compare, money, scaled, totals, type Deal, type Role } from './cargoDocs'

export type Signal = {
  id: string; level: 'high' | 'check'
  /** Who loses money if it is what it looks like. */
  hurts: Role | 'both'
  title: string; why: string; act: string
  /** The words or values it was found in, as they stand in the text or in the shipment. */
  seen?: string
  /** The proof: what the finding is held against, and what that says. */
  against?: [string, string]
  /** A contradiction in facts, which wording alone is not. */
  fact?: true
}
export const MAX_PASTE = 50_000
const CALL = 'Call the other side on a number you already had, not one from this message, and ask.'

// ── Facts that can be checked by arithmetic ──────────────────────────────────

/** Length of an IBAN by country, for the countries sellers meet most. Others are not judged. */
const IBAN: Record<string, number> = {
  AE: 23, AT: 20, BE: 16, BG: 22, CH: 21, CY: 28, CZ: 24, DE: 22, DK: 18, EE: 20, ES: 24, FI: 18, FR: 27, GB: 22, GE: 22, GR: 27, HR: 21, HU: 28, IE: 22, IL: 23, IT: 27,
  KZ: 20, LT: 20, LU: 20, LV: 21, MT: 31, NL: 18, NO: 15, PL: 28, PT: 25, RO: 24, RS: 22, SA: 24, SE: 24, SI: 19, SK: 24, TR: 26, UA: 29,
}
const bare = (s: string) => s.toUpperCase().replace(/[^A-Z0-9]/g, '')
/** Null when it is not an IBAN of a country we know. */
export function readIban(s: string): { iban: string; country: string; valid: boolean; rest: number } | null {
  const all = bare(s), country = all.slice(0, 2), size = IBAN[country]
  if (!size || !/^[A-Z]{2}\d{2}/.test(all) || all.length < size) return null
  const iban = all.slice(0, size)
  let rest = 0
  for (const c of iban.slice(4) + iban.slice(0, 4)) for (const n of String(parseInt(c, 36))) rest = (rest * 10 + +n) % 97
  return { iban, country, valid: rest === 1, rest }
}
/** The check digit of a container number (ISO 6346). Null when it does not have the form of one. */
export function containerFits(s: string): boolean | null {
  const n = bare(s)
  if (!/^[A-Z]{3}[UJZ]\d{7}$/.test(n)) return null
  let sum = 0
  for (let i = 0; i < 10; i++) {
    const c = n.charCodeAt(i), v = c < 58 ? c - 48 : (k => k + Math.floor((k - 1) / 10))(c - 55)   // letters skip 11, 22 and 33
    sum += v * 2 ** i
  }
  return (sum % 11) % 10 === +n[10]
}

const plain = (s: string) => s.normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').trim()
let names: Map<string, string> | null = null
/** The two-letter code of a country typed in English, or '' when we do not know it. */
export function countryCode(s: string): string {
  if (!names) {
    names = new Map(Object.entries({ usa: 'US', 'united states of america': 'US', uk: 'GB', 'great britain': 'GB', england: 'GB', uae: 'AE', turkey: 'TR', 'czech republic': 'CZ', holland: 'NL', 'hong kong': 'HK', 'south korea': 'KR', korea: 'KR', macau: 'MO', prc: 'CN', 'peoples republic of china': 'CN' }))
    const say = new Intl.DisplayNames(['en'], { type: 'region', fallback: 'none' })
    for (let a = 65; a < 91; a++) for (let b = 65; b < 91; b++) { const c = String.fromCharCode(a, b), n = Intl.getCanonicalLocales(`und-${c}`)[0] === `und-${c}` ? say.of(c) : undefined; if (n && !names.has(plain(n))) names.set(plain(n), c) }
  }
  const p = plain(s)
  return names.get(p) ?? (/^[A-Za-z]{2}$/.test(s.trim()) && [...names.values()].includes(s.trim().toUpperCase()) ? s.trim().toUpperCase() : '')
}
const countryName = (code: string) => new Intl.DisplayNames(['en'], { type: 'region' }).of(code) ?? code

/** How many letters have to change to turn one word into the other. */
export function apart(a: string, b: string): number {
  let row = Array.from({ length: b.length + 1 }, (_, i) => i)
  for (let i = 1; i <= a.length; i++) {
    const next = [i]
    for (let j = 1; j <= b.length; j++) next[j] = Math.min(row[j] + 1, next[j - 1] + 1, row[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1))
    row = next
  }
  return row[b.length]
}
const FREE = /^(?:(?:gmail|googlemail|outlook|hotmail|live|msn|yahoo|ymail|aol|icloud|gmx|mail|proton|protonmail|yandex|zoho|qq|163|126|sina|foxmail)\.[a-z.]{2,6}|proton\.me|pm\.me|me\.com)$/
const ibanProof = (rest: number): [string, string] => ['The arithmetic says', `the check gives ${rest}, and every real IBAN gives 1`]
const BOX_PROOF: [string, string] = ['The arithmetic says', 'the last digit does not follow from the others, as the standard for container numbers (ISO 6346) requires']
const domain = (email: string) => email.trim().toLowerCase().split('@')[1]?.replace(/[>\s.]+$/, '') ?? ''
const shape = (d: string) => d.replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/0/g, 'o').replace(/[1i|]/g, 'l').replace(/5/g, 's').replace(/-/g, '')
/** Two addresses that a hurried reader takes for one. */
export function looksLike(a: string, b: string): boolean {
  if (!a || !b || a === b || a.endsWith(`.${b}`) || b.endsWith(`.${a}`) || FREE.test(a) || FREE.test(b)) return false
  const [x, y] = [a, b].map(d => d.split('.')[0])
  return shape(a) === shape(b) || (x === y && x.length > 3) || (Math.min(x.length, y.length) > 5 && apart(shape(x), shape(y)) <= 1)
    || (Math.min(x.length, y.length) > 5 && (x.startsWith(`${y}-`) || y.startsWith(`${x}-`)))
}

// ── Words in a message ───────────────────────────────────────────────────────

const WORDS: (Omit<Signal, 'seen'> & { find: RegExp })[] = [
  { id: 'bank-change', level: 'high', hurts: 'both', title: 'The message says that bank details have changed',
    find: /\b(?:(?:bank(?:ing)?|account|payment|remittance|beneficiary)\s+(?:details|information|account|instructions|data)\s+(?:have|has|had|were|was|are|is)\s+(?:been\s+|being\s+|now\s+)?(?:chang|updat|replac|different|new)\w*|(?:changed|updated|switched|new|another|different|alternative)\s+(?:our\s+|the\s+|company\s+)?(?:bank|banking|beneficiary|remittance)(?:\s+(?:account|details|information|instructions))?|(?:account|bank)\s+is\s+(?:currently\s+)?(?:under\s+(?:audit|review|maintenance)|frozen|blocked|closed))/i,
    why: 'Fraudsters read or copy the mail of one side and send their own account. The buyer loses the money, and the seller is not paid.', act: `Do not pay to the new account yet. ${CALL}` },
  { id: 'unusual-payment', level: 'high', hurts: 'buyer', title: 'Payment is asked for in a way that is hard to get back',
    find: /\b(?:western\s+union|moneygram|gift\s*cards?|bitcoin|btc|usdt|tether|crypto(?:currency)?|wallet\s+address|personal\s+(?:bank\s+)?account|(?:my|manager'?s|director'?s)\s+(?:own\s+|private\s+)?account)\b/i,
    why: 'Transfers of this kind can rarely be reversed, and the receiver may not be the company you trade with.', act: 'Pay only to an account in the name of the company in the contract.' },
  { id: 'overpaid', level: 'high', hurts: 'seller', title: 'You are asked to send back or pass on part of a payment',
    find: /\b(?:over\s*paid|over\s*payment|paid\s+(?:you\s+)?(?:too\s+much|more\s+than)|(?:refund|return|send\s+back|forward|transfer)\s+(?:us\s+|me\s+)?(?:the\s+)?(?:difference|excess|surplus|balance\s+to))/i,
    why: 'The first payment can turn out to be a bad cheque, a stolen card or a recalled transfer, after you have sent real money.', act: 'Ask your bank whether the money is final. Refund only to the account it came from.' },
  { id: 'fee-first', level: 'high', hurts: 'both', title: 'A fee has to be paid before something is released',
    find: /\b(?:pay|send|transfer|settle|cover)\b[^.\n]{0,60}\b(?:release|clearance|registration|certificate|legali[sz]ation|notar\w+|insurance|refundable|processing|anti[- ]?terror\w*)\s+(?:fee|charge|deposit|cost|bond)s?\b/i,
    why: 'Small fees for papers, permits or a stopped shipment are a common way to take money for goods or orders that do not exist.', act: 'Ask the carrier, broker or authority directly, with contacts from their own website.' },
  { id: 'silence', level: 'high', hurts: 'both', title: 'You are asked not to call or not to tell others',
    find: /\b(?:do\s+not|don['’]?t|please\s+avoid|cannot\s+(?:talk|speak)|can['’]?t\s+(?:talk|speak))\s*(?:to\s+)?(?:call(?:ing)?|phone|contact(?:ing)?|tell(?:ing)?|inform|discuss|by\s+phone|on\s+the\s+phone|now)\b|\bkeep\s+(?:this|it)\s+(?:confidential|secret|between\s+us)\b|\b(?:only|just)\s+(?:reply|answer|write)\s+(?:to\s+this\s+(?:e-?mail|address)|by\s+e-?mail)\b/i,
    why: 'A call would show at once that the message is not genuine.', act: CALL },
  { id: 'hurry', level: 'check', hurts: 'both', title: 'The message pushes you to act at once',
    find: /\b(?:urgent(?:ly)?|immediately|right\s+away|within\s+(?:the\s+)?(?:\d+|one|two|an)\s+hours?|today\s+only|before\s+(?:the\s+)?end\s+of\s+(?:the\s+)?(?:day|today)|last\s+chance|or\s+(?:we\s+will\s+)?(?:lose|cancel)\s+(?:the\s+)?(?:order|slot|booking))\b/i,
    why: 'Real deadlines exist, but pressure is also used so that nobody checks.', act: 'Take the time for your usual checks, above all before a payment or a shipment.' },
  { id: 'other-company', level: 'high', hurts: 'both', title: 'Another company or person is to pay or be paid',
    find: /\b(?:(?:our|the|a)\s+(?:partner|agent|sister|affiliate[d]?|third[- ]party|trading|offshore)\s+(?:company|firm|account)?\s*(?:will|shall|is\s+going\s+to)\s+(?:pay|receive|collect)|third[- ]party\s+(?:payment|payer|account)|pay(?:ment)?\s+(?:to|via|through)\s+(?:our|a)\s+(?:agent|partner|third|sister|subsidiary))/i,
    why: 'If the payer or receiver is not in the contract, the payment may not count, may be recalled, or may be somebody else’s stolen money.', act: 'Keep to the parties in the contract, or have both sides sign who pays whom and why. Ask your bank.' },
  { id: 'lower-value', level: 'check', hurts: 'both', title: 'A document with another value or description is suggested',
    find: /\b(?:under[- ]?(?:value|invoice|declare)\w*|(?:lower|reduce[d]?|smaller|different)\s+(?:the\s+)?(?:invoice\s+|declared\s+|customs\s+)(?:value|amount|price)|(?:declare|mark|write)\s+(?:it\s+|them\s+|the\s+goods\s+)?as\s+(?:a\s+)?(?:gift|sample)s?|two\s+(?:sets\s+of\s+)?invoices)\b/i,
    why: 'A false value or description is an offence in most countries. It also leaves you without cover from insurance, the bank and customs.', act: 'Refuse. Every document should say what was sold and paid.' },
  { id: 'attachment', level: 'check', hurts: 'both', title: 'You are asked to sign in or enable something to see a document',
    find: /\b(?:(?:log|sign)\s*-?in\s+(?:to|with|using)\s+(?:view|your\s+e-?mail|see|open|download)|enable\s+(?:macros|content|editing)|verify\s+your\s+(?:e-?mail|mailbox|password|account))\b/i,
    why: 'Pages like this collect passwords. With your mailbox a fraudster can write to your partners in your name.', act: 'Do not type your password. Ask for the document as an ordinary PDF.' },
]

const SIGNS: Record<string, string> = { $: 'USD', '€': 'EUR', '£': 'GBP' }
/** Amounts written with a currency. The last separator is a decimal point only before one or two digits. */
function amounts(text: string): { currency: string; value: string; shown: string }[] {
  const code = Object.keys(CURRENCIES).join('|'), out: { currency: string; value: string; shown: string }[] = []
  for (const m of text.matchAll(new RegExp(`(?:\\b(${code})|([$€£]))\\s{0,2}(\\d[\\d.,]{0,18})|(\\d[\\d.,]{0,18})\\s{0,2}(?:(${code})\\b|([€£]))`, 'gi'))) {
    const raw = (m[3] ?? m[4]).replace(/[.,]+$/, ''), cents = /[.,](\d{1,2})$/.exec(raw)
    const whole = (cents ? raw.slice(0, -cents[0].length) : raw).replace(/[.,]/g, '')
    out.push({ shown: m[0].trim(), currency: (m[1] ?? m[5])?.toUpperCase() ?? SIGNS[m[2] ?? m[6]], value: cents ? `${whole}.${cents[1]}` : whole })
  }
  return out
}
type Account = { shown: string; key: string; country: string; valid: boolean; rest: number }
const accounts = (text: string): Account[] => {
  const out = new Map<string, Account>()
  // Each number is read to the length of its country and no further, so the next one is found too.
  const start = /\b[a-z]{2}\d{2}/gi
  for (let m = start.exec(text); m; m = start.exec(text)) {
    const size = IBAN[m[0].slice(0, 2).toUpperCase()]
    const shown = size && new RegExp(`^[a-z0-9](?:[ -]?[a-z0-9]){${size - 1}}`, 'i').exec(text.slice(m.index, m.index + 2 * size))?.[0]
    const x = shown ? readIban(shown) : null
    if (!shown || !x) continue
    // In small letters ordinary words look the same (“no12 boxes of steel”), so those must also be grouped like an IBAN. The check digits fit one text in 97 by chance.
    const groups = shown.split(/[ -]/)
    if (/[a-z]/.test(shown) && !groups.every((g, i) => groups.length === 1 || (i < groups.length - 1 ? g.length === 4 : g.length <= 4))) continue
    out.set(x.iban, { shown, key: x.iban, country: x.country, valid: x.valid, rest: x.rest })
    start.lastIndex = m.index + shown.length
  }
  for (const m of text.matchAll(/\b(?:account|acct|a\/c)\s{0,3}(?:no|number|num|#)?[.:#\s]{0,4}(\d[\d -]{4,24}\d)/gi)) out.set(bare(m[1]), { shown: m[1], key: bare(m[1]), country: '', valid: true, rest: 1 })
  return [...out.values()]
}

/** How many characters at the end of an IBAN are the account number. Only countries where it stands last and
 *  has a fixed place; elsewhere check digits follow it, or we are not sure, and nothing is concluded. */
const ACCOUNT: Record<string, number> = { AE: 16, AT: 11, BG: 8, CH: 12, CZ: 16, DE: 10, ES: 10, GB: 8, HR: 10, IE: 8, IL: 13, IT: 12, NL: 10, PL: 16, SK: 16, TR: 16 }
/** An IBAN against a national number: the same only when the whole account number, or all after the check digits, is. */
function sameAccount(a: string, b: string): 'same' | 'other' | 'unclear' {
  const iban = (s: string) => /^[A-Z]{2}\d{2}[A-Z0-9]{10,}$/.test(s), short = (s: string) => s.replace(/^0+/, '')
  if (a === b) return 'same'
  if (iban(a) === iban(b)) return !iban(a) && short(a) === short(b) ? 'same' : 'other'
  const [long, own] = iban(a) ? [a, short(b)] : [b, short(a)]
  const size = ACCOUNT[long.slice(0, 2)]
  return (size && short(long.slice(-size)) === own) || short(long.slice(4)) === own ? 'same' : 'unclear'
}

// ── The check ────────────────────────────────────────────────────────────────

const byRisk = (d: Deal) => (a: Signal, b: Signal) => {
  const n = (s: Signal) => (s.level === 'high' ? 0 : 4) + (s.hurts === d.role || s.hurts === 'both' ? 0 : 2) + (s.fact ? 0 : 1)
  return n(a) - n(b)
}

/** What the shipment itself shows: how it is paid, who gets the goods, whether the numbers can be real. */
export function dealSignals(d: Deal): Signal[] {
  if (adviceOf(d).step === 'start') return []
  const out: Signal[] = [], add = (s: Signal) => { out.push(s) }
  const pct = Number(d.advancePct) || 0
  const checked = !!(d.inspector.trim() || d.inspectScope.trim())
  if (d.payment === 'advance' && (pct >= 100 || d.balance === 'before shipment')) add({
    id: 'all-first', level: pct >= 100 && !checked ? 'high' : 'check', hurts: 'buyer', title: 'Everything is paid before the goods leave',
    why: `If the goods are never sent or are not what was agreed, the buyer has little to hold back.${checked ? '' : ' No inspection is planned either.'}`,
    act: 'With a new seller, pay a part first and the rest after an independent inspection, against the shipping documents or by letter of credit.' })
  else if (d.payment === 'advance' && pct >= 50) add({ id: 'big-advance', level: 'check', hurts: 'buyer', title: `The advance is ${d.advancePct.trim()} percent`,
    why: 'The larger the advance, the less the buyer can hold back if something goes wrong.', act: 'Ask for a smaller advance, a bank guarantee for it, or an inspection before the rest is paid.' })
  const paper = d.mode === 'sea' || d.mode === 'multi', toOrder = paper && /to order/.test(d.blKind)
  if (d.payment === 'collection' && !toOrder) add({ id: 'collection-control', level: 'high', hurts: 'seller', title: 'The buyer may get the goods without paying the bank',
    why: `Documentary collection protects the seller only when the goods cannot be had without the documents. ${paper ? 'That needs a negotiable bill of lading “to order”.' : 'With this kind of transport the carrier gives the goods to the named receiver.'}`,
    act: paper ? 'Use a bill of lading to order, or take an advance that covers your loss.' : 'Take a larger advance, use a letter of credit, or name a bank as the consignee with its consent.' })
  if (d.payment === 'open') add({ id: 'open-account', level: 'check', hurts: 'seller', title: 'The goods leave before anything is paid',
    why: 'False buyers order in the name of a known company, have the goods sent elsewhere and disappear.', act: 'Check the buyer in the company register, call its main number, and ask for credit insurance or an advance.' })
  if (d.payment === 'advance' && pct < 100 && d.balance === 'on delivery') add({ id: 'on-delivery', level: 'check', hurts: 'seller', title: 'The rest is paid only on delivery',
    why: 'A buyer who refuses the goods abroad can press for a discount, because bringing them back costs you.', act: 'Let the advance cover carriage both ways, or ask for the rest against copies of the shipping documents.' })
  if (d.payment === 'advance' && d.balance === 'against copies of the shipping documents' && !toOrder) add({ id: 'copies-control', level: 'check', hurts: 'seller', title: 'The buyer can collect the goods without paying the rest',
    why: 'You send copies and wait for the money, but without a bill of lading “to order” the goods go to the named receiver anyway.', act: paper ? 'Use a bill of lading to order and send the originals only after the money has arrived.' : 'Ask for the rest before the goods are handed over at the destination, or take a larger advance.' })
  if (d.payment === 'lc') add({ id: 'lc-genuine', level: 'check', hurts: 'seller', title: 'Make sure that the letter of credit is genuine',
    why: 'Forged letters of credit are sent straight to sellers. Some real ones hold a condition that only the buyer can meet, so they never pay.', act: 'Accept it only through your own bank, and refuse terms that need the buyer’s signature or consent.' })
  if (!d.consigneeIsBuyer && d.consignee.name.trim() && plain(d.consignee.name) !== plain(d.buyer.name)) add({ id: 'other-receiver', level: 'check', hurts: 'seller', title: 'The goods go to somebody other than the buyer',
    why: 'This is often normal, for example a warehouse. It is also how goods ordered in another company’s name are diverted.', act: 'Ask the buyer, on a number you found yourself, to confirm the receiver and the address.', seen: d.consignee.name.trim() })
  if (d.term === 'EXW') add({ id: 'exw-proof', level: 'check', hurts: 'seller', title: 'The buyer collects the goods and you may get no proof of export',
    why: 'Without that proof you may owe VAT on the sale, and you do not know where the goods went.', act: 'Agree on FCA, or make the proof of export a condition in the contract.' })
  for (const who of ['seller', 'buyer'] as const) {
    const p = d[who], victim: Role = who === 'seller' ? 'buyer' : 'seller', mail = domain(p.email)
    if (FREE.test(mail)) add({ id: `free-mail-${who}`, level: 'check', hurts: victim, title: `The ${who} writes from a free mail address`,
      why: 'Many small companies do. It also means that anybody could have opened it in the company’s name.', act: `Find the ${who}’s own website or register entry and confirm the address by phone.`, seen: p.email.trim() })
    if (d.role !== who && p.name.trim() && (!p.address.trim() || !p.taxId.trim())) add({ id: `unknown-${who}`, level: 'check', hurts: victim, title: `The ${who} cannot be looked up yet`,
      why: `The ${!p.address.trim() ? 'address' : 'registration or tax number'} is empty. A real company can be found in a register with it.`, act: 'Ask for it, then compare name, address and number with the official register, not with a copy they send.' })
  }
  const home = countryCode(d.seller.country), iban = readIban(d.bankAccount), swift = /^[A-Z]{4}([A-Z]{2})[A-Z0-9]{2}(?:[A-Z0-9]{3})?$/.exec(bare(d.bankSwift))
  if (iban && !iban.valid) add({ id: 'iban-wrong', level: 'high', hurts: 'buyer', title: 'The IBAN cannot be right', why: 'Its check digits do not fit, so it is mistyped or invented.', act: CALL, seen: d.bankAccount.trim(), against: ibanProof(iban.rest), fact: true })
  const bank = iban?.country ?? swift?.[1] ?? ''
  if (home && bank && bank !== home && countryName(bank) !== bank) add({ id: 'bank-abroad', level: 'high', hurts: 'buyer', title: `The seller is in ${countryName(home)}, but the bank account is in ${countryName(bank)}`,
    why: 'There can be a good reason. An account in a third country is also typical when an invoice was changed on the way.', act: CALL, seen: iban ? d.bankAccount.trim() : d.bankSwift.trim(), against: ['The shipment says', `seller in ${countryName(home)}`], fact: true })
  if (iban && swift && swift[1] !== iban.country) add({ id: 'bank-mixed', level: 'high', hurts: 'buyer', title: 'The IBAN and the SWIFT code belong to different countries', why: 'Together they do not describe one account.', act: CALL, seen: `${d.bankAccount.trim()}, ${d.bankSwift.trim()}`, against: ['The codes say', `account in ${countryName(iban.country)}, bank in ${countryName(swift[1])}`], fact: true })
  if (containerFits(d.container) === false) add({ id: 'container-wrong', level: 'check', hurts: 'buyer', title: 'The container number cannot be right',
    why: 'Its last digit does not fit the others, so it is mistyped or the transport document is invented.', act: 'Track the container on the carrier’s own website before you pay against the documents.', seen: d.container.trim(), against: BOX_PROOF, fact: true })
  const wrong = compare(d).filter(r => r.result === 'differs'), odd = wrong.map(r => r.label)
  if (odd.length) add({ id: 'draft-differs', level: odd.includes('Consignee') || odd.includes('Total amount') ? 'high' : 'check', hurts: 'both', title: 'The draft you checked differs from the shipment',
    why: 'Usually it is a slip. A changed receiver or amount can also mean that goods or money are to go elsewhere.', act: 'Open “Check a received draft”, then ask whoever issued it to explain and correct it.', seen: wrong.map(r => `${r.label}: ${r.theirs}`).join('; '), against: ['The shipment says', wrong.map(r => `${r.label}: ${r.ours}`).join('; ')], fact: true })
  return out.sort(byRisk(d))
}

/** The pasted text as it is checked and shown. */
export const readable = (pasted: string) => pasted.slice(0, MAX_PASTE).normalize('NFKC')
/** The text in pieces, with those that a signal was found in marked with the number of the signal. */
export function marked(text: string, list: Signal[]): { text: string; signal: number }[] {
  const hits = list.flatMap((s, i) => {
    if (!s.seen) return []
    const m = new RegExp(s.seen.split(/\s+/).map(x => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('\\s+'), 'i').exec(text)
    return m ? [{ from: m.index, to: m.index + m[0].length, i }] : []
  }).sort((a, b) => a.from - b.from || b.to - a.to)
  const out: { text: string; signal: number }[] = []
  let at = 0
  for (const h of hits) {
    if (h.from < at) continue   // inside a piece that is marked already
    if (h.from > at) out.push({ text: text.slice(at, h.from), signal: -1 })
    out.push({ text: text.slice(h.from, h.to), signal: h.i })
    at = h.to
  }
  if (at < text.length) out.push({ text: text.slice(at), signal: -1 })
  return out
}
/** How much the signals weigh together. One suspicious phrase is not strong by itself; a contradiction in facts is. */
export function weight(list: Signal[]): 'none' | 'some' | 'strong' {
  const high = list.filter(s => s.level === 'high')
  return high.some(s => s.fact) || high.length > 1 ? 'strong' : list.length ? 'some' : 'none'
}

/** What a pasted message or document shows, alone and compared with the shipment. */
export function textSignals(d: Deal, pasted: string): Signal[] {
  const text = readable(pasted), out: Signal[] = [], add = (s: Signal) => { out.push(s) }
  if (!text.trim()) return []
  const flat = text.replace(/\s+/g, ' ')
  for (const { find, ...s } of WORDS) { const m = find.exec(flat); if (m) add({ ...s, seen: m[0].trim() }) }

  const known = readIban(d.bankAccount)?.iban ?? bare(d.bankAccount), home = countryCode(d.seller.country)
  for (const a of accounts(text)) {
    if (!a.valid) add({ id: `text-iban-wrong-${a.key}`, level: 'high', hurts: 'buyer', title: 'The message has an IBAN that cannot be right', why: 'Its check digits do not fit, so it is mistyped or invented.', act: CALL, seen: a.shown, against: ibanProof(a.rest), fact: true })
    const match = known ? sameAccount(a.key, known) : 'unclear'
    if (known && match === 'unclear') add({ id: `text-account-form-${a.key}`, level: 'check', hurts: 'both', title: 'The account in the message is written in another form',
      why: 'One is an IBAN and the other a national account number, so we cannot tell whether they are the same account.', act: 'Ask your bank or the other side, on a known number, for the full IBAN and compare it.', seen: a.shown, against: ['The shipment says', d.bankAccount.trim()] })
    else if (match === 'other') add({ id: `text-account-${a.key}`, level: 'high', hurts: 'both', title: 'The account in the message is not the one in the shipment',
      why: 'This is what a changed invoice looks like. If the money goes there, the buyer loses it and the seller is not paid.', act: `Do not pay to it yet. ${CALL}`, seen: a.shown, against: ['The shipment says', d.bankAccount.trim()], fact: true })
    else if (!known && home && a.country && a.country !== home) add({ id: `text-abroad-${a.key}`, level: 'high', hurts: 'buyer', title: `The seller is in ${countryName(home)}, but the account is in ${countryName(a.country)}`,
      why: 'There can be a good reason. An account in a third country is also typical when an invoice was changed on the way.', act: CALL, seen: a.shown, against: ['The shipment says', `seller in ${countryName(home)}`], fact: true })
  }

  const mine = [d.seller, d.buyer].map(p => domain(p.email)).filter(Boolean)
  const seen = new Set([...text.matchAll(/[^\s<>@"'(),;:]{1,64}@([^\s<>@"'(),;:]{3,120})/g)].map(m => domain(`x@${m[1]}`)).filter(x => x.includes('.')))
  for (const x of seen) {
    if (mine.includes(x)) continue
    const like = mine.find(m => looksLike(x, m))
    if (like) add({ id: `mail-like-${x}`, level: 'high', hurts: 'both', title: 'An address in the message only looks like your partner’s', why: 'One changed letter or ending is easy to miss, and the answer goes to a stranger.', act: `Do not answer it. ${CALL}`, seen: x, against: ['The shipment says', like], fact: true })
    else if (/[^\u0000-\u007f]|(?:^|\.)xn--/.test(x)) add({ id: `mail-letters-${x}`, level: 'high', hurts: 'both', title: 'An address in the message has letters from another alphabet', why: 'Some of them look exactly like Latin letters, so a false address reads like the real one.', act: CALL, seen: x, against: ['The letters are', [...x].filter(c => c > '\u007f').join(' ') || 'written in code (xn--)'], fact: true })
  }
  for (const m of new Set([...text.matchAll(/\b[A-Z]{3}[UJZ][ -]?\d{6}[ -]?\d\b/gi)].map(x => x[0]))) if (containerFits(m) === false) add({ id: `text-container-${m}`, level: 'check', hurts: 'buyer', title: 'The message has a container number that cannot be right',
    why: 'Its last digit does not fit the others, so it is mistyped or the document is invented.', act: 'Track the container on the carrier’s own website before you pay against the documents.', seen: m, against: BOX_PROOF, fact: true })

  const total = totals(d).total, places = CURRENCIES[d.currency]
  if (total !== null) {
    const over = amounts(text).filter(a => a.currency === d.currency).map(a => ({ a, v: scaled(a.value, places) })).filter(x => x.v !== null && x.v > total)
    if (over.length) add({ id: 'more-than-total', level: 'check', hurts: 'buyer', title: 'The message names more money than the shipment costs', why: 'An amount above the agreed total needs a reason that you know of.', act: 'Compare it with the contract line by line before you pay.', seen: over[0].a.shown, against: ['The shipment says', `${money(total, d)} ${d.currency} in all`], fact: true })
  }
  return out.sort(byRisk(d))
}

// ── Common schemes ───────────────────────────────────────────────────────────

export const SCHEMES: { hurts: Role | 'both'; name: string; how: string; guard: string }[] = [
  { hurts: 'both', name: 'Changed invoice', how: 'Somebody reads the mail of one side and sends the invoice again with another account, often with the same signature and logo.', guard: 'Agree in the contract that new bank details count only after a call to a known number.' },
  { hurts: 'buyer', name: 'The seller that does not exist', how: 'A good website, low prices and copied certificates. After the advance nobody answers.', guard: 'Check the register, call the number listed there, order a sample, and have an inspection company visit.' },
  { hurts: 'buyer', name: 'Other goods in the box', how: 'The documents and the first sample are fine. The container holds less, cheaper or useless goods.', guard: 'Agree on an independent inspection at loading and pay the rest against its report.' },
  { hurts: 'buyer', name: 'Invented transport document', how: 'A bill of lading for a ship or container that did not carry your goods is sent to get the rest of the money.', guard: 'Look up the bill and the container on the carrier’s own website, or ask its office, before you pay.' },
  { hurts: 'buyer', name: 'Copied certificates', how: 'A test report or CE paper belongs to another product, or its number was changed.', guard: 'Ask the laboratory or authority that issued it whether number, product and maker match.' },
  { hurts: 'seller', name: 'Order in a known name', how: 'The order looks like one from a large company, on credit. The mail address is slightly different, and the goods go to a rented warehouse.', guard: 'Call the company’s main number, and confirm the order and the delivery address.' },
  { hurts: 'seller', name: 'Too much paid', how: 'The buyer pays more than agreed and asks for the difference. Later the first payment is recalled.', guard: 'Wait until your bank says that the money is final, and refund only to the same account.' },
  { hurts: 'seller', name: 'False payment slip', how: 'A copy of a transfer is sent so that the goods leave. The money never comes, or the order was cancelled.', guard: 'Ship when the money is in your account. A SWIFT copy is not money.' },
  { hurts: 'seller', name: 'Refused at the port', how: 'The buyer finds faults or does not answer while storage costs grow, then offers a lower price.', guard: 'Take an advance that covers carriage both ways, and use a bill of lading to order.' },
  { hurts: 'seller', name: 'Letter of credit with a trap', how: 'It asks for a paper that only the buyer can sign, so the bank never has to pay.', guard: 'Have your bank read it before production, and refuse such terms.' },
  { hurts: 'seller', name: 'Fees for a big order', how: 'A supposed large or state order needs a registration, a lawyer or a gift first.', guard: 'Real buyers do not take fees from sellers. Stop there.' },
]
