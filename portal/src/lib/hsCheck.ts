// Check of the goods description against the HS code, before money is paid. Fixed rules, pure and offline.
// It finds numbers that do not exist and codes that do not go with the words. It never confirms a code:
// that is for the customs broker, or a binding ruling. The numbers of the headings are those of HS 2022
// (UN Statistics Division list, read on 2026-12-26); names and word lists are our own.
import { DOCS, build, hsDigits, problems, type Deal, type Line } from './cargoDocs'

const flatten = (s: string) => s.trim().replace(/\s+/g, ' ')
export const HS_EDITION = 'HS 2022', HS_CHECKED = '2026-12-26'

/** Headings that exist in each chapter. 77 is empty; 98 and 99 are for national use. */
const HEADINGS = '01:1-6 02:1-10 03:1-9 04:1-10 05:1-2,4-8,10-11 06:1-4 07:1-14 08:1-14 09:1-10 10:1-8 11:1-9 12:1-14 13:1-2 14:1,4 15:1-18,20-22 16:1-5 17:1-4 18:1-6 19:1-5 20:1-9 21:1-6 22:1-9 23:1-9 24:1-4 25:1-26,28-30 26:1-21 27:1-16 28:1-37,39-47,49-50,52-53 29:1-42 30:1-6 31:1-5 32:1-15 33:1-7 34:1-7 35:1-7 36:1-6 37:1-7 38:1-27 39:1-26 40:1-17 41:1-7,12-15 42:1-3,5-6 43:1-4 44:1-21 45:1-4 46:1-2 47:1-7 48:1-14,16-23 49:1-11 50:1-7 51:1-13 52:1-12 53:1-3,5-11 54:1-8 55:1-16 56:1-9 57:1-5 58:1-11 59:1-11 60:1-6 61:1-17 62:1-17 63:1-10 64:1-6 65:1-2,4-7 66:1-3 67:1-4 68:1-15 69:1-7,9-14 70:1-11,13-20 71:1-18 72:1-29 73:1-26 74:1-13,15,18-19 75:1-8 76:1-16 78:1-2,4,6 79:1-5,7 80:1-3,7 81:1-6,8-13 82:1-15 83:1-11 84:1-68,70-87 85:1-19,21-49 86:1-9 87:1-16 88:1-2,4-7 89:1-8 90:1-8,10-33 91:1-14 92:1-2,5-9 93:1-7 94:1-6 95:3-8 96:1-20 97:1-6'
const REAL = new Map(HEADINGS.split(' ').map(x => {
  const [ch, list] = x.split(':')
  return [ch, new Set(list.split(',').flatMap(r => { const [a, b = a] = r.split('-').map(Number); return Array.from({ length: b - a + 1 }, (_, i) => a + i) }))] as const
}))
const NAMES = ('Live animals|Meat|Fish and seafood|Dairy, eggs, honey|Other animal products|Live plants and flowers|Vegetables|Fruit and nuts|Coffee, tea, spices|Cereals|Flour, malt, starch|Seeds and medicinal plants|Gums and plant extracts|Plaiting materials of plants|Fats and oils|Meat and fish preparations|Sugar and sweets|Cocoa and chocolate|Bakery, pasta, cereal foods|Prepared vegetables and fruit|Other food preparations|Drinks and vinegar|Animal feed|Tobacco and nicotine products|' +
  'Salt, stone, cement|Ores|Fuels and mineral oils|Inorganic chemicals|Organic chemicals|Medicines|Fertilisers|Paints, dyes, inks|Perfume and cosmetics|Soap, detergents, candles|Glues and proteins|Explosives and matches|Photo and film goods|Other chemical products|Plastics and plastic goods|Rubber and rubber goods|Raw hides and leather|Leather goods and bags|Fur|Wood and wooden goods|Cork|Basketware|Pulp|Paper and paper goods|Books and printed matter|' +
  'Silk|Wool|Cotton|Other plant fibres|Man-made filaments|Man-made staple fibres|Felt, nonwovens, rope|Carpets|Special fabrics, lace|Coated technical fabrics|Knitted fabrics|Clothing, knitted|Clothing, not knitted|Other textile articles|Footwear|Hats|Umbrellas|Feathers, artificial flowers|Stone, plaster, cement goods|Ceramics|Glass and glassware|Jewellery and precious metals|Iron and steel|Goods of iron or steel|Copper|Nickel|Aluminium||Lead|Zinc|Tin|Other base metals|Tools and cutlery|Other metal goods|' +
  'Machinery|Electrical and electronic goods|Railway|Vehicles and parts|Aircraft and drones|Ships and boats|Optical, medical, measuring|Clocks and watches|Musical instruments|Weapons|Furniture, bedding, lamps|Toys, games, sports goods|Other manufactured goods|Art and antiques').split('|')
export const chapterName = (ch: string) => NAMES[Number(ch) - 1] ?? ''

/** Everyday goods, by the words their name ends in, and the headings where a broker usually starts. */
export const GOODS: [string, string][] = ([
  ['bottle|drinking bottle|water bottle', '3923 3924 7010 7013 7323 7615 9617'], ['hot water bottle', '4014 3924 3926'], ['vacuum flask|thermos|thermos flask', '9617 7323'],
  ['mug|cup|plate|bowl', '3924 4419 4823 6911 6912 7013 7323 7418 7615 9617'], ['wine glass|drinking glass|glass tumbler', '7013'], ['frying pan|saucepan|cooking pot', '7323 7418 7615'],
  ['t-shirt|tee shirt|tshirt', '6109'], ['shirt|blouse', '6105 6106 6109 6205 6206 6211'], ['trouser|pants|shorts|dress|skirt|suit', '6103 6104 6107 6108 6112 6203 6204 6207 6208 6210 6211 6114'], ['jeans', '6203 6204'],
  ['jacket|coat|parka', '4203 4303 6101 6102 6103 6104 6110 6112 6113 6201 6202 6203 6204 6210 6211'], ['sweater|pullover|hoodie|sweatshirt|cardigan|jumper', '6110'], ['sock|tights|stocking', '6115'],
  ['glove|mitten', '3926 4015 4203 6116 6216 9506'], ['hat|baseball cap|beanie', '6504 6505 6506'], ['scarf|scarves|shawl', '6117 6214'], ['pyjama|pajama|underwear|bra|panties', '6107 6108 6109 6207 6208 6212'],
  ['shoe|boot|sneaker|sandal|slipper|trainer', '6401 6402 6403 6404 6405'], ['bed linen|bed sheet|tablecloth|tea towel|towel', '6302 6307'], ['paper towel|toilet paper|paper napkin|paper tissue', '4818'], ['blanket', '6301 9404'], ['curtain', '6303 3924 3925'],
  ['pillow|mattress|duvet|quilt|sleeping bag', '9404'], ['carpet|rug', '5701 5702 5703 5704 5705'], ['backpack|handbag|suitcase|wallet|purse|laptop bag|travel bag|shoulder bag|school bag|sports bag', '4202'],
  ['umbrella', '6601'], ['wristwatch|wrist watch', '9101 9102'], ['smartwatch|smart watch', '8517 9102'], ['wall clock|alarm clock', '9103 9105'],
  ['smartphone|mobile phone|cell phone|telephone', '8517'], ['laptop|tablet computer|notebook computer|desktop computer|computer mouse|computer keyboard', '8471'], ['computer monitor|television|tv set', '8528'],
  ['headphone|earphone|earbud|headset|loudspeaker|speaker|microphone', '8517 8518'], ['digital camera|security camera|video camera', '8525'], ['power bank|powerbank', '8507'], ['battery|batteries', '8506 8507'],
  ['phone charger|usb charger|battery charger|charger|power adapter|power supply', '8504'], ['usb cable|power cable|electric cable|charging cable', '8544'], ['steel cable|wire rope', '7312'],
  ['light bulb|led bulb', '8539'], ['lamp|torch|flashlight|chandelier', '8513 8539 9405'], ['solar panel', '8501 8541'], ['electric motor', '8501'], ['water pump|pump', '8413 8414'], ['compressor|electric fan|ceiling fan|desk fan', '8414'],
  ['air conditioner', '8415'], ['refrigerator|fridge|freezer', '8418'], ['washing machine', '8450'], ['dishwasher', '8422'], ['vacuum cleaner', '8508'], ['sewing machine', '8452'],
  ['hair dryer|hairdryer|toaster|microwave oven|rice cooker|electric kettle|electric iron', '8516'], ['coffee machine|coffee maker', '8419 8516'], ['blender|food mixer|food processor', '8509 8210'], ['valve|water tap|faucet', '8481'], ['ball bearing|roller bearing', '8482'],
  ['pliers|tweezers', '8203'], ['spanner|wrench', '8204'], ['hammer|screwdriver', '8205'], ['knife|knives', '8208 8211 8215'], ['scissors', '8213'], ['cutlery|fork|spoon', '3924 4419 8215'], ['padlock|door lock', '8301'], ['hinge', '8302'],
  ['steel screw|steel bolt|steel nut', '7318'], ['office chair|chair|sofa|armchair|stool|car seat', '9401 9402'], ['wheelchair', '8713'], ['table|desk|wardrobe|bookshelf|bookcase', '9402 9403'], ['pool table|billiard table', '9504'],
  ['toy|doll|puzzle|teddy bear', '9503'], ['game console|playing cards|board game', '9504'], ['football|basketball|tennis racket|dumbbell|yoga mat', '9506 4016 3918 3926'], ['bicycle', '8711 8712'], ['e-bike|electric bicycle|motorcycle|moped', '8711'],
  ['car tyre|car tire|truck tyre|truck tire', '4011 4012'], ['brake pad|brake disc|car bumper', '6813 8708'], ['drone', '8525 8806 9503'], ['sunglasses', '9004'], ['toothbrush|toothbrushes', '8509 9603'], ['hairbrush|broom|paintbrush', '9603'],
  ['ballpoint pen|fountain pen|felt pen|marker pen', '9608'], ['pencil', '9608 9609'], ['lighter', '9613'], ['necklace|bracelet|earring', '7113 7114 7116 7117'], ['candle', '3406 8543 9405'],
  ['perfume|eau de toilette', '3303'], ['shampoo', '3305'], ['toothpaste', '3306'], ['lipstick|face cream|hand cream|mascara|face paint', '3304'], ['deodorant', '3307'], ['soap', '3401'], ['detergent|washing powder', '3402'],
  ['wall paint|acrylic paint|oil paint', '3208 3209 3210 3213'], ['glue|adhesive', '3501 3505 3506'], ['food supplement|dietary supplement', '2106 2936 3004 2202'], ['face mask', '3304 3307 4818 6307 9020'], ['thermometer', '9025'], ['syringe', '9018'],
  ['coffee|coffee beans', '0901 2101'], ['green tea|black tea|tea', '0902 0903 1211 2101 2106'], ['honey', '0409'], ['olive oil', '1509 1510'], ['chocolate|chocolate bar', '1704 1806'], ['pasta|spaghetti|noodle', '1902'], ['rice', '1006 1904'],
  ['beer', '2202 2203'], ['wine', '2204 2205 2206'], ['vodka|whisky|whiskey|gin|rum|brandy', '2208'], ['mineral water', '2201 2202'], ['juice', '2009 2202'], ['cheese', '0406'], ['biscuit|cookie', '1905'], ['soy sauce|ketchup|mayonnaise', '2103'], ['cigarette', '2402'],
  ['plywood', '4412'], ['cement', '2523'], ['wooden pallet', '4415'], ['cardboard box|paper bag', '4819'], ['picture frame|photo frame', '3924 4414 8306'], ['vase', '3924 3926 4420 6913 7013 7326 8306'],
] as [string, string][]).flatMap(([words, to]) => words.split('|').map(w => [w, to] as [string, string])).sort((a, b) => b[0].length - a[0].length)

/** The words that name the goods: “Steel water bottle, 500 ml, for sport” gives “steel water bottle”. */
function headOf(name: string): string {
  const cut = name.toLowerCase().replace(/[’‘]/g, "'").split(/[,;:(/]|\s(?:for|with|of|in|from|made|to|by)\s|\s[-–—]\s/)[0]
  const w = cut.split(/\s+/).filter(Boolean)
  while (w.length > 1 && (/\d/.test(w[w.length - 1]) || /^(?:ml|cl|l|cm|mm|m|g|kg|w|v|pcs|set|size)$/.test(w[w.length - 1]))) w.pop()
  return w.join(' ')
}
export function usualHeadings(name: string): string[] {
  const head = headOf(name)
  if (/\b(?:dog|cat|pet|horse|used|spare|parts?)\b/.test(head)) return []
  if (/\b(?:toys?|dolls?|dollhouse)\b/.test(head)) return ['9503']
  const hit = GOODS.find(([w]) => [w, `${w}s`, `${w}es`].some(x => head === x || head.endsWith(` ${x}`)))
  return hit ? hit[1].split(' ') : []
}

const MADE_OF: [RegExp, string, string[]][] = [
  [/\b(?:plastics?|polypropylene|polyethylene|pvc|pet|abs|acrylic|silicone|melamine|nylon|tritan)\b/i, 'plastic', ['39']], [/\b(?:rubber|latex|neoprene)\b/i, 'rubber', ['40']], [/\b(?:wood|wooden|bamboo|oak|pine|beech|mdf)\b/i, 'wood', ['44']],
  [/\b(?:paper|paperboard|cardboard)\b/i, 'paper', ['48']], [/\b(?:ceramic|porcelain|stoneware|earthenware)\b/i, 'ceramic', ['69']], [/\bglass\b/i, 'glass', ['70']],
  [/\b(?:steel|iron|stainless)\b/i, 'iron or steel', ['72', '73']], [/\b(?:copper|brass|bronze)\b/i, 'copper', ['74']], [/\b(?:aluminium|aluminum)\b/i, 'aluminium', ['76']],
]
const OTHER_MATERIAL = /\b(?:cotton|polyester|wool|silk|linen|viscose|elastane|leather|suede|textile|fabric|denim|fleece|canvas|gold|silver|zinc|titanium|metal|alloy|stone|marble|cork|foam|wax|felt|eva)\b/i
const KNIT = /\b(?:knit(?:ted)?|crochet(?:ed)?|jersey)\b/i, NOT_KNIT = /\b(?:not|non)[\s-]*knit/i, WOVEN = /(?<!non[\s-]?)\bwoven\b|\b(?:denim|poplin|chiffon)\b/i

export type Verdict = 'none' | 'broken' | 'unlikely' | 'near' | 'fits' | 'unknown'
export type LineCheck = { line: Line; row: number; code: string; chapter: string; verdict: Verdict; why: string; usual: string[]; ask: string[]; short: boolean }
const shown = (h: string) => `${h.slice(0, 2)}.${h.slice(2)}`
/** A long list says less than the chapters it comes from. */
export const headingsText = (list: string[]) => (list.length > 7 ? `chapters ${[...new Set(list.map(h => h.slice(0, 2)))].join(', ')}` : list.map(shown).join(', '))

/** What the description still has to say before anybody can settle a code. */
function questions(l: Line, chapter: string, usual: string[]): string[] {
  const s = l.name, ch = Number((usual.length && !usual.some(h => h.startsWith(chapter || '-')) ? usual[0].slice(0, 2) : chapter) || 0), out: string[] = []
  const has = (r: RegExp) => r.test(s)
  if (ch >= 1 && ch <= 24) {
    if (!has(/\b(?:fresh|frozen|chilled|dried|roasted|raw|smoked|canned|cooked|ground|whole|powder|instant|milled|bottled|refined|virgin)\b/i)) out.push('How is it processed: fresh, frozen, dried, roasted, ready to eat?')
    if (!has(/\d\s*(?:kg|g|ml|cl|l)\b/i)) out.push('What is the size of one retail pack?')
    return out
  }
  if (ch >= 28 && ch <= 38) {
    if (!has(/\d\s*%|\b(?:based|contains?|containing|composition|cas)\b/i)) out.push('What does it consist of? Name the main ingredients with their percentages.')
    if (!has(/\d\s*(?:kg|g|ml|cl|l)\b/i)) out.push('What is the size of one pack, and is it for retail sale?')
    return out
  }
  const material = has(OTHER_MATERIAL) || MADE_OF.some(([r]) => has(r)), device = [84, 85, 87, 88, 90].includes(ch)
  if (ch === 64) { if (!has(/\bsoles?\b/i) || !has(/\buppers?\b/i)) out.push('What are the upper and the outer sole made of?') }
  else if (!material && !device) out.push('What is it made of? If mixed, give the percentages.')
  if (ch === 61 || ch === 62) {
    if (!has(KNIT) && !has(NOT_KNIT) && !has(WOVEN)) out.push('Is the fabric knitted or woven?')
    if (!usual.includes('6109') && !has(/\b(?:m[ae]n|wom[ae]n|boys?|girls?|ladies|unisex|bab(?:y|ies)|child(?:ren)?|kids?)\b/i)) out.push('Is it for men, women or babies?')
  }
  if (device && !has(/\d\s*(?:w|kw|v|mah|ah|hp|bar|rpm|cc|inch)\b/i)) out.push('What does it do, and what are its power, voltage or main figures?')
  if (!usual.length && !device && !has(/\bfor\b/i)) out.push('What is it used for?')
  if (!l.sku.trim() && !has(/\b(?=\w*\d)(?=\w*[a-z])[\w-]{3,}\b/i)) out.push('What is the model or article number?')
  return out
}

export function checkLine(l: Line, row: number): LineCheck {
  const code = hsDigits(l.hs), chapter = /^\d{2}/.test(code) ? code.slice(0, 2) : '', usual = usualHeadings(l.name), heading = code.slice(0, 4)
  const said = (verdict: Verdict, why: string): LineCheck => ({ line: l, row, code, chapter, verdict, why, usual, ask: questions(l, chapter, usual), short: code.length === 6 })
  const start = usual.length ? ` A broker would usually start with ${headingsText(usual)}.` : ''
  if (!code) return said('none', `There is no code yet.${start}`)
  if (!/^\d{6}(\d{2}){0,3}$/.test(code)) return said('broken', `“${flatten(l.hs)}” is not an HS code: it has 6 digits, and countries add more in pairs.${start}`)
  const real = REAL.get(chapter)
  if (chapter === '98' || chapter === '99') return said('unknown', `Chapter ${chapter} is for national use. It means something else in every country, so ask for the ordinary code as well.`)
  if (!real) return said('broken', `There is no chapter ${chapter} in ${HS_EDITION}.${start}`)
  if (!real.has(Number(heading.slice(2)))) return said('broken', `There is no heading ${shown(heading)} in ${HS_EDITION}. Look for a typing mistake or a code from an older edition.${start}`)
  const is = `Chapter ${chapter} is “${chapterName(chapter)}”`
  if ((chapter === '61' && (NOT_KNIT.test(l.name) || (WOVEN.test(l.name) && !KNIT.test(l.name)))) || (chapter === '62' && KNIT.test(l.name) && !NOT_KNIT.test(l.name) && !WOVEN.test(l.name)))
    return said('unlikely', `${is}, but the description says ${chapter === '61' ? 'that the fabric is not knitted' : 'knitted'}.`)
  if (usual.length && !usual.some(h => h.startsWith(chapter))) return said('unlikely', `${is}. The description reads as “${headOf(l.name)}”.${start}`)
  const owner = MADE_OF.find(([, , c]) => c.includes(chapter)), named = MADE_OF.filter(([r]) => r.test(l.name))
  if (owner && named.length && !named.includes(owner)) return said('unlikely', `${is}, but the description says ${named.map(x => x[1]).join(' and ')}.`)
  if (!usual.length) return said('unknown', `${is}, heading ${shown(heading)} exists. We do not know these goods well enough to compare.`)
  if (!usual.includes(heading)) return said('near', `${is}, which can be right, but heading ${shown(heading)} is not where these goods usually are.${start}`)
  return said('fits', `${is}, and heading ${shown(heading)} is one of the usual ones for these goods. The last digits still need the broker.`)
}

export type Precheck = {
  lines: LineCheck[]
  /** The paper that is paid on: the proforma before an advance, otherwise the invoice. */
  paper: string; wrong: string[]; empty: string[]
}
export function precheck(d: Deal): Precheck {
  const id = d.payment === 'advance' || (d.proformaNo.trim() && !d.invoiceNo.trim()) ? 'proforma' : 'invoice'
  const lines = d.lines.map((l, i) => checkLine(l, i + 1)), wrong = problems(d).filter(p => p.level === 'error' && p.docs.includes(id) && !p.text.includes('an HS code has')).map(p => p.text)  // said per item
  const codes = new Map<string, LineCheck>()
  for (const x of lines) {
    const name = flatten(x.line.name).toLowerCase(), was = codes.get(name)
    if (name && x.code && was && was.code !== x.code) wrong.push(`Items ${was.row} and ${x.row} have the same description but different HS codes.`)
    else if (name && x.code) codes.set(name, x)
  }
  return { lines, paper: DOCS.find(e => e.id === id)!.name, wrong, empty: build(d, id)!.missing }
}

/** A message to the customs broker. Without prices, bank details or people: the draft invoice is attached by hand. */
export function brokerRequest(d: Deal): string {
  const { lines } = precheck(d), from = flatten(d.exportCountry), to = flatten(d.importCountry)
  const items = lines.filter(x => x.line.name.trim() || x.code).map(x => [
    `${x.row}. ${flatten(x.line.name) || '[no description]'}`,
    ...(x.line.sku.trim() ? [`   Article: ${flatten(x.line.sku)}`] : []),
    ...(x.line.origin.trim() ? [`   Origin: ${flatten(x.line.origin)}`] : []),
    `   HS code we have: ${x.code || 'none'}`,
    ...(['broken', 'unlikely', 'near'].includes(x.verdict) ? [`   Our doubt: ${x.why}`] : []),
    ...(x.ask.length ? [`   Still to be described: ${x.ask.join(' ')}`] : []),
  ].join('\n'))
  return [
    `Please check the goods below before we ${d.role === 'buyer' ? 'pay' : 'ask for payment'}${from || to ? ` (export from ${from || '[country]'}, import into ${to || '[country]'})` : ''}.`,
    items.join('\n\n') || '[no goods yet]',
    'For each item, please tell us:\n- the full customs code in the country of import and in the country of export\n- the duty and import tax\n- the licences, certificates and labels that customs will ask for\n- whether the description on the invoice is detailed enough',
    'The draft invoice is attached.',
  ].join('\n\n')
}
