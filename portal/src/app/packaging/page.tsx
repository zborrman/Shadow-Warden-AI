'use client'
// Packaging & Pallets: from a product's size to a box, a pallet and a container. Nothing the
// seller types leaves the browser (no fetch, no API, no AI). Every result is an estimate for
// planning. Facts and sources: docs/packaging-planner-plan.md. English only, like Trademark & IP.
import { useMemo, useState } from 'react'
import { AlertTriangle, Check as CheckIcon, Download, X } from 'lucide-react'
import { TopBar } from '@/components/layout/TopBar'
import { Panel } from '@/components/ui/settings'
import {
  AIR, AIR_CHECKED, BOARDS, CHECKED, CONTAINERS, HUMIDITY, MARKETS, PALLETS, STORAGE, STYLES,
  airCost, alternateLayer, checks, dielineDxf, looseBox, planAir, planContainer, planPallet, suggest,
  type Dims, type LimitedBy, type PlanInput, type StyleId, type Suggestion,
} from '@/lib/packaging'
import { NumField, Pick, Tick, dims, len, mass, type Units } from './_components/fields'
import { Designer } from './_components/designer'
import { Sets } from './_components/sets'
import { DielineView, FloorView, PalletView, floorLabel } from './_components/drawings'

const LIMIT: Record<LimitedBy, string> = {
  height: 'the height limit', weight: 'the weight limit', strength: 'the strength of the bottom box',
}
const MAX_RATE = 1000, MAX_FEES = 1_000_000, MAX_PIECES = 100_000_000
const within = (v: number | null, min: number, max: number): v is number => v !== null && v >= min && v <= max
const n = (v: number) => v.toLocaleString('en-US')
const plural = (v: number, one: string, many: string) => `${n(v)} ${v === 1 ? one : many}`
const keyOf = (s: Suggestion) => [s.count, s.product].map((d: Dims) => `${d.l}/${d.w}/${d.h}`).join('-')

function save(data: BlobPart, type: string, name: string) {
  const a = document.createElement('a')
  a.href = URL.createObjectURL(new Blob([data], { type }))
  a.download = name
  a.click()
  URL.revokeObjectURL(a.href)
}

function Facts({ rows }: { rows: [string, string][] }) {
  return (
    <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
      {rows.map(([k, v]) => (
        <div key={k} className="flex justify-between gap-3 border-b border-white/[0.06] pb-2">
          <dt className="text-slate-400">{k}</dt>
          <dd className="text-right tabular-nums text-slate-100">{v}</dd>
        </div>
      ))}
    </dl>
  )
}

export default function PackagingPage() {
  const [units, setUnits] = useState<Units>('us')
  const [view, setView] = useState<'plan' | 'design' | 'sets'>('plan')
  const [copied, setCopied] = useState('')
  const [name, setName] = useState('')
  // Product, in mm and kg.
  const [pl, setPl] = useState<number | null>(8 * 25.4)
  const [pw, setPw] = useState<number | null>(6 * 25.4)
  const [ph, setPh] = useState<number | null>(3 * 25.4)
  const [pkg, setPkg] = useState<number | null>(0.5)
  const [perBox, setPerBox] = useState<number | null>(12)
  const [padding, setPadding] = useState<number | null>(3.175)
  const [upright, setUpright] = useState(false)
  const [picked, setPicked] = useState('')
  // Box.
  const [style, setStyle] = useState<StyleId>('0201')
  const [boardId, setBoardId] = useState('us-32c')
  const board = BOARDS.find(b => b.id === boardId)!
  const [caliper, setCaliper] = useState<number | null>(board.caliper)
  const [ect, setEct] = useState<number | null>(board.ect)
  // Pallet.
  const [marketId, setMarketId] = useState('amz-us')
  const market = MARKETS.find(m => m.id === marketId) ?? null
  const [palletId, setPalletId] = useState('us')
  const base = PALLETS.find(p => p.id === palletId)!
  const [deckH, setDeckH] = useState<number | null>(base.h)
  const [tare, setTare] = useState<number | null>(base.tare)
  const [maxLoad, setMaxLoad] = useState<number | null>(base.maxLoad)
  const [maxH, setMaxH] = useState<number | null>(MARKETS[0].palletH)
  const [maxKg, setMaxKg] = useState<number | null>(MARKETS[0].palletKg)
  const [interlocked, setInterlocked] = useState(false)
  const [doubleStack, setDoubleStack] = useState(false)
  // Journey.
  const [containerId, setContainerId] = useState('40hc')
  const [gap, setGap] = useState<number | null>(10)
  const [doorGap, setDoorGap] = useState<number | null>(MARKETS[0].doorGap)
  const [wallGap, setWallGap] = useState<number | null>(MARKETS[0].wallGap)
  const [total, setTotal] = useState<number | null>(5000)
  const [storage, setStorage] = useState('0.6')
  const [humidity, setHumidity] = useState('0.68')
  const [margin, setMargin] = useState<number | null>(2)
  // Air freight.
  const [airId, setAirId] = useState('belly')
  const service = AIR.find(s => s.id === airId)!
  const [divisor, setDivisor] = useState<number | null>(service.divisor)
  const [currency, setCurrency] = useState('USD')
  const [rate, setRate] = useState<number | null>(null)
  const [fees, setFees] = useState<number | null>(0)
  const pickAir = (id: string) => { setAirId(id); setDivisor(AIR.find(s => s.id === id)!.divisor) }
  const divisorRange = service.bill === 'lb' ? [100, 250] : [1000, 10_000]

  const pickBoard = (id: string) => {
    const b = BOARDS.find(x => x.id === id)!
    setBoardId(id); setCaliper(b.caliper); setEct(b.ect)
  }
  const pickPallet = (id: string) => {
    const p = PALLETS.find(x => x.id === id)!
    setPalletId(id); setDeckH(p.h); setTare(p.tare); setMaxLoad(p.maxLoad)
  }
  const pickMarket = (id: string) => {
    setMarketId(id)
    const m = MARKETS.find(x => x.id === id)
    if (!m) return
    setMaxH(m.palletH); setMaxKg(m.palletKg); setDoorGap(m.doorGap); setWallGap(m.wallGap)
    if (!m.pallets.includes(palletId)) pickPallet(m.pallets[0])
  }

  const container = CONTAINERS.find(c => c.id === containerId)!
  const plan = useMemo(() => {
    const ok = within
    if (!ok(pl, 5, 3000) || !ok(pw, 5, 3000) || !ok(ph, 5, 3000) || !ok(pkg, 0.001, 1000) || !ok(perBox, 1, 500)
      || !ok(padding, 0, 200) || !ok(caliper, 0.5, 20) || !ok(ect, 1, 40) || !ok(deckH, 50, 300) || !ok(tare, 1, 100)
      || !ok(maxLoad, 50, 5000) || !ok(maxH, 200, 3000) || !ok(maxKg, 50, 5000) || !ok(gap, 0, 200) || !ok(doorGap, 0, 1000) || !ok(wallGap, 0, 300) || !ok(margin, 1, 10)) return null
    const input: PlanInput = {
      pallet: { ...base, h: deckH, tare, maxLoad }, container, maxH, maxKg, doubleStack, gap, doorGap, wallGap, ect, caliper,
      env: { storage: Number(storage), humidity: Number(humidity), interlocked, margin },
    }
    const goods = { product: { l: pl, w: pw, h: ph }, productKg: pkg, padding, style, caliper, gsm: board.gsm }
    const options = suggest(perBox, goods, market, input, upright, 6)
    // Loose boxes can fly even when none of them works on the sea pallet.
    return { input, options, loose: options.length ? null : looseBox(perBox, goods, market, upright) }
  }, [pl, pw, ph, pkg, perBox, padding, caliper, ect, deckH, tare, maxLoad, maxH, maxKg, gap, doorGap, wallGap, margin, base, container,
    doubleStack, storage, humidity, interlocked, style, board.gsm, market, upright])

  const chosen = plan?.options.find(s => keyOf(s) === picked) ?? plan?.options[0]
  const L = (v: number) => len(v, units)
  const K = (v: number) => mass(v, units)

  const result = useMemo(() => {
    if (!plan || !chosen) return null
    const box = chosen.box
    const pallet = planPallet(box, plan.input)!
    const loads = CONTAINERS.map(c => {
      const input = { ...plan.input, container: c }
      const pp = planPallet(box, input)
      return { c, pp, load: pp?.layers ? planContainer(box, pp, input, c) : null }
    })
    const load = loads.find(x => x.c.id === container.id)!.load!
    return { box, pallet, loads, load, list: checks(box, pallet, market, plan.input, { len: v => len(v, units), kg: v => mass(v, units) }) }
  }, [plan, chosen, container, market, units])

  const alternate = useMemo(() => (result && interlocked && result.pallet.layers > 1 ? alternateLayer(result.pallet.layer, base.l, base.w) : null), [result, interlocked, base])

  const pieces = within(total, 1, MAX_PIECES) && Number.isInteger(total) ? total : null
  const shipment = result && pieces ? (() => {
    const boxes = Math.ceil(pieces / result.box.units)
    const pallets = Math.ceil(boxes / result.pallet.boxes)
    return { boxes, pallets, containers: result.load.pallets ? Math.ceil(pallets / result.load.pallets) : 0 }
  })() : null

  const airBox = result?.box ?? plan?.loose ?? null
  const air = airBox && pieces && plan && within(divisor, divisorRange[0], divisorRange[1])
    ? AIR.map(s => ({ s, a: planAir(airBox, plan.input, pieces, s.id === airId ? { ...s, divisor } : s) })) : null
  const flight = air?.find(x => x.s.id === airId)!.a ?? null
  const money = (v: number) => `${currency} ${v.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`
  const freight = flight && within(rate, 0, MAX_RATE) && within(fees, 0, MAX_FEES) ? airCost(flight.chargeableKg, rate, fees) : null
  const byVolume = flight !== null && flight.volumeKg > flight.realKg
  const volume = (m3: number) => (units === 'us' ? `${n(+(m3 * 35.3147).toFixed(1))} cu ft` : `${n(+m3.toFixed(2))} m³`)
  const airRows: [string, string][] = flight ? [
    [service.packages === 'pallets' ? 'Pallets' : 'Boxes', n(flight.packages)],
    ...(service.packages === 'pallets' ? [
      ['Boxes on a full pallet', n(flight.perPallet)],
      ['Height of a full pallet', L(flight.palletHeight)],
      ...(flight.lastHeight ? [['Height of the last pallet', L(flight.lastHeight)]] : []),
    ] as [string, string][] : []),
    ['Volume', volume(flight.m3)],
    ['Real weight', K(flight.realKg)],
    ['Volume weight', K(flight.volumeKg)],
    ['You pay for', `${K(flight.chargeableKg)} (${byVolume ? 'volume' : 'real weight'})`],
    ...(freight !== null ? [['Freight and fees', money(freight)], ['Per piece', money(freight / total!)]] as [string, string][] : []),
  ] : []

  const steps = [
    'Keep every box inside the pallet edge. An overhanging wall carries far less.',
    ...(alternate ? ['Interlock the layers: turn every second layer, as drawn.'] : []),
    'Put the heaviest boxes at the bottom, then stretch-wrap the load down to the pallet.',
    ...(market ? ['Put a pallet label on each of the four sides and a box label on every box.'] : []),
    'For shipping abroad, use wooden pallets with the ISPM 15 heat-treatment stamp.',
    'Leave about 6 in (15 cm) free above the load and 8 in (20 cm) before the doors. Fill side gaps with air bags so nothing shifts.',
    'Weigh the packed container before loading: the sea carrier needs the verified gross mass, and road limits can be lower than the container’s own.',
  ]

  const rows = result && chosen ? {
    box: [
      ['Pieces in the box', `${n(result.box.units)} (${chosen.count.l} × ${chosen.count.w} × ${chosen.count.h})`],
      ['Each piece lies', dims(chosen.product, units)],
      ['Inside size', dims(result.box.inside, units)],
      ['Outside size', dims(result.box.outside, units)],
      ['Packed weight', K(result.box.grossKg)],
      ['Empty box', K(result.box.tareKg)],
      ['Flat blank', `${L(result.box.dieline.width)} × ${L(result.box.dieline.height)}`],
      ['Empty space', `${result.box.emptyPct.toFixed(0)}%`],
    ] as [string, string][],
    pallet: [
      ['Boxes', `${n(result.pallet.boxes)} (${result.pallet.layer.length} per layer × ${result.pallet.layers})`],
      ['Pieces', n(result.pallet.boxes * result.box.units)],
      ['Loaded height', L(result.pallet.height)],
      ['Gross weight', K(result.pallet.grossKg)],
      ['Pallet area covered', `${result.pallet.areaPct.toFixed(0)}%`],
      ['Layers stopped by', LIMIT[result.pallet.limitedBy]],
      ['Lab strength of the box', K(result.pallet.strength.bct)],
      ['Load on the bottom box', `${K(result.pallet.loadOnBottom)} of ${K(result.pallet.strength.safe)} usable`],
    ] as [string, string][],
  } : null

  const file = (ext: string) => `${name.trim().replace(/[^0-9A-Za-z]+/g, '-').replace(/^-|-$/g, '').toLowerCase() || 'box'}-plan.${ext}`

  async function downloadPdf() {
    if (!result || !rows) return
    const { planPdf } = await import('@/lib/packagingPdf')
    const c = container
    const layersText = !interlocked ? 'In columns'
      : result.pallet.layers === 1 ? 'One layer, nothing to interlock. Strength is still halved'
      : alternate ? 'Interlocked, strength halved'
      : 'In columns: these boxes cannot interlock. Strength is still halved'
    planPdf({
      title: name.trim() || 'Packing plan',
      made: `Made ${new Date().toISOString().slice(0, 10)}. ${STYLES[style].name}, ${board.name}. ${market?.name ?? 'Own limits'}.`,
      note: 'Planning estimate, not a test result. Your box maker sets the final blank; confirm strength with a compression test and limits with the marketplace and carrier.',
      sections: [
        { title: 'Box', rows: rows.box }, { title: 'Pallet', rows: [['Pallet', base.name], ['Layers', layersText], ...rows.pallet] },
        { title: 'Container', rows: [['Container', c.name], ['Pallets', n(result.load.pallets)], ['Boxes', n(result.load.boxes)], ['Pieces', n(result.load.units)], ['Cargo weight', K(result.load.kg)]] },
        ...(flight ? [{ title: 'By air', rows: [['Service', service.name], ...airRows] as [string, string][] }] : []),
        ...(shipment ? [{ title: 'Shipment', rows: [['Pieces', n(total!)], ['Boxes', n(shipment.boxes)], ['Pallets', n(shipment.pallets)], ['Containers', n(shipment.containers)]] as [string, string][] }] : []),
      ],
      checks: result.list.map(x => ({ mark: x.ok === null ? 'Note' : x.ok ? 'OK' : 'Over', text: x.text })),
      steps,
      dieline: result.box.dieline,
      dielineCaption: `Not to scale. ${L(result.box.dieline.width)} × ${L(result.box.dieline.height)}. Solid lines are cut, dashed lines are creased. The DXF file is full size.`,
      floors: [
        { caption: `One pallet layer, ${plural(result.pallet.layer.length, 'box', 'boxes')}`, l: base.l, w: base.w, rects: result.pallet.layer },
        ...(alternate ? [{ caption: 'Every second layer, turned', l: base.l, w: base.w, rects: alternate }] : []),
        { caption: `${c.name} floor, doors on the right`, l: c.l, w: c.w, rects: result.load.floor },
      ],
    }).save(file('pdf'))
  }

  const planBox = (s: Dims, text: string) => {
    setPl(s.l); setPw(s.w); setPh(s.h); setCopied(text); setView('plan'); window.scrollTo({ top: 0 })
  }

  const airPanel = (
    <Panel title="By air">
      <div className="space-y-4 px-5 py-4">
        {!result && airBox && <p className="text-sm text-slate-200">Box, outside: {dims(airBox.outside, units)}, {K(airBox.grossKg)} packed.</p>}
        {!air && <p className="text-sm text-slate-300">Enter the pieces to ship and the volume divisor to see the air freight.</p>}
        {air && !flight && <p className="text-sm text-amber-200">These boxes do not fit on a pallet for this service. Pick another service, pallet or box.</p>}
        {flight && (
          <>
            <p className="text-sm text-slate-200">
              {byVolume
                ? `The shipment is light for its size, so you pay for its volume: ${K(flight.chargeableKg)} instead of ${K(flight.realKg)}.`
                : `The shipment is heavy for its size, so you pay for its real weight, rounded up: ${K(flight.chargeableKg)}.`}
            </p>
            <Facts rows={airRows} />
            {rate === null && <p className="text-sm text-slate-300">Enter your carrier’s rate to see the cost.</p>}
          </>
        )}
        {air && (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <caption className="sr-only">The same shipment with every air service</caption>
              <thead className="text-left text-xs text-slate-400">
                <tr>{['Service', 'Packages', 'Real weight', 'Volume weight', 'You pay for'].map((h, i) => (
                  <th key={h} scope="col" className={`py-1 pr-3 font-medium ${i ? 'text-right' : ''}`}>{h}</th>))}</tr>
              </thead>
              <tbody className="text-slate-200">
                {air.map(({ s, a }) => (
                  <tr key={s.id} className={`border-t border-white/[0.06] ${s.id === airId ? 'font-semibold' : ''}`}>
                    <th scope="row" className="min-w-[11rem] py-2 pr-3 text-left font-[inherit]">{s.name}</th>
                    {a
                      ? [n(a.packages), K(a.realKg), K(a.volumeKg), K(a.chargeableKg)].map((v, i) => <td key={i} className="whitespace-nowrap py-2 pr-3 text-right tabular-nums">{v}</td>)
                      : <td colSpan={4} className="py-2 pr-3 text-right text-slate-400">Does not fit</td>}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="text-xs text-slate-400">
          An estimate, not a quote. Usual divisors and heights, checked on {AIR_CHECKED}. The carrier measures the packages itself, and minimum charges are not included. Batteries, aerosols, magnets and many liquids are dangerous goods by air: ask the carrier before you book.
        </p>
      </div>
    </Panel>
  )

  return (
    <>
      <TopBar title="Packaging & Pallets" />
      <div className="mx-auto w-full max-w-7xl space-y-5 p-4 sm:p-6">
        <div className="flex flex-wrap gap-1" role="group" aria-label="What to work on">
          {([['plan', 'Shipping plan'], ['design', 'Package designer'], ['sets', 'Nested sets']] as const).map(([v, t]) => (
            <button key={v} type="button" className={view === v ? 'btn-primary' : 'btn-secondary'} aria-pressed={view === v} onClick={() => setView(v)}>{t}</button>
          ))}
        </div>
        <div className="flex flex-wrap items-end justify-between gap-3">
          <p className="max-w-2xl text-sm text-slate-300">
            {view === 'sets' ? 'Put packages inside packages. You size the innermost ones, and every package around them is sized to fit. Each one has its own material and colours. These are first drafts, and what you type stays in this browser.' : view === 'design' ? 'Start from a ready design or one of 30 common package styles, then make the size, colours, words and pictures your own. You get a folded preview and a blank to print or send to the box maker. These are first drafts, and what you type stays in this browser.' : <>Enter your product. You get a box to order, a pallet pattern, a container load and the weight you pay for by air. These are planning estimates, and what you type stays in this browser.</>}
          </p>
          <fieldset className="flex gap-1">
            <legend className="sr-only">Units</legend>
            {([['us', 'in, lb'], ['eu', 'mm, kg']] as const).map(([u, t]) => (
              <button key={u} type="button" className={units === u ? 'btn-primary' : 'btn-secondary'} aria-pressed={units === u} onClick={() => setUnits(u)}>{t}</button>
            ))}
          </fieldset>
        </div>

        {/* Hidden, not removed: switching back keeps what was typed. */}
        <div className={view === 'design' ? '' : 'hidden'}>
          <Designer units={units} save={save} onPack={planBox} />
        </div>
        <div className={view === 'sets' ? '' : 'hidden'}><Sets units={units} save={save} onPack={planBox} /></div>
        {view === 'plan' && copied && <p className="card p-4 text-sm text-slate-200" role="status">{copied}</p>}

        <div className={view === 'plan' ? 'grid items-start gap-5 lg:grid-cols-[22rem_minmax(0,1fr)]' : 'hidden'}>
          <div className="space-y-5">
            <Panel title="Product">
              <div className="space-y-3 px-5 py-4">
                <label className="block text-xs text-slate-400">Name for the files (optional)
                  <input className="input mt-1 w-full" value={name} maxLength={80} onChange={e => setName(e.target.value)} />
                </label>
                <div className="grid grid-cols-3 gap-2">
                  <NumField label="Length" kind="len" units={units} value={pl} onChange={setPl} min={5} max={3000} />
                  <NumField label="Width" kind="len" units={units} value={pw} onChange={setPw} min={5} max={3000} />
                  <NumField label="Height" kind="len" units={units} value={ph} onChange={setPh} min={5} max={3000} />
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <NumField label="Weight" kind="kg" units={units} value={pkg} onChange={setPkg} min={0.001} max={1000} />
                  <NumField label="Pieces per box" kind="int" units={units} value={perBox} onChange={setPerBox} min={1} max={500} />
                </div>
                <NumField label="Padding on every side" kind="len" units={units} value={padding} onChange={setPadding} max={200}
                          help={market?.id === 'amz-us' ? 'Amazon asks for 2 in of cushioning, unless the goods ship in the manufacturer’s case pack.' : undefined} />
                <Tick label="Keep the product upright" checked={upright} onChange={setUpright} />
              </div>
            </Panel>

            <Panel title="Box">
              <div className="space-y-3 px-5 py-4">
                <Pick label="Style" value={style} onChange={v => setStyle(v as StyleId)} help={STYLES[style].note}
                      options={Object.entries(STYLES).map(([k, s]) => [k, s.name])} />
                <Pick label="Board" value={boardId} onChange={pickBoard}
                      options={BOARDS.map(b => [b.id, `${b.region}: ${b.name}`])} />
                <div className="grid grid-cols-2 gap-2">
                  <NumField label="Thickness" kind="len" units={units} value={caliper} onChange={setCaliper} min={0.5} max={20} />
                  <NumField label="Edge crush" kind="ect" units={units} value={ect} onChange={setEct} min={1} max={40} />
                </div>
                <p className="text-xs text-slate-400">Replace both with your supplier’s figures when you have them.</p>
              </div>
            </Panel>

            <Panel title="Pallet">
              <div className="space-y-3 px-5 py-4">
                <Pick label="Limits" value={marketId} onChange={pickMarket} options={[...MARKETS.map(m => [m.id, m.name] as [string, string]), ['own', 'My own limits']]} />
                <Pick label="Pallet" value={palletId} onChange={pickPallet} options={PALLETS.map(p => [p.id, p.name])} />
                <div className="grid grid-cols-2 gap-2">
                  <NumField label="Max height" kind="len" units={units} value={maxH} onChange={setMaxH} min={200} max={3000} />
                  <NumField label="Max weight" kind="kg" units={units} value={maxKg} onChange={setMaxKg} min={50} max={5000} />
                </div>
                <Pick label="Layers" value={interlocked ? 'i' : 'c'} onChange={v => setInterlocked(v === 'i')}
                      help={interlocked ? 'More stable when the joints are staggered, but the walls no longer line up, so strength is halved here.' : 'Strongest: every wall stands on a wall. Wrap it well, because columns can lean.'}
                      options={[['c', 'In columns'], ['i', 'Interlocked (brick)']]} />
                <Tick label="Stack two pallets in the container" checked={doubleStack} onChange={setDoubleStack} />
                <details>
                  <summary className="cursor-pointer text-sm text-slate-300">Pallet details</summary>
                  <div className="mt-3 grid grid-cols-2 gap-2">
                    <NumField label="Pallet height" kind="len" units={units} value={deckH} onChange={setDeckH} min={50} max={300} />
                    <NumField label="Pallet weight" kind="kg" units={units} value={tare} onChange={setTare} min={1} max={100} />
                    <NumField label="Safe load" kind="kg" units={units} value={maxLoad} onChange={setMaxLoad} min={50} max={5000} />
                  </div>
                </details>
              </div>
            </Panel>

            <Panel title="Journey">
              <div className="space-y-3 px-5 py-4">
                <Pick label="Container" value={containerId} onChange={setContainerId} options={CONTAINERS.map(c => [c.id, c.name])} />
                <NumField label="Pieces to ship" kind="int" units={units} value={total} onChange={setTotal} min={1} max={MAX_PIECES} />
                <div className="grid grid-cols-2 gap-2">
                  <Pick label="Time in the stack" value={storage} onChange={setStorage} options={STORAGE.map(([d, k]) => [String(k), `Up to ${d} days`])} />
                  <Pick label="Air humidity" value={humidity} onChange={setHumidity} options={HUMIDITY.map(([h, k]) => [String(k), `${h}%`])} />
                  <NumField label="Safety margin" kind="num" units={units} value={margin} onChange={setMargin} min={1} max={10} />
                  <NumField label="Gap between pallets" kind="len" units={units} value={gap} onChange={setGap} max={200} />
                  <NumField label="Free at the doors" kind="len" units={units} value={doorGap} onChange={setDoorGap} max={1000} />
                  <NumField label="Free at each wall" kind="len" units={units} value={wallGap} onChange={setWallGap} max={300} />
                </div>
                {market?.id === 'amz-us' && <p className="text-xs text-slate-400">Amazon asks for about 8 in at the doors and 3 in at the walls. A tighter load holds more pallets if the container goes elsewhere.</p>}
                <p className="text-xs text-slate-400">A container at sea is often damp: 80% is a careful choice.</p>
              </div>
            </Panel>

            <Panel title="Air freight">
              <div className="space-y-3 px-5 py-4">
                <Pick label="Service" value={airId} onChange={pickAir} options={AIR.map(s => [s.id, s.name])}
                      help={service.maxH ? `Pallets up to ${L(service.maxH)} high, or lower if your pallet limit is lower.` : 'Boxes travel without a pallet.'} />
                <NumField label={`Volume divisor, ${service.bill === 'lb' ? 'cubic inches per lb' : 'cm³ per kg'}`} kind="int" units={units} value={divisor} onChange={setDivisor}
                          min={divisorRange[0]} max={divisorRange[1]} help="The usual value for this service. Your quote may name another one." />
                <div className="grid grid-cols-2 gap-2">
                  <Pick label="Currency" value={currency} onChange={setCurrency} options={['USD', 'EUR', 'GBP'].map(c => [c, c])} />
                  <NumField label="Rate" kind="rate" units={units} value={rate} onChange={setRate} max={MAX_RATE} optional />
                </div>
                <NumField label="Fixed fees per shipment" kind="money" units={units} value={fees} onChange={setFees} max={MAX_FEES}
                          help="Handling, customs clearance and the truck to the warehouse." />
                <p className="text-xs text-slate-400">Take the rate from your carrier’s quote, with fuel and security surcharges included.</p>
              </div>
            </Panel>
          </div>

          <div className="min-w-0 space-y-5">
            {!plan && <div className="card p-6 text-sm text-slate-300" role="status">Fix the fields marked in red to see the plan.</div>}
            {plan && !result && (
              <div className="card p-6 text-sm text-slate-300" role="status">
                No box with {plural(perBox ?? 0, 'piece', 'pieces')} fits this pallet within the limits. Try another number of pieces per box, a different board, or higher limits. A very small product needs several pieces per box or thinner board.{airBox && ' Loose boxes can still go by air.'}
              </div>
            )}
            {!result && airBox && airPanel}
            {result && rows && chosen && plan && (
              <>
                <section className="card p-5" aria-label="Result" role="status">
                  <dl className="grid gap-4 sm:grid-cols-3">
                    {[
                      ['Box, outside', dims(result.box.outside, units), `${plural(result.box.units, 'piece', 'pieces')}, ${K(result.box.grossKg)}`],
                      ['On a pallet', plural(result.pallet.boxes, 'box', 'boxes'), `${n(result.pallet.boxes * result.box.units)} pieces, ${K(result.pallet.grossKg)}`],
                      [`In a ${container.name}`, plural(result.load.pallets, 'pallet', 'pallets'), `${n(result.load.units)} pieces, ${K(result.load.kg)}`],
                    ].map(([k, v, s]) => (
                      <div key={k}>
                        <dt className="text-xs text-slate-400">{k}</dt>
                        <dd className="mt-1 text-xl font-semibold tabular-nums text-slate-100">{v}</dd>
                        <dd className="text-sm tabular-nums text-slate-300">{s}</dd>
                      </div>
                    ))}
                  </dl>
                  {shipment && shipment.containers > 0 && (
                    <p className="mt-4 border-t border-white/[0.06] pt-4 text-sm text-slate-200">
                      {n(total!)} pieces need {plural(shipment.boxes, 'box', 'boxes')}, {plural(shipment.pallets, 'pallet', 'pallets')} and {plural(shipment.containers, 'container', 'containers')}.
                    </p>
                  )}
                  <div className="mt-4 flex flex-wrap gap-2">
                    <button type="button" className="btn-primary" onClick={downloadPdf}><Download width={16} height={16} aria-hidden /> Plan (PDF)</button>
                    <button type="button" className="btn-secondary" onClick={() => save(dielineDxf(result.box.dieline), 'application/dxf', file('dxf'))}>
                      <Download width={16} height={16} aria-hidden /> Blank for the box maker (DXF)
                    </button>
                  </div>
                </section>

                <Panel title="Checks">
                  <div className="space-y-2 px-5 py-4">
                    <ul className="space-y-2 text-sm">
                      {result.list.map(c => {
                        const Icon = c.ok === null ? AlertTriangle : c.ok ? CheckIcon : X
                        const tone = c.ok === null ? 'text-amber-400' : c.ok ? 'text-emerald-400' : 'text-red-400'
                        return (
                          <li key={c.text} className="flex gap-2 text-slate-200">
                            <Icon className={`mt-0.5 shrink-0 ${tone}`} width={16} height={16} aria-hidden />
                            <span><span className="sr-only">{c.ok === null ? 'Note: ' : c.ok ? 'Within the limit: ' : 'Over the limit: '}</span>{c.text}</span>
                          </li>
                        )
                      })}
                      {!result.list.length && <li className="text-slate-300">Nothing to flag with your own limits.</li>}
                    </ul>
                    {market && (
                      <p className="text-xs text-slate-400">
                        Compared with <a className="text-brand-400 hover:underline" href={market.url} target="_blank" rel="noopener noreferrer">Amazon’s help page</a>, checked on {CHECKED}. Amazon can change its limits and decides at the dock.
                      </p>
                    )}
                  </div>
                </Panel>

                <Panel title="How the pieces lie in the box">
                  <div className="space-y-2 px-5 py-4">
                    <fieldset className="grid gap-2 sm:grid-cols-2 xl:grid-cols-3">
                      <legend className="sr-only">Arrangement</legend>
                      {plan.options.map(s => {
                        const on = s === chosen
                        return (
                          <label key={keyOf(s)} className={`cursor-pointer rounded-lg border p-3 text-sm ${on ? 'border-brand-400' : 'border-white/[0.06]'}`}>
                            <span className="flex items-center gap-2 font-medium text-slate-100">
                              <input type="radio" name="arrangement" checked={on} onChange={() => setPicked(keyOf(s))} />
                              {s.count.l} × {s.count.w} × {s.count.h}
                            </span>
                            <span className="mt-1 block text-slate-300">{dims(s.box.outside, units)}</span>
                            <span className="block tabular-nums text-slate-400">{n(s.perContainer)} pieces per container</span>
                            {!s.ok && <span className="block text-red-400">Box is over the limit</span>}
                            {!s.steady && <span className="block text-amber-400">Tall or long: tips over easily</span>}
                          </label>
                        )
                      })}
                    </fieldset>
                    <p className="text-xs text-slate-400">Pieces along the length, width and height. Steady boxes come first, then those that put the most pieces in a container.</p>
                  </div>
                </Panel>

                <Panel title="Box and flat blank">
                  <div className="space-y-4 px-5 py-4">
                    <DielineView d={result.box.dieline} label={L} />
                    <Facts rows={rows.box} />
                    <p className="text-xs text-slate-400">
                      A first draft: your box maker sets the final creases and glue flap. EU Regulation 2025/40, Article 24, sets a 50% ceiling on empty space in transport and e-commerce boxes, and filling material counts as empty. How to measure it is not final yet.
                    </p>
                  </div>
                </Panel>

                <Panel title="Pallet">
                  <div className="space-y-4 px-5 py-4">
                    <div className="grid items-center gap-5 md:grid-cols-2">
                      <PalletView layer={result.pallet.layer} layers={result.pallet.layers} box={result.box.outside} pallet={plan.input.pallet} alternate={alternate}
                                  label={`Loaded pallet: ${result.pallet.layers} layers of ${result.pallet.layer.length} boxes`} />
                      <figure className="space-y-2">
                        <FloorView rects={result.pallet.layer} l={base.l} w={base.w} kind="pallet" label={`One layer from above: ${result.pallet.layer.length} boxes`} />
                        <figcaption className="text-center text-xs text-slate-400">One layer from above{alternate && '. Turn every second layer, as drawn'}{result.pallet.layer.length > 400 && '. Too many boxes to draw one by one'}</figcaption>
                      </figure>
                    </div>
                    {interlocked && !alternate && result.pallet.layers > 1 && (
                      <p className="text-sm text-amber-200">These boxes do not interlock: the layer looks the same whichever way you turn it, so they still stand in columns. Pick another arrangement, or choose “In columns” to get the full strength.</p>
                    )}
                    <Facts rows={rows.pallet} />
                    <p className="text-xs text-slate-400">
                      Strength comes from the McKee formula, reduced for storage time, humidity, layer pattern and your margin. It does not replace a compression test (ASTM D642 or ISO 12048).
                    </p>
                  </div>
                </Panel>

                <Panel title="Container">
                  <div className="space-y-4 px-5 py-4">
                    <figure className="space-y-2">
                      <FloorView rects={result.load.floor} l={container.l} w={container.w} kind="container" label={floorLabel(container, result.load.floor.length)} />
                      <figcaption className="text-center text-xs text-slate-400">
                        {container.name} from above, doors on the right{result.load.tiers === 2 && ', two pallets high'}
                      </figcaption>
                    </figure>
                    {result.load.limitedBy === 'weight' && (
                      <p className="text-sm text-amber-200">The container reaches its weight limit before it is full: only {result.load.pallets} of the {result.load.floor.length * result.load.tiers} pallet places can be used.</p>
                    )}
                    <div className="overflow-x-auto">
                      <table className="w-full text-sm">
                        <caption className="sr-only">The same boxes in every container size</caption>
                        <thead className="text-left text-xs text-slate-400">
                          <tr>{['Container', 'Pallets', 'Boxes', 'Pieces', 'Cargo weight', 'Volume used'].map((h, i) => (
                            <th key={h} scope="col" className={`py-1 pr-3 font-medium ${i ? 'text-right' : ''}`}>{h}</th>))}</tr>
                        </thead>
                        <tbody className="text-slate-200">
                          {result.loads.map(({ c, load }) => (
                            <tr key={c.id} className={`border-t border-white/[0.06] ${c.id === container.id ? 'font-semibold' : ''}`}>
                              <th scope="row" className="whitespace-nowrap py-2 pr-3 text-left font-[inherit]">{c.name}</th>
                              {load
                                ? [n(load.pallets), n(load.boxes), n(load.units), K(load.kg), `${load.volumePct.toFixed(0)}%`].map((v, i) => <td key={i} className="whitespace-nowrap py-2 pr-3 text-right tabular-nums">{v}</td>)
                                : <td colSpan={5} className="py-2 pr-3 text-right text-slate-400">Does not fit</td>}
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <p className="text-xs text-slate-400">
                      Sizes and payload are Hapag-Lloyd’s examples, checked on {CHECKED}. Other carriers differ slightly, so confirm with yours.
                    </p>
                  </div>
                </Panel>

                {airPanel}

                <Panel title="Before it ships">
                  <ul className="list-disc space-y-2 py-4 pl-10 pr-5 text-sm text-slate-200">
                    {steps.map(s => <li key={s}>{s}</li>)}
                  </ul>
                </Panel>
              </>
            )}
          </div>
        </div>
      </div>
    </>
  )
}
