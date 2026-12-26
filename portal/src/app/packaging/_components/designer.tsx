'use client'
// Package designer: a gallery of parametric styles, a folded preview and the flat blank.
// Browser only, like the rest of the screen. Geometry: lib/packStyles.ts.
import { useId, useMemo, useState } from 'react'
import { Download } from 'lucide-react'
import { Panel } from '@/components/ui/settings'
import { dielineDxf } from '@/lib/packaging'
import { MATERIALS, PACK_STYLES, PDF_MAX, fitsPdf, flatOf, outlines, outsideSize, sheet, zoneKey, zones, type Flat, type Group, type PackStyle, type Size } from '@/lib/packStyles'
import { artOk, placeArt, type Art } from '@/lib/packArt'
import { faceId } from '@/lib/packSets'
import { placeMarks, sizeOk, type Chosen } from '@/lib/packMarks'
import { PLAIN, lookOk, ownSides, type Look } from '@/lib/packLook'
import { ArtFields } from './art'
import { FoldView } from './fold'
import { MarkCatalogue, PrintView, type Where } from './marks'
import { SideFields } from './sides'
import { NumField, Pick, Tick, dims, len, light, type Units } from './fields'

const GROUPS: Group[] = ['Shipping', 'Cartons', 'Drawer boxes', 'Many-sided', 'Kraft and gift']
const materialOf = (id: string) => MATERIALS.find(m => m.id === id)!
const SAMPLES = PACK_STYLES.map(s => ({ s, m: materialOf(s.materials[0]), parts: s.build(s.start, materialOf(s.materials[0]).t) }))
const MIN = 20, MAX = 1500

function BlankView({ flat, fill, label }: { flat: Flat; fill: string; label: string }) {
  const m = Math.max(flat.width, flat.height) * 0.02
  return (
    <svg viewBox={`${-m} ${-m} ${flat.width + 2 * m} ${flat.height + 2 * m}`} className="mx-auto block h-auto max-h-[28rem] w-full rounded-md" style={{ background: fill }} role="img" aria-label={label}>
      {flat.crease.map((s, i) => <line key={`c${i}`} x1={s[0]} y1={s[1]} x2={s[2]} y2={s[3]} stroke="#1d4ed8" strokeWidth={1.2} strokeDasharray="6 4" vectorEffect="non-scaling-stroke" />)}
      {flat.cut.map((s, i) => <line key={i} x1={s[0]} y1={s[1]} x2={s[2]} y2={s[3]} stroke="#3b2a1a" strokeWidth={1.5} vectorEffect="non-scaling-stroke" />)}
    </svg>
  )
}

export function Designer({ units, save, onPack }: {
  units: Units
  save: (data: BlobPart, type: string, name: string) => void
  onPack: (s: Size, text: string) => void
}) {
  const [group, setGroup] = useState<Group | 'All'>('All')
  const [style, setStyle] = useState<PackStyle>(PACK_STYLES.find(s => s.id === 'drawer')!)
  const [l, setL] = useState<number | null>(style.start.l)
  const [w, setW] = useState<number | null>(style.start.w)
  const [h, setH] = useState<number | null>(style.start.h)
  const [materialId, setMaterialId] = useState(style.materials[0])
  const material = materialOf(materialId)
  const [t, setT] = useState<number | null>(material.t)
  const [fold, setFold] = useState(100)
  const [yaw, setYaw] = useState(32)
  const [open, setOpen] = useState(true)
  const [look, setLook] = useState<Look>(PLAIN)
  const [chosen, setChosen] = useState<string | null>(null)
  const [art, setArt] = useState<Art[]>([])
  const [marks, setMarks] = useState<Chosen[]>([])
  const [where, setWhere] = useState<Where>('middle')
  const id = useId()

  const pickMaterial = (m: string) => { setMaterialId(m); setT(materialOf(m).t) }
  const pickStyle = (s: PackStyle) => {
    setStyle(s); setL(s.start.l); setW(s.start.w); setH(s.start.h); setFold(100)
    // Another style has other panels, so all print goes back to the best one.
    setChosen(null); setLook(v => ({ ...v, sides: undefined }))
    setArt(a => a.map(x => ({ ...x, zone: null })))
    setMarks(m => m.map(c => ({ ...c, zone: null })))
    if (!s.materials.includes(materialId)) pickMaterial(s.materials[0])
  }
  const size = { l, w, h }, set = { l: setL, w: setW, h: setH }
  const result = useMemo(() => {
    const ok = (k: keyof Size, v: number | null) => !style.fields[k] || (v !== null && v >= MIN && v <= MAX)
    if (!ok('l', l) || !ok('w', w) || !ok('h', h) || t === null || t < 0.05 || t > 5) return null
    const s = { l: l ?? 0, w: w ?? 0, h: h ?? 0 }, problem = style.problem?.(s)
    if (problem) return problem
    const parts = style.build(s, t)
    const flats = parts.map(flatOf)
    return { parts, flats, all: sheet(flats), outside: outsideSize(parts, t), zones: zones(parts, flats) }
  }, [style, l, w, h, t])
  const made = typeof result === 'string' ? null : result
  // A side can disappear when the size changes.
  const side = made?.zones.some(z => zoneKey(z) === chosen) ? chosen : null
  const placed = useMemo(() => (made ? placeMarks(marks, made.zones, where) : []), [made, marks, where])
  const drawn = useMemo(() => (made ? placeArt(art, made.zones) : []), [made, art])
  // Marks go on top, so a picture never hides them.
  const prints = useMemo(() => [...drawn, ...placed], [drawn, placed])

  const fill = `rgb(${material.color.join(',')})`
  const tooBig = !!made && !made.flats.every(fitsPdf), badMark = !marks.every(sizeOk), badLook = !lookOk(look), badArt = !art.every(artOk)
  const noRoom = !!made && !made.zones.length && art.length + marks.length > 0, blocked = tooBig || badMark || badLook || badArt || noRoom
  const grams = made ? (made.all.area / 1e6) * material.gsm : 0
  const file = (ext: string) => `${style.id}-${[l, w, h].filter((v, i) => style.fields[(['l', 'w', 'h'] as const)[i]] && v).map(v => Math.round(v!)).join('x')}mm.${ext}`
  async function downloadPdf() {
    if (!made || blocked) return
    const { blankPdf } = await import('@/lib/packagingPdf')
    blankPdf(style.name, `Full size: print at 100%. Solid lines are cut, dashed lines are creased. Seen from the inside. ${material.name}. First draft for your box maker.`,
      made.parts.map((p, i) => ({ name: p.name, flat: made.flats[i], marks: prints.filter(m => m.part === i), look, board: material.color, outline: outlines(p), sides: ownSides(look, made.zones, i) }))).save(file('pdf'))
  }

  return (
    <div className="space-y-5">
      <Panel title="Style">
        <div className="space-y-3 px-5 py-4">
          <div className="flex flex-wrap gap-1" role="group" aria-label="Filter styles">
            {(['All', ...GROUPS] as const).map(g => (
              <button key={g} type="button" className={group === g ? 'btn-primary' : 'btn-secondary'} aria-pressed={group === g} onClick={() => setGroup(g)}>
                {g === 'All' ? `All ${PACK_STYLES.length}` : g}
              </button>
            ))}
          </div>
          <ul className="grid max-h-[26rem] grid-cols-2 gap-2 overflow-y-auto p-1 sm:grid-cols-4 xl:grid-cols-6">
            {SAMPLES.filter(x => group === 'All' || x.s.group === group).map(({ s, m, parts }) => (
              <li key={s.id}>
                <button type="button" aria-pressed={s === style} onClick={() => pickStyle(s)}
                        className={`flex h-full w-full flex-col rounded-lg border p-2 text-center text-xs text-slate-200 ${s === style ? 'border-brand-400 ring-1 ring-brand-400' : 'border-white/[0.06]'}`}>
                  <FoldView parts={parts} color={m.color} width={240} height={170} />
                  <span className="mt-1">{s.name}</span>
                </button>
              </li>
            ))}
          </ul>
        </div>
      </Panel>

      <div className="grid items-start gap-5 lg:grid-cols-[22rem_minmax(0,1fr)]">
        <div className="space-y-5">
        <Panel title={style.name}>
          <div className="space-y-3 px-5 py-4">
            <p className="text-sm text-slate-300">{style.note}</p>
            {(['l', 'w', 'h'] as const).filter(k => style.fields[k]).map(k => (
              <NumField key={k} label={style.fields[k]!} kind="len" units={units} value={size[k]} onChange={set[k]} min={MIN} max={MAX} />
            ))}
            <Pick label="Material" value={materialId} onChange={pickMaterial} options={style.materials.map(m => [m, materialOf(m).name])} />
            <NumField label="Thickness" kind="len" units={units} value={t} onChange={setT} min={0.05} max={5} help="A typical value. Use the one from your supplier." />
            <p className="text-xs text-slate-400">Add a little room if the product must slide in and out easily.</p>
          </div>
        </Panel>
        </div>

        <div className="min-w-0 space-y-5">
          {!made && <div className="card p-6 text-sm text-slate-300" role="status">{typeof result === 'string' ? result : 'Fix the fields marked in red to see the package.'}</div>}
          {made && (
            <>
              <Panel title="Folded">
                <div className="space-y-3 px-5 py-4">
                  <div className="mx-auto max-w-xl">
                    <FoldView parts={made.parts} color={material.color} look={look} fold={fold / 100} open={open} yaw={yaw} width={960} height={680} prints={prints} picked={side === null ? undefined : faceId(0, side)} onPick={id => { const k = id.slice(2); if (made.zones.some(z => zoneKey(z) === k)) setChosen(k) }} label={`${style.name}, folded ${fold}%`} />
                  </div>
                  <div className="grid gap-x-5 gap-y-2 sm:grid-cols-2">
                    <label htmlFor={`${id}-f`} className="block text-xs text-slate-400">Fold, from flat to finished
                      <input id={`${id}-f`} type="range" min={0} max={100} value={fold} aria-valuetext={`${fold}% folded`} onChange={e => setFold(Number(e.target.value))} className="mt-2 block w-full" />
                    </label>
                    <label htmlFor={`${id}-y`} className="block text-xs text-slate-400">Turn
                      <input id={`${id}-y`} type="range" min={-180} max={180} value={yaw} aria-valuetext={`${yaw} degrees`} onChange={e => setYaw(Number(e.target.value))} className="mt-2 block w-full" />
                    </label>
                  </div>
                  <Tick label="Show it open" checked={open} onChange={setOpen} />
                </div>
              </Panel>

              <Panel title="Sides, colours and pattern">
                <div className="px-5 py-4"><SideFields zones={made.zones} side={side} onSide={setChosen} look={look} onLook={setLook} units={units} /></div>
              </Panel>

              <Panel title="Text, pictures and barcodes">
                <div className="px-5 py-4"><ArtFields art={art} onChange={setArt} zones={made.zones} placed={drawn} units={units} side={side} marks={placed} /></div>
              </Panel>

              <Panel title="Marks and symbols">
                <div className="space-y-4 px-5 py-4">
                  <MarkCatalogue chosen={marks} onChange={setMarks} zones={made.zones} placed={placed} units={units} big={style.group === 'Shipping'} where={where} onWhere={setWhere} side={side} />
                  <PrintView parts={made.parts} flats={made.flats} zones={made.zones} placed={prints} board={material.color} look={look} side={side} onSide={setChosen} />
                </div>
              </Panel>

              <Panel title="Flat blank">
                <div className="space-y-4 px-5 py-4">
                  <div className={made.flats.length > 1 ? 'grid gap-4 md:grid-cols-2' : ''}>
                    {made.flats.map((f, i) => (
                      <figure key={i} className="space-y-2">
                        <BlankView flat={f} fill={fill} label={`${made.parts[i].name}: flat blank ${len(f.width, units)} by ${len(f.height, units)}`} />
                        <figcaption className="text-center text-xs text-slate-400">{made.parts[i].name}: {len(f.width, units)} × {len(f.height, units)}</figcaption>
                      </figure>
                    ))}
                  </div>
                  <p className="text-xs text-slate-400">Seen from the inside. Solid lines are cut, dashed lines are creased.</p>
                  <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
                    {[
                      ['Outside, closed', dims(made.outside, units)],
                      ['Pieces to cut', String(made.parts.length)],
                      ['Material', units === 'us' ? `${(made.all.area / 92903).toFixed(2)} sq ft` : `${(made.all.area / 1e6).toFixed(3)} m²`],
                      ['Empty package', light(grams, units)],
                    ].map(([k, v]) => (
                      <div key={k} className="flex justify-between gap-3 border-b border-white/[0.06] pb-2">
                        <dt className="text-slate-400">{k}</dt><dd className="text-right tabular-nums text-slate-100">{v}</dd>
                      </div>
                    ))}
                  </dl>
                  <div className="flex flex-wrap gap-2">
                    <button type="button" className="btn-primary disabled:opacity-50" disabled={blocked} onClick={downloadPdf}><Download width={16} height={16} aria-hidden /> Template, full size (PDF)</button>
                    <button type="button" className="btn-secondary" onClick={() => save(dielineDxf(made.all), 'application/dxf', file('dxf'))}><Download width={16} height={16} aria-hidden /> Blank for the box maker (DXF)</button>
                    {style.group !== 'Shipping' && style.id !== 'envelope' && (
                      <button type="button" className="btn-secondary" onClick={() => {
                        const up = (v: number) => Math.ceil(v * 10) / 10
                        onPack({ l: up(made.outside.l), w: up(made.outside.w), h: up(made.outside.h) },
                          `Size copied from the designer: ${style.name}. Add ${light(grams, units)} for the empty package to the product weight.`)
                      }}>Plan its shipping box</button>
                    )}
                  </div>
                  {tooBig && <p className="text-sm text-amber-200" role="status">This blank is larger than a PDF page can be ({len(PDF_MAX, units)}). Use the DXF file.</p>}
                  {noRoom && <p className="text-sm text-amber-200" role="status">No side is large enough to print on. Make the package larger, or remove the print and the marks, to download the PDF.</p>}
                  {badLook && <p className="text-sm text-amber-200" role="status">Fix the pattern size to download the PDF.</p>}
                  {badArt && <p className="text-sm text-amber-200" role="status">Fix the size or the number of the print shown in red, or add the missing number, to download the PDF.</p>}
                  {badMark && <p className="text-sm text-amber-200" role="status">Fix the height of the marks shown in red to download the PDF.</p>}
                  <p className="text-xs text-slate-400">
                    A first draft. Print it, fold a sample with your product inside, and let the box maker set the final creases, locks and glue areas. For food, ask for board that is approved for food contact.
                  </p>
                </div>
              </Panel>
            </>
          )}
        </div>
      </div>
    </div>
  )
}
