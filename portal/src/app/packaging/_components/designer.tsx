'use client'
// Package designer: a gallery of parametric styles, a folded preview and the flat blank.
// Browser only, like the rest of the screen. Geometry: lib/packStyles.ts.
import { useEffect, useId, useMemo, useRef, useState } from 'react'
import { Download } from 'lucide-react'
import { Panel } from '@/components/ui/settings'
import { IN, dielineDxf } from '@/lib/packaging'
import { MATERIALS, PACK_STYLES, PDF_MAX, fitsPdf, flatOf, outlines, outsideSize, sheet, zoneKey, zones, type Flat, type Group, type PackStyle, type Part, type Size } from '@/lib/packStyles'
import { artOk, placeArt, type Art } from '@/lib/packArt'
import { compose, designOf, type Design, type Words } from '@/lib/packDesigns'
import { faceId } from '@/lib/packSets'
import { placeMarks, sizeOk, type Chosen } from '@/lib/packMarks'
import { PLAIN, lookOk, ownSides, type Look } from '@/lib/packLook'
import { ArtFields } from './art'
import { DesignGallery, EMPTY_WORDS, OPEN, WordFields } from './designs'
import { FoldView } from './fold'
import { MarkCatalogue, PrintView, type Where } from './marks'
import { path } from './shapes'
import { SideFields } from './sides'
import { NumField, Pick, Tick, dims, len, light, type Units } from './fields'

const GROUPS: Group[] = ['Shipping', 'Cartons', 'Drawer boxes', 'Many-sided', 'Kraft and gift']
const materialOf = (id: string) => MATERIALS.find(m => m.id === id)!
const SAMPLES = PACK_STYLES.map(s => ({ s, m: materialOf(s.materials[0]), parts: s.build(s.start, materialOf(s.materials[0]).t) }))
const MIN = 20, MAX = 1500

function BlankView({ part, flat, fill, units }: { part: Part; flat: Flat; fill: string; units: Units }) {
  const long = Math.max(flat.width, flat.height), m = long * 0.06, fs = long / 38, d = outlines(part).map(l => path(l, true)).join('')
  return (
    <svg viewBox={`${-m} ${-m} ${flat.width + 2 * m} ${flat.height + 2 * m}`} className="mx-auto block h-auto max-h-[32rem] w-full text-slate-300" role="img" aria-label={`${part.name}: flat blank ${len(flat.width, units)} by ${len(flat.height, units)}`}>
      <path d={d} fill={fill} fillRule="evenodd" />
      {flat.crease.map((s, i) => <line key={`c${i}`} x1={s[0]} y1={s[1]} x2={s[2]} y2={s[3]} stroke="#1d4ed8" strokeWidth={1.4} strokeDasharray="6 4" vectorEffect="non-scaling-stroke" />)}
      {flat.cut.map((s, i) => <line key={i} x1={s[0]} y1={s[1]} x2={s[2]} y2={s[3]} stroke="#3b2a1a" strokeWidth={1.5} vectorEffect="non-scaling-stroke" />)}
      <g fontSize={fs} textAnchor="middle" fill="currentColor">
        <text x={flat.width / 2} y={flat.height + m * 0.7}>{len(flat.width, units)}</text>
        <text transform={`translate(${-m * 0.4} ${flat.height / 2}) rotate(-90)`}>{len(flat.height, units)}</text>
      </g>
    </svg>
  )
}

/** A start size in round numbers of the seller's own units. */
const round = (v: number, units: Units) => (units === 'us' && v ? Math.max(1, Math.round((v / IN) * 4) / 4) * IN : v)
const VIEWS = [['folded', 'Folded'], ['print', 'Print side'], ['blank', 'Cutting blank']] as const
const TABS = [['size', 'Size and material'], ['colour', 'Colours'], ['print', 'Text and pictures'], ['marks', 'Marks']] as const
const FIRST = designOf('cocoa')
/** The design in use, with what it made. It follows the size and the words until the seller edits its print. */
type Applied = { id: string; n: number; art: Art[]; marks: Chosen[]; look: Look | null }

export function Designer({ units, save, onPack }: {
  units: Units
  save: (data: BlobPart, type: string, name: string) => void
  onPack: (s: Size, text: string) => void
}) {
  const [group, setGroup] = useState<Group | 'All'>('All')
  const [from, setFrom] = useState<'design' | 'style'>('design')
  const [view, setView] = useState<(typeof VIEWS)[number][0]>('folded')
  const [tab, setTab] = useState<(typeof TABS)[number][0]>('size')
  const [words, setWords] = useState<Words>(EMPTY_WORDS)
  const [keep, setKeep] = useState(false)
  const [style, setStyle] = useState<PackStyle>(PACK_STYLES.find(s => s.id === FIRST.style)!)
  const [l, setL] = useState<number | null>(round(FIRST.size.l, units))
  const [w, setW] = useState<number | null>(round(FIRST.size.w, units))
  const [h, setH] = useState<number | null>(round(FIRST.size.h, units))
  const [materialId, setMaterialId] = useState(FIRST.material)
  const material = materialOf(materialId)
  const [t, setT] = useState<number | null>(material.t)
  const [fold, setFold] = useState(100)
  const [yaw, setYaw] = useState(32)
  const [open, setOpen] = useState(true)
  const [look, setLook] = useState<Look>(PLAIN)
  const [chosen, setChosen] = useState<string | null>(null)
  const [art, setArt] = useState<Art[]>([])
  const [marks, setMarks] = useState<Chosen[]>([])
  const [where, setWhere] = useState<Where>('bottom')
  const [applied, setApplied] = useState<Applied | null>({ id: FIRST.id, n: 0, art, marks, look: null })
  const id = useId(), work = useRef<HTMLDivElement>(null)
  /** The gallery is long, so a choice brings the package into view. */
  const reveal = () => work.current?.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' })

  const pickMaterial = (m: string) => { setMaterialId(m); setT(materialOf(m).t) }
  const sized = (s: Size) => { setL(round(s.l, units)); setW(round(s.w, units)); setH(round(s.h, units)) }
  const follows = !!applied && art === applied.art && marks === applied.marks
  const pickDesign = (d: Design) => {
    if (!keep) { setStyle(PACK_STYLES.find(s => s.id === d.style)!); sized(d.size); pickMaterial(d.material); setFold(100); setOpen(OPEN.has(d.style)) }
    // Everything the design makes replaces what was there.
    const none: Art[] = [], bare: Chosen[] = []
    setYaw(32); setChosen(null); setWhere('bottom'); setArt(none); setMarks(bare)
    setApplied(a => ({ id: d.id, n: (a?.n ?? 0) + 1, art: none, marks: bare, look: null }))
    reveal()
  }
  const strip = () => { setApplied(null); setArt([]); setMarks([]); setLook(PLAIN) }
  const pickStyle = (s: PackStyle) => {
    setStyle(s); sized(s.start); setFold(100); setYaw(32); setChosen(null)
    // A design sets itself out anew. The seller's own print goes back to the best panel, as the old ones are gone.
    if (!follows) {
      setLook(v => ({ ...v, sides: undefined }))
      setArt(a => a.map(x => ({ ...x, zone: null })))
      setMarks(m => m.map(c => ({ ...c, zone: null })))
    }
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
  useEffect(() => {
    if (!applied || !follows || !made) return
    const d = compose(designOf(applied.id), made.zones, words), own = applied.look === null || applied.look === look
    setArt(d.art); setMarks(d.marks)
    if (own) setLook(d.look)
    // Colours the seller changed stay as they are.
    setApplied({ ...applied, art: d.art, marks: d.marks, look: own ? d.look : applied.look })
    // Runs when the package, the words or the design change, not on its own results.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [made, words, applied?.n])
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

  const problems = made ? [
    tooBig && `This blank is larger than a PDF page can be (${len(PDF_MAX, units)}). Use the DXF file.`,
    noRoom && 'No side is large enough to print on. Make the package larger, or remove the print and the marks, to download the PDF.',
    badLook && 'Fix the pattern size to download the PDF.',
    badArt && 'Fix the size or the number of the print shown in red, or add the missing number, to download the PDF.',
    badMark && 'Fix the height of the marks shown in red to download the PDF.',
  ].filter((t): t is string => !!t) : []
  const design = applied && designOf(applied.id)

  return (
    <div className="space-y-5">
      <Panel title="1. Choose a start">
        <div className="space-y-4 px-5 py-4">
          <div className="flex flex-wrap gap-1" role="group" aria-label="Start from">
            {([['design', 'Ready designs'], ['style', 'Bare package styles']] as const).map(([v, t]) => (
              <button key={v} type="button" className={from === v ? 'btn-primary' : 'btn-secondary'} aria-pressed={from === v} onClick={() => setFrom(v)}>{t}</button>
            ))}
          </div>
          {from === 'design' ? (
            <>
              <WordFields words={words} onChange={setWords} />
              <Tick label={`Keep my package and size (${style.name}), take only the design`} checked={keep} onChange={setKeep} />
              <DesignGallery words={words} picked={applied?.id ?? null} onPick={pickDesign} />
              <p className="text-xs text-slate-400">Our own starting designs. Replace the sample words with facts that are true for your product, then change any colour, text or shape below.</p>
            </>
          ) : (
            <>
              <div className="flex flex-wrap gap-1" role="group" aria-label="Filter styles">
                {(['All', ...GROUPS] as const).map(g => (
                  <button key={g} type="button" className={group === g ? 'btn-primary' : 'btn-secondary'} aria-pressed={group === g} onClick={() => setGroup(g)}>
                    {g === 'All' ? `All ${PACK_STYLES.length}` : g}
                  </button>
                ))}
              </div>
              <ul className="grid grid-cols-2 gap-2 sm:grid-cols-4 xl:grid-cols-6">
                {SAMPLES.filter(x => group === 'All' || x.s.group === group).map(({ s, m, parts }) => (
                  <li key={s.id}>
                    <button type="button" aria-pressed={s === style} onClick={() => { pickStyle(s); reveal() }}
                            className={`flex h-full w-full flex-col rounded-lg border p-2 text-center text-xs text-slate-200 transition-colors hover:border-brand-400 ${s === style ? 'border-brand-400 ring-1 ring-brand-400' : 'border-white/[0.06]'}`}>
                      <FoldView parts={parts} color={m.color} width={280} height={200} />
                      <span className="mt-1">{s.name}</span>
                    </button>
                  </li>
                ))}
              </ul>
              {design && <p className="text-xs text-slate-400">The design “{design.name}” moves to the style you pick. For bare board, remove the design below.</p>}
            </>
          )}
        </div>
      </Panel>

      <div ref={work} className="grid scroll-mt-28 items-start gap-5 lg:grid-cols-[minmax(0,1fr)_25rem]">
        <div className="min-w-0 space-y-5 lg:sticky lg:top-20">
          {!made && <div className="card p-6 text-sm text-slate-300" role="status">{typeof result === 'string' ? result : 'Fix the fields marked in red to see the package.'}</div>}
          {made && (
            <Panel title={`2. ${style.name}${design ? `, ${design.name}` : ''}`}>
              <div className="space-y-4 px-5 py-4">
                <div className="flex flex-wrap gap-1" role="group" aria-label="View">
                  {VIEWS.map(([v, t]) => <button key={v} type="button" className={view === v ? 'btn-primary' : 'btn-secondary'} aria-pressed={view === v} onClick={() => setView(v)}>{t}</button>)}
                </div>
                {view === 'folded' && (
                  <>
                    <div className="mx-auto max-w-2xl">
                      <FoldView parts={made.parts} color={material.color} look={look} fold={fold / 100} open={open} yaw={yaw} onYaw={setYaw} width={960} height={620} prints={prints} picked={side === null ? undefined : faceId(0, side)} onPick={id => { const k = id.slice(2); if (made.zones.some(z => zoneKey(z) === k)) setChosen(k) }} label={`${style.name}, folded ${fold}%`} />
                    </div>
                    <p className="text-center text-xs text-slate-400">Drag to turn it. Click a side to design it.</p>
                    <div className="grid items-end gap-x-5 gap-y-2 sm:grid-cols-[1fr_1fr_auto]">
                      <label htmlFor={`${id}-f`} className="block text-xs text-slate-400">Fold, from flat to finished
                        <input id={`${id}-f`} type="range" min={0} max={100} value={fold} aria-valuetext={`${fold}% folded`} onChange={e => setFold(Number(e.target.value))} className="mt-2 block w-full" />
                      </label>
                      <label htmlFor={`${id}-y`} className="block text-xs text-slate-400">Turn
                        <input id={`${id}-y`} type="range" min={-180} max={180} value={yaw} aria-valuetext={`${yaw} degrees`} onChange={e => setYaw(Number(e.target.value))} className="mt-2 block w-full" />
                      </label>
                      <Tick label="Show it open" checked={open} onChange={setOpen} />
                    </div>
                  </>
                )}
                {view === 'print' && <PrintView parts={made.parts} flats={made.flats} zones={made.zones} placed={prints} board={material.color} look={look} side={side} onSide={setChosen} />}
                {view === 'blank' && (
                  <>
                    <div className={made.flats.length > 1 ? 'grid gap-4 md:grid-cols-2' : ''}>
                      {made.flats.map((f, i) => (
                        <figure key={i}>
                          <BlankView part={made.parts[i]} flat={f} fill={fill} units={units} />
                          <figcaption className="text-center text-xs text-slate-400">{made.parts[i].name}</figcaption>
                        </figure>
                      ))}
                    </div>
                    <p className="text-xs text-slate-400">Seen from the inside. Solid lines are cut, dashed lines are creased.</p>
                  </>
                )}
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
                {problems.map(t => <p key={t} className="text-sm text-amber-200" role="status">{t}</p>)}
                <p className="text-xs text-slate-400">
                  A first draft. Print it, fold a sample with your product inside, and let the box maker set the final creases, locks and glue areas. For food, ask for board that is approved for food contact.
                </p>
              </div>
            </Panel>
          )}
        </div>

        <Panel title="3. Make it yours">
          <div className="space-y-4 px-5 py-4">
            <div className="flex flex-wrap gap-1" role="group" aria-label="What to change">
              {TABS.map(([v, t]) => <button key={v} type="button" className={tab === v ? 'btn-primary' : 'btn-secondary'} aria-pressed={tab === v} onClick={() => setTab(v)}>{t}</button>)}
            </div>
            {design && (
              <div className="space-y-2 rounded-lg border border-white/[0.06] p-3 text-xs text-slate-400">
                <p>{follows ? `“${design.name}” follows the size and your words until you edit its print.` : `You edited the print of “${design.name}”, so it no longer follows the size and the words above.`}</p>
                <div className="flex flex-wrap gap-2">
                  {(!follows || look !== applied.look) && <button type="button" className="btn-secondary" onClick={() => setApplied({ ...applied, n: applied.n + 1, art, marks, look: null })}>Set the design again</button>}
                  <button type="button" className="btn-secondary" onClick={strip}>Remove the design</button>
                </div>
              </div>
            )}
            {tab === 'size' && (
              <div className="space-y-3">
                <p className="text-sm text-slate-300">{style.note}</p>
                {(['l', 'w', 'h'] as const).filter(k => style.fields[k]).map(k => (
                  <NumField key={k} label={style.fields[k]!} kind="len" units={units} value={size[k]} onChange={set[k]} min={MIN} max={MAX} />
                ))}
                <Pick label="Material" value={materialId} onChange={pickMaterial} options={style.materials.map(m => [m, materialOf(m).name])} />
                <NumField label="Thickness" kind="len" units={units} value={t} onChange={setT} min={0.05} max={5} help="A typical value. Use the one from your supplier." />
                <p className="text-xs text-slate-400">Add a little room if the product must slide in and out easily.</p>
              </div>
            )}
            {tab !== 'size' && !made && <p className="text-sm text-slate-300">Fix the size first.</p>}
            {tab === 'colour' && made && <SideFields zones={made.zones} side={side} onSide={setChosen} look={look} onLook={setLook} units={units} />}
            {(tab === 'print' || tab === 'marks') && made && (
              <Pick label="Side" value={side ?? ''} onChange={v => setChosen(v || null)} options={[['', 'Whole package'], ...made.zones.map((z): [string, string] => [zoneKey(z), z.name])]} />
            )}
            {tab === 'print' && made && <ArtFields art={art} onChange={setArt} zones={made.zones} placed={drawn} units={units} side={side} marks={placed} />}
            {tab === 'marks' && made && <MarkCatalogue chosen={marks} onChange={setMarks} zones={made.zones} placed={placed} units={units} big={style.group === 'Shipping'} where={where} onWhere={setWhere} side={side} />}
          </div>
        </Panel>
      </div>
    </div>
  )
}
