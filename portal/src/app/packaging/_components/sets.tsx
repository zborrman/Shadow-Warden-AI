'use client'
// Packages inside packages: a tree the seller edits, one picture, one list of what to order.
// Logic: lib/packSets.ts.
import { useDeferredValue, useId, useMemo, useRef, useState } from 'react'
import { Copy, Download, Plus, Trash2 } from 'lucide-react'
import { Panel } from '@/components/ui/settings'
import { dielineDxf } from '@/lib/packaging'
import { artOk, dropped } from '@/lib/packArt'
import { DESIGNS, compose, designOf } from '@/lib/packDesigns'
import { colours, lookOk, ownSides } from '@/lib/packLook'
import {
  MAX, MAX_COUNT, MAX_DEPTH, MAX_PACKS, MIN, PackError, SETS, canHold, change, depthOf, faceId, flat, make, materialOf, paint, recolour, rows, scene, solve, styleOf,
  type Layout, type Lies, type Pack, type Solved,
} from '@/lib/packSets'
import { PACK_STYLES, PDF_MAX, fitsPdf, outlines, sheet, zoneKey, zones, type Size } from '@/lib/packStyles'
import { ArtFields } from './art'
import { EMPTY_WORDS, WordFields } from './designs'
import { SceneView } from './fold'
import { Themes } from './look'
import { PrintView } from './marks'
import { SideFields } from './sides'
import { NumField, Pick, Tick, dims, len, light, type Units } from './fields'

const LAYOUTS: [Layout, string][] = [['auto', 'Smallest package'], ['row', 'Side by side'], ['depth', 'One behind another'], ['stack', 'On top of each other']]
const LIES: [Lies, string][] = [['up', 'As made'], ['turned', 'Turned a quarter'], ['side', 'On its long side'], ['end', 'On its end']]
const SHAPES: [string, string, string[]][] = [
  ['kraft', 'All kraft', ['kraft', 'e', 'b', 'paper']], ['white', 'All white', ['white', 'we', 'paper']], ['strong', 'All corrugated', ['e', 'b']],
]
const pieces = (p: Pack) => (p.count.l ?? 0) * (p.count.w ?? 0) * (p.count.h ?? 0)

export function Sets({ units, save, onPack }: {
  units: Units; save: (data: BlobPart, type: string, name: string) => void; onPack: (s: Size, text: string) => void
}) {
  const last = useRef(0), next = () => ++last.current
  const [root, setRoot] = useState<Pack>(() => make(SETS[0].pack, next))
  const [picked, setPicked] = useState(root.key)
  const [chosen, setChosen] = useState<string | null>(null)
  const [open, setOpen] = useState(true)
  const [pull, setPull] = useState(100)
  const [yaw, setYaw] = useState(32)
  const [words, setWords] = useState(EMPTY_WORDS)
  const [designId, setDesignId] = useState(DESIGNS[0].id)
  const id = useId()

  const all = flat(root), pack = all.find(p => p.key === picked) ?? root
  const edit = (f: (p: Pack) => Pack) => setRoot(r => change(r, pack.key, f)!)
  const set = (p: Partial<Pack>) => edit(x => ({ ...x, ...p }))
  const levels = (function find(p: Pack, n: number): number { return p.key === pack.key ? n : Math.max(0, ...p.items.map(i => find(i, n + 1))) })(root, 1)
  const full = all.length >= MAX_PACKS

  const start = (d: (typeof SETS)[number]) => { const p = make(d.pack, next); setRoot(p); setPicked(p.key) }
  const addInside = () => { const p = make({ style: 'ste', size: [60, 40, 90] }, next); set({ items: [...pack.items, p] }); setPicked(p.key) }
  const wrap = () => { const p = { ...make({ style: 'rsc', gap: 3 }, next), items: [root] }; setRoot(p); setPicked(p.key) }
  const copy = () => {
    const fresh = (p: Pack): Pack => ({ ...p, key: next(), items: p.items.map(fresh) }), twin = fresh(pack)
    const insert = (p: Pack): Pack => ({ ...p, items: p.items.flatMap(i => (i.key === pack.key ? [i, twin] : [insert(i)])) })
    setRoot(insert); setPicked(twin.key)
  }
  // The outermost package can go only when one package is left in its place.
  const lone = pack === root && root.items.length === 1 ? root.items[0] : null
  const remove = () => {
    if (lone) { const p = { ...lone, count: { l: 1, w: 1, h: 1 }, lies: 'up' as const }; setRoot(p); setPicked(p.key) } else { setRoot(r => change(r, pack.key, () => null)!); setPicked(root.key) }
  }

  const result = useMemo((): Solved | PackError => { try { return solve(root) } catch (e) { if (e instanceof PackError) return e; throw e } }, [root])
  const solved = result instanceof PackError ? null : result
  const list = useMemo(() => (solved ? rows(solved) : []), [solved])
  const shown = useDeferredValue(pull)
  const faces = useMemo(() => (solved ? scene(solved, open, shown / 100) : []), [solved, open, shown])
  const mine = list.find(r => r.s.pack.key === pack.key)
  const flatZones = useMemo(() => (mine ? zones(mine.s.parts, mine.flats) : []), [mine])
  const side = flatZones.some(z => zoneKey(z) === chosen) ? chosen : null
  const badArt = all.some(p => !p.art.every(artOk)), badLook = all.some(p => !lookOk(p.look)), noRoom = list.some(r => dropped(r.s.pack.art, r.s.prints))
  // A click takes the package and, when it can be printed, the side.
  const pickFace = (id: string) => { const [k, s] = id.split('/'); setPicked(Number(k)); setChosen(s) }
  /** Sets the design out on one package or on every one. */
  const dressUp = (only: number | null) => setRoot(r => list.filter(x => only === null || x.s.pack.key === only).reduce((tree, x) => {
    const { look, art } = compose(designOf(designId), zones(x.s.parts, x.flats), words)
    return change(tree, x.s.pack.key, p => ({ ...p, look, art }))!
  }, r))
  const grams = list.reduce((a, r) => a + r.grams * r.each, 0)
  const tooBig = list.some(r => !r.flats.every(fitsPdf)), blocked = tooBig || badArt || badLook || noRoom
  const sizeText = (r: Solved) => (['l', 'w', 'h'] as const).filter(k => r.style.fields[k]).map(k => len(r.size[k], units)).join(' × ')

  async function downloadPdf() {
    if (!solved || blocked) return
    const { blankPdf } = await import('@/lib/packagingPdf')
    blankPdf('Nested set', 'Full size: print at 100%. Solid lines are cut, dashed lines are creased. Seen from the inside. First draft for your box maker.',
      list.flatMap(r => r.s.parts.map((p, i) => ({
        name: `${r.s.style.name}, ${p.name}, ${r.s.material.name}, ${r.each} per set`, flat: r.flats[i], marks: r.s.prints.filter(m => m.part === i), look: r.s.pack.look, board: r.s.material.color, outline: outlines(p), sides: ownSides(r.s.pack.look, zones(r.s.parts, r.flats), i),
      })))).save('nested-set.pdf')
  }

  return (
    <div className="space-y-5">
      <Panel title="Start from a ready set">
        <ul className="grid gap-2 px-5 py-4 sm:grid-cols-2 xl:grid-cols-3">
          {SETS.map(s => (
            <li key={s.id}>
              <button type="button" onClick={() => start(s)} className="h-full w-full rounded-lg border border-white/[0.06] p-3 text-left text-xs text-slate-400">
                <span className="block text-sm font-medium text-slate-100">{s.name}</span>{s.note}
              </button>
            </li>
          ))}
        </ul>
      </Panel>

      <div className="grid items-start gap-5 lg:grid-cols-[22rem_minmax(0,1fr)]">
        <div className="space-y-5">
          <Panel title="What is inside what">
            <div className="space-y-3 px-5 py-4">
              <ul className="space-y-1" aria-label="Packages of this set">
                {(function draw(p: Pack, n: number): React.ReactNode[] {
                  const wrong = result instanceof PackError && result.key === p.key
                  return [
                    <li key={p.key} style={{ paddingLeft: `${n * 1.1}rem` }}>
                      <button type="button" aria-pressed={p.key === pack.key} onClick={() => setPicked(p.key)}
                              className={`w-full rounded-lg border px-3 py-2 text-left text-sm text-slate-100 ${p.key === pack.key ? 'border-brand-400 ring-1 ring-brand-400' : 'border-white/[0.06]'}`}>
                        {n > 0 && pieces(p) > 1 && <span className="tabular-nums">{pieces(p)} × </span>}{styleOf(p.style).name}
                        <span className={`block text-xs ${wrong ? 'text-red-400' : 'text-slate-400'}`}>{wrong ? 'Needs a fix' : materialOf(p.material).name}</span>
                      </button>
                    </li>, ...p.items.flatMap(i => draw(i, n + 1))]
                })(root, 0)}
              </ul>
              <div className="flex flex-wrap gap-2">
                <button type="button" className="btn-secondary disabled:opacity-50" disabled={full || !canHold(pack.style) || levels >= MAX_DEPTH} onClick={addInside}><Plus width={16} height={16} aria-hidden /> Add inside</button>
                <button type="button" className="btn-secondary disabled:opacity-50" disabled={full || pack === root || all.length + flat(pack).length > MAX_PACKS} onClick={copy}><Copy width={16} height={16} aria-hidden /> Copy</button>
                <button type="button" className="btn-secondary disabled:opacity-50" disabled={pack === root && !lone} onClick={remove}><Trash2 width={16} height={16} aria-hidden /> Remove</button>
                <button type="button" className="btn-secondary disabled:opacity-50" disabled={full || depthOf(root) >= MAX_DEPTH} onClick={wrap}>Put the set in another box</button>
              </div>
              {!canHold(pack.style) && <p className="text-xs text-slate-400">This style cannot hold other packages. Pick another style to add something inside.</p>}
            </div>
          </Panel>

          <Panel title={`Chosen: ${styleOf(pack.style).name}`}>
            <div className="space-y-3 px-5 py-4">
              <Pick label="Style" value={pack.style} help={styleOf(pack.style).note}
                    options={PACK_STYLES.filter(s => !pack.items.length || canHold(s.id)).map(s => [s.id, s.name])}
                    onChange={v => edit(p => {
                      const s = styleOf(v), material = s.materials.includes(p.material) ? p.material : s.materials[0]
                      return { ...p, style: v, material, t: material === p.material ? p.t : materialOf(material).t, size: { ...s.start }, art: p.art.map(a => ({ ...a, zone: null })), look: { ...p.look, sides: undefined } }
                    })} />
              <Pick label="Material" value={pack.material} options={styleOf(pack.style).materials.map(m => [m, materialOf(m).name])} onChange={v => set({ material: v, t: materialOf(v).t })} />
              <NumField key={`t${pack.key}`} label="Thickness" kind="len" units={units} value={pack.t} onChange={t => set({ t })} min={0.05} max={5} help="A typical value. Use the one from your supplier." />
              {pack.items.length ? (
                <>
                  <p className="text-xs text-slate-400">The size follows the contents{mine && `: ${sizeText(mine.s)} inside`}.</p>
                  <Pick label="Contents lie" value={pack.layout} options={LAYOUTS} onChange={v => set({ layout: v as Layout })} />
                  <div className="grid grid-cols-2 gap-2">
                    <NumField key={`g${pack.key}`} label="Room at the walls" kind="len" units={units} value={pack.gap} onChange={gap => set({ gap })} max={200} />
                    <NumField key={`b${pack.key}`} label="Room between" kind="len" units={units} value={pack.between} onChange={between => set({ between })} max={200} />
                  </div>
                  <p className="text-xs text-slate-400">Leave more room for cushioning, tissue paper or an insert.</p>
                </>
              ) : (['l', 'w', 'h'] as const).filter(k => styleOf(pack.style).fields[k]).map(k => (
                <NumField key={`${k}${pack.key}`} label={styleOf(pack.style).fields[k]!} kind="len" units={units} value={pack.size[k]} onChange={v => set({ size: { ...pack.size, [k]: v } })} min={MIN} max={MAX} />
              ))}
              {pack !== root && (
                <>
                  <fieldset className="grid grid-cols-3 items-end gap-2">
                    <legend className="mb-1 text-xs text-slate-400">How many in the package around it</legend>
                    {([['l', 'Along'], ['w', 'Deep'], ['h', 'High']] as const).map(([k, t]) => (
                      <NumField key={`c${k}${pack.key}`} label={t} kind="int" units={units} value={pack.count[k]} onChange={v => set({ count: { ...pack.count, [k]: v } })} min={1} max={MAX_COUNT} />
                    ))}
                  </fieldset>
                  <Pick label="It lies" value={pack.lies} options={LIES} onChange={v => set({ lies: v as Lies })} />
                </>
              )}
            </div>
          </Panel>

          <Panel title="Change the whole set">
            <div className="space-y-3 px-5 py-4">
              <div className="flex flex-wrap gap-2" role="group" aria-label="Material for the whole set">
                {SHAPES.map(([k, t, m]) => <button key={k} type="button" className="btn-secondary" onClick={() => setRoot(r => recolour(r, m))}>{t}</button>)}
              </div>
              <p className="text-xs text-slate-400">A package that cannot be made of the material keeps its own.</p>
              <Themes onPick={look => setRoot(r => paint(r, look))} />
              <p className="text-xs text-slate-400">Every second level swaps the two colours.</p>
            </div>
          </Panel>

          <Panel title="Ready design">
            <div className="space-y-3 px-5 py-4">
              <Pick label="Design" value={designId} onChange={setDesignId} options={DESIGNS.map(d => [d.id, `${d.name} (${d.group.toLowerCase()})`])} />
              <WordFields narrow words={words} onChange={setWords} />
              <div className="flex flex-wrap gap-2">
                <button type="button" className="btn-secondary disabled:opacity-50" disabled={!solved} onClick={() => dressUp(null)}>Use on the whole set</button>
                <button type="button" className="btn-secondary disabled:opacity-50" disabled={!mine} onClick={() => dressUp(pack.key)}>Only on the chosen package</button>
              </div>
              <p className="text-xs text-slate-400">Replaces the colours and the print of those packages. Use it again after you change a size.</p>
            </div>
          </Panel>
        </div>

        <div className="min-w-0 space-y-5">
          {result instanceof PackError && <div className="card p-6 text-sm text-slate-300" role="status">{styleOf(all.find(p => p.key === result.key)!.style).name}: {result.message}</div>}
          {solved && (
            <>
              <Panel title="The set">
                <div className="space-y-3 px-5 py-4">
                  <div className="mx-auto max-w-xl"><SceneView faces={faces} yaw={yaw} onYaw={setYaw} width={960} height={780} picked={side === null ? undefined : faceId(pack.key, side)} onPick={pickFace} label={`${solved.style.name} with ${list.length - 1} kinds of packages inside`} /></div>
                  <div className="grid gap-x-5 gap-y-2 sm:grid-cols-2">
                    <label htmlFor={`${id}-p`} className="block text-xs text-slate-400">Lift the contents out
                      <input id={`${id}-p`} type="range" min={0} max={100} value={pull} disabled={!open} aria-valuetext={`${pull}% lifted`} onChange={e => setPull(Number(e.target.value))} className="mt-2 block w-full" />
                    </label>
                    <label htmlFor={`${id}-y`} className="block text-xs text-slate-400">Turn
                      <input id={`${id}-y`} type="range" min={-180} max={180} value={yaw} aria-valuetext={`${yaw} degrees`} onChange={e => setYaw(Number(e.target.value))} className="mt-2 block w-full" />
                    </label>
                  </div>
                  <Tick label="Show it open" checked={open} onChange={setOpen} />
                  <p className="text-xs text-slate-400">In a group of equal packages, one is shown opened.</p>
                </div>
              </Panel>

              {mine && (
                <Panel title={`Sides, colours and pattern: ${mine.s.style.name}`}>
                  <div className="px-5 py-4"><SideFields key={pack.key} zones={flatZones} side={side} onSide={setChosen} look={pack.look} onLook={look => set({ look })} units={units} /></div>
                </Panel>
              )}

              {mine && (
                <Panel title={`Text, pictures and barcodes: ${mine.s.style.name}`}>
                  <div className="px-5 py-4"><ArtFields key={pack.key} art={pack.art} onChange={f => edit(p => ({ ...p, art: f(p.art) }))} zones={flatZones} placed={mine.s.prints} units={units} side={side} /></div>
                </Panel>
              )}

              <Panel title="What to order for one set">
                <div className="space-y-4 px-5 py-4">
                  <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                      <caption className="sr-only">Packages, sizes, materials and colours for one set</caption>
                      <thead className="text-left text-xs text-slate-400">
                        <tr>{['Package', 'Per set', 'Inside', 'Outside', 'Material', 'Colours', 'Weight each', 'Blank'].map(h => <th key={h} scope="col" className="py-1 pr-3 font-medium">{h}</th>)}</tr>
                      </thead>
                      <tbody className="text-slate-200">
                        {list.map(r => (
                          <tr key={r.s.pack.key} className={`border-t border-white/[0.06] ${r === mine ? 'font-semibold' : ''}`}>
                            <th scope="row" className="min-w-[9rem] py-2 pr-3 text-left font-[inherit]" style={{ paddingLeft: `${r.depth * 0.8}rem` }}>{r.s.style.name}</th>
                            <td className="py-2 pr-3 tabular-nums">{r.each}</td>
                            <td className="whitespace-nowrap py-2 pr-3 tabular-nums">{sizeText(r.s)}</td>
                            <td className="whitespace-nowrap py-2 pr-3 tabular-nums">{dims(r.s.outside, units)}</td>
                            <td className="min-w-[8rem] py-2 pr-3">{r.s.material.name}</td>
                            <td className="py-2 pr-3 tabular-nums">{colours(r.s.pack.look).join(', ') || 'None'}</td>
                            <td className="whitespace-nowrap py-2 pr-3 tabular-nums">{light(r.grams, units)}</td>
                            <td className="py-2"><button type="button" className="btn-secondary" aria-label={`DXF of ${r.s.style.name}`}
                              onClick={() => save(dielineDxf(sheet(r.flats)), 'application/dxf', `set-${r.s.style.id}-${r.s.pack.key}.dxf`)}><Download width={16} height={16} aria-hidden /> DXF</button></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                  <p className="text-sm text-slate-200">Packaging of one set: {light(grams, units)}, {dims(solved.outside, units)} outside. Inserts and cushioning are not counted.</p>
                  {badArt && <p className="text-sm text-amber-200" role="status">One package has print with a missing number or a wrong size. Fix it to download the PDF.</p>}
                  {badLook && <p className="text-sm text-amber-200" role="status">Fix the pattern size of one package to download the PDF.</p>}
                  {noRoom && <p className="text-sm text-amber-200" role="status">One package is too small for its print. Make it larger or remove the print to download the PDF.</p>}
                  {tooBig && <p className="text-sm text-amber-200" role="status">One blank is larger than a PDF page can be ({len(PDF_MAX, units)}). Use the DXF files.</p>}
                  <div className="flex flex-wrap gap-2">
                    <button type="button" className="btn-primary disabled:opacity-50" disabled={blocked} onClick={downloadPdf}><Download width={16} height={16} aria-hidden /> All templates, full size (PDF)</button>
                    {solved.style.group !== 'Shipping' && solved.style.id !== 'envelope' && (
                      <button type="button" className="btn-secondary" onClick={() => {
                        const up = (v: number) => Math.ceil(v * 10) / 10
                        onPack({ l: up(solved.outside.l), w: up(solved.outside.w), h: up(solved.outside.h) }, `Size copied from the nested set. Add ${light(grams, units)} of packaging to the product weight.`)
                      }}>Plan its shipping box</button>
                    )}
                  </div>
                  <p className="text-xs text-slate-400">A first draft. Print it and fold one full set before you order: board bulges a little, and every level adds to it.</p>
                </div>
              </Panel>

              {mine && (
                <Panel title={`Print side: ${mine.s.style.name}`}>
                  <div className="px-5 py-4"><PrintView parts={mine.s.parts} flats={mine.flats} zones={flatZones} placed={mine.s.prints} board={mine.s.material.color} look={pack.look} side={side} onSide={setChosen} /></div>
                </Panel>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  )
}
