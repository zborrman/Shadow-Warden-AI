'use client'
// Draws folded packages on a canvas with a small depth buffer: flat panels only, so every
// pixel row of a panel is filled between its edges and compared with what is already there.
import { useEffect, useMemo, useRef } from 'react'
import type { Placed } from '@/lib/packMarks'
import { drawShapes } from './shapes'
import { PLAIN, accentAt, inkOn, rgb, type Look, type Rgb } from '@/lib/packLook'
import { dress, type SceneFace } from '@/lib/packSets'
import { foldParts, printOn, type Part, type Pt, type V3 } from '@/lib/packStyles'

type P3 = [number, number, number]
const FRAME: Rgb = [37, 99, 235]

/** `s` is how many times finer than the screen this is drawn. Returns the face at every pixel and the shadow on the table. */
function paint(ctx: CanvasRenderingContext2D, W: number, H: number, faces: SceneFace[], yaw: number, picked: string | undefined, s: number): { owner: Int32Array; shade: Pt[][] } {
  const a = (yaw * Math.PI) / 180, e = (28 * Math.PI) / 180
  // Camera in front (-y) and above. Depth grows away from the viewer.
  const cam = ([x, y, z]: V3): P3 => {
    const u = x * Math.cos(a) + y * Math.sin(a), v = -x * Math.sin(a) + y * Math.cos(a)
    return [u, -(z * Math.cos(e) + v * Math.sin(e)), v * Math.cos(e) - z * Math.sin(e)]
  }
  // Hidden tabs move a little inwards, or their edges would show through the wall in front.
  const sink = (f: SceneFace) => {
    if (!f.inner || !f.frame) return cam
    const { x, y } = f.frame, d = f.span * 0.012
    const n = [x[1] * y[2] - x[2] * y[1], x[2] * y[0] - x[0] * y[2], x[0] * y[1] - x[1] * y[0]]
    return (p: V3) => cam([p[0] + n[0] * d, p[1] + n[1] * d, p[2] + n[2] * d])
  }
  const seen = faces.map(f => ({ loops: [f.pts, ...f.holes].map(l => l.map(sink(f))), edges: f.edges, src: f, plane: null as { z: number; dx: number; dy: number; light: number } | null }))
  const all = seen.flatMap(f => f.loops[0])
  const ends = (k: number, pick: (a: number, b: number) => number) => all.reduce((a, p) => pick(a, p[k]), all[0][k])
  const lo = [0, 1].map(k => ends(k, Math.min)), hi = [0, 1].map(k => ends(k, Math.max))
  const k = Math.min((W * 0.88) / Math.max(hi[0] - lo[0], 1), (H * 0.86) / Math.max(hi[1] - lo[1], 1))
  const ox = W / 2 - (k * (lo[0] + hi[0])) / 2, oy = H / 2 - (k * (lo[1] + hi[1])) / 2
  const img = ctx.createImageData(W, H), depth = new Float32Array(W * H).fill(Infinity), owner = new Int32Array(W * H).fill(-1)
  const put = (i: number, color: Rgb, c: number) => { for (let j = 0; j < 3; j++) img.data[4 * i + j] = color[j] * c; img.data[4 * i + 3] = 255 }

  /** Colour of a face at a pixel: the board, the print, or the pattern read from its place on the blank. */
  const colourOf = ({ color, look, pitch, frame, ink }: SceneFace): Rgb | ((sx: number, sy: number) => Rgb) => {
    const plain = look.outside ? rgb(look.outside) : color
    if (!frame) return plain
    const o = cam(frame.o), x = cam(frame.x), y = cam(frame.y), det = (x[0] * y[1] - x[1] * y[0]) * k
    // A mirrored map means we look at the inside of the panel.
    if (det < 0) return look.inside ? rgb(look.inside) : color
    if (look.pattern === 'none' || !ink || det < 1e-6) return plain
    const accent = rgb(look.accent)
    return (sx, sy) => {
      const u = sx - o[0] * k - ox, v = sy - o[1] * k - oy, a = (u * y[1] - v * y[0]) / det, b = (v * x[0] - u * x[1]) / det
      return accentAt(look.pattern, ink.o[0] + a * ink.x[0] + b * ink.y[0], ink.o[1] + a * ink.x[1] + b * ink.y[1], pitch) ? accent : plain
    }
  }

  for (const [face, f] of seen.entries()) {
    const tint = colourOf(f.src)
    const loops = f.loops.map(l => l.map(([x, y, z]): P3 => [x * k + ox, y * k + oy, z * k]))
    // Newell normal: works for any flat polygon.
    let nx = 0, ny = 0, nz = 0
    loops[0].forEach((p, i, l) => { const q = l[(i + 1) % l.length]; nx += (p[1] - q[1]) * (p[2] + q[2]); ny += (p[2] - q[2]) * (p[0] + q[0]); nz += (p[0] - q[0]) * (p[1] + q[1]) })
    const n = Math.hypot(nx, ny, nz)
    if (n > 1e-6 && Math.abs(nz) / n > 1e-3) {
      const [px, py, pz] = loops[0][0], dx = -nx / nz, dy = -ny / nz
      const light = 0.3 + (0.05 * Math.abs(nx) + 0.7 * Math.abs(ny) + 0.45 * Math.abs(nz)) / n
      f.plane = { z: pz - dx * px - dy * py, dx, dy, light }
      const ys = loops[0].map(p => p[1])
      for (let y = Math.max(0, Math.ceil(Math.min(...ys) - 0.5)); y <= Math.min(H - 1, Math.max(...ys)); y++) {
        const cy = y + 0.5, xs: number[] = []
        for (const l of loops) l.forEach((p, i) => { const q = l[(i + 1) % l.length]; if (p[1] > cy !== q[1] > cy) xs.push(p[0] + ((cy - p[1]) / (q[1] - p[1])) * (q[0] - p[0])) })
        xs.sort((u, v) => u - v)
        for (let s = 0; s + 1 < xs.length; s += 2) for (let x = Math.max(0, Math.ceil(xs[s] - 0.5)); x + 0.5 <= xs[s + 1] && x < W; x++) {
          const z = pz + dx * (x + 0.5 - px) + dy * (cy - py), i = y * W + x
          if (z < depth[i]) { depth[i] = z; owner[i] = face; put(i, typeof tint === 'function' ? tint(x + 0.5, cy) : tint, light) }
        }
      }
    }
  }
  // Edges after the faces, nudged towards the viewer so they win on their own panel.
  // Dark print gets lighter edges and light print darker ones, or the panels would run together.
  const edgeOf = ({ look, color }: SceneFace): Rgb => {
    if (!look.outside) return color.map(v => v * 0.45) as Rgb
    const c = rgb(look.outside), dark = inkOn(c) === '#ffffff'
    return c.map(v => (dark ? v * 0.7 + 62 : v * 0.6)) as Rgb
  }
  const nudge = 0.003 * Math.max(W, H)
  for (const f of seen) if (f.edges) for (const l of f.loops) l.forEach((p, i) => {
    const edge = edgeOf(f.src)
    const q = l[(i + 1) % l.length], m = Math.ceil(Math.max(Math.abs(q[0] - p[0]), Math.abs(q[1] - p[1])) * k) || 1
    for (let j = 0; j <= m; j++) {
      const t = j / m, x = Math.round((p[0] + t * (q[0] - p[0])) * k + ox), y = Math.round((p[1] + t * (q[1] - p[1])) * k + oy)
      const z = (p[2] + t * (q[2] - p[2])) * k - nudge
      for (let a = 0; a < s; a++) for (let b = 0; b < s; b++) {
        const X = x + a, Y = y + b
        if (X >= 0 && Y >= 0 && X < W && Y < H && z <= depth[Y * W + X]) put(Y * W + X, edge, 1)
      }
    }
  })

  // Print on the outside. Each piece is a flat drawing, so one affine map puts it on a panel. It is
  // drawn aside, cut to the panel, and only the pixels where that panel is in view are taken over.
  const layer = document.createElement('canvas')
  layer.width = W; layer.height = H
  const pen = layer.getContext('2d', { willReadFrequently: true })
  if (pen) for (const [face, f] of seen.entries()) {
    const { src, plane } = f
    if (!plane || src.inner || !src.prints.length) continue
    const on = printOn(src, src.blank)
    if (!on) continue
    const flat = (p: Pt): Pt => { const c = cam(on(p)); return [c[0] * k + ox, c[1] * k + oy] }
    const o = flat([0, 0]), u = flat([1, 0]), v = flat([0, 1])
    // A mirrored map means we look at the inside of the panel.
    if ((u[0] - o[0]) * (v[1] - o[1]) - (u[1] - o[1]) * (v[0] - o[0]) <= 1e-9) continue
    const loops = f.loops.map(l => l.map(([x, y]): Pt => [x * k + ox, y * k + oy])), xs = loops[0].map(p => p[0]), ys = loops[0].map(p => p[1])
    const x0 = Math.max(0, Math.floor(Math.min(...xs))), y0 = Math.max(0, Math.floor(Math.min(...ys)))
    const w = Math.min(W, Math.ceil(Math.max(...xs))) - x0, h = Math.min(H, Math.ceil(Math.max(...ys))) - y0
    if (w < 1 || h < 1) continue
    pen.clearRect(x0, y0, w, h)
    pen.save()
    pen.beginPath()
    for (const l of loops) { l.forEach(([x, y], i) => (i ? pen.lineTo(x, y) : pen.moveTo(x, y))); pen.closePath() }
    pen.clip('evenodd')
    const ink = inkOn(src.look.outside ? rgb(src.look.outside) : src.color)
    for (const m of src.prints) {
      const p = flat(m.at([0, 0])), a = flat(m.at([1, 0])), b = flat(m.at([0, 1]))
      pen.setTransform(a[0] - p[0], a[1] - p[1], b[0] - p[0], b[1] - p[1], p[0], p[1])
      drawShapes(pen, m.shapes, ink)
    }
    pen.restore()
    const { data } = pen.getImageData(x0, y0, w, h)
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
      const j = 4 * (y * w + x), alpha = data[j + 3] / 255
      if (!alpha) continue
      const i = (y0 + y) * W + x0 + x
      if (owner[i] !== face) continue
      for (let c = 0; c < 3; c++) img.data[4 * i + c] = img.data[4 * i + c] * (1 - alpha) + data[j + c] * plane.light * alpha
    }
  }
  // The chosen side gets a frame, three screen pixels wide, on whatever part of it is in view.
  if (picked) seen.forEach((f, n) => {
    if (f.src.id !== picked) return
    for (const l of f.loops.slice(0, 1)) l.forEach((p, i) => {
      const q = l[(i + 1) % l.length], m = Math.ceil(Math.max(Math.abs(q[0] - p[0]), Math.abs(q[1] - p[1])) * k) || 1
      for (let j = 0; j <= m; j++) for (let a = -3 * s; a <= 3 * s; a++) for (let b = -3 * s; b <= 3 * s; b++) {
        const t = j / m, x = Math.round((p[0] + t * (q[0] - p[0])) * k + ox) + a, y = Math.round((p[1] + t * (q[1] - p[1])) * k + oy) + b
        if (x >= 0 && y >= 0 && x < W && y < H && owner[y * W + x] === n) put(y * W + x, FRAME, 1)
      }
    })
  })
  ctx.putImageData(img, 0, 0)
  const table = Math.min(...faces.flatMap(f => f.pts.map(p => p[2])))
  return { owner, shade: faces.filter(f => !f.inner).map(f => f.pts.map(([x, y]): Pt => { const c = cam([x, y, table]); return [c[0] * k + ox, c[1] * k + oy] })) }
}

/** Draws the scene finer than the canvas and scales it down, so edges are smooth, over a soft shadow. */
function show(ctx: CanvasRenderingContext2D, W: number, H: number, faces: SceneFace[], yaw: number, picked: string | undefined, s: number): Int32Array | null {
  ctx.clearRect(0, 0, W, H)
  if (!faces.length) return null
  const sheet = (w: number, h: number) => { const c = document.createElement('canvas'); c.width = w; c.height = h; return c }
  const fine = sheet(W * s, H * s), pen = fine.getContext('2d')
  if (!pen) return null
  const { owner, shade } = paint(pen, W * s, H * s, faces, yaw, picked, s)
  // A tiny drawing scaled up in two steps is a blur that every browser can do.
  const w = 44, h = Math.ceil((w * H) / W), dim = sheet(w, h), soft = sheet(w * 5, h * 5), a = dim.getContext('2d'), b = soft.getContext('2d')
  if (a && b) {
    a.setTransform(w / (W * s), 0, 0, h / (H * s), 0.2, 0.5)
    a.fillStyle = '#000'
    for (const l of shade) { a.beginPath(); l.forEach(([x, y], i) => (i ? a.lineTo(x, y) : a.moveTo(x, y))); a.fill() }
    b.imageSmoothingQuality = 'high'
    b.drawImage(dim, 0, 0, w * 5, h * 5)
    ctx.globalAlpha = 0.28
    ctx.imageSmoothingQuality = 'high'
    ctx.drawImage(soft, 0, 0, W, H)
    ctx.globalAlpha = 1
  }
  ctx.imageSmoothingEnabled = true
  ctx.imageSmoothingQuality = 'high'
  ctx.drawImage(fine, 0, 0, W, H)
  return owner
}

const NONE: never[] = []

export function FoldView({ parts, color, look = PLAIN, fold = 1, open = true, yaw = 32, width, height, label, prints = NONE, picked, onPick, onYaw }: {
  parts: Part[]; color: Rgb; look?: Look; fold?: number; open?: boolean; yaw?: number
  width: number; height: number
  /** Leave out when the text next to the picture already names it. */
  label?: string
  prints?: Placed[]
  picked?: string; onPick?: (id: string) => void; onYaw?: (yaw: number) => void
}) {
  const faces = useMemo(() => {
    const f = foldParts(parts, fold, open), all = f.flatMap(x => x.pts)
    const span = Math.max(...[0, 1, 2].map(i => Math.max(...all.map(p => p[i])) - Math.min(...all.map(p => p[i]))))
    return dress(f, parts, color, look, span, prints)
  }, [parts, color, look, fold, open, prints])
  return <SceneView faces={faces} yaw={yaw} width={width} height={height} label={label} picked={picked} onPick={onPick} onYaw={onYaw} />
}

/** Any faces that already know their board and design. */
export function SceneView({ faces, yaw = 32, width, height, label, picked, onPick, onYaw }: {
  faces: SceneFace[]; yaw?: number; width: number; height: number; label?: string
  /** Face id of the framed side, and what a click on a side does. The keyboard way is the list of sides. */
  picked?: string; onPick?: (id: string) => void
  /** Dragging turns the package. The keyboard way is the slider. */
  onYaw?: (yaw: number) => void
}) {
  const ref = useRef<HTMLCanvasElement>(null), hit = useRef<{ owner: Int32Array | null; s: number }>({ owner: null, s: 1 })
  const last = useRef(0), drag = useRef<{ x: number; yaw: number; moved: boolean } | null>(null)
  useEffect(() => {
    const ctx = ref.current?.getContext('2d')
    if (!ctx) return
    const draw = (s: number) => { hit.current = { owner: show(ctx, width, height, faces, yaw, picked, s), s } }
    // Coarse while something is moving, fine once it rests.
    const busy = performance.now() - last.current < 250
    if (!busy) draw(2)
    else draw(1)
    last.current = performance.now()
    if (!busy) return
    const t = setTimeout(() => draw(2), 160)
    return () => clearTimeout(t)
  }, [faces, yaw, width, height, picked])
  const click = (e: React.MouseEvent<HTMLCanvasElement>) => {
    if (drag.current?.moved) return
    const { owner, s } = hit.current, r = e.currentTarget.getBoundingClientRect()
    const x = Math.floor(((e.clientX - r.left) / r.width) * width * s), y = Math.floor(((e.clientY - r.top) / r.height) * height * s), n = owner?.[y * width * s + x] ?? -1
    const face = faces[n]
    if (face) onPick?.(face.id)
  }
  return <canvas ref={ref} width={width} height={height} className={`h-auto w-full ${onYaw ? 'cursor-grab touch-pan-y active:cursor-grabbing' : onPick ? 'cursor-pointer' : ''}`} onClick={onPick && click}
                 {...(onYaw && {
                   onPointerDown: e => { drag.current = { x: e.clientX, yaw, moved: false }; e.currentTarget.setPointerCapture(e.pointerId) },
                   onPointerMove: e => {
                     const d = drag.current
                     if (!d || !e.buttons) return
                     const by = e.clientX - d.x
                     if (Math.abs(by) > 4) d.moved = true
                     if (d.moved) onYaw(((((Math.round(d.yaw - by * 0.5) + 180) % 360) + 360) % 360) - 180)
                   },
                 } satisfies React.CanvasHTMLAttributes<HTMLCanvasElement>)} {...(label ? { role: 'img', 'aria-label': label } : { 'aria-hidden': true })} />
}
