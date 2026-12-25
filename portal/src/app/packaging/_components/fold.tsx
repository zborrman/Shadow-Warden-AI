'use client'
// Draws folded packages on a canvas with a small depth buffer: flat panels only, so every
// pixel row of a panel is filled between its edges and compared with what is already there.
import { useEffect, useRef } from 'react'
import type { Placed } from '@/lib/packMarks'
import { foldParts, type Face, type Part, type Pt, type V3, type Zone } from '@/lib/packStyles'

type P3 = [number, number, number]

function paint(ctx: CanvasRenderingContext2D, W: number, H: number, faces: Face[], color: [number, number, number], yaw: number, marks: Placed[], zones: Zone[]) {
  const a = (yaw * Math.PI) / 180, e = (28 * Math.PI) / 180
  // Camera in front (-y) and above. Depth grows away from the viewer.
  const cam = ([x, y, z]: V3): P3 => {
    const u = x * Math.cos(a) + y * Math.sin(a), v = -x * Math.sin(a) + y * Math.cos(a)
    return [u, -(z * Math.cos(e) + v * Math.sin(e)), v * Math.cos(e) - z * Math.sin(e)]
  }
  const flatAll = faces.flatMap(f => f.pts), span = Math.max(...[0, 1, 2].map(i => Math.max(...flatAll.map(p => p[i])) - Math.min(...flatAll.map(p => p[i]))))
  // Hidden tabs move a little inwards, or their edges would show through the wall in front.
  const sink = (f: Face) => {
    if (!f.inner || !f.frame) return cam
    const { x, y } = f.frame, d = span * 0.012
    const n = [x[1] * y[2] - x[2] * y[1], x[2] * y[0] - x[0] * y[2], x[0] * y[1] - x[1] * y[0]]
    return (p: V3) => cam([p[0] + n[0] * d, p[1] + n[1] * d, p[2] + n[2] * d])
  }
  const seen = faces.map(f => ({ loops: [f.pts, ...f.holes].map(l => l.map(sink(f))), edges: f.edges }))
  const all = seen.flatMap(f => f.loops[0])
  const lo = [0, 1].map(k => Math.min(...all.map(p => p[k]))), hi = [0, 1].map(k => Math.max(...all.map(p => p[k])))
  const k = Math.min((W * 0.9) / Math.max(hi[0] - lo[0], 1), (H * 0.9) / Math.max(hi[1] - lo[1], 1))
  const ox = W / 2 - (k * (lo[0] + hi[0])) / 2, oy = H / 2 - (k * (lo[1] + hi[1])) / 2
  const img = ctx.createImageData(W, H), depth = new Float32Array(W * H).fill(Infinity)
  const put = (i: number, c: number) => { for (let j = 0; j < 3; j++) img.data[4 * i + j] = color[j] * c; img.data[4 * i + 3] = 255 }

  for (const f of seen) {
    const loops = f.loops.map(l => l.map(([x, y, z]): P3 => [x * k + ox, y * k + oy, z * k]))
    // Newell normal: works for any flat polygon.
    let nx = 0, ny = 0, nz = 0
    loops[0].forEach((p, i, l) => { const q = l[(i + 1) % l.length]; nx += (p[1] - q[1]) * (p[2] + q[2]); ny += (p[2] - q[2]) * (p[0] + q[0]); nz += (p[0] - q[0]) * (p[1] + q[1]) })
    const n = Math.hypot(nx, ny, nz)
    if (n > 1e-6 && Math.abs(nz) / n > 1e-3) {
      const [px, py, pz] = loops[0][0], dx = -nx / nz, dy = -ny / nz
      const light = 0.3 + (0.05 * Math.abs(nx) + 0.7 * Math.abs(ny) + 0.45 * Math.abs(nz)) / n
      const ys = loops[0].map(p => p[1])
      for (let y = Math.max(0, Math.ceil(Math.min(...ys) - 0.5)); y <= Math.min(H - 1, Math.max(...ys)); y++) {
        const cy = y + 0.5, xs: number[] = []
        for (const l of loops) l.forEach((p, i) => { const q = l[(i + 1) % l.length]; if (p[1] > cy !== q[1] > cy) xs.push(p[0] + ((cy - p[1]) / (q[1] - p[1])) * (q[0] - p[0])) })
        xs.sort((u, v) => u - v)
        for (let s = 0; s + 1 < xs.length; s += 2) for (let x = Math.max(0, Math.ceil(xs[s] - 0.5)); x + 0.5 <= xs[s + 1] && x < W; x++) {
          const z = pz + dx * (x + 0.5 - px) + dy * (cy - py), i = y * W + x
          if (z < depth[i]) { depth[i] = z; put(i, light) }
        }
      }
    }
  }
  // Edges after the faces, nudged towards the viewer so they win on their own panel.
  const nudge = 0.003 * Math.max(W, H)
  for (const f of seen) if (f.edges) for (const l of f.loops) l.forEach((p, i) => {
    const q = l[(i + 1) % l.length], m = Math.ceil(Math.max(Math.abs(q[0] - p[0]), Math.abs(q[1] - p[1])) * k) || 1
    for (let j = 0; j <= m; j++) {
      const t = j / m, x = Math.round((p[0] + t * (q[0] - p[0])) * k + ox), y = Math.round((p[1] + t * (q[1] - p[1])) * k + oy)
      if (x < 0 || y < 0 || x >= W || y >= H) continue
      if ((p[2] + t * (q[2] - p[2])) * k - nudge <= depth[y * W + x]) put(y * W + x, 0.38)
    }
  })
  ctx.putImageData(img, 0, 0)

  // Print on the outside: each mark is a flat drawing, so one affine map puts it on its panel.
  for (const m of marks) {
    const z = zones[m.zone], face = z?.toPanel && faces.find(f => f.part === z.part && f.panel === z.panel)
    if (!face || !face.frame || !z.toPanel) continue
    const { o, x, y } = face.frame, toPanel = z.toPanel
    const show = (p: Pt): P3 => {
      const [a, b] = toPanel(m.at(p)), c = cam([o[0] + a * x[0] + b * y[0], o[1] + a * x[1] + b * y[1], o[2] + a * x[2] + b * y[2]])
      return [c[0] * k + ox, c[1] * k + oy, c[2] * k]
    }
    const p = show([0, 0]), u = show([1, 0]), v = show([0, 1])
    const t = [u[0] - p[0], u[1] - p[1], v[0] - p[0], v[1] - p[1]] as const
    // A mirrored map means we look at the inside of the panel.
    if (t[0] * t[3] - t[1] * t[2] <= 0) continue
    const seenAt = ([[20, 20], [50, 50], [20, 80]] as Pt[]).filter(q => {
      const [sx, sy, sz] = show(q), i = Math.round(sy) * W + Math.round(sx)
      return sx >= 0 && sy >= 0 && sx < W && sy < H && sz - nudge <= depth[i]
    }).length
    if (seenAt < 2) continue
    ctx.save()
    ctx.setTransform(t[0], t[1], t[2], t[3], p[0], p[1])
    ctx.fillStyle = ctx.strokeStyle = '#1c1917'
    ctx.textAlign = 'center'
    for (const s of m.shapes) {
      if (s.k === 'text') { ctx.font = `600 ${s.size}px Arial, sans-serif`; ctx.fillText(s.text, s.x, s.y); continue }
      ctx.beginPath()
      s.pts.forEach(([a, b], i) => (i ? ctx.lineTo(a, b) : ctx.moveTo(a, b)))
      if (s.k === 'fill') ctx.fill()
      else { if (s.closed) ctx.closePath(); ctx.lineWidth = s.w; ctx.stroke() }
    }
    ctx.restore()
  }
}

const NONE: never[] = []

export function FoldView({ parts, color, fold = 1, open = true, yaw = 32, width, height, label, marks = NONE, zones = NONE }: {
  parts: Part[]; color: [number, number, number]; fold?: number; open?: boolean; yaw?: number
  width: number; height: number
  /** Leave out when the text next to the picture already names it. */
  label?: string
  marks?: Placed[]; zones?: Zone[]
}) {
  const ref = useRef<HTMLCanvasElement>(null)
  useEffect(() => {
    const ctx = ref.current?.getContext('2d')
    if (ctx) paint(ctx, width, height, foldParts(parts, fold, open), color, yaw, marks, zones)
  }, [parts, color, fold, open, yaw, width, height, marks, zones])
  return <canvas ref={ref} width={width} height={height} className="h-auto w-full" {...(label ? { role: 'img', 'aria-label': label } : { 'aria-hidden': true })} />
}
