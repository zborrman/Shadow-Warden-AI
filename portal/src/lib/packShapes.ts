// Our own ornaments for package designs, drawn 100 units high with y pointing down. Plain vector
// outlines, so the preview, the print side and the PDF stay sharp at any size.
import type { Shape } from './packMarks'
import type { Pt } from './packStyles'

export type Ornament = {
  id: string; name: string
  /** Width when it is 100 high. */
  w: number
  /** The seller may set its width apart from its height. */
  stretch?: boolean
  art: (w: number) => Shape[]
}

const F = (pts: Pt[]): Shape => ({ k: 'fill', pts })
const L = (w: number, pts: Pt[], closed = false): Shape => ({ k: 'line', pts, w, closed })
const box = (x0: number, y0: number, x1: number, y1: number): Pt[] => [[x0, y0], [x1, y0], [x1, y1], [x0, y1]]
/** Part of an ellipse, turned by `tilt` degrees. */
const oval = (cx: number, cy: number, rx: number, ry: number, tilt = 0, from = 0, to = 360, n = 40): Pt[] =>
  Array.from({ length: n + 1 }, (_, i): Pt => {
    const a = ((from + ((to - from) * i) / n) * Math.PI) / 180, t = (tilt * Math.PI) / 180, x = rx * Math.cos(a), y = ry * Math.sin(a)
    return [cx + x * Math.cos(t) - y * Math.sin(t), cy + x * Math.sin(t) + y * Math.cos(t)]
  })
const polar = (cx: number, cy: number, r: number, deg: number): Pt => [cx + r * Math.cos((deg * Math.PI) / 180), cy + r * Math.sin((deg * Math.PI) / 180)]
/** A pointed leaf from one point to another. */
const leaf = ([x0, y0]: Pt, [x1, y1]: Pt, fat: number): Pt[] => {
  const n = 12, dx = x1 - x0, dy = y1 - y0
  const side = (s: number) => Array.from({ length: n + 1 }, (_, i): Pt => { const t = i / n, b = s * fat * Math.sin(Math.PI * t) ** 0.8; return [x0 + dx * t - dy * b, y0 + dy * t + dx * b] })
  return [...side(1), ...side(-1).reverse()]
}
const star = (cx: number, cy: number, R: number, r: number, n: number): Pt[] => Array.from({ length: 2 * n }, (_, i) => polar(cx, cy, i % 2 ? r : R, -90 + (180 * i) / n))
/** The same scatter every time, so preview and file agree. */
const spread = (n: number) => { const f = (v: number) => v - Math.floor(v); return Array.from({ length: n }, (_, i): [number, number, number] => [f(0.5 + i * 0.754877666), f(0.5 + i * 0.569840291), f(i * 0.618034)]) }
/** A shape as wide as its panel whose upper edge is a curve. */
const ground = (w: number, top: (t: number) => number): Shape[] => [F([[0, 100], ...Array.from({ length: 81 }, (_, i): Pt => [(w * i) / 80, top(i / 80)]), [w, 100]])]

export const ORNAMENTS: Ornament[] = [
  { id: 'bar', name: 'Colour block', w: 300, stretch: true, art: w => [F(box(0, 0, w, 100))] },
  { id: 'rule', name: 'Fine line', w: 500, stretch: true, art: w => [F(box(0, 44, w, 56))] },
  { id: 'frame', name: 'Frame', w: 140, stretch: true, art: w => [L(1.2, box(0.6, 0.6, w - 0.6, 99.4), true)] },
  { id: 'double', name: 'Double frame', w: 140, stretch: true, art: w => [L(1.6, box(0.8, 0.8, w - 0.8, 99.2), true), L(0.6, box(3.6, 3.6, w - 3.6, 96.4), true)] },
  { id: 'disc', name: 'Circle', w: 100, art: () => [F(oval(50, 50, 50, 50))] },
  { id: 'ring', name: 'Ring', w: 100, art: () => [L(2.4, oval(50, 50, 48.5, 48.5, 0, 0, 351), true)] },
  { id: 'seal', name: 'Seal', w: 100, art: () => [F(Array.from({ length: 145 }, (_, i) => polar(50, 50, 47.5 + 2.4 * Math.cos((i / 144) * 2 * Math.PI * 24), i * 2.5)))] },
  { id: 'arch', name: 'Arch', w: 70, art: () => [F([[0, 100], ...oval(35, 35, 35, 35, 0, 180, 360), [70, 100]])] },
  { id: 'waves', name: 'Waves', w: 300, stretch: true, art: w => { const n = Math.max(1, Math.round(w / 110)); return ground(w, t => 14 - 13 * Math.cos(t * 2 * Math.PI * n)) } },
  { id: 'hills', name: 'Hills', w: 300, stretch: true, art: w => ground(w, t => 34 - 22 * Math.sin(t * 5.2 + 0.4) - 11 * Math.sin(t * 11 + 1)) },
  { id: 'peaks', name: 'Mountains', w: 300, stretch: true, art: w => [F([[0, 100], [0, 62], [w * 0.16, 30], [w * 0.29, 56], [w * 0.5, 1], [w * 0.68, 50], [w * 0.8, 26], [w, 66], [w, 100]])] },
  { id: 'confetti', name: 'Confetti', w: 140, stretch: true, art: w => spread(Math.round(Math.min(90, 26 + w * 0.22))).map(([a, b, c], i) => {
    const x = 4 + a * (w - 8), y = 4 + b * 92
    return F(i % 3 === 0 ? oval(x, y, 1.7, 1.7, 0, 0, 360, 14) : i % 3 === 1 ? oval(x, y, 2.9, 0.75, c * 180, 0, 360, 4) : star(x, y, 2.6, 1.1, 4))
  }) },
  { id: 'sprig', name: 'Sprig', w: 66, art: () => [L(2, [[33, 99], [33, 24]]), F(leaf([33, 28], [33, 0], 0.24)),
    ...[82, 64, 46].flatMap((y, i) => [-1, 1].map(s => F(leaf([33, y], [33 + s * (32 - 4 * i), y - 21 + i], 0.2))))] },
  { id: 'leaf', name: 'Leaf', w: 74, art: () => {
    // Two halves with a vein between them that closes at both tips.
    const half = leaf([8, 94], [66, 6], 0.27), mid = half.length / 2
    const open = (s: number) => ([x, y]: Pt, i: number): Pt => { const g = 1.6 * s * Math.sin((Math.PI * i) / (mid - 1)); return [x + g, y + 0.66 * g] }
    const vein = (s: number) => Array.from({ length: mid }, (_, i): Pt => { const t = i / (mid - 1); return open(s)([8 + 58 * t, 94 - 88 * t], i) })
    return [F([...half.slice(0, mid).map(open(1)), ...vein(1).reverse()]), F([...half.slice(mid).map(open(-1)), ...vein(-1)]), L(2.4, [[2, 99], [9, 92]])]
  } },
  { id: 'bean', name: 'Coffee bean', w: 76, art: () => {
    // Two halves with an S-shaped gap between them.
    const at = (s: number, off: number): Pt => { const t = -1 + 2 * s, x = 9 * Math.sin(t * Math.PI) + off, y = 47 * t; return turn([x, y]) }
    const turn = ([x, y]: Pt): Pt => { const a = 0.42; return [38 + x * Math.cos(a) - y * Math.sin(a), 50 + x * Math.sin(a) + y * Math.cos(a)] }
    const rim = (s: number) => Array.from({ length: 25 }, (_, i): Pt => { const a = (Math.PI * i) / 24; return turn([s * 32 * Math.sin(a), 48 * Math.cos(a)]) })
    const seam = (off: number) => Array.from({ length: 25 }, (_, i) => at(i / 24, off))
    return [F([...rim(-1), ...seam(-2.4)]), F([...rim(1), ...seam(2.4)])]
  } },
  { id: 'cup', name: 'Cup', w: 104, art: () => [F([[8, 40], [78, 40], [75, 70], ...oval(43, 70, 32, 22, 0, 0, 180), [11, 70]]), L(5, oval(79, 56, 14, 12, 0, -85, 95)), F(box(2, 95, 84, 100)),
    ...[28, 43, 58].map(x => L(3.5, Array.from({ length: 13 }, (_, i): Pt => [x + 4 * Math.sin((i / 12) * 2 * Math.PI), 4 + (26 * i) / 12])))] },
  { id: 'flower', name: 'Flower', w: 100, art: () => [...Array.from({ length: 8 }, (_, i) => { const [x, y] = polar(50, 50, 31, i * 45); return F(oval(x, y, 18, 9.5, i * 45)) }), F(oval(50, 50, 9, 9))] },
  { id: 'citrus', name: 'Citrus slice', w: 100, art: () => [L(4, oval(50, 50, 47.5, 47.5, 0, 0, 351), true), ...Array.from({ length: 8 }, (_, i) => F([polar(50, 50, 7, i * 45 + 22.5), ...Array.from({ length: 7 }, (_, j) => polar(50, 50, 39, i * 45 + 5 + j * 5.8))]))] },
  { id: 'drop', name: 'Drop', w: 66, art: () => [F([[33, 0], ...oval(33, 66, 32, 33, 0, -28, 208)])] },
  { id: 'flame', name: 'Flame', w: 62, art: () => [F([[33, 0], [38, 18], [50, 34], [58, 52], [60, 68], [54, 84], [43, 95], [31, 100], [18, 95], [7, 84], [2, 68], [5, 52], [14, 40], [18, 50], [24, 34], [29, 16]])] },
  { id: 'sun', name: 'Sun', w: 100, art: () => [F(oval(50, 50, 24, 24)), ...Array.from({ length: 12 }, (_, i) => F([polar(50, 50, 31, i * 30 - 4), polar(50, 50, 49, i * 30), polar(50, 50, 31, i * 30 + 4)]))] },
  { id: 'star', name: 'Star', w: 100, art: () => [F(star(50, 53, 52, 21, 5).map(([x, y]): Pt => [x, Math.max(1, y)]))] },
  { id: 'spark', name: 'Sparkle', w: 100, art: () => [F(star(50, 50, 49, 9, 4)), F(star(83, 17, 14, 3.2, 4)), F(star(16, 82, 11, 2.6, 4))] },
  { id: 'heart', name: 'Heart', w: 110, art: () => [F(Array.from({ length: 61 }, (_, i): Pt => { const t = (i / 60) * 2 * Math.PI; return [55 + 3.4 * 16 * Math.sin(t) ** 3, 42 - 3.45 * (13 * Math.cos(t) - 5 * Math.cos(2 * t) - 2 * Math.cos(3 * t) - Math.cos(4 * t))] }))] },
  { id: 'snow', name: 'Snowflake', w: 88, art: () => Array.from({ length: 6 }, (_, i) => i * 60 - 90).flatMap(a => [L(3.4, [[44, 50], polar(44, 50, 49, a)]),
    ...[22, 35].flatMap(r => [-1, 1].map(s => { const p = polar(44, 50, r, a), q = polar(0, 0, 12, a + s * 55); return L(3, [p, [p[0] + q[0], p[1] + q[1]]]) }))]) },
  { id: 'bow', name: 'Ribbon bow', w: 134, art: () => [F([[60, 38], [38, 12], [14, 4], [3, 18], [4, 44], [20, 56], [42, 50]]), F([[74, 38], [96, 12], [120, 4], [131, 18], [130, 44], [114, 56], [92, 50]]),
    F(oval(67, 43, 10, 11)), F([[59, 53], [68, 57], [52, 100], [40, 86], [26, 92]]), F([[75, 53], [66, 57], [82, 100], [94, 86], [108, 92]])] },
  { id: 'gem', name: 'Gem', w: 116, art: () => [L(3.6, [[26, 3], [90, 3], [113, 34], [58, 97], [3, 34]], true), L(3, [[3, 34], [113, 34]]), L(3, [[26, 3], [40, 34], [58, 97], [76, 34], [90, 3]]), L(3, [[40, 34], [58, 3], [76, 34]])] },
  { id: 'paw', name: 'Paw', w: 104, art: () => [F([[52, 46], [66, 52], [80, 70], [82, 86], [72, 97], [52, 92], [32, 97], [22, 86], [24, 70], [38, 52]]), F(oval(14, 46, 10, 15, -22)), F(oval(37, 20, 11, 17, -8)), F(oval(67, 20, 11, 17, 8)), F(oval(90, 46, 10, 15, 22))] },
  { id: 'bolt', name: 'Lightning', w: 60, art: () => [F([[38, 0], [2, 56], [27, 56], [18, 100], [58, 38], [32, 38]])] },
  { id: 'rocket', name: 'Rocket', w: 70, art: () => [F([[35, 0], [48, 16], [53, 36], [53, 70], [17, 70], [17, 36], [22, 16]]), F([[14, 46], [14, 72], [1, 84], [2, 64]]), F([[56, 46], [56, 72], [69, 84], [68, 64]]), F([[24, 75], [46, 75], [35, 100]])] },
]
export const ornament = (id: string): Ornament => ORNAMENTS.find(o => o.id === id) ?? ORNAMENTS[0]
export const WIDE_MIN = 10, WIDE_MAX = 5000
