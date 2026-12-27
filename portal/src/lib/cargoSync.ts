// Keeps the Cargo Documents book on the server. Rules that protect the seller's work:
// nothing is sent before a load has succeeded, a save names the revision it started from, and a copy
// changed elsewhere is never overwritten. The tab holds the book in memory only. No network code here:
// cargoStore.ts passes it in, and e2e/cargo-docs.test.mjs tests this file without a browser.
import type { Book } from './cargoDocs'

export type Status =
  | 'loading' | 'failed' | 'forbidden' | 'unreadable'            // there is no book to show
  | 'saved' | 'waiting' | 'saving' | 'offline'                   // edits reach the server by themselves
  | 'refused' | 'conflict'                                       // edits stay on the screen until the seller acts
/** Why there is no book, in the words both screens use. */
export const NO_BOOK: Partial<Record<Status, string>> = {
  loading: 'Loading…',
  failed: 'Your saved shipments did not load, so nothing can be changed yet.',
  forbidden: 'Your shipments hold company and bank details, so only an owner or admin of the account can open them.',
  unreadable: 'Your saved shipments could not be read. They have not been changed. Contact support.',
}
export type Snapshot = { book: Book | null; status: Status; dirty: boolean }
type Kept = { owner: string; revision: number; book: unknown }
export type Wire = {
  load: () => Promise<Kept>
  save: (body: { owner: string; revision: number; book: Book }) => Promise<{ revision: number }>
  read: (raw: unknown) => Book | null
  blank: () => Book
  /** Asks the seller whether signing out may lose edits that could not be saved. */
  discard: () => boolean
}

const EMPTY: Snapshot = { book: null, status: 'loading', dirty: false }
const content = (b: unknown) => { const { projects, shipments, containers } = (b ?? {}) as Partial<Book>; return JSON.stringify([projects, shipments, containers]) }
/** A short mark of a book's content, so that many unanswered saves can be remembered without their text. */
function mark(b: unknown): string {
  const text = content(b)
  let a = 0xdeadbeef, c = 0x41c6ce57
  for (let i = 0; i < text.length; i++) { const n = text.charCodeAt(i); a = Math.imul(a ^ n, 2654435761); c = Math.imul(c ^ n, 1597334677) }
  return `${text.length}.${a >>> 0}.${c >>> 0}`
}
type Refusal = { status?: number; data?: { detail?: { error?: string } } }
const refusal = (e: unknown): Refusal => (e as { response?: Refusal } | null)?.response ?? {}

export class CargoSync {
  private snap = EMPTY
  private owner = ''
  private revision = 0
  private life = 0 // moves on when the book is dropped or loaded again: answers from before are ignored
  private timer: ReturnType<typeof setTimeout> | undefined
  private busy: Promise<void> | null = null
  private unsure = new Set<string>() // saves on top of this revision whose answers never came: the server may have one
  private listeners = new Set<() => void>()
  constructor(private wire: Wire, private pause = 1200, private retry = 15_000, private patience = 5000) {}

  get = () => this.snap
  empty = () => EMPTY
  subscribe = (f: () => void) => { this.listeners.add(f); return () => { this.listeners.delete(f) } }
  private set(next: Partial<Snapshot>) { this.snap = { ...this.snap, ...next }; this.listeners.forEach(f => f()) }

  /** The screen opened: unsaved edits from before are kept, otherwise the saved copy is read afresh. */
  open = (): Promise<void> => (this.snap.dirty ? this.flush() : this.load())

  load = async (): Promise<void> => {
    this.drop()
    const life = this.life
    try {
      const kept = await this.wire.load()
      if (life !== this.life) return
      const book = kept.book === null ? this.wire.blank() : this.wire.read(kept.book)
      if (!book) { this.set({ status: 'unreadable' }); return }
      this.owner = kept.owner
      this.revision = kept.revision
      this.set({ book, status: 'saved' })
    } catch (e) {
      if (life === this.life) this.set({ status: refusal(e).status === 403 ? 'forbidden' : 'failed' })
    }
  }

  edit = (f: (b: Book) => Book): void => {
    const { book, status } = this.snap
    if (!book) return
    const next = f(book)
    if (next === book) return
    // Which shipment is open is not worth a save: two tabs would collide by only looking.
    if (next.projects === book.projects && next.shipments === book.shipments && next.containers === book.containers) { this.set({ book: next }); return }
    this.set({ book: next, dirty: true, status: status === 'conflict' || status === 'saving' ? status : 'waiting' })
    if (status !== 'conflict') this.later(this.pause)
  }

  private later(ms: number) {
    clearTimeout(this.timer)
    this.timer = setTimeout(() => { void this.flush() }, ms)
  }

  /** Saves now what is not saved yet. Never rejects. */
  flush = (): Promise<void> => {
    if (this.busy) return this.busy
    clearTimeout(this.timer)
    if (!this.snap.dirty || this.snap.status === 'conflict' || this.snap.status === 'refused') return Promise.resolve()
    const run: Promise<void> = this.save().finally(() => { if (this.busy === run) this.busy = null })
    this.busy = run
    return run
  }

  private async save(): Promise<void> {
    const life = this.life, book = this.snap.book!
    this.set({ status: 'saving' })
    const done = (revision: number) => {
      this.revision = revision
      this.unsure.clear()
      const more = content(this.snap.book) !== content(book)
      this.set({ dirty: more, status: more ? 'waiting' : 'saved' })
      if (more) this.later(this.pause)
    }
    try {
      const { revision } = await this.wire.save({ owner: this.owner, revision: this.revision, book })
      if (life === this.life) done(revision)
    } catch (e) {
      if (life !== this.life) return
      const { status, data } = refusal(e)
      if (status === 409 && data?.detail?.error === 'other_account') return this.load()
      if (status === 409) {
        // Perhaps our own save arrived and only its answer was lost.
        const kept = this.unsure.size ? await this.wire.load().catch(() => null) : null
        if (life !== this.life) return
        if (kept?.owner === this.owner && this.unsure.has(mark(kept.book))) {
          this.revision = kept.revision
          this.unsure.clear()
          this.set({ status: 'waiting' })
          this.later(0)
          return
        }
        this.set({ status: 'conflict' })
      } else if (status === 413 || status === 422 || status === 403) {
        this.set({ status: 'refused' })
      } else {
        if (!status || status >= 500) this.unsure.add(mark(book))
        this.set({ status: 'offline' })
        this.later(this.retry)
      }
    }
  }

  /** Signing out: one last save, then nothing of the book stays in this tab. When edits are still not
   *  saved, the seller decides: false means stay signed in, with the edits on the screen. */
  leave = async (): Promise<boolean> => {
    const last = async () => {
      await this.flush()
      if (this.snap.status === 'waiting') await this.flush()
    }
    // Bounded: a server that does not answer keeps nobody waiting.
    await Promise.race([last(), new Promise(r => setTimeout(r, this.patience))])
    if (this.snap.dirty && !this.wire.discard()) return false
    this.drop()
    return true
  }

  drop = (): void => {
    clearTimeout(this.timer)
    this.life += 1
    this.busy = null
    this.unsure.clear()
    this.owner = ''
    this.revision = 0
    this.set(EMPTY)
  }
}
