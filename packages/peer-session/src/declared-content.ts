/**
 * Which entries this device could fold: those whose declared content (`declaredContent`) it holds whole.
 * It puts no other into a batch and votes for none. A signed batch then says that enough members hold the
 * content too, so whoever comes later finds it with them, even if its author never shows up again. Without
 * this an entry that names a program nobody has would stop every fold of the domain for good.
 * What is missing is looked for until it comes.
 */
import type { ContentAddressedStore } from '@chronolog/records'

/** The first wait before looking again for content nobody gave; each wait is twice the last. */
const FIRST_WAIT_MS = 500
const LONGEST_WAIT_MS = 30_000
/** Entries whose content is asked for at once. */
const AT_ONCE = 8
const NODES_AT_ONCE = 32

export interface DeclaredContentHost {
  /** Where content lies; undefined on a device that keeps none. */
  readonly cas: () => ContentAddressedStore | undefined
  /** Ask the service and the peers for `roots` and all they link. */
  readonly fetch: (roots: readonly string[], signal: AbortSignal) => Promise<unknown>
  /** The content of an entry of `domain` came. */
  readonly came: (domain: string) => void
}

interface Wanted {
  readonly domain: string
  readonly roots: readonly string[]
  waitMs: number
  timer: ReturnType<typeof setTimeout> | null
  /** Whether it is being looked for now. */
  busy: boolean
}

export class DeclaredContent {
  readonly #host: DeclaredContentHost
  readonly #held = new Set<string>()
  readonly #wanted = new Map<string, Wanted>()
  readonly #stop = new AbortController()
  readonly #queue: { readonly name: string; readonly wanted: Wanted }[] = []
  #running = 0
  /** Looks into the own store that are under way. */
  readonly #looks = new Set<Promise<unknown>>()

  constructor(host: DeclaredContentHost) { this.#host = host }

  /** Whether the content of this entry is here, as far as this device has looked. It starts to look for it if not. */
  holds(domain: string, id: string, roots: () => readonly string[]): boolean {
    const name = `${domain}/${id}`
    if (this.#held.has(name)) return true
    if (this.#wanted.has(name) || this.#stop.signal.aborted) return false
    const named = roots()
    if (named.length === 0) { this.#held.add(name); return true }
    const wanted: Wanted = { domain, roots: named, waitMs: FIRST_WAIT_MS, timer: null, busy: true }
    this.#wanted.set(name, wanted)
    const look = this.#look(name, wanted).then(here => { if (!here) this.#ask(name, wanted) })
    this.#looks.add(look)
    void look.finally(() => this.#looks.delete(look))
    return false
  }

  /** Once the own store has been looked through for all that was asked about so far. */
  async looked(): Promise<void> { while (this.#looks.size > 0) await Promise.all(this.#looks) }

  /** Somebody new may have it: look for all that is missing now. */
  again(): void {
    for (const [name, wanted] of this.#wanted) if (!wanted.busy) this.#ask(name, wanted)
  }

  close(): void {
    this.#stop.abort()
    for (const { timer } of this.#wanted.values()) if (timer !== null) clearTimeout(timer)
    this.#wanted.clear()
    this.#queue.length = 0
  }

  #ask(name: string, wanted: Wanted): void {
    if (this.#stop.signal.aborted) return
    if (wanted.timer !== null) clearTimeout(wanted.timer)
    wanted.timer = null
    wanted.busy = true
    this.#queue.push({ name, wanted })
    this.#next()
  }

  #next(): void {
    while (this.#running < AT_ONCE && this.#queue.length > 0) {
      const { name, wanted } = this.#queue.shift()!
      this.#running += 1
      // Each entry alone: one whose content nobody has must not hold up the others
      void Promise.resolve(this.#host.fetch(wanted.roots, this.#stop.signal)).catch(() => undefined)
        .then(() => this.#look(name, wanted)).then(here => {
          this.#running -= 1
          this.#next()
          if (here || this.#stop.signal.aborted) return
          wanted.busy = false
          wanted.timer = setTimeout(() => this.#ask(name, wanted), wanted.waitMs)
          ;(wanted.timer as { unref?: () => void }).unref?.()
          wanted.waitMs = Math.min(wanted.waitMs * 2, LONGEST_WAIT_MS)
        })
    }
  }

  async #look(name: string, wanted: Wanted): Promise<boolean> {
    const cas = this.#host.cas()
    if (cas === undefined || !await heldWhole(cas, wanted.roots, this.#stop.signal).catch(() => false) || !this.#wanted.delete(name)) return false
    this.#held.add(name)
    this.#host.came(wanted.domain)
    return true
  }
}

/** Whether `cas` holds `roots` and all they link. */
async function heldWhole(cas: ContentAddressedStore, roots: readonly string[], signal: AbortSignal): Promise<boolean> {
  const seen = new Set(roots), way = [...seen]
  while (way.length > 0) {
    if (signal.aborted) return false
    for (const node of await cas.getMany(way.splice(-NODES_AT_ONCE), 'public', { view: true })) {
      if (node === null) return false
      for (const link of node.links) if (!seen.has(link)) { seen.add(link); way.push(link) }
    }
  }
  return true
}
