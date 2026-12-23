/**
 * Which entries this device could fold: those whose declared content (`declaredContent`) it holds whole.
 * It puts no other into a batch and votes for none. A signed batch then says that enough members hold the
 * content too, so whoever comes later finds it with them, even if its author never shows up again. Without
 * this an entry that names a program nobody has would stop every fold of the domain for good.
 * What is missing is looked for until it comes.
 *
 * Where a domain's policy reckons with nobody lying (`copies`), it is enough that the content lies in so many of
 * the log's places: its service is the first. A vote then says that they have it, not that the voter does,
 * and no device loads a program's whole image to vote for it. Content that no place has, because its author
 * can't reach one, is loaded by one signer after the other, from whoever has it, until one of them has given
 * it to a place.
 */
import type { ContentAddressedStore } from '@chronolog/records'

/** The first wait before looking again for content nobody gave; each wait is twice the last. */
const FIRST_WAIT_MS = 500
const LONGEST_WAIT_MS = 30_000
/** How long places that don't have it yet are asked before the first signer loads it: whoever wrote the entry may still be putting it there. */
const LOAD_AFTER_MS = 3_000
/** How much later each next signer does: most are done and have given it to a place by then. */
const TURN_MS = 60_000
/** Entries whose content is asked for at once. */
const AT_ONCE = 8
const NODES_AT_ONCE = 32

/** In how many of the log's places content has to lie. */
export const CONTENT_COPIES = 1

/** A place that keeps content for the log. */
export interface ContentPlace {
  /** Those of `hashes` it holds with all they link; null if it can't be asked now. */
  readonly held: (hashes: readonly string[]) => Promise<ReadonlySet<string> | null>
  /** Give it `roots` and all they link, from this device. */
  readonly put: (roots: readonly string[]) => Promise<unknown>
}

export interface DeclaredContentHost {
  /** Where content lies; undefined on a device that keeps none. */
  readonly cas: () => ContentAddressedStore | undefined
  /** Ask whoever may have them for `roots` and all they link. */
  readonly fetch: (roots: readonly string[], signal: AbortSignal) => Promise<unknown>
  /** The log's places. */
  readonly places: () => readonly ContentPlace[]
  /** How many of those who sign for `domain` come before this device in loading what `id` names. */
  readonly turn: (domain: string, id: string) => number
  /** The content of an entry of `domain` came. */
  readonly came: (domain: string) => void
}

interface Wanted {
  readonly domain: string
  readonly id: string
  readonly roots: readonly string[]
  /** How many places are enough; null: this device has to hold it itself. */
  copies: number | null
  /** How long places have been asked. */
  waited: number
  waitMs: number
  timer: ReturnType<typeof setTimeout> | null
  /** Whether it is being looked for now. */
  busy: boolean
}

export class DeclaredContent {
  readonly #host: DeclaredContentHost
  readonly #held = new Set<string>()
  /** The entries whose content each place is known to have. */
  readonly #at = new Map<ContentPlace, Set<string>>()
  readonly #wanted = new Map<string, Wanted>()
  readonly #stop = new AbortController()
  /** What to ask the places about in one go, before anything of it is fetched. */
  #asking: Wanted[] = []
  readonly #queue: Wanted[] = []
  #running = 0
  readonly #loads = new Map<string, Promise<unknown>>()
  /** Looks into the own store that are under way. */
  readonly #looks = new Set<Promise<unknown>>()

  constructor(host: DeclaredContentHost) { this.#host = host }

  /**
   * Whether the content of this entry is here, as far as this device has looked, or with `copies` in so many
   * of the log's places. It starts to look for it if not.
   */
  holds(domain: string, id: string, copies: number | null, roots: () => readonly string[]): boolean {
    const name = nameOf({ domain, id })
    if (this.#held.has(name) || this.#enough(name, copies)) return true
    const known = this.#wanted.get(name)
    if (known !== undefined) known.copies = copies
    if (known !== undefined || this.#stop.signal.aborted) return false
    const named = roots()
    if (named.length === 0) { this.#held.add(name); return true }
    const wanted: Wanted = { domain, id, roots: named, copies, waited: 0, waitMs: FIRST_WAIT_MS, timer: null, busy: true }
    this.#wanted.set(name, wanted)
    const look = this.#look(wanted).then(here => { if (!here) this.#ask(wanted) })
    this.#looks.add(look)
    void look.finally(() => this.#looks.delete(look))
    return false
  }

  /** `place` gave these entries or took them, and it does neither without their content. */
  lieAt(place: ContentPlace, domain: string, ids: readonly string[]): void {
    const names = this.#at.get(place) ?? new Set<string>()
    this.#at.set(place, names)
    let came = false
    for (const id of ids) {
      const name = nameOf({ domain, id }), wanted = this.#wanted.get(name)
      names.add(name)
      if (wanted === undefined || !this.#enough(name, wanted.copies)) continue
      if (wanted.timer !== null) clearTimeout(wanted.timer)
      this.#wanted.delete(name)
      came = true
    }
    if (came) this.#host.came(domain)
  }

  /** Only what is a place of the log now counts. */
  #enough(name: string, copies: number | null): boolean {
    if (copies === null) return false
    let n = 0
    for (const place of this.#host.places()) if (this.#at.get(place)?.has(name) === true) n += 1
    return n >= copies
  }

  /** Once the own store has been looked through for all that was asked about so far. */
  async looked(): Promise<void> { while (this.#looks.size > 0) await Promise.all(this.#looks) }

  /** Somebody new may have it: look for all that is missing now. */
  again(): void {
    for (const wanted of this.#wanted.values()) if (!wanted.busy) this.#ask(wanted)
  }

  close(): void {
    this.#stop.abort()
    for (const { timer } of this.#wanted.values()) if (timer !== null) clearTimeout(timer)
    this.#wanted.clear()
    this.#asking = []
    this.#queue.length = 0
  }

  #isWanted(wanted: Wanted): boolean { return this.#wanted.get(nameOf(wanted)) === wanted }

  #ask(wanted: Wanted): void {
    if (this.#stop.signal.aborted) return
    if (wanted.timer !== null) clearTimeout(wanted.timer)
    wanted.timer = null
    wanted.busy = true
    if (wanted.copies === null) { this.#queue.push(wanted); this.#next(); return }
    this.#asking.push(wanted)
    if (this.#asking.length === 1) setTimeout(() => { void this.#askPlaces() })
  }

  async #askPlaces(): Promise<void> {
    const all = this.#asking.splice(0).filter(w => this.#isWanted(w)), hashes = [...new Set(all.flatMap(w => w.roots))]
    let answered = 0
    await Promise.all((all.length === 0 ? [] : this.#host.places()).map(async place => {
      const held = await place.held(hashes).catch(() => null)
      if (held === null || this.#stop.signal.aborted) return
      answered += 1
      const by = new Map<string, string[]>()
      for (const { domain, id, roots } of all) if (roots.every(r => held.has(r))) by.set(domain, [...by.get(domain) ?? [], id])
      for (const [domain, ids] of by) this.lieAt(place, domain, ids)
    }))
    if (this.#stop.signal.aborted) return
    // Where too few answer only what is here counts, and where they go on having it not somebody has to give it to them
    for (const wanted of all) {
      if (!this.#isWanted(wanted)) continue
      if (answered < (wanted.copies ?? Infinity) || wanted.waited >= LOAD_AFTER_MS + this.#host.turn(wanted.domain, wanted.id) * TURN_MS) this.#queue.push(wanted)
      else this.#later(wanted)
    }
    this.#next()
  }

  #later(wanted: Wanted): void {
    wanted.busy = false
    wanted.timer = setTimeout(() => { this.#ask(wanted) }, wanted.waitMs)
    ;(wanted.timer as { unref?: () => void }).unref?.()
    wanted.waited += wanted.waitMs
    wanted.waitMs = Math.min(wanted.waitMs * 2, LONGEST_WAIT_MS)
  }

  #next(): void {
    while (this.#running < AT_ONCE && this.#queue.length > 0) {
      const wanted = this.#queue.shift()!
      this.#running += 1
      // Each entry alone: one whose content nobody has must not hold up the others
      void this.#load(wanted.roots)
        .then(() => this.#look(wanted)).then(here => {
          this.#running -= 1
          this.#next()
          if (this.#stop.signal.aborted) return
          // Then the others need not load it
          if (here && wanted.copies !== null) for (const place of this.#host.places()) void place.put(wanted.roots).catch(() => undefined)
          if (!here && this.#isWanted(wanted)) this.#later(wanted)
        })
    }
  }

  /** Several entries that name the same load it once. */
  #load(roots: readonly string[]): Promise<unknown> {
    const key = roots.join()
    let load = this.#loads.get(key)
    if (load === undefined) this.#loads.set(key, load = Promise.resolve(this.#host.fetch(roots, this.#stop.signal)).catch(() => undefined).finally(() => { this.#loads.delete(key) }))
    return load
  }

  async #look(wanted: Wanted): Promise<boolean> {
    const cas = this.#host.cas()
    if (cas === undefined || !await heldWhole(cas, wanted.roots, this.#stop.signal).catch(() => false) || !this.#isWanted(wanted)) return false
    this.#wanted.delete(nameOf(wanted))
    this.#held.add(nameOf(wanted))
    this.#host.came(wanted.domain)
    return true
  }
}

const nameOf = ({ domain, id }: { readonly domain: string; readonly id: string }): string => `${domain}/${id}`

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
