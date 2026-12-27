/**
 * What a live run (live-topic-run.ts) runs: something that goes on by rows of inputs, can be saved and put back, and tells the
 * digest of a saved state. A bound reducer is one as it stands (`reducerProgram`): its state is a value nobody changes, so a save is
 * that value. A program with a memory of its own saves the pages it changed (`LivePages`).
 */
import { SovereignFuelMeter, type DomainFoldContext, type DomainFoldHeads, type FactLabel } from '@chronolog/kernel'
import type { ModuleProgram } from './log-programs.js'

/** So many equal ones after another. */
export type LiveRuns<T> = readonly (readonly [count: number, value: T])[]
/** One input for each seat. */
export type LiveRows = LiveRuns<readonly unknown[]>

/** What is asked of a run beside the state it comes to. It is output: never part of a state, and never there in the log. */
export interface LiveAsk {
  /** What happened in the ticks from this one on (sounds), which never ran here before. */
  readonly from: number
  /** What to show after the last row. */
  readonly picture: boolean
}
export interface LiveOut {
  readonly picture?: unknown
  readonly events?: readonly unknown[]
}

/** The input of the reducer's live command, the same while it runs live and in the log. */
export interface LiveCommand {
  /** The tick it goes on from, which has to be the state's. */
  readonly from?: number
  readonly runs: LiveRows
  /** What the state has to be after it: the reducer refuses the command if it isn't. */
  readonly digest?: string
  /** Asks for a `LiveOut` as the command's `result`. Never set in the log. */
  readonly out?: LiveAsk
  /** Asks for a `LiveSum` as the command's `result`. Never set in the log. */
  readonly sum?: true
}

/** What a program says of a state when asked. */
export interface LiveSum {
  readonly tick: number
  /** Whatever it makes of the state so that another state has another one. */
  readonly digest: string
  /** Who holds each seat, by the id of their key; null for a free one. */
  readonly seats: readonly (string | null)[]
}

/**
 * A program as a live run drives it, one call at a time. A process of the OS is one too: a `run` is one delivery of a line for each
 * tick with only the last drawn, and `sum` is the digest it prints of the game. What it drew is in its memory but not in that digest,
 * so two devices that drew otherwise still agree.
 */
export interface LiveProgram<Saved = unknown> {
  /** Take the topic's state in the log. */
  load(logged: unknown): Promise<void> | void
  logged(logged: unknown): Promise<LiveSum> | LiveSum
  /** Go on from tick `from`. Without `ask` it gives nothing out and draws nothing. No rows and an `ask`: show what is. */
  run(from: number, runs: LiveRows, ask: LiveAsk | null): Promise<LiveOut | undefined> | LiveOut | undefined
  /** Every few ticks, so it has to be cheap: what didn't change since the last save is shared with it. */
  save(): Saved
  restore(saved: Saved): Promise<void> | void
  /** Of a save, with the program's state as it was afterwards. Asked at the ends of segments alone. */
  sum(saved: Saved): Promise<LiveSum> | LiveSum
  /** `sum` doesn't touch the program's state, so ticks go on beside it. */
  readonly beside?: boolean
  /** A save that is not needed any more. */
  drop?(saved: Saved): void
  /** What all saves not dropped hold together, in bytes. */
  readonly held: number
}

export type LiveReduce = (state: unknown, command: LiveCommand) => Promise<{ readonly state: unknown; readonly result?: unknown }>

function sizeOf(value: unknown): number {
  if (typeof value === 'string') return value.length + 8
  if (value === null || typeof value !== 'object') return 8
  if (ArrayBuffer.isView(value)) return value.byteLength
  let bytes = 16
  if (Array.isArray(value)) for (const item of value) bytes += sizeOf(item)
  else for (const key in value) bytes += key.length + sizeOf((value as Record<string, unknown>)[key])
  return bytes
}

/** A reducer that knows the live command (live-topic.ts says what that takes). */
export function reducerProgram(reduce: LiveReduce): LiveProgram {
  let state: unknown = null, held = 0
  const sum = async (of: unknown): Promise<LiveSum> => {
    const { result } = await reduce(of, { runs: [], sum: true }), said = result as LiveSum | undefined
    if (!Number.isSafeInteger(said?.tick) || said!.tick < 0 || typeof said!.digest !== 'string' || !Array.isArray(said!.seats)) throw new Error('LIVE_SUM_INVALID')
    return said!
  }
  return {
    load(logged) { state = logged },
    logged: sum,
    sum,
    beside: true,
    async run(from, runs, ask) {
      const out = await reduce(state, { from, runs, ...(ask === null ? {} : { out: ask }) })
      state = out.state
      const said = out.result as LiveOut | null | undefined
      return ask === null ? undefined : said ?? undefined
    },
    save() { held += sizeOf(state); return state },
    restore(saved) { state = saved },
    drop(saved) { held -= sizeOf(saved) },
    get held() { return held },
  }
}

/**
 * How a bound program is called for a live run: itself, without an entry around it, so nothing is signed, hashed or stored. It is
 * told nothing that would be otherwise in the log: no author, no time, no other topic and no rights. `heavy` hears the fuel of a tick.
 */
export function boundReduce(programOf: () => ModuleProgram, at: { readonly domain: string; readonly topic: string; readonly label: FactLabel; readonly command: string; readonly maxFuel: number }, spent?: (fuelPerTick: number) => void): LiveReduce {
  const none: ReadonlyMap<string, string> = new Map(), heads = { known: false, topics: new Map(), authors: new Map() } as unknown as DomainFoldHeads
  const { domain, topic, label, command, maxFuel } = at
  return async (state, input) => {
    const meter = new SovereignFuelMeter({ budget: maxFuel })
    const ctx: DomainFoldContext = {
      authorHex: '0'.repeat(64) as DomainFoldContext['authorHex'], factId: '0'.repeat(64), request: { id: 'live' }, opId: '0'.repeat(64),
      updates: [{ topic, command, input }], updateIndex: 0, expects: [], content: [], shown: [], resultOf: () => undefined,
      effectiveTimeMs: 0, clockMs: 0, domain, label, topic, meter,
      readableTopics: () => ({}), authorityGrants: () => undefined, declaredCapabilities: () => undefined, topicPrograms: () => none,
      foldHeads: () => heads, can: () => false, readTopic: () => undefined, beforeWork: () => { /* nothing before it can still change */ },
    }
    const out = await programOf().reduce(state, command, input, ctx)
    let ticks = 0
    for (const [count] of input.runs) ticks += count
    if (ticks > 0) spent?.(meter.totalFuel / ticks)
    return { state: out.keep === true ? state : out.state, result: out.result }
  }
}

interface Page { readonly bytes: Uint8Array; uses: number }
/** The pages of a memory as they were: one object for each, shared by all saves in which it is the same. */
export type SavedPages = readonly Page[]

/**
 * Saves of a memory that cost only what changed. The program says which pages it wrote since the last call (`changed`, from a write
 * barrier or its own list of dirty pages) and copies single pages. Pages in `fixed` are never in a save: big files that are only
 * read, which the program names by their digest and every device has.
 */
export class LivePages {
  readonly #memory: { read(page: number): Uint8Array; write(page: number, bytes: Uint8Array): void }
  readonly #changed: () => Iterable<number>
  readonly #fixed: (page: number) => boolean
  #now: Page[]
  #held = 0

  constructor(options: {
    readonly pages: number
    /** `read` gives a copy, `write` puts one back; neither counts as the program's write. */
    readonly memory: { read(page: number): Uint8Array; write(page: number, bytes: Uint8Array): void }
    readonly changed: () => Iterable<number>
    readonly fixed?: (page: number) => boolean
  }) {
    this.#memory = options.memory
    this.#changed = options.changed
    this.#fixed = options.fixed ?? (() => false)
    this.#now = []
    for (const _ of this.#changed()) { /* the first save has them all */ }
    for (let i = 0; i < options.pages; i++) this.#now.push(this.#fixed(i) ? NO_PAGE : this.#page(i))
  }

  /** The bytes that saves and the newest known pages hold, a shared page once. */
  get held(): number { return this.#held }

  #page(i: number): Page {
    const bytes = this.#memory.read(i)
    this.#held += bytes.length
    return { bytes, uses: 1 }
  }

  #release(page: Page): void { if (page !== NO_PAGE && --page.uses === 0) this.#held -= page.bytes.length }

  save(): SavedPages {
    for (const i of this.#changed()) {
      if (this.#fixed(i)) throw new Error(`LIVE_PAGE_FIXED:${i}`)
      const before = this.#now[i]
      this.#now[i] = this.#page(i)
      if (before !== undefined) this.#release(before)
    }
    for (const page of this.#now) if (page !== NO_PAGE) page.uses += 1
    return this.#now.slice()
  }

  /** Put back what differs, and nothing else. How many pages that were. */
  restore(saved: SavedPages): number {
    const written = new Set(this.#changed())
    let put = 0
    for (let i = 0; i < saved.length; i++) {
      const page = saved[i]!, now = this.#now[i]!
      if (page === now && !written.has(i)) continue
      if (page === NO_PAGE) throw new Error(`LIVE_PAGE_FIXED:${i}`)
      this.#memory.write(i, page.bytes)
      page.uses += 1
      this.#release(now)
      this.#now[i] = page
      put += 1
    }
    return put
  }

  drop(saved: SavedPages): void { for (const page of saved) this.#release(page) }
}
const NO_PAGE: Page = { bytes: new Uint8Array(0), uses: 1 }
