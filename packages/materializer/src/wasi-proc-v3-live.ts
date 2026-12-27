/**
 * A process that runs live (docs/LIVE_TOPICS.md): it takes the steps that the log would give it, in the same engine under the same
 * metering, and nothing of a step is written down. It can be saved and put back many times a second, and `checkpoint()` gives what
 * ordinary steps would have come to, so that it goes on as an ordinary process, and the other way round.
 *
 * Its memory is the one it was opened with, read page by page as the program touches it, and the pages that differ from that. A save
 * is the second part alone: a large file that a program has read into its memory is in none, unless the program changes it.
 */
import type { JsonValue } from '@chronolog/protocol'
import { type CasPartition, type ContentAddressedStore, parseCasRef } from '@chronolog/records'
import { executeWasiProcV3, type ExecuteWasiProcV3Options } from './wasi-proc-v3.js'
import { putLiveCheckpoint, type KeptState, type LiveMemory, type LiveOutput, type LivePosition, type LiveSlot, type ProcInboxDelivery } from './wasi-proc-v3-quantum.js'
import { heldForStep, putBackHeld, type HeldContinuation, type WasmContinuationProgram } from './wasm-continuation-prototype.js'

const PAGE = 4096

/** A page as it was at some time, the same object in all saves that have it. */
interface Page { readonly bytes: Uint8Array; uses: number }
type Pages = ReadonlyMap<number, Page>

/** A live process as it was. It is good for the process that gave it, until it is dropped. */
export interface LiveSave { readonly of: LiveProcess }
interface Saved { readonly position: LivePosition; readonly bytes: number; readonly pages: Pages }
/** A memory that is in the store. */
interface Stored { readonly root: string; readonly bytes: number; readonly pages: Pages }
/** What the process was opened with, or its first step left: from the store, or `whole`. */
interface First { readonly bytes: number; readonly memory?: LiveMemory; readonly whole?: Uint8Array }

export interface LiveStepOptions {
  /** False: the frame it shows is left out of the answer. Whether it draws one at all its input says. */
  readonly render?: boolean
  readonly timeMs?: number
  readonly intentId?: string
  /** How long ago the program started, in ms, for one that waits or looks at the monotonic clock. */
  readonly elapsedMs?: number
}

/** What an ordinary step is given. `inputs.quantum.checkpointRoot` is where it goes on from; without one its first step starts the program. */
export type OpenLiveProcessOptions = Omit<ExecuteWasiProcV3Options, 'live' | 'expect' | 'memory' | 'drvHash' | 'memoScope' | 'auditMode'>

export async function openLiveProcess(options: OpenLiveProcessOptions): Promise<LiveProcess> {
  const live = new LiveProcess(options)
  await live.open()
  return live
}

const WORDS = PAGE / 8
const wordsOf = (bytes: Uint8Array): BigInt64Array => new BigInt64Array(bytes.buffer, bytes.byteOffset, bytes.byteLength / 8)
/** Whether `page` is what `memory` has at `index`. */
function hasPage(memory: BigInt64Array, index: number, page: Uint8Array): boolean {
  const words = wordsOf(page), at = index * WORDS
  for (let i = 0; i < WORDS; i++) if (memory[at + i] !== words[i]) return false
  return true
}

const pageOf = (memory: Uint8Array, index: number): Uint8Array => memory.subarray(index * PAGE, (index + 1) * PAGE)
const refuse = (code: string): never => { throw new Error(`LIVE_PROCESS_${code}`) }

export class LiveProcess {
  readonly #options: OpenLiveProcessOptions
  readonly #quantum: Readonly<Record<string, JsonValue>>
  readonly #cas: ContentAddressedStore
  readonly #partition: CasPartition
  readonly #saves = new WeakMap<LiveSave, Saved>()
  /** The checkpoints known of where it stood. */
  readonly #checkpoints = new WeakMap<KeptState, string>()
  #first: First | undefined
  /** The pages of `#first` that have been read, to compare with and to put back. */
  readonly #originals = new Map<number, Uint8Array>()
  #position: LivePosition | undefined
  #bytes = 0
  /** The pages that differ from `#first`, or once did. */
  #pages = new Map<number, Page>()
  #program: WasmContinuationProgram | undefined
  /** Has the memory and globals of `#position` between two steps. Without one the next step makes one. */
  #held: HeldContinuation | undefined
  /** The memory it was opened with, and the last one a checkpoint saved: the next writes what differs. */
  #opened: Stored | undefined
  #stored: Stored | undefined
  #heldBytes = 0
  #busy = false
  #closed = false

  constructor(options: OpenLiveProcessOptions) {
    const { quantum } = options.inputs as { readonly quantum?: Readonly<Record<string, JsonValue>> }
    if (quantum === undefined) refuse('QUANTUM')
    const { deliveries: _deliveries, save: _save, inspect: _inspect, ...rest } = quantum!
    this.#options = options
    this.#quantum = rest
    this.#cas = options.cas
    this.#partition = options.partition
  }

  /** @internal */
  async open(): Promise<void> {
    if (typeof this.#quantum.checkpointRoot === 'string') await this.#alone(() => this.#run([], {}))
  }

  /** What all saves that are not dropped and the process hold together beside the memory it was opened with, in bytes. */
  get held(): number { return this.#heldBytes }

  /**
   * One step: it takes `deliveries` and runs until it waits, or has used the fuel of a step (`waitReason: 'quantum'`). Where it fails
   * or is refused (`LiveProcessRefusedError`), the process stands where it stood before.
   */
  async step(deliveries: readonly ProcInboxDelivery[], options: LiveStepOptions = {}): Promise<LiveOutput> {
    const said = await this.#alone(() => this.#run(deliveries, options)) ?? refuse('STEP')
    const { frame, ...rest } = said
    return options.render === false || frame === undefined ? rest : said
  }

  save(): LiveSave {
    const position = this.#standing()
    for (const page of this.#pages.values()) page.uses++
    const save: LiveSave = { of: this }
    this.#saves.set(save, { position, bytes: this.#bytes, pages: new Map(this.#pages) })
    return save
  }

  restore(save: LiveSave): void {
    this.#standing()
    const { position, bytes, pages } = this.#saves.get(save) ?? refuse('SAVE_GONE')
    if (this.#held !== undefined && bytes === this.#bytes) {
      const { residentPages } = this.#held.at, back = new Map<number, Uint8Array>()
      // A page that the instance never had it reads when it needs it
      const put = (index: number, bytes: Uint8Array): void => { if (residentPages[index] === 1) back.set(index, bytes) }
      for (const [index, page] of pages) if (this.#pages.get(index) !== page) put(index, page.bytes)
      for (const index of this.#pages.keys()) if (!pages.has(index)) put(index, this.#original(index)!)
      putBackHeld(this.#held, this.#program!, back, position.at.image.globals)
    } else this.#held = undefined
    for (const page of pages.values()) page.uses++
    for (const page of this.#pages.values()) this.#release(page)
    this.#pages = new Map(pages)
    this.#position = position
    this.#bytes = bytes
  }

  drop(save: LiveSave): void {
    const saved = this.#saves.get(save)
    if (saved === undefined || this.#closed) return
    this.#saves.delete(save)
    for (const page of saved.pages.values()) this.#release(page)
  }

  /** The checkpoint of an ordinary run of the same steps whose last one saved its memory. */
  async checkpoint(): Promise<string> {
    const position = this.#standing()
    return this.#alone(async () => {
      const known = this.#checkpoints.get(position.at)
      if (known !== undefined) return known
      const pages = new Map(this.#pages), bytes = this.#bytes
      const before = [this.#stored, this.#opened].find(stored => stored !== undefined && stored.bytes <= bytes), same = (page: number): boolean => pages.get(page) === before!.pages.get(page)
      const memory = new Uint8Array(bytes)
      if (before === undefined) memory.set(this.#first!.whole!)
      else for (const page of before.pages.keys()) if (!pages.has(page)) memory.set(this.#original(page)!, page * PAGE)
      for (const [index, page] of pages) memory.set(page.bytes, index * PAGE)
      const { ref, memoryRoot } = await putLiveCheckpoint(this.#cas, this.#partition, position, memory, before === undefined ? null : { root: before.root, bytes: before.bytes, unchanged: same })
      this.#stored = { root: memoryRoot, bytes, pages }
      this.#checkpoints.set(position.at, ref)
      return ref
    })
  }

  /** The hash of its checkpoint: another one wherever anything is different that the process goes on with, has written or has shown. */
  async digest(): Promise<string> { return parseCasRef(await this.checkpoint()) }

  close(): void {
    this.#closed = true
    this.#held = undefined
    this.#first = undefined
    this.#position = undefined
    this.#stored = undefined
    this.#opened = undefined
    this.#pages = new Map()
    this.#originals.clear()
    this.#heldBytes = 0
  }

  #idle(): void {
    if (this.#closed) refuse('CLOSED')
    if (this.#busy) refuse('BUSY')
  }
  #standing(): LivePosition {
    this.#idle()
    return this.#position ?? refuse('NOT_STARTED')
  }
  async #alone<T>(work: () => Promise<T>): Promise<T> {
    this.#idle()
    this.#busy = true
    try { return await work() } finally { this.#busy = false }
  }

  #release(page: Page): void { if (--page.uses === 0) this.#heldBytes -= PAGE }

  /** A page of the first memory; undefined past its end. One that a step has touched has been read. */
  #original(index: number): Uint8Array | undefined {
    const { whole, bytes } = this.#first!
    if (index * PAGE >= bytes) return undefined
    return whole === undefined ? this.#originals.get(index) ?? refuse('PAGE') : pageOf(whole, index)
  }

  /** The memory as it stands, for an instance that lacks pages of it. */
  #memory(): LiveMemory {
    const { memory: first, whole, bytes } = this.#first!, pages = this.#pages
    const there = (index: number): Uint8Array | undefined => pages.get(index)?.bytes ?? (index * PAGE >= bytes ? undefined : whole === undefined ? this.#originals.get(index) : pageOf(whole, index))
    const page = (index: number): Uint8Array => there(index) ?? first!.page(index)
    return {
      byteLength: this.#bytes, page,
      read: (index, out) => {
        const known = there(index)
        if (known !== undefined) { out.set(known); return true }
        if (!first!.read(index, out)) return false
        this.#originals.set(index, out.slice())
        return true
      },
      fetch: async (indices, here) => { await first?.fetch(indices.filter(index => there(index) === undefined), here) },
      matches: (index, bytes) => hasPage(wordsOf(bytes), 0, page(index)),
    }
  }

  /** A step has ended well: take over what it changed. */
  #stopped(position: LivePosition, program: WasmContinuationProgram, memory: Uint8Array, touched: Uint8Array | undefined, held: HeldContinuation | undefined): void {
    if (this.#first === undefined) this.#first = { bytes: memory.byteLength, whole: memory.slice() }
    else {
      const words = wordsOf(memory), known = touched ?? refuse('PAGES')
      const look = (index: number): void => {
        const now = this.#pages.get(index), before = now?.bytes ?? this.#original(index)
        if (before !== undefined && hasPage(words, index, before)) return
        if (now !== undefined) this.#release(now)
        this.#pages.set(index, { bytes: pageOf(memory, index).slice(), uses: 1 })
        this.#heldBytes += PAGE
      }
      for (let index = known.indexOf(0); index !== -1; index = known.indexOf(0, index + 1)) look(index)
      // It has grown by the others
      for (let index = known.length; index * PAGE < memory.byteLength; index++) look(index)
    }
    this.#program = program
    this.#position = position
    this.#bytes = memory.byteLength
    this.#held = held === undefined ? undefined : heldForStep(held)
  }

  async #run(deliveries: readonly ProcInboxDelivery[], { timeMs, intentId, elapsedMs }: LiveStepOptions): Promise<LiveOutput | undefined> {
    let said: LiveOutput | undefined
    const live: LiveSlot = {
      from: () => {
        if (this.#position === undefined) return null
        // An attempt that fails has used it up
        const held = this.#held
        this.#held = undefined
        return { position: this.#position, memory: this.#memory(), held }
      },
      opened: (position, program, memory) => {
        const { memoryBytes: bytes, memoryRoot: root } = position.at.image
        this.#program = program
        this.#position = position
        this.#bytes = bytes
        this.#first = memory instanceof Uint8Array ? { bytes, whole: memory } : { bytes, memory }
        if (memory instanceof Uint8Array) return
        this.#opened = { root, bytes, pages: new Map() }
        this.#checkpoints.set(position.at, this.#quantum.checkpointRoot as string)
      },
      stopped: (...stopped) => { this.#stopped(...stopped) },
      said: output => { said = output },
    }
    const { inputs, ...rest } = this.#options
    const { output } = await executeWasiProcV3({
      ...rest, live,
      inputs: {
        ...inputs as Record<string, JsonValue>, ...(timeMs === undefined ? {} : { timeMs }), ...(intentId === undefined ? {} : { intentId }), ...(elapsedMs === undefined ? {} : { elapsedMs }),
        quantum: { ...this.#quantum, deliveries: deliveries as unknown as JsonValue },
      },
    })
    if (output !== null) throw new Error(`LIVE_PROCESS_FAILED:${String((output as { readonly rejected?: string }).rejected)}`)
    return said
  }
}
