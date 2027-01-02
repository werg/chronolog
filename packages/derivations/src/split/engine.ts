/**
 * `engine.wasm`: what three named seats, or those of a drawn group, compute on shares (`rust/private/engine`, whose README says what a host owes it, with who lied from `rust/private/engine-life`). It is an automaton: messages in, messages out, and the same seed and
 * messages give the same. It knows neither time nor network, and gives an output only after its own check.
 */
import { compileWasm, concatBytes, instantiateWasm, unpack } from '@chronolog/canonical'
import { ENGINE_WASM } from './engine-wasm.js'
import { packList, readList, SplitFormatError, viewOf } from './form.js'

/** Who computes in a drawn group: exactly `2t + 1` seats by their numbers, which count from 1. Any `t + 1` of them can read. */
export interface EngineGroup { readonly t: number; readonly seats: readonly number[] }
export interface EngineStart {
  /** None: three named seats. */
  readonly group?: EngineGroup | undefined
  /** From 0. */
  readonly place: number
  /** `splitContext`, and 32 random bytes. **Both are new for every attempt.** */
  readonly context: Uint8Array
  readonly seed: Uint8Array
  readonly circuit: Uint8Array
  /** `engineShares`, or what `held` gave of a dealing to a drawn group. */
  readonly shares: Uint8Array
}
/** Words, and a byte for each bit, for the `n` seats of a drawn group. `keys`: 32 random bytes for each of seats 1 to `t`, for this dealing alone. */
export interface EngineDeal { readonly t: number; readonly n: number; readonly words: BigUint64Array; readonly bits: Uint8Array; readonly keys: readonly Uint8Array[] }
/** A message for each place, or this seat's shares of the outputs, or why there won't be any. */
export type EngineSaid =
  | { readonly says: 'going'; readonly messages: readonly Uint8Array[] }
  | { readonly says: 'right'; readonly shares: Uint8Array }
  | { readonly says: 'wrong'; readonly why: 'check' | 'message' | 'broken'; readonly who: readonly number[] }
/** What a seat of a drawn group has of a run that failed. `seat` is as it was started. */
export interface EngineTold {
  readonly seat: EngineStart & { readonly group: EngineGroup }
  /** After how many rounds the first seat stopped. */
  readonly rounds: number
  /** What came in each round, as it went to `step`, as far as it is there. */
  readonly inboxes: readonly (readonly Uint8Array[])[]
  /** Places that this seat waited for in vain in the round after these. */
  readonly lacks: readonly number[]
}
/** `lied`: one of the two seats did, or the one if both are the same. `off`: this one's share of the inputs doesn't fit, by its own fault or the owner's. `lines`: those who stand by have to say theirs. Seats by their numbers, from 1. */
export type EngineVerdict = { readonly is: 'lied'; readonly seats: readonly [number, number] } | { readonly is: 'off'; readonly seat: number } | { readonly is: 'lines' } | { readonly is: 'nobody' }
/** What the seats of a run that failed said, by place, and the place of the one that stopped first. */
export interface EngineTrial { readonly group: EngineGroup; readonly stopper: number; readonly said: readonly Uint8Array[] }
/** What a run costs each seat, from its circuit alone: bytes sent (in the mean, without seals) and rounds, how much of both comes before the first input is used, and products of two hidden things. */
export interface SplitCost {
  readonly bytes: bigint
  readonly rounds: bigint
  readonly aheadBytes: bigint
  readonly aheadRounds: bigint
  readonly products: bigint
}

/** Where the engine runs: in this thread (`splitEngine`), or in another one (`workerEngine`). */
export interface SplitEngine {
  cost(circuit: Uint8Array, group?: EngineGroup): Promise<SplitCost>
  /** A number for the seat. */
  start(seat: EngineStart): Promise<number>
  /** What the seat says to a message from each place. Its own is empty, and so are all of them the first time. */
  step(seat: number, inbox: readonly Uint8Array[]): Promise<EngineSaid>
  drop(seat: number): void

  // Around a run of drawn seats. None of it needs a seat here
  /** What seats `t + 1` to `n` get, in this order. The first `t` get their key. */
  deal(what: EngineDeal): Promise<readonly Uint8Array[]>
  /** A seat's shares of so many words and bits, from its key or from what `deal` gave for it. Null where it is neither. */
  held(words: number, bits: number, text: Uint8Array): Promise<Uint8Array | null>
  /** What a seat shows the others of its shares of the outputs: they say nothing under those of the pads, which are words and bits as the outputs are. */
  mask(circuit: Uint8Array, shares: Uint8Array, pads: Uint8Array): Promise<Uint8Array>
  /** The masked outputs, from what all who computed showed, in their order. Null where these don't fit together. */
  open(circuit: Uint8Array, group: EngineGroup, shown: readonly Uint8Array[]): Promise<readonly bigint[] | null>
  /** The places of those whose masked outputs don't fit the others'. Null where nobody can say. It needn't be their fault. */
  misfits(circuit: Uint8Array, group: EngineGroup, shown: readonly Uint8Array[]): Promise<readonly number[] | null>

  // After a run of drawn seats that failed (naming.ts)
  /** What a seat that computed says of it. **Once in a run, and never of other rounds than the others.** */
  statement(what: EngineTold): Promise<Uint8Array>
  /** What a seat that stood by says of its shares of the inputs, once in a run. Null if it has nothing to say. */
  line(circuit: Uint8Array, trial: EngineTrial, shares: Uint8Array): Promise<Uint8Array | null>
  /** Who lied. The same for all who have the same of it. */
  verdict(trial: EngineTrial, lines: readonly { readonly seat: number; readonly line: Uint8Array }[]): Promise<EngineVerdict>
}

interface Exports {
  readonly memory: WebAssembly.Memory
  engine_room(bytes: number): number
  engine_said(): number
  engine_said_bytes(): number
  engine_new(): number
  engine_step(seat: number): number
  engine_drop(seat: number): void
  engine_cost(): number
  engine_deal(): number
  engine_held(): number
  engine_mask(): number
  engine_open(): number
  engine_misfits(): number
  engine_statement(): number
  engine_line(): number
  engine_verdict(): number
}
const groupBytes = (group: EngineGroup | undefined): Uint8Array => group === undefined ? Uint8Array.of(3, 0) : Uint8Array.of(group.seats.length, group.t, ...group.seats)

/** The engine in this thread. A large circuit keeps it busy for seconds, so a page takes `workerEngine`. */
export async function splitEngine(module?: WebAssembly.Module): Promise<SplitEngine> {
  const wasm = instantiateWasm(module ?? await compileWasm(unpack(ENGINE_WASM), 'split-engine')).exports as unknown as Exports
  const give = (bytes: Uint8Array): void => {
    const at = wasm.engine_room(bytes.length) >>> 0
    new Uint8Array(wasm.memory.buffer, at, bytes.length).set(bytes)
  }
  const said = (): Uint8Array => new Uint8Array(wasm.memory.buffer, wasm.engine_said() >>> 0, wasm.engine_said_bytes() >>> 0).slice()
  const count = (n: number): Uint8Array => {
    const out = new Uint8Array(4)
    viewOf(out).setUint32(0, n, true)
    return out
  }
  return {
    async cost(circuit, group) {
      give(concatBytes(groupBytes(group), circuit))
      if (wasm.engine_cost() !== 0) throw new SplitFormatError('invalid_circuit', 'the engine does not take it')
      const view = viewOf(said()), at = (i: number): bigint => view.getBigUint64(8 * i, true)
      return { bytes: at(0), rounds: at(1), aheadBytes: at(2), aheadRounds: at(3), products: at(4) }
    },
    async start({ group, place, context, seed, circuit, shares }) {
      if (context.length !== 32 || seed.length !== 32) throw new TypeError('context and seed have 32 bytes')
      give(concatBytes(groupBytes(group), Uint8Array.of(place), context, seed, packList([circuit]), shares))
      const seat = wasm.engine_new()
      if (seat < 0) throw new SplitFormatError('invalid_circuit', 'the engine does not take it with these shares')
      return seat
    },
    async step(seat, inbox) {
      give(packList(inbox))
      const code = wasm.engine_step(seat), bytes = said()
      if (code === 0) {
        const messages = readList(bytes)
        if (messages?.length === inbox.length) return { says: 'going', messages }
      }
      if (code === 1) return { says: 'right', shares: bytes }
      if (code === 2) return { says: 'wrong', why: 'check', who: [] }
      if (code === 3) return { says: 'wrong', why: 'message', who: [...bytes] }
      return { says: 'wrong', why: 'broken', who: [] }
    },
    drop(seat) { wasm.engine_drop(seat) },
    async deal({ t, n, words, bits, keys }) {
      const raw = new Uint8Array(8 * words.length), view = viewOf(raw)
      words.forEach((w, i) => { view.setBigUint64(8 * i, w, true) })
      give(concatBytes(Uint8Array.of(t, n), count(words.length), count(bits.length), raw, bits, ...keys))
      const parts = wasm.engine_deal() === 0 ? readList(said()) : null
      if (parts?.length !== n - t) throw new TypeError('the engine deals to no such group')
      return parts
    },
    async held(words, bits, text) {
      give(concatBytes(count(words), count(bits), text))
      return wasm.engine_held() === 0 ? said() : null
    },
    async mask(circuit, shares, pads) {
      give(concatBytes(packList([circuit, shares]), pads))
      if (wasm.engine_mask() !== 0) throw new TypeError('these are no shares of the outputs')
      return said()
    },
    async open(circuit, group, shown) {
      give(concatBytes(groupBytes(group), packList([circuit, ...shown])))
      if (wasm.engine_open() !== 0) return null
      const bytes = said(), view = viewOf(bytes)
      return Array.from({ length: bytes.length / 8 }, (_, i) => view.getBigUint64(8 * i, true))
    },
    async misfits(circuit, group, shown) {
      give(concatBytes(groupBytes(group), packList([circuit, ...shown])))
      return wasm.engine_misfits() === 0 ? [...said()] : null
    },
    async statement({ seat: { group, place, context, seed, circuit, shares }, rounds, inboxes, lacks }) {
      const missing = Uint8Array.from(group.seats, (_, p) => lacks.includes(p) ? 1 : 0)
      give(concatBytes(groupBytes(group), Uint8Array.of(place), context, seed, packList([circuit, shares]), count(rounds), missing, count(inboxes.length), ...inboxes.map(packList)))
      if (wasm.engine_statement() !== 0) throw new TypeError('this is not what a seat has of a run')
      return said()
    },
    async line(circuit, { group, stopper, said: all }, shares) {
      give(concatBytes(groupBytes(group), Uint8Array.of(stopper), packList([circuit, ...all]), shares))
      const code = wasm.engine_line()
      if (code < 0) throw new TypeError('these are no shares for the circuit')
      return code === 0 ? said() : null
    },
    async verdict({ group, stopper, said: all }, lines) {
      give(concatBytes(groupBytes(group), Uint8Array.of(stopper), packList(all), ...lines.flatMap(({ seat, line }) => [Uint8Array.of(seat), packList([line])])))
      const code = wasm.engine_verdict(), [one, other] = said()
      if (code === 0) return { is: 'lied', seats: [one!, other!] }
      if (code === 1) return { is: 'off', seat: one! }
      if (code < 0) throw new TypeError('no trial')
      return { is: code === 2 ? 'lines' : 'nobody' }
    },
  }
}

/** What goes to a worker and back. */
export type EngineCall =
  | { readonly id: number; readonly does: 'cost'; readonly circuit: Uint8Array; readonly group: EngineGroup | undefined }
  | { readonly id: number; readonly does: 'start'; readonly seat: EngineStart }
  | { readonly id: number; readonly does: 'step'; readonly seat: number; readonly inbox: readonly Uint8Array[] }
  | { readonly id: number; readonly does: 'drop'; readonly seat: number }
  | { readonly id: number; readonly does: 'deal'; readonly what: EngineDeal }
  | { readonly id: number; readonly does: 'held'; readonly words: number; readonly bits: number; readonly text: Uint8Array }
  | { readonly id: number; readonly does: 'mask'; readonly circuit: Uint8Array; readonly shares: Uint8Array; readonly pads: Uint8Array }
  | { readonly id: number; readonly does: 'open' | 'misfits'; readonly circuit: Uint8Array; readonly group: EngineGroup; readonly shown: readonly Uint8Array[] }
  | { readonly id: number; readonly does: 'statement'; readonly what: EngineTold }
  | { readonly id: number; readonly does: 'line'; readonly circuit: Uint8Array; readonly trial: EngineTrial; readonly shares: Uint8Array }
  | { readonly id: number; readonly does: 'verdict'; readonly trial: EngineTrial; readonly lines: readonly { readonly seat: number; readonly line: Uint8Array }[] }
export type EngineAnswer = { readonly id: number; readonly gives: unknown } | { readonly id: number; readonly refuses: string; readonly circuit: boolean }

/** A worker that runs `@chronolog/derivations/split/worker`: Node's, or a browser's. */
export type EngineWorker =
  | { postMessage(message: unknown): void; on(event: 'message', listener: (message: unknown) => void): unknown; on(event: 'error', listener: (error: Error) => void): unknown; on(event: 'exit', listener: () => void): unknown }
  | Worker

/** The engine in a worker. When the worker dies, all that is asked of it fails, and a seat starts anew from its disk with another one. */
export function workerEngine(worker: EngineWorker): SplitEngine {
  const open = new Map<number, { readonly give: (value: unknown) => void; readonly fail: (error: Error) => void }>()
  let count = 0, dead: Error | null = null
  const die = (why: string): void => {
    dead ??= new Error(`SPLIT_ENGINE_GONE: ${why}`)
    for (const { fail } of open.values()) fail(dead)
    open.clear()
  }
  const take = (data: unknown): void => {
    const answer = data as EngineAnswer, asked = open.get(answer.id)
    open.delete(answer.id)
    if ('gives' in answer) asked?.give(answer.gives)
    else asked?.fail(answer.circuit ? new SplitFormatError('invalid_circuit', answer.refuses) : new Error(answer.refuses))
  }
  if ('on' in worker) {
    worker.on('message', take)
    worker.on('error', error => { die(error.message) })
    worker.on('exit', () => { die('it ended') })
  } else {
    worker.addEventListener('message', event => { take(event.data) })
    worker.addEventListener('error', event => { die(event.message || 'it failed') })
  }
  const post = (call: EngineCall): void => { worker.postMessage(call) }
  const ask = <T>(call: (id: number) => EngineCall): Promise<T> => new Promise<T>((resolve, reject) => {
    if (dead !== null) { reject(dead); return }
    const id = count++
    open.set(id, { give: value => { resolve(value as T) }, fail: reject })
    post(call(id))
  })
  return {
    cost: (circuit, group) => ask(id => ({ id, does: 'cost', circuit, group })),
    start: seat => ask(id => ({ id, does: 'start', seat })),
    step: (seat, inbox) => ask(id => ({ id, does: 'step', seat, inbox })),
    drop: seat => { if (dead === null) post({ id: count++, does: 'drop', seat }) },
    deal: what => ask(id => ({ id, does: 'deal', what })),
    held: (words, bits, text) => ask(id => ({ id, does: 'held', words, bits, text })),
    mask: (circuit, shares, pads) => ask(id => ({ id, does: 'mask', circuit, shares, pads })),
    open: (circuit, group, shown) => ask(id => ({ id, does: 'open', circuit, group, shown })),
    misfits: (circuit, group, shown) => ask(id => ({ id, does: 'misfits', circuit, group, shown })),
    statement: what => ask(id => ({ id, does: 'statement', what })),
    line: (circuit, trial, shares) => ask(id => ({ id, does: 'line', circuit, trial, shares })),
    verdict: (trial, lines) => ask(id => ({ id, does: 'verdict', trial, lines })),
  }
}
