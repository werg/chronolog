/**
 * `engine.wasm`: what three seats compute on shares (`rust/private/engine`, whose README says what a host owes it). It is an automaton: messages in, messages out, and the same seed and
 * messages give the same. It knows neither time nor network, and gives an output only after its own check.
 */
import { compileWasm, concatBytes, instantiateWasm, unpack } from '@chronolog/canonical'
import { ENGINE_WASM } from './engine-wasm.js'
import { packList, readList, SplitFormatError, viewOf } from './form.js'

export interface EngineStart {
  /** From 0. */
  readonly place: number
  /** `splitContext`, and 32 random bytes. **Both are new for every attempt.** */
  readonly context: Uint8Array
  readonly seed: Uint8Array
  readonly circuit: Uint8Array
  /** `engineShares`. */
  readonly shares: Uint8Array
}
/** A message for each place, or this seat's shares of the outputs, or why there won't be any. */
export type EngineSaid =
  | { readonly says: 'going'; readonly messages: readonly Uint8Array[] }
  | { readonly says: 'right'; readonly shares: Uint8Array }
  | { readonly says: 'wrong'; readonly why: 'check' | 'message' | 'broken'; readonly who: readonly number[] }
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
  cost(circuit: Uint8Array): Promise<SplitCost>
  /** A number for the seat. */
  start(seat: EngineStart): Promise<number>
  /** What the seat says to a message from each place. Its own is empty, and so are all of them the first time. */
  step(seat: number, inbox: readonly Uint8Array[]): Promise<EngineSaid>
  drop(seat: number): void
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
}
/** Three named seats. */
const GROUP = Uint8Array.of(3, 0)

/** The engine in this thread. A large circuit keeps it busy for seconds, so a page takes `workerEngine`. */
export async function splitEngine(module?: WebAssembly.Module): Promise<SplitEngine> {
  const wasm = instantiateWasm(module ?? await compileWasm(unpack(ENGINE_WASM), 'split-engine')).exports as unknown as Exports
  const give = (bytes: Uint8Array): void => {
    const at = wasm.engine_room(bytes.length) >>> 0
    new Uint8Array(wasm.memory.buffer, at, bytes.length).set(bytes)
  }
  const said = (): Uint8Array => new Uint8Array(wasm.memory.buffer, wasm.engine_said() >>> 0, wasm.engine_said_bytes() >>> 0).slice()
  const size = (bytes: Uint8Array): Uint8Array => {
    const out = new Uint8Array(4)
    viewOf(out).setUint32(0, bytes.length, true)
    return out
  }
  return {
    async cost(circuit) {
      give(concatBytes(GROUP, circuit))
      if (wasm.engine_cost() !== 0) throw new SplitFormatError('invalid_circuit', 'the engine does not take it')
      const view = viewOf(said()), at = (i: number): bigint => view.getBigUint64(8 * i, true)
      return { bytes: at(0), rounds: at(1), aheadBytes: at(2), aheadRounds: at(3), products: at(4) }
    },
    async start({ place, context, seed, circuit, shares }) {
      if (context.length !== 32 || seed.length !== 32) throw new TypeError('context and seed have 32 bytes')
      give(concatBytes(GROUP, Uint8Array.of(place), context, seed, size(circuit), circuit, shares))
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
  }
}

/** What goes to a worker and back. */
export type EngineCall =
  | { readonly id: number; readonly does: 'cost'; readonly circuit: Uint8Array }
  | { readonly id: number; readonly does: 'start'; readonly seat: EngineStart }
  | { readonly id: number; readonly does: 'step'; readonly seat: number; readonly inbox: readonly Uint8Array[] }
  | { readonly id: number; readonly does: 'drop'; readonly seat: number }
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
    cost: circuit => ask(id => ({ id, does: 'cost', circuit })),
    start: seat => ask(id => ({ id, does: 'start', seat })),
    step: (seat, inbox) => ask(id => ({ id, does: 'step', seat, inbox })),
    drop: seat => { if (dead === null) post({ id: count++, does: 'drop', seat }) },
  }
}
