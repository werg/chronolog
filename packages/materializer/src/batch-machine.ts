/**
 * One instance of a batch program, called with one message at a time under the meter.
 *
 * What ends a call without an answer is told apart by who did it, since only what every device sees alike may lead to an outcome:
 * - the program (`Stopped`): its instructions ran out, it trapped, or it answered with something that is no message. The meter, the depth of
 *   calls (`WASM_MAX_CALL_DEPTH`) and the size of the memory are all counted in the module itself, so each engine stops it at one place.
 * - this device (`HostFaultError`): the engine had no room for memory that the program may have (the module's own flag says so, since the
 *   program only sees a trap), its stack was used up, or anything else that is no trap of the program.
 */
import { instantiateWasm } from '@chronolog/canonical'
import { BatchMessageError, MAX_BATCH_MESSAGE_BYTES, readAnswer, type BatchAnswer } from './batch-messages.js'
import { KnownNodes } from './batch-nodes.js'
import type { PinnedWasm } from './pinned-wasm.js'
import { HostFaultError } from './sandbox-errors.js'
import { WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT } from './wasm-instrumentation.js'

/** `work`: the instructions ran out. `memory`: more than its share. `lost`: it spoke of a node that this instance was never handed. */
export type StopReason = 'work' | 'trap' | 'memory' | 'message' | 'size' | 'lost'

/** The program did not answer. The instance is of no use any more. */
export class Stopped extends Error {
  constructor(readonly reason: StopReason, readonly detail: string) {
    super(`${reason}: ${detail}`)
    this.name = 'Stopped'
  }
}

/** Process-wide counts, for tests and measurements. `memoryBytes` is the most that one instance took. */
export const batchCounters = { instances: 0, calls: 0, instructions: 0, alone: 0, workLimits: 0, memoryBytes: 0 }
export function resetBatchCounters(): void {
  for (const key of Object.keys(batchCounters) as (keyof typeof batchCounters)[]) batchCounters[key] = 0
}

type Export = (...args: number[]) => unknown

export class BatchMachine {
  readonly known = new KnownNodes()
  /** Whether a call before this one has left something in it. */
  used = false
  readonly #memory: WebAssembly.Memory
  readonly #fuel: WebAssembly.Global
  readonly #depth: WebAssembly.Global
  readonly #refused: WebAssembly.Global
  readonly #alloc: Export
  readonly #call: Export

  constructor(program: PinnedWasm) {
    let x: WebAssembly.Exports
    try {
      x = instantiateWasm(program.module).exports
    } catch (error) {
      throw new HostFaultError(`batch program: no instance: ${String(error)}`, { cause: error })
    }
    batchCounters.instances++
    this.#memory = x['memory'] as WebAssembly.Memory
    this.#fuel = x[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
    this.#depth = x[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global
    this.#refused = x[WASM_GROW_REFUSED_GLOBAL_EXPORT] as WebAssembly.Global
    this.#alloc = x['alloc'] as Export
    this.#call = x['call'] as Export
  }

  /** What it takes of this device now. It never gets smaller. */
  get memoryBytes(): number { return this.#memory.buffer.byteLength }

  /** Send a message and read the answer, for at most so many instructions. */
  call(message: Uint8Array, maxInstructions: number): { readonly answer: BatchAnswer; readonly instructions: number; readonly bytes: number } {
    const { said, instructions } = this.say(message, maxInstructions, MAX_BATCH_MESSAGE_BYTES)
    try {
      // The decoder copies what it hands out, so nothing of the answer lies in the module's memory
      return { answer: readAnswer(said), instructions, bytes: said.length }
    } catch (error) {
      if (error instanceof BatchMessageError) throw new Stopped('message', error.message)
      throw error
    }
  }

  /** The same for bytes that mean something only to whoever asks. They still lie in the module's memory. */
  say(message: Uint8Array, maxInstructions: number, maxBytes: number): { readonly said: Uint8Array; readonly instructions: number } {
    const most = BigInt(Math.max(0, Math.floor(maxInstructions)))
    this.#fuel.value = most
    batchCounters.calls++
    let raw: unknown
    try {
      this.#depth.value = 0
      const at = this.#run(() => this.#alloc(message.length))
      if (typeof at !== 'number' || (at >>> 0) + message.length > this.memoryBytes) throw new Stopped('message', 'alloc gave no room')
      new Uint8Array(this.#memory.buffer, at >>> 0, message.length).set(message)
      this.#depth.value = 0
      raw = this.#run(() => this.#call(at, message.length))
    } finally {
      this.used = true
      const left = this.#fuel.value as bigint
      batchCounters.instructions += Number(most - (left < 0n ? 0n : left))
      batchCounters.memoryBytes = Math.max(batchCounters.memoryBytes, this.memoryBytes)
    }
    if (typeof raw !== 'bigint') throw new Stopped('message', 'call gave no place')
    const packed = BigInt.asUintN(64, raw)
    const at = Number(packed >> 32n)
    const length = Number(packed & 0xffff_ffffn)
    if (length > maxBytes) throw new Stopped('size', `an answer of ${length} bytes`)
    if (at + length > this.memoryBytes) throw new Stopped('message', 'an answer outside the memory')
    return { said: new Uint8Array(this.#memory.buffer, at, length), instructions: Number(most - (this.#fuel.value as bigint)) }
  }

  #run(call: () => unknown): unknown {
    try {
      return call()
    } catch (error) {
      if ((this.#refused.value as number) !== 0) throw new HostFaultError('batch program: this device has no more memory', { cause: error })
      if (!(error instanceof WebAssembly.RuntimeError)) throw new HostFaultError(`batch program: ${String(error)}`, { cause: error })
      if ((this.#fuel.value as bigint) < 0n) throw new Stopped('work', 'its instructions ran out')
      throw new Stopped('trap', error.message)
    }
  }
}
