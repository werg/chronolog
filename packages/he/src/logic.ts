/**
 * Any program on encrypted data, under a person's own key (docs/HOMOMORPHIC_LOGIC.md): comparisons, choices and arithmetic, bit by bit and slowly.
 *
 *   const logic = new Logic(await compileWasm(bytes, 'logic'))               // '@chronolog/he/logic.wasm'
 *   const { seed, evaluationKey } = logic.key()                              // the person. The seed stays on the device
 *   const sealed = logic.seal(seed, circuit, [700n, 650n])                   // `circuit`: a file of `secret-compiler keyed`
 *   const output = await logic.evaluate({ circuit, evaluationKey, sealed })  // whoever computes: none of the three says anything
 *   logic.open(seed, circuit, sealed, output)                                // the person again
 *
 * Evaluation draws nothing, so who doubts an output evaluates again and compares the bytes. **Do that, or have it done, before acting on one in a way that others see** (§6).
 */
import { hostFaultIn, HostFaultError, instantiateWasm } from '@chronolog/canonical'

/** In the order of the crate's codes, which are −1, −2 and so on. */
const REASONS = ['circuit', 'key', 'inputs', 'output', 'value', 'order'] as const
export type LogicReason = typeof REASONS[number]
/** What was given isn't what it has to be. Every device comes to the same. */
export class LogicError extends Error {
  readonly code = 'HE_LOGIC_REFUSED' as const
  constructor(readonly reason: LogicReason) {
    super(`HE_LOGIC_REFUSED: ${reason}`)
    this.name = 'LogicError'
  }
}

/** What whoever computes is given. */
export interface LogicWork {
  readonly circuit: Uint8Array
  readonly evaluationKey: Uint8Array
  readonly sealed: Uint8Array
}
export interface LogicRun extends LogicWork {
  readonly signal?: AbortSignal
  /** After each gate. A gate takes some tenth of a second. */
  readonly onProgress?: (gatesLeft: number) => void
}

type Call = (pointer: number, length: number) => number
interface LogicExports {
  readonly memory: WebAssembly.Memory
  logic_alloc(length: number): number
  logic_free(pointer: number, length: number): void
  logic_out_ptr(): number
  logic_out_len(): number
  readonly logic_key: Call
  readonly logic_seal: Call
  readonly logic_open: Call
  readonly logic_load: Call
  readonly logic_begin: Call
  logic_step(most: number): number
  logic_output(): number
}

/** One instance, for one thing: a key takes 90 MB, and memory that an instance took it never gives back. */
class Instance {
  private readonly m: LogicExports
  constructor(module: WebAssembly.Module) { this.m = instantiateWasm(module).exports as unknown as LogicExports }

  /** The module refuses what it can't take. So a trap is its memory running out, or a fault in it, and never an answer about the input. */
  private said(call: (m: LogicExports) => number): number {
    let code: number
    try { code = call(this.m) } catch (cause) { throw hostFaultIn(cause) ?? new HostFaultError(`logic.wasm: ${String(cause)}`, { cause }) }
    if (code < 0) throw new LogicError(REASONS[-code - 1] ?? 'order')
    return code
  }
  private answer(): Uint8Array<ArrayBuffer> { return new Uint8Array(this.m.memory.buffer, this.m.logic_out_ptr() >>> 0, this.m.logic_out_len() >>> 0).slice() }

  /** Several parts stand one after the other, each but the last behind its length. */
  call(op: 'logic_key' | 'logic_seal' | 'logic_open' | 'logic_load' | 'logic_begin', ...parts: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
    const length = parts.reduce((sum, part) => sum + part.length, 4 * (parts.length - 1))
    this.said(m => {
      const from = m.logic_alloc(length) >>> 0, room = new Uint8Array(m.memory.buffer, from, length), view = new DataView(m.memory.buffer, from, length)
      let at = 0
      parts.forEach((part, i) => {
        if (i < parts.length - 1) {
          view.setUint32(at, part.length, true)
          at += 4
        }
        room.set(part, at)
        at += part.length
      })
      const code = m[op](from, length)
      m.logic_free(from, length)
      return code
    })
    return this.answer()
  }
  step(): number { return this.said(m => m.logic_step(1)) }
  output(): Uint8Array<ArrayBuffer> {
    this.said(m => m.logic_output())
    return this.answer()
  }
}

const random = (length: number): Uint8Array<ArrayBuffer> => globalThis.crypto.getRandomValues(new Uint8Array(length))
const WORD = 8
const soon = (): Promise<void> => new Promise(resolve => { setTimeout(resolve) })

export class Logic {
  constructor(private readonly module: WebAssembly.Module) {}

  /** A key for one session (§6). The evaluation key has 31 MB, and everybody may have it. */
  key(seed: Uint8Array = random(32)): { readonly seed: Uint8Array; readonly evaluationKey: Uint8Array } {
    return { seed, evaluationKey: new Instance(this.module).call('logic_key', seed) }
  }
  /** One number without a sign for each input of the circuit. */
  seal(seed: Uint8Array, circuit: Uint8Array, values: readonly bigint[], coins: Uint8Array = random(32)): Uint8Array {
    const bytes = new Uint8Array(WORD * values.length), view = new DataView(bytes.buffer)
    values.forEach((value, i) => {
      if (BigInt.asUintN(64, value) !== value) throw new LogicError('value')
      view.setBigUint64(WORD * i, value, true)
    })
    try { return new Instance(this.module).call('logic_seal', seed, coins, circuit, bytes) } finally { bytes.fill(0) }
  }
  /** Refuses an output of another circuit or other inputs, and a damaged one. It can't tell whether whoever computed made it up. */
  open(seed: Uint8Array, circuit: Uint8Array, sealed: Uint8Array, output: Uint8Array): readonly bigint[] {
    const bytes = new Instance(this.module).call('logic_open', seed, circuit, sealed, output), view = new DataView(bytes.buffer)
    return Array.from({ length: bytes.length / WORD }, (_, i) => view.getBigUint64(WORD * i, true))
  }
  /** Works the circuit out. Other work of the thread gets its turn after each gate; in a page it belongs in a worker. */
  async evaluate({ circuit, evaluationKey, sealed, signal, onProgress }: LogicRun): Promise<Uint8Array> {
    const run = new Instance(this.module)
    run.call('logic_load', evaluationKey)
    run.call('logic_begin', circuit, sealed)
    for (;;) {
      signal?.throwIfAborted()
      const left = run.step()
      onProgress?.(left)
      if (left === 0) return run.output()
      await soon()
    }
  }
}
