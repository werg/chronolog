/** Calls into `he.wasm` (docs/HOMOMORPHIC.md §15.2). It imports nothing, so every seed and coin comes from here. */
import { type CborValue, compileWasm, encodeCanonicalCbor, hostFaultIn, HostFaultError, instantiateWasm, unpackAhead } from '@chronolog/canonical'
import { decodeValue } from './codec.js'
import { HE_WASM } from './he-wasm.js'

/** In the order of the crate's error codes, which are −1, −2 and so on. */
const REASONS = ['not-canonical', 'bound', 'budget', 'level', 'set', 'box', 'committee', 'predicate', 'job', 'kind', 'value'] as const
export type HeReason = typeof REASONS[number]
/** `he.wasm` refused its input. Every device comes to the same. */
export class HeError extends Error {
  readonly code = 'HE_REFUSED' as const
  constructor(readonly reason: HeReason, readonly op: string) {
    super(`HE_REFUSED: ${op}: ${reason}`)
    this.name = 'HeError'
  }
}

const OPS = {
  single_keygen: 1, encrypt: 2, decrypt_single: 3, add: 4, sub: 5, add_plain: 6, mul_scalar: 7, mul_plain: 8, mul: 9, mod_switch: 10, seal_statement: 11,
  box_seal: 12, box_open: 13, box_open_with_coins: 14, derive: 15, bgv_part: 16, bgv_public: 17, lk_part: 18, lk_public: 19, lk_encaps: 20, lk_decaps: 21,
  share: 22, combine: 23, rkg_round1: 24, rkg_sum1: 25, rkg_round2: 26, rkg_finish: 27, eval: 28, result: 29, nu_max: 30, hash: 31, day_leaves: 32,
  day_path: 33, window_public: 34, reseal: 35, reseal_open: 36, match_bounds: 37, match_query: 38, match_answer: 39, match_open: 40, match_take: 41,
} as const
export type HeOp = keyof typeof OPS
/** An input: integers as numbers too, and maps as objects. A field that is `undefined` is left out. */
export type Arg = bigint | number | string | Uint8Array | null | readonly Arg[] | { readonly [field: string]: Arg | undefined }

function cbor(arg: Arg): CborValue {
  if (typeof arg === 'number') return BigInt(arg)
  if (arg === null || typeof arg !== 'object' || arg instanceof Uint8Array) return arg
  if (Array.isArray(arg)) return (arg as readonly Arg[]).map(cbor)
  return new Map(Object.entries(arg as Readonly<Record<string, Arg | undefined>>).flatMap(([name, value]) => value === undefined ? [] : [[name, cbor(value)]]))
}

interface HeExports {
  readonly memory: WebAssembly.Memory
  he_alloc(length: number): number
  he_free(pointer: number, length: number): void
  he_call(op: number, pointer: number, length: number): number
  he_out_ptr(): number
  he_out_len(): number
}

export class HeModule {
  private loaded: HeExports | null = null
  constructor(private readonly module: WebAssembly.Module) {}

  /** The answer's bytes. `input` is the call's canonical CBOR, and the module wipes its copy. */
  raw(op: HeOp, input: Uint8Array): Uint8Array<ArrayBuffer> {
    let code: number
    try {
      const m = this.loaded ??= instantiateWasm(this.module).exports as unknown as HeExports
      const at = m.he_alloc(input.length)
      new Uint8Array(m.memory.buffer, at >>> 0, input.length).set(input)
      code = m.he_call(OPS[op], at, input.length)
      m.he_free(at, input.length)
      if (code === 0) return new Uint8Array(m.memory.buffer, m.he_out_ptr() >>> 0, m.he_out_len() >>> 0).slice()
    } catch (cause) {
      // Whatever stopped halfway isn't used again
      this.loaded = null
      // The module refuses what it can't take. So a trap is its memory running out, or a fault in it, and never an answer about the input
      throw hostFaultIn(cause) ?? new HostFaultError(`he.wasm: ${op}: ${String(cause)}`, { cause })
    }
    throw new HeError(REASONS[-code - 1] ?? 'not-canonical', op)
  }
  private encoded(op: HeOp, input: Readonly<Record<string, Arg | undefined>>): Uint8Array<ArrayBuffer> {
    const bytes = encodeCanonicalCbor(cbor(input))
    try { return this.raw(op, bytes) } finally { bytes.fill(0) }
  }
  /** An op whose whole answer is a record: its bytes. */
  record(op: HeOp, input: Readonly<Record<string, Arg | undefined>>): Uint8Array<ArrayBuffer> { return this.encoded(op, input) }
  bytes(op: HeOp, input: Readonly<Record<string, Arg | undefined>>): Uint8Array { return decodeValue(this.encoded(op, input)) as Uint8Array }
  list<T extends Uint8Array | bigint | null = Uint8Array>(op: HeOp, input: Readonly<Record<string, Arg | undefined>>): readonly T[] {
    return decodeValue(this.encoded(op, input)) as unknown as readonly T[]
  }
  /** An op that answers with a map. */
  fields<T extends Readonly<Record<string, unknown>>>(op: HeOp, input: Readonly<Record<string, Arg | undefined>> | Uint8Array): T {
    const answer = input instanceof Uint8Array ? this.raw(op, input) : this.encoded(op, input)
    return Object.fromEntries(decodeValue(answer) as ReadonlyMap<string, CborValue>) as T
  }
}

let embedded: Promise<HeModule> | null = null
/** `module`: for a runtime that compiles nothing while it runs (workerd), which imports `@chronolog/he/he.wasm` statically. */
export async function loadModule(module?: WebAssembly.Module): Promise<HeModule> {
  if (module !== undefined) return new HeModule(module)
  embedded ??= (async () => new HeModule(await compileWasm(await unpackAhead(HE_WASM), 'he', { cacheCode: true })))()
  try { return await embedded } catch (error) { embedded = null; throw error }
}
