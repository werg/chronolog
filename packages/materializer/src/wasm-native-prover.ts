/** Makes the Wasm-native proof of a run (docs/WASM_NATIVE_PROOFS.md) with `proofs/wasm-native/prover`, a WebAssembly module without imports. */
import { compileWasm, concatBytes, hexToBytes, instantiateWasm, unpackAhead } from '@chronolog/canonical'
import type { WasiProcessRun } from './wasi-process-run.js'

const field = (bytes: Uint8Array): Uint8Array => {
  const out = new Uint8Array(4 + bytes.length)
  new DataView(out.buffer).setUint32(0, bytes.length, true)
  out.set(bytes, 4)
  return out
}

/** What the prover is asked for this run of `module`, with fresh random bytes. Whoever has these bytes knows all of the run. */
export function wasmNativeAsk(run: WasiProcessRun, module: Uint8Array): Uint8Array {
  const { limits, environment, place, input, args } = run.fields
  return concatBytes(crypto.getRandomValues(new Uint8Array(32)), new Uint8Array(32), hexToBytes(run.input.saltHex), limits, field(module), field(environment), field(place), field(input), field(args))
}

/**
 * How much is committed to at once, in words. The memory goes by the next power of two: 0.5 GB for 2^23 (`private-balance`), 2.9 GB for 2^25 (`private-notes`). The next would take more than the
 * 4 GB that a WebAssembly module can have. A larger run would be proved in several parts, which are more than a certificate takes.
 */
const MOST_WORDS = 2 ** 25

interface ProverExports {
  readonly memory: WebAssembly.Memory
  readonly chronolog_prover_alloc: (size: number) => number
  readonly chronolog_prover_prove: (asked: number, length: number, mostWords: number) => bigint
  readonly chronolog_prover_look: (asked: number, length: number, mostWords: number) => bigint
}
export interface WasmNativeProved { readonly run: Uint8Array; readonly proof: Uint8Array }

let compiled: Promise<WebAssembly.Module> | undefined
const proverModule = (): Promise<WebAssembly.Module> => compiled ??= (async () => {
  const { WASM_NATIVE_PROVER_WASM } = await import(/*! @chronolog-lazy */ './wasm-native-prover-wasm.js')
  return compileWasm(await unpackAhead(WASM_NATIVE_PROVER_WASM), 'wasm-native-prover')
})().catch((error: unknown) => { compiled = undefined; throw error })

async function asks(what: 'chronolog_prover_prove' | 'chronolog_prover_look', asked: Uint8Array, mostWords: number): Promise<Uint8Array> {
  const exports = instantiateWasm(await proverModule()).exports as unknown as ProverExports
  const at = exports.chronolog_prover_alloc(asked.length) >>> 0
  new Uint8Array(exports.memory.buffer, at, asked.length).set(asked)
  let answer: bigint
  try { answer = BigInt.asUintN(64, exports[what](at, asked.length, mostWords)) }
  catch (error) { throw new Error(`WASM_NATIVE_PROVER_FAILED: with ${exports.memory.buffer.byteLength / 2 ** 20} MiB of memory`, { cause: error }) }
  const bytes = new Uint8Array(exports.memory.buffer, Number(answer & 0xffff_ffffn), Number((answer >> 32n) & 0x7fff_ffffn)).slice()
  if (answer >> 63n === 1n) {
    const why = new TextDecoder().decode(bytes)
    throw new Error(`${why.startsWith('too large') ? 'WASM_NATIVE_TOO_LARGE' : 'WASM_NATIVE_NO_PROOF'}: ${why}`)
  }
  return bytes
}

/**
 * Proves on this thread, which does nothing else meanwhile: seconds for a small program, up to a minute for a larger one. A session does it on a worker (`WasiRunLane.prove`).
 * What has no proof yet is refused (`WASM_NATIVE_NO_PROOF`), and so is a private run that is too large for this memory (`WASM_NATIVE_TOO_LARGE`), as soon as it was run and before anything is proved.
 */
export async function proveWasmNative(asked: Uint8Array, mostWords = MOST_WORDS): Promise<WasmNativeProved> {
  const bytes = await asks('chronolog_prover_prove', asked, mostWords)
  return { run: bytes.slice(0, 32), proof: bytes.slice(64) }
}

/**
 * Whether `proveWasmNative` would make a proof of this, and if not why, by the same errors: the run is run, and nothing is proved. Seconds at most. Returns the run's name. Of a public run close to the limit of the
 * memory it can say `WASM_NATIVE_TOO_LARGE` although there is a proof.
 */
export async function checkWasmNative(asked: Uint8Array, mostWords = MOST_WORDS): Promise<{ readonly run: Uint8Array }> {
  return { run: await asks('chronolog_prover_look', asked, mostWords) }
}
