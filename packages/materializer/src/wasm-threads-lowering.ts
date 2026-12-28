/**
 * Lowers a program built for `wasm32-wasip1-threads` to plain Wasm (docs/THREADS.md), and lowers
 * atomic instructions of a dynamically linked library (`side`).
 *
 * Implemented in Rust (`proofs/system/core/src/side_atomics.rs`, compiled to `wasm-passes.wasm`)
 * so the runtime and the proof system run the exact same pass.
 */
import { WasmModuleRejectedError } from './wasm-instrumentation.js'
import { rustHasWasmThreads, rustLowerWasmThreads } from './wasm-passes.js'

/** Names, for proofs, what `lowerWasmThreads` makes of a module, byte for byte. */
export const WASM_THREADS_LOWERING = 'chronolog-wasm-threads-lowering/v1'

const reject = (reason: string): never => { throw new WasmModuleRejectedError(reason) }

/** Whether a module has a shared memory, as every program for threads. */
export function hasWasmThreads(bytes: Uint8Array): boolean {
  return rustHasWasmThreads(bytes, reject)
}

/** The module without threads' instructions, or `bytes` where it has no shared memory; a library (`side`) without its atomic ones, or `bytes`. */
export function lowerWasmThreads(bytes: Uint8Array, linking?: 'side'): Uint8Array {
  const lowered = rustLowerWasmThreads(bytes, linking === 'side', reject)
  if (lowered !== bytes && !WebAssembly.validate(lowered as Uint8Array<ArrayBuffer>)) reject('threads_lowering_invalid')
  return lowered
}
