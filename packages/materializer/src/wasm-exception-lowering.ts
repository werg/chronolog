/**
 * Lower Wasm exception handling to plain Wasm (docs/WASI_PROCESSES.md, "Exceptions").
 *
 * Implemented in Rust (`proofs/system/core/src/exceptions.rs`, compiled to `wasm-passes.wasm`)
 * so the runtime and the proof system run the exact same pass.
 */
import { WasmModuleRejectedError } from './wasm-instrumentation.js'
import { rustHasWasmExceptions, rustLowerWasmExceptions, rustSharedTagCode } from './wasm-passes.js'

/** The in-flight exception global a dynamic main exports and its side modules import. */
export const WASM_EXCEPTION_GLOBAL = '__chronolog_exn'

/**
 * How a module takes part in dynamic linking (docs/WASI_DYNAMIC_LINKING.md). A `main` imports
 * `env.dlopen`; its exported tags and in-flight exception are shared with the `side` modules it loads.
 */
export type ExceptionLinking = 'static' | 'main' | 'side'

/** Names what `lowerWasmExceptions` makes of a module, byte for byte. */
export const WASM_EXCEPTION_LOWERING = 'chronolog-wasm-exception-lowering/v1'

const reject = (reason: string): never => { throw new WasmModuleRejectedError(reason) }

/**
 * A shared tag's number, the same in every module of a process: derived from its name, with the
 * top bit set so it never equals a module-local tag's number (its index plus one).
 */
export function sharedTagCode(name: string): number {
  return rustSharedTagCode(name)
}

/** Whether a module uses Wasm exception handling (has a tag section or imports a tag). */
export function hasWasmExceptions(bytes: Uint8Array): boolean {
  return rustHasWasmExceptions(bytes, reject)
}

/** Lower Wasm exception handling (`try_table`, `try`, `throw`, `exnref`) to plain Wasm. */
export function lowerWasmExceptions(bytes: Uint8Array, linking: ExceptionLinking = 'static'): Uint8Array {
  const lowered = rustLowerWasmExceptions(bytes, linking, reject)
  if (lowered !== bytes && !WebAssembly.validate(lowered as Uint8Array<ArrayBuffer>)) reject('exception_lowering_invalid')
  return lowered
}
