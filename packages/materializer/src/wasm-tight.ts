/**
 * The canonical program of `instrumentWasmModule` with less work in it, for runs that go from their beginning to their end:
 * a NaN is made canonical only where the program could tell (`body_walk.rs`), and in a function with a loop the fuel counter is
 * in a local too, so that no charge waits for memory. Runs in the single Rust implementation (`meter.rs` + `body_walk.rs`).
 */
import { meterWasmModule, type InstrumentedWasm, type WasmInstrumentationOptions } from './wasm-instrumentation.js'

export function tightenWasmModule(bytes: Uint8Array, options: WasmInstrumentationOptions = {}): InstrumentedWasm {
  return meterWasmModule(bytes, { ...options, tight: true })
}
