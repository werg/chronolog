/**
 * The canonical program of `instrumentWasmModule` with less work in it, for runs that go from their beginning to their end:
 * a NaN is made canonical only where the program could tell (`body_walk.rs`), and in a function with a loop the fuel counter is
 * in a local too, so that no charge waits for memory. Runs in the single Rust implementation (`meter.rs` + `body_walk.rs`).
 */
import { HostFaultError } from './sandbox-errors.js'
import { WasmModuleRejectedError, WasmReader, type InstrumentedWasm, type WasmInstrumentationOptions } from './wasm-instrumentation.js'
import { rustMeterWasmModule } from './wasm-passes.js'

const engineRunsSeveralMemories = (): boolean =>
  WebAssembly.validate(Uint8Array.of(0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 5, 7, 2, 1, 0, 0, 1, 0, 0))

function declaresSeveralMemories(bytes: Uint8Array): boolean {
  const r = new WasmReader(bytes)
  r.pos = 8
  while (!r.done) {
    const id = r.byte(), size = r.u32()
    if (id === 5) return r.u32() > 1
    r.skip(size)
  }
  return false
}

export function tightenWasmModule(bytes: Uint8Array, options: WasmInstrumentationOptions = {}): InstrumentedWasm {
  const clampPages = options.memoryMaxBytes === undefined ? null : Math.floor(options.memoryMaxBytes / 65_536)
  if (clampPages !== null && (!Number.isSafeInteger(clampPages) || clampPages < 0)) throw new Error('WASM_MEMORY_MAX_INVALID')
  if (options.fixedMemories === true && !WebAssembly.validate(bytes as Uint8Array<ArrayBuffer>)
      && !engineRunsSeveralMemories() && declaresSeveralMemories(bytes)) {
    throw new HostFaultError('wasm: this engine runs modules with one memory only')
  }
  return rustMeterWasmModule(bytes, { ...options, tight: true }, reason => { throw new WasmModuleRejectedError(reason) })
}
