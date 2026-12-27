/** Compiles a pinned program (`pinned-wasm.ts`), which loads this with the first module that a device has none of yet. */
import { compileWasmSync } from '@chronolog/canonical'
import { admitPinned, cachedPinnedWasm, compileFault, pinnedKey, PinnedWasmRejectedError, type PinnedWasm, type PinnedWasmOptions } from './pinned-wasm.js'
import { assertWasmCompilable } from './wasm-compile-budget.js'
import { instrumentWasmModule } from './wasm-instrumentation.js'
import { WasmModuleRejectedError } from './wasm-reader.js'

/** Everything that makes a module one no replica may use is decided here, from its bytes: the checks every sandboxed program gets. */
export function instrumentPinned(ref: string, bytes: Uint8Array, options: PinnedWasmOptions): Uint8Array<ArrayBuffer> {
  try {
    const instrumented = instrumentWasmModule(bytes, {
      memoryMaxBytes: options.memoryMaxBytes,
      ...(options.words === undefined ? { fixedMemories: true } : { words: options.words }),
      ...(options.forbidFloats === true ? { forbidFloats: true } : {}),
    }).bytes
    assertWasmCompilable(instrumented)
    return instrumented
  } catch (err) {
    if (err instanceof WasmModuleRejectedError) throw new PinnedWasmRejectedError(ref, err.message)
    throw err
  }
}

/**
 * Instrument and compile `bytes` (named `ref`, which the caller checked with `checkInlineProgram`
 * or got from a verified store), or throw `PinnedWasmRejectedError`. Cached per ref and options.
 * Synchronous: a browser's main thread refuses large modules this way (use `compilePinnedWasmAsync`).
 */
export function compilePinnedWasm(ref: string, bytes: Uint8Array, options: PinnedWasmOptions): PinnedWasm {
  const key = pinnedKey(ref, options, 'compilePinnedWasm')
  const cached = cachedPinnedWasm(ref, options)
  if (cached !== undefined) return cached
  const instrumented = instrumentPinned(ref, bytes, options)
  let module: WebAssembly.Module
  try { module = compileWasmSync(instrumented, 'pinned') } catch (err) { throw compileFault(ref, err) }
  return admitPinned(key, ref, module, options)
}
