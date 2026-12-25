/**
 * The form in which a program runs that has to stop where it waits for another process, starts one, or calls `fork`
 * (docs/WASI_PROCESSES.md, "Who runs"). It goes on from its frames, and in a copy's instance as well as in its own. The build
 * is the module with the source for the functions' resumed forms in a section of its own, which engines pass over.
 */
import { WasmModuleRejectedError } from './wasm-instrumentation.js'
import { compilePausing, openPausing } from './wasm-pausing.js'
import { StoppableProgram } from './wasm-stoppable-calls.js'

const SECTION = new TextEncoder().encode('chronolog.fork/v1')

/** Build `lowered` (`lowerWasmExceptions`). Throws `WasmModuleRejectedError` for one with state that a copy would lack: tables or segments that change while it runs. */
export function compileForkBuild(lowered: Uint8Array, memoryMaxBytes: number): Uint8Array<ArrayBuffer> {
  const { bytes, source } = compilePausing(lowered, { allowWasiImports: true, allowProcImports: true, memoryMaxBytes, forks: true })
  // An id, a size of five bytes, the name with its length, the source, and where that begins
  const from = bytes.length + 7 + SECTION.length, out = new Uint8Array(from + source.length + 4), size = out.length - bytes.length - 6
  out.set(bytes)
  out.set([0, ...[0, 7, 14, 21].map(shift => size >>> shift & 0x7f | 0x80), size >>> 28, SECTION.length], bytes.length)
  out.set(SECTION, bytes.length + 7)
  out.set(source, from)
  new DataView(out.buffer).setUint32(from + source.length, from, true)
  return out
}

/** `source`: the program before the pass, which has its imports and exports. */
export function openForkBuild(build: Uint8Array): { readonly source: Uint8Array; readonly program: StoppableProgram } {
  const at = build.length < 4 ? 0 : new DataView(build.buffer, build.byteOffset + build.length - 4, 4).getUint32(0, true)
  if (at < SECTION.length || at > build.length - 4 || SECTION.some((b, i) => build[at - SECTION.length + i] !== b)) throw new WasmModuleRejectedError('no_fork_build')
  const source = build.subarray(at, build.length - 4)
  return { source, program: new StoppableProgram(openPausing(source)) }
}
