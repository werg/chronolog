/**
 * The form in which a program runs that has to stop where it waits for another process, starts one, or calls `fork`
 * (docs/WASI_PROCESSES.md, "Who runs"). It goes on from its frames, and in a copy's instance as well as in its own. The build
 * is the module with the source for the functions' resumed forms in a section of its own, which engines pass over.
 */
import { PROCESS_MAX_CALL_DEPTH } from './wasm-instrumentation.js'
import { compilePausing, openPausing, type PausingOptions } from './wasm-pausing.js'
import { StoppableProgram } from './wasm-stoppable-calls.js'

const SECTION = new TextEncoder().encode('chronolog.fork/v2')

/**
 * Build `lowered` (`lowerWasmExceptions`). `linking`: of a program that opens libraries, and of a library. `exactTrap`: with the
 * fuel exact at every trap, for which it is a little slower. Throws `WasmModuleRejectedError` for one with state that a copy
 * would lack: tables or segments that change while it runs.
 */
export function compileForkBuild(lowered: Uint8Array, memoryMaxBytes: number, linking?: PausingOptions['linking'], exactTrap = false): Uint8Array<ArrayBuffer> {
  const { bytes, source } = compilePausing(lowered, {
    ...(linking === 'side' ? {} : { allowWasiImports: true, allowProcImports: true }), memoryMaxBytes, forks: true,
    maxDepth: PROCESS_MAX_CALL_DEPTH, exactTrap, ...(linking === undefined ? {} : { linking }),
  })
  return withSource(bytes, source, exactTrap)
}

/** `build` with the fuel exact at every trap. It stops and goes on at the same places. */
export function exactForkBuild(build: Uint8Array): Uint8Array<ArrayBuffer> {
  const { source } = openForkBuild(build)!, emitted = openPausing(source, undefined, true).emit()
  let step = emitted.next()
  while (step.done !== true) step = emitted.next()
  return withSource(step.value, source, true)
}

function withSource(bytes: Uint8Array, source: Uint8Array, exactTrap: boolean): Uint8Array<ArrayBuffer> {
  // An id, a size of five bytes, the name with its length, whether its traps are exact, the source, and where that begins
  const from = bytes.length + 8 + SECTION.length, out = new Uint8Array(from + source.length + 4), size = out.length - bytes.length - 6
  out.set(bytes)
  out.set([0, ...[0, 7, 14, 21].map(shift => size >>> shift & 0x7f | 0x80), size >>> 28, SECTION.length], bytes.length)
  out.set(SECTION, bytes.length + 7)
  out[from - 1] = exactTrap ? 1 : 0
  out.set(source, from)
  new DataView(out.buffer).setUint32(from + source.length, from, true)
  return out
}

/** `source`: the program before the pass, which has its imports and exports. `null`: the build of a program that has no such form. */
export function openForkBuild(build: Uint8Array): { readonly source: Uint8Array; readonly program: StoppableProgram; readonly exactTraps: boolean } | null {
  const at = build.length < 4 ? 0 : new DataView(build.buffer, build.byteOffset + build.length - 4, 4).getUint32(0, true)
  if (at < SECTION.length + 1 || at > build.length - 4 || SECTION.some((b, i) => build[at - 1 - SECTION.length + i] !== b)) return null
  const source = build.subarray(at, build.length - 4), exactTraps = build[at - 1] === 1
  return { source, program: new StoppableProgram(openPausing(source, undefined, exactTraps)), exactTraps }
}
