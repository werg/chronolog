/**
 * The form in which a program runs that has to stop where it waits for another process, starts one, or calls `fork`
 * (docs/WASI_PROCESSES.md, "Who runs"). It goes on from its frames, and in a copy's instance as well as in its own. Who runs it
 * needs its source too, for the functions' resumed forms. That is the program itself, which is content of its own, so the build
 * names it, in a section that engines pass over. Only what lowering made another module of (`lowerWasmExceptions`) is in there.
 */
import { bytesToHex, hexToBytes, sha256Sync } from '@chronolog/canonical'
import { PROCESS_MAX_CALL_DEPTH } from './wasm-instrumentation.js'
import { compilePausing, openPausing, type PausingOptions } from './wasm-pausing.js'
import { StoppableProgram, type ResumeForm } from './wasm-stoppable-calls.js'

const SECTION = new TextEncoder().encode('chronolog.fork/v3')
/** An id, a size of five bytes, and the name with its length. */
const HEAD = 7 + SECTION.length, NAMED = 32

/** The bytes to run and to keep, and with them the source that `openPausing` reads. */
export interface ForkBuild { readonly bytes: Uint8Array<ArrayBuffer>; readonly source: Uint8Array }

/** `program`, which the build names by the hash `named` (`wasiProcV3BuildSource`), and what it is once it is lowered: the same bytes, mostly. */
export interface ForkProgram { readonly named: string; readonly program: Uint8Array; readonly lowered: Uint8Array }

/**
 * Build a program. `linking`: of one that opens libraries, and of a library. `exactTrap`: with the fuel exact at every trap, for
 * which it is a little slower. Throws `WasmModuleRejectedError` for one with state that a copy would lack: tables or segments that
 * change while it runs.
 */
export function compileForkBuild({ named, program, lowered }: ForkProgram, memoryMaxBytes: number, linking?: PausingOptions['linking'], exactTrap = false): ForkBuild {
  const { bytes, source } = compilePausing(lowered, {
    ...(linking === 'side' ? {} : { allowWasiImports: true, allowProcImports: true }), memoryMaxBytes, forks: true,
    maxDepth: PROCESS_MAX_CALL_DEPTH, exactTrap, ...(linking === undefined ? {} : { linking }),
  })
  // What the pass knows of the whole program, and the program where nobody else has it so
  const known = source.subarray(lowered.length), own = lowered === program ? new Uint8Array(0) : lowered
  const from = bytes.length + HEAD, end = from + NAMED + 4 + known.length + own.length, out = new Uint8Array(end + 4), view = new DataView(out.buffer), size = out.length - bytes.length - 6
  out.set(bytes)
  out.set([0, ...[0, 7, 14, 21].map(shift => size >>> shift & 0x7f | 0x80), size >>> 28, SECTION.length], bytes.length)
  out.set(SECTION, bytes.length + 7)
  out.set(hexToBytes(named), from)
  view.setUint32(from + NAMED, known.length, true)
  out.set(known, from + NAMED + 4)
  out.set(own, from + NAMED + 4 + known.length)
  view.setUint32(end, from, true)
  return { bytes: out, source }
}

/** The same program with the fuel exact at every trap, from its `source`. It stops and goes on at the same places. */
export function exactForkBuild(source: Uint8Array): Uint8Array<ArrayBuffer> {
  const emitted = openPausing(source, undefined, true).emit()
  let step = emitted.next()
  while (step.done !== true) step = emitted.next()
  return step.value
}

/** What a kept build says of its source. `null`: it is of a program that has no such form. */
export interface ForkSource {
  /** The program's name. */
  readonly named: string
  /** Whether the program's bytes are needed for the source. */
  readonly needsProgram: boolean
  /** The source. `program` gives the program's bytes, and is asked only where they are needed. */
  readonly source: (program: () => Uint8Array) => Uint8Array
}
export function forkSourceOf(build: Uint8Array): ForkSource | null {
  const view = new DataView(build.buffer, build.byteOffset, build.byteLength), end = build.length - 4, from = end < 0 ? 0 : view.getUint32(end, true)
  if (from < HEAD || from + NAMED + 4 > end || SECTION.some((b, i) => build[from - SECTION.length + i] !== b)) return null
  const at = from + NAMED + 4, length = view.getUint32(at - 4, true)
  if (at + length > end) return null
  const known = build.subarray(at, at + length), own = build.subarray(at + length, end)
  return {
    named: bytesToHex(build.subarray(from, from + NAMED)), needsProgram: own.length === 0,
    source: program => {
      const lowered = own.length === 0 ? program() : own, source = new Uint8Array(lowered.length + known.length)
      source.set(lowered)
      source.set(known, lowered.length)
      return source
    },
  }
}

/** What a run stops such a program with and goes on with. */
export const stoppableProgram = (source: Uint8Array, exactTraps = false): StoppableProgram =>
  new StoppableProgram(openPausing(source, undefined, exactTraps), exactTraps ? undefined : providedForms(source))

/** The forms that a host brings, by the hex SHA-256 of the program's source. */
const broughtForms = new Map<string, ResumeForm>()
export function provideForms(source: string, form: ResumeForm): void { broughtForms.set(source, form) }
const providedForms = (source: Uint8Array): ResumeForm | undefined =>
  broughtForms.size === 0 ? undefined : broughtForms.get(bytesToHex(sha256Sync(source)))
