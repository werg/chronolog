/**
 * One-shot programs for a host that may compile nothing at run time, as a Cloudflare Worker: its WebAssembly modules are part of
 * its deployment. `prebuildProgram` makes, where the host is built, all that running a program compiles, and the host gives it
 * back compiled (`providePrebuiltPrograms`). What a run answers is the same: the modules are those that a device makes for itself.
 */
import { base64ToBytes, bytesToHex, provideWasmModules, sha256Sync, unpack } from '@chronolog/canonical'
import { FILE_VIEW_WASM } from './file-view-wasm.js'
import { KERNEL_PARTS_WASM } from './kernel-parts-wasm.js'
import { PAGE_MARKS_WASM } from './page-marks.js'
import { SCAN_WASM } from './process-image.js'
import { provideBuild, wasiProcV3BuildKey, wasiProcV3BuildSource } from './program-builds.js'
import { wasiProcV3Build } from './wasi-proc-v3.js'
import { isDynamicMain } from './wasm-dynamic-linking.js'
import { forkSourceOf, provideForms } from './wasm-fork-build.js'
import { encodeU32 } from './wasm-instrumentation.js'
import { WASM_PASSES_WASM } from './wasm-passes-wasm.js'
import { pausingModule } from './wasm-paused-reads.js'
import { openPausing } from './wasm-pausing.js'
import { WasmReader } from './wasm-reader.js'

const PAGE = 65_536
const hashOf = (bytes: Uint8Array): string => bytesToHex(sha256Sync(bytes))

/** The forms of a program's functions that begin where a call has stopped, all in one module. */
export interface PrebuiltForms {
  /** The hex SHA-256 of the source that they are made of. */
  readonly source: string
  readonly functions: number
  readonly callees: readonly number[]
  readonly exported: readonly number[]
}

export interface PrebuiltProgram {
  /** The key of its build (`wasiProcV3BuildKey`). */
  readonly key: string
  /** The build: a run reads it too, and does not make it again. */
  readonly build: Uint8Array
  /** To compile into the host, each by the hash of the bytes that a run would have compiled. */
  readonly modules: Readonly<Record<string, Uint8Array>>
  /** Null for a program that never stops. `module`: the bytes to compile. */
  readonly forms: (PrebuiltForms & { readonly module: Uint8Array }) | null
}

/** What every run needs, whatever its program: the same in all hosts of this version. */
export function runtimeModules(): Readonly<Record<string, Uint8Array>> {
  return Object.fromEntries([unpack(WASM_PASSES_WASM), unpack(KERNEL_PARTS_WASM), unpack(FILE_VIEW_WASM), PAGE_MARKS_WASM, base64ToBytes(SCAN_WASM), pausingModule()]
    .map(bytes => [hashOf(bytes), bytes]))
}

/**
 * All that a run of `program` compiles, for the limits it runs under; the libraries that it loads are not among it. `hostMemoryBytes`: how much of `maxMemoryBytes` this host
 * has for one instance. A program that asks for more ends as on any device that is out of memory: the run fails here
 * (`HostFaultError`) and learns nothing, where a lower `maxMemoryBytes` would be another answer than other devices give.
 */
export function prebuildProgram(program: Uint8Array, { maxMemoryBytes, hostMemoryBytes = maxMemoryBytes }: { readonly maxMemoryBytes: number; readonly hostMemoryBytes?: number }): PrebuiltProgram {
  // The one that a run takes: a program that loads libraries has a form of its own, and any other may run in the one that stops
  const lowering = isDynamicMain(program) ? 'main' : 'stopping'
  const build = wasiProcV3Build(program, { maxMemoryBytes, lowering }), source = forkSourceOf(build)?.source(() => program)
  const key = wasiProcV3BuildKey(wasiProcV3BuildSource(program, lowering), { maxMemoryBytes, lowering })
  const modules = { [hashOf(build)]: withMemoryOf(build, hostMemoryBytes) }
  if (source === undefined) return { key, build, modules, forms: null }
  const code = openPausing(source), { bytes, callees, exported } = code.resumeModule()
  return { key, build, modules, forms: { source: hashOf(source), functions: code.functions, callees: [...callees], exported: [...exported], module: bytes.slice() } }
}

/**
 * What a host brings: each module compiled, and of each program the rest as `prebuildProgram` gave it. `build` may be a
 * function, called when a run first needs it, so that a host with many programs need not hold them all in memory.
 */
export function providePrebuiltPrograms({ modules, programs }: {
  readonly modules: Readonly<Record<string, WebAssembly.Module>>
  readonly programs: readonly (Pick<PrebuiltProgram, 'key'> & { readonly build: Uint8Array | (() => Uint8Array); readonly forms: (PrebuiltForms & { readonly module: WebAssembly.Module }) | null })[]
}): void {
  provideWasmModules(modules)
  for (const { key, build, forms } of programs) {
    provideBuild(key, typeof build === 'function' ? build : () => build)
    if (forms === null) continue
    const { source, functions, callees, exported, module } = forms
    provideForms(source, { module, holds: Array.from({ length: functions }, (_, n) => n), callees, exported })
  }
}

/**
 * `build` with its first memory declared no larger than `bytes`. Its code still knows the size that the program may have, so it
 * takes a refusal below that for the host's (`growCheckSequence`).
 */
function withMemoryOf(build: Uint8Array, bytes: number): Uint8Array {
  const pages = Math.floor(bytes / PAGE), r = new WasmReader(build)
  r.pos = 8
  while (!r.done) {
    const at = r.pos, id = r.byte(), size = r.u32(), from = r.pos
    if (id !== 5) { r.pos = from + size; continue }
    const count = r.u32(), flags = r.byte(), initial = r.u32()
    if (count === 0 || (flags & 1) === 0) throw new Error('PREBUILT_MEMORY_UNBOUNDED')
    const maximum = r.u32()
    if (maximum <= pages) return build
    if (initial > pages) throw new Error('PREBUILT_MEMORY_TOO_SMALL')
    const content = [...encodeU32(count), flags, ...encodeU32(initial), ...encodeU32(pages), ...build.subarray(r.pos, from + size)]
    const section = [5, ...encodeU32(content.length), ...content], out = new Uint8Array(at + section.length + build.length - (from + size))
    out.set(build.subarray(0, at))
    out.set(section, at)
    out.set(build.subarray(from + size), at + section.length)
    return out
  }
  throw new Error('PREBUILT_MEMORY_UNBOUNDED')
}
