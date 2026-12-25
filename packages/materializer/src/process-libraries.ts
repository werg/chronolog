/**
 * The libraries of a process that can stop (docs/WASI_DYNAMIC_LINKING.md): how a linker takes them, and how they go with the
 * process into another instance.
 */
import { DynamicLinker, type DynamicLinkHost } from './wasm-dynamic-linking.js'
import { PAUSE_MODULE, pauseDeep } from './wasm-pausing.js'
import type { ProcessImage } from './process-image.js'
import { readGlobals, writeGlobals, type StoppableInstances, type StoppableProgram } from './wasm-stoppable-calls.js'

/** A library's build, opened and compiled. `key` names it: its source and memory cap. */
export interface OpenLibrary { readonly key: string; readonly build: Uint8Array; readonly program: StoppableProgram; readonly module: WebAssembly.Module }
/** Those a process has loaded, by the hash of their source. */
export type Libraries = ReadonlyMap<string, OpenLibrary>

/** What a linker asks about libraries that are `known`. */
export function linkStoppable(instances: StoppableInstances, known: Libraries): Pick<DynamicLinkHost, 'compiled' | 'stoppable'> {
  return {
    compiled: hash => known.get(hash)!.module,
    stoppable: {
      deep: pauseDeep, imports: () => ({ [PAUSE_MODULE]: instances.nextImports() }),
      loaded: (hash, { exports }, imports) => { instances.add(known.get(hash)!.program, exports, imports) },
    },
  }
}

/** The libraries as they are now, for another instance. */
export function librariesOf({ state, instances }: DynamicLinker, known: Libraries): NonNullable<ProcessImage['libraries']> {
  return { state: structuredClone(state), globals: instances.map(({ exports }, i) => readGlobals(known.get(state.modules[i]!.hash)!.program.code, exports)) }
}

/** Loads them again, once the memory is as it was: `linker` has their state. */
export function restoreLibraries(linker: DynamicLinker, known: Libraries, { globals }: NonNullable<ProcessImage['libraries']>): void {
  linker.restore()
  linker.instances.forEach(({ exports }, i) => { writeGlobals(known.get(linker.state.modules[i]!.hash)!.program.code, exports, globals[i]!) })
}

/** The libraries of a process in a worker, which loads none there: `loader` has what it calls for that. */
export function librariesAway(instances: StoppableInstances, exports: WebAssembly.Exports, known: Libraries, had: NonNullable<ProcessImage['libraries']>, loader: WebAssembly.ModuleImports): DynamicLinker {
  const none = (): never => { throw new Error('WASI_PROCESS_WORKER_LOADS') }
  const linker = new DynamicLinker({ readFile: none, cwd: none, libraryPath: none, charge: none, compile: none, callGuest: none, loader, ...linkStoppable(instances, known) }, { exports }, had.state)
  restoreLibraries(linker, known, had)
  return linker
}
