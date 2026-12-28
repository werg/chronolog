/**
 * The libraries of a process that can stop (docs/WASI_DYNAMIC_LINKING.md): how a linker takes them, and how they go with the
 * process into another instance.
 */
import { DynamicLinker, type DynamicLinkHost } from './wasm-dynamic-linking.js'
import { PAUSE_EXPORTED, PAUSE_MODULE, pauseDeep, type PausingCode } from './wasm-pausing.js'
import type { ProcessImage } from './process-image.js'
import { readGlobals, writeGlobals, type StoppableInstances, type StoppableProgram } from './wasm-stoppable-calls.js'

/** What another thread needs of a build that stops: it opens the program from there (`stoppableProgram`). */
export interface SentProgram { /** What `openPausing` reads. */ readonly source: Uint8Array; readonly exactTraps?: boolean; /** The build, compiled: an engine gives a worker the code it has. */ readonly module: WebAssembly.Module }
/** A library's build, opened and compiled. `key` names it: its source and memory cap. */
export interface OpenLibrary extends SentProgram { readonly key: string; readonly program: StoppableProgram; /** For a program with exact traps. */ exact?: OpenLibrary }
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

/** What a program exports to its libraries, by name and by `pauseDeep` of it: from the module's own exports, or from the table that holds the rest. */
export function exportsToLibraries({ exported }: PausingCode, exports: WebAssembly.Exports): Readonly<Record<string, unknown>> {
  const constants = new Map<string, WebAssembly.Global>(), table = exports[PAUSE_EXPORTED] as WebAssembly.Table, deep = pauseDeep('')
  const find = (name: string): unknown => {
    const found = exported.get(name)
    if (found === undefined) return undefined
    if ('slot' in found) return table.get(found.slot)
    let constant = constants.get(name)
    if (constant === undefined) constants.set(name, constant = new WebAssembly.Global({ value: 'i32', mutable: false }, found.constant))
    return constant
  }
  return new Proxy(exports, { get: (own, name) => typeof name !== 'string' ? undefined : own[name] ?? find(name.startsWith(deep) ? name.slice(deep.length) : name) })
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
  const linker = new DynamicLinker({ readFile: none, cwd: none, libraryPath: none, charge: none, compile: none, callGuest: none, loader, ...linkStoppable(instances, known) }, { exports: exportsToLibraries(instances.main.code, exports) }, had.state)
  restoreLibraries(linker, known, had)
  return linker
}
