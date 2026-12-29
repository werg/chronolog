/**
 * The builds of QuickJS that run reducers here: the one this device came with (`ownEngine`), and those a log names that are others
 * (`loadInterpreter`). Both run the same way from there on.
 */
import { newQuickJSWASMModuleFromVariant, newVariant, type CustomizeVariantOptions, type QuickJSSyncVariant, type QuickJSWASMModule } from 'quickjs-emscripten-core'
import { compileWasm, instantiateWasm } from '@chronolog/canonical'
import { computeBlobDagHash, parseCasRef, readBlobDag, CasContentInvalidError, CasMissingNodeError, type ContentAddressedStore } from '@chronolog/records'
import { QUICKJS_INTERPRETER_REF } from './quickjs-interpreter-artifact.js'
import { DETERMINISM_PRELUDE } from './quickjs-prelude.js'
import { providedQuickJsWasm } from './quickjs-source.js'
import { HostFaultError, MissingDependencyError } from './sandbox-errors.js'
import { WasmModuleRejectedError } from './wasm-reader.js'

/** The host's side of the calls into QuickJS, which every build of the same bridge shares (`tools/pin-quickjs.ts`). */
const base: QuickJSSyncVariant = {
  type: 'sync',
  importFFI: () => import('../wasm/quickjs-ffi.mjs').then(m => m.QuickJSFFI),
  importModuleLoader: () => import('../wasm/quickjs.mjs').then(m => m.default),
}

/**
 * The memory that every build of this bridge begins with and may grow to, in pages of 64 KiB (`quickjs/build.sh`). Each call begins by writing
 * all of it, so its size is part of what a call costs. The glue, which other sizes are written in, gets it from here.
 */
export const QUICKJS_MEMORY = { initial: 64, maximum: 32_768 }

/**
 * A new instance. Only `VmImageSlot` runs programs in one.
 *
 * A `wasmModule` is instantiated here: left to the glue, one that doesn't fit is an unhandled rejection, and whoever waits for the instance waits for
 * ever. It is this device that can't run, so a `HostFaultError` says so, and nothing of it is a verdict on a program.
 */
export const newInstance = ({ wasmModule, ...options }: CustomizeVariantOptions): Promise<QuickJSWASMModule> => {
  const given = wasmModule === undefined ? {} : {
    emscriptenModule: {
      instantiateWasm: (imports: WebAssembly.Imports, done: (instance: { readonly exports: WebAssembly.Exports }) => void) => {
        let instance: WebAssembly.Instance
        try { instance = instantiateWasm(wasmModule, imports) } catch (cause) {
          throw new HostFaultError('quickjs: the wasmModule given is not this version\'s build of QuickJS (wasm/quickjs.wasm)', { cause })
        }
        done({ exports: instance.exports })
        return instance.exports
      },
    },
  }
  return newQuickJSWASMModuleFromVariant(newVariant(base, { wasmMemory: new WebAssembly.Memory(QUICKJS_MEMORY), ...options, ...given }))
}

/** Where the WebAssembly of this version's own build lies. A bundled Cloudflare Worker has no such place: there the host brings it compiled. */
const ownUrl = (): URL => new URL('../wasm/quickjs.wasm', import.meta.url)

/** Its bytes from disk, where the package lies on one (Node, Deno, Bun). `fetched`: from wherever it lies; null where there is no such place. */
export async function ownWasm(fetched = false): Promise<Uint8Array<ArrayBuffer> | null> {
  let url: URL
  try { url = ownUrl() } catch { return null }
  if (url.protocol !== 'file:') {
    const answer = fetched ? await fetch(url) : null
    return answer?.ok === true ? new Uint8Array(await answer.arrayBuffer()) : null
  }
  const { readFile } = await import(['node:fs', 'promises'].join('/')) as { readFile: (path: URL) => Promise<Uint8Array<ArrayBuffer>> }
  return readFile(url)
}

let ownModule: Promise<WebAssembly.Module | null> | undefined
/** The host's (`provideQuickJsWasm`), or on disk read and compiled once; anywhere else the glue fetches it, compiling as it comes. */
async function startOwn(): Promise<QuickJSWASMModule> {
  const wasmModule = await (ownModule ??= (providedQuickJsWasm() ?? ownWasm().then(bytes => bytes === null ? null : compileWasm(bytes, 'quickjs', { cacheCode: true })))
    .catch((err: unknown) => { ownModule = undefined; throw err }))
  return newInstance(wasmModule === null ? { locateFile: () => ownUrl().href } : { wasmModule })
}

/** A body that no device takes for an interpreter. */
export class InterpreterRejectedError extends Error {}

/** Of the instances of a build that this device wasn't built with (`startInterpreter`). */
export interface EngineWatch {
  /** Before each invocation in `qjs`. */
  begin(qjs: QuickJSWASMModule): void
  /** Whether a run of `qjs` ended by its own instructions, or was stopped by this device since it ran on without polling. */
  broke(qjs: QuickJSWASMModule): 'stopped' | 'stuck' | null
  /** Its stack pointer, read from the instance itself, since what such a build says of it needn't be so; none (-1) once calls in it were lost. */
  stack(qjs: QuickJSWASMModule): number
}

/** One build. Its instances, one for each depth of queries, are shared by every sandbox (`quickjs-images.ts`). */
export interface QuickJsEngine {
  /** Makes a new instance. */
  readonly create: () => Promise<QuickJSWASMModule>
  /** What each context runs first. */
  readonly prelude: string
  /** There for one that this device wasn't built with. */
  readonly watch?: EngineWatch
}

const own: QuickJsEngine = { create: startOwn, prelude: DETERMINISM_PRELUDE }
/** By compiled module, where a host brings it (a Cloudflare Worker's static import). */
const ownBy = new WeakMap<WebAssembly.Module, QuickJsEngine>()

/** The build this device came with. */
export function ownEngine(wasmModule?: WebAssembly.Module): QuickJsEngine {
  if (wasmModule === undefined) return own
  let engine = ownBy.get(wasmModule)
  if (engine === undefined) ownBy.set(wasmModule, engine = { create: () => newInstance({ wasmModule }), prelude: DETERMINISM_PRELUDE })
  return engine
}

/** Whether `ref` is the build this device came with, so nothing has to be loaded. */
export const isOwnInterpreter = (ref: string | undefined): boolean => ref === undefined || ref === QUICKJS_INTERPRETER_REF

/** As `PROGRAM_MAX_BYTES` in `@chronolog/peer-session`, for every program that a registry names. */
const MAX_INTERPRETER_BYTES = 16 << 20
/** So many other builds are kept compiled, the ones used last. Each has an instance of 4 MiB or more for each depth of queries. */
const MAX_KEPT = 4
const kept = new Map<string, QuickJsEngine | InterpreterRejectedError>()
const loading = new Map<string, Promise<QuickJsEngine | InterpreterRejectedError>>()

/** The build `ref`, if it was loaded before, or why it is none. */
export function keptInterpreter(ref: string): QuickJsEngine | InterpreterRejectedError | undefined {
  const engine = kept.get(ref)
  if (engine !== undefined) { kept.delete(ref); kept.set(ref, engine) }
  return engine
}

/**
 * The build `ref`, read from the public part of `cas`, checked and compiled once for all sandboxes. A body that isn't there is missing
 * content (`MissingDependencyError`); one that no device takes is remembered as that.
 */
export async function loadInterpreter(ref: string, cas: ContentAddressedStore): Promise<QuickJsEngine | InterpreterRejectedError> {
  const known = keptInterpreter(ref)
  if (known !== undefined) return known
  // Read by each: another log's store may have what this one lacks
  let bytes: Uint8Array | null | undefined
  try { bytes = await readBlobDag(cas, parseCasRef(ref), 'public', { maxBytes: MAX_INTERPRETER_BYTES }) } catch (err) {
    if (err instanceof CasMissingNodeError) throw new MissingDependencyError(err.hash, 'cas')
    if (!(err instanceof CasContentInvalidError) && !(err instanceof Error && err.message === 'CAS_BLOB_READ_LIMIT_EXCEEDED')) throw err
  }
  if (bytes === null) throw new MissingDependencyError(parseCasRef(ref), 'cas')
  let made = loading.get(ref)
  if (made === undefined) {
    made = makeEngine(ref, bytes).then(engine => {
      while (kept.size >= MAX_KEPT) kept.delete(kept.keys().next().value!)
      kept.set(ref, engine)
      return engine
    }).finally(() => { loading.delete(ref) })
    loading.set(ref, made)
  }
  return made
}

async function makeEngine(ref: string, bytes: Uint8Array | undefined): Promise<QuickJsEngine | InterpreterRejectedError> {
  const rejected = (why: string) => new InterpreterRejectedError(`interpreter ${ref}: ${why}`)
  // Its bytes as anybody cuts them into content: another way to cut them is another name for the same program
  if (bytes === undefined || `cas:sha256-${computeBlobDagHash(bytes)}` !== ref) return rejected('interpreter_content')
  const { startInterpreter } = await import('./quickjs-interpreter.js').catch((cause: unknown) => { throw new HostFaultError('interpreter: its loader did not load', { cause }) })
  try { return await startInterpreter(ref, bytes) } catch (err) {
    if (err instanceof WasmModuleRejectedError) return rejected(err.reason)
    throw err
  }
}
