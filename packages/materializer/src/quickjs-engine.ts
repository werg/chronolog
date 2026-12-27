/**
 * The builds of QuickJS that run reducers here: the one this device came with (`ownEngine`), and those a log names that are others
 * (`loadInterpreter`). Both run the same way from there on.
 */
import { newQuickJSWASMModuleFromVariant, newVariant, type QuickJSSyncVariant, type QuickJSWASMModule } from 'quickjs-emscripten-core'
import baseVariant from '@jitl/quickjs-ng-wasmfile-release-sync'
import { computeBlobDagHash, parseCasRef, readBlobDag, CasContentInvalidError, CasMissingNodeError, type ContentAddressedStore } from '@chronolog/records'
import { QUICKJS_INTERPRETER_REF } from './quickjs-interpreter-artifact.js'
import { DETERMINISM_PRELUDE } from './quickjs-prelude.js'
import { HostFaultError, MissingDependencyError } from './sandbox-errors.js'
import { WasmModuleRejectedError } from './wasm-reader.js'

export const base = baseVariant as unknown as QuickJSSyncVariant

/** A body that no device takes for an interpreter. */
export class InterpreterRejectedError extends Error {}

/** Of the instances of a build that this device wasn't built with (`startInterpreter`). */
export interface EngineWatch {
  /** Before each invocation in `qjs`. */
  begin(qjs: QuickJSWASMModule): void
  /** Whether a run of `qjs` ended by its own instructions, or was stopped by this device since it ran on without polling. */
  broke(qjs: QuickJSWASMModule): 'stopped' | 'stuck' | null
}

/** One build. Its instance is shared by every sandbox: each invocation gets a fresh context, and one that may be corrupted is replaced. */
export class QuickJsEngine {
  #current: QuickJSWASMModule | null = null
  #loading: Promise<QuickJSWASMModule> | null = null
  /** `create` makes a new instance; `prelude` is what each context runs first; `watch` is there for one that this device wasn't built with. */
  constructor(readonly create: () => Promise<QuickJSWASMModule>, readonly prelude: string, readonly watch?: EngineWatch) {}

  get current(): QuickJSWASMModule | null { return this.#current }

  load(): Promise<QuickJSWASMModule> {
    if (this.#current !== null) return Promise.resolve(this.#current)
    this.#loading ??= this.create().then(qjs => this.#current = qjs).finally(() => { this.#loading = null })
    return this.#loading
  }

  /** Its frames were unwound by the host, so its memory can't be trusted any more. */
  retire(qjs: QuickJSWASMModule): void { if (this.#current === qjs) this.#current = null }
}

const own = new QuickJsEngine(() => newQuickJSWASMModuleFromVariant(base), DETERMINISM_PRELUDE)
/** By compiled module, where a host brings it (a Cloudflare Worker's static import). */
const ownBy = new WeakMap<WebAssembly.Module, QuickJsEngine>()

/** The build this device came with. */
export function ownEngine(wasmModule?: WebAssembly.Module): QuickJsEngine {
  if (wasmModule === undefined) return own
  let engine = ownBy.get(wasmModule)
  if (engine === undefined) ownBy.set(wasmModule, engine = new QuickJsEngine(() => newQuickJSWASMModuleFromVariant(newVariant(base, { wasmModule })), DETERMINISM_PRELUDE))
  return engine
}

/** Whether `ref` is the build this device came with, so nothing has to be loaded. */
export const isOwnInterpreter = (ref: string | undefined): boolean => ref === undefined || ref === QUICKJS_INTERPRETER_REF

/** As `PROGRAM_MAX_BYTES` in `@chronolog/peer-session`, for every program that a registry names. */
const MAX_INTERPRETER_BYTES = 16 << 20
/** So many other builds are kept compiled, the ones used last. Each has an instance of 16 MiB or more for each depth of queries. */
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
