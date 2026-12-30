import { HostFaultError, type RuntimeManifest } from '@chronolog/protocol'

const MISSING_DEP_BRAND = Symbol.for('chronolog.MissingDependencyError')
const MISSING_CONTENT_TREE_BRAND = Symbol.for('chronolog.MissingContentTreeError')
const MISSING_CONTENT_NODES_BRAND = Symbol.for('chronolog.MissingContentNodesError')
const OP_TIMEOUT_BRAND = Symbol.for('chronolog.OperationalTimeoutError')
const UNSUPPORTED_RUNTIME_BRAND = Symbol.for('chronolog.UnsupportedReducerRuntimeError')
const REDUCER_STUCK_BRAND = Symbol.for('chronolog.ReducerStuckError')
const UNSUPPORTED_SCOPE_BRAND = Symbol.for('chronolog.UnsupportedInterpretationScopeError')

/** Errors a reducer invocation ends with, shared by the sandbox and the reducer host (reducer-host.ts). */

/**
 * An error that a run is kept waiting with, such as one that ends a step so it can start over, lets go of its stack here:
 * until a stack is read, an engine keeps the functions on it with all that they see, a program's instance and memory among
 * them.
 */
const releaseStack = (error: Error): void => { void error.stack }

/** Uncatchable host-level signal that a required CAS chunk/module is missing locally. */
export class MissingDependencyError extends Error {
  readonly code = 'MISSING_DEPENDENCY' as const
  readonly [MISSING_DEP_BRAND] = true
  /** `parent`: the tree node linking `hash`, when the reader knows it (its siblings are read ahead). */
  constructor(readonly hash: string, readonly kind: 'cas' | 'module' | 'sqlite' | 'op' = 'cas', readonly parent?: string, readonly source?: string) {
    super(`MISSING_DEPENDENCY:${kind}/${hash}`)
    this.name = 'MissingDependencyError'
    releaseStack(this)
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (MISSING_DEP_BRAND in value || Object.prototype.isPrototypeOf.call(MissingDependencyError.prototype, value))
  }
}

/**
 * Host-level signal that a run reached a module past `WASM_SYNC_COMPILE_LIMIT` before it was
 * compiled: the runner awaits `compile()` and runs again from the start (as after a missing CAS
 * node, with a fresh meter), so a large module never compiles synchronously mid-run. A runner that
 * has used up its restarts calls `compileSync()` instead (a synchronous compile, counted as
 * `wasm.compile.sync-large`) and runs again: the outcome is the same either way.
 */
export class PendingWasmCompileError extends Error {
  readonly code = 'PENDING_WASM_COMPILE' as const
  constructor(readonly compile: () => Promise<void>, readonly compileSync: () => void) {
    super('PENDING_WASM_COMPILE')
    this.name = 'PendingWasmCompileError'
    releaseStack(this)
  }
}

/**
 * A read inside a content tree a WASI run reads as a whole (a mounted package, a drive file, a
 * program) hit an unloaded node. The run loads the tree under `treeRoot` in batches
 * (`hydrateTree`) before it restarts, so a cold run restarts once per tree, not once per node.
 */
export class MissingContentTreeError extends MissingDependencyError {
  readonly [MISSING_CONTENT_TREE_BRAND] = true
  /** `within`: the larger tree that a device without this content asks the log for, in one request. */
  constructor(hash: string, readonly treeRoot: string, readonly within: string = treeRoot) {
    super(hash, 'cas')
    this.name = 'MissingContentTreeError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (MISSING_CONTENT_TREE_BRAND in value || Object.prototype.isPrototypeOf.call(MissingContentTreeError.prototype, value))
  }
}

/**
 * A WASI run hit an unloaded node it reads alone, without what it links: a mounted package's root
 * or the index of its library. `nodes` (sorted, `hash` among them) also names the nodes of that
 * kind the run is likely to read next and does not hold, such as the other mounted packages' roots.
 * All of them are loaded alone in one request before the run restarts, so a run that stats N
 * packages restarts once, not N times, and loads none of their files.
 */
export class MissingContentNodesError extends MissingDependencyError {
  readonly [MISSING_CONTENT_NODES_BRAND] = true
  readonly nodes: readonly string[]
  /** `within`: the tree that a device without these nodes asks the log for, in one request, in place of them. */
  constructor(hash: string, nodes: readonly string[] = [], readonly within?: string) {
    super(hash, 'cas')
    this.name = 'MissingContentNodesError'
    this.nodes = [...new Set([hash, ...nodes])].sort()
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (MISSING_CONTENT_NODES_BRAND in value || Object.prototype.isPrototypeOf.call(MissingContentNodesError.prototype, value))
  }
}

/**
 * The device running the program failed, not the program. Raised like `MissingDependencyError` (the invocation ends whatever the program
 * catches), so a caller retries it later and never records it as the program's outcome.
 */
export { HostFaultError }

/** A host allocation that failed (`RangeError` from an engine that could not allocate). */
export function isHostAllocationFailure(err: unknown): boolean {
  return err instanceof RangeError && /allocation failed|could not allocate|cannot allocate|out of memory/iu.test(err.message)
}

/** How Chronolog's own errors begin: a code in capitals (`WASM_EXPORT_NOT_FOUND:run`). */
const OWN_ERROR = /^[A-Z][A-Z0-9]*_[A-Z0-9_]+(?![A-Za-z0-9_])/u

/**
 * An error's text as a program may see it. Chronolog's own errors keep theirs. An error the engine
 * raised is named by what it is: V8, SpiderMonkey and JavaScriptCore word the same failure
 * differently, and a program can print, store or measure the text, so replicas would disagree.
 */
export function programErrorText(error: unknown): string {
  if (error instanceof WebAssembly.RuntimeError) return 'WASM_TRAP'
  if (error instanceof WebAssembly.CompileError || error instanceof WebAssembly.LinkError) return 'WASM_MODULE_INVALID'
  const message = error instanceof Error ? error.message : String(error)
  if (OWN_ERROR.test(message)) return message
  if (error instanceof SyntaxError) return 'HOST_CALL_SYNTAX_INVALID'
  if (error instanceof TypeError || error instanceof RangeError) return 'HOST_CALL_ARGUMENT_INVALID'
  return message
}

/** `error` as a program may catch it (`programErrorText`): the same name, the same class of failure. */
export function programError(error: unknown): unknown {
  const text = programErrorText(error)
  if (!(error instanceof Error) || text === error.message) return error
  const neutral = new Error(text, { cause: error })
  neutral.name = error.name
  return neutral
}

/**
 * Local (non-consensus) wall-clock watchdog fired. Only raised for invocations marked `local: true`
 * (UI queries/describe); consensus calls are bounded by deterministic fuel alone.
 */
export class OperationalTimeoutError extends Error {
  readonly code = 'OPERATIONAL_TIMEOUT' as const
  readonly [OP_TIMEOUT_BRAND] = true
  constructor(message = 'REDUCER_WATCHDOG_TIMEOUT') {
    super(message)
    this.name = 'OperationalTimeoutError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (OP_TIMEOUT_BRAND in value || Object.prototype.isPrototypeOf.call(OperationalTimeoutError.prototype, value))
  }
}

/**
 * Raised when a log's `$reducers.runtime` requires a JS engine or builtin version/hash that this
 * Chronolog client does not provide. Halts open/replay cleanly instead of silently diverging.
 */
export class UnsupportedReducerRuntimeError extends Error {
  readonly code = 'UNSUPPORTED_REDUCER_RUNTIME' as const
  readonly [UNSUPPORTED_RUNTIME_BRAND] = true
  constructor(
    readonly reason: string,
    readonly required: RuntimeManifest,
    readonly supported: RuntimeManifest,
  ) {
    super(`UNSUPPORTED_REDUCER_RUNTIME: ${reason}`)
    this.name = 'UnsupportedReducerRuntimeError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (UNSUPPORTED_RUNTIME_BRAND in value || Object.prototype.isPrototypeOf.call(UnsupportedReducerRuntimeError.prototype, value))
  }
}

/** The selected interpreter cannot enforce the requested ownership/visibility capability. */
export class UnsupportedInterpretationScopeError extends Error {
  readonly code = 'UNSUPPORTED_INTERPRETATION_SCOPE' as const
  readonly [UNSUPPORTED_SCOPE_BRAND] = true
  constructor(readonly reason: string, options?: ErrorOptions) {
    super(`UNSUPPORTED_INTERPRETATION_SCOPE:${reason}`, options)
    this.name = 'UnsupportedInterpretationScopeError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (UNSUPPORTED_SCOPE_BRAND in value || Object.prototype.isPrototypeOf.call(UnsupportedInterpretationScopeError.prototype, value))
  }
}

/**
 * An unmetered invocation ran past the local wall-clock watchdog. Not an outcome: the kernel stops
 * materializing before the op and reports it as `stuck` until an administrator quarantines it.
 */
export class ReducerStuckError extends Error {
  readonly code = 'REDUCER_STUCK' as const
  readonly [REDUCER_STUCK_BRAND] = true
  constructor() {
    super('REDUCER_STUCK')
    this.name = 'ReducerStuckError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (REDUCER_STUCK_BRAND in value || Object.prototype.isPrototypeOf.call(ReducerStuckError.prototype, value))
  }
}

/** True for the host engine's own native stack overflow (V8/JSC/SpiderMonkey `RangeError`/`InternalError`). */
export function isHostStackOverflow(err: unknown): boolean {
  return err instanceof Error && (err.name === 'RangeError' || err.name === 'InternalError') && /call stack|too much recursion/i.test(err.message)
}

const PAGES_MISSING_BRAND = Symbol.for('chronolog.wasmContinuationPagesMissing')
/**
 * Pages of a lazily resumed image this device does not hold: the attempt ends, the host fetches
 * them and runs the quantum again from its checkpoint (docs/LAZY_MEMORY.md). `pages` are all the
 * pages the attempt missed, the speculative ones included. Never an outcome.
 */
export class WasmContinuationPagesMissingError extends MissingDependencyError {
  readonly [PAGES_MISSING_BRAND] = true
  constructor(readonly pages: readonly number[]) {
    super(`memory-page:${pages[0] ?? 0}`, 'cas')
    this.name = 'WasmContinuationPagesMissingError'
  }
  // MissingDependencyError's own check matches every missing dependency: this one matches only itself.
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && PAGES_MISSING_BRAND in value
  }
}

/** A checkpoint that no run made: the step is refused with `wasi:invalid_checkpoint`. */
export class InvalidCheckpointError extends Error {}

const WASM_STACK_EXHAUSTED_BRAND = Symbol.for('chronolog.WasmStackExhaustedError')
const WASM_MEMORY_LIMIT_BRAND = Symbol.for('chronolog.wasm-memory-limit')

/** A module declaring more memory than the invocation may use: `vm:limit`, on every engine. */
export class WasmMemoryLimitError extends Error {
  readonly code = 'WASM_MEMORY_LIMIT_EXCEEDED' as const
  readonly [WASM_MEMORY_LIMIT_BRAND] = true
  constructor() {
    super('WASM_MEMORY_LIMIT_EXCEEDED')
    this.name = 'WasmMemoryLimitError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (WASM_MEMORY_LIMIT_BRAND in value || Object.prototype.isPrototypeOf.call(WasmMemoryLimitError.prototype, value))
  }
}

/**
 * Thrown when a metered WASM call exceeds the deterministic call-depth budget (`WASM_MAX_CALL_DEPTH`).
 * An invocation that hits it ends as `vm:stack_exhausted`.
 */
export class WasmStackExhaustedError extends Error {
  readonly code = 'STACK_EXHAUSTED' as const
  readonly [WASM_STACK_EXHAUSTED_BRAND] = true
  constructor() {
    super('WASM_STACK_EXHAUSTED')
    this.name = 'WasmStackExhaustedError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (WASM_STACK_EXHAUSTED_BRAND in value || Object.prototype.isPrototypeOf.call(WasmStackExhaustedError.prototype, value))
  }
}
