import type { RuntimeManifest } from '@chronolog/protocol'

const MISSING_DEP_BRAND = Symbol.for('chronolog.MissingDependencyError')
const OP_TIMEOUT_BRAND = Symbol.for('chronolog.OperationalTimeoutError')
const UNSUPPORTED_RUNTIME_BRAND = Symbol.for('chronolog.UnsupportedReducerRuntimeError')
const UNSUPPORTED_SCOPE_BRAND = Symbol.for('chronolog.UnsupportedInterpretationScopeError')

/** Errors a reducer invocation ends with, shared by the sandbox and the reducer host (reducer-host.ts). */

/** Uncatchable host-level signal that a required CAS chunk/module is missing locally. */
export class MissingDependencyError extends Error {
  readonly code = 'MISSING_DEPENDENCY' as const
  readonly [MISSING_DEP_BRAND] = true
  /** `parent`: the tree node linking `hash`, when the reader knows it (its siblings are read ahead). */
  constructor(readonly hash: string, readonly kind: 'cas' | 'module' | 'sqlite' | 'op' = 'cas', readonly parent?: string, readonly source?: string) {
    super(`MISSING_DEPENDENCY:${kind}/${hash}`)
    this.name = 'MissingDependencyError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (MISSING_DEP_BRAND in value || Object.prototype.isPrototypeOf.call(MissingDependencyError.prototype, value))
  }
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
