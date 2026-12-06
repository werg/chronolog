import type { RuntimeManifest } from '@chronolog/protocol'

/** Errors a reducer invocation ends with, shared by the sandbox and the reducer host (reducer-host.ts). */

/** Uncatchable host-level signal that a required CAS chunk/module is missing locally. */
export class MissingDependencyError extends Error {
  readonly code = 'MISSING_DEPENDENCY' as const
  /** `parent`: the tree node linking `hash`, when the reader knows it (its siblings are read ahead). */
  constructor(readonly hash: string, readonly kind: 'cas' | 'module' | 'sqlite' | 'op' = 'cas', readonly parent?: string, readonly source?: string) {
    super(`MISSING_DEPENDENCY:${kind}/${hash}`)
    this.name = 'MissingDependencyError'
  }
}

/**
 * Local (non-consensus) wall-clock watchdog fired. Only raised for invocations marked `local: true`
 * (UI queries/describe); consensus calls are bounded by deterministic fuel alone.
 */
export class OperationalTimeoutError extends Error {
  readonly code = 'OPERATIONAL_TIMEOUT' as const
  constructor(message = 'REDUCER_WATCHDOG_TIMEOUT') {
    super(message)
    this.name = 'OperationalTimeoutError'
  }
}

/**
 * Raised when a log's `$reducers.runtime` requires a JS engine or builtin version/hash that this
 * Chronolog client does not provide. Halts open/replay cleanly instead of silently diverging.
 */
export class UnsupportedReducerRuntimeError extends Error {
  readonly code = 'UNSUPPORTED_REDUCER_RUNTIME' as const
  constructor(
    readonly reason: string,
    readonly required: RuntimeManifest,
    readonly supported: RuntimeManifest,
  ) {
    super(`UNSUPPORTED_REDUCER_RUNTIME: ${reason}`)
    this.name = 'UnsupportedReducerRuntimeError'
  }
}

/** The selected interpreter cannot enforce the requested ownership/visibility capability. */
export class UnsupportedInterpretationScopeError extends Error {
  readonly code = 'UNSUPPORTED_INTERPRETATION_SCOPE' as const
  constructor(readonly reason: string, options?: ErrorOptions) {
    super(`UNSUPPORTED_INTERPRETATION_SCOPE:${reason}`, options)
    this.name = 'UnsupportedInterpretationScopeError'
  }
}
