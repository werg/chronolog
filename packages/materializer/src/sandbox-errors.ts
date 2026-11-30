/** Errors a reducer invocation ends with, shared by the sandbox and the reducer host (reducer-host.ts). */

/** Uncatchable host-level signal that a required CAS chunk/module is missing locally. */
export class MissingDependencyError extends Error {
  readonly code = 'MISSING_DEPENDENCY' as const
  /** `parent`: the tree node linking `hash`, when the reader knows it (its siblings are read ahead). */
  constructor(readonly hash: string, readonly kind: 'cas' | 'module' | 'sqlite' = 'cas', readonly parent?: string) {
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
