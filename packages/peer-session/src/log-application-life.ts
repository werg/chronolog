/** Whether the session is open still. */
export interface LogLife {
  readonly closed: boolean
  /** Aborts when it closes. */
  readonly signal: AbortSignal
}
