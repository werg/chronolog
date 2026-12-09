/** A bounded process refused deterministically. The message remains useful to direct callers;
 * `rejection` is the portable outcome a reducer may record, never an engine-specific diagnostic. */
export class WasiProcessRejectedError extends Error {
  constructor(readonly rejection: string, message: string, options?: ErrorOptions) {
    super(message, options)
    this.name = 'WasiProcessRejectedError'
  }
}

/** An input that this device lacks: retry after fetching it, never record a process refusal. */
export class WasiProcessInputMissingError extends Error {
  constructor(readonly hash: string, label: string) {
    super(`WASI_PROCESS_INPUT_MISSING:${label}`)
    this.name = 'WasiProcessInputMissingError'
  }
}
