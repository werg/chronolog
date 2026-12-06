/** Stable diagnostic code for the opt-in irreversible-effect subsystem. */
export class EffectReleaseError extends Error {
  constructor(readonly code: string, readonly detail?: string) {
    super(detail === undefined ? code : code + ':' + detail)
    this.name = 'EffectReleaseError'
  }
}
