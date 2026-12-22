/**
 * `chronolog/finality/sequence`, the standard `settled-sequence` verifier program: one build judges
 * every kind of certificate (docs/SOVEREIGN_DOMAINS.md §3). Its bytes load with the first domain that
 * binds it, never for a log in authored order.
 */
import { fromBase64 } from './finality-anchor-quorum.js'
import { SEQUENCE_PROGRAM_REF } from './finality-programs.generated.js'
import type { SequenceProgram } from './sequence-runtime.js'

export { SEQUENCE_PROGRAM_REF }

export const SEQUENCE_PROGRAM: SequenceProgram = Object.freeze({
  name: 'chronolog/finality/sequence',
  ref: SEQUENCE_PROGRAM_REF,
  load: async () => fromBase64((await import(/*! @chronolog-lazy */ './finality-sequence-wasm.generated.js')).SEQUENCE_WASM_BASE64),
})
