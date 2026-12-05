import { AUTHORITY_INTERPRETATION_REF, type InterpretationBinding } from '@chronolog/protocol'
export { STD_INTERPRETATION_SOURCE } from '../authority-program.generated.js'

/** Exact builtin-only standard interpretation; policy is supplied as { authority: policy }. */
export const STANDARD_AUTHORITY_INTERPRETATION: InterpretationBinding = Object.freeze({
  module: AUTHORITY_INTERPRETATION_REF,
  export: 'authorityChronological',
})
