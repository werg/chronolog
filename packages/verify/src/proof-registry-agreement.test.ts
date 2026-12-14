import { expect, it } from 'vitest'
import { LEAN_KERNEL_VERIFIER_REF, STANDARD_REGISTRY } from '@chronolog/peer-session'
import { SEQUENCE_VERIFIER_CAS_REF } from '@chronolog/materializer'
import { NANODA_VERIFIER_REF } from './lean.js'

/**
 * The standard proof entries every genesis seeds name the verifiers this client runs. peer-session
 * cannot import @chronolog/verify, so it pins the Lean kernel checker's ref as a value; this test
 * holds it to the checker itself.
 */
it('the standard registry\'s proof verifiers are the Lean kernel checker and the pinned sequence verifier', () => {
  expect(LEAN_KERNEL_VERIFIER_REF).toBe(NANODA_VERIFIER_REF)
  expect(STANDARD_REGISTRY.get('lean-kernel')).toMatchObject({ registry: 'proof', ref: NANODA_VERIFIER_REF })
  expect(STANDARD_REGISTRY.get('risc0-sequence')).toMatchObject({ registry: 'proof', ref: SEQUENCE_VERIFIER_CAS_REF })
})
