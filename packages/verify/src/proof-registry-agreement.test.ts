import { expect, it } from 'vitest'
import { LEAN_KERNEL_VERIFIER_REF, STANDARD_REGISTRY } from '@chronolog/peer-session'
import { ZK_SHOWN_VERIFIER_REF } from '@chronolog/peer-session/zk-seat'
import { WASM_NATIVE_CHECKER_CAS_REF } from '@chronolog/materializer'
import { NANODA_VERIFIER_REF } from './lean.js'

/**
 * The standard proof entries every genesis seeds name the verifiers this client runs. peer-session
 * cannot import @chronolog/verify, so it pins the Lean kernel checker's ref as a value; this test
 * holds it to the checker itself.
 */
it('the standard registry\'s proof verifiers are the Lean kernel checker, process proof verifier, and zk-shown STARK verifier', () => {
  expect(LEAN_KERNEL_VERIFIER_REF).toBe(NANODA_VERIFIER_REF)
  expect(STANDARD_REGISTRY.get('lean-kernel')).toMatchObject({ registry: 'proof', ref: NANODA_VERIFIER_REF })
  expect(STANDARD_REGISTRY.get('wasm-native')).toMatchObject({ registry: 'proof', ref: WASM_NATIVE_CHECKER_CAS_REF })
  expect(STANDARD_REGISTRY.get('zk-shown')).toMatchObject({ registry: 'proof', ref: ZK_SHOWN_VERIFIER_REF })
})
