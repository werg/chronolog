import { resetWasmCompileCounters, wasmCompileCounters } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { mldsa65ForgetKeys, mldsa65ForgetSeed, mldsa65KeyExpansions, mldsa65PublicKey, mldsa65Sign, mldsa65Verify, preloadMLDSA65 } from './mldsa65.js'

const seed = Uint8Array.from({ length: 32 }, (_, i) => i + 1)
const message = new TextEncoder().encode('one module, one instance')
const context = new TextEncoder().encode('chronolog/test')
const rnd = new Uint8Array(32).fill(7)

/** Everything this test asks the module, as plain values. */
function answers() {
  const publicKey = mldsa65PublicKey(seed)
  const signature = mldsa65Sign(seed, message, context, rnd)
  const forged = signature.slice()
  forged[100] = forged[100]! ^ 1
  return {
    publicKey: Array.from(publicKey),
    signature: Array.from(signature),
    holds: mldsa65Verify(publicKey, message, signature, context),
    forgedHolds: mldsa65Verify(publicKey, message, forged, context),
    otherContextHolds: mldsa65Verify(publicKey, message, signature, new TextEncoder().encode('chronolog/other')),
  }
}

describe('ML-DSA-65 loads asynchronously, and its one reused instance answers alike after a reset', () => {
  it('preload compiles off the first check: the first signature and verification compile nothing on this thread', async () => {
    // This file's thread has not loaded the module yet
    expect(mldsa65KeyExpansions()).toBe(0)
    resetWasmCompileCounters()
    await Promise.all([preloadMLDSA65(), preloadMLDSA65()])
    expect(wasmCompileCounters).toMatchObject({ async: 1, sync: 0, instantiations: 1 })
    expect(answers().holds).toBe(true)
    await preloadMLDSA65()
    expect(wasmCompileCounters).toMatchObject({ async: 1, sync: 0, syncLarge: 0, instantiations: 1 })
  })

  it('forgetting its key caches leaves every answer as it was: the instance is reused, never stale', () => {
    const first = answers()
    expect(first).toMatchObject({ holds: true, forgedHolds: false, otherContextHolds: false })
    const expanded = mldsa65KeyExpansions()
    // Warm caches answer alike
    expect(answers()).toEqual(first)
    mldsa65ForgetSeed(seed)
    expect(answers()).toEqual(first)
    mldsa65ForgetKeys()
    expect(answers()).toEqual(first)
    // The caches really went: the keys were expanded again
    expect(mldsa65KeyExpansions()).toBeGreaterThan(expanded)
  })
})
