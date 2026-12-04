import { describe, expect, it, vi } from 'vitest'
import type * as MlKemModule from '@noble/post-quantum/ml-kem.js'
import { generateMlKemKeyPair, mlkemOpenBase, mlkemSealBase } from './mlkem.js'

const tracked = vi.hoisted(() => ({ sharedSecrets: [] as Uint8Array[] }))
vi.mock('@noble/post-quantum/ml-kem.js', async importOriginal => {
  const original = await importOriginal<typeof MlKemModule>()
  const kem = original.ml_kem768
  return { ...original, ml_kem768: {
    ...kem,
    encapsulate: (...args: Parameters<typeof kem.encapsulate>) => {
      const result = kem.encapsulate(...args)
      tracked.sharedSecrets.push(result.sharedSecret)
      return result
    },
    decapsulate: (...args: Parameters<typeof kem.decapsulate>) => {
      const secret = kem.decapsulate(...args)
      tracked.sharedSecrets.push(secret)
      return secret
    },
  } }
})

describe('ML-KEM-768 key schedule error handling', () => {
  it.each(['seal', 'open'] as const)('erases the KEM shared secret when %s cannot start its key schedule', async mode => {
    const recipient = generateMlKemKeyPair(), bytes = new Uint8Array(32)
    const ciphertext = await mlkemSealBase(recipient.publicKey, bytes, bytes, bytes)
    tracked.sharedSecrets.length = 0
    const failure = new Error('injected WebCrypto failure')
    const spy = vi.spyOn(globalThis.crypto.subtle, 'importKey').mockRejectedValueOnce(failure)
    try {
      const operation = mode === 'seal' ? mlkemSealBase(recipient.publicKey, bytes, bytes, bytes) :
        mlkemOpenBase(recipient.secretKey, ciphertext.encapsulatedKey, ciphertext.ciphertext, bytes, bytes)
      await expect(operation).rejects.toThrow(failure)
      expect(tracked.sharedSecrets).toHaveLength(1)
      expect(tracked.sharedSecrets[0]).toEqual(new Uint8Array(32))
    } finally { spy.mockRestore() }
  })
})
