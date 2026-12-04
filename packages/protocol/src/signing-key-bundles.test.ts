import { build } from 'esbuild'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import type * as SigningApi from './primitives.js'

describe('ML-DSA signing capabilities across independently bundled packages', () => {
  it('shares signing and extraction policy without a module-local key registry', async () => {
    const result = await build({
      entryPoints: [fileURLToPath(new URL('./primitives.ts', import.meta.url))],
      bundle: true, format: 'esm', platform: 'browser', write: false,
    })
    const url = `data:text/javascript;base64,${Buffer.from(result.outputFiles[0]!.text).toString('base64')}`
    const owner = await import(`${url}#owner`) as typeof SigningApi
    const consumer = await import(`${url}#consumer`) as typeof SigningApi
    expect(owner.generateSigningKeyPair).not.toBe(consumer.generateSigningKeyPair)
    const message = new TextEncoder().encode('independent authority and signal artifacts')
    const pair = await owner.generateSigningKeyPair()
    const seed = await consumer.exportSigningPrivateKey(pair.privateKey)
    expect(consumer.signingPublicKey(pair.privateKey)).toEqual(pair.publicKeyBytes)
    expect(await owner.verifyMLDSA65(pair.publicKeyBytes, message, await consumer.signMLDSA65(pair.privateKey, message))).toBe(true)
    const copied = await consumer.importSigningPrivateKey(seed)
    expect(await consumer.verifyMLDSA65(pair.publicKeyBytes, message, await owner.signMLDSA65(copied, message))).toBe(true)
    consumer.destroySigningPrivateKey(pair.privateKey)
    await expect(owner.signMLDSA65(pair.privateKey, message)).rejects.toMatchObject({ code: 'INVALID_KEY' })
    await expect(consumer.exportSigningPrivateKey(pair.privateKey)).rejects.toMatchObject({ code: 'INVALID_KEY' })
    const retained = await owner.generateSigningKeyPair(false)
    await expect(consumer.exportSigningPrivateKey(retained.privateKey)).rejects.toMatchObject({ code: 'INVALID_KEY' })
    expect(await consumer.verifyMLDSA65(retained.publicKeyBytes, message, await consumer.signMLDSA65(retained.privateKey, message))).toBe(true)
    owner.destroySigningPrivateKey(copied)
    consumer.destroySigningPrivateKey(retained.privateKey)
    seed.fill(0)
  })
})
