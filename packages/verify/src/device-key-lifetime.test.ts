import { describe, expect, it } from 'vitest'
import { createSigningIdentity } from '@chronolog/authority'
import { destroySigningPrivateKey, encodeCanonicalCbor, hexToBytes, signMLDSA65, utf8, verifyMLDSA65 } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { createWrapKeyPair } from '@chronolog/peer-session'
import { openApplicationDevice } from '../../peer-session/src/device.js'

const WRAP_RECORD = 'peer-session/device-wrap-key/v1'
const MESSAGE = utf8('chronolog/device-key-lifetime-test')

describe('Device key ownership — post-quantum private material', () => {
  it('invalidates an owned signer and erases its wrap seed on close, while durable identity reopens unchanged', async () => {
    const store = new MemoryBytesStore()
    const first = await openApplicationDevice({ store, create: true })
    const signingKey = first.identity.publicKey
    const wrapPublicKey = first.wrapKey.publicKey
    const firstSignature = await signMLDSA65(first.identity.privateKey, MESSAGE)
    expect(await verifyMLDSA65(hexToBytes(signingKey), MESSAGE, firstSignature)).toBe(true)
    await first.close()
    expect(first.wrapKey.privateKey).toEqual(new Uint8Array(64))
    await expect(signMLDSA65(first.identity.privateKey, MESSAGE)).rejects.toMatchObject({ code: 'INVALID_KEY' })

    const second = await openApplicationDevice({ store })
    try {
      expect(second.identity.publicKey).toBe(signingKey)
      expect(second.wrapKey.publicKey).toBe(wrapPublicKey)
      expect(await verifyMLDSA65(hexToBytes(signingKey), MESSAGE, await signMLDSA65(second.identity.privateKey, MESSAGE))).toBe(true)
    } finally { await second.close() }
  })

  it('borrows a managed signer and copies its ML-KEM-768 seed, so closing the device leaves caller-owned keys intact', async () => {
    const signer = await createSigningIdentity()
    const wrap = await createWrapKeyPair()
    const originalSeed = wrap.privateKey.slice()
    try {
      const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: signer, managedWrapKey: wrap })
      expect(device.wrapKey.privateKey).not.toBe(wrap.privateKey)
      await device.close()
      expect(device.wrapKey.privateKey).toEqual(new Uint8Array(64))
      expect(wrap.privateKey).toEqual(originalSeed)
      expect(await verifyMLDSA65(hexToBytes(signer.publicKey), MESSAGE, await signMLDSA65(signer.privateKey, MESSAGE))).toBe(true)
    } finally { destroySigningPrivateKey(signer.privateKey); wrap.privateKey.fill(0); originalSeed.fill(0) }
  })

  it('refuses missing, classical-sized and mismatched persisted wrap keys without replacing them', async () => {
    const store = new MemoryBytesStore()
    const device = await openApplicationDevice({ store, create: true })
    const publicKey = device.wrapKey.publicKey
    const secret = device.wrapKey.privateKey.slice()
    await device.close()
    const cases = [
      { record: null, error: 'APPLICATION_DEVICE_WRAP_KEY_MISSING' },
      { record: encodeCanonicalCbor([1n, 'ab'.repeat(32), secret]), error: 'APPLICATION_DEVICE_WRAP_KEY_INVALID' },
      { record: encodeCanonicalCbor([1n, publicKey, Uint8Array.from(secret, (byte, index) => byte ^ (index === 0 ? 1 : 0))]), error: 'APPLICATION_DEVICE_WRAP_KEY_INVALID' },
    ]
    try {
      for (const { record, error } of cases) {
        if (record === null) await store.delete(WRAP_RECORD)
        else await store.put(WRAP_RECORD, record)
        await expect(openApplicationDevice({ store, create: true })).rejects.toThrow(error)
        expect(await store.get(WRAP_RECORD)).toEqual(record)
      }
    } finally { secret.fill(0) }
  })
})
