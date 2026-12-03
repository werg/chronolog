import { describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { generateXWingKeyPair } from '@chronolog/crypto'
import { generateSigningKeyPair, genesisLogId, operationIdDigest, signOperationCore, verifySignedOperation, type JsonValue, type OperationCore, type SignedOperation } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createReplayCheckpoint } from '../replay-derivation.js'
import { createObservationCertificate, normalizeObservationProjection } from '../observations.js'
import { createDeviceRegistryGenesis, DEVICE_REGISTRY_PROFILE } from './device-registry.js'

describe('ML-DSA/X-Wing device registry replay', () => {
  it('uses a distinct replay profile and rejects classical or malformed genesis administrators', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const administrator = 'ab'.repeat(1952)
    expect(DEVICE_REGISTRY_PROFILE).toBe('chronolog-device-registry/v2')
    for (const invalid of [administrator.slice(0, 64), administrator.toUpperCase(), 'zz' + administrator.slice(2)]) {
      await expect(createDeviceRegistryGenesis({ cas, administrator: invalid, salt: new Uint8Array(16) })).rejects.toThrow('DEVICE_REGISTRY_GENESIS_INVALID')
    }
    await expect(createDeviceRegistryGenesis({ cas, administrator, salt: new Uint8Array(15) })).rejects.toThrow('DEVICE_REGISTRY_GENESIS_INVALID')
  })

  it('validates signer and recipient keys independently of source and target digests', () => {
    const projection = { kind: 'device-authorized', target: '12'.repeat(32), publicKey: 'ab'.repeat(1952), wrapKey: 'cd'.repeat(1216) }
    expect(normalizeObservationProjection(projection)).toEqual(projection)
    for (const invalid of [
      { publicKey: projection.publicKey.slice(0, 64) }, { publicKey: projection.publicKey.toUpperCase() },
      { wrapKey: projection.wrapKey.slice(0, 64) }, { wrapKey: projection.wrapKey.toUpperCase() },
      { target: projection.publicKey },
    ]) expect(() => normalizeObservationProjection({ ...projection, ...invalid })).toThrow('OBSERVATION_PROJECTION_INVALID')
  })

  it('strictly replays full signed keys, retains immutable recipient bindings, and never resurrects a removed device', async () => {
    const administrator = await generateSigningKeyPair(), device = await generateSigningKeyPair()
    const wrap = generateXWingKeyPair(new Uint8Array(32).fill(81)), otherWrap = generateXWingKeyPair(new Uint8Array(32).fill(82))
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const genesis = await createDeviceRegistryGenesis({ cas, administrator: bytesToHex(administrator.publicKeyBytes), salt: new Uint8Array(16) })
    const target = '11'.repeat(32), publicKey = bytesToHex(device.publicKeyBytes), wrapKey = bytesToHex(wrap.publicKey)
    const actions: JsonValue[] = [
      { action: 'add', target, publicKey: publicKey.slice(0, 64), wrapKey },
      { action: 'add', target, publicKey, wrapKey: wrapKey.slice(0, 64) },
      { action: 'add', target, publicKey, wrapKey },
      { action: 'add', target, publicKey, wrapKey: bytesToHex(otherWrap.publicKey) },
      { action: 'remove', target, publicKey },
      { action: 'add', target, publicKey, wrapKey },
    ]
    const signed = new Map<string, SignedOperation>()
    const inputs = await Promise.all(actions.map(async (input, i) => {
      const core: OperationCore = { version: 1, logId: genesisLogId(genesis), author: administrator.publicKeyBytes,
        operationId: `action-${i}`, authorTimestampMs: BigInt(i), nonce: new Uint8Array(16).fill(i), visibility: 'public', updates: [{ topic: 'devices', input }] }
      const op = await signOperationCore(core, administrator.privateKey)
      signed.set(bytesToHex(operationIdDigest(core)), op)
      return verifySignedOperation(op)
    }))
    const projection = { kind: 'device-authorized' as const, target, publicKey, wrapKey }
    const checkpoint = async (count: number) => createReplayCheckpoint({ genesis, cas, inputs: inputs.slice(0, count), signedOperation: async id => signed.get(id) ?? null })
    const invalid = await checkpoint(2)
    expect(invalid.cache.topics.devices).toEqual({})
    const before = await checkpoint(4)
    expect((await createObservationCertificate(before.derivation, projection, { cas })).result).toEqual({ present: true, value: true })
    const after = await checkpoint(6)
    expect((after.cache.topics.devices as Record<string, unknown>)[`${target}:${publicKey}`]).toBe('')
    expect((await createObservationCertificate(after.derivation, projection, { cas })).result).toEqual({ present: true, value: false })
    const substituted = { ...projection, publicKey: publicKey.slice(0, -2) + (publicKey.endsWith('00') ? '01' : '00') }
    expect((await createObservationCertificate(before.derivation, substituted, { cas })).result.value).toBe(false)
  }, 30000)
})
