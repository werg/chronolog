import { describe, expect, it } from 'vitest'
import { MLDSA65_PUBLIC_KEY_BYTES } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { validateMetadata } from './checkpoint-codec.js'
import { CHECKPOINT_FORMAT, exportDeviceCheckpoint, generateCheckpointKey, restoreDeviceCheckpoint, type CheckpointMetadata } from './checkpoint.js'

const signer = 'ab'.repeat(MLDSA65_PUBLIC_KEY_BYTES)
const metadata: CheckpointMetadata = { format: CHECKPOINT_FORMAT, applicationId: '11'.repeat(32), deviceId: signer,
  createdAt: '2026-12-03T00:00:00.000Z', entryCount: 0, hasSqlDatabase: false, outboxCount: 0, manifestSha256: '22'.repeat(32) }

describe('checkpoint signing identity metadata', () => {
  it('authenticates and restores a complete device key alongside a 32-byte application digest', async () => {
    const store = new MemoryBytesStore(), secret = generateCheckpointKey()
    await store.put('record', new Uint8Array([1, 2, 3]))
    const checkpoint = await exportDeviceCheckpoint(store, { secret, applicationId: metadata.applicationId, deviceId: signer, retireSource: false })
    const restored = await restoreDeviceCheckpoint(new MemoryBytesStore(), checkpoint.bytes, { secret })
    expect(restored.metadata.deviceId).toBe(signer)
    expect(restored.metadata.applicationId).toBe(metadata.applicationId)
  })

  it('rejects shortened, extended and noncanonical device keys without weakening hash validation', () => {
    expect(() => validateMetadata(metadata, [])).not.toThrow()
    expect(() => validateMetadata({ ...metadata, applicationId: null, deviceId: null }, [])).not.toThrow()
    for (const deviceId of ['ab'.repeat(32), signer.slice(2), signer + '00', signer.toUpperCase(), 'zz' + signer.slice(2)]) {
      expect(() => validateMetadata({ ...metadata, deviceId }, [])).toThrow('Invalid checkpoint metadata')
    }
    for (const field of ['applicationId', 'manifestSha256'] as const) {
      expect(() => validateMetadata({ ...metadata, [field]: signer }, [])).toThrow('Invalid checkpoint metadata')
    }
  })
})
