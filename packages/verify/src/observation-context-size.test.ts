import { expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { generateXWingKeyPair } from '@chronolog/crypto'
import { canonicalJson, generateSigningKeyPair, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createDeviceRegistryGenesis } from '../../materializer/src/std/device-registry.js'
import { createReplayCheckpoint } from '../../materializer/src/replay-derivation.js'
import { createObservationCertificate, ObservationEvidence, putObservationCertificate } from '../../materializer/src/observations.js'
import { VerifiedObservationContext } from '../../materializer/src/observation-context.js'

it('retains and joins independently verified full-key observations beyond a single-message JSON budget', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const administrator = await generateSigningKeyPair()
  const publicKey = bytesToHex(administrator.publicKeyBytes)
  const wrapKey = bytesToHex(generateXWingKeyPair(new Uint8Array(32).fill(82)).publicKey)
  const genesis = await createDeviceRegistryGenesis({ cas, administrator: publicKey, salt: new Uint8Array(16).fill(83) })
  const replay = await createReplayCheckpoint({ genesis, cas, inputs: [], signedOperation: async () => null })
  const options = { cas, fuelBudget: 8_000_000, maxMemoryBytes: 64 * 1024 * 1024 }
  const contexts: VerifiedObservationContext[] = []
  const evidence = new ObservationEvidence({ cas }), reverse = new ObservationEvidence({ cas })
  for (let i = 0; i < 12; i++) {
    const projection = { kind: 'device-authorized' as const, target: i.toString(16).padStart(64, '0'), publicKey, wrapKey }
    const certificate = await createObservationCertificate(replay.derivation, projection, { cas })
    expect(certificate.result).toEqual({ present: true, value: false })
    const ref = await putObservationCertificate(cas, certificate)
    contexts.push(await VerifiedObservationContext.verify([ref], options))
    await evidence.ingest(certificate)
  }
  const combined = VerifiedObservationContext.join(contexts)
  expect(combined.refs).toHaveLength(12)
  expect(Object.keys(combined.values)).toHaveLength(12)
  expect(utf8(JSON.stringify(combined.values)).length).toBeGreaterThan(65_536)
  expect(() => canonicalJson(evidence.manifest() as unknown as JsonValue)).toThrow('JSON payload is too large')
  fc.assert(fc.property(fc.shuffledSubarray(contexts.map((_, i) => i), { minLength: 12, maxLength: 12 }), order => {
    const delivered = order.map(i => contexts[i]!)
    const joined = VerifiedObservationContext.join([...delivered, ...delivered])
    expect(joined.digest).toBe(combined.digest)
    expect(joined.values).toEqual(combined.values)
  }), { numRuns: 12, seed: 8301 })
  for (const certificate of [...evidence.manifest()].reverse()) await reverse.ingest(certificate)
  expect(reverse.digest()).toBe(evidence.digest())
  const first = evidence.manifest()[0]!
  await expect(reverse.ingest({ ...first, result: { present: true, value: true } })).rejects.toThrow('OBSERVATION_STATEMENT_MISMATCH')
  expect(reverse.digest()).toBe(evidence.digest())
}, 30_000)
