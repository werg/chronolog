import { expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { generateMlKemKeyPair } from '@chronolog/crypto'
import { canonicalJson, generateSigningKeyPair, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createLogGenesis } from '../../peer-session/src/genesis.js'
import { createAuthorityObservation } from '../../materializer/src/observation-authority-verifier.js'
import { ObservationEvidence, putObservationCertificate } from '../../materializer/src/observations.js'
import { VerifiedObservationContext } from '../../materializer/src/observation-context.js'

it('retains and joins independently verified full-key observations beyond a single-message JSON budget', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const administrator = await generateSigningKeyPair()
  const publicKey = bytesToHex(administrator.publicKeyBytes)
  const wrapKey = bytesToHex(generateMlKemKeyPair(new Uint8Array(64).fill(82)).publicKey)
  const {genesis,casNodes}=await createLogGenesis({creator:{publicKey},privateLog:false,limits:{maxFuel:200000,maxMemoryBytes:64*1024*1024},authority:{format:'chronolog-authority/v1',controllers:[publicKey],threshold:1}})
  await cas.putManyVerified(casNodes)
  const options = { cas, fuelBudget: 8_000_000, maxMemoryBytes: 64 * 1024 * 1024 }
  const contexts: VerifiedObservationContext[] = []
  const evidence = new ObservationEvidence({ cas }), reverse = new ObservationEvidence({ cas })
  for (let i = 0; i < 12; i++) {
    const projection = {kind:'authority' as const,query:{kind:'authorized' as const,generation:'11'.repeat(32),target:i.toString(16).padStart(64,'0'),publicKey,wrapKey,capability:'member'}}
    const certificate = await createAuthorityObservation({cas,genesis,operations:[],query:projection.query,fuelBudget:8_000_000})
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
