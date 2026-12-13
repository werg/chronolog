import { readFile } from 'node:fs/promises'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { putSequenceProof, SEQUENCE_VERIFIER_CAS_REF, type ProofObservationCertificate, type SequenceProjection } from '@chronolog/materializer'
import { describe, expect, it } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { LogService, createLog, createLogIdentity } from './log-session.js'
import { decodePageObservationPacket, encodePageObservationPacket, proofPacket, verifyPageObservation } from './page-observation.js'

const fixtures = new URL('../../../proofs/sequence/fixtures/', import.meta.url)
const verifierWasm = () => readFile(new URL('../../materializer/assets/sequence-verifier.wasm', import.meta.url))

/** The checked-in receipts (no proving here): an authenticated batch and the `authorization` projection over it. */
async function fixturePacket() {
  const get = async (name: string) => ({ receipt: await readFile(new URL(`${name}.receipt`, fixtures)), journal: await readFile(new URL(`${name}.journal`, fixtures)) })
  const bundle = { projection: await get('authorization'), authentication: [await get('authenticate')] }
  const statement = JSON.parse(new TextDecoder().decode(bundle.projection.journal)) as SequenceProjection
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const refs = await putSequenceProof(cas, bundle)
  const certificate: ProofObservationCertificate = {
    format: 'chronolog-observation/v1', source: statement.source,
    proof: { profile: 'risc0-sequence/v1', verifierRef: SEQUENCE_VERIFIER_CAS_REF, ...refs },
    projection: { kind: 'sequence', program: { ...statement.program, profile: statement.program.profile } },
    coverage: statement.coverage, result: { present: true, value: statement.output },
  }
  return { packet: await proofPacket(certificate, cas), statement, bundle, certificate }
}

describe('sequence-proof evidence on page logs', () => {
  it('verifies the checked-in receipts as an outsider, with only the packet and the pinned verifier', async () => {
    const { packet, statement } = await fixturePacket()
    // The packet never carries the verifier: the receiver brings its own pinned bytes
    expect(packet.nodes.some(n => `cas:sha256-${n.hash}` === SEQUENCE_VERIFIER_CAS_REF)).toBe(false)
    const verdict = await verifyPageObservation(decodePageObservationPacket(encodePageObservationPacket(packet)), { verifierWasm: await verifierWasm() })
    expect(verdict).toMatchObject({ source: statement.source, domain: null, evidence: 'sequence-proof', result: { present: true, value: statement.output } })
    expect(verdict.coverage.ids).toEqual(statement.coverage)
    // Without the verifier there is no verdict, and other bytes are not the verifier
    await expect(verifyPageObservation(packet)).rejects.toThrow()
    await expect(verifyPageObservation(packet, { verifierWasm: new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]) })).rejects.toThrow('PAGE_OBSERVATION_VERIFIER_MISMATCH')
  }, 120_000)

  it('rejects a genuine receipt bound to another source, output, coverage or program', async () => {
    const { packet, certificate } = await fixturePacket()
    const wasm = await verifierWasm()
    const program = certificate.projection.program
    for (const changed of [
      { ...certificate, source: 'ff'.repeat(32) },
      { ...certificate, result: { present: true as const, value: !certificate.result.value } },
      { ...certificate, coverage: certificate.coverage.slice(1) },
      { ...certificate, projection: { kind: 'sequence' as const, program: { ...program, filter: { op: 'literal' as const, value: false } } } },
    ]) await expect(verifyPageObservation({ ...packet, certificate: changed }, { verifierWasm: wasm })).rejects.toThrow()
    // A page that expects another source refuses it before verifying
    await expect(verifyPageObservation(packet, { verifierWasm: wasm, source: 'ee'.repeat(32) })).rejects.toThrow('PAGE_OBSERVATION_SOURCE_MISMATCH')
  }, 120_000)

  it('receives proof evidence on a page log, and attaches only receipts about that page', async () => {
    const { packet, statement, bundle, certificate } = await fixturePacket()
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(service, { watermarkLagMs: 0, creator: owner, domains: [{ domain: 'poll', label: 'public', isDefaultDomain: true, topics: ['votes'], order: 'arrival' }] })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      await expect(app.observations.receive(packet)).rejects.toThrow()
      await expect(app.observations.useVerifier(new Uint8Array([1, 2, 3]))).rejects.toThrow('PAGE_OBSERVATION_VERIFIER_MISMATCH')
      await app.observations.useVerifier(await verifierWasm())
      await app.observations.connect({ name: 'authorized', source: statement.source, domain: null, projection: certificate.projection })
      await app.observations.receive(packet)
      expect(await app.observations.get('authorized')).toMatchObject({ status: 'verified', evidence: 'sequence-proof', result: { present: true, value: statement.output } })
      // The fixture proves a statement about another source: it can't be attached as this page's proof
      await app.observations.defineExport({ name: 'tally', domain: 'poll', projection: { kind: 'query', topic: 'votes', input: null } })
      const { proof: _proof, ...unproved } = certificate
      await expect(app.observations.attachProof('tally', { certificate: unproved, bundle })).rejects.toThrow('PAGE_OBSERVATION_SOURCE_MISMATCH')
      await expect(app.observations.share('tally', { evidence: 'proof' })).rejects.toThrow('PAGE_OBSERVATION_PROOF_UNAVAILABLE')
    } finally { await app.close() }
  }, 120_000)
})
