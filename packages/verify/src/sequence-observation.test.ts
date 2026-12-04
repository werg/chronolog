import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore, casRef } from '@chronolog/records'
import { putSequenceProof, createSequenceCasProofVerifier } from '../../materializer/src/sequence-proof-cas.js'
import { normalizeObservationCertificate, putObservationCertificate, observationKnowledgeDomain, type ProofObservationCertificate } from '../../materializer/src/observations.js'
import { VerifiedObservationContext, observationContextKey } from '../../materializer/src/observation-context.js'
import { verifyPublicObservation } from '../../materializer/src/observation-verifier.js'
import { SEQUENCE_VERIFIER_CAS_REF } from '../../materializer/src/sequence-proof-artifact.js'
import type { SequenceProjection } from '../../materializer/src/sequence-proof.js'
import { normalizeSequenceSignatures } from '../../materializer/src/sequence-external-auth.js'

const fixture = new URL('../../../proofs/sequence/fixtures/', import.meta.url)
const options = { fuelBudget: 8_000_000, maxMemoryBytes: 32 * 1024 * 1024 }
async function setup(external=false) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const wasm = await readFile(new URL('../../materializer/assets/sequence-verifier.wasm', import.meta.url))
  expect(casRef(await cas.put(wasm, [], 'public'))).toBe(SEQUENCE_VERIFIER_CAS_REF)
  const get = async (name: string) => ({ receipt: await readFile(new URL(`${name}.receipt`, fixture)), journal: await readFile(new URL(`${name}.journal`, fixture)) })
  const authentication = external ? {...await get('external'),signatures:normalizeSequenceSignatures(JSON.parse(await readFile(new URL('external.signatures.json',fixture),'utf8')))} : await get('authenticate'), projection = await get('authorization')
  const statement = JSON.parse(new TextDecoder().decode(projection.journal)) as SequenceProjection
  const profile = statement.program.profile
  if (profile.kind === 'authority') throw new Error('Current observation fixtures require a qualified closed profile')
  const refs = await putSequenceProof(cas, { projection, authentication: [authentication] })
  const certificate: ProofObservationCertificate = {
    format: 'chronolog-observation/v1', source: statement.source,
    proof: { profile: 'risc0-sequence/v1', verifierRef: SEQUENCE_VERIFIER_CAS_REF, ...refs },
    projection: { kind: 'sequence', program: {...statement.program,profile} }, coverage: statement.coverage,
    result: { present: true, value: statement.output },
  }
  return { cas, wasm, refs, statement, certificate }
}

describe('Sequence receipts in the shared observation protocol', () => {
  it.each([false,true])('verifies real linked receipts through CAS and the observation context (disclosed signatures: %s)', async external => {
    const { cas, certificate } = await setup(external)
    const ref = await putObservationCertificate(cas, certificate)
    const context = await VerifiedObservationContext.verify([ref], { cas, ...options })
    expect(context.values[observationContextKey(certificate.source, certificate.projection)]).toMatchObject({ status: 'verified', result: { present: true, value: true } })
    const cold = await VerifiedObservationContext.verify(context.refs, { cas, ...options })
    expect(cold.digest).toBe(context.digest)
  })

  it('rejects source, program, output and coverage substitution even with a genuine receipt', async () => {
    const { cas, certificate } = await setup()
    const variants = [
      { ...certificate, source: 'ff'.repeat(32) },
      { ...certificate, result: { present: true, value: false } },
      { ...certificate, coverage: [] },
      { ...certificate, projection: { kind: 'sequence', program: { ...('program' in certificate.projection ? certificate.projection.program : {}), filter: { op: 'literal', value: false } } } },
    ]
    for (const raw of variants) {
      const ref = await putObservationCertificate(cas, normalizeObservationCertificate(raw))
      await expect(verifyPublicObservation({ ref, cas, ...options })).rejects.toThrow()
    }
  })

  it('does not accept an unrelated authentication receipt or the removed device-specific backend', async () => {
    const { cas, wasm, refs, statement, certificate } = await setup()
    const verifier = await createSequenceCasProofVerifier({ cas, wasm })
    await expect(verifier.verifyEvidence({ ...refs, authentication: [refs.projection] }, { source: statement.source, program: statement.program })).rejects.toThrow('SEQUENCE_AUTHENTICATION_INVALID')
    expect(() => normalizeObservationCertificate({ ...certificate, proof: { ...certificate.proof, profile: 'risc0-device-registry/v2' } })).toThrow()
    expect(() => normalizeObservationCertificate({ ...certificate, proof: { ...certificate.proof, authentication: [] } })).toThrow()
  })

  it('separates authenticated outsider assertions from execution knowledge', async () => {
    const { certificate } = await setup()
    expect(observationKnowledgeDomain(certificate)).toBe('execution')
    const authored = normalizeObservationCertificate({ ...certificate, projection: { kind: 'sequence', program: {
      profile: { kind: 'signed-updates' }, filter: { op: 'literal', value: true }, output: { kind: 'count' },
    } } })
    expect(observationKnowledgeDomain(authored)).toBe('authored')
    expect(() => normalizeObservationCertificate({ ...certificate, projection: { kind: 'sequence', program: {
      profile: { kind: 'arbitrary-claimed-state' }, filter: { op: 'literal', value: true }, output: { kind: 'count' },
    } } })).toThrow('SEQUENCE_PROGRAM_INVALID')
  })
})
