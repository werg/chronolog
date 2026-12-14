import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore, casRef } from '@chronolog/records'
import { putSequenceProof, createSequenceCasProofVerifier } from '../../materializer/src/sequence-proof-cas.js'
import { SEQUENCE_VERIFIER_CAS_REF } from '../../materializer/src/sequence-proof-artifact.js'
import { normalizeSequenceProgram } from '../../materializer/src/sequence-program.js'
import type { SequenceProjection } from '../../materializer/src/sequence-proof.js'
import { normalizeSequenceSignatures } from '../../materializer/src/sequence-external-auth.js'

/**
 * Sequence receipts linked through CAS: the pinned verifier checks a projection receipt and its
 * authentication receipt against the required source and program. (Page observations carry them
 * as page-fact proofs: `page-observation-proof.test.ts` rejects a changed result, program, domain,
 * source or receipt at the packet boundary.)
 */
const fixture = new URL('../../../proofs/sequence/fixtures/', import.meta.url)
async function setup(external = false) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const wasm = await readFile(new URL('../../materializer/assets/sequence-verifier.wasm', import.meta.url))
  expect(casRef(await cas.put(wasm, [], 'public'))).toBe(SEQUENCE_VERIFIER_CAS_REF)
  const get = async (name: string) => ({ receipt: await readFile(new URL(`${name}.receipt`, fixture)), journal: await readFile(new URL(`${name}.journal`, fixture)) })
  const authentication = external
    ? { ...await get('external'), signatures: normalizeSequenceSignatures(JSON.parse(await readFile(new URL('external.signatures.json', fixture), 'utf8'))) }
    : await get('authenticate')
  const projection = await get('authorization')
  const statement = JSON.parse(new TextDecoder().decode(projection.journal)) as SequenceProjection
  expect(['records', 'signed-updates']).toContain(statement.program.profile.kind)
  const refs = await putSequenceProof(cas, { projection, authentication: [authentication] })
  return { cas, wasm, refs, statement }
}

describe('Sequence receipts linked through CAS', () => {
  it.each([false, true])('verifies real linked receipts, cold and warm alike (disclosed signatures: %s)', async external => {
    const { cas, wasm, refs, statement } = await setup(external)
    const requirement = { source: statement.source, program: statement.program }
    const warm = await createSequenceCasProofVerifier({ cas, wasm })
    const first = await warm.verifyEvidence(refs, requirement)
    expect(first).toMatchObject({ source: statement.source, output: statement.output, coverage: statement.coverage })
    // A second verifier over the same CAS (a cold replica) answers identically
    expect(await (await createSequenceCasProofVerifier({ cas, wasm })).verifyEvidence(refs, requirement)).toEqual(first)
  })

  it('rejects source and program substitution even with a genuine receipt', async () => {
    const { cas, wasm, refs, statement } = await setup()
    const verifier = await createSequenceCasProofVerifier({ cas, wasm })
    await expect(verifier.verifyEvidence(refs, { source: 'ff'.repeat(32), program: statement.program })).rejects.toThrow()
    await expect(verifier.verifyEvidence(refs, { source: statement.source, program: { ...statement.program, filter: { op: 'literal', value: false } } })).rejects.toThrow()
  })

  it('does not accept an unrelated authentication receipt', async () => {
    const { cas, wasm, refs, statement } = await setup()
    const verifier = await createSequenceCasProofVerifier({ cas, wasm })
    await expect(verifier.verifyEvidence({ ...refs, authentication: [refs.projection] }, { source: statement.source, program: statement.program })).rejects.toThrow('SEQUENCE_AUTHENTICATION_INVALID')
  })

  it('qualifies only the records and signed-updates profiles', () => {
    for (const kind of ['records', 'signed-updates']) {
      const program = { profile: { kind }, filter: { op: 'literal', value: true }, output: { kind: 'count' } }
      expect(normalizeSequenceProgram(program)).toEqual(program)
    }
    expect(() => normalizeSequenceProgram({ profile: { kind: 'arbitrary-claimed-state' }, filter: { op: 'literal', value: true }, output: { kind: 'count' } }))
      .toThrow('SEQUENCE_PROGRAM_INVALID')
  })
})
