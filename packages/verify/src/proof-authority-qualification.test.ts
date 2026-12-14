import { expect, it } from 'vitest'
import { readFile } from 'node:fs/promises'
import fc from 'fast-check'
import { bytesToHex } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, casRef } from '@chronolog/records'
import { normalizePageSequenceProgram, normalizeSequenceProgram, SEQUENCE_VERIFIER_CAS_REF, createSequenceProofVerifier, type SequenceProjection } from '@chronolog/materializer'
import { createSequenceReceiptVerifier } from '../../materializer/src/sequence-proof-runtime.js'
import { normalizeExportProjection } from '../../peer-session/src/page-observation.js'

/**
 * Native authority proofs were withdrawn: a sequence program with an `authority` profile, and an
 * observation that projects authority, are refused at every boundary that still reads programs (the
 * sequence program grammar, the page sequence grammar and a page export's projection), even when
 * genuine receipts back them.
 */
const authorityQuery = (source: string) => ({ kind: 'authorized', generation: source, publicKey: 'a'.repeat(3904), wrapKey: 'b'.repeat(2368), target: source, capability: 'member' })

it('rejects historical native authority proof statements in every projection form before they can influence target policy', () => {
  fc.assert(fc.property(fc.uint8Array({ minLength: 32, maxLength: 32 }), bytes => {
    const query = authorityQuery(bytesToHex(bytes))
    const program = { profile: { kind: 'authority', query }, filter: { op: 'literal', value: true }, output: { kind: 'last', value: { op: 'field', path: ['value'] } } }
    expect(() => normalizeSequenceProgram(program)).toThrow('SEQUENCE_PROGRAM_INVALID')
    expect(() => normalizePageSequenceProgram(program)).toThrow('PAGE_SEQUENCE_PROGRAM_INVALID')
    expect(() => normalizeExportProjection({ kind: 'page-sequence', program })).toThrow('PAGE_SEQUENCE_PROGRAM_INVALID')
    expect(() => normalizeExportProjection({ kind: 'authority', query })).toThrow()
  }), { numRuns: 16 })
})

it.each(['records', 'signed-updates'])('retains the qualified %s sequence program grammar', kind => {
  const program = { profile: { kind }, filter: { op: 'literal', value: true }, output: { kind: 'any' } }
  expect(normalizeSequenceProgram(program)).toEqual(program)
})

it('rejects an authority statement over a source whose genuine current receipts verify', async () => {
  const fixture = new URL('../../../proofs/sequence/fixtures/', import.meta.url)
  const get = async (name: string) => ({ receipt: await readFile(new URL(name + '.receipt', fixture)), journal: await readFile(new URL(name + '.journal', fixture)) })
  const bundle = { projection: await get('authorization'), authentication: [await get('authenticate')] }
  const wasm = await readFile(new URL('../../materializer/assets/sequence-verifier.wasm', import.meta.url))
  const statement = JSON.parse(new TextDecoder().decode(bundle.projection.journal)) as SequenceProjection
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  expect(casRef(await cas.put(wasm, [], 'public'))).toBe(SEQUENCE_VERIFIER_CAS_REF)
  // The receipts are genuine: the pinned verifier accepts them as evidence for their own statement
  const receiptVerifier = await createSequenceReceiptVerifier(wasm)
  expect(() => receiptVerifier.verify(bundle.projection)).not.toThrow()
  const verifier = await createSequenceProofVerifier(wasm)
  expect(() => verifier.verifyEvidence(bundle, { source: statement.source, program: statement.program })).not.toThrow()
  expect(['records', 'signed-updates']).toContain(statement.program.profile.kind)
  // But an authority statement over the same source qualifies nowhere, whatever receipts back it
  const query = authorityQuery(statement.source)
  const program = { ...statement.program, profile: { kind: 'authority', query } }
  expect(() => normalizeSequenceProgram(program)).toThrow('SEQUENCE_PROGRAM_INVALID')
  expect(() => normalizeExportProjection({ kind: 'page-sequence', program })).toThrow('PAGE_SEQUENCE_PROGRAM_INVALID')
  expect(() => normalizeExportProjection({ kind: 'authority', query })).toThrow()
})
