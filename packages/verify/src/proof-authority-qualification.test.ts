import { expect, it } from 'vitest'
import { readFile } from 'node:fs/promises'
import * as fc from 'fast-check'
import { bytesToHex } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, casRef } from '@chronolog/records'
import { normalizePageSequenceProgram, readPageSequenceJournal, SEQUENCE_VERIFIER_CAS_REF, verifyPageSequenceProof, type PageSequenceProgram } from '@chronolog/materializer'
import { createSequenceReceiptVerifier } from '../../materializer/src/sequence-proof-runtime.js'
import { normalizeExportProjection } from '../../peer-session/src/page-observation.js'

/**
 * Native authority proofs were withdrawn: a page program with an `authority` profile, and an
 * observation that projects authority, are refused at every boundary that reads programs (the page
 * sequence grammar, the page proof verifier and a page export's projection), even when genuine page
 * receipts back them.
 */
const authorityQuery = (source: string) => ({ kind: 'authorized', generation: source, publicKey: 'a'.repeat(3904), wrapKey: 'b'.repeat(2368), target: source, capability: 'member' })

it('rejects historical native authority proof statements in every projection form before they can influence target policy', async () => {
  await fc.assert(fc.asyncProperty(fc.uint8Array({ minLength: 32, maxLength: 32 }), async bytes => {
    const query = authorityQuery(bytesToHex(bytes))
    const program = { profile: { kind: 'authority', query }, filter: { op: 'literal', value: true }, output: { kind: 'last', value: { op: 'field', path: ['value'] } } }
    expect(() => normalizePageSequenceProgram(program)).toThrow('PAGE_SEQUENCE_PROGRAM_INVALID')
    expect(() => normalizeExportProjection({ kind: 'page-sequence', program })).toThrow('PAGE_SEQUENCE_PROGRAM_INVALID')
    expect(() => normalizeExportProjection({ kind: 'authority', query })).toThrow()
  }), { numRuns: 16 })
})

it.each([{ kind: 'records', topic: 'scores' }, { kind: 'signed-updates' }])('retains the qualified $kind page program grammar', profile => {
  const program = { profile, filter: { op: 'literal', value: true }, output: { kind: 'any' } }
  expect(normalizePageSequenceProgram(program as PageSequenceProgram)).toEqual(program)
})

it('rejects an authority statement over a page whose genuine page receipts verify', async () => {
  const fixture = new URL('../../../proofs/sequence/page/fixtures/', import.meta.url)
  const get = async (name: string) => ({ receipt: await readFile(new URL(name + '.receipt', fixture)), journal: await readFile(new URL(name + '.journal', fixture)) })
  const bundle = { projection: await get('page-authorization'), authentication: [await get('page-authenticate')] }
  const wasm = await readFile(new URL('../../materializer/assets/sequence-verifier.wasm', import.meta.url))
  const statement = readPageSequenceJournal(bundle.projection.journal)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  expect(casRef(await cas.put(wasm, [], 'public'))).toBe(SEQUENCE_VERIFIER_CAS_REF)
  // The receipts are genuine: the pinned verifier accepts them for their own statement
  const receiptVerifier = await createSequenceReceiptVerifier(wasm)
  expect(() => receiptVerifier.verify(bundle.projection)).not.toThrow()
  await expect(verifyPageSequenceProof(bundle, { source: statement.source, label: statement.label, program: statement.program }, { wasm })).resolves.toMatchObject({ source: statement.source })
  expect(['records', 'signed-updates']).toContain(statement.program.profile.kind)
  // But an authority statement over the same page qualifies nowhere, whatever receipts back it
  const query = authorityQuery(statement.source)
  const program = { ...statement.program, profile: { kind: 'authority', query } }
  expect(() => normalizePageSequenceProgram(program)).toThrow('PAGE_SEQUENCE_PROGRAM_INVALID')
  await expect(verifyPageSequenceProof(bundle, { source: statement.source, label: statement.label, program: program as unknown as PageSequenceProgram }, { wasm })).rejects.toThrow('PAGE_SEQUENCE_PROGRAM_INVALID')
  expect(() => normalizeExportProjection({ kind: 'page-sequence', program })).toThrow('PAGE_SEQUENCE_PROGRAM_INVALID')
  expect(() => normalizeExportProjection({ kind: 'authority', query })).toThrow()
})
