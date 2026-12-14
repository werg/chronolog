import { readFile } from 'node:fs/promises'
import { concatBytes, utf8 } from '@chronolog/canonical'
import { mldsa65Representative } from '@chronolog/crypto'
import { decodeKernelCbor, encodeUnsignedFactPayload, signFact, type SignedFact } from '@chronolog/kernel'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/protocol'
import { expect, it } from 'vitest'
import { FuelMeter } from '../../materializer/src/wasm-sandbox.js'
import { replayPageSequence } from '../../materializer/src/page-sequence-replay.js'
import { readPageSequenceJournal, verifyPageSequenceProof, type PageSequenceProgram } from '../../materializer/src/page-sequence-proof.js'
import { chunkPlan, normalizePageSignatureRows, pageSignatureRows, pageSignatureStatement, verifyPageSignatureRows, type PageSignatureRow } from '../../materializer/src/page-signature-rows.js'

/**
 * Disclosed signature rows for a page-fact batch (the page form of the v2 external authentication):
 * the rows rebuild exactly the signature statement the page core commits, each verifies natively at
 * the v2 charge of 20 fuel per row, and any altered, missing, repeated or forged row is refused.
 */
const SOURCE = 'ab'.repeat(32)
const seeds = [1, 2, 3].map(n => new Uint8Array(32).fill(n))
const keys = seeds.map(s => mldsa65PublicKeyFromSeedSync(s))
const PROGRAM: PageSequenceProgram = { profile: { kind: 'signed-updates' }, filter: { op: 'literal', value: true }, output: { kind: 'count' } }

// Five facts: author 0 three times (a single-key run), authors 1 and 2 once
const facts: SignedFact[] = [0, 0, 1, 0, 2].map((a, i) => signFact({ v: 1, author: keys[a]!, authorTime: 100 + i, target: { kind: 'log', logId: SOURCE }, label: 'public',
  commandId: `c-${i}`, parts: [{ kind: 'command', topic: 'notes', command: 'add', input: { n: i } }] }, seeds[a]!))
async function committed() {
  const p = await replayPageSequence({ source: SOURCE, label: 'public', program: PROGRAM, facts: facts.map(f => ({ payload: encodeUnsignedFactPayload(f), signature: f.signature })) })
  return p.authentication[0]!.signatures
}
const flip = (s: string) => (s[0] === '0' ? '1' : '0') + s.slice(1)

it('cuts checks as the ML-DSA circuit plan does (chronolog-mldsa-plan vectors)', () => {
  const trs = (ks: number[]) => ks.map(k => new Uint8Array(64).fill(k))
  const shape = (ks: number[], caps = { singleKey: 4, distinct: 3 }) => chunkPlan(trs(ks), caps).map(c => [c.start, c.len, c.singleKey])
  expect(shape([])).toEqual([])
  expect(shape([1, 2, 3, 4, 5, 5, 6])).toEqual([[0, 3, false], [3, 1, false], [4, 2, true], [6, 1, false]])
  expect(shape(Array(9).fill(7))).toEqual([[0, 4, true], [4, 4, true], [8, 1, false]])
  expect(shape([1, 2, 1])).toEqual([[0, 3, false]])
  expect(shape([3, 3, 3, 1, 2, 2, 9, 8, 7, 6, 6, 6, 6, 6, 5])).toEqual(
    [[0, 3, true], [3, 1, false], [4, 2, true], [6, 3, false], [9, 4, true], [13, 1, false], [14, 1, false]])
  // The zk caps: 13 under one key, 3 distinct
  expect(shape([...Array(14).fill(1), 2, 3, 4, 5], { singleKey: 13, distinct: 3 })).toEqual([[0, 13, true], [13, 1, false], [14, 3, false], [17, 1, false]])
})

it('rebuilds the signature statement the page core commits, at 20 fuel per row', async () => {
  const statement = await committed()
  const rows = pageSignatureRows(facts)
  // The TypeScript statement is the page core's, whatever the rows' order
  expect(pageSignatureStatement([...rows].reverse(), 'zk')).toEqual(statement)
  // Author 0's three checks are one single-key chunk; the other two pack as distinct
  expect(statement.chunks).toContainEqual({ len: 3, singleKey: true })
  expect(statement.chunks.reduce((n, c) => n + c.len, 0)).toBe(5)
  const fuel = new FuelMeter(1_000)
  verifyPageSignatureRows(statement, normalizePageSignatureRows(rows), fuel)
  // The deleted v2 external authentication charged 20 per row; the page rows charge the same
  expect(fuel.used).toBe(20 * rows.length)
  expect(() => verifyPageSignatureRows(statement, rows, new FuelMeter(20 * rows.length - 1))).toThrow()
})

it('refuses altered, missing or repeated rows', async () => {
  const statement = await committed()
  const rows = pageSignatureRows(facts)
  for (const key of ['publicKey', 'mu', 'signature'] as const) {
    const changed = rows.map((r, i) => (i ? r : { ...r, [key]: flip(r[key]) }))
    expect(() => verifyPageSignatureRows(statement, changed, new FuelMeter(1_000))).toThrow('PAGE_SIGNATURE_DIGEST_MISMATCH')
  }
  expect(() => verifyPageSignatureRows(statement, rows.slice(1), new FuelMeter(1_000))).toThrow('PAGE_SIGNATURE_COVERAGE_MISMATCH')
  expect(() => normalizePageSignatureRows([...rows, rows[0]])).toThrow('PAGE_SIGNATURE_TABLE_INVALID')
  expect(() => normalizePageSignatureRows([{ ...rows[0], unexpected: 1 }])).toThrow('PAGE_SIGNATURE_TABLE_INVALID')
})

it('checks every disclosed signature itself, even when the statement matches the rows', () => {
  const rows = pageSignatureRows(facts)
  // Another fact's signature in row 0: a statement rebuilt from these rows matches them, the signature does not verify
  const forged: PageSignatureRow[] = rows.map((r, i) => (i ? r : { ...r, signature: rows[2]!.signature }))
  expect(() => verifyPageSignatureRows(pageSignatureStatement(forged, 'zk'), forged, new FuelMeter(1_000))).toThrow('PAGE_SIGNATURE_INVALID')
})

it('verifies the proved tally with disclosed signatures instead of its authentication receipt', async () => {
  const dir = new URL('../../../proofs/sequence/page/fixtures/', import.meta.url)
  const witness = JSON.parse(await readFile(new URL('page-tally.json', dir), 'utf8')) as { source: string; label: string; program: string; batches: { facts: { payload: number[]; signature: number[] }[] }[] }
  const projection = { receipt: await readFile(new URL('page-tally.receipt', dir)), journal: await readFile(new URL('page-tally.journal', dir)) }
  const statement = readPageSequenceJournal(projection.journal)
  const rows = witness.batches[0]!.facts.map(f => {
    const payload = Uint8Array.from(f.payload)
    const author = (decodeKernelCbor(payload) as { author: Uint8Array }).author
    return { publicKey: [...author].map(b => b.toString(16).padStart(2, '0')).join(''),
      mu: [...mldsa65Representative(author, concatBytes(utf8('chronolog/fact/v1'), payload))].map(b => b.toString(16).padStart(2, '0')).join(''),
      signature: [...f.signature].map(b => b.toString(16).padStart(2, '0')).join('') }
  })
  const wasm = await readFile(new URL('../../materializer/assets/sequence-verifier.wasm', import.meta.url))
  const requirement = { source: witness.source, label: witness.label, program: JSON.parse(witness.program) as PageSequenceProgram }
  const commitment = statement.authentication[0]!.commitment
  const verified = await verifyPageSequenceProof({ projection, authentication: [{ commitment, signatures: rows }] }, requirement, { wasm })
  expect(verified.output).toEqual(JSON.parse(await readFile(new URL('page-tally.expected.json', dir), 'utf8')))
  await expect(verifyPageSequenceProof({ projection, authentication: [{ commitment: '00'.repeat(32), signatures: rows }] }, requirement, { wasm })).rejects.toThrow('PAGE_SEQUENCE_AUTHENTICATION_MISMATCH')
  await expect(verifyPageSequenceProof({ projection, authentication: [{ commitment, signatures: rows.slice(1) }] }, requirement, { wasm })).rejects.toThrow('PAGE_SIGNATURE_COVERAGE_MISMATCH')
})
