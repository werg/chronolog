import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { normalizePageSequenceProgram, pageSnapshotCommitment, verifyPageSequenceProof, type PageSequenceProgram } from '../../materializer/src/page-sequence-proof.js'
import { SEQUENCE_METERED_VERIFIER_SHA256 } from '../../materializer/src/sequence-proof-artifact.js'
import type { SequenceProof } from '../../materializer/src/page-sequence-proof.js'
import { FuelMeter } from '../../materializer/src/wasm-sandbox.js'

/**
 * Page-fact sequence proofs against real receipts (proofs/sequence/page/fixtures): the page form of
 * the v2 records-proof suite. One authenticated batch backs a tally and three records projections
 * (a private sum, a threshold over it, a salted snapshot that opens to the page's own records fold).
 * The pinned verifier charges the same fuel cold, warm and as the precompiled metered module, and
 * every substitution is refused: a conditional receipt, another batch's genuine authentication, a
 * projection posing as an authentication, another source, label or program, altered bytes, too
 * little fuel, another verifier.
 */
const dir = new URL('../../../proofs/sequence/page/fixtures/', import.meta.url)
const get = async (name: string): Promise<SequenceProof> => ({ receipt: await readFile(new URL(`${name}.receipt`, dir)), journal: await readFile(new URL(`${name}.journal`, dir)) })
const witness = async (name: string) => JSON.parse(await readFile(new URL(`${name}.json`, dir), 'utf8')) as { source: string; label: string; program: string }
const wasm = () => readFile(new URL('../../materializer/assets/sequence-verifier.wasm', import.meta.url))
async function requirementOf(name: string) {
  const w = await witness(name)
  return { source: w.source, label: w.label, program: JSON.parse(w.program) as PageSequenceProgram }
}

describe('page-fact sequence proofs over real receipts', () => {
  it('backs a tally and the records sum, threshold and snapshot with one authentication receipt; the snapshot opens to the page\'s records', async () => {
    const [verifier, authentication] = await Promise.all([wasm(), get('page-authenticate')])
    const expected = JSON.parse(await readFile(new URL('page-records.expected.json', dir), 'utf8')) as { sum: number; authorization: boolean; state: JsonValue; snapshotSalt: number[] }
    const tally = await verifyPageSequenceProof({ projection: await get('page-tally'), authentication: [authentication] }, await requirementOf('page-tally'), { wasm: verifier })
    expect(tally.output).toEqual(JSON.parse(await readFile(new URL('page-tally.expected.json', dir), 'utf8')))
    const sum = await verifyPageSequenceProof({ projection: await get('page-sum'), authentication: [authentication] }, await requirementOf('page-sum'), { wasm: verifier })
    expect(sum.output).toBe(expected.sum)
    const threshold = await verifyPageSequenceProof({ projection: await get('page-authorization'), authentication: [authentication] }, await requirementOf('page-authorization'), { wasm: verifier })
    expect(threshold.output).toBe(expected.authorization)
    const snapshot = await verifyPageSequenceProof({ projection: await get('page-snapshot'), authentication: [authentication] }, await requirementOf('page-snapshot'), { wasm: verifier })
    const salt = Uint8Array.from(expected.snapshotSalt)
    expect(snapshot.output).toEqual({ commitment: pageSnapshotCommitment({ source: snapshot.source, coverage: snapshot.coverage, state: expected.state, salt }) })
    // A forged opening differs
    expect(pageSnapshotCommitment({ source: snapshot.source, coverage: snapshot.coverage, state: {}, salt })).not.toEqual((snapshot.output as { commitment: string }).commitment)
    expect(() => pageSnapshotCommitment({ source: snapshot.source, coverage: snapshot.coverage, state: {}, salt: salt.subarray(1) })).toThrow('PAGE_SEQUENCE_SNAPSHOT_INPUT_INVALID')
  })

  it('charges the same fuel cold, warm and as the precompiled metered verifier', async () => {
    const verifier = await wasm()
    const bundle = { projection: await get('page-tally'), authentication: [await get('page-authenticate')] }
    const requirement = await requirementOf('page-tally')
    const cold = new FuelMeter(2_000_000), warm = new FuelMeter(2_000_000), metered = new FuelMeter(2_000_000)
    const first = await verifyPageSequenceProof(bundle, requirement, { wasm: verifier, fuel: cold })
    const again = await verifyPageSequenceProof(bundle, requirement, { wasm: verifier, fuel: warm })
    const module = await WebAssembly.compile(await readFile(new URL('../../materializer/assets/sequence-verifier-metered.wasm', import.meta.url)))
    const precompiled = await verifyPageSequenceProof(bundle, requirement, { precompiledModules: { [SEQUENCE_METERED_VERIFIER_SHA256]: module }, fuel: metered })
    expect(again).toEqual(first)
    expect(precompiled).toEqual(first)
    expect(cold.used).toBeGreaterThan(0)
    expect(cold.used).toBeLessThan(2_000_000)
    expect(warm.used).toBe(cold.used)
    expect(metered.used).toBe(cold.used)
    await expect(verifyPageSequenceProof(bundle, requirement, { wasm: verifier, fuel: new FuelMeter(1) })).rejects.toThrow()
  })

  it('refuses a conditional receipt, an unrelated or misplaced authentication, another statement, altered bytes and another verifier', async () => {
    const verifier = await wasm()
    const [projection, authentication, other] = await Promise.all([get('page-tally'), get('page-authenticate'), get('page-authenticate-other')])
    const unresolved = { receipt: await readFile(new URL('page-authenticate-unresolved.receipt', dir)), journal: authentication.journal }
    const requirement = await requirementOf('page-tally')
    const verify = (bundle: { projection: SequenceProof; authentication: SequenceProof[] }, req = requirement) => verifyPageSequenceProof(bundle, req, { wasm: verifier })
    // The real STARK with its Keccak work unresolved: same journal, refused by the receipt verifier
    await expect(verify({ projection, authentication: [unresolved] })).rejects.toThrow()
    // A genuine authentication of another batch: valid, but not the batch this projection names
    await expect(verify({ projection, authentication: [other] })).rejects.toThrow('PAGE_SEQUENCE_AUTHENTICATION_MISMATCH')
    await expect(verify({ projection, authentication: [projection] })).rejects.toThrow('PAGE_SEQUENCE_AUTHENTICATION_INVALID')
    await expect(verify({ projection, authentication: [] })).rejects.toThrow('PAGE_SEQUENCE_BATCH_LIMIT')
    await expect(verify({ projection, authentication: [authentication, authentication] })).rejects.toThrow('PAGE_SEQUENCE_AUTHENTICATION_MISSING')
    await expect(verify({ projection, authentication: [authentication] }, { ...requirement, source: 'ff'.repeat(32) })).rejects.toThrow('PAGE_SEQUENCE_STATEMENT_MISMATCH')
    await expect(verify({ projection, authentication: [authentication] }, { ...requirement, label: 'public' })).rejects.toThrow('PAGE_SEQUENCE_STATEMENT_MISMATCH')
    await expect(verify({ projection, authentication: [authentication] }, { ...requirement, program: { ...requirement.program, output: { kind: 'any' } } })).rejects.toThrow('PAGE_SEQUENCE_STATEMENT_MISMATCH')
    await expect(verify({ projection: { ...projection, journal: Uint8Array.from([...projection.journal, 32]) }, authentication: [authentication] })).rejects.toThrow()
    const flipped = Uint8Array.from(projection.receipt)
    flipped[flipped.length - 1] = flipped[flipped.length - 1]! ^ 1
    await expect(verify({ projection: { ...projection, receipt: flipped }, authentication: [authentication] })).rejects.toThrow()
    await expect(verify({ projection: { ...projection, receipt: projection.receipt.subarray(0, 40) }, authentication: [authentication] })).rejects.toThrow()
    const corrupt = Uint8Array.from(verifier)
    corrupt[corrupt.length - 1] = corrupt[corrupt.length - 1]! ^ 1
    await expect(verifyPageSequenceProof({ projection, authentication: [authentication] }, requirement, { wasm: corrupt })).rejects.toThrow()
  })

  it('takes only the signed-updates and records profiles', () => {
    const rest = { filter: { op: 'literal', value: true }, output: { kind: 'any' } }
    expect(normalizePageSequenceProgram({ profile: { kind: 'signed-updates' }, ...rest })).toEqual({ profile: { kind: 'signed-updates' }, ...rest })
    expect(normalizePageSequenceProgram({ profile: { kind: 'records', topic: 'scores' }, ...rest })).toEqual({ profile: { kind: 'records', topic: 'scores' }, ...rest })
    // The v2 and withdrawn profiles, a records profile without its topic, and extra profile fields
    for (const profile of [{ kind: 'attribute' }, { kind: 'authorization' }, { kind: 'authority', query: {} }, { kind: 'operations' }, { kind: 'records' }, { kind: 'signed-updates', topic: 'x' }, {}]) {
      expect(() => normalizePageSequenceProgram({ profile, ...rest }), JSON.stringify(profile)).toThrow('PAGE_SEQUENCE_PROGRAM_INVALID')
    }
  })
})
