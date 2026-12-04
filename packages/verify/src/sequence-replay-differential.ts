import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import assert from 'node:assert/strict'
import fc from 'fast-check'
import { bytesToHex } from '@chronolog/canonical'
import { encodeLogGenesis, generateSigningKeyPair, genesisLogId, operationIdDigest, signOperationCore, type OperationCore, type SignedOperation } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSequenceRecordsGenesis } from '../../materializer/src/std/sequence-records.js'
import { createReplayCheckpoint } from '../../materializer/src/replay-derivation.js'
import { sequenceSnapshotCommitment } from '../../materializer/src/sequence-proof.js'

const native = fileURLToPath(new URL('../../../proofs/sequence/target/debug/replay', import.meta.url))
const authors = await Promise.all([generateSigningKeyPair(), generateSigningKeyPair()])
const action = { time: 0, author: 0, remove: false, key: 'a', amount: 0, handle: 0, invalid: false, wide: false }
let cases = 0
const check = async (actions: (typeof action)[]) => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const genesis = await createSequenceRecordsGenesis({ cas, writers: authors.map(a => bytesToHex(a.publicKeyBytes)), salt: new Uint8Array(16).fill(83) })
  const signed = new Map<string, SignedOperation>()
  const inputs = await Promise.all(actions.map(async (a, i) => {
    const author = authors[a.author]!
    const core: OperationCore = { version: 1, logId: genesisLogId(genesis), author: author.publicKeyBytes,
      operationId: `handle-${a.handle}`, authorTimestampMs: BigInt(a.time), nonce: new Uint8Array(16).fill(i), visibility: 'public',
      updates: [{ topic: 'records', input: { action: a.remove ? 'remove' : 'put', key: a.key,
        ...(!a.remove ? { value: a.wide
          ? { amount: a.amount, ...Object.fromEntries(Array.from({ length: 15 }, (_, j) => [`field_${j}`.padEnd(64, '_'), 'x'.repeat(128)])) }
          : { amount: a.amount, enabled: true, label: a.invalid ? 'x'.repeat(129) : 'secret' } } : {}) } }] }
    const opId = operationIdDigest(core)
    signed.set(bytesToHex(opId), await signOperationCore(core, author.privateKey))
    return { core, opId }
  }))
  const checkpoint = await createReplayCheckpoint({ genesis, cas, inputs, signedOperation: async id => signed.get(id) ?? null })
  const state = checkpoint.cache.topics.records as Record<string, Record<string, number | boolean | string>>
  const source = bytesToHex(genesisLogId(genesis)), coverage = [...signed.keys()].sort(), salt = new Uint8Array(32).fill(91)
  const program = { profile: { kind: 'records' }, filter: { op: 'literal', value: true }, output: { kind: 'snapshot' } }
  const operations = [...signed.values()].reverse().map(s => ({ core: [...s.coreBytes], signature: [] }))
  const batches = operations.length > 1 ? [operations.slice(0, 1), operations.slice(1)] : [operations]
  const witness = { mode: 'project', genesis: [...encodeLogGenesis(genesis)], batches: batches.map((operations, i) => ({ salt: [...new Uint8Array(32).fill(i + 1)], operations })), program: JSON.stringify(program), snapshot_salt: [...salt] }
  const result = JSON.parse(execFileSync(native, { input: JSON.stringify(witness), encoding: 'utf8' })) as { source: string; coverage: string[]; output: { commitment: string } }
  assert.equal(result.source, source)
  assert.deepEqual(result.coverage, coverage)
  assert.equal(result.output.commitment, sequenceSnapshotCommitment({ source, coverage, state, salt }))
  const sumWitness = { ...witness, snapshot_salt: [], program: JSON.stringify({ ...program, output: { kind: 'sum', value: { op: 'field', path: ['value', 'amount'] } } }) }
  const sum = JSON.parse(execFileSync(native, { input: JSON.stringify(sumWitness), encoding: 'utf8' })) as { output: number }
  assert.equal(sum.output, Object.values(state).reduce((sum, row) => sum + Number(row.amount), 0))
  cases++
}
await check([])
await check([{ ...action, key: '__proto__', amount: 19 }, { ...action, key: 'constructor', handle: 1, time: 1, amount: 5 }])
await check([{ ...action, invalid: true }, { ...action, time: 1, amount: 9 }]) // rejected handle still consumed
await check([{ ...action, amount: 19 }, { ...action, remove: true, time: 1, handle: 1 }])
// Wide state close to the simultaneous journal/state bounds catches source VM
// fuel/memory rejection that a small native replay fixture would miss.
await check(Array.from({ length: 220 }, (_, i) => ({ ...action, time: i, handle: i, key: `record_${i}`.padEnd(64, '_'), amount: i, wide: true })))
await fc.assert(fc.asyncProperty(fc.array(fc.record({
  time: fc.integer({ min: 0, max: 5 }), author: fc.integer({ min: 0, max: 1 }), remove: fc.boolean(),
  key: fc.constantFrom('a', 'b', '__proto__', 'constructor'), amount: fc.integer({ min: -100, max: 100 }),
  handle: fc.integer({ min: 0, max: 5 }), invalid: fc.boolean(), wide: fc.boolean(),
}), { maxLength: 20 }), check), { numRuns: 40, seed: 420091 })
console.log(`${cases} independent Rust / QuickJS differential cases passed: snapshots, aggregates, batch boundaries, late/equal timestamps, multiple authors, rejected handles, removals and prototype-like keys.`)
