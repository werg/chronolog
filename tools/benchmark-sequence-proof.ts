/** Execution scaling only. This does not substitute for complete proving timings. */
import { execFileSync } from 'node:child_process'
import { mkdir, writeFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { bytesToHex } from '@chronolog/canonical'
import { encodeLogGenesis, generateSigningKeyPair, genesisLogId, signOperationCore, type OperationCore } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSequenceRecordsGenesis } from '../packages/materializer/src/std/sequence-records.js'

const root = fileURLToPath(new URL('../', import.meta.url))
const out = `${root}artifacts/sequence-proof-scaling`
await mkdir(out, { recursive: true })
const signer = await generateSigningKeyPair()
const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
const genesis = await createSequenceRecordsGenesis({ cas, writers: [bytesToHex(signer.publicKeyBytes)], salt: crypto.getRandomValues(new Uint8Array(16)) })
const program = JSON.stringify({ profile: { kind: 'records' }, filter: { op: 'literal', value: true },
  output: { kind: 'sum', value: { op: 'field', path: ['value', 'amount'] } },
  result: { op: 'le', left: { op: 'literal', value: 30 }, right: { op: 'field', path: ['value'] } } })
const measurements: { operations: number; stage: string; segments: number; cycles: number; keccakBatches: number }[] = []
for (const count of [1, 8, 32]) {
  const operations = []
  for (let i = 0; i < count; i++) {
    const core: OperationCore = { version: 1, logId: genesisLogId(genesis), author: signer.publicKeyBytes,
      operationId: `record-${i}`, authorTimestampMs: BigInt(i + 1), nonce: crypto.getRandomValues(new Uint8Array(16)), visibility: 'public',
      updates: [{ topic: 'records', input: { action: 'put', key: `key-${i}`, value: { amount: i + 1, enabled: true } } }] }
    const signed = await signOperationCore(core, signer.privateKey)
    operations.push({ core: [...signed.coreBytes], signature: [...signed.signature] })
  }
  const salt = [...crypto.getRandomValues(new Uint8Array(32))]
  for (const stage of ['authenticate', 'external', 'project']) {
    if (stage === 'authenticate' && count > 8) continue
    const witness = { mode: stage, genesis: [...encodeLogGenesis(genesis)], batches: [{ salt,
      operations: operations.map(op => ({ ...op, signature: stage === 'authenticate' ? op.signature : [] })) }],
      program: stage === 'project' ? program : '', snapshot_salt: [] }
    const path = `${out}/${count}-${stage}.json`
    await writeFile(path, JSON.stringify(witness), { mode: 0o600 })
    const text = execFileSync(`${root}proofs/sequence/artifacts/${stage}-prover`, ['execute', path], { encoding: 'utf8' })
    const m = /Guest execution: (\d+) segments, (\d+) user cycles, (\d+) Keccak batches/u.exec(text)
    if (!m) throw new Error('Missing execution measurement')
    measurements.push({ operations: count, stage, segments: Number(m[1]), cycles: Number(m[2]), keccakBatches: Number(m[3]) })
  }
}
await writeFile(`${out}/report.json`, `${JSON.stringify({ kind: 'guest-execution-only', measurements }, null, 2)}\n`)
console.log(JSON.stringify(measurements, null, 2))
