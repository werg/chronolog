import { mkdir, writeFile } from 'node:fs/promises'
import { bytesToHex } from '@chronolog/canonical'
import { encodeLogGenesis, generateSigningKeyPair, genesisLogId, operationIdDigest, signOperationCore, type OperationCore, type SignedOperation } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSequenceRecordsGenesis } from '../packages/materializer/src/std/sequence-records.js'
import { createReplayCheckpoint } from '../packages/materializer/src/replay-derivation.js'

const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
const dir = new URL('../proofs/sequence/fixtures/', import.meta.url)
await mkdir(dir, { recursive: true })
const template = await createSequenceRecordsGenesis({ cas, writers: ['00'.repeat(1952)], salt: new Uint8Array(16) })
await writeFile(new URL('template-genesis.cbor', dir), encodeLogGenesis(template))
// Refreshing signed fixtures deliberately changes source identity; never run from ordinary builds.
if (!process.argv.includes('--template-only')) {
  const signer = await generateSigningKeyPair()
  const genesis = await createSequenceRecordsGenesis({ cas, writers: [bytesToHex(signer.publicKeyBytes)], salt: new Uint8Array(16).fill(42) })
  const core: OperationCore = { version: 1, logId: genesisLogId(genesis), author: signer.publicKeyBytes,
    operationId: 'private-record', authorTimestampMs: 1n, nonce: new Uint8Array(16).fill(1), visibility: 'public',
    updates: [{ topic: 'records', input: { action: 'put', key: 'membership', value: { enabled: true, amount: 37, label: 'private alpha' } } }] }
  const signed = await signOperationCore(core, signer.privateKey)
  const id = bytesToHex(operationIdDigest(core))
  const checkpoint = await createReplayCheckpoint({ genesis, cas, inputs: [{ core, opId: operationIdDigest(core) }],
    signedOperation: async (requested): Promise<SignedOperation | null> => requested === id ? signed : null })
  const batch = { salt: Array.from({ length: 32 }, () => 73), operations: [{ core: [...signed.coreBytes], signature: [...signed.signature] }] }
  const witness = { mode: 'authenticate', genesis: [...encodeLogGenesis(genesis)], batches: [batch], program: '', snapshot_salt: [] as number[] }
  await writeFile(new URL('authenticate.json', dir), `${JSON.stringify(witness)}\n`)
  batch.operations[0]!.signature = []
  const program = { profile: { kind: 'records' }, filter: { op: 'literal', value: true }, output: { kind: 'sum', value: { op: 'field', path: ['value', 'amount'] } } }
  await writeFile(new URL('attribute.json', dir), `${JSON.stringify({ ...witness, mode: 'project', program: JSON.stringify(program) })}\n`)
  await writeFile(new URL('authorization.json', dir), `${JSON.stringify({ ...witness, mode: 'project', program: JSON.stringify({ ...program, result: { op: 'le', left: { op: 'literal', value: 30 }, right: { op: 'field', path: ['value'] } } }) })}\n`)
  await writeFile(new URL('snapshot.json', dir), `${JSON.stringify({ ...witness, mode: 'project', program: JSON.stringify({ ...program, output: { kind: 'snapshot' } }), snapshot_salt: Array.from({ length: 32 }, () => 91) })}\n`)
  await writeFile(new URL('expected-state.json', dir), `${JSON.stringify(checkpoint.cache.topics.records)}\n`)
  console.log(`Created current-format signed sequence fixture ${id}; independent full replay matched records.`)
}
