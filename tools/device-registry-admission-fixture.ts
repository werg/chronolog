import assert from 'node:assert/strict'
import { mkdir, writeFile } from 'node:fs/promises'
import { bytesToHex } from '@chronolog/canonical'
import { generateXWingKeyPair } from '@chronolog/crypto'
import { encodeLogGenesis, encodeSignedOperation, generateSigningKeyPair, genesisLogId, operationIdDigest, signOperationCore, verifySignedOperation, type OperationCore, type SignedOperation } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createDeviceRegistryGenesis } from '../packages/materializer/src/std/device-registry.js'
import { createReplayCheckpoint } from '../packages/materializer/src/replay-derivation.js'
import { createObservationCertificate, putObservationCertificate } from '../packages/materializer/src/observations.js'
import { VerifiedObservationContext } from '../packages/materializer/src/observation-context.js'
import { observationVerificationBudget } from '../packages/materializer/src/observation-limits.js'
import { TopicKernel } from '../packages/materializer/src/kernel.js'
import { createLogGenesis } from '../packages/peer-session/src/genesis.js'

const directory = new URL('../proofs/device-registry/fixtures/admission/', import.meta.url)
const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
// Fresh synthetic signing keys are discarded after generating signed fixtures.
// The fixed X-Wing test key is public test material, never a deployment identity.
const administrator = await generateSigningKeyPair(), device = await generateSigningKeyPair()
const sourceGenesis = await createDeviceRegistryGenesis({ cas, administrator: bytesToHex(administrator.publicKeyBytes), salt: new Uint8Array(16).fill(52) })
const source = bytesToHex(genesisLogId(sourceGenesis))
const created = await createLogGenesis({ privateLog: false,
  creator: { publicKey: bytesToHex(administrator.publicKeyBytes), reader: true, writer: true, administrator: true },
  imports: { app: `export default {reduce(state,tx,ctx){return ctx.can('writer')?{ok:true,state:tx.payload}:{ok:false,code:'writer_required'}}}` },
  topics: { app: { module: 'app', initialState: null } },
})
const target = bytesToHex(genesisLogId(created.genesis))
const publicKey = bytesToHex(device.publicKeyBytes), wrapKey = bytesToHex(generateXWingKeyPair(new Uint8Array(32).fill(53)).publicKey)
const projection = { kind: 'device-authorized' as const, target, publicKey, wrapKey }
const grantCore: OperationCore = { version: 1, logId: genesisLogId(sourceGenesis), author: administrator.publicKeyBytes,
  operationId: 'allow-device', authorTimestampMs: 1n, nonce: new Uint8Array(16), visibility: 'public',
  updates: [{ topic: 'devices', input: { action: 'add', target, publicKey, wrapKey } }] }
const grant = await signOperationCore(grantCore, administrator.privateKey)
const removal = await signOperationCore({ ...grantCore, operationId: 'remove-device', authorTimestampMs: 2n,
  nonce: new Uint8Array(16).fill(2), updates: [{ topic: 'devices', input: { action: 'remove', target, publicKey } }] }, administrator.privateKey)
const member = { publicKey, wrapKey, reader: true, writer: true,
  observation: { source, projection, expected: true, exportName: 'device-registry' } }
const targetOperations: SignedOperation[] = []
for (const [time, author, updates] of [
  [10, administrator, [{ topic: '$admission', input: { action: 'setMember', member } }]],
  [11, device, [{ topic: 'app', input: 'proof-admitted write' }]],
] as const) {
  targetOperations.push(await signOperationCore({ version: 1, logId: genesisLogId(created.genesis), author: author.publicKeyBytes,
    operationId: `target-${time}`, authorTimestampMs: BigInt(time), nonce: new Uint8Array(16).fill(time), visibility: 'public', updates }, author.privateKey))
}

// Validate the exact source and embedded target code before committing expensive
// proving inputs. A stale target reducer once required 32-byte device keys and
// rejected this PQ admission fixture even though the source proof was valid.
await cas.putManyVerified(created.casNodes)
const sourceOperations = [grant, removal]
const sourceInputs = await Promise.all(sourceOperations.map(verifySignedOperation))
const signedById = new Map(sourceInputs.map((op, index) => [bytesToHex(op.opId), sourceOperations[index]!]))
const targetInputs = await Promise.all(targetOperations.map(verifySignedOperation))
const evidenceRefs: string[] = []
for (const count of [1, 2]) {
  const replay = await createReplayCheckpoint({ genesis: sourceGenesis, cas, inputs: sourceInputs.slice(0, count),
    signedOperation: async id => signedById.get(id) ?? null })
  const certificate = await createObservationCertificate(replay.derivation, projection, { cas })
  assert.equal(certificate.result.present, true)
  assert.equal(certificate.result.value, count === 1)
  assert.deepEqual(certificate.coverage, sourceInputs.slice(0, count).map(op => bytesToHex(op.opId)).sort())
  evidenceRefs.push(await putObservationCertificate(cas, certificate))
  const observationContext = await VerifiedObservationContext.verify(evidenceRefs, { cas,
    fuelBudget: observationVerificationBudget(sourceGenesis.limits.maxFuel), maxMemoryBytes: 64 * 1024 * 1024 })
  const kernel = new TopicKernel({ genesis: created.genesisBytes, cas, observationContext })
  try {
    const materialized = await kernel.materialize(targetInputs)
    if (count === 1) {
      assert.equal(materialized.outcomes.every(outcome => outcome.outcome === 'accepted'), true,
        JSON.stringify(materialized.outcomes.map(outcome => ({ outcome: outcome.outcome, code: outcome.rejectionCode, detail: outcome.rejectionDetail }))))
      assert.equal(kernel.topic('app'), 'proof-admitted write')
    } else {
      assert.equal(materialized.outcomes.some(outcome => outcome.rejectionCode === 'writer_required'), true)
      assert.equal(kernel.topic('app'), null)
    }
  } finally { kernel.dispose() }
}

await mkdir(directory, { recursive: true })
await writeFile(new URL('witness.json', directory), JSON.stringify({ genesis: [...encodeLogGenesis(sourceGenesis)],
  operations: [{ core: [...grant.coreBytes], signature: [...grant.signature] }], target, publicKey, wrapKey }) + '\n')
await writeFile(new URL('expected.json', directory), JSON.stringify({ format: 'chronolog-device-registry-projection/v2',
  source, target, publicKey, wrapKey, coverage: [bytesToHex(operationIdDigest(grantCore))], valid: true }) + '\n')
await writeFile(new URL('target.json', directory), JSON.stringify({ revocation: [...encodeSignedOperation(removal)],
  genesis: [...created.genesisBytes], casNodes: created.casNodes.map(node => ({ ...node, bytes: [...node.bytes] })),
  ops: targetOperations.map(op => [...encodeSignedOperation(op)]) }) + '\n')
console.log(`Created PQ admission fixture ${target}; independently replayed grant and revocation before writing.`)
