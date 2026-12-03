import { readFile } from 'node:fs/promises'
import { expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { decodeLogGenesis, decodeSignedOperation, genesisLogId, hexToBytes, signOperationCore, verifySignedOperation, type JsonValue, type OperationCore, type SignedOperation } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { createApplicationSession, createLogGenesis, openApplicationDevice } from '@chronolog/peer-session'
import { replayBlindHostControl } from '../../peer-session/src/blind-host.js'
import { createDeviceRegistryGenesis } from '../../materializer/src/std/device-registry.js'
import { createObservationCertificate, putObservationCertificate, type ProofObservationCertificate } from '../../materializer/src/observations.js'
import { createReplayCheckpoint } from '../../materializer/src/replay-derivation.js'
import { putDeviceRegistryProjectionProof } from '../../materializer/src/device-registry-proof-cas.js'
import { DEVICE_REGISTRY_VERIFIER_CAS_REF } from '../../materializer/src/device-registry-proof-artifact.js'
import type { DeviceRegistryProjection } from '../../materializer/src/device-registry-proof.js'

it('admits through PQ strict replay and retracts dependent writes after revocation', async () => {
  const administrator = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const newcomer = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const created = await createLogGenesis({ privateLog: false,
    creator: { publicKey: administrator.identity.publicKey, wrapKey: administrator.wrapKey.publicKey, reader: true, writer: true, administrator: true },
    imports: { app: `export default {reduce(state,tx,ctx){return ctx.can('writer')?{ok:true,state:tx.payload}:{ok:false,code:'writer_required'}}}` },
    topics: { app: { module: 'app', initialState: null } },
  })
  const target = await createApplicationSession({ device: administrator, genesis: created.genesisBytes, casNodes: created.casNodes })
  const member = await createApplicationSession({ device: newcomer, genesis: created.genesisBytes, casNodes: created.casNodes })
  try {
    const sourceGenesis = await createDeviceRegistryGenesis({ cas, administrator: administrator.identity.publicKey, salt: new Uint8Array(16).fill(52) })
    const source = bytesToHex(genesisLogId(sourceGenesis))
    const publicKey = newcomer.identity.publicKey, wrapKey = newcomer.wrapKey.publicKey
    const projection = { kind: 'device-authorized' as const, target: target.logId, publicKey, wrapKey }
    const signed = new Map<string, SignedOperation>()
    const inputs: Array<Awaited<ReturnType<typeof verifySignedOperation>>> = []
    async function update(action: 'add' | 'remove', time: number) {
      const input: JsonValue = { action, target: target.logId, publicKey, ...(action === 'add' ? { wrapKey } : {}) }
      const core: OperationCore = { version: 1, logId: genesisLogId(sourceGenesis), author: hexToBytes(administrator.identity.publicKey),
        operationId: 'device-' + action, authorTimestampMs: BigInt(time), nonce: new Uint8Array(16).fill(time), visibility: 'public', updates: [{ topic: 'devices', input }] }
      const op = await signOperationCore(core, administrator.identity.privateKey)
      const verified = await verifySignedOperation(op)
      signed.set(bytesToHex(verified.opId), op)
      return verified
    }
    inputs.push(await update('add', 1))
    async function send() {
      const replay = await createReplayCheckpoint({ genesis: sourceGenesis, cas, inputs, signedOperation: async id => signed.get(id) ?? null })
      const certificate = await createObservationCertificate(replay.derivation, projection, { cas })
      const id = await putObservationCertificate(cas, certificate)
      const packet = { certificate, casNodes: await cas.collectSubgraph([parseCasRef(id)], { allowedPartition: 'public' }) }
      expect((await target.observations.receive(packet)).assurance).toBe('replayed-from-genesis')
      return packet
    }
    const allowed = await send()
    const admission = await target.admitMember({ publicKey, wrapKey, reader: true, writer: true,
      observation: { source, projection, expected: true, exportName: 'device-registry' } })
    expect((await admission.materialized()).outcome).toBe('accepted')
    expect((await target.query('$admission', { kind: 'can', capability: 'writer', actor: publicKey })).value).toBe(true)
    await member.mergeFacts(await target.exportFacts())
    const write = await member.submit({ visibility: 'public', awaitMaterialized: true, updates: [{ topic: 'app', input: 'replay-admitted write' }] })
    expect((await write.materialized()).outcome).toBe('accepted')
    await target.mergeFacts(await member.exportFacts())
    expect(target.topic('app')).toBe('replay-admitted write')
    const facts = await target.exportFacts()
    const blind = await replayBlindHostControl({ genesis: target.genesis,
      publicOps: await Promise.all(facts.publicOps.map(raw => verifySignedOperation(decodeSignedOperation(raw)))), publicCasNodes: facts.casNodes, evidence: facts.evidence })
    expect(blind.pendingDependencies).toEqual([])
    expect(blind.topics.$admission).toEqual(target.topic('$admission'))
    inputs.push(await update('remove', 2))
    await send()
    expect((await target.query('$admission', { kind: 'can', capability: 'writer', actor: publicKey })).value).toBe(false)
    expect(target.topic('app')).toBe(null)
    await target.observations.receive(allowed)
    expect(target.topic('app')).toBe(null)
    expect((await target.query('$admission', { kind: 'can', capability: 'writer', actor: publicKey })).value).toBe(false)
  } finally { await member.close(); await target.close(); await newcomer.close(); await administrator.close() }
}, 30000)

it('admits using a real ML-DSA private-witness proof and retracts the write after a signed source revocation', async () => {
  const base = new URL('../../../proofs/device-registry/fixtures/admission/', import.meta.url)
  const load = async (name: string) => new Uint8Array(await readFile(new URL(name, base)))
  const target = JSON.parse(new TextDecoder().decode(await load('target.json'))) as {
    genesis: number[]; casNodes: { hash: string; bytes: number[]; partition: 'public' }[]; ops: number[][]; revocation: number[]
  }
  const witness = JSON.parse(new TextDecoder().decode(await load('witness.json'))) as {
    genesis: number[]; operations: { core: number[]; signature: number[] }[]
  }
  const receipt = await load('receipt.bin'), journal = await load('journal.json')
  const statement = JSON.parse(new TextDecoder().decode(journal)) as DeviceRegistryProjection
  expect(statement).toEqual(JSON.parse(new TextDecoder().decode(await load('expected.json'))))
  expect(statement.valid).toBe(true)
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  await cas.put(new Uint8Array(await readFile(new URL('../../materializer/assets/device-registry-verifier.wasm', import.meta.url))), [], 'public')
  const proof = await putDeviceRegistryProjectionProof(cas, { receipt, journal })
  const projection = { kind: 'device-authorized' as const, target: statement.target, publicKey: statement.publicKey, wrapKey: statement.wrapKey }
  const certificate: ProofObservationCertificate = {
    format: 'chronolog-observation/v1', source: statement.source, projection, coverage: statement.coverage,
    result: { present: true, value: true }, proof: { profile: 'risc0-device-registry/v2', ...proof, verifierRef: DEVICE_REGISTRY_VERIFIER_CAS_REF },
  }
  const ref = await putObservationCertificate(cas, certificate)
  const casNodes = await cas.collectSubgraph([parseCasRef(ref)], { allowedPartition: 'public' })
  const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
  const session = await createApplicationSession({ device, genesis: Uint8Array.from(target.genesis),
    casNodes: target.casNodes.map(node => ({ ...node, bytes: Uint8Array.from(node.bytes) })) })
  try {
    expect(session.logId).toBe(statement.target)
    expect((await session.observations.receive({ certificate, casNodes })).assurance).toBe('proved-from-genesis')
    const inputs = await Promise.all(target.ops.map(raw => verifySignedOperation(decodeSignedOperation(Uint8Array.from(raw)))))
    await session.mergeFacts({ publicOps: target.ops.map(raw => Uint8Array.from(raw)), encryptedEnvelopes: [], casNodes: [], retentions: [], evidence: [] })
    expect((await session.query('$admission', { kind: 'can', capability: 'writer', actor: statement.publicKey })).value).toBe(true)
    expect(session.topic('app')).toBe('proof-admitted write')
    const facts = await session.exportFacts()
    const blind = await replayBlindHostControl({ genesis: session.genesis, publicOps: inputs, publicCasNodes: facts.casNodes, evidence: facts.evidence })
    expect(blind.pendingDependencies).toEqual([])
    expect(blind.topics.$admission).toEqual(session.topic('$admission'))

    // Independent full replay authenticates the same statement when the source
    // history is deliberately disclosed, then extends it with a real revocation.
    const genesis = decodeLogGenesis(Uint8Array.from(witness.genesis))
    await createDeviceRegistryGenesis({ cas, administrator: (genesis.initialTopics.$admission as { administrator: string }).administrator, salt: genesis.salt })
    const signed = new Map<string, SignedOperation>()
    const history = await Promise.all(witness.operations.map(async operation => {
      const op = { coreBytes: Uint8Array.from(operation.core), signature: Uint8Array.from(operation.signature) }
      const input = await verifySignedOperation(op)
      signed.set(bytesToHex(input.opId), op)
      return input
    }))
    const replay = await createReplayCheckpoint({ genesis, cas, inputs: history, signedOperation: async id => signed.get(id) ?? null })
    const replayCertificate = await createObservationCertificate(replay.derivation, projection, { cas })
    expect(replayCertificate.result).toEqual(certificate.result)
    expect(replayCertificate.coverage).toEqual(certificate.coverage)
    const send = async (item: typeof replayCertificate) => {
      const id = await putObservationCertificate(cas, item)
      return session.observations.receive({ certificate: item, casNodes: await cas.collectSubgraph([parseCasRef(id)], { allowedPartition: 'public' }) })
    }
    expect((await send(replayCertificate)).assurance).toBe('replayed-from-genesis')
    expect((await session.query('$admission', { kind: 'can', capability: 'writer', actor: statement.publicKey })).value).toBe(true)
    const remove = decodeSignedOperation(Uint8Array.from(target.revocation))
    const verified = await verifySignedOperation(remove)
    signed.set(bytesToHex(verified.opId), remove)
    const revoked = await createReplayCheckpoint({ genesis, cas, inputs: [...history, verified], signedOperation: async id => signed.get(id) ?? null })
    await send(await createObservationCertificate(revoked.derivation, projection, { cas }))
    expect((await session.query('$admission', { kind: 'can', capability: 'writer', actor: statement.publicKey })).value).toBe(false)
    expect(session.topic('app')).toBe(null)
    // An older genuine receipt must not erase already authenticated revocation.
    await session.observations.receive({ certificate, casNodes })
    expect((await session.query('$admission', { kind: 'can', capability: 'writer', actor: statement.publicKey })).value).toBe(false)
    expect(session.topic('app')).toBe(null)
  } finally { await session.close(); await device.close() }
}, 30000)
