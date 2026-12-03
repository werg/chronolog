import { expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { decodeSignedOperation, genesisLogId, hexToBytes, signOperationCore, verifySignedOperation, type JsonValue, type OperationCore, type SignedOperation } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import { createApplicationSession, createLogGenesis, openApplicationDevice } from '@chronolog/peer-session'
import { replayBlindHostControl } from '../../peer-session/src/blind-host.js'
import { createDeviceRegistryGenesis } from '../../materializer/src/std/device-registry.js'
import { createObservationCertificate, putObservationCertificate } from '../../materializer/src/observations.js'
import { createReplayCheckpoint } from '../../materializer/src/replay-derivation.js'
import { unsupportedDeviceProofFixture } from './unsupported-device-proof-fixture.js'

it('admits through PQ strict replay, retracts after revocation, and never accepts an unqualified proof', async () => {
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
    const unsupported = await unsupportedDeviceProofFixture(cas)
    // Claimed proof output for the exact current device cannot establish authority before qualification.
    const unsupportedPacket = { certificate: { ...unsupported.certificate, projection }, casNodes: unsupported.casNodes }
    await expect(target.observations.receive(unsupportedPacket)).rejects.toMatchObject({ code: 'DEVICE_PROOF_PROFILE_UNSUPPORTED' })
    expect((await target.query('$admission', { kind: 'can', capability: 'writer', actor: publicKey })).value).toBe(false)
    expect((await target.exportFacts()).evidence.filter(e => e.kind === 'observation')).toHaveLength(0)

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
    await expect(target.observations.receive(unsupportedPacket)).rejects.toMatchObject({ code: 'DEVICE_PROOF_PROFILE_UNSUPPORTED' })
    expect(target.topic('app')).toBe(null)
    expect((await target.query('$admission', { kind: 'can', capability: 'writer', actor: publicKey })).value).toBe(false)
  } finally { await member.close(); await target.close(); await newcomer.close(); await administrator.close() }
}, 30000)
