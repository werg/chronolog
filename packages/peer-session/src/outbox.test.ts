import { afterEach, describe, expect, it, vi } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import type { ApplicationSession } from './session.js'
import { createApplicationSession } from './runtime.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationOwner } from './session-owner.js'
import { WorkerApplicationSession } from './worker-application.js'
import {authorityCommandId,decodeSignedOperation,decodeOperationCore,operationIdDigest,signOperationCore,encodeSignedOperation,bytesToHex,type AuthorityCommand} from '@chronolog/protocol'

const sessions: ApplicationSession[] = []
const attachments: (() => Promise<void>)[] = []
afterEach(async () => { for (const close of attachments.splice(0)) await close(); for (const session of sessions.splice(0)) await session.close() })
const limits = { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 200000 }
async function device() { return openApplicationDevice({ store: new MemoryBytesStore(), create: true }) }

describe('Outbox session delivery', () => {
  it('delivers selected ciphertexts, consumes canonical plaintext once, and retracts effects after independent revocation', async () => {
    const sourceStore = new MemoryBytesStore()
    const authorityDevice = await device(), sourceDevice = await openApplicationDevice({ store: sourceStore, create: true }), targetDevice = await device(), targetOwnerDevice = await device()
    const authorityGenesis = await createLogGenesis({ creator: { publicKey: authorityDevice.identity.publicKey }, privateLog: false, limits,
      authority:{format:'chronolog-authority/v1',controllers:[authorityDevice.identity.publicKey],threshold:1} })
    const sourceGenesis = await createLogGenesis({ creator: { publicKey: sourceDevice.identity.publicKey }, privateLog: false, limits,
      outbox: { format: 'chronolog-outbox/v1', authority: authorityGenesis.logId, channels: ['messages'] },
      topics: { inbox: { module: 'chronolog/outbox', config: { sources: { self: ['messages'] } }, initialState: {} } } })
    const targetGenesis = await createLogGenesis({ creator: { publicKey: targetOwnerDevice.identity.publicKey }, privateLog: false, limits,
      members: [{ publicKey: targetDevice.identity.publicKey, reader: true, writer: false }],
      topicAccess: { inbox: { requiredCapability: 'reader' } },
      topics: { inbox: { module: 'chronolog/outbox', config: { sources: { [sourceGenesis.logId]: ['messages'] } }, initialState: {} } } })
    const authority = await createApplicationSession({ device: authorityDevice, genesis: authorityGenesis.genesisBytes, casNodes: authorityGenesis.casNodes })
    let source = await createApplicationSession({ device: sourceDevice, genesis: sourceGenesis.genesisBytes, casNodes: sourceGenesis.casNodes })
    const target = await createApplicationSession({ device: targetDevice, genesis: targetGenesis.genesisBytes, casNodes: targetGenesis.casNodes })
    target.observations.stopMaintenance() // Explicit maintenance makes the convergence boundary reproducible.
    sessions.push(authority, source, target)
    attachments.push(async () => { await targetOwnerDevice.close() })
    expect((await target.query('$admission', { kind: 'can', capability: 'writer', actor: targetDevice.identity.publicKey })).value).toBe(false)
    const host = createApplicationOwner(target), channel = new MessageChannel()
    host.attach(channel.port1); channel.port1.start(); channel.port2.start()
    const client = new WorkerApplicationSession(channel.port2)
    await client.initialize({ applicationId: target.applicationId })
    attachments.push(async () => { await client.close(); await host.close() })
    const command:AuthorityCommand={action:'issue',epoch:'root',grant:{nonce:'12'.repeat(16),publicKey:source.identity.publicKey,wrapKey:sourceDevice.wrapKey.publicKey,
      capabilities:['member'],audiences:[source.logId],outbox:[{channel:'messages',sources:[source.logId],destinations:'any'}]}}
    const generation=authorityCommandId(authority.logId,command)
    await authority.authority.endorse({operationId:'grant',command})
    const grant={generation,packet:await authority.authority.export({kind:'grant',generation})}
    const sent = await source.outbox.send({ operationId: 'hello-1', authority: grant.packet, generation: grant.generation, target: target.logId, channel: 'messages',
      recipientPublicKey: targetDevice.wrapKey.publicKey, recipientEpoch: 0, messages: [{ kind: 'hello', text: 'Grüße 🌿' }, { kind: 'secret-sibling', text: 'never delivered' }] })
    expect(sent.count).toBe(2)
    expect((await source.outbox.retry('hello-1')).operation.id).toBe(sent.operation.id)
    await expect(source.outbox.send({ operationId: 'hello-1', authority: grant.packet, generation: grant.generation, target: target.logId, channel: 'messages', recipientPublicKey: targetDevice.wrapKey.publicKey, recipientEpoch: 0, messages: ['changed intent'] })).rejects.toThrow('OUTBOX_OPERATION_ID_CONFLICT')
    await source.close()
    source = await createApplicationSession({ device: await openApplicationDevice({ store: sourceStore }), genesis: sourceGenesis.genesisBytes })
    sessions.push(source)
    expect((await source.outbox.retry('hello-1')).operation.id).toBe(sent.operation.id)
    const packet = await source.outbox.prepare(sent.operation.id, 0)
    let chunk:typeof packet={...packet,casNodes:packet.casNodes.slice(0,1)}
    let verification:string|undefined,turns=0
    for(;;){
      const step=await client.observations.verifyStep(chunk,{verification});if(step.status==='requires-inputs')throw new Error(JSON.stringify(step));verification=step.verification
      if(step.status==='verified')break
      if(++turns>256)throw new Error('test hydration did not finish')
      chunk={...packet,casNodes:await source.outbox.readNodes(step.missing)}
    }
    expect(turns).toBeGreaterThan(0)
    const opening = await client.outbox.open(packet)
    await client.observations.cancelVerification(verification)
    await source.outbox.releasePrepared(packet.transfer!)
    expect(await source.outbox.preparedTransfers()).toEqual([])
    expect(opening.value).toEqual({ kind: 'hello', text: 'Grüße 🌿' })
    for (let i = 0; i < 2; i++) {
      const op = await client.submit({ awaitMaterialized: true, updates: [{ topic: 'inbox', input: { command: 'receive', arguments: { ...opening } } }] })
      expect(await op.materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    }
    const rows = (await target.query('inbox', { query: 'messages', arguments: {} })).value as Record<string, unknown>
    expect(Object.keys(rows)).toHaveLength(1)
    expect(Object.values(rows)[0]).toMatchObject({ value: opening.value, source: source.logId, channel: 'messages' })
    // A lower-hash equivalent nonce arrives after the recipient has committed the effect.
    // Full-cut reconciliation may change provenance, but never the logical projection or row ID.
    const original = (await source.exportFacts()).publicOps.map(decodeSignedOperation).find(signed => bytesToHex(operationIdDigest(signed.coreBytes)) === sent.operation.id)!
    const core = decodeOperationCore(original.coreBytes)
    let alias = original
    for (let nonce = 1; bytesToHex(operationIdDigest(alias.coreBytes)) >= sent.operation.id; nonce++) {
      if (nonce > 128) throw new Error('test could not construct lower nonce alias')
      alias = await signOperationCore({ ...core, nonce: new Uint8Array(16).fill(nonce) }, source.device.identity.privateKey)
    }
    await source.mergeFacts({ publicOps: [encodeSignedOperation(alias)], encryptedEnvelopes: [], casNodes: [], retentions: [], evidence: [] })
    const aliasPacket = await source.outbox.export(bytesToHex(operationIdDigest(alias.coreBytes)), 0)
    expect(aliasPacket.certificate.projection).toEqual(packet.certificate.projection)
    await target.observations.receive(aliasPacket)
    expect(await target.observations.reconcile()).toMatchObject({ pending: 0 })
    expect((await target.query('inbox', { query: 'messages', arguments: {} })).value).toEqual(rows)
    expect(await target.outbox.open(aliasPacket)).toEqual(opening)
    const repeated = await target.submit({ awaitMaterialized: true, updates: [{ topic: 'inbox', input: { command: 'receive', arguments: { ...opening } } }] })
    expect((await repeated.materialized()).outcome).toBe('accepted')
    expect((await target.query('inbox', { query: 'messages', arguments: {} })).value).toEqual(rows)
    // Same-owner consumption reads the accepted sender program at the same immutable cut.
    const selfSend = await source.outbox.send({ operationId: 'self-inbox', authority: grant.packet, generation: grant.generation,
      target: source.logId, channel: 'messages', recipientPublicKey: source.device.wrapKey.publicKey, recipientEpoch: 0,
      messages: ['same-owner certified message'] })
    const selfOpening = await source.outbox.open(await source.outbox.export(selfSend.operation.id, 0))
    const selfConsume = await source.submit({ awaitMaterialized: true, updates: [{ topic: 'inbox', input: { command: 'receive', arguments: { ...selfOpening } } }] })
    expect((await selfConsume.materialized()).outcome).toBe('accepted')
    await target.observations.receive(await source.observations.export({ kind: 'json-path', topic: 'inbox', path: [] }))
    expect(await target.observations.reconcile()).toMatchObject({ pending: 0 })
    const forged = await target.submit({ awaitMaterialized: true, updates: [{ topic: 'inbox', input: { command: 'receive', arguments: { ...opening, value: 'forged' } } }] })
    expect((await forged.materialized()).rejectionCode).toBe('message_commitment_mismatch')
    // A reply lost after durable append must never author a replacement ciphertext batch.
    const submit = source.submit.bind(source)
    let persisted = ''
    const lostReply = vi.spyOn(source, 'submit').mockImplementationOnce(async input => {
      const op = await submit(input); persisted = op.id; throw new Error('injected_reply_loss')
    })
    await expect(source.outbox.send({ operationId: 'lost-reply', authority: grant.packet, generation: grant.generation,
      target: target.logId, channel: 'messages', recipientPublicKey: targetDevice.wrapKey.publicKey, recipientEpoch: 0,
      messages: ['retained before append'] })).rejects.toThrow('injected_reply_loss')
    lostReply.mockRestore()
    expect((await source.outbox.retry('lost-reply')).operation.id).toBe(persisted)
    // A reply lost after the preparation transaction leaves a recoverable, retained batch.
    const begin = source.cas.beginPublication.bind(source.cas)
    const lostPreparation = vi.spyOn(source.cas, 'beginPublication').mockImplementation(async (...args) => {
      const publication = await begin(...args)
      return { ...publication, finish: async (update, options) => {
        const done = await publication.finish(update, options)
        if (done && update?.writes?.some(w => w.key.includes('/outbox-prepared/'))) throw new Error('injected_prepare_reply_loss')
        return done
      } }
    })
    await expect(source.outbox.send({ operationId: 'lost-preparation', authority: grant.packet, generation: grant.generation,
      target: target.logId, channel: 'messages', recipientPublicKey: targetDevice.wrapKey.publicKey, recipientEpoch: 0,
      messages: ['prepared durably'] })).rejects.toThrow('injected_prepare_reply_loss')
    lostPreparation.mockRestore()
    const recovered = await source.outbox.retry('lost-preparation')
    expect((await client.outbox.open(await source.outbox.export(recovered.operation.id, 0))).value).toBe('prepared durably')
    const {operation:revocation} = await authority.authority.endorse({operationId:'revoke',command:{action:'revoke',epoch:'root',generation}})
    expect((await revocation.materialized()).outcome).toBe('accepted')
    const removal = await authority.authority.export({kind:'grant',generation})
    await target.observations.receive({ certificate: removal.certificate, casNodes: removal.casNodes })
    expect((await target.query('inbox', { query: 'messages', arguments: {} })).value).toEqual({})
    await expect(target.outbox.open(packet)).rejects.toThrow('OUTBOX_AUTHORITY_UNAVAILABLE')
    const revised = await source.outbox.export(sent.operation.id, 0, removal)
    expect(revised.certificate.result.present).toBe(false)
    await target.observations.receive(revised)
    expect(await target.observations.reconcile()).toMatchObject({pending:0})
    expect((await target.query('inbox', { query: 'messages', arguments: {} })).value).toEqual({})
    const cold = await createApplicationSession({ device: await device(), genesis: targetGenesis.genesisBytes, casNodes: targetGenesis.casNodes })
    cold.observations.stopMaintenance()
    sessions.push(cold)
    await cold.mergeFacts(await target.exportFacts())
    expect((await cold.query('inbox', { query: 'messages', arguments: {} })).value).toEqual({})
    expect(cold.revision().digest).toBe(target.revision().digest)
  })
})
