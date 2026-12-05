import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { bytesToHex } from '@chronolog/canonical'
import { applicationRequestScope, decodeSignedOperation, decodeOperationCore, encodeSignedOperation, operationIdDigest, signOperationCore } from '@chronolog/protocol'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'
import { FACT_PACKS_KEY, PackedFacts } from './fact-packs.js'
import type { ApplicationSession } from './session.js'

const PROGRAM = `import { defineReducer } from 'chronolog/reducer';
export default defineReducer({
  initialState: [],
  commands: {
    put: { description: 'Store a value and retain its stable receipt.',
      input: {type:'object',properties:{value:{type:'string'}},required:['value'],additionalProperties:false},
      run(state, input, tx, ctx) {
        const id = ctx.effectId('receipt');
        return {ok:true,state:[...(state || []),{id,value:input.value}],
          events:[{topic:'receipt',slot:'receipt',payload:{id,value:input.value}}]};
      }
    }
  },
  queries: {read:{description:'Read the retained receipts.',input:{type:'null'},run(state){return state || [];}}}
});`
const sessions: ApplicationSession[] = []
afterEach(async () => { for (const session of sessions.splice(0).reverse()) await session.close() })

describe('scoped authored request identity', () => {
  it('keeps two private groups independent through retry, rotation, packing and cold reopen', async () => {
    const store = new MemoryBytesStore()
    const creator = await openApplicationDevice({ store, create: true })
    const peer = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: { publicKey: creator.identity.publicKey, wrapKey: creator.wrapKey.publicKey, reader: true, writer: true, administrator: true, publisher: true },
      members: [{ publicKey: peer.identity.publicKey, wrapKey: peer.wrapKey.publicKey, reader: true, writer: true }],
      privateLog: true, imports: { 'app/scoped': PROGRAM }, topics: {},
    })
    const epochKeys = new Map([[0, created.epoch0Key!]])
    const open = async () => {
      const session = await createApplicationSession({ device: await openApplicationDevice({ store }), genesis: created.genesisBytes,
        casNodes: created.casNodes, epochKeys, fold: { high: 16, keep: 4, checkpoint: 8, pack: 2 } })
      sessions.push(session)
      return session
    }
    let source = await open()
    const other = await createApplicationSession({ device: peer, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys })
    sessions.push(other)
    const alpha = await source.groups.create({ topics: { alpha: { module: 'app/scoped' } }, members: [peer.identity.publicKey] })
    const beta = await source.groups.create({ topics: { beta: { module: 'app/scoped' } }, members: [peer.identity.publicKey] })
    expect((await alpha.operation.materialized()).outcome).toBe('accepted')
    expect((await beta.operation.materialized()).outcome).toBe('accepted')
    const write = (session: ApplicationSession, topic: string, value: string, operationId: string, authorTimestampMs?: bigint) =>
      session.command(topic + ':put', { value }, { operationId, ...(authorTimestampMs === undefined ? {} : { authorTimestampMs }) })

    const first = await write(source, 'alpha', 'first group', 'shared-id')
    const second = await write(source, 'beta', 'second group', 'shared-id')
    expect(first.id).not.toBe(second.id)
    const firstOutcome = await first.materialized()
    expect(firstOutcome.outcome, JSON.stringify(firstOutcome)).toBe('accepted')
    expect((await second.materialized()).outcome).toBe('accepted')
    const firstEvent = source.readEvents({ limit: 64 }).events.find(event => event.opId === first.id)!
    const secondEvent = source.readEvents({ limit: 64 }).events.find(event => event.opId === second.id)!
    expect(firstEvent.id).not.toBe(secondEvent.id)
    expect(firstEvent.payload).toMatchObject({ id: firstEvent.id, value: 'first group' })
    expect(secondEvent.payload).toMatchObject({ id: secondEvent.id, value: 'second group' })
    expect((await write(source, 'alpha', 'first group', 'shared-id')).id).toBe(first.id)
    expect((await write(source, 'beta', 'second group', 'shared-id')).id).toBe(second.id)
    await expect(source.inspectOperation('shared-id')).rejects.toThrow('OPERATION_ID_AMBIGUOUS')
    await expect(source.operations.retry('shared-id')).rejects.toThrow('OPERATION_ID_AMBIGUOUS')
    expect((await source.operations.retry(first.id)).id).toBe(first.id)
    expect((await source.operations.retry(second.id)).id).toBe(second.id)

    const retryPreview = await source.simulate({ operationId: 'shared-id', updates: [{ topic: 'alpha', input: { command: 'put', arguments: { value: 'first group' } } }] })
    expect(retryPreview.outcome).toBe('accepted')
    expect(retryPreview.changedTopics).toEqual([])
    const stamp = BigInt((await first.inspect()).authorTimestampMs!)
    await expect(write(source, 'alpha', 'changed', 'shared-id')).rejects.toThrow('operation_conflict')
    await expect(write(source, 'alpha', 'first group', 'shared-id', stamp + 1n)).rejects.toThrow('operation_conflict')
    expect((await write(source, 'alpha', 'first group', 'shared-id', stamp)).id).toBe(first.id)
    const rotation = await source.groups.rotate(alpha.groupId)
    expect((await rotation.operation.materialized()).outcome).toBe('accepted')
    expect((await write(source, 'alpha', 'first group', 'shared-id')).id).toBe(first.id)

    for (let i = 0; i < 24; i++) await (await write(source, i % 2 === 0 ? 'alpha' : 'beta', String(i), 'extra-' + String(i))).materialized()
    await other.mergeFacts(await source.exportFacts())
    const retentions = await other.retainMany(other.unreceiptedOpIdsByAuthor(creator.identity.publicKey, true).map(opId => ({ opId })))
    await source.mergeFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [], evidence: [], retentions })
    await (await write(source, 'beta', 'after retention', 'flush')).materialized()
    await source.flushMaterializedCache()
    const raw = await store.get('v2/' + source.logId + '/' + FACT_PACKS_KEY)
    expect(raw).not.toBeNull()
    const packed = PackedFacts.decode(raw!)
    expect(packed.holdsOp(first.id)).toBe(true)
    expect(packed.holdsOp(second.id)).toBe(true)
    expect(packed.ownOpId(source.logId, source.identity.publicKey, applicationRequestScope('encrypted', alpha.groupId), 'shared-id')).toBe(first.id)
    expect(packed.ownOpId(source.logId, source.identity.publicKey, applicationRequestScope('encrypted', beta.groupId), 'shared-id')).toBe(second.id)
    expect(new Set(packed.ownOpIds(source.logId, source.identity.publicKey, 'shared-id'))).toEqual(new Set([first.id, second.id]))

    const before = source.revision().digest
    await source.close()
    source = await open()
    expect(source.revision().digest).toBe(before)
    await expect(source.inspectOperation('shared-id')).rejects.toThrow('OPERATION_ID_AMBIGUOUS')
    expect(await source.inspectOperation(first.id)).toMatchObject({ opId: first.id, stored: true, materialized: { outcome: 'accepted' } })
    expect(await source.inspectOperation(second.id)).toMatchObject({ opId: second.id, stored: true, materialized: { outcome: 'accepted' } })
    expect((await write(source, 'alpha', 'first group', 'shared-id')).id).toBe(first.id)
    expect((await write(source, 'beta', 'second group', 'shared-id')).id).toBe(second.id)
    await expect(write(source, 'beta', 'changed after packing', 'shared-id')).rejects.toThrow('operation_conflict')
    await expect(write(source, 'alpha', 'first group', 'shared-id', stamp + 1n)).rejects.toThrow('operation_conflict')
    expect(source.revision().digest).toBe(before)
  }, 90_000)
  it('resolves several signed nonce attempts in one scope through the consumed request handle', async () => {
    const store = new MemoryBytesStore()
    const owner = await openApplicationDevice({ store, create: true })
    const created = await createLogGenesis({ creator: { publicKey: owner.identity.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false, imports: { 'app/scoped': PROGRAM }, topics: { values: { module: 'app/scoped' } } })
    const source = await createApplicationSession({ device: owner, genesis: created.genesisBytes, casNodes: created.casNodes })
    sessions.push(source)
    const first = await source.command('values:put', { value: 'once' }, { operationId: 'same-request' })
    expect((await first.materialized()).outcome).toBe('accepted')
    const original = decodeOperationCore(decodeSignedOperation((await source.exportFacts()).publicOps[0]!).coreBytes)
    const duplicate = await signOperationCore({ ...original, nonce: crypto.getRandomValues(new Uint8Array(16)) }, owner.identity.privateKey)
    const duplicateId = bytesToHex(operationIdDigest(duplicate.coreBytes))
    expect(duplicateId).not.toBe(first.id)
    await source.mergeFacts({ publicOps: [encodeSignedOperation(duplicate)], encryptedEnvelopes: [], casNodes: [], retentions: [], evidence: [] })
    const canonical = await source.command('values:put', { value: 'once' }, { operationId: 'same-request' })
    expect([first.id, duplicateId]).toContain(canonical.id)
    expect(await source.inspectOperation('same-request')).toMatchObject({ opId: canonical.id, materialized: { outcome: 'accepted' } })
    expect((await source.operations.retry('same-request')).id).toBe(canonical.id)
    expect((await source.query('values:read')).value).toHaveLength(1)
    for (const id of [first.id, duplicateId]) expect((await source.inspectOperation(id)).opId).toBe(id)
    await source.flushMaterializedCache()
    await source.close()
    const reopened = await createApplicationSession({ device: await openApplicationDevice({ store }), genesis: created.genesisBytes, casNodes: created.casNodes })
    sessions.push(reopened)
    expect(await reopened.inspectOperation('same-request')).toMatchObject({ opId: canonical.id })
    expect((await reopened.command('values:put', { value: 'once' }, { operationId: 'same-request' })).id).toBe(canonical.id)
  })

  it('retries an original while its group requires rotation, but refuses newly authored work', async () => {
    const [owner, administrator] = await Promise.all([0, 1].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const created = await createLogGenesis({
      creator: { publicKey: owner!.identity.publicKey, wrapKey: owner!.wrapKey.publicKey, reader: true, writer: true, administrator: true, publisher: true },
      members: [{ publicKey: administrator!.identity.publicKey, wrapKey: administrator!.wrapKey.publicKey, reader: true, writer: true, administrator: true }],
      privateLog: true, topics: {},
    })
    const epochKeys = new Map([[0, created.epoch0Key!]])
    const source = await createApplicationSession({ device: owner!, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys })
    const admin = await createApplicationSession({ device: administrator!, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys })
    sessions.push(source, admin)
    const group = await source.groups.create({ topics: { secret: { module: 'chronolog/crdt', export: 'lwwMap' } }, members: [] })
    expect((await group.operation.materialized()).outcome).toBe('accepted')
    const original = await source.command('secret:set', { key: 'note', value: 'retained' }, { operationId: 'original' })
    expect((await original.materialized()).outcome).toBe('accepted')
    await admin.mergeFacts(await source.exportFacts())
    expect(admin.groups.hasKey(group.groupId)).toBe(false)
    const suspended = await admin.submit({ updates: [{ topic: '$keys', input: { action: 'suspendGroupEpoch',
      group: group.groupId, epoch: 0, member: owner!.identity.publicKey,
    } }] })
    const suspendedOutcome = await suspended.materialized()
    expect(suspendedOutcome.outcome, JSON.stringify(suspendedOutcome)).toBe('accepted')
    await source.mergeFacts(await admin.exportFacts())
    await expect(source.command('secret:set', { key: 'note', value: 'fresh' }, { operationId: 'fresh' })).rejects.toThrow('KEY_ROTATION_REQUIRED')
    expect((await source.command('secret:set', { key: 'note', value: 'retained' }, { operationId: 'original' })).id).toBe(original.id)
    const retry = { operationId: 'original', updates: [{ topic: 'secret', input: { command: 'set', arguments: { key: 'note', value: 'retained' } } }] }
    const before = source.revision().digest
    expect(await source.simulate(retry)).toMatchObject({ outcome: 'accepted', changedTopics: [] })
    expect(source.revision().digest).toBe(before)
    await expect(source.simulate({ ...retry, operationId: 'fresh-preview' })).rejects.toThrow('KEY_ROTATION_REQUIRED')
    await expect(source.command('secret:set', { key: 'note', value: 'changed' }, { operationId: 'original' })).rejects.toThrow('operation_conflict')
    await expect(source.simulate({ operationId: 'original', updates: [{ topic: 'secret', input: { command: 'set', arguments: { key: 'note', value: 'changed' } } }] })).rejects.toThrow('operation_conflict')
  })

})
