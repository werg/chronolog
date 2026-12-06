import { afterEach, describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { computePartitionRoots, computeStateRoot } from '@chronolog/materializer'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { encodeSnapshotBundle, openSnapshotBundle } from './snapshot-codec.js'
import type { ApplicationSession } from './session.js'

const sessions: ApplicationSession[] = []
afterEach(async () => { for (const session of sessions.splice(0).reverse()) await session.close() })
const KV = `export default {reduce(state,tx){return {ok:true,state:{...state,[tx.payload.arguments.key]:tx.payload.arguments.value}}},query(state,input){return state?.[input.key]??null}}`

async function fixture(privateLog: boolean) {
  const owner = await openApplicationDevice({store:new MemoryBytesStore(),create:true})
  const created = await createLogGenesis({creator:{publicKey:owner.identity.publicKey,wrapKey:owner.wrapKey.publicKey,reader:true,writer:true,administrator:true},privateLog,
    imports:{kv:KV},topics:{notes:{module:'kv',initialState:{}}}})
  const open = async (store = new MemoryBytesStore()) => {
    const device = await openApplicationDevice({store,create:true,managedSigner:owner.identity,managedWrapKey:owner.wrapKey})
    const session = await createApplicationSession({device,genesis:created.genesisBytes,casNodes:created.casNodes,
      ...(created.epoch0Key ? {epochKeys:new Map([[0,created.epoch0Key]])} : {})})
    sessions.push(session)
    return session
  }
  const sourceStore=new MemoryBytesStore()
  const source = await open(sourceStore)
  await (await source.command('set',{key:'note',value:7},{authorTimestampMs:2000n})).materialized()
  return {owner,created,source,sourceStore,open}
}

describe('snapshot computation requires original facts', () => {
  it.each([false,true])('same-device seals never provide state, survive pending reload, and replay originals (private=%s)', async privateLog => {
    const f = await fixture(privateLog), store = new MemoryBytesStore()
    const bytes = (await f.source.exportMaterializedSnapshot())!
    const recipient = await f.open(store)
    expect(await recipient.importMaterializedSnapshot(bytes)).toBe(true)
    expect((await recipient.query('notes',{key:'note'})).value).toBeNull()
    expect(recipient.revision().basis).toEqual({state:'replayed',control:'replayed'})
    expect(recipient.coveredFactIds('public').size).toBe(0)
    expect(recipient.coveredFactIds('private').size).toBe(0)
    await recipient.close()
    const reopened = await f.open(store)
    expect((await reopened.query('notes',{key:'note'})).value).toBeNull()
    await reopened.mergeFacts(await f.source.exportFacts())
    await expect.poll(() => reopened.snapshotProvisional).toBe(false)
    expect((await reopened.query('notes',{key:'note'})).value).toBe(7)
    await reopened.close()
    const warm = await f.open(store)
    expect((await warm.query('notes',{key:'note'})).value).toBe(7)
    // A late earlier operation is not hidden by a claimed or cached frontier.
    const earlier = await f.open()
    await (await earlier.command('set',{key:'before',value:5},{authorTimestampMs:1000n})).materialized()
    await warm.mergeFacts(await earlier.exportFacts())
    expect((await warm.query('notes',{key:'before'})).value).toBe(5)
    expect((await warm.query('notes',{key:'note'})).value).toBe(7)
  })

  it('fails closed on a previously persisted cache whose original operations were removed', async () => {
    const f=await fixture(false),store=new MemoryBytesStore()
    await f.source.close()
    const cache=(await f.sourceStore.get(`v2/${f.source.logId}/materialized-cache`))!
    await store.put(`v2/${f.source.logId}/materialized-cache`,cache)
    const recovered=await f.open(store)
    expect(recovered.isAdministrator(f.owner.identity.publicKey)).toBe(false)
    expect(recovered.status.canAuthor).toBe(false)
    await expect(recovered.query('notes',{key:'note'})).rejects.toThrow('REPLAY_HISTORY_UNAVAILABLE')
  })

  it('a correctly signed same-device forged local cache cannot grant authority or alter state', async () => {
    const f = await fixture(false), store = new MemoryBytesStore()
    const recipient = await f.open(store)
    await recipient.mergeFacts(await f.source.exportFacts())
    await recipient.close()
    const key = `v2/${recipient.logId}/materialized-cache`
    const opened = (await openSnapshotBundle((await store.get(key))!,recipient.logId,false,()=>undefined,{ownStore:true}))!
    const topics = {...opened.cache.topics,notes:{note:999}}
    const cache = {...opened.cache,topics,stateRoot:computeStateRoot(topics,false,opened.cache.executionState)}
    const roots = computePartitionRoots(topics,false,cache.executionState)
    const partitions = Object.fromEntries(Object.entries(opened.header.partitions).map(([id,part])=>[id,{...part,stateRoot:roots[id]??null}]))
    await store.put(key,await encodeSnapshotBundle({logId:recipient.logId,cache,casNodes:[],partitions,envelopes:opened.header.envelopes,evidence:[],sealer:f.owner.identity}))
    const reopened = await f.open(store)
    expect((await reopened.query('notes',{key:'note'})).value).toBe(7)
    expect(reopened.materializedCacheHits).toBe(0)
  })

  it('a same-device control bundle never supplies membership before signed public history', async () => {
    const f = await fixture(true)
    const member = await openApplicationDevice({store:new MemoryBytesStore(),create:true})
    await (await f.source.admitMember({publicKey:member.identity.publicKey,wrapKey:member.wrapKey.publicKey,reader:true,writer:true})).materialized()
    const bundle = (await f.source.exportControlSnapshot())!
    const recipient = await f.open()
    expect(await recipient.importControlSnapshot(bundle)).toBe(true)
    expect(recipient.isWriter(member.identity.publicKey)).toBe(false)
    expect(recipient.controlSnapshot).toBe('pending-verification')
    await recipient.mergeFacts(await f.source.exportFacts())
    await expect.poll(() => recipient.controlSnapshot).toBeNull()
    expect(recipient.isWriter(member.identity.publicKey)).toBe(true)
  })
  it('an incomplete control candidate cannot suppress later signed revocation', async () => {
    const f=await fixture(true), member=await openApplicationDevice({store:new MemoryBytesStore(),create:true})
    await (await f.source.admitMember({publicKey:member.identity.publicKey,wrapKey:member.wrapKey.publicKey,reader:true,writer:true})).materialized()
    const opened=(await openSnapshotBundle((await f.source.exportControlSnapshot())!,f.source.logId,true,()=>undefined))!
    const pending=await encodeSnapshotBundle({logId:f.source.logId,partition:'public',cache:{...opened.cache,frontierOpIds:[...opened.cache.frontierOpIds,'ab'.repeat(32)]},casNodes:opened.casNodes,partitions:opened.header.partitions,envelopes:opened.header.envelopes,evidence:opened.header.evidence,sealer:f.owner.identity})
    const recipient=await f.open()
    expect(await recipient.importControlSnapshot(pending)).toBe(true)
    await recipient.mergeFacts(await f.source.exportFacts())
    expect(recipient.isWriter(member.identity.publicKey)).toBe(true)
    expect(recipient.controlSnapshot).toBe('pending-verification')
    await (await f.source.removeMember(member.identity.publicKey)).materialized()
    await recipient.mergeFacts(await f.source.exportFacts())
    expect(recipient.isWriter(member.identity.publicKey)).toBe(false)
    expect(recipient.isReader(member.identity.publicKey)).toBe(false)
  })

})
