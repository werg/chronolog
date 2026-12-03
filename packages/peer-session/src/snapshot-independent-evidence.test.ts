import { afterEach, describe, expect, it } from 'vitest'
import { signKeyExposure } from '@chronolog/materializer'
import type { AdmissionEvidence } from '@chronolog/authority'
import { MemoryBytesStore } from '@chronolog/records'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { openSnapshotBundle } from './snapshot-codec.js'
import type { ApplicationSession } from './session.js'

const sessions: ApplicationSession[] = []
afterEach(async () => { for (const s of sessions.splice(0)) await s.close() })
const registry = `export default {reduce(state,tx,ctx){return ctx.can('administrator')?{ok:true,state:tx.payload}:{ok:false,code:'admin'}}}`
const dependent = `export default {reduce(state,tx,ctx){return ctx.query('$observations',{name:'active'})?.result?.value===true?{ok:true,state:tx.payload}:{ok:false,code:'inactive'}},query(state){return state}}`
const plain = `export default {reduce(state,tx){return {ok:true,state:tx.payload}},query(state){return state}}`
async function fixture(privateLog: boolean, source = false, closed = false) {
  const store = new MemoryBytesStore(), device = await openApplicationDevice({store,create:true})
  const created = await createLogGenesis({privateLog,snapshotTrust:'administrators',
    ...(closed ? {admissionSchedule:[{effectiveAfterMs:0,policy:{kind:'signed-frontier' as const,signer:device.identity.publicKey}}]} : {}),
    creator:{publicKey:device.identity.publicKey,wrapKey:device.wrapKey.publicKey,reader:true,writer:true,administrator:true},
    imports:source?{registry}:{dependent,plain},topics:source?{$registry:{module:'registry',initialState:false}}:{app:{module:'dependent',initialState:null},plain:{module:'plain',initialState:null}},
  })
  const open = async (targetStore = new MemoryBytesStore()) => {
    const d = await openApplicationDevice({store:targetStore,create:true})
    const s = await createApplicationSession({device:d,genesis:created.genesisBytes,casNodes:created.casNodes,
      ...(created.epoch0Key == null ? {} : {epochKeys:new Map([[0,created.epoch0Key]])}),fold:{high:4,keep:2,checkpoint:2,pack:4}})
    sessions.push(s);return s
  }
  return {session:await open(store),store,device,created,open}
}

describe('snapshot independent evidence', () => {
  it.each([false,true])('transports verified evidence, requires replay history, survives folds/reload and retracts (private=%s)', async privateLog => {
    const source=await fixture(false,true),target=await fixture(privateLog)
    const projection={kind:'json-path' as const,topic:'$registry',path:[]}
    await source.session.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$registry',input:true}]})
    await target.session.observations.connect({name:'active',source:source.session.logId,projection})
    await target.session.observations.receive(await source.session.observations.export(projection))
    for(let i=0;i<8;i++) await target.session.submit({visibility:privateLog?'encrypted':'public',awaitMaterialized:true,updates:[{topic:'app',input:i}]})
    const bundle=(await target.session.exportMaterializedSnapshot())!
    const cold=await target.open()
    // The packet imports independent facts but cannot install history-free maintained rights.
    expect(await cold.importMaterializedSnapshot(bundle)).toBe(false)
    expect((await cold.exportFacts()).evidence.filter(e=>e.kind==='observation')).toHaveLength(1)
    expect(cold.topic('app')).toBe(null)
    const facts=await target.session.exportFacts({includePrivateCas:true})
    await cold.mergeFacts({...facts,evidence:[]})
    expect((await cold.query('app')).value).toBe(7)
    expect(cold.revision().digest).toBe(target.session.revision().digest)
    expect(await cold.compactControlOps()).toBe(0)
    expect(await cold.evictClosedOps()).toBe(0)
    if(privateLog){
      const control=(await target.session.exportControlSnapshot())!
      const blindCold=await target.open()
      expect(await blindCold.importControlSnapshot(control)).toBe(false)
      expect((await blindCold.exportFacts()).evidence.filter(e=>e.kind==='observation')).toHaveLength(1)
    }
    await target.session.close()
    const warm=await target.open(target.store)
    expect((await warm.query('app')).value).toBe(7)
    await source.session.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$registry',input:false}]})
    const revoked=await source.session.observations.export(projection)
    await warm.observations.receive(revoked)
    await cold.observations.receive(revoked)
    expect((await warm.query('app')).value).toBe(null)
    expect(cold.revision().digest).toBe(warm.revision().digest)
    expect(warm.status.snapshotRejections ?? []).toEqual([])
  })

  it('retains signed history behind a verified closed checkpoint when outcomes depend on observations', async () => {
    const source=await fixture(false,true),target=await fixture(false,false,true)
    const projection={kind:'json-path' as const,topic:'$registry',path:[]}
    await source.session.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$registry',input:true}]})
    await target.session.observations.connect({name:'active',source:source.session.logId,projection})
    await target.session.observations.receive(await source.session.observations.export(projection))
    await target.session.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'app',input:'before-revocation'}]})
    const {evidence}=await target.session.admission.createCheckpoint({throughMs:BigInt(Date.now()+1000)})
    await target.session.admission.submitEvidence([evidence])
    const facts=await target.session.exportFacts()
    const receiver=await target.open()
    await receiver.mergeFacts({...facts,publicOps:[]})
    // Cold boot is refused even when the target's checkpoint authenticates the old answer.
    expect(await receiver.importMaterializedSnapshot((await target.session.exportMaterializedSnapshot())!)).toBe(false)
    await receiver.mergeFacts(facts)
    const held=receiver.factIds('public').size
    expect(receiver.admission.status().closedThroughMs).not.toBe(null)
    expect(await receiver.compactControlOps()).toBe(0)
    expect(await receiver.evictClosedOps()).toBe(0)
    expect(receiver.factIds('public').size).toBe(held)
    await source.session.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$registry',input:false}]})
    await receiver.observations.receive(await source.session.observations.export(projection))
    expect((await receiver.query('app')).value).toBe(null)
  })

  it('carries signed key exposure in public control snapshots without depending on the grant operation', async () => {
    const target=await fixture(true)
    const key=new Uint8Array(32).fill(81)
    await target.session.rotateEpoch({newEpochKey:key})
    const exposure=signKeyExposure(target.session.logId,'default',key,{publicKey:'ab'.repeat(1952)}) as unknown as AdmissionEvidence
    await target.session.mergeFacts({publicOps:[],encryptedEnvelopes:[],casNodes:[],retentions:[],evidence:[exposure]})
    const bundle=(await target.session.exportControlSnapshot())!
    const opened=await openSnapshotBundle(bundle,target.session.logId,true,()=>undefined)
    expect(opened?.header.evidence).toContainEqual(exposure)
    const cold=await target.open()
    expect(await cold.importControlSnapshot(bundle)).toBe(false)
    expect((await cold.exportFacts()).evidence).toContainEqual(exposure)
    const facts=await target.session.exportFacts({includePrivateCas:true})
    await cold.mergeFacts({...facts,evidence:[]})
    expect(await cold.keysNeedsRotation()).toMatchObject({needsRotation:true,staleMembers:['ab'.repeat(1952)]})
  })

  it.each([false,true])('blocks a legacy history-free frontier across reload until history recovers (private=%s)', async privateLog => {
    const target=await fixture(privateLog),source=await fixture(false,true)
    await target.session.submit({visibility:privateLog?'encrypted':'public',awaitMaterialized:true,updates:[{topic:'plain',input:'retained'}]})
    const coldStore=new MemoryBytesStore(),cold=await target.open(coldStore)
    expect(await cold.importMaterializedSnapshot((await target.session.exportMaterializedSnapshot())!)).toBe(true)
    expect(cold.snapshotTrusted).toBe(true)
    const packet=await source.session.observations.export({kind:'json-path',topic:'$registry',path:[]})
    await cold.observations.receive(packet)
    expect(cold.isReader(target.device.identity.publicKey), JSON.stringify(cold.status)).toBe(false)
    expect(cold.topic('plain')).toBe(null)
    expect(cold.status.canAuthor).toBe(false)
    expect(cold.status.pendingDependencies?.some(id=>id.startsWith('history/'))).toBe(true)
    await expect(cold.query('plain')).rejects.toThrow('OBSERVATION_REPLAY_HISTORY_UNAVAILABLE')
    await expect(cold.readView({settled:false})).rejects.toThrow('OBSERVATION_REPLAY_HISTORY_UNAVAILABLE')
    await expect(cold.submit({updates:[{topic:'plain',input:'unsafe'}]})).rejects.toThrow('OBSERVATION_REPLAY_HISTORY_UNAVAILABLE')
    await cold.close()
    const reopened=await target.open(coldStore)
    expect(reopened.isReader(target.device.identity.publicKey)).toBe(false)
    expect(reopened.status.pendingDependencies?.some(id=>id.startsWith('history/'))).toBe(true)
    await reopened.mergeFacts(await target.session.exportFacts({includePrivateCas:true}))
    expect((await reopened.query('plain')).value).toBe('retained')
    expect(reopened.isReader(target.device.identity.publicKey)).toBe(true)
    expect(reopened.status.pendingDependencies ?? []).toEqual([])
  })
})
