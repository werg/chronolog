import {expect,it} from 'vitest'
import {MemoryBytesStore} from '@chronolog/records'
import {authorityCommandId,type AuthorityCommand,type JsonValue} from '@chronolog/protocol'
import {openApplicationDevice} from './device.js'
import {createApplicationSession} from './runtime.js'
import {createLogGenesis} from './genesis.js'
import type {ApplicationSession} from './session.js'
const limits={maxMemoryBytes:64*1024*1024,maxFuel:200000}
const device=()=>openApplicationDevice({store:new MemoryBytesStore(),create:true})

it('uses pinned Home authority for earlier outbox sends, foreign replay and independent recipient-side revocation',async()=>{
  const sender=await device(),recipient=await device(),sessions:ApplicationSession[]=[]
  const sourceGenesis=await createLogGenesis({creator:{publicKey:sender.identity.publicKey},privateLog:false,limits,
    authority:{format:'chronolog-authority/v1',controllers:[sender.identity.publicKey],threshold:1},
    outbox:{format:'chronolog-outbox/v1',authority:'self',channels:['messages']}})
  const targetGenesis=await createLogGenesis({creator:{publicKey:recipient.identity.publicKey},privateLog:false,limits,
    topics:{inbox:{module:'chronolog/outbox',config:{sources:{[sourceGenesis.logId]:['messages']}},initialState:{}}}})
  const source=await createApplicationSession({device:sender,genesis:sourceGenesis.genesisBytes,casNodes:sourceGenesis.casNodes})
  const target=await createApplicationSession({device:recipient,genesis:targetGenesis.genesisBytes,casNodes:targetGenesis.casNodes})
  sessions.push(source,target);source.observations.stopMaintenance();target.observations.stopMaintenance()
  try {
    const issue:AuthorityCommand={action:'issue',epoch:'root',grant:{nonce:'11'.repeat(16),publicKey:sender.identity.publicKey,
      wrapKey:sender.wrapKey.publicKey,capabilities:['member'],audiences:'any',outbox:[{channel:'messages',sources:'self',destinations:'any'}]}}
    const generation=authorityCommandId(source.logId,issue),future=BigInt(Date.now()+100000)
    const grant=await source.submit({authorTimestampMs:future,visibility:'public',awaitMaterialized:true,updates:[{topic:'$authority',input:{command:'endorse',arguments:{command:issue}} as unknown as JsonValue}]})
    expect((await grant.materialized()).outcome).toBe('accepted')
    const sent=await source.outbox.send({operationId:'native-send',generation,target:target.logId,channel:'messages',recipientPublicKey:recipient.wrapKey.publicKey,recipientEpoch:0,messages:[{hello:'native authority'}]})
    const packet=await source.outbox.export(sent.operation.id,0)
    const opening=await target.outbox.open(packet)
    const received=await target.submit({awaitMaterialized:true,updates:[{topic:'inbox',input:{command:'receive',arguments:opening as unknown as JsonValue}}]})
    expect((await received.materialized()).outcome).toBe('accepted')
    expect(Object.values((await target.query('inbox',{query:'messages',arguments:{}})).value as object)).toHaveLength(1)
    const replay=await source.observations.export({kind:'authority',query:{kind:'view'}})
    await target.observations.receive(replay)
    expect(await target.observations.reconcile()).toMatchObject({pending:0})
    const removal=await source.submit({authorTimestampMs:future+1n,visibility:'public',awaitMaterialized:true,updates:[{topic:'$authority',input:{command:'endorse',arguments:{command:{action:'revoke',epoch:'root',generation}}}}]})
    expect((await removal.materialized()).outcome).toBe('accepted')
    // Learning a different projection advances the authority domain for every grant.
    const updated=await source.observations.export({kind:'authority',query:{kind:'controllers'}})
    await target.observations.receive(updated)
    expect(await target.observations.reconcile()).toMatchObject({pending:0})
    expect((await target.query('inbox',{query:'messages',arguments:{}})).value).toEqual({})
    await expect(target.outbox.open(packet)).rejects.toThrow('OUTBOX_AUTHORITY_UNAVAILABLE')
    const revised=await source.outbox.export(sent.operation.id,0)
    expect(revised.certificate.result.present).toBe(false)
    const cold=await createApplicationSession({device:await device(),genesis:targetGenesis.genesisBytes,casNodes:targetGenesis.casNodes})
    sessions.push(cold);cold.observations.stopMaintenance()
    await cold.mergeFacts(await target.exportFacts())
    expect((await cold.query('inbox',{query:'messages',arguments:{}})).value).toEqual({})
    expect(cold.revision().digest).toBe(target.revision().digest)
  } finally {for(const session of sessions)await session.close()}
},30000)

it('self-enrolls from reusable pinned authority while target administrators are offline, then retracts admission and writes',async()=>{
  const issuer=await device(),owner=await device(),newcomer=await device(),sessions:ApplicationSession[]=[]
  const sourceGenesis=await createLogGenesis({creator:{publicKey:issuer.identity.publicKey},privateLog:false,limits,authority:{format:'chronolog-authority/v1',controllers:[issuer.identity.publicKey],threshold:1}})
  const targetGenesis=await createLogGenesis({creator:{publicKey:owner.identity.publicKey},privateLog:false,limits,topics:{count:{module:'chronolog/crdt',export:'pnCounter'}}})
  const source=await createApplicationSession({device:issuer,genesis:sourceGenesis.genesisBytes,casNodes:sourceGenesis.casNodes})
  const target=await createApplicationSession({device:owner,genesis:targetGenesis.genesisBytes,casNodes:targetGenesis.casNodes})
  const joining=await createApplicationSession({device:newcomer,genesis:targetGenesis.genesisBytes,casNodes:targetGenesis.casNodes})
  sessions.push(source,joining);joining.observations.stopMaintenance()
  try {
    const trusted=await target.authority.trust({source:source.logId,writer:true})
    expect((await trusted.materialized()).outcome).toBe('accepted')
    await joining.mergeFacts(await target.exportFacts())
    await target.close()
    const issue:AuthorityCommand={action:'issue',epoch:'root',grant:{nonce:'22'.repeat(16),publicKey:newcomer.identity.publicKey,wrapKey:newcomer.wrapKey.publicKey,capabilities:['member'],audiences:'any',outbox:[]}}
    const endorsed=await source.authority.endorse({operationId:'enroll-device',command:issue})
    expect((await endorsed.operation.materialized()).outcome).toBe('accepted')
    const packet=await source.authority.export({kind:'authorized',generation:endorsed.id,publicKey:newcomer.identity.publicKey,wrapKey:newcomer.wrapKey.publicKey,target:joining.logId,capability:'member'})
    const admitted=await joining.authority.join({operationId:'join',source:source.logId,generation:endorsed.id,packet})
    expect((await admitted.materialized()).outcome).toBe('accepted')
    expect((await joining.query('$admission',{kind:'can',capability:'writer',actor:newcomer.identity.publicKey})).value).toBe(true)
    const write=await joining.submit({awaitMaterialized:true,updates:[{topic:'count',input:{ command: 'increment', arguments: { amount:3 } }}]})
    expect((await write.materialized()).outcome).toBe('accepted')
    expect((await joining.query('count')).value).toMatchObject({value:3})
    const removed=await source.authority.endorse({operationId:'remove-device',command:{action:'revoke',epoch:'root',generation:endorsed.id}})
    expect((await removed.operation.materialized()).outcome).toBe('accepted')
    await joining.observations.receive(await source.authority.export({kind:'controllers'}))
    expect(await joining.observations.reconcile()).toMatchObject({pending:0})
    expect((await joining.query('$admission',{kind:'can',capability:'writer',actor:newcomer.identity.publicKey})).value).toBe(false)
    expect((await joining.query('count')).value).toMatchObject({value:0})
  } finally {for(const session of sessions)await session.close();await target.close()}
},30000)

it('an explicit source capability map rejects the implicit default member capability',async()=>{
  const owner=await device(),receiver=await device(),candidate=await device()
  const root=await createLogGenesis({creator:{publicKey:owner.identity.publicKey},privateLog:false,authority:{format:'chronolog-authority/v1',controllers:[owner.identity.publicKey],threshold:1}})
  const destination=await createLogGenesis({creator:{publicKey:receiver.identity.publicKey},privateLog:false})
  const source=await createApplicationSession({device:owner,genesis:root.genesisBytes,casNodes:root.casNodes})
  const target=await createApplicationSession({device:receiver,genesis:destination.genesisBytes,casNodes:destination.casNodes})
  const joined=await createApplicationSession({device:candidate,genesis:destination.genesisBytes,casNodes:destination.casNodes})
  try{
    await (await target.authority.trust({source:source.logId,capabilities:{'team:reader':{writer:false}}})).materialized()
    await joined.mergeFacts(await target.exportFacts())
    const issued=await source.authority.endorse({operationId:'unmapped-member',command:{action:'issue',epoch:'root',grant:{nonce:'77'.repeat(16),publicKey:candidate.identity.publicKey,wrapKey:candidate.wrapKey.publicKey,capabilities:['member'],audiences:[target.logId],outbox:[]}}})
    await issued.operation.materialized()
    const packet=await source.authority.export({kind:'authorized',generation:issued.id,publicKey:candidate.identity.publicKey,wrapKey:candidate.wrapKey.publicKey,target:target.logId,capability:'member'})
    const admission=await joined.authority.join({operationId:'attempt-unmapped',source:source.logId,generation:issued.id,capability:'member',packet})
    expect(await admission.materialized()).toMatchObject({outcome:'rejected',rejectionCode:'observed_capability_not_trusted'})
    expect(joined.isMember(candidate.identity.publicKey)).toBe(false)
  }finally{await joined.close();await target.close();await source.close()}
})

for(const privateLog of [false,true])it(`changing target source policy updates conditional roles and withdraws membership (private: ${privateLog})`,async()=>{
  const owner=await device(),receiver=await device(),candidate=await device()
  const root=await createLogGenesis({creator:{publicKey:owner.identity.publicKey},privateLog:false,authority:{format:'chronolog-authority/v1',controllers:[owner.identity.publicKey],threshold:1}})
  const destination=await createLogGenesis({creator:{publicKey:receiver.identity.publicKey,wrapKey:receiver.wrapKey.publicKey},privateLog})
  const source=await createApplicationSession({device:owner,genesis:root.genesisBytes,casNodes:root.casNodes})
  const target=await createApplicationSession({device:receiver,genesis:destination.genesisBytes,casNodes:destination.casNodes,...(privateLog?{epochKeys:new Map([[0,destination.epoch0Key!]])}:{})})
  const joined=await createApplicationSession({device:candidate,genesis:destination.genesisBytes,casNodes:destination.casNodes,...(privateLog?{epochKeys:new Map([[0,destination.epoch0Key!]])}:{})})
  try{
    await (await target.authority.trust({source:source.logId,capabilities:{'team:member':{writer:true}}})).materialized()
    await joined.mergeFacts(await target.exportFacts())
    const issued=await source.authority.endorse({operationId:'member',command:{action:'issue',epoch:'root',grant:{nonce:'88'.repeat(16),publicKey:candidate.identity.publicKey,wrapKey:candidate.wrapKey.publicKey,capabilities:['team:member'],audiences:[target.logId],outbox:[]}}})
    await issued.operation.materialized()
    const packet=await source.authority.export({kind:'authorized',generation:issued.id,publicKey:candidate.identity.publicKey,wrapKey:candidate.wrapKey.publicKey,target:target.logId,capability:'team:member'})
    await target.observations.receive(packet)
    const admitted=await target.admitMember({operationId:'join-member',publicKey:candidate.identity.publicKey,wrapKey:candidate.wrapKey.publicKey,observed:{source:source.logId,generation:issued.id,capability:'team:member'}})
    expect((await admitted.materialized()).outcome).toBe('accepted')
    expect(target.isWriter(candidate.identity.publicKey)).toBe(true)
    await (await target.authority.trust({source:source.logId,capabilities:{'team:member':{writer:false}}})).materialized()
    expect(target.isMember(candidate.identity.publicKey)).toBe(true)
    expect(target.isWriter(candidate.identity.publicKey)).toBe(false)
    const removed=await target.submit({visibility:'public',updates:[{topic:'$admission',input:{action:'setObservationSource',source:source.logId,policy:null}}]})
    expect((await removed.materialized()).outcome).toBe('accepted')
    expect(target.isMember(candidate.identity.publicKey)).toBe(false)
    await joined.mergeFacts(await target.exportFacts())
    expect(joined.isMember(candidate.identity.publicKey)).toBe(false)
  }finally{await joined.close();await target.close();await source.close()}
})
