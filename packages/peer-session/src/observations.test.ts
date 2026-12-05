import {followObservation} from './sharing.js'
import { signKeyExposure } from '@chronolog/materializer'
import type { AdmissionEvidence } from '@chronolog/authority'
import { afterEach, describe, expect, it } from 'vitest'
import { authorityCommandId, type AuthorityCommand, decodeSignedOperation, verifySignedOperation } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { createLogGenesis } from './genesis.js'
import { openApplicationDevice } from './device.js'
import { createApplicationSession } from './runtime.js'
import { replayBlindHostControl } from './blind-host.js'
import type { ApplicationSession } from './session.js'

const sessions: ApplicationSession[] = []
afterEach(async () => { for (const session of sessions.splice(0)) await session.close() })
const registry = `export default {reduce(state,tx,ctx){if(!ctx.can('administrator'))return {ok:false,code:'admin'};return {ok:true,state:tx.payload}}};`
const dependent = `export default {
  reduce(state,tx,ctx){const o=ctx.query('$observations',{name:'device'});if(!o?.enabled||o.status!=='verified'||o.result?.value!==true)return {ok:false,code:'device_inactive'};return {ok:true,state:tx.payload}},
  query(state){return state}
};`

async function open(privateLog: boolean, source = false) {
  const store = new MemoryBytesStore()
  const device = await openApplicationDevice({store,create:true})
  const created = await createLogGenesis({privateLog,...(source ? {authority:{format:'chronolog-authority/v1' as const,controllers:[device.identity.publicKey],threshold:1}} : {}),
    creator:{publicKey:device.identity.publicKey,wrapKey:device.wrapKey.publicKey,reader:true,writer:true,administrator:true},
    imports: source ? {registry} : {dependent,writable:`export default {reduce(state,tx,ctx){return ctx.can('writer')?{ok:true,state:tx.payload}:{ok:false,code:'writer_required'}},query(state){return state}}`},
    topics: source ? {$registry:{module:'registry',initialState:{active:false}}} : {app:{module:'dependent',initialState:null},other:{module:'writable',initialState:null}},
  })
  const session = await createApplicationSession({device,genesis:created.genesisBytes,casNodes:created.casNodes,
    ...(created.epoch0Key == null ? {} : {epochKeys:new Map([[0,created.epoch0Key]])}),
  })
  sessions.push(session)
  return {session,device,created}
}

async function nativeGrant(source:ApplicationSession,target:string,publicKey:string,wrapKey:string) {
  const command:AuthorityCommand={action:'issue',epoch:'root',grant:{nonce:'12'.repeat(16),publicKey,wrapKey,capabilities:['member'],audiences:[target],outbox:[]}}
  const generation=authorityCommandId(source.logId,command)
  const issued=await source.authority.endorse({operationId:'issue-'+generation,command})
  expect((await issued.operation.materialized()).outcome).toBe('accepted')
  const query={kind:'authorized' as const,generation,publicKey,wrapKey,target,capability:'member'}
  return {generation,command,query,packet:await source.authority.export(query)}
}
async function revoke(source:ApplicationSession,generation:string) {
  return source.authority.endorse({operationId:'revoke-'+generation,command:{action:'revoke',epoch:'root',generation}})
}

describe('session sharing', () => {
  it('does not let structurally wider work options replace the certificate being verified', async () => {
    const source = (await open(false, true)).session, target = (await open(false)).session
    const packet = await source.observations.export({kind:'json-path',topic:'$registry',path:['active']})
    const original = await target.observations.verify(packet)
    expect(original.certificate.result).toEqual({present:true,value:false})
    const forged = {...packet,certificate:{...packet.certificate,result:{present:true as const,value:true}}}
    await expect(target.observations.verify(forged)).rejects.toThrow('OBSERVATION_STATEMENT_MISMATCH')
    // Structural typing permits extra fields on a variable. Previously the final
    // work spread verified the known good ref, then returned this forged statement.
    const widerWork = {replayWorkUnits:1000000,ref:original.id}
    await expect(target.observations.verify(forged,widerWork)).rejects.toThrow('OBSERVATION_STATEMENT_MISMATCH')
    expect((await target.exportFacts()).evidence).toEqual([])
  })

  it('follows recipient-bound disclosures with bounded hydration and releases transport holds on failure',async()=>{
    const source=(await open(false,true)).session,target=(await open(false)).session
    const projection={kind:'json-path' as const,topic:'$registry',path:['active']}
    await source.observations.defineExport({name:'device',projection,recipients:[target.logId],disclosure:'full-replay'})
    await target.observations.connect({name:'device',source:source.logId,projection,exportName:'device'})
    let reads=0,cancels=0,failReads=false
    const bridge=followObservation({source:{onChange:source.onChange.bind(source),observations:{
      prepareExport:async(name,recipient)=>{const packet=await source.observations.prepareExport(name,recipient);return {...packet,casNodes:packet.casNodes.slice(0,1)}},
      readNodes:async hashes=>{reads++;if(failReads)throw new Error('test transport unavailable');return source.observations.readNodes(hashes)},
      releasePrepared:transfer=>source.observations.releasePrepared(transfer),
    }},target:{logId:target.logId,observations:{receiveStep:(packet,options)=>target.observations.receiveStep(packet,options),
      cancelVerification:async token=>{cancels++;return target.observations.cancelVerification(token)},
    }},exportName:'device',onError:()=>{}})
    try{
      await bridge.ready
      expect(reads).toBeGreaterThan(0)
      expect(await source.observations.preparedTransfers()).toEqual([])
      expect(await target.observations.get('device')).toMatchObject({status:'verified',result:{value:false}})
      await source.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$registry',input:{active:true}}]})
      await bridge.sync()
      expect(await target.observations.get('device')).toMatchObject({status:'verified',result:{value:true}})
      await source.observations.withdrawExport('device');await bridge.sync()
      expect(await target.observations.get('device')).toMatchObject({status:'not-permitted',permitted:false,result:null})
      failReads=true
      await source.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$registry',input:{active:false}}]})
      await expect(bridge.sync()).rejects.toThrow('test transport unavailable')
    }finally{await bridge.close()}
    expect(cancels).toBeGreaterThanOrEqual(4)
    expect(await source.observations.preparedTransfers()).toEqual([])
  },30000)

  it('maintains multi-hop replay dependencies through disclosure wrappers and superseded evidence', async () => {
    const authority = await open(false, true), middle = await open(false), target = await open(false)
    target.session.observations.stopMaintenance() // Exercise recipient-only reconciliation explicitly.
    const upstream = { kind: 'json-path' as const, topic: '$registry', path: ['active'] }
    const downstream = { kind: 'json-path' as const, topic: 'app', path: [] }
    await authority.session.submit({ awaitMaterialized: true, updates: [{ topic: '$registry', input: { active: true } }] })
    await middle.session.observations.connect({ name: 'device', source: authority.session.logId, projection: upstream })
    await middle.session.observations.receive(await authority.session.observations.export(upstream))
    await middle.session.submit({ awaitMaterialized: true, updates: [{ topic: 'app', input: true }] })
    await middle.session.observations.defineExport({ name: 'result', projection: downstream, recipients: [target.session.logId], disclosure: 'full-replay' })
    await target.session.observations.connect({ name: 'device', source: middle.session.logId, projection: downstream, exportName: 'result' })
    const initial = await middle.session.observations.share('result', target.session.logId)
    await target.session.observations.receive(initial)
    const written = await target.session.submit({ awaitMaterialized: true, updates: [{ topic: 'app', input: 'derived input' }] })
    expect((await written.materialized()).outcome).toBe('accepted')
    await authority.session.submit({ awaitMaterialized: true, updates: [{ topic: '$registry', input: { active: false } }] })
    const removal = await authority.session.observations.export(upstream)
    // T learns I's revocation before S does. S's old valid computation becomes unusable at T.
    await target.session.observations.receive(removal)
    expect((await target.session.query('app')).value).toBe(null)
    expect(await target.session.observations.get('device')).toMatchObject({ status: 'not-permitted', permitted: false })
    expect(await target.session.observations.reconcile()).toMatchObject({ pending: 0 })
    expect(await target.session.observations.get('device')).toMatchObject({ status: 'verified', result: { value: null } })
    expect((await middle.session.query('app')).value).toBe(true) // Source has not received removal.
    await middle.session.observations.receive(removal)
    // S retains old evidence too: a footprint binds its resolved context, not every raw receipt.
    await target.session.observations.receive(await middle.session.observations.share('result', target.session.logId))
    expect(await target.session.observations.get('device')).toMatchObject({ status: 'verified', result: { value: null } })
    expect((await target.session.query('app')).value).toBe(null)
  })

  it('tracks absent observation reads in a replay footprint', async () => {
    const authority = await open(false, true), middle = await open(false), target = await open(false)
    target.session.observations.stopMaintenance()
    const upstream = { kind: 'json-path' as const, topic: '$registry', path: ['active'] }
    const downstream = { kind: 'json-path' as const, topic: 'app', path: [] }
    await middle.session.observations.connect({ name: 'device', source: authority.session.logId, projection: upstream })
    const attempt = await middle.session.submit({ awaitMaterialized: true, updates: [{ topic: 'app', input: true }] })
    expect((await attempt.materialized()).outcome).toBe('rejected')
    await target.session.observations.connect({ name: 'device', source: middle.session.logId, projection: downstream })
    await target.session.observations.receive(await middle.session.observations.export(downstream))
    expect(await target.session.observations.get('device')).toMatchObject({ status: 'verified', result: { value: null } })
    await authority.session.submit({ awaitMaterialized: true, updates: [{ topic: '$registry', input: { active: true } }] })
    await target.session.observations.receive(await authority.session.observations.export(upstream))
    expect(await target.session.observations.get('device')).toMatchObject({ status: 'reconciling' })
    expect(await target.session.observations.reconcile()).toMatchObject({ pending: 0 })
    expect(await target.session.observations.get('device')).toMatchObject({ status: 'verified', result: { value: true } })
  })

  it('retains exact historically eligible operations while a recipient replays their revoked effects', async () => {
    const authority=await open(false,true),middle=await open(false),target=await open(false)
    target.session.observations.stopMaintenance()
    const device=await openApplicationDevice({store:new MemoryBytesStore(),create:true})
    const publicKey=device.identity.publicKey,wrapKey=device.wrapKey.publicKey
    const grant=await nativeGrant(authority.session,middle.session.logId,publicKey,wrapKey)
    await middle.session.authority.trust({source:authority.session.logId,writer:true})
    await middle.session.observations.receive(grant.packet)
    const admitted=await middle.session.admitMember({observed:{source:authority.session.logId,generation:grant.generation},publicKey,wrapKey})
    expect(await admitted.materialized()).toMatchObject({outcome:'accepted'})
    const member=await createApplicationSession({device,genesis:middle.created.genesisBytes,casNodes:middle.created.casNodes})
    sessions.push(member)
    await member.mergeFacts(await middle.session.exportFacts())
    const written=await member.submit({awaitMaterialized:true,updates:[{topic:'other',input:true}]})
    expect(await written.materialized()).toMatchObject({outcome:'accepted'})
    await middle.session.mergeFacts(await member.exportFacts())
    const projection={kind:'json-path' as const,topic:'other',path:[]}
    await target.session.observations.connect({name:'device',source:middle.session.logId,projection})
    const initial=await middle.session.observations.export(projection)
    await target.session.observations.receive(initial)
    expect(await target.session.observations.get('device')).toMatchObject({status:'verified',result:{value:true}})
    await revoke(authority.session,grant.generation)
    await target.session.observations.receive(await authority.session.authority.export(grant.query))
    expect(await target.session.observations.reconcile()).toMatchObject({pending:0})
    expect(await target.session.observations.get('device')).toMatchObject({status:'verified',result:{value:null}})
    expect((await middle.session.query('other')).value).toBe(true)
    // Historical eligibility is independently replayed on a cold receiving peer.
    const cold=await createApplicationSession({device:await openApplicationDevice({store:new MemoryBytesStore(),create:true}),genesis:target.created.genesisBytes,casNodes:target.created.casNodes})
    sessions.push(cold);cold.observations.stopMaintenance()
    await cold.mergeFacts(await target.session.exportFacts())
    expect(await cold.observations.get('device')).toMatchObject({status:'verified',result:{value:null}})
  })

  it.each([false,true])('syncs maintained evidence and replays after removal (private target: %s)', async privateLog => {
    const source = await open(false,true), target = await open(privateLog)
    const projection = {kind:'json-path' as const,topic:'$registry',path:['active']}
    await source.session.submit({visibility:'public',awaitMaterialized:true,authorTimestampMs:10n,updates:[{topic:'$registry',input:{active:true}}]})
    const connection = await target.session.observations.connect({name:'device',source:source.session.logId,projection})
    expect((await connection.materialized()).outcome).toBe('accepted')
    await target.session.observations.receive(await source.session.observations.export(projection))
    expect(await target.session.observations.get('device')).toMatchObject({status:'verified',result:{present:true,value:true}})
    const op = await target.session.submit({visibility:privateLog?'encrypted':'public',awaitMaterialized:true,updates:[{topic:'app',input:'provisional'}]})
    expect((await op.materialized()).outcome).toBe('accepted')
    await source.session.submit({visibility:'public',awaitMaterialized:true,authorTimestampMs:20n,updates:[{topic:'$registry',input:{active:false}}]})
    const packet = await source.session.observations.export(projection)
    await target.session.observations.receive(packet)
    expect(await target.session.observations.get('device')).toMatchObject({status:'verified',result:{value:false}})
    expect((await target.session.query('app')).value).toBe(null)

    const facts = await target.session.exportFacts({includePrivateCas:true})
    expect(facts.evidence.filter(e=>e.kind==='observation')).toHaveLength(2)
    const cold = await createApplicationSession({device:await openApplicationDevice({store:new MemoryBytesStore(),create:true}),genesis:target.created.genesisBytes,casNodes:target.created.casNodes,
      ...(target.created.epoch0Key == null ? {} : {epochKeys:new Map([[0,target.created.epoch0Key]])})})
    sessions.push(cold)
    await cold.mergeFacts(facts)
    expect((await cold.query('app')).value).toBe(null)
    expect(cold.revision().digest).toBe(target.session.revision().digest)
    const {genesis} = target.session
    const blind = await replayBlindHostControl({genesis,publicOps:await Promise.all(facts.publicOps.map(raw=>verifySignedOperation(decodeSignedOperation(raw)))),publicCasNodes:facts.casNodes.filter(n=>n.partition==='public'),evidence:facts.evidence})
    expect(blind.topics.$observations).toEqual(target.session.topic('$observations'))
    expect(blind.pendingDependencies).toEqual([])
  })
  it('checks source full-replay consent separately and propagates export withdrawal', async () => {
    const source = await open(false,true), target = await open(false)
    const projection = {kind:'json-path' as const,topic:'$registry',path:['active']}
    await source.session.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$registry',input:{active:true}}]})
    const definition = await source.session.observations.defineExport({name:'device',projection,recipients:[target.session.logId],disclosure:'full-replay'})
    expect((await definition.materialized()).outcome).toBe('accepted')
    const connection = await target.session.observations.connect({name:'device',source:source.session.logId,projection,exportName:'device'})
    expect((await connection.materialized()).outcome).toBe('accepted')
    await expect(source.session.observations.share('device','a'.repeat(64))).rejects.toThrow('OBSERVATION_DISCLOSURE_DENIED')
    await target.session.observations.receive(await source.session.observations.share('device',target.session.logId))
    expect(await target.session.observations.get('device')).toMatchObject({status:'verified',permitted:true,result:{value:true}})
    await source.session.observations.withdrawExport('device')
    await target.session.observations.receive(await source.session.observations.share('device',target.session.logId))
    expect(await target.session.observations.get('device')).toMatchObject({status:'not-permitted',permitted:false,result:null})
    // Withdrawal revokes reliance; it cannot erase previously shared replay material.
    expect((await target.session.exportFacts()).evidence.filter(e=>e.kind==='observation')).toHaveLength(2)
  })

  it('admits a scoped device by replay and retracts its writes when its grant is revoked', async () => {
    const source=await open(false,true),target=await open(true);
    const newcomer=await openApplicationDevice({store:new MemoryBytesStore(),create:true});
    const publicKey=newcomer.identity.publicKey;
    const wrapKey=newcomer.wrapKey.publicKey;
    const grant=await nativeGrant(source.session,target.session.logId,publicKey,wrapKey),{generation}=grant;
    const policy=await target.session.authority.trust({source:source.session.logId,writer:true});
    expect((await policy.materialized()).outcome).toBe('accepted');
    await target.session.observations.receive(grant.packet);
    const admission=await target.session.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$admission',input:{action:'admitObserved',source:source.session.logId,generation,member:{publicKey,wrapKey}}}]});
    expect(await admission.materialized()).toMatchObject({outcome:'accepted'});
    expect((await target.session.query('$admission',{kind:'can',capability:'writer',actor:publicKey})).value).toBe(true);
    const member=await createApplicationSession({device:newcomer,genesis:target.created.genesisBytes,casNodes:target.created.casNodes,epochKeys:new Map([[0,target.created.epoch0Key!]])});
    sessions.push(member);
    await member.mergeFacts(await target.session.exportFacts({includePrivateCas:true}));
    const op=await member.submit({visibility:'encrypted',awaitMaterialized:true,updates:[{topic:'other',input:1}]});
    expect((await op.materialized()).outcome).toBe('accepted');
    await target.session.mergeFacts(await member.exportFacts({includePrivateCas:true}));
    expect((await target.session.query('other')).value).toBe(1);
    await revoke(source.session,generation);
    // Knowledge of newer source history invalidates every older projection from that source.
    await target.session.observations.receive(await source.session.observations.export({kind:'json-path',topic:'$registry',path:[]}));
    expect((await target.session.query('$admission',{kind:'can',capability:'writer',actor:publicKey})).value).toBe(false);
    await target.session.observations.reconcile();
    expect((await target.session.query('$admission',{kind:'members',publicKeys:[publicKey]})).value).toMatchObject({[publicKey]:{reader:false}});
    const reused=(await source.session.authority.endorse({operationId:'reused-issue',command:grant.command})).operation;
    expect((await reused.materialized()).outcome).toBe('rejected');
    expect((await target.session.query('other')).value).toBe(null);
  });

  it('keeps source-device removal effective after the same signing key is readmitted', async () => {
    const source=await open(false,true),target=await open(false);
    const admin=await openApplicationDevice({store:new MemoryBytesStore(),create:true});
    await source.session.admitMember({publicKey:admin.identity.publicKey,wrapKey:admin.wrapKey.publicKey,reader:true,writer:true,administrator:true});
    const grant=await nativeGrant(source.session,target.session.logId,'a'.repeat(3904),'b'.repeat(2368));
    expect(grant.packet.certificate.result.value).toBe(true);
    const rotation=await source.session.authority.endorse({operationId:'rotate-controller',command:{action:'rotate',epoch:'root',nonce:'34'.repeat(16),policy:{controllers:[admin.identity.publicKey],threshold:1},carry:[]}});
    expect((await rotation.operation.materialized()).outcome).toBe('accepted');
    const survivor=await createApplicationSession({device:admin,genesis:source.created.genesisBytes,casNodes:source.created.casNodes});sessions.push(survivor);
    await survivor.mergeFacts(await source.session.exportFacts());
    await survivor.removeMember(source.device.identity.publicKey);
    expect((await survivor.authority.export(grant.query)).certificate.result.value).toBe(false);
    await survivor.admitMember({publicKey:source.device.identity.publicKey,wrapKey:source.device.wrapKey.publicKey,reader:true,writer:true,administrator:true});
    expect((await survivor.authority.export(grant.query)).certificate.result.value).toBe(false);
  });

  it('rejects classical recipient keys and the removed parallel wrapping identity in source grants', async () => {
    const source = await open(false, true)
    const recipient = { publicKey: source.device.identity.publicKey, wrapKey: source.device.wrapKey.publicKey }
    const invalid: Record<string, string>[] = [
      { ...recipient, publicKey: 'aa'.repeat(32) },
      { ...recipient, wrapKey: 'bb'.repeat(32) },
      { ...recipient, pqWrapKey: recipient.wrapKey },
    ]
    for (const keys of invalid) {
      const op = await source.session.submit({ visibility: 'public', awaitMaterialized: true, updates: [{
        topic: '$authority', input: { command: 'endorse', arguments: {command: {action:'issue',epoch:'root',grant:{nonce:'12'.repeat(16),capabilities:['member'],audiences:[source.session.logId],outbox:[],...keys}}} },
      }] })
      expect(await op.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'authority:invalid' })
    }
  })

  it('retains independently authenticated key exposure after the granting operation is absent', async () => {
    const target=await open(true)
    const key=new Uint8Array(32).fill(42), removed='a'.repeat(3904)
    await target.session.rotateEpoch({newEpochKey:key})
    const evidence=signKeyExposure(target.session.logId,'default',key,{publicKey:removed,wrapKey:'b'.repeat(2368)}) as unknown as AdmissionEvidence
    await target.session.mergeFacts({publicOps:[],encryptedEnvelopes:[],casNodes:[],retentions:[],evidence:[evidence]})
    expect(await target.session.keysNeedsRotation()).toMatchObject({needsRotation:true,staleMembers:[removed],staleGroups:['default']})
    await target.session.rotateEpoch({newEpochKey:new Uint8Array(32).fill(43)})
    expect((await target.session.keysNeedsRotation()).needsRotation).toBe(false)
    expect((await target.session.exportFacts()).evidence).toContainEqual(evidence)
    // Reusing a compromised commitment cannot erase the exposure obligation.
    await target.session.rotateEpoch({newEpochKey:key})
    expect((await target.session.keysNeedsRotation()).needsRotation).toBe(true)
  })

  it('records removed historical recipients without requiring a current wrapping key', async () => {
    const target=await open(true)
    const removed=await openApplicationDevice({store:new MemoryBytesStore(),create:true})
    const exposedKey=new Uint8Array(32).fill(91)
    try {
      await target.session.rotateEpoch({newEpochKey:exposedKey})
      await target.session.admitMember({publicKey:removed.identity.publicKey,wrapKey:removed.wrapKey.publicKey,reader:true})
      await target.session.removeMember(removed.identity.publicKey)
      expect(target.session.member(removed.identity.publicKey)).toBeNull()
      await expect(target.session.recordKeyExposures()).resolves.toBeUndefined()
      const exposures=(await target.session.exportFacts()).evidence.filter(e=>e.kind==='key-exposure')
      expect(exposures.some(e=>{
        const recipient=(e.payload as {recipient?:{publicKey?:string;wrapKey?:string}}).recipient
        return recipient?.publicKey===removed.identity.publicKey && recipient.wrapKey===undefined
      })).toBe(true)
      // Recording an old exposure neither readmits its holder nor grants a fresh epoch.
      expect(target.session.isReader(removed.identity.publicKey)).toBe(false)
      expect((await target.session.keysNeedsRotation()).needsRotation).toBe(false)
      await expect(target.session.groups.addMember('default',removed.identity.publicKey)).rejects.toThrow('GROUP_MEMBER_WRAP_KEY_MISSING')
      await target.session.rotateEpoch({newEpochKey:exposedKey})
      expect(await target.session.keysNeedsRotation()).toMatchObject({needsRotation:true,staleMembers:[removed.identity.publicKey],staleGroups:['default']})
    } finally { await removed.close() }
  })

  it('retires generic epoch-conditioned custodians and excludes their compromised keys from later rotations', async () => {
    const source=await open(true,true),target=await open(true)
    await source.session.rotateEpoch({newEpochKey:new Uint8Array(32).fill(82)})
    const custodian=await openApplicationDevice({store:new MemoryBytesStore(),create:true})
    const projection={kind:'query' as const,topic:'$keys',input:{kind:'currentEpoch',group:'default'}}
    await source.session.observations.defineExport({name:'custody',projection,recipients:[target.session.logId],disclosure:'full-replay'})
    const packet=await source.session.observations.share('custody',target.session.logId)
    await target.session.observations.receive(packet)
    const expected=packet.certificate.result.value!
    expect(expected).toMatchObject({group:'default',epoch:0,rotateOnRemove:true})
    const admitted=await target.session.admitMember({publicKey:custodian.identity.publicKey,wrapKey:custodian.wrapKey.publicKey,reader:true,writer:false,
      observation:{source:source.session.logId,projection,expected,exportName:'custody'}})
    expect((await admitted.materialized()).outcome).toBe('accepted')
    expect(target.session.isReader(custodian.identity.publicKey)).toBe(true)
    // Generic maintained membership does not need an observationSources device policy.
    const exposures=(await target.session.exportFacts()).evidence.filter(e=>e.kind==='key-exposure')
    expect(exposures.some(e=>(e.payload as {recipient?:{publicKey?:string}}).recipient?.publicKey===custodian.identity.publicKey)).toBe(true)
    await source.session.rotateEpoch({newEpochKey:new Uint8Array(32).fill(83)})
    await target.session.observations.receive(await source.session.observations.share('custody',target.session.logId))
    expect(target.session.isReader(custodian.identity.publicKey)).toBe(false)
    expect(await target.session.keysNeedsRotation()).toMatchObject({needsRotation:true,staleMembers:[custodian.identity.publicKey]})
    await target.session.rotateEpoch({newEpochKey:new Uint8Array(32).fill(84)})
    const grants=(await target.session.query('$keys',{member:custodian.identity.publicKey})).value as {currentEpoch:number;memberEpochs:Record<string,unknown>}
    expect(grants.memberEpochs).not.toHaveProperty(String(grants.currentEpoch))
    // The superseded true certificate never restores a retired custody key.
    await target.session.observations.receive(packet)
    expect(target.session.isReader(custodian.identity.publicKey)).toBe(false)
    await custodian.close()
  })

})
