import {expect,it} from 'vitest'
import {createSigningIdentity} from '@chronolog/authority'
import {bytesToHex,hexToBytes} from '@chronolog/canonical'
import {genesisLogId,signOperationCore,verifySignedOperation,type SignedOperation} from '@chronolog/protocol'
import {ContentAddressedStore,MemoryBytesStore} from '@chronolog/records'
import {createLogGenesis} from '../../peer-session/src/genesis.js'
import {TopicKernel} from './kernel.js'
import {putOperationSequence} from './operation-sequence.js'
import {ReplaySequenceVerifier} from './replay-sequence.js'
import {VerifiedObservationContext} from './observation-context.js'

it('segmented execution matches complete cold replay and authenticates late earlier input',async()=>{
  const key=await createSigningIdentity(),cas=new ContentAddressedStore({store:new MemoryBytesStore()})
  const created=await createLogGenesis({creator:{publicKey:key.publicKey,reader:true,writer:true,administrator:true},privateLog:false,
    imports:{counter:'export default {reduce(state,tx){return {ok:true,state:state+tx.payload}}}'},topics:{counter:{module:'counter',initialState:0}}})
  await cas.putManyVerified(created.casNodes)
  const source=bytesToHex(genesisLogId(created.genesis))
  const sign=async(n:number)=>signOperationCore({version:1,logId:hexToBytes(source),author:hexToBytes(key.publicKey),authorTimestampMs:BigInt(n),operationId:'op'+n,nonce:new Uint8Array(16),visibility:'public',updates:[{topic:'counter',input:n}]},key.privateKey)
  const signed=await Promise.all([2,4,6].map(sign))
  const verify=async(ops:typeof signed)=>{
    const sequence=await putOperationSequence(cas,created.genesis,ops)
    const cursor=new ReplaySequenceVerifier({cas,...sequence,source,partition:'log',observationContext:VerifiedObservationContext.fromVerifiedVerdicts([],[]),fuelBudget:1_000_000_000,maxMemoryBytes:256*1024*1024})
    let steps=0;while(!await cursor.step()){if(++steps>100)throw new Error('test cursor failed to complete')}
    return cursor
  }
  const first=await verify(signed),warm=await verify(signed),late=await sign(3)
  const all=[...signed,late],revised=await verify(all),cold=new TopicKernel({genesis:created.genesis,cas})
  try{
    expect(first.kernel.topic('counter')).toBe(12)
    expect(warm.kernel.revision('local').stateRoot).toEqual(first.kernel.revision('local').stateRoot)
    expect(warm.kernel.revision('local').historyDigest).toEqual(first.kernel.revision('local').historyDigest)
    await cold.materialize(await Promise.all(all.map(verifySignedOperation)))
    expect(revised.kernel.revision('local').stateRoot).toBe(cold.revision('local').stateRoot)
    expect(revised.kernel.revision('local').historyDigest).toBe(cold.revision('local').historyDigest)
  }finally{first.dispose();warm.dispose();revised.dispose();cold.dispose()}
})

it('exports and independently verifies revocation beyond 1024 operations with compact coverage and resumable cold work',async()=>{
  const {createSequenceObservation}=await import('./observation-sequence-verifier.js')
  const {putObservationCertificate,normalizeObservationCertificate}=await import('./observations.js')
  const {verifyPublicObservation,verifiedObservationCoverage}=await import('./observation-verifier.js')
  const {ReplaySequencePendingError}=await import('./replay-sequence.js')
  const key=await createSigningIdentity(),store=new MemoryBytesStore(),cas=new ContentAddressedStore({store})
  const created=await createLogGenesis({creator:{publicKey:key.publicKey,reader:true,writer:true,administrator:true},privateLog:false,
    imports:{status:'export default {reduce(state,tx){return {ok:true,state:tx.payload}}}'},topics:{status:{module:'status',initialState:true}}})
  await cas.putManyVerified(created.casNodes)
  const source=bytesToHex(genesisLogId(created.genesis))
  const sign=async(n:number,value:boolean)=>signOperationCore({version:1,logId:hexToBytes(source),author:hexToBytes(key.publicKey),authorTimestampMs:BigInt(n),operationId:'op'+n,nonce:new Uint8Array(16),visibility:'public',updates:[{topic:'status',input:value}]},key.privateKey)
  const operations=[]
  for(let n=1;n<=1025;n++)operations.push(await sign(n,true))
  const opts={genesis:created.genesis,cas,fuelBudget:1_000_000_000,maxMemoryBytes:256*1024*1024,projection:{kind:'json-path' as const,topic:'status',path:[]}}
  const before=await createSequenceObservation({...opts,operations})
  const revoke=await sign(1026,false),after=await createSequenceObservation({...opts,operations:[...operations,revoke]})
  expect(before.result.value).toBe(true);expect(after.result.value).toBe(false)
  expect(after.coverage.count).toBe(1026)
  expect(JSON.stringify(after).length).toBeLessThan(1500)
  expect(()=>normalizeObservationCertificate({...after,coverage:{...after.coverage,count:1025},replay:{drvRef:'not-accepted'}})).toThrow()
  const ref=await putObservationCertificate(cas,after),cold=new ContentAddressedStore({store})
  let pending=0,verdict
  for(;;){try{verdict=await verifyPublicObservation({...opts,cas:cold,ref,replayWorkUnits:32});break}catch(error){if(!(error instanceof ReplaySequencePendingError))throw error;pending++}}
  expect(pending).toBeGreaterThan(1)
  expect(verifiedObservationCoverage(verdict)).toHaveLength(1026)
  const warm=await verifyPublicObservation({...opts,ref})
  expect(warm).toEqual(verdict)
  const context=await VerifiedObservationContext.verify([await putObservationCertificate(cas,before),ref],opts)
  expect(context.resolve(source,opts.projection).sufficient.map(c=>c.result.value)).toEqual([false])
},180_000)

it('reconstructs collected local prefix execution pages from retained originals',async()=>{
  const {parseCasRef}=await import('@chronolog/records')
  const key=await createSigningIdentity(),cas=new ContentAddressedStore({store:new MemoryBytesStore()})
  const created=await createLogGenesis({creator:{publicKey:key.publicKey},privateLog:false,
    imports:{counter:'export default {reduce(state){return {ok:true,state:state+1}}}'},topics:{counter:{module:'counter',initialState:0}}})
  await cas.putManyVerified(created.casNodes)
  const source=bytesToHex(genesisLogId(created.genesis)),signed:SignedOperation[]=[]
  for(let n=1;n<=65;n++)signed.push(await signOperationCore({version:1,logId:hexToBytes(source),author:hexToBytes(key.publicKey),authorTimestampMs:BigInt(n),operationId:'op'+n,nonce:new Uint8Array(16),visibility:'public',updates:[{topic:'counter',input:null}]},key.privateKey))
  const verify=async(operations:typeof signed)=>{
    const sequence=await putOperationSequence(cas,created.genesis,operations),cursor=new ReplaySequenceVerifier({cas,...sequence,source,partition:'log',observationContext:VerifiedObservationContext.fromVerifiedVerdicts([],[]),fuelBudget:1_000_000_000,maxMemoryBytes:256*1024*1024})
    let steps=0;while(!await cursor.step())if(++steps>1000)throw new Error('test progress failure')
    return cursor
  }
  const first=await verify(signed.slice(0,64));expect(first.kernel.topic('counter')).toBe(64);first.dispose()
  const complete=await putOperationSequence(cas,created.genesis,signed)
  expect((await cas.collectGarbage([parseCasRef(complete.historyRef)],{spareRecent:false})).deleted).toBeGreaterThan(0)
  const recovered=await verify(signed)
  try{expect(recovered.kernel.topic('counter')).toBe(65)}finally{recovered.dispose()}
})
