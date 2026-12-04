import {expect,it} from 'vitest'
import {createSigningIdentity} from '@chronolog/authority'
import {hexToBytes,bytesToHex,genesisLogId,signOperationCore,type JsonValue} from '@chronolog/protocol'
import {ContentAddressedStore,MemoryBytesStore} from '@chronolog/records'
import {createLogGenesis} from '@chronolog/peer-session'
import {createSequenceObservation,putObservationCertificate,verifyPublicObservation,ReplaySequencePendingError,VerifiedObservationContext,observationContextKey} from '@chronolog/materializer'

it('resumes nested replay one unit at a time and binds cached source prefixes to changed foreign knowledge',async()=>{
  const key=await createSigningIdentity(),store=new MemoryBytesStore(),cas=new ContentAddressedStore({store})
  const a=await createLogGenesis({creator:{publicKey:key.publicKey},privateLog:false,imports:{flag:'export default {reduce(s,tx){return {ok:true,state:tx.payload}}}'},topics:{flag:{module:'flag',initialState:true}}})
  await cas.putManyVerified(a.casNodes)
  const source=bytesToHex(genesisLogId(a.genesis)),projection={kind:'json-path' as const,topic:'flag',path:[]}
  const limits={fuelBudget:1_000_000_000,maxMemoryBytes:256*1024*1024}
  const allowed=await createSequenceObservation({cas,...limits,genesis:a.genesis,operations:[],projection}),allowRef=await putObservationCertificate(cas,allowed)
  const b=await createLogGenesis({creator:{publicKey:key.publicKey},privateLog:false,imports:{read:`export default {query(s,q,ctx){return ctx.observe('${source}',${JSON.stringify(projection)})}}`},topics:{read:{module:'read',initialState:null}}})
  await cas.putManyVerified(b.casNodes)
  const nestedProjection={kind:'query' as const,topic:'read',input:null}
  const old=await createSequenceObservation({cas,...limits,genesis:b.genesis,operations:[],projection:nestedProjection,observationRefs:[allowRef]})
  const ref=await putObservationCertificate(cas,old),cold=new ContentAddressedStore({store})
  let pending=0,verdict:JsonValue|undefined
  for(let work=0;work<100;work++)try{verdict=await verifyPublicObservation({cas:cold,...limits,ref,replayWorkUnits:1});break}catch(error){if(!(error instanceof ReplaySequencePendingError))throw error;pending++}
  expect(pending).toBeGreaterThan(1);expect(verdict).toMatchObject({status:'observation-verified'})
  const revoke=await signOperationCore({version:1,logId:genesisLogId(a.genesis),author:hexToBytes(key.publicKey),authorTimestampMs:1n,operationId:'revoke',nonce:new Uint8Array(16),visibility:'public',updates:[{topic:'flag',input:false}]},key.privateKey)
  const removed=await createSequenceObservation({cas,...limits,genesis:a.genesis,operations:[revoke],projection}),removeRef=await putObservationCertificate(cas,removed)
  const next=await createSequenceObservation({cas,...limits,genesis:b.genesis,operations:[],projection:nestedProjection,observationRefs:[allowRef,removeRef]})
  expect(old.result.value).not.toEqual(next.result.value)
  const joined=await VerifiedObservationContext.verify([ref,await putObservationCertificate(cas,next)],{cas,...limits})
  expect(joined.values[observationContextKey(old.source,nestedProjection)]).toMatchObject({status:'verified',result:next.result})
  await expect(verifyPublicObservation({cas,...limits,ref:await putObservationCertificate(cas,{...next,coverage:{...next.coverage,count:99}})})).rejects.toThrow('OBSERVATION_STATEMENT_MISMATCH')
  await expect(verifyPublicObservation({cas,...limits,ref:await putObservationCertificate(cas,{...next,result:old.result})})).rejects.toThrow('OBSERVATION_STATEMENT_MISMATCH')
})
