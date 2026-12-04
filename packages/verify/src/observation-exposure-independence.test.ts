import {afterEach,expect,it} from 'vitest'
import {createApplicationSession,createLogGenesis,MemoryBytesStore,openApplicationDevice,type ApplicationSession} from '@chronolog/peer-session'
import {createObservationCertificate,createReplayCheckpoint} from '@chronolog/materializer'
import {canonicalJson,type JsonValue} from '@chronolog/protocol'
import {signKeyExposure,verifiedKeyExposures} from '../../materializer/src/key-exposure.js'
import type {AdmissionEvidence} from '@chronolog/authority'

const sessions:ApplicationSession[]=[]
afterEach(async()=>{for(const session of sessions.splice(0))await session.close()})

it('keeps canonical exposure bytes identical across direct and encoded evidence transport',()=>{
  const exposure=signKeyExposure('11'.repeat(32),'default',new Uint8Array(32).fill(7),{publicKey:'22'.repeat(1952),wrapKey:'33'.repeat(1184)})
  const encoded=JSON.parse(canonicalJson(exposure as unknown as JsonValue)) as AdmissionEvidence
  expect(JSON.stringify(verifiedKeyExposures([encoded],'11'.repeat(32)))).toBe(JSON.stringify(verifiedKeyExposures([exposure as unknown as AdmissionEvidence],'11'.repeat(32))))
})

it('exports exposure-independent queries but rejects even caught nested reads at producer and verifier',async()=>{
  const device=await openApplicationDevice({store:new MemoryBytesStore(),create:true})
  const created=await createLogGenesis({privateLog:false,creator:{publicKey:device.identity.publicKey},imports:{app:`export default {
    reduce(s,tx){return {ok:true,state:tx.payload}},
    query(s,q,ctx){if(q?.kind==='nested')return ctx.query('app',{kind:'exposure'});if(q?.kind==='exposure'){try{return ctx.keyExposures('default','${'44'.repeat(32)}','${'55'.repeat(1952)}').length}catch{return 0}}return s}
  }`},topics:{app:{module:'app',initialState:{safe:true}}}})
  const source=await createApplicationSession({device,genesis:created.genesisBytes,casNodes:created.casNodes})
  sessions.push(source);source.observations.stopMaintenance()
  const evidence=signKeyExposure(source.logId,'default',new Uint8Array(32).fill(9),{publicKey:device.identity.publicKey,wrapKey:device.wrapKey.publicKey}) as unknown as AdmissionEvidence
  await source.mergeFacts({publicOps:[],encryptedEnvelopes:[],casNodes:[],retentions:[],evidence:[evidence]})
  const safe=await source.observations.export({kind:'query',topic:'app',input:null})
  expect((await source.observations.verify(safe)).certificate.result).toEqual({present:true,value:{safe:true}})
  const projection={kind:'query' as const,topic:'app',input:{kind:'nested'}}
  await expect(source.observations.export(projection)).rejects.toThrow('OBSERVATION_EXPOSURE_DEPENDENCY_UNSUPPORTED')
  // An adversary can omit the SDK guard and construct a self-consistent replay
  // with no exposure facts. Independent verification still rejects that profile.
  const checkpoint=await createReplayCheckpoint({genesis:created.genesis,cas:source.cas,inputs:[],signedOperation:async()=>null})
  await expect(createObservationCertificate(checkpoint.derivation,projection,{cas:source.cas})).rejects.toThrow('OBSERVATION_EXPOSURE_DEPENDENCY_UNSUPPORTED')
  if(!('replay' in safe.certificate))throw new Error('test expected replay certificate')
  const certificate={...safe.certificate,projection,result:{present:true,value:0}}
  await expect(source.observations.verify({certificate,casNodes:[]})).rejects.toThrow('OBSERVATION_EXPOSURE_DEPENDENCY_UNSUPPORTED')
})
