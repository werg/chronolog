import {bytesToHex,canonicalJson,genesisLogId,type JsonValue,type LogGenesis,type SignedOperation} from '@chronolog/protocol'
import type {ContentAddressedStore} from '@chronolog/records'
import {ReplaySequenceVerifier,ReplaySequencePendingError,type ReplaySequenceOptions} from './replay-sequence.js'
import {VerifiedObservationContext} from './observation-context.js'
import {normalizeObservationProjection,normalizeObservationCertificate,observationId,type ObservationProjection,type ReplayObservationCertificate} from './observations.js'
import {putOperationSequence} from './operation-sequence.js'
import {jsonDigest} from './json-tree.js'
import type {QuickJsSandboxOptions} from './quickjs-sandbox.js'

const cursors=new WeakMap<ContentAddressedStore,Map<string,ReplaySequenceVerifier>>()
/** Each turn does a bounded authentication/reducer/query unit. Continuations and
 * prefix receipts are local capabilities, never serialized remote state. */
type ProjectionOptions=ReplaySequenceOptions & {readonly projection:ObservationProjection;readonly maxWorkUnits?:number}
const locks=new WeakMap<ContentAddressedStore,Map<string,Promise<void>>>()
export async function computeSequenceProjection(options:ProjectionOptions){
  const key=options.historyRef+':'+options.observationContext.digest
  let map=locks.get(options.cas);if(!map){map=new Map();locks.set(options.cas,map)}
  const before=map.get(key)??Promise.resolve();let release!:()=>void
  const held=new Promise<void>(resolve=>{release=resolve});map.set(key,held)
  await before
  try{return await computeSequenceProjectionNow(options)}finally{release();if(map.get(key)===held)map.delete(key)}
}
async function computeSequenceProjectionNow(options:ProjectionOptions) {
  const units=options.maxWorkUnits??Number.MAX_SAFE_INTEGER
  if(!Number.isSafeInteger(units)||units<1)throw new Error('REPLAY_SEQUENCE_WORK_LIMIT_INVALID')
  const key=canonicalJson({history:options.historyRef,genesis:options.genesisRef,source:options.source,scope:options.scope,context:options.observationContext.digest,
    eligibility:jsonDigest([...options.eligibleOperations??[]].sort()).hash,fuel:options.fuelBudget,memory:options.maxMemoryBytes})
  let map=cursors.get(options.cas);if(!map){map=new Map();cursors.set(options.cas,map)}
  let cursor=map.get(key)
  if(!cursor){cursor=new ReplaySequenceVerifier(options);map.set(key,cursor);while(map.size>8){const first=map.keys().next().value!;map.get(first)!.dispose();map.delete(first)}}
  for(let work=0;work<units;work++){
    if(await cursor.step()){
      try {
        const result=await cursor.project(options.projection),computed={result,coverage:cursor.coverage,authorityCoverage:cursor.authorityCoverage,footprint:cursor.footprint}
        if(map.get(key)===cursor)map.delete(key)
        cursor.dispose()
        return computed
      }catch(error){if(!cursor.recoverMissingCache(error))throw error}
    }
    await new Promise<void>(resolve=>setTimeout(resolve,0))
  }
  throw new ReplaySequencePendingError(options.historyRef)
}
export interface CreateSequenceObservationOptions {
  readonly genesis:LogGenesis
  readonly operations:readonly SignedOperation[]
  readonly projection:ObservationProjection
  readonly scope?:'state'|'control'
  readonly observationRefs?:readonly string[]
  readonly eligibilityRefs?:readonly string[]
  readonly cas:ContentAddressedStore
  readonly verificationCas?:ContentAddressedStore
  readonly sandboxOptions?:QuickJsSandboxOptions
  readonly fuelBudget:number
  readonly maxMemoryBytes:number
  readonly maxWorkUnits?:number
}
export async function createSequenceObservation(options:CreateSequenceObservationOptions):Promise<ReplayObservationCertificate>{
  const sequence=await putOperationSequence(options.cas,options.genesis,options.operations)
  const cas=options.verificationCas??options.cas,source=bytesToHex(genesisLogId(options.genesis)),projection=normalizeObservationProjection(options.projection)
  const observationRefs=[...new Set(options.observationRefs??[])].sort(),eligibilityRefs=[...new Set(options.eligibilityRefs??[])].sort()
  const context=await VerifiedObservationContext.verify(observationRefs,{...options,cas})
  const eligibleOperations=new Set<string>()
  const {verifyPublicObservation,verifiedObservationCoverage}=await import('./observation-verifier.js')
  for(const ref of eligibilityRefs){
    const verdict=await verifyPublicObservation({...options,cas,ref}) as Record<string,JsonValue>
    const c=normalizeObservationCertificate(verdict.certificate)
    if(c.source!==source || (!('replay' in c) && !('authority' in c) && !('native' in c && c.result.present)))throw new Error('OBSERVATION_ELIGIBILITY_SCOPE_MISMATCH')
    for(const id of verifiedObservationCoverage(verdict))eligibleOperations.add(id)
  }
  const computed=await computeSequenceProjection({...options,cas,...sequence,source,scope:options.scope??'state',observationContext:context,eligibleOperations,projection})
  if([...eligibleOperations].some(id=>!computed.coverage.includes(id)))throw new Error('OBSERVATION_ELIGIBILITY_SCOPE_MISMATCH')
  const certificate=normalizeObservationCertificate({format:'chronolog-observation/v1',source,replay:{profile:'operation-sequence/v1',genesisRef:sequence.genesisRef,historyRef:sequence.historyRef,scope:options.scope??'state',observationRefs},projection,
    ...(eligibilityRefs.length?{eligibilityRefs}:{}),coverage:{sequence:sequence.historyRef,count:sequence.count},result:computed.result}) as ReplayObservationCertificate
  observationId(certificate)
  return certificate
}

/** Reprojects the exact independently verified sequence/context; policy statements
 * share computation provenance without accepting a producer-supplied state cache. */
export async function reprojectSequenceObservation(certificate:ReplayObservationCertificate,projection:ObservationProjection,options:{cas:ContentAddressedStore;verificationCas?:ContentAddressedStore;fuelBudget:number;maxMemoryBytes:number;sandboxOptions?:QuickJsSandboxOptions}):Promise<ReplayObservationCertificate>{
  const {verifyPublicObservation,verifiedObservationCoverage}=await import('./observation-verifier.js')
  const {putObservationCertificate}=await import('./observations.js')
  const cas=options.verificationCas??options.cas,ref=await putObservationCertificate(options.cas,certificate)
  await verifyPublicObservation({...options,cas,ref})
  const context=await VerifiedObservationContext.verify(certificate.replay.observationRefs,{...options,cas}),eligibleOperations=new Set<string>()
  for(const ref of certificate.eligibilityRefs??[])for(const id of verifiedObservationCoverage(await verifyPublicObservation({...options,cas,ref})))eligibleOperations.add(id)
  const computed=await computeSequenceProjection({...options,cas,...certificate.replay,source:certificate.source,observationContext:context,eligibleOperations,projection})
  return normalizeObservationCertificate({...certificate,projection,result:computed.result}) as ReplayObservationCertificate
}
