import {verifyPublicObservation,verifiedObservationCoverage} from './observation-verifier.js'
import {bytesToHex} from '@chronolog/canonical'
import {canonicalJson,type JsonValue,type SignedOperation} from '@chronolog/protocol'
import {joinObservationCoverage,normalizeObservationCertificate,putObservationCertificate,observationKnowledgeDomain,observationCoverageRelation,type ObservationCertificate,type ObservationVerifierOptions,type ReplayObservationCertificate,readObservationCertificate,observationId,observationKnowledgeContributions} from './observations.js'
import {VerifiedObservationContext} from './observation-context.js'
import {FuelMeter} from './wasm-sandbox.js'
import {readOperationSequenceRoot,readOperationSequenceGenesis,readOperationSequencePage,readOperationSequenceEntry,type OperationSequenceEntry} from './operation-sequence.js'
import {createSequenceObservation} from './observation-sequence-verifier.js'

/** Authenticates original bounded pages; it never reads producer-supplied state. */
export async function readReplaySequenceWitness(certificate:ReplayObservationCertificate,options:ObservationVerifierOptions & {fuelBudget:number}){
  const meter=()=>new FuelMeter(options.fuelBudget),root=await readOperationSequenceRoot(options.cas,certificate.replay.historyRef,meter())
  const genesis=await readOperationSequenceGenesis(options.cas,root,meter())
  const pages=[];let ref=root.head,end=root.count
  while(ref!==null){const page=await readOperationSequencePage(options.cas,ref,{source:root.source,genesisRef:root.genesisRef,end,tail:ref===root.head},meter());pages.unshift(page);ref=page.previous;end=page.start;await new Promise<void>(r=>setTimeout(r,0))}
  const entries:OperationSequenceEntry[]=[]
  for(const page of pages)for(const ref of page.operations){entries.push(await readOperationSequenceEntry(options.cas,ref,meter()));if(entries.length%64===0)await new Promise<void>(r=>setTimeout(r,0))}
  return {genesis,entries}
}
/** Any holder of original witnesses can reconcile a union, with no producer online. */
export async function reconcileReplayObservations(raw:readonly ObservationCertificate[],options:ObservationVerifierOptions & {readonly support?:readonly ObservationCertificate[];readonly observationRefs?:readonly string[];readonly fuelBudget:number;readonly maxMemoryBytes:number}):Promise<ReplayObservationCertificate|null>{
  if(!raw.length)return null
  const certificates=raw.map(normalizeObservationCertificate),support=[...certificates,...(options.support??[]).map(normalizeObservationCertificate)]
  const firstCertificate=certificates[0]!,domain=observationKnowledgeDomain(firstCertificate)
  if(support.some(c=>c.source!==firstCertificate.source))throw new Error('OBSERVATION_SOURCE_MISMATCH')
  if(certificates.some(c=>canonicalJson(c.projection as unknown as JsonValue)!==canonicalJson(firstCertificate.projection as unknown as JsonValue)))throw new Error('OBSERVATION_PARTITION_MISMATCH')
  if(support.some(c=>!observationKnowledgeContributions(c).includes(domain)))throw new Error('OBSERVATION_DOMAIN_MISMATCH')
  const coverages=new Map<string,readonly string[]>(),verdicts:JsonValue[]=[]
  for(const c of support){const verdict=await verifyPublicObservation({...options,ref:await putObservationCertificate(options.cas,c)});coverages.set(observationId(c),verifiedObservationCoverage(verdict));verdicts.push(verdict)}
  const coverageOf=(c:ObservationCertificate)=>coverages.get(observationId(c))??[]
  const required=joinObservationCoverage(support.map(coverageOf)),replayable=support.filter((c):c is ReplayObservationCertificate=>'replay' in c)
  for(const certificate of support) if('outbox' in certificate) {
    const execution=await readObservationCertificate(options.cas,certificate.outbox.executionRef)
    if(!('replay' in execution))throw new Error('OUTBOX_EXECUTION_REQUIRED')
    if(!replayable.some(c=>observationId(c)===observationId(execution)))replayable.push(execution)
  }
  const first=replayable[0]
  if(!first){if(certificates.some(c=>observationCoverageRelation(coverageOf(c),required)==='equal'))return null;throw new Error('OBSERVATION_UNION_WITNESS_UNAVAILABLE')}
  const observationRefs=[...new Set(options.observationRefs??first.replay.observationRefs)].sort()
  const context=VerifiedObservationContext.fromVerifiedVerdicts(support.map(observationId),verdicts)
  if(context.resolve(firstCertificate.source,firstCertificate.projection).status==='sufficient' && canonicalJson(observationRefs)===canonicalJson(first.replay.observationRefs))return null
  const entries=new Map<string,OperationSequenceEntry>();let genesis:Awaited<ReturnType<typeof readReplaySequenceWitness>>['genesis']|undefined
  for(const c of replayable){
    if(c.replay.genesisRef!==first.replay.genesisRef || c.replay.partition!==first.replay.partition)throw new Error('OBSERVATION_UNION_PROFILE_UNSUPPORTED')
    const read=await readReplaySequenceWitness(c,options);genesis=read.genesis
    for(const entry of read.entries){const id=bytesToHex(entry.opId),previous=entries.get(id);if(!previous || bytesToHex(entry.signed.signature)<bytesToHex(previous.signed.signature))entries.set(id,entry)}
  }
  if(required.some(id=>!entries.has(id)))throw new Error('OBSERVATION_UNION_WITNESS_UNAVAILABLE')
  const operations:SignedOperation[]=[...entries.values()].map(e=>e.signed)
  return createSequenceObservation({...options,genesis:genesis!,operations,partition:first.replay.partition,projection:firstCertificate.projection,observationRefs})
}
