import {bytesToHex, canonicalJson, decodeLogGenesis, genesisLogId, queryAuthority, replayAuthority, type AuthorityQuery, type LogGenesis, type SignedOperation} from '@chronolog/protocol'
import type {ContentAddressedStore} from '@chronolog/records'
import {readReplaySequenceWitness} from './observation-reconcile.js'
import type {OperationSequenceEntry} from './operation-sequence.js'
import {putAuthoritySequence,verifyAuthoritySequence} from './authority-sequence.js'
import {FuelMeter} from './wasm-sandbox.js'
import {normalizeObservationCertificate, type AuthorityObservationCertificate,type ObservationCertificate} from './observations.js'

/** Complete disclosed authority subsequence; no reducer, individual attestor or application state. */
export async function verifyAuthorityObservation(c:AuthorityObservationCertificate, options:{readonly cas:ContentAddressedStore;readonly fuelBudget:number;readonly fuel?:FuelMeter;readonly authorityWorkUnits?:number},derive=false):Promise<AuthorityObservationCertificate> {
  const replay=await verifyAuthoritySequence(options.cas,c.authority.historyRef,options.fuelBudget,options.authorityWorkUnits)
  if(replay.source!==c.source || replay.genesisRef!==c.authority.genesisRef)throw new Error('OBSERVATION_SOURCE_MISMATCH')
  const result={present:true as const,value:queryAuthority(replay.view,c.source,c.projection.query)}
  if(c.coverage.sequence!==c.authority.historyRef || c.coverage.count!==replay.operations.length || (!derive && canonicalJson(c.result)!==canonicalJson(result)))throw new Error('OBSERVATION_STATEMENT_MISMATCH')
  return {...c,result}
}
export async function createAuthorityObservation(options:{readonly cas:ContentAddressedStore;readonly verificationCas?:ContentAddressedStore;readonly genesis:LogGenesis;readonly operations:readonly SignedOperation[];readonly query:AuthorityQuery;readonly fuelBudget:number}):Promise<AuthorityObservationCertificate> {
  const {genesisRef,historyRef,count}=await putAuthoritySequence(options.cas,options.genesis,options.operations)
  const c=normalizeObservationCertificate({format:'chronolog-observation/v1',source:bytesToHex(genesisLogId(options.genesis)),authority:{profile:'authority-sequence/v1',genesisRef,historyRef},projection:{kind:'authority',query:options.query},coverage:{sequence:historyRef,count},result:{present:true,value:null}}) as AuthorityObservationCertificate
  return verifyAuthorityObservation(c,{...options,cas:options.verificationCas??options.cas},true)
}

/** Any witness holder can merge independently disclosed authority slices, including
 * endorsements learned inside an eligible whole-log replay. No source peer is needed. */
export async function reconcileAuthorityObservations(c:AuthorityObservationCertificate,support:readonly ObservationCertificate[],options:{readonly cas:ContentAddressedStore;readonly fuelBudget:number;readonly maxMemoryBytes:number}):Promise<AuthorityObservationCertificate> {
  const {verifyPublicObservation}=await import('./observation-verifier.js')
  const {putObservationCertificate}=await import('./observations.js')
  const fuel=new FuelMeter(options.fuelBudget)
  const current=await verifyAuthoritySequence(options.cas,c.authority.historyRef,options.fuelBudget)
  const genesisNode=await options.cas.get((await import('@chronolog/records')).parseCasRef(current.genesisRef),'public')
  if(!genesisNode)throw new Error('OBSERVATION_HISTORY_REQUIRED')
  const genesisBytes=genesisNode.bytes,genesis=decodeLogGenesis(genesisBytes)
  const entries=new Map<string,OperationSequenceEntry>(current.operations.map(entry=>[bytesToHex(entry.opId),entry]))
  if(support.length>64)throw new Error('OBSERVATION_DEPENDENCY_LIMIT')
  for(const certificate of support) {
    if(certificate.source!==c.source)continue
    await verifyPublicObservation({...options,ref:await putObservationCertificate(options.cas,certificate)})
    if('authority' in certificate){
      const verified=await verifyAuthoritySequence(options.cas,certificate.authority.historyRef,options.fuelBudget)
      for(const entry of verified.operations){const id=bytesToHex(entry.opId),old=entries.get(id);if(old===undefined || bytesToHex(entry.signed.signature)<bytesToHex(old.signed.signature))entries.set(id,entry)}
      continue
    }
    if(!('replay' in certificate))continue
    const witness=await readReplaySequenceWitness(certificate,options)
    if(bytesToHex(genesisLogId(witness.genesis))!==c.source)throw new Error('OBSERVATION_SOURCE_MISMATCH')
    for(const entry of witness.entries) {
      if(!entry.core.updates.some(u=>u.topic==='$authority'))continue
      const id=bytesToHex(entry.opId),old=entries.get(id)
      if(old===undefined || bytesToHex(entry.signed.signature)<bytesToHex(old.signed.signature))entries.set(id,entry)
    }
  }
  const eligible=new Set(replayAuthority(genesis,[...entries.values()]).view.coverage)
  return createAuthorityObservation({...options,genesis,operations:[...entries].filter(([id])=>eligible.has(id)).map(([,entry])=>entry.signed),query:c.projection.query,fuelBudget:fuel.remaining})
}
