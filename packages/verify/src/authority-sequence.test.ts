import {describe,it,expect} from 'vitest'
import {createSigningIdentity} from '@chronolog/authority'
import {createLogGenesis,createWrapKeyPair,openApplicationDevice,createApplicationSession} from '@chronolog/peer-session'
import {MessageChannel} from 'node:worker_threads'
import {createApplicationOwner} from '../../peer-session/src/session-owner.js'
import {connectApplicationOwner} from '../../peer-session/src/worker-application.js'
import type {ApplicationWorkerEndpoint} from '../../peer-session/src/worker-transport.js'
import {ContentAddressedStore,MemoryBytesStore,casRef,parseCasRef} from '@chronolog/records'
import {bytesToHex,hexToBytes,canonicalJson,genesisLogId,signOperationCore,verifySignedOperation,authorityCommandId,
  type AuthorityCommand,type JsonValue,type SignedOperation} from '@chronolog/protocol'
import {ReplaySequenceVerifier,createAuthorityObservation,putObservationCertificate,VerifiedObservationContext,MissingDependencyError,
  verifyPublicObservation} from '@chronolog/materializer'

const fuelBudget=500_000_000,maxMemoryBytes=64*1024*1024
const makeCas=()=>new ContentAddressedStore({store:new MemoryBytesStore()})
async function fixture(){
  const signer=await createSigningIdentity(),wrap=await createWrapKeyPair(),cas=makeCas()
  const {genesis,logId:source,casNodes}=await createLogGenesis({creator:{publicKey:signer.publicKey},privateLog:false,limits:{maxMemoryBytes},
    authority:{format:'chronolog-authority/v1',controllers:[signer.publicKey],threshold:1}})
  await cas.putManyVerified(casNodes)
  const command:AuthorityCommand={action:'issue',epoch:'root',grant:{nonce:'12'.repeat(16),publicKey:signer.publicKey,wrapKey:wrap.publicKey,capabilities:['member'],audiences:'any',outbox:[]}}
  const generation=authorityCommandId(source,command)
  const sign=(time:bigint,input:AuthorityCommand=command,author=signer,id='op-'+time)=>signOperationCore({
    version:1,logId:genesisLogId(genesis),author:hexToBytes(author.publicKey),operationId:id,
    authorTimestampMs:time,nonce:new Uint8Array(16),visibility:'public',
    updates:[{topic:'$authority',input:{command:'endorse',arguments:{command:input}} as unknown as JsonValue}]},author.privateKey)
  return {cas,genesis,source,command,generation,signer,sign,query:{kind:'grant' as const,generation}}
}

describe('Authority projections through complete pinned application replay',()=>{
  it('rejects attacker-chosen controllers relabelled with another source root and retired endorsement-only witnesses',async()=>{
    const pinned=await fixture(),attacker=await fixture()
    const authentic=await createAuthorityObservation({...attacker,operations:[await attacker.sign(1n)],fuelBudget})
    const validRef=await putObservationCertificate(attacker.cas,authentic)
    const valid=await VerifiedObservationContext.verify([validRef],{cas:attacker.cas,fuelBudget,maxMemoryBytes})
    expect(valid.resolve(attacker.source,authentic.projection).status).toBe('sufficient')
    const forgedRef=await putObservationCertificate(attacker.cas,{...authentic,source:pinned.source})
    await expect(VerifiedObservationContext.verify([forgedRef],{cas:attacker.cas,fuelBudget,maxMemoryBytes})).rejects.toThrow('OBSERVATION_SOURCE_MISMATCH')
    expect(valid.resolve(pinned.source,authentic.projection).status).toBe('pending')
    const {replay,...rest}=authentic
    await expect(putObservationCertificate(attacker.cas,{...rest,authority:{profile:'authority-sequence/v1',genesisRef:replay.genesisRef,historyRef:replay.historyRef}} as never)).rejects.toThrow('OBSERVATION_INVALID')
  })

  it('replays paged complete cuts, hydrates missing code/originals, and retracts on a late earlier revocation',async()=>{
    const f=await fixture(),operations:SignedOperation[]=[]
    for(let i=1;i<=577;i++)operations.push(await f.sign(BigInt(i)))
    const c=await createAuthorityObservation({...f,operations,fuelBudget})
    expect(c.coverage.count).toBe(577);expect(canonicalJson(c as unknown as JsonValue).length).toBeLessThan(16000)
    const ref=await putObservationCertificate(f.cas,c),cold=makeCas()
    const nodes=await f.cas.collectSubgraph([parseCasRef(ref)],{allowedPartition:'public',maxNodes:10000,maxBytes:32*1024*1024})
    const byHash=new Map(nodes.map(n=>[n.hash,n]))
    const observationContext=await VerifiedObservationContext.verify([],{cas:cold,fuelBudget,maxMemoryBytes})
    const verifier=new ReplaySequenceVerifier({cas:cold,...c.replay,source:f.source,observationContext,fuelBudget,maxMemoryBytes})
    let steps=0,misses=0
    try{
      for(;;){
        try{steps++;if(await verifier.step())break}
        catch(error){expect(error).toBeInstanceOf(MissingDependencyError);const missing=error as MissingDependencyError;
          const supplied=byHash.get(missing.hash);expect(supplied).toBeDefined();await cold.putManyVerified([supplied!]);misses++}
      }
      expect(verifier.coverage).toHaveLength(577)
      expect((await verifier.project(c.projection)).value).not.toBeNull()
      expect(steps).toBeGreaterThan(577);expect(misses).toBeGreaterThan(577)
    }finally{verifier.dispose()}
    const late=await f.sign(0n,{action:'revoke',epoch:'root',generation:f.generation})
    const changed=await createAuthorityObservation({...f,operations:[...operations,late],fuelBudget})
    expect(changed.result).toEqual({present:true,value:null})
    const changedRef=await putObservationCertificate(f.cas,changed)
    const context=await VerifiedObservationContext.verify([ref,changedRef],{cas:f.cas,fuelBudget,maxMemoryBytes})
    expect(context.resolve(f.source,c.projection).required).toHaveLength(578)
    expect(context.resolve(f.source,c.projection).sufficient.map(v=>v.result.value)).toEqual([null])
  },600_000)

  it('includes ordinary first-binding facts and refuses a forged result on their union',async()=>{
    const f=await fixture(),issuance=await f.sign(2n,f.command,f.signer,'shared')
    const ordinary=await signOperationCore({version:1,logId:genesisLogId(f.genesis),author:hexToBytes(f.signer.publicKey),
      operationId:'shared',authorTimestampMs:1n,nonce:new Uint8Array(16),visibility:'public',
      updates:[{topic:'$admission',input:{action:'setMode',mode:'open'}}]},f.signer.privateKey)
    const old=await createAuthorityObservation({...f,operations:[issuance],fuelBudget})
    expect(old.result.value).not.toBeNull()
    const full=await createAuthorityObservation({...f,operations:[issuance,ordinary],fuelBudget})
    expect(full.result).toEqual({present:true,value:null})
    const ids=(await Promise.all([ordinary,issuance].map(verifySignedOperation))).map(e=>bytesToHex(e.opId)).sort()
    const oldRef=await putObservationCertificate(f.cas,old),fullRef=await putObservationCertificate(f.cas,full)
    const context=await VerifiedObservationContext.verify([oldRef,fullRef],{cas:f.cas,fuelBudget,maxMemoryBytes})
    expect(context.resolve(f.source,old.projection).required).toEqual(ids)
    expect(context.resolve(f.source,old.projection).sufficient).toEqual([full])
    const forged=await putObservationCertificate(f.cas,{...full,result:old.result})
    await expect(verifyPublicObservation({cas:f.cas,ref:forged,fuelBudget,maxMemoryBytes})).rejects.toThrow('OBSERVATION_STATEMENT_MISMATCH')
  })

  it('rejects count and signature tampering before producing authority',async()=>{
    const f=await fixture(),signed=await f.sign(1n)
    const c=await createAuthorityObservation({...f,operations:[signed],fuelBudget})
    const raw=await f.cas.get(parseCasRef(c.replay.historyRef),'public')
    const manifest=JSON.parse(new TextDecoder().decode(raw!.bytes)) as Record<string,JsonValue>
    const historyRef=casRef(await f.cas.put(new TextEncoder().encode(canonicalJson({...manifest,count:2})),raw!.links,'public'))
    const altered=await putObservationCertificate(f.cas,{...c,replay:{...c.replay,historyRef},coverage:{sequence:historyRef,count:2}})
    await expect(verifyPublicObservation({cas:f.cas,ref:altered,fuelBudget,maxMemoryBytes})).rejects.toThrow(/SEQUENCE_INVALID/u)
    const corrupt=structuredClone(signed);corrupt.signature[0]=corrupt.signature[0]!^1
    await expect(createAuthorityObservation({...f,operations:[corrupt],fuelBudget})).rejects.toThrow(/signature/u)
  })

  it('hydrates through the Worker without importing reciprocal authority until receive is requested',async()=>{
    const f=await fixture(),device=await openApplicationDevice({store:new MemoryBytesStore(),create:true})
    const created=await createLogGenesis({creator:{publicKey:device.identity.publicKey},privateLog:false})
    const target=await createApplicationSession({device,genesis:created.genesisBytes,casNodes:created.casNodes})
    const owner=createApplicationOwner(target),channel=new MessageChannel()
    owner.attach(channel.port1 as unknown as ApplicationWorkerEndpoint)
    const client=await connectApplicationOwner(channel.port2 as unknown as ApplicationWorkerEndpoint,{applicationId:target.applicationId})
    try{
      const certificate=await createAuthorityObservation({...f,operations:[await f.sign(1n)],fuelBudget})
      const id=await putObservationCertificate(f.cas,certificate)
      let packet={certificate,casNodes:await f.cas.collectSubgraph([parseCasRef(id)],{allowedPartition:'public',maxNodes:1})},pending=0,verification:string|undefined
      for(;;){
        const status=await client.observations.verifyStep(packet,{verification});if(status.status==='requires-inputs')throw new Error(JSON.stringify(status));verification=status.verification
        if(status.status==='verified')break
        pending++;packet={certificate,casNodes:await f.cas.collectSubgraph(status.missing,{allowedPartition:'public',maxNodes:64,maxBytes:8*1024*1024})}
      }
      expect(pending).toBeGreaterThan(0)
      expect((await target.exportFacts()).evidence.filter(e=>e.kind==='observation')).toHaveLength(0)
      expect((await client.observations.receiveStep({certificate,casNodes:[]})).status).toBe('verified')
      expect(await client.observations.cancelVerification(verification)).toBe(true)
      expect((await target.exportFacts()).evidence.filter(e=>e.kind==='observation')).toHaveLength(1)
      const own=await client.observations.prepare({kind:'json-path',topic:'$admission',path:['members']})
      expect(own.casNodes.length).toBeLessThanOrEqual(64)
    }finally{await client.detach();await owner.close();await target.close()}
  },90_000)
})
