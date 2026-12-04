import {describe,it,expect,vi} from 'vitest'
import {createSigningIdentity} from '@chronolog/authority'
import {createLogGenesis,createWrapKeyPair,openApplicationDevice,createApplicationSession} from '@chronolog/peer-session'
import {MessageChannel} from 'node:worker_threads'
import {createApplicationOwner} from '../../peer-session/src/session-owner.js'
import {connectApplicationOwner} from '../../peer-session/src/worker-application.js'
import type {ApplicationWorkerEndpoint} from '../../peer-session/src/worker-transport.js'
import {ContentAddressedStore,MemoryBytesStore,casRef,parseCasRef} from '@chronolog/records'
import {bytesToHex,hexToBytes,canonicalJson,genesisLogId,signOperationCore,verifySignedOperation,authorityCommandId,replayAuthority,queryAuthority,type AuthorityCommand,type JsonValue,type SignedOperation} from '@chronolog/protocol'
import {AuthoritySequenceVerifier,putAuthoritySequence,verifyAuthoritySequence,createAuthorityObservation,putObservationCertificate,VerifiedObservationContext,MissingDependencyError} from '@chronolog/materializer'

const fuelBudget=500_000_000,maxMemoryBytes=64*1024*1024
const makeCas=()=>new ContentAddressedStore({store:new MemoryBytesStore()})
async function fixture(){
  const signer=await createSigningIdentity(),wrap=await createWrapKeyPair(),cas=makeCas()
  const {genesis,logId:source}=await createLogGenesis({creator:{publicKey:signer.publicKey},privateLog:false,
    authority:{format:'chronolog-authority/v1',controllers:[signer.publicKey],threshold:1}})
  const command:AuthorityCommand={action:'issue',epoch:'root',grant:{nonce:'12'.repeat(16),publicKey:signer.publicKey,wrapKey:wrap.publicKey,capabilities:['member'],audiences:'any',outbox:[]}}
  const generation=authorityCommandId(source,command)
  const sign=(time:bigint,input:AuthorityCommand=command,author=signer)=>signOperationCore({version:1,logId:genesisLogId(genesis),author:hexToBytes(author.publicKey),operationId:'op-'+time,
    authorTimestampMs:time,nonce:new Uint8Array(16),visibility:'public',updates:[{topic:'$authority',input:{action:'endorse',command:input} as unknown as JsonValue}]},author.privateKey)
  return {cas,genesis,source,command,generation,signer,sign,query:{kind:'grant' as const,generation}}
}

describe('Independently verified segmented native authority',()=>{
  it('rejects attacker-chosen controllers relabelled with another Team Home source root',async()=>{
    const pinned=await fixture(),attacker=await fixture()
    const authentic=await createAuthorityObservation({...attacker,operations:[await attacker.sign(1n)],fuelBudget})
    const validRef=await putObservationCertificate(attacker.cas,authentic)
    const valid=await VerifiedObservationContext.verify([validRef],{cas:attacker.cas,fuelBudget,maxMemoryBytes})
    expect(valid.resolve(attacker.source,authentic.projection).status).toBe('sufficient')
    // The attacker controls this entire valid policy/history, but cannot make it authority
    // for the target-pinned Team root by changing a detached policy or certificate label.
    const forgedRef=await putObservationCertificate(attacker.cas,{...authentic,source:pinned.source})
    await expect(VerifiedObservationContext.verify([forgedRef],{cas:attacker.cas,fuelBudget,maxMemoryBytes})).rejects.toThrow('OBSERVATION_SOURCE_MISMATCH')
    expect(valid.resolve(pinned.source,authentic.projection).status).toBe('pending')
  })

  it('exports beyond the retired lifetime cap, checks cold pages incrementally and retracts on a late earlier revocation',async()=>{
    const f=await fixture(),operations:SignedOperation[]=[]
    // Repeated endorsements are eligible but inert. Dropping them would change
    // coverage and hide the information needed for governance conflicts.
    for(let i=1;i<=577;i++)operations.push(await f.sign(BigInt(i)))
    const c=await createAuthorityObservation({...f,operations,fuelBudget})
    expect(c.coverage.count).toBe(577);expect(canonicalJson(c as unknown as JsonValue).length).toBeLessThan(16000)
    const ref=await putObservationCertificate(f.cas,c),cold=makeCas()
    const nodes=await f.cas.collectSubgraph([parseCasRef(ref)],{allowedPartition:'public',maxNodes:10000,maxBytes:16*1024*1024})
    const byHash=new Map(nodes.map(n=>[n.hash,n]))
    const verifier=new AuthoritySequenceVerifier(cold,c.authority.historyRef)
    let completed=false,steps=0,misses=0
    while(!completed){
      try{const result=await verifier.step(fuelBudget);steps++;if(result.done){completed=true;expect(result.view.coverage).toHaveLength(577);expect(queryAuthority(result.view,f.source,f.query)).not.toBeNull()}}
      catch(error){expect(error).toBeInstanceOf(MissingDependencyError);const missing=error as MissingDependencyError;const supplied=byHash.get(missing.hash);expect(supplied).toBeDefined();await cold.putManyVerified([supplied!]);misses++}
    }
    expect(steps).toBeGreaterThan(1);expect(misses).toBeGreaterThan(577)
    const read=vi.spyOn(cold,'get'),warm=await verifyAuthoritySequence(cold,c.authority.historyRef,fuelBudget)
    expect(read.mock.calls.length).toBeLessThan(5);read.mockRestore()
    // Returned state cannot corrupt the private verified-prefix cache.
    delete (warm.view.grants as Record<string,unknown>)[f.generation]
    expect(queryAuthority((await verifyAuthoritySequence(cold,c.authority.historyRef,fuelBudget)).view,f.source,f.query)).not.toBeNull()
    const late=await f.sign(0n,{action:'revoke',epoch:'root',generation:f.generation})
    const changed=await createAuthorityObservation({...f,operations:[...operations,late],fuelBudget})
    expect(changed.result.value).toBeNull()
    const inputs=await Promise.all([...operations,late].map(verifySignedOperation))
    expect((await verifyAuthoritySequence(f.cas,changed.authority.historyRef,fuelBudget)).view).toEqual(replayAuthority(f.genesis,inputs).view)
    const changedRef=await putObservationCertificate(f.cas,changed)
    const context=await VerifiedObservationContext.verify([ref,changedRef],{cas:f.cas,fuelBudget,maxMemoryBytes})
    expect(context.resolve(f.source,c.projection)).toMatchObject({status:'sufficient',required:expect.any(Array)})
    expect(context.resolve(f.source,c.projection).required).toHaveLength(578)
    expect(context.resolve(f.source,c.projection).sufficient.map(v=>v.result.value)).toEqual([null])
  },120_000)

  it('rejects source/count/order tampering and noncontroller history instead of learning it',async()=>{
    const f=await fixture(),operations=[]
    for(let i=1;i<=65;i++)operations.push(await f.sign(BigInt(i)))
    const built=await putAuthoritySequence(f.cas,f.genesis,operations)
    await expect(verifyAuthoritySequence(f.cas,built.historyRef,fuelBudget,1)).rejects.toThrow('AUTHORITY_SEQUENCE_WORK_PENDING')
    expect((await verifyAuthoritySequence(f.cas,built.historyRef,fuelBudget,1)).view.coverage).toHaveLength(65)
    const raw=await f.cas.get(parseCasRef(built.historyRef),'public'),manifest=JSON.parse(new TextDecoder().decode(raw!.bytes)) as Record<string,JsonValue>
    const badCount=casRef(await f.cas.put(new TextEncoder().encode(canonicalJson({...manifest,count:66})),raw!.links,'public'))
    await expect(verifyAuthoritySequence(f.cas,badCount,fuelBudget)).rejects.toThrow(/SEQUENCE_INVALID/u)
    const tail=await f.cas.get(parseCasRef(manifest.head as string),'public'),page=JSON.parse(new TextDecoder().decode(tail!.bytes)) as Record<string,JsonValue>
    const previous=await f.cas.get(parseCasRef(page.previous as string),'public'),previousPage=JSON.parse(new TextDecoder().decode(previous!.bytes)) as {operations:string[]}
    const forgedPage={...page,operations:[previousPage.operations[0]!]}
    const forgedHead=casRef(await f.cas.put(new TextEncoder().encode(canonicalJson(forgedPage)),[parseCasRef(page.previous as string),parseCasRef(previousPage.operations[0]!)],'public'))
    const forgedRoot=casRef(await f.cas.put(new TextEncoder().encode(canonicalJson({...manifest,head:forgedHead})),[parseCasRef(built.genesisRef),parseCasRef(forgedHead)],'public'))
    await expect(verifyAuthoritySequence(f.cas,forgedRoot,fuelBudget)).rejects.toThrow('AUTHORITY_SEQUENCE_ORDER')
    const outsider=await createSigningIdentity(),invalid=await putAuthoritySequence(f.cas,f.genesis,[await f.sign(1n,f.command,outsider)])
    await expect(verifyAuthoritySequence(f.cas,invalid.historyRef,fuelBudget)).rejects.toThrow('OBSERVATION_AUTHORITY_CONTRIBUTOR')
    const altered=structuredClone(operations[0]!)
    altered.signature[0]=altered.signature[0]!^1
    const forgedSignature=await putAuthoritySequence(f.cas,f.genesis,[altered])
    await expect(verifyAuthoritySequence(f.cas,forgedSignature.historyRef,fuelBudget)).rejects.toThrow('signature')
    const verified=await verifyAuthoritySequence(f.cas,built.historyRef,fuelBudget)
    expect(verified.view.coverage).toEqual((await Promise.all(operations.map(verifySignedOperation))).map(e=>bytesToHex(e.opId)).sort())
  },30000)

  it('hydrates through the Worker without importing reciprocal observation authority until receive is requested',async()=>{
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
        const status=await client.observations.verifyStep(packet,{verification})
        verification=status.verification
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
      expect((await client.observations.readNodes([parseCasRef(id)])).length).toBeGreaterThan(0)
    }finally{await client.detach();await owner.close();await target.close()}
  },90_000)
})
