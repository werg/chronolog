import {expect, it} from 'vitest'
import {createSigningIdentity} from '@chronolog/authority'
import {bytesToHex, hexToBytes} from '@chronolog/canonical'
import {signOperationCore, verifySignedOperation, genesisLogId, authorityCommandId, replayAuthority, queryAuthority,
  type AuthorityCommand, type LogGenesis, type JsonValue} from '@chronolog/protocol'
import {ContentAddressedStore, MemoryBytesStore} from '@chronolog/records'
import {TopicKernel} from './kernel.js'
import {createLogGenesis} from '../../peer-session/src/genesis.js'

it('executes pinned authority through ordinary request binding and replays its complete exact cut',async()=>{
  const keys=await createSigningIdentity(), author=keys.publicKey, outsider=await createSigningIdentity()
  const cas=new ContentAddressedStore({store:new MemoryBytesStore()})
  const created=await createLogGenesis({creator:{publicKey:outsider.publicKey},privateLog:false,authority:{format:'chronolog-authority/v1',controllers:[author],threshold:1}})
  await cas.putManyVerified(created.casNodes)
  const genesis:LogGenesis=created.genesis
  const source=bytesToHex(genesisLogId(genesis)), kernel=new TopicKernel({genesis,cas,fold:{high:1,keep:0}})
  const issue:AuthorityCommand={action:'issue',epoch:'root',grant:{nonce:'11'.repeat(16),publicKey:author,wrapKey:'22'.repeat(1184),capabilities:['member'],audiences:'any',outbox:[]}}
  const generation=authorityCommandId(source,issue)
  const make=async(command:AuthorityCommand,time:number,id='request',key=keys,nonce=time)=>{
    const signed=await signOperationCore({version:1,logId:hexToBytes(source),author:hexToBytes(key.publicKey),
      authorTimestampMs:BigInt(time),operationId:id,nonce:new Uint8Array(16).fill(nonce),visibility:'public',
      updates:[{topic:'$authority',input:{command:'endorse',arguments:{command}} as unknown as JsonValue}]},key.privateKey)
    return verifySignedOperation(signed)
  }
  const grantQuery={query:'grant',arguments:{generation}}
  try{
    const issuance=await make(issue,1),conflictingRevoke=await make({action:'revoke',epoch:'root',generation},2)
    expect((await kernel.materialize([issuance])).outcomes[0]?.outcome).toBe('accepted')
    expect(await kernel.query('$authority',grantQuery)).toMatchObject({generation,publicKey:author})
    const conflict=await kernel.materialize([conflictingRevoke,issuance])
    expect(conflict.outcomes.map(o=>o.outcome)).toEqual(['accepted','rejected'])
    expect(conflict.outcomes.at(-1)?.rejectionCode).toBe('operation_conflict')
    expect(await kernel.query('$authority',grantQuery)).toMatchObject({generation})

    // Authenticated nonce changes share the same request and cannot add an endorsement/effect.
    const retry=await make(issue,1,'request',keys,9)
    const retried=await kernel.materialize([retry,issuance,conflictingRevoke])
    expect(retried.outcomes.filter(o=>o.rejectionCode==='authority:duplicate_endorsement')).toEqual([])
    expect(replayAuthority(genesis,[retry,issuance,conflictingRevoke]).view.votes[generation]).toEqual([author])
    const revoke=await make({action:'revoke',epoch:'root',generation},3,'revoke')
    const forged=await make({...issue,grant:{...issue.grant,nonce:'33'.repeat(16)}},4,'forged',outsider)
    const originals=[issuance,retry,conflictingRevoke,revoke,forged]
    const result=await kernel.materialize([...originals].reverse())
    expect(result.outcomes.at(-1)?.rejectionCode).toBe('authority:controller_required')
    expect(await kernel.query('$authority',grantQuery)).toBe(null)
    const replay=replayAuthority(genesis,originals)
    expect(await kernel.query('$authority',{query:'view',arguments:{}})).toEqual(replay.view)
    expect(await kernel.query('$authority',{query:'controllers',arguments:{}})).toEqual(queryAuthority(replay.view,source,{kind:'controllers'}))
    const cold=new TopicKernel({genesis,cas})
    try{
      expect(await cold.restoreMaterializedCache(kernel.exportMaterializedCache(),originals)).toBe(true)
      await cold.materialize(originals)
      expect(await cold.query('$authority',{query:'view',arguments:{}})).toEqual(replay.view)
      expect(cold.revision('local')).toEqual(kernel.revision('local'))
    }finally{cold.dispose()}
  }finally{kernel.dispose()}
})

it('binds an earlier rejected ordinary request before deriving conflicting authority',async()=>{
  const keys=await createSigningIdentity(), outsider=await createSigningIdentity()
  const cas=new ContentAddressedStore({store:new MemoryBytesStore()})
  const created=await createLogGenesis({creator:{publicKey:outsider.publicKey},privateLog:false,
    authority:{format:'chronolog-authority/v1',controllers:[keys.publicKey],threshold:1}})
  await cas.putManyVerified(created.casNodes)
  const logId=genesisLogId(created.genesis),source=bytesToHex(logId)
  const issue:AuthorityCommand={action:'issue',epoch:'root',grant:{nonce:'11'.repeat(16),publicKey:keys.publicKey,wrapKey:'22'.repeat(1184),capabilities:['member'],audiences:'any',outbox:[]}}
  const sign=async(time:number,topic:string,input:JsonValue)=>verifySignedOperation(await signOperationCore({
    version:1,logId,author:hexToBytes(keys.publicKey),authorTimestampMs:BigInt(time),operationId:'bound',nonce:new Uint8Array(16),
    visibility:'public',updates:[{topic,input}]},keys.privateKey))
  const prior=await sign(1,'$admission',{action:'setMode',mode:'open'})
  const endorsement=await sign(2,'$authority',{command:'endorse',arguments:{command:issue}} as unknown as JsonValue)
  const kernel=new TopicKernel({genesis:created.genesis,cas})
  try{
    const result=await kernel.materialize([endorsement,prior])
    expect(result.outcomes.at(-1)?.rejectionCode).toBe('operation_conflict')
    expect(await kernel.query('$authority',{query:'grant',arguments:{generation:authorityCommandId(source,issue)}})).toBe(null)
  }finally{kernel.dispose()}
})
