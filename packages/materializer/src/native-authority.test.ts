import {expect, it} from 'vitest'
import {createSigningIdentity} from '@chronolog/authority'
import {bytesToHex, hexToBytes} from '@chronolog/canonical'
import {signOperationCore, verifySignedOperation, genesisLogId, authorityCommandId, replayAuthority, queryAuthority, type AuthorityCommand, type LogGenesis, type JsonValue} from '@chronolog/protocol'
import {ContentAddressedStore, MemoryBytesStore} from '@chronolog/records'
import {TopicKernel} from './kernel.js'
import {createLogGenesis} from '../../peer-session/src/genesis.js'

it('replays the complete isolated authority sequence and refuses state-only bootstrap',async()=>{
  const keys=await createSigningIdentity(), author=keys.publicKey, outsider=await createSigningIdentity()
  const cas=new ContentAddressedStore({store:new MemoryBytesStore()})
  const created=await createLogGenesis({creator:{publicKey:outsider.publicKey},privateLog:false,authority:{format:'chronolog-authority/v1',controllers:[author],threshold:1}})
  await cas.putManyVerified(created.casNodes)
  const genesis:LogGenesis=created.genesis
  const source=bytesToHex(genesisLogId(genesis)), kernel=new TopicKernel({genesis,cas,fold:{high:1,keep:0}})
  const issue:AuthorityCommand={action:'issue',epoch:'root',grant:{nonce:'11'.repeat(16),publicKey:author,wrapKey:'22'.repeat(1184),capabilities:['member'],audiences:'any',outbox:[]}}
  const generation=authorityCommandId(source,issue)
  const make=async(command:AuthorityCommand,time:number,key=keys)=>{
    const signed=await signOperationCore({version:1,logId:hexToBytes(source),author:hexToBytes(key.publicKey),authorTimestampMs:BigInt(time),operationId:'same-handle',nonce:new Uint8Array(16).fill(time),visibility:'public',updates:[{topic:'$authority',input:{action:'endorse',command} as unknown as JsonValue}]},key.privateKey)
    return verifySignedOperation(signed)
  }
  try{
    const issuance=await make(issue,1),revoke=await make({action:'revoke',epoch:'root',generation},2)
    expect((await kernel.materialize([issuance])).outcomes[0]?.outcome).toBe('accepted')
    expect(await kernel.query('$authority',{kind:'grant',generation})).toMatchObject({generation,publicKey:author})
    // Same retry handle cannot suppress this independent, signed native command.
    const result=await kernel.materialize([revoke,issuance])
    expect(result.outcomes.map(o=>o.outcome)).toEqual(['accepted','accepted'])
    expect(await kernel.query('$authority',{kind:'grant',generation})).toBe(null)
    const replay=replayAuthority(genesis,[revoke,issuance])
    expect(kernel.topic('$authority')).toEqual(replay.view)
    expect(await kernel.query('$authority',{kind:'controllers'})).toEqual(queryAuthority(replay.view,source,{kind:'controllers'}))
    expect(kernel.frontierOrderLength).toBe(0)
    const forged=await make({...issue,grant:{...issue.grant,nonce:'33'.repeat(16)}},3,outsider)
    expect((await kernel.materialize([issuance,revoke,forged])).outcomes.at(-1)?.rejectionCode).toBe('authority:controller_required')
    expect((kernel.topic('$authority') as unknown as {coverage:string[]}).coverage).toEqual([bytesToHex(issuance.opId),bytesToHex(revoke.opId)].sort())
    const cold=new TopicKernel({genesis,cas})
    try{
      expect(await cold.restoreVerifiedFrontier(kernel.exportVerifiedFrontier())).toBe(false)
      expect(await cold.restoreMaterializedCache(kernel.exportMaterializedCache(),[issuance,revoke,forged])).toBe(true)
      await cold.materialize([forged,revoke,issuance])
      expect(cold.topic('$authority')).toEqual(kernel.topic('$authority'))
      expect(cold.revision('local')).toEqual(kernel.revision('local'))
    }finally{cold.dispose()}
  }finally{kernel.dispose()}
})
