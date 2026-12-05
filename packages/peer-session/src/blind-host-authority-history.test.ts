import {expect,it} from 'vitest'
import {createSigningIdentity} from '@chronolog/authority'
import {hexToBytes,bytesToHex} from '@chronolog/canonical'
import {authorityCommandId,signOperationCore,verifySignedOperation,type AuthorityCommand,type JsonValue} from '@chronolog/protocol'
import {createLogGenesis} from './genesis.js'
import {openBlindHostControl} from './blind-host.js'

it('retains eligible inert controller endorsements independently of ordinary roster membership',async()=>{
  const creator=await createSigningIdentity(),controller=await createSigningIdentity()
  const created=await createLogGenesis({creator:{publicKey:creator.publicKey},privateLog:false,
    authority:{format:'chronolog-authority/v1',controllers:[controller.publicKey],threshold:1}})
  const blind=await openBlindHostControl({genesis:created.genesis,publicCasNodes:created.casNodes})
  const sign=async(command:AuthorityCommand,time:number,key=controller)=>verifySignedOperation(await signOperationCore({version:1,logId:hexToBytes(created.logId),author:hexToBytes(key.publicKey),authorTimestampMs:BigInt(time),operationId:authorityCommandId(created.logId,command),nonce:new Uint8Array(16).fill(time),visibility:'public',updates:[{topic:'$authority',input:{command:'endorse',arguments:{command}} as unknown as JsonValue}]},key.privateKey))
  try {
    const rotation=await sign({action:'rotate',epoch:'root',nonce:'11'.repeat(16),policy:{controllers:[creator.publicKey],threshold:1},carry:[]},1)
    const inert=await sign({action:'revoke',epoch:'root',generation:'22'.repeat(32)},2)
    const outsider=await sign({action:'revoke',epoch:'root',generation:'33'.repeat(32)},3,creator)
    const result=await blind.apply({publicOps:[outsider,inert,rotation]})
    expect(result.outcomes.get(bytesToHex(inert.opId))?.outcome).toBe('rejected')
    expect(await blind.isAuthorityContributor(bytesToHex(inert.opId))).toBe(true)
    expect(await blind.isAuthorityContributor(bytesToHex(rotation.opId))).toBe(true)
    expect(await blind.isAuthorityContributor(bytesToHex(outsider.opId))).toBe(false)
    expect((await blind.roster()).members.some(m=>m.publicKey===controller.publicKey)).toBe(false)
  } finally {blind.dispose()}
})


it('applies the declared history frontier to authority commands without a hidden exemption',async()=>{
  const creator=await createSigningIdentity(),next=await createSigningIdentity()
  const created=await createLogGenesis({creator:{publicKey:creator.publicKey},privateLog:false,
    authority:{format:'chronolog-authority/v1',controllers:[creator.publicKey],threshold:1}})
  const command:AuthorityCommand={action:'rotate',epoch:'root',nonce:'44'.repeat(16),policy:{controllers:[next.publicKey],threshold:1},carry:[]}
  const operation=await verifySignedOperation(await signOperationCore({version:1,logId:hexToBytes(created.logId),author:hexToBytes(creator.publicKey),
    authorTimestampMs:10n,operationId:authorityCommandId(created.logId,command),nonce:new Uint8Array(16).fill(4),visibility:'public',
    updates:[{topic:'$authority',input:{command:'endorse',arguments:{command}} as unknown as JsonValue}]},creator.privateKey))
  const blind=await openBlindHostControl({genesis:created.genesis,publicCasNodes:created.casNodes})
  try{
    const initial=await blind.summary()
    const result=await blind.apply({publicOps:[operation],pinnedFrontier:{closedThroughMs:20n,includedOpIds:[],stateRoot:initial.stateRoot,historyDigest:initial.historyDigest}})
    expect(result.admission.excludedOpIds.has(bytesToHex(operation.opId))).toBe(true)
    expect(await blind.isAuthorityContributor(bytesToHex(operation.opId))).toBe(false)
    expect((await blind.summary()).authority).toMatchObject({available:true,successors:{},epochs:{root:{controllers:[creator.publicKey]}}})
  }finally{blind.dispose()}
})
