import {expect,it} from 'vitest'
import {createSigningIdentity} from '@chronolog/authority'
import {hexToBytes,bytesToHex} from '@chronolog/canonical'
import {signOperationCore,verifySignedOperation,type AuthorityCommand,type JsonValue} from '@chronolog/protocol'
import {createLogGenesis} from './genesis.js'
import {openBlindHostControl} from './blind-host.js'

it('retains eligible inert native endorsements independently of ordinary roster membership',async()=>{
  const creator=await createSigningIdentity(),controller=await createSigningIdentity()
  const created=await createLogGenesis({creator:{publicKey:creator.publicKey},privateLog:false,
    authority:{format:'chronolog-authority/v1',controllers:[controller.publicKey],threshold:1}})
  const blind=await openBlindHostControl({genesis:created.genesis,publicCasNodes:created.casNodes})
  const sign=async(command:AuthorityCommand,time:number,key=controller)=>verifySignedOperation(await signOperationCore({version:1,logId:hexToBytes(created.logId),author:hexToBytes(key.publicKey),authorTimestampMs:BigInt(time),operationId:'native-history',nonce:new Uint8Array(16).fill(time),visibility:'public',updates:[{topic:'$authority',input:{action:'endorse',command} as unknown as JsonValue}]},key.privateKey))
  try {
    const rotation=await sign({action:'rotate',epoch:'root',nonce:'11'.repeat(16),policy:{controllers:[creator.publicKey],threshold:1},carry:[]},1)
    const inert=await sign({action:'revoke',epoch:'root',generation:'22'.repeat(32)},2)
    const outsider=await sign({action:'revoke',epoch:'root',generation:'33'.repeat(32)},3,creator)
    const result=await blind.apply({publicOps:[outsider,inert,rotation]})
    expect(result.outcomes.get(bytesToHex(inert.opId))?.outcome).toBe('rejected')
    expect(blind.isAuthorityContributor(bytesToHex(inert.opId))).toBe(true)
    expect(blind.isAuthorityContributor(bytesToHex(rotation.opId))).toBe(true)
    expect(blind.isAuthorityContributor(bytesToHex(outsider.opId))).toBe(false)
    expect((await blind.roster()).members.some(m=>m.publicKey===controller.publicKey)).toBe(false)
  } finally {blind.dispose()}
})
