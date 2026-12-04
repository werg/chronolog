import {expect,it} from 'vitest'
import {MemoryBytesStore} from '@chronolog/records'
import {createApplicationSession,createLogGenesis,openApplicationDevice} from '@chronolog/peer-session'

it('restores Home management with local native authorization and withdraws a disabled kit from future epochs',async()=>{
  const [owner,kit,replacement]=await Promise.all([0,1,2].map(()=>openApplicationDevice({store:new MemoryBytesStore(),create:true})))
  const created=await createLogGenesis({privateLog:true,
    creator:{publicKey:owner!.identity.publicKey,wrapKey:owner!.wrapKey.publicKey},
    authority:{format:'chronolog-authority/v1',controllers:[owner!.identity.publicKey],threshold:1}})
  const open=(device:typeof owner)=>createApplicationSession({device:device!,genesis:created.genesisBytes,casNodes:created.casNodes,...(device===owner?{epochKeys:new Map([[0,created.epoch0Key!]])}:{})})
  const admin=await open(owner),recovery=await open(kit),recovered=await open(replacement)
  try{
    expect(admin.isReader(kit!.identity.publicKey)).toBe(false)
    const trusted=await admin.authority.trust({source:admin.logId,capabilities:{'home:owner':{writer:true,administrator:true,publisher:true}}})
    expect((await trusted.materialized()).outcome).toBe('accepted')
    const enrolled=await admin.authority.endorse({operationId:'enroll-kit',command:{action:'setRecovery',epoch:'root',nonce:'aa'.repeat(16),key:kit!.identity.publicKey}})
    expect((await enrolled.operation.materialized()).outcome).toBe('accepted')
    const admitted=await admin.admitMember({publicKey:kit!.identity.publicKey,wrapKey:kit!.wrapKey.publicKey,reader:true,subject:'keyring',scopes:['keyring:recovery']})
    expect((await admitted.materialized()).outcome).toBe('accepted')
    expect(admin.isReader(kit!.identity.publicKey)).toBe(true)
    await recovery.mergeFacts(await admin.exportFacts())
    const used=await recovery.authority.endorse({operationId:'consume-kit',command:{action:'recoverController',epoch:'root',enrollment:enrolled.id,publicKey:replacement!.identity.publicKey,wrapKey:replacement!.wrapKey.publicKey}})
    expect((await used.operation.materialized()).outcome).toBe('accepted')
    await admin.mergeFacts(await recovery.exportFacts())
    expect(admin.isReader(kit!.identity.publicKey)).toBe(true)
    await recovered.mergeFacts(await admin.exportFacts())
    // Recover the key using the code's ML-KEM keyring, then self-admit using the
    // independently replayed native lane: no local self-certificate or manager.
    const epoch=admin.currentEpoch()
    const key=recovery.epochKey(epoch)
    expect(key).not.toBeNull()
    await recovered.installEpochKey(epoch,key!)
    const submit=recovered.submit.bind(recovered)
    let raced=false
    recovered.submit=async input=>{
      if(input.operationId==='recover-self:keys' && !raced){
        raced=true
        // The helper has already sealed a different randomized box. Let normal
        // maintenance win before the helper publishes its stale grant.
        expect(await recovered.backfillMissingEpochBoxes()).toBe(1)
      }
      return submit(input)
    }
    const joined=await recovered.authority.join({operationId:'recover-self',source:admin.logId,generation:used.id,capability:'home:owner'})
    const receipt=await joined.materialized()
    expect(receipt.rejectionCode).toBeNull()
    expect(receipt.outcome).toBe('accepted')
    expect(raced).toBe(true)
    expect(recovered.isAdministrator(replacement!.identity.publicKey)).toBe(true)
    expect(recovered.member(replacement!.identity.publicKey)?.observation?.source).toBe(admin.logId)
    const policy=await recovered.authority.query({kind:'controllers'}) as {epoch:string,controllers:string[]}
    expect(policy.controllers).toContain(replacement!.identity.publicKey)
    const disabled=await recovered.authority.endorse({operationId:'disable-kit',command:{action:'setRecovery',epoch:policy.epoch,nonce:'bb'.repeat(16),key:null}})
    expect((await disabled.operation.materialized()).outcome).toBe('accepted')
    expect(recovered.isAdministrator(replacement!.identity.publicKey)).toBe(true)
    await admin.mergeFacts(await recovered.exportFacts())
    expect(admin.isReader(kit!.identity.publicKey)).toBe(false)
    expect(admin.admission.roster().members.some(m=>m.publicKey===kit!.identity.publicKey && m.reader)).toBe(false)
    expect((await admin.keysNeedsRotation()).needsRotation).toBe(true)
    const next=await admin.rotateEpoch()
    expect((await next.operation.materialized()).outcome).toBe('accepted')
    await recovery.mergeFacts(await admin.exportFacts())
    expect(recovery.groups.hasKey('default',next.epoch)).toBe(false)
    // The local native dependency retracts on new facts without retaining or
    // fetching an observation of this log from itself.
    const revoked=await admin.authority.endorse({operationId:'revoke-recovered',command:{action:'revoke',epoch:policy.epoch,generation:used.id}})
    expect((await revoked.operation.materialized()).outcome).toBe('accepted')
    await recovered.mergeFacts(await admin.exportFacts())
    expect(recovered.isMember(replacement!.identity.publicKey)).toBe(false)
  }finally{await Promise.all([admin.close(),recovery.close(),recovered.close()])}
})
