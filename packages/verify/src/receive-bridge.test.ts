import {afterEach,expect,it} from 'vitest'
import {MemoryBytesStore,createApplicationSession,createLogGenesis,openApplicationDevice,type ApplicationSession} from '@chronolog/peer-session'
import type {ObservationPacket} from '../../peer-session/src/observations.js'

const sessions:ApplicationSession[]=[]
afterEach(async()=>{for(const session of sessions.splice(0))await session.close()})
async function hydrate(receiver:ApplicationSession,sender:ApplicationSession,packet:ObservationPacket){
  let chunk=packet,verification:string|undefined
  for(let work=0;work<1000;work++){
    const result=await receiver.observations.verifyStep(chunk,{verification})
    if(result.status==='requires-inputs')throw new Error(JSON.stringify(result))
    verification=result.verification
    if(result.status==='verified')return
    chunk={certificate:packet.certificate,casNodes:await sender.observations.readNodes(result.missing)}
    await new Promise(resolve=>setTimeout(resolve,0))
  }
  throw new Error('test hydration did not finish')
}
async function fixture(recovery = false) {
  const devices=await Promise.all([0,1,2].map(()=>openApplicationDevice({store:new MemoryBytesStore(),create:true})))
  const [issuer,owner,device]=devices
  const sourceGenesis=await createLogGenesis({privateLog:true,creator:{publicKey:issuer!.identity.publicKey,wrapKey:issuer!.wrapKey.publicKey},authority:{format:'chronolog-authority/v1',controllers:[issuer!.identity.publicKey],threshold:1}})
  const source=await createApplicationSession({device:issuer!,genesis:sourceGenesis.genesisBytes,casNodes:sourceGenesis.casNodes,epochKeys:new Map([[0,sourceGenesis.epoch0Key!]])})
  sessions.push(source);source.observations.stopMaintenance()
  await source.rotateEpoch()
  const created=await createLogGenesis({privateLog:true,creator:{publicKey:owner!.identity.publicKey,wrapKey:owner!.wrapKey.publicKey}})
  const target=await createApplicationSession({device:owner!,genesis:created.genesisBytes,casNodes:created.casNodes,epochKeys:new Map([[0,created.epoch0Key!]])})
  const recipient=await createApplicationSession({device:device!,genesis:created.genesisBytes,casNodes:created.casNodes})
  sessions.push(target,recipient);target.observations.stopMaintenance();recipient.observations.stopMaintenance()
  expect((await (await target.authority.trust({source:source.logId,writer:true})).materialized()).outcome).toBe('accepted')
  const grant=await source.authority.endorse({operationId:'bridge-device',command:{action:'issue',epoch:'root',grant:{nonce:'77'.repeat(16),publicKey:device!.identity.publicKey,wrapKey:device!.wrapKey.publicKey,capabilities:['member'],audiences:[target.logId],outbox:[]}}})
  let group = 'default'
  let packet:ObservationPacket
  if (recovery) {
    const kit = await openApplicationDevice({store:new MemoryBytesStore(),create:true})
    const enrolled = await source.authority.endorse({operationId:'enroll-kit',command:{action:'setRecovery',epoch:'root',nonce:'aa'.repeat(16),key:kit.identity.publicKey}})
    await source.admitMember({publicKey:kit.identity.publicKey,wrapKey:kit.wrapKey.publicKey,reader:true,subject:'keyring',scopes:['keyring:recovery']})
    packet = await source.observations.export({kind:'query',topic:'$admission',input:{kind:'recoveryRecipient'}})
    source.unlockRecoveryInbox(enrolled.id,kit.wrapKey.publicKey,kit.wrapKey.privateKey)
    group = 'recovery'
  } else {
    packet = await source.observations.export({kind:'query',topic:'$keys',input:{kind:'currentEpoch',group:'default'}})
  }
  const capsule=await target.prepareReceiveBridge({id:'aa'.repeat(32),source:source.logId,sourceGroup:group,packet})
  return {source,target,recipient,device:device!,generation:grant.id,capsule}
}

it('bridges group decryption without a shared member, then admits an exact device with target peers offline',async()=>{
  const f=await fixture()
  const row=(await f.target.query('$keys',{kind:'receiveBridge',id:'aa'.repeat(32)})).value as {bridge:{sourceRecipient:{mailboxVerifyKey:string}}}
  const label=row.bridge.sourceRecipient.mailboxVerifyKey
  expect(f.target.isMember(label)).toBe(false)
  expect(f.target.isReader(label)).toBe(false)
  expect((await f.target.keysNeedsRotation()).needsRotation).toBe(false)
  const input={target:f.target.logId,capsule:f.capsule,device:{publicKey:f.device.identity.publicKey,wrapKey:f.device.wrapKey.publicKey,generation:f.generation}}
  await hydrate(f.source,f.target,input.capsule.packet)
  const delivered=await f.source.openReceiveBridge(input)
  const retry=await f.source.openReceiveBridge(input)
  expect({...retry,authority:{...retry.authority,transfer:undefined}}).toEqual({...delivered,authority:{...delivered.authority,transfer:undefined}})
  expect(retry.authority.transfer?.lease).not.toBe(delivered.authority.transfer?.lease)
  await f.source.observations.releasePrepared(retry.authority.transfer!)
  await f.recipient.mergeFacts(await f.target.exportFacts())
  await hydrate(f.recipient,f.source,delivered.authority)
  const epoch=f.target.currentEpoch(),key=f.target.epochKey(epoch)
  await f.target.close();await f.source.close()
  expect((await (await f.recipient.acceptReceiveBridge(delivered)).materialized()).outcome).toBe('accepted')
  expect(f.recipient.isWriter(f.device.identity.publicKey)).toBe(true)
  expect(f.recipient.isAdministrator(f.device.identity.publicKey)).toBe(false)
  expect(f.recipient.epochKey(epoch)).toEqual(key)
},30000)

it('includes the live bridge in flat/tree rotation and excludes it after source epoch replacement',async()=>{
  const f=await fixture(),id='aa'.repeat(32)
  const before=(await f.target.query('$keys',{kind:'receiveBridge',id})).value as {bridge:{sourceRecipient:{mailboxVerifyKey:string}}}
  const label=before.bridge.sourceRecipient.mailboxVerifyKey
  await f.target.rotateEpoch()
  const capsule=await f.target.exportReceiveBridge(id)
  await hydrate(f.source,f.target,capsule.packet)
  await f.source.openReceiveBridge({target:f.target.logId,capsule,device:{publicKey:f.device.identity.publicKey,wrapKey:f.device.wrapKey.publicKey,generation:f.generation}})
  await f.target.setKeysPolicy({distribution:'tree'})
  await f.target.rotateEpoch()
  expect((await f.target.keysNeedsRotation()).needsRotation).toBe(false)
  const treeCapsule=await f.target.exportReceiveBridge(id)
  await hydrate(f.source,f.target,treeCapsule.packet)
  expect((await f.source.exportFacts()).evidence.filter(e=>e.kind==='observation')).toHaveLength(0)
  await f.source.openReceiveBridge({target:f.target.logId,capsule:treeCapsule,device:{publicKey:f.device.identity.publicKey,wrapKey:f.device.wrapKey.publicKey,generation:f.generation}})
  await f.source.rotateEpoch()
  await f.target.observations.receive(await f.source.observations.export({kind:'query',topic:'$keys',input:{kind:'currentEpoch',group:'default'}}))
  await f.target.observations.reconcile()
  expect(await f.target.keysNeedsRotation()).toMatchObject({needsRotation:true,staleMembers:[label]})
  await expect(f.source.openReceiveBridge({target:f.target.logId,capsule,device:{publicKey:f.device.identity.publicKey,wrapKey:f.device.wrapKey.publicKey,generation:f.generation}})).rejects.toThrow('RECEIVE_BRIDGE_SOURCE_EPOCH_CHANGED')
  await f.target.rotateEpoch()
  expect((await f.target.keysNeedsRotation()).needsRotation).toBe(false)
  expect(((await f.target.query('$keys',{member:label})).value as {memberEpochs:Record<string,unknown>}).memberEpochs[String(f.target.currentEpoch())]).toBeUndefined()
},30000)

it('refuses a revoked device before installing keys and cannot restore an ordinary administrator after handover rollback',async()=>{
  const f=await fixture(),device={publicKey:f.device.identity.publicKey,wrapKey:f.device.wrapKey.publicKey,generation:f.generation}
  await hydrate(f.source,f.target,f.capsule.packet)
  const delivered=await f.source.openReceiveBridge({target:f.target.logId,capsule:f.capsule,device})
  await f.recipient.mergeFacts(await f.target.exportFacts())
  await f.source.authority.endorse({operationId:'revoke-bridge-device',command:{action:'revoke',epoch:'root',generation:f.generation}})
  await f.recipient.observations.receive(await f.source.authority.export({kind:'controllers'}))
  await f.recipient.observations.receive(await f.source.observations.export({kind:'query',topic:'$keys',input:{kind:'currentEpoch',group:'default'}}))
  await f.recipient.observations.reconcile()
  await expect(f.recipient.acceptReceiveBridge(delivered)).rejects.toThrow('RECEIVE_BRIDGE_DEVICE_UNAUTHORIZED')
  expect(f.recipient.hasEpochKey(f.target.currentEpoch())).toBe(false)
  expect(f.recipient.isWriter(f.device.identity.publicKey)).toBe(false)

  const pk=f.target.identity.publicKey,wrapKey=f.target.device.wrapKey.publicKey
  await f.target.authority.trust({source:f.source.logId,writer:true,administrator:true})
  const issued=await f.source.authority.endorse({operationId:'handover-existing-admin',command:{action:'issue',epoch:'root',grant:{nonce:'88'.repeat(16),publicKey:pk,wrapKey,capabilities:['member'],audiences:[f.target.logId],outbox:[]}}})
  await f.target.observations.receive(await f.source.observations.export({kind:'query',topic:'$keys',input:{kind:'currentEpoch',group:'default'}}))
  await f.target.observations.reconcile()
  const handoverProof=await f.target.exportReceiveBridge('aa'.repeat(32))
  await hydrate(f.source,f.target,handoverProof.packet)
  const handover=await f.source.openReceiveBridge({target:f.target.logId,capsule:handoverProof,device:{publicKey:pk,wrapKey,generation:issued.id}})
  await hydrate(f.target,f.source,handover.authority)
  await f.target.acceptReceiveBridge(handover)
  expect(f.target.isAdministrator(pk)).toBe(true)
  await f.source.authority.endorse({operationId:'revoke-former-admin',command:{action:'revoke',epoch:'root',generation:issued.id}})
  await f.target.observations.receive(await f.source.authority.export({kind:'controllers'}))
  await f.target.observations.reconcile()
  expect(f.target.isAdministrator(pk)).toBe(false)
  expect(f.target.isWriter(pk)).toBe(false)
},30000)

it('a recovery recipient survives Home epoch rotation and expires when the recovery method is disabled',async()=>{
  const f=await fixture(true)
  const input={target:f.target.logId,capsule:f.capsule,device:{publicKey:f.device.identity.publicKey,wrapKey:f.device.wrapKey.publicKey,generation:f.generation}}
  await hydrate(f.source,f.target,input.capsule.packet)
  await f.source.rotateEpoch()
  const delivered=await f.source.openReceiveBridge(input)
  await f.recipient.mergeFacts(await f.target.exportFacts())
  await hydrate(f.recipient,f.source,delivered.authority)
  expect((await (await f.recipient.acceptReceiveBridge(delivered)).materialized()).outcome).toBe('accepted')
  expect(f.recipient.epochKey(f.target.currentEpoch())).toEqual(f.target.epochKey(f.target.currentEpoch()))
  await f.source.authority.endorse({operationId:'disable-kit',command:{action:'setRecovery',epoch:'root',nonce:'bb'.repeat(16),key:null}})
  await expect(f.source.openReceiveBridge(input)).rejects.toThrow('RECEIVE_BRIDGE_RECOVERY_CHANGED')
},60000)
