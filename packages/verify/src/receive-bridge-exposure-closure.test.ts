import {afterEach,expect,it} from 'vitest'
import {MemoryBytesStore,createApplicationSession,createLogGenesis,openApplicationDevice,type ApplicationSession,type KeyGroupState} from '@chronolog/peer-session'
import {verifiedKeyExposures} from '../../materializer/src/key-exposure.js'

type BridgeView = {readonly bridge:{readonly sourceRecipient:{readonly mailboxVerifyKey:string}};readonly live:boolean}
const keysGroup=(session:ApplicationSession)=>(session.topic('$keys') as unknown as {groups:{default:KeyGroupState}}).groups.default
const sessions:ApplicationSession[]=[]
afterEach(async()=>{for(const session of sessions.splice(0))await session.close()})

for(const cut of [false,true])it(`records exact reachable exposure closure for group/device (chain break: ${cut}); descriptor survives source expiry`,async()=>{
  const [issuer,owner,receiver,newcomer]=await Promise.all([0,1,2,3].map(()=>openApplicationDevice({store:new MemoryBytesStore(),create:true})))
  const sourceGenesis=await createLogGenesis({privateLog:true,creator:{publicKey:issuer!.identity.publicKey,wrapKey:issuer!.wrapKey.publicKey},authority:{format:'chronolog-authority/v1',controllers:[issuer!.identity.publicKey],threshold:1}})
  const source=await createApplicationSession({device:issuer!,genesis:sourceGenesis.genesisBytes,casNodes:sourceGenesis.casNodes,epochKeys:new Map([[0,sourceGenesis.epoch0Key!]])})
  const targetGenesis=await createLogGenesis({privateLog:true,creator:{publicKey:owner!.identity.publicKey,wrapKey:owner!.wrapKey.publicKey}})
  const target=await createApplicationSession({device:owner!,genesis:targetGenesis.genesisBytes,casNodes:targetGenesis.casNodes,epochKeys:new Map([[0,targetGenesis.epoch0Key!]])})
  sessions.push(source,target);source.observations.stopMaintenance();target.observations.stopMaintenance()
  await source.rotateEpoch()
  await target.authority.trust({source:source.logId,writer:true})
  await target.rotateEpoch();await target.rotateEpoch()
  const beforeCut=Object.values(keysGroup(target).epochs).map(e=>e.keyCommitment)
  if(cut){
    await target.setKeysPolicy({history:'from-join'})
    const admitted=await target.admitMember({publicKey:newcomer!.identity.publicKey,wrapKey:newcomer!.wrapKey.publicKey,reader:true,writer:true})
    expect((await admitted.materialized()).outcome).toBe('accepted')
    await target.setKeysPolicy({history:'visible'})
  }
  const group=keysGroup(target)
  const reachable:string[]=[]
  for(let epoch=group.currentEpoch;epoch>=0;epoch--){
    const entry=group.epochs[String(epoch)]!;reachable.push(entry.keyCommitment)
    if(!entry.prev)break
  }
  if(cut){expect(reachable).toHaveLength(1);expect(beforeCut).not.toContain(reachable[0])}
  else expect(reachable.length).toBeGreaterThan(1)
  const issued=await source.authority.endorse({operationId:'closure-device',command:{action:'issue',epoch:'root',grant:{nonce:'11'.repeat(16),publicKey:receiver!.identity.publicKey,wrapKey:receiver!.wrapKey.publicKey,capabilities:['member'],audiences:[target.logId],outbox:[]}}})
  const projection={kind:'query' as const,topic:'$keys',input:{kind:'currentEpoch',group:'default'}}
  const packet=await source.observations.export(projection),id='aa'.repeat(32)
  const capsule=await target.prepareReceiveBridge({id,source:source.logId,sourceGroup:'default',packet})
  const bridge=(capsule.packet.certificate.result.value as unknown as BridgeView).bridge
  const before=verifiedKeyExposures((await target.exportFacts()).evidence??[],target.logId)
  const bridgeExposed=before.filter(e=>e.payload.recipient.publicKey===bridge.sourceRecipient.mailboxVerifyKey).map(e=>e.payload.keyCommitment)
  expect(new Set(bridgeExposed)).toEqual(new Set(reachable))
  const delivered=await source.openReceiveBridge({target:target.logId,capsule,device:{publicKey:receiver!.identity.publicKey,wrapKey:receiver!.wrapKey.publicKey,generation:issued.id}})
  const deviceExposed=verifiedKeyExposures(delivered.exposures,target.logId)
  expect(new Set(deviceExposed.map(e=>e.payload.keyCommitment))).toEqual(new Set(reachable))
  expect(deviceExposed.every(e=>e.payload.recipient.publicKey===receiver!.identity.publicKey && e.payload.recipient.wrapKey===receiver!.wrapKey.publicKey)).toBe(true)
  if(!cut){
    const recipient=await createApplicationSession({device:receiver!,genesis:targetGenesis.genesisBytes,casNodes:targetGenesis.casNodes})
    sessions.push(recipient);recipient.observations.stopMaintenance()
    await recipient.mergeFacts(await target.exportFacts())
    const direct=new Set(delivered.permit.epochs.map(e=>e.keyCommitment))
    const stripped={...delivered,exposures:delivered.exposures.filter(e=>direct.has((e.payload as {keyCommitment:string}).keyCommitment))}
    expect(stripped.exposures.length).toBeLessThan(delivered.exposures.length)
    await expect(recipient.acceptReceiveBridge(stripped)).rejects.toThrow('RECEIVE_BRIDGE_EXPOSURE_MISSING')
    expect(recipient.hasEpochKey(target.currentEpoch())).toBe(false)
    expect((await (await recipient.acceptReceiveBridge(delivered)).materialized()).outcome).toBe('accepted')
  }
  await source.rotateEpoch()
  await target.observations.receive(await source.observations.export(projection));await target.observations.reconcile()
  const expired=(await target.query('$keys',{kind:'receiveBridge',id})).value as BridgeView
  expect(expired?.bridge).toEqual(bridge)
  expect(expired.live).toBe(false)
  expect((await target.keysNeedsRotation()).staleMembers).toContain(bridge.sourceRecipient.mailboxVerifyKey)
},30000)
