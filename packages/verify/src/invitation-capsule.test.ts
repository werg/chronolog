import {afterEach,expect,it} from 'vitest'
import fc from 'fast-check'
import {MessageChannel} from 'node:worker_threads'
import {readFile} from 'node:fs/promises'
import {createApplicationOwner} from '../../peer-session/src/session-owner.js'
import {connectApplicationOwner} from '../../peer-session/src/worker-application.js'
import type {ApplicationWorkerEndpoint} from '../../peer-session/src/worker-transport.js'
import {MemoryBytesStore} from '@chronolog/records'
import {createApplicationSession,createBuiltinRuntime,createLogGenesis,openApplicationDevice,sqliteProvider,type ApplicationSession} from '@chronolog/peer-session'
import {authorityCommandId,encodeSignedOperation,hexToBytes,signOperationCore,type AuthorityCommand,type JsonValue} from '@chronolog/protocol'

const sessions:ApplicationSession[]=[]
const owners:{close():Promise<void>}[]=[]
afterEach(async()=>{for(const owner of owners.splice(0))await owner.close();for(const session of sessions.splice(0))await session.close()})
async function fixture() {
  const owner=await openApplicationDevice({store:new MemoryBytesStore(),create:true})
  const sourceOwner=await openApplicationDevice({store:new MemoryBytesStore(),create:true})
  const receiverStore=new MemoryBytesStore(),receiver=await openApplicationDevice({store:receiverStore,create:true})
  const sourceGenesis=await createLogGenesis({privateLog:false,creator:{publicKey:sourceOwner.identity.publicKey},authority:{format:'chronolog-authority/v1',controllers:[sourceOwner.identity.publicKey],threshold:1}})
  const source=await createApplicationSession({device:sourceOwner,genesis:sourceGenesis.genesisBytes,casNodes:sourceGenesis.casNodes})
  sessions.push(source)
  const created=await createLogGenesis({privateLog:true,creator:{publicKey:owner.identity.publicKey,wrapKey:owner.wrapKey.publicKey},
    authority:{format:'chronolog-authority/v1',controllers:[owner.identity.publicKey],threshold:1},
    outbox:{format:'chronolog-outbox/v1',authority:'self',channels:['invitations']},
    imports:{app:`export default {reduce(s,tx,ctx){return ctx.can('writer')?{ok:true,state:tx.payload}:{ok:false,code:'writer_required'}}}`},
    topics:{app:{module:'app',initialState:null}}})
  const target=await createApplicationSession({device:owner,genesis:created.genesisBytes,casNodes:created.casNodes,epochKeys:new Map([[0,created.epoch0Key!]])})
  sessions.push(target);source.observations.stopMaintenance();target.observations.stopMaintenance()
  expect((await (await target.authority.trust({source:source.logId,writer:true})).materialized()).outcome).toBe('accepted')
  const command:AuthorityCommand={action:'issue',epoch:'root',grant:{nonce:'11'.repeat(16),publicKey:receiver.identity.publicKey,wrapKey:receiver.wrapKey.publicKey,capabilities:['member'],audiences:[target.logId],outbox:[]}}
  const generation=authorityCommandId(source.logId,command)
  expect((await (await source.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$authority',input:{command:'endorse',arguments:{command}} as unknown as JsonValue}]})).materialized()).outcome).toBe('accepted')
  const projection={kind:'authority' as const,query:{kind:'authorized' as const,generation,publicKey:receiver.identity.publicKey,wrapKey:receiver.wrapKey.publicKey,target:target.logId,capability:'member'}}
  const authority=await source.observations.export(projection)
  const capsule=await target.prepareInvitation({id:'aa'.repeat(32),source:source.logId,generation,publicKey:receiver.identity.publicKey,wrapKey:receiver.wrapKey.publicKey,authority})
  const openReceiver=async()=>{
    const session=await createApplicationSession({device:receiver,genesis:created.genesisBytes,casNodes:created.casNodes})
    sessions.push(session);session.observations.stopMaintenance();await session.mergeFacts(await target.exportFacts());return session
  }
  return {owner,receiver,receiverStore,source,target,created,generation,projection,authority,capsule,openReceiver}
}

it('delivers an encrypted invitation through the pinned outbox and admits with the inviter offline',async()=>{
  const f=await fixture()
  const command:AuthorityCommand={action:'issue',epoch:'root',grant:{nonce:'42'.repeat(16),publicKey:f.owner.identity.publicKey,
    wrapKey:f.owner.wrapKey.publicKey,capabilities:['member'],audiences:'self',
    outbox:[{channel:'invitations',sources:'self',destinations:[f.source.logId]}]}}
  const generation=authorityCommandId(f.target.logId,command)
  await f.target.authority.endorse({operationId:'invite-sender',command})
  const sent=await f.target.outbox.send({operationId:'invitation-delivery',generation,target:f.source.logId,channel:'invitations',
    recipientPublicKey:f.receiver.wrapKey.publicKey,recipientEpoch:0,messages:[f.capsule as unknown as JsonValue]})
  const packet=await f.target.outbox.export(sent.operation.id,0)
  const sourceFacts=await f.source.exportFacts()
  let replayLoads=0
  const mailbox=await createApplicationSession({device:await openApplicationDevice({store:f.receiverStore}),genesis:f.source.genesisBytes,casNodes:sourceFacts.casNodes,
    builtins: createBuiltinRuntime({ providers: [sqliteProvider({ load: async()=>{replayLoads++;return WebAssembly.compile(await readFile(new URL('../../sqlite-cas/wasm/sqlite-cas.wasm',import.meta.url)))} })] })})
  expect(replayLoads).toBe(0)
  sessions.push(mailbox);mailbox.observations.stopMaintenance()
  await mailbox.mergeFacts(sourceFacts)
  const recipient=await f.openReceiver()
  await f.source.close();await f.target.close()
  const opening=await mailbox.outbox.open(packet)
  expect(replayLoads).toBe(1)
  expect(await mailbox.outbox.open(packet)).toEqual(opening)
  expect(replayLoads).toBe(1)
  expect(opening.source).toBe(f.target.logId)
  expect(opening.value).toEqual(f.capsule)
  const accepted=await recipient.acceptInvitation(opening.value as unknown as typeof f.capsule)
  expect((await accepted.materialized()).outcome).toBe('accepted')
  expect((await (await recipient.submit({awaitMaterialized:true,updates:[{topic:'app',input:{message:'outbox invitation'}}]})).materialized()).outcome).toBe('accepted')
  expect((await recipient.query('app')).value).toEqual({message:'outbox invitation'})
},30000)

it('keeps pending receive permission separate from membership, then joins and retains keys without any other live participant',async()=>{
  const f=await fixture(),recipient=await f.openReceiver()
  expect(recipient.isReader(f.receiver.identity.publicKey)).toBe(false)
  expect(recipient.isMember(f.receiver.identity.publicKey)).toBe(false)
  expect((await recipient.keysNeedsRotation()).needsRotation).toBe(false)
  const facts=await f.target.exportFacts()
  expect(facts.evidence.some(e=>e.kind==='key-exposure' && (e.payload as {recipient?:{publicKey?:string}}).recipient?.publicKey===f.receiver.identity.publicKey)).toBe(true)
  // Bypass the SDK authoring helpers: possessing an invitation grants no control rights.
  const signed=await signOperationCore({version:1,logId:hexToBytes(f.target.logId),author:hexToBytes(f.receiver.identity.publicKey),operationId:'forged-permit',
    authorTimestampMs:BigInt(Date.now()+1),nonce:new Uint8Array(16).fill(77),visibility:'public',updates:[{topic:'$admission',input:{action:'createReceivePermit',permit:{...f.capsule.permit,id:'bb'.repeat(32)} as unknown as JsonValue}}]},f.receiver.identity.privateKey)
  await recipient.mergeFacts({publicOps:[encodeSignedOperation(signed)],encryptedEnvelopes:[],casNodes:[],retentions:[],evidence:[]})
  expect((await recipient.query('$admission',{kind:'receivePermit',id:'bb'.repeat(32)})).value).toBeNull()
  const epoch=f.capsule.permit.epochs[0]!
  const prematureBox=await signOperationCore({version:1,logId:hexToBytes(f.target.logId),author:hexToBytes(f.receiver.identity.publicKey),operationId:'premature-box',
    authorTimestampMs:BigInt(Date.now()+1),nonce:new Uint8Array(16).fill(78),visibility:'public',updates:[{topic:'$keys',input:{action:'grantGroupBoxes',group:epoch.group,
      member:f.receiver.identity.publicKey,epochBoxes:{[String(epoch.epoch)]:f.capsule.boxes[0]!}} as unknown as JsonValue}]},f.receiver.identity.privateKey)
  await recipient.mergeFacts({publicOps:[encodeSignedOperation(prematureBox)],encryptedEnvelopes:[],casNodes:[],retentions:[],evidence:[]})
  expect(((await recipient.query('$keys',{member:f.receiver.identity.publicKey})).value as {memberEpochs:unknown}).memberEpochs).toEqual({})
  const expected=f.target.epochKey(f.capsule.permit.epochs[0]!.epoch)
  await f.source.close();await f.target.close()
  const owner=createApplicationOwner(recipient),channel=new MessageChannel()
  owners.push(owner)
  owner.attach(channel.port1 as unknown as ApplicationWorkerEndpoint)
  const client=await connectApplicationOwner(channel.port2 as unknown as ApplicationWorkerEndpoint,{applicationId:recipient.applicationId})
  const accepted=await client.acceptInvitation(f.capsule)
  expect((await accepted.materialized()).outcome).toBe('accepted')
  expect(recipient.isWriter(f.receiver.identity.publicKey)).toBe(true)
  expect(recipient.isAdministrator(f.receiver.identity.publicKey)).toBe(false)
  expect(recipient.epochKey(f.capsule.permit.epochs[0]!.epoch)).toEqual(expected)
  expect((await recipient.keysNeedsRotation()).needsRotation).toBe(false)
  const write=await recipient.submit({awaitMaterialized:true,updates:[{topic:'app',input:{message:'peerless'}}]})
  expect((await write.materialized()).outcome).toBe('accepted')
  await client.detach();await owner.close()
  const restored=await openApplicationDevice({store:f.receiverStore})
  const cold=await createApplicationSession({device:restored,genesis:f.created.genesisBytes,casNodes:f.created.casNodes})
  sessions.push(cold);cold.observations.stopMaintenance()
  expect(cold.isWriter(f.receiver.identity.publicKey)).toBe(true)
  expect(cold.epochKey(f.capsule.permit.epochs[0]!.epoch)).toEqual(expected)
  expect((await cold.query('app')).value).toEqual({message:'peerless'})
},30000)

it('retains exposure after permit revocation, refuses stale capsules and rotates without the pending recipient',async()=>{
  const f=await fixture(),recipient=await f.openReceiver()
  expect((await (await f.target.revokeInvitation(f.capsule.permit.id)).materialized()).outcome).toBe('accepted')
  expect(await f.target.keysNeedsRotation()).toMatchObject({needsRotation:true,staleMembers:[f.receiver.identity.publicKey]})
  await recipient.mergeFacts(await f.target.exportFacts())
  await expect(recipient.acceptInvitation(f.capsule)).rejects.toThrow('INVITATION_PERMISSION_UNAVAILABLE')
  expect(recipient.hasEpochKey(f.capsule.permit.epochs[0]!.epoch)).toBe(false)
  await f.target.rotateEpoch()
  expect((await f.target.keysNeedsRotation()).needsRotation).toBe(false)
  await recipient.mergeFacts(await f.target.exportFacts())
  expect(recipient.hasEpochKey(f.target.currentEpoch())).toBe(false)
},30000)

it('tracks native grant revocation and rejects substituted recipient and epoch bindings',async()=>{
  const f=await fixture(),recipient=await f.openReceiver()
  await expect(recipient.acceptInvitation({...f.capsule,permit:{...f.capsule.permit,wrapKey:f.owner.wrapKey.publicKey}})).rejects.toThrow('INVITATION_RECIPIENT_MISMATCH')
  await expect(recipient.acceptInvitation({...f.capsule,permit:{...f.capsule.permit,epochs:f.capsule.permit.epochs.map(e=>({...e,keyCommitment:'ee'.repeat(32)}))}})).rejects.toThrow('INVITATION_PERMISSION_UNAVAILABLE')
  await fc.assert(fc.asyncProperty(fc.uint8Array({minLength:32,maxLength:32}),async bytes=>{
    const commitment=Buffer.from(bytes).toString('hex')
    fc.pre(commitment!==f.capsule.permit.epochs[0]!.keyCommitment)
    await expect(recipient.acceptInvitation({...f.capsule,permit:{...f.capsule.permit,epochs:f.capsule.permit.epochs.map(e=>({...e,keyCommitment:commitment}))}})).rejects.toThrow('INVITATION_PERMISSION_UNAVAILABLE')
    expect(recipient.hasEpochKey(f.capsule.permit.epochs[0]!.epoch)).toBe(false)
  }),{numRuns:8})
  await f.source.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$authority',input:{command:'endorse',arguments:{command:{action:'revoke',epoch:'root',generation:f.generation}}}}]})
  const removed=await f.source.observations.export(f.projection)
  await f.target.observations.receive(removed)
  expect(await f.target.keysNeedsRotation()).toMatchObject({needsRotation:true,staleMembers:[f.receiver.identity.publicKey]})
  await recipient.observations.receive(removed)
  await expect(recipient.acceptInvitation(f.capsule)).rejects.toThrow('INVITATION_PERMISSION_UNAVAILABLE')
},30000)
