import {expect,it} from 'vitest'
import {MemoryBytesStore} from '@chronolog/records'
import {openApplicationDevice,createApplicationSession,createLogGenesis,type ApplicationSession} from '@chronolog/peer-session'

it('addresses a verified group epoch once, converges across recipients and excludes a removed device from later ciphertext',async()=>{
  const [sender,owner,reader,outsider]=await Promise.all([0,1,2,3].map(()=>openApplicationDevice({store:new MemoryBytesStore(),create:true})))
  const limits={maxFuel:200000,maxMemoryBytes:64*1024*1024}
  const origin=await createLogGenesis({creator:{publicKey:sender!.identity.publicKey},privateLog:false,limits,
    authority:{format:'chronolog-authority/v1',controllers:[sender!.identity.publicKey],threshold:1},
    outbox:{format:'chronolog-outbox/v1',authority:'self',channels:['messages']}})
  const destination=await createLogGenesis({creator:{publicKey:owner!.identity.publicKey,wrapKey:owner!.wrapKey.publicKey},
    members:[{publicKey:reader!.identity.publicKey,wrapKey:reader!.wrapKey.publicKey,reader:true}],privateLog:true,limits,
    topicAccess:{inbox:{requiredCapability:'reader'}},
    topics:{inbox:{module:'chronolog/outbox',config:{sources:{[origin.logId]:['messages']}},initialState:{}}}})
  const sessions:ApplicationSession[]=[]
  const source=await createApplicationSession({device:sender!,genesis:origin.genesisBytes,casNodes:origin.casNodes});sessions.push(source)
  const target=await createApplicationSession({device:owner!,genesis:destination.genesisBytes,casNodes:destination.casNodes,epochKeys:new Map([[0,destination.epoch0Key!]])});sessions.push(target)
  const peer=await createApplicationSession({device:reader!,genesis:destination.genesisBytes,casNodes:destination.casNodes});sessions.push(peer)
  const stranger=await createApplicationSession({device:outsider!,genesis:destination.genesisBytes,casNodes:destination.casNodes});sessions.push(stranger)
  try {
    const issued=await source.authority.endorse({operationId:'group-sender',command:{action:'issue',epoch:'root',grant:{nonce:'77'.repeat(16),publicKey:sender!.identity.publicKey,wrapKey:sender!.wrapKey.publicKey,capabilities:['member'],audiences:'any',outbox:[{channel:'messages',sources:'self',destinations:'any'}]}}})
    expect((await issued.operation.materialized()).outcome).toBe('accepted')
    const rotated=await target.rotateEpoch()
    expect((await rotated.operation.materialized()).outcome).toBe('accepted')
    const sync=async()=>{const facts=await target.exportFacts();await peer.mergeFacts(facts);await stranger.mergeFacts(facts)}
    await sync()
    const recipient=await target.outbox.recipient()
    expect(recipient.recipientKey).toHaveLength(2368)
    expect(await peer.outbox.recipient()).toEqual(recipient)
    const projection={kind:'query' as const,topic:'$keys',input:{kind:'currentEpoch',group:'default'}}
    const evidence=await target.observations.export(projection)
    const sent=await source.outbox.sendToGroup({operationId:'group-message',generation:issued.id,target:target.logId,channel:'messages',group:'default',recipientEvidence:evidence,messages:[{text:'everyone in this epoch'}]})
    const packet=await source.outbox.export(sent.operation.id,0)
    const a=await target.outbox.open(packet,{group:'default'}),b=await peer.outbox.open(packet,{group:'default'})
    expect(a).toEqual(b)
    expect(a.value).toEqual({text:'everyone in this epoch'})
    const consume=await target.submit({operationId:'consume-group-message',visibility:'encrypted',awaitMaterialized:true,updates:[{topic:'inbox',input:{command:'receive',arguments:{...a}}}]})
    expect((await consume.materialized()).outcome).toBe('accepted')
    await sync()
    const received=(await target.query('inbox',{query:'messages',arguments:{}})).value
    expect(Object.keys(received as object)).toHaveLength(1)
    expect((await peer.query('inbox',{query:'messages',arguments:{}})).value).toEqual(received)
    await expect(stranger.outbox.open(packet,{group:'default'})).rejects.toThrow('OUTBOX_GROUP_KEY_UNAVAILABLE')
    await expect(peer.outbox.open(packet)).rejects.toThrow()
    const removed=await target.removeMember(reader!.identity.publicKey)
    expect((await removed.materialized()).outcome).toBe('accepted')
    await sync()
    expect((await target.outbox.recipient()).recipientKey).not.toBe(recipient.recipientKey)
    const nextEvidence=await target.observations.export(projection)
    const next=await source.outbox.sendToGroup({operationId:'after-removal',generation:issued.id,target:target.logId,channel:'messages',group:'default',recipientEvidence:nextEvidence,messages:['remaining members']})
    const nextPacket=await source.outbox.export(next.operation.id,0)
    expect((await target.outbox.open(nextPacket,{group:'default'})).value).toBe('remaining members')
    await expect(peer.outbox.open(nextPacket,{group:'default'})).rejects.toThrow('OUTBOX_GROUP_KEY_UNAVAILABLE')
    // A newer complete source cut invalidates older projections. Ordinary maintenance
    // must rebuild retained witnesses and restore the already consumed first message
    // without an explicit reconcile call or another delivery of that old packet.
    for (const recipientSession of [target, peer]) {
      await expect.poll(async () => (await recipientSession.query('inbox',{query:'messages',arguments:{}})).value,
        {timeout:15000,interval:100}).toEqual(received)
    }
    // Rotation cannot erase already learned keys or retract confidentiality of old ciphertext.
    expect((await peer.outbox.open(packet,{group:'default'})).value).toEqual(a.value)
    // Address discovery alone retained no reciprocal relationship; explicitly learned newer
    // target knowledge still prevents an old supplied epoch from silently winning.
    expect((await source.exportFacts()).evidence.filter(e=>e.kind==='observation')).toHaveLength(0)
    await source.observations.receive(nextEvidence)
    await expect(source.outbox.sendToGroup({operationId:'stale-recipient',generation:issued.id,target:target.logId,channel:'messages',group:'default',recipientEvidence:evidence,messages:['must use newer known epoch']})).rejects.toThrow('OUTBOX_GROUP_RECIPIENT_STALE')
    const forged=structuredClone(nextEvidence)
    ;(forged.certificate.result as {value:unknown}).value={...(nextEvidence.certificate.result.value as object),recipientKey:outsider!.wrapKey.publicKey}
    await expect(source.outbox.sendToGroup({operationId:'forged-recipient',generation:issued.id,target:target.logId,channel:'messages',group:'default',recipientEvidence:forged,messages:['secret']})).rejects.toThrow()
  } finally {for(const session of sessions)await session.close()}
},60000)
