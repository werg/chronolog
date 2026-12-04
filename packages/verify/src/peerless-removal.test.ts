import { expect, it } from 'vitest'
import { encryptEpochPayload } from '@chronolog/crypto'
import { encodeEncryptedEnvelope, encodeSignedOperation, envelopeAad, hexToBytes, operationIdDigest, signOperationCore } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { createApplicationSession, createLogGenesis, openApplicationDevice } from '@chronolog/peer-session'

it('revokes an offline holder before an excluded administrator can decrypt the subgroup', async () => {
  const devices = await Promise.all([0, 1, 2].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
  const [owner, administrator, phone] = devices
  const member = (device: typeof devices[number], admin: boolean) => ({
    publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: admin,
  })
  const created = await createLogGenesis({ creator: member(owner!, true), privateLog: true })
  const sessions = await Promise.all(devices.map(device => createApplicationSession({ device, genesis: created.genesisBytes,
    casNodes: created.casNodes, ...(device === owner ? { epochKeys: new Map([[0, created.epoch0Key!]]) } : {}) })))
  const home = sessions[0]!, cli = sessions[1]!, lost = sessions[2]!
  try {
    for (const device of [administrator!, phone!]) expect((await (await home.admitMember(member(device, device === administrator))).materialized()).outcome).toBe('accepted')
    const journal = await home.groups.create({ members: [phone!.identity.publicKey], topics: { journal: { module: 'chronolog/crdt', export: 'lwwMap' } } })
    expect((await journal.operation.materialized()).outcome).toBe('accepted')
    const group = journal.groupId, initial = await home.exportFacts()
    await Promise.all([cli.mergeFacts(initial), lost.mergeFacts(initial)])
    expect(cli.groups.hasKey(group)).toBe(false)
    expect(lost.groups.hasKey(group)).toBe(true)
    const unauthorizedRotation = await cli.rotateEpoch({group})
    expect((await unauthorizedRotation.operation.materialized()).rejectionCode).toBe('group_holder_required')
    const removal = await cli.removeMember(phone!.identity.publicKey)
    expect((await removal.materialized()).outcome).toBe('accepted')
    expect(cli.isReader(phone!.identity.publicKey)).toBe(false)
    const control = await cli.exportFacts()
    await home.mergeFacts(control)
    expect(home.groups.get(group)?.minimumWriteEpoch).toBe(1)
    await expect(home.content.put(new Uint8Array(4), { group, deduplicate: true })).rejects.toThrow('KEY_ROTATION_REQUIRED')
    await expect(home.groups.seal(group, 'new row')).rejects.toThrow('KEY_ROTATION_REQUIRED')
    // Bypass every authoring helper: even a still-authorized holder cannot
    // inject a correctly signed, decryptable operation below the epoch floor.
    const stale = await signOperationCore({version:1,logId:hexToBytes(home.logId),author:hexToBytes(owner!.identity.publicKey),
      authorTimestampMs:BigInt(Date.now()),nonce:crypto.getRandomValues(new Uint8Array(16)),operationId:'stale-holder-write',
      visibility:'encrypted',encryptionContext:{group,epoch:0},updates:[{topic:home.resolveTopic('journal'),input:{key:'forbidden',value:true}}]},owner!.identity.privateKey)
    const opId=operationIdDigest(stale.coreBytes),author=hexToBytes(owner!.identity.publicKey),logId=hexToBytes(home.logId)
    const enc=await encryptEpochPayload(home.epochKey(0,group)!,0n,encodeSignedOperation(stale),envelopeAad(logId,opId,author,group))
    const envelope=encodeEncryptedEnvelope({version:1,logId,opId,author,group,epoch:0,nonce:enc.nonce,ciphertext:enc.ciphertext})
    await home.mergeFacts({publicOps:[],encryptedEnvelopes:[envelope],casNodes:[],retentions:[],evidence:[]})
    const rejected=await home.operations.get(Array.from(opId,b=>b.toString(16).padStart(2,'0')).join(''))
    expect((await rejected!.materialized()).rejectionCode).toBe('group_rotation_pending')
    const fresh = await home.rotateEpoch({ group })
    expect((await fresh.operation.materialized()).outcome).toBe('accepted')
    await lost.mergeFacts(await home.exportFacts())
    expect(lost.groups.hasKey(group, fresh.epoch)).toBe(false)
    await cli.mergeFacts(await home.exportFacts())
    expect(cli.groups.hasKey(group,0)).toBe(false)
    expect(cli.groups.hasKey(group,fresh.epoch)).toBe(false)
  } finally { await Promise.all(sessions.map(session => session.close())) }
})
