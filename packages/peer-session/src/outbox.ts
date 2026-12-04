import { sha256Sync } from '@chronolog/canonical'
import { sealOutboxBatch, openOutboxMessage,deriveEpochRecipientKeyPair } from '@chronolog/crypto'
import { bytesToHex, hexToBytes, utf8, canonicalJson, encodeLogGenesis, encodeSignedOperation, normalizeOutboxPolicy, verifySignedOperation, validateOutboxOperation, outboxGrantProjection, outboxGrantMatches, outboxAuthority,
  normalizeOutboxBatch, normalizeOutboxLeaf, outboxLeafNode, type JsonValue, type LogGenesis, type SignedOperation } from '@chronolog/protocol'
import { casRef, parseCasRef, putBlobDag, decodeCasNode, type ContentAddressedStore, type BytesStore } from '@chronolog/records'
import { observationId, putObservationCertificate,
  readSharingBlob, FuelMeter, type NativeObservationCertificate, type VerifiedObservationContext } from '@chronolog/materializer'
import type { ApplicationSession } from './session.js'
import type { ObservationPacket } from './observations.js'
import {ObservationTransfers,type ObservationTransfer} from './observation-transfers.js'
import { inputOwnership } from './cas-ownership.js'

interface OutboxOptions {
  readonly store: BytesStore
  readonly prefix: string
  readonly session: ApplicationSession
  readonly cas: ContentAddressedStore
  readonly genesis: LogGenesis
  readonly signedOperation: (id: string) => Promise<SignedOperation | null>
  readonly context: () => VerifiedObservationContext | undefined
  readonly flush: () => Promise<void>
}
export interface OutboxMessageInput {
  readonly source: string
  readonly operation: string
  readonly index: number
  readonly salt: string
  readonly value: JsonValue
}

function groupRecipient(value:unknown,group:string):{readonly group:string;readonly recipientKey:string;readonly epoch:number} {
  if(value===null || typeof value!=='object' || Array.isArray(value))throw new Error('OUTBOX_GROUP_RECIPIENT_UNAVAILABLE')
  const row=value as Record<string,unknown>
  if(row.group!==group || typeof row.recipientKey!=='string' || !/^[0-9a-f]{2368}$/u.test(row.recipientKey) ||
    typeof row.epoch!=='number' || !Number.isSafeInteger(row.epoch) || row.epoch<0)throw new Error('OUTBOX_GROUP_RECIPIENT_UNAVAILABLE')
  return {group,recipientKey:row.recipientKey,epoch:row.epoch}
}

/** A sender commits one batch; transport can deliver and retry individual leaves independently. */
export class SessionOutbox {
  readonly #transfers:ObservationTransfers
  #closed=false
  constructor(private readonly options: OutboxOptions) {this.#transfers=new ObservationTransfers(options.cas,options.store,options.session.logId)}
  async close():Promise<void>{this.#closed=true;await this.#transfers.close()}
  readNodes(hashes:readonly string[]){return this.options.session.observations.readNodes(hashes)}
  releasePrepared(transfer:ObservationTransfer){return this.#transfers.release(transfer)}
  preparedTransfers(){return this.#transfers.list()}

  /** Publish this projection through ordinary verified sharing to let another log address a group. */
  async recipient(group='default') {
    if(group!=='default' && !/^[0-9a-f]{64}$/u.test(group))throw new Error('OUTBOX_GROUP_INVALID')
    const value=(await this.options.session.query('$keys',{kind:'currentEpoch',group})).value
    return groupRecipient(value,group)
  }

  /** Address the current locally known, replay-verified recipient group. A newer unseen rotation
   * can change its readers; no delivery or proof can establish global freshness in an offline log. */
  async sendToGroup(input:Omit<Parameters<SessionOutbox['send']>[0],'recipientPublicKey'|'recipientEpoch'> & {readonly group:string;readonly recipientEvidence:ObservationPacket}) {
    const {recipientEvidence,group,...send}=input
    if(group!=='default' && !/^[0-9a-f]{64}$/u.test(group))throw new Error('OUTBOX_GROUP_INVALID')
    if(recipientEvidence.certificate.source!==input.target)throw new Error('OUTBOX_TARGET_MISMATCH')
    await this.options.session.observations.receive(recipientEvidence)
    await this.options.flush()
    const result=this.options.context()?.resolve(input.target,{kind:'query',topic:'$keys',input:{kind:'currentEpoch',group}}).sufficient[0]?.result
    if(result?.present!==true)throw new Error('OUTBOX_GROUP_RECIPIENT_UNAVAILABLE')
    const value=groupRecipient(result.value,group)
    return this.send({...send,recipientPublicKey:value.recipientKey,recipientEpoch:value.epoch})
  }

  /** operationId is a durable local idempotency key. Reusing it returns the first prepared batch. */
  async send(input: {
    readonly operationId: string
    readonly authority?: ObservationPacket
    readonly generation: string
    readonly target: string
    readonly channel: string
    readonly recipientPublicKey: string
    readonly recipientEpoch: number
    readonly messages: readonly JsonValue[]
  }) {
    const { session, genesis } = this.options, policy = normalizeOutboxPolicy(genesis.initialTopics.$outbox)
    if (!policy.channels.includes(input.channel) || (input.authority !== undefined && input.authority.certificate.source !== outboxAuthority(policy,session.logId)) || (policy.authority !== 'self' && input.authority === undefined)) throw new Error('OUTBOX_POLICY_MISMATCH')
    if(input.authority!==undefined)await session.observations.receive(input.authority)
    const key = this.#preparedKey(input.operationId)
    if (!this.options.cas.retention.supported) throw new Error('OUTBOX_ATOMIC_STORAGE_REQUIRED')
    if (await this.options.store.get(key) !== null) return this.retry(input.operationId)
    const messages = input.messages.map(value => utf8(canonicalJson(value)))
    let sealed: Awaited<ReturnType<typeof sealOutboxBatch>>
    try {
      sealed = await sealOutboxBatch({ source: session.logId, author: session.identity.publicKey, target: input.target, channel: input.channel,
        generation: input.generation, wrapKey: session.device.wrapKey.publicKey, recipientPublicKey: hexToBytes(input.recipientPublicKey),
        recipientEpoch: input.recipientEpoch, messages })
    } finally { for (const message of messages) message.fill(0) }
    const publication = await this.options.cas.beginPublication()
    try {
      const cas = publication.cas
      for (const node of sealed.nodes) {
        if (casRef(await cas.put(node.bytes, node.links, 'public')) !== node.ref) throw new Error('OUTBOX_CAS_MISMATCH')
      }
      // Publish ciphertext retention and the retry record BEFORE authoring. The retention
      // revision serializes competing preparations in separate browser owners.
      for (;;) {
        const revision = await this.options.cas.retention.revision()
        if (await this.options.store.get(key) !== null) { await publication.abort(); break }
        if (await publication.finish({ owners: inputOwnership(session.logId, [sealed.batch.root]),
          writes: [{ key, value: utf8(canonicalJson(sealed.batch as unknown as JsonValue)) }] }, { revision })) break
      }
    } catch (error) { await publication.abort(); throw error }
    return this.retry(input.operationId)
  }

  #preparedKey(operationId: string): string {
    if (typeof operationId !== 'string' || operationId.length === 0 || utf8(operationId).length > 512 || [...operationId].some(c => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127)) throw new Error('OUTBOX_OPERATION_ID_INVALID')
    return this.options.prefix + '/outbox-prepared/' + bytesToHex(sha256Sync(utf8(operationId)))
  }

  /** Retry the original batch after any ambiguous storage/transport reply, including restart. */
  async retry(operationId: string, authority?: ObservationPacket) {
    const raw = await this.options.store.get(this.#preparedKey(operationId))
    if (raw === null) throw new Error('OUTBOX_PREPARATION_UNAVAILABLE')
    if (authority !== undefined) await this.options.session.observations.receive(authority)
    const batch = normalizeOutboxBatch(JSON.parse(new TextDecoder().decode(raw)))
    const operation = await this.options.session.submit({ operationId,
      visibility: 'public', awaitMaterialized: true, updates: [{ topic: '$outbox', input: batch as unknown as JsonValue }] })
    const signed = await this.options.signedOperation(operation.id)
    if (signed === null) throw new Error('OUTBOX_OPERATION_UNAVAILABLE')
    const { core } = await verifySignedOperation(signed)
    const original = validateOutboxOperation(this.options.genesis, core).batch
    if (canonicalJson(original as unknown as JsonValue) !== canonicalJson(batch as unknown as JsonValue)) throw new Error('OUTBOX_OPERATION_ID_CONFLICT')
    if ((await operation.materialized()).outcome !== 'accepted') throw new Error('OUTBOX_SEND_REJECTED')
    return { operation, count: batch.count }
  }

  /** Build a portable delivery using retained ciphertext. Recomputing against newer authority
   * evidence changes provisional validity, never the source operation or plaintext commitment. */
  async prepare(operation: string, index: number, authority?: ObservationPacket): Promise<ObservationPacket> {
    if(this.#closed)throw new Error('OBSERVATION_PREPARATION_CLOSED')
    if((await this.#transfers.list()).length>=128)throw new Error('OBSERVATION_PREPARATION_LIMIT')
    if (!/^[0-9a-f]{64}$/u.test(operation) || !Number.isInteger(index) || index < 0 || index >= 256) throw new Error('OUTBOX_DELIVERY_INVALID')
    if (authority !== undefined) await this.options.session.observations.receive(authority)
    await this.options.flush()
    const signed = await this.options.signedOperation(operation)
    if (signed === null) throw new Error('OUTBOX_OPERATION_UNAVAILABLE')
    const { core, opId } = await verifySignedOperation(signed)
    if (bytesToHex(opId) !== operation) throw new Error('OUTBOX_OPERATION_MISMATCH')
    const { policy, batch } = validateOutboxOperation(this.options.genesis, core)
    if (index >= batch.count) throw new Error('OUTBOX_DELIVERY_INVALID')
    if(policy.authority==='self') {
      const packet=await this.options.session.observations.prepare(outboxGrantProjection(policy,batch))
      try{await this.options.session.observations.receive(packet)}finally{await this.options.session.observations.releasePrepared(packet.transfer!)}
      await this.options.flush()
    }
    const grant = this.options.context()?.resolve(outboxAuthority(policy,this.options.session.logId), outboxGrantProjection(policy, batch)).sufficient[0]
    if (grant === undefined) throw new Error('OUTBOX_AUTHORITY_UNAVAILABLE')
    const publication=await this.options.cas.beginPublication(),cas=publication.cas
    let transfer:ObservationTransfer|undefined
    try{
    const siblings: string[] = []
    let leafRef = batch.root
    for (let depth = Math.ceil(Math.log2(batch.count)) - 1; depth >= 0; depth--) {
      const node = await cas.get(parseCasRef(leafRef), 'public')
      if (node === null) throw new Error('OUTBOX_CONTENT_UNAVAILABLE')
      const value = JSON.parse(new TextDecoder().decode(node.bytes)) as { format?: string; left: string; right: string }
      if (value.format !== 'chronolog-outbox-node/v1' || Object.keys(value).length !== 3) throw new Error('OUTBOX_CONTENT_INVALID')
      const right = (index >> depth) & 1
      siblings.unshift(right ? value.left : value.right)
      leafRef = right ? value.right : value.left
    }
    const raw = JSON.parse(new TextDecoder().decode(await readSharingBlob(cas, leafRef, 132096, new FuelMeter(1000000)))) as { format?: string; index?: number; leaf?: unknown }
    if (raw.format !== 'chronolog-outbox-leaf/v1' || raw.index !== index) throw new Error('OUTBOX_CONTENT_INVALID')
    const leaf = normalizeOutboxLeaf(raw.leaf)
    if (outboxLeafNode(leaf,index).ref !== leafRef) throw new Error('OUTBOX_CONTENT_INVALID')
    const present = grant.result.present && outboxGrantMatches(grant.result.value, this.options.session.logId, bytesToHex(core.author), batch, outboxAuthority(policy,this.options.session.logId))
    const genesisRef = casRef((await putBlobDag(cas, encodeLogGenesis(this.options.genesis), 'public')).hash)
    const operationRef = casRef((await putBlobDag(cas, encodeSignedOperation(signed), 'public')).hash)
    const certificate: NativeObservationCertificate = { format: 'chronolog-observation/v1', source: this.options.session.logId,
      native: { profile: 'outbox/v1', genesisRef, operationRef, authorityRef: observationId(grant), leafRef, siblings },
      projection: { kind: 'outbox-message', operation, index }, coverage: [operation],
      result: { present, value: present ? { author: bytesToHex(core.author), batch: batch as unknown as JsonValue, index, commitment: leaf.commitment } : null } }
    const ref = await putObservationCertificate(cas, certificate)
    transfer=await this.#transfers.acquire(ref)
    if(this.#closed)throw new Error('OBSERVATION_PREPARATION_CLOSED')
    await publication.finish()
    return {certificate,transfer,casNodes:await this.readNodes([parseCasRef(ref)])}
    }catch(error){if(transfer)await this.#transfers.release(transfer);await publication.abort();throw error}
  }

  /** Full-DAG convenience for bounded offline deliveries. Long histories use prepare/readNodes. */
  async export(operation:string,index:number,authority?:ObservationPacket):Promise<ObservationPacket>{
    const prepared=await this.prepare(operation,index,authority)
    try{
      const nodes=await this.options.cas.collectSubgraph([parseCasRef(prepared.transfer!.root)],{allowedPartition:'public',maxNodes:100000,maxBytes:64*1024*1024})
      const held=new Set(nodes.map(node=>node.hash))
      if(nodes.reduce((n,node)=>n+node.bytes.length,0)>64*1024*1024||nodes.some(node=>decodeCasNode(node.bytes).links.some(link=>!held.has(link))))throw new Error('OBSERVATION_PACKET_INCOMPLETE')
      return {certificate:prepared.certificate,casNodes:nodes.map(node=>({...node,partition:'public' as const}))}
    }finally{await this.releasePrepared(prepared.transfer!)}
  }

  /** Returns a commitment opening for a target reducer, after maintained authorization and decryption. */
  async open(packet: ObservationPacket,options:{readonly group?:string}={}): Promise<OutboxMessageInput> {
    const recipient = this.options.session.device.wrapKey
    const verified = await this.options.session.observations.receive(packet), c = verified.certificate
    if (!('native' in c)) throw new Error('OUTBOX_DELIVERY_INVALID')
    await this.options.flush()
    const usable = this.options.context()?.resolve(c.source, c.projection).sufficient[0]
    if (usable?.result.present !== true || usable.result.value === null || typeof usable.result.value !== 'object' || Array.isArray(usable.result.value)) throw new Error('OUTBOX_AUTHORITY_UNAVAILABLE')
    const claim = usable.result.value as { author: string; batch: unknown; commitment: string }, batch = normalizeOutboxBatch(claim.batch)
    if (batch.target !== this.options.session.logId) throw new Error('OUTBOX_TARGET_MISMATCH')
    const rawLeaf = JSON.parse(new TextDecoder().decode(await readSharingBlob(this.options.cas, c.native.leafRef, 132096, new FuelMeter(1000000)))) as { leaf?: unknown }
    const leaf = normalizeOutboxLeaf(rawLeaf.leaf)
    let shared:ReturnType<typeof deriveEpochRecipientKeyPair>|undefined
    if(options.group!==undefined) {
      const group=options.group
      if(group!=='default' && !/^[0-9a-f]{64}$/u.test(group))throw new Error('OUTBOX_GROUP_INVALID')
      const key=this.options.session.groups.key(group,batch.recipientEpoch)
      if(key===null)throw new Error('OUTBOX_GROUP_KEY_UNAVAILABLE')
      try {
        const state=(await this.options.session.query('$keys',{kind:'group',group})).value as {epochs?:Record<string,{scopeLogId:string;recipientKey?:string}>}|null
        const entry=state?.epochs?.[String(batch.recipientEpoch)]
        if(entry?.recipientKey===undefined)throw new Error('OUTBOX_GROUP_RECIPIENT_UNAVAILABLE')
        shared=deriveEpochRecipientKeyPair(key,{scopeLogId:entry.scopeLogId,group,epoch:batch.recipientEpoch})
        if(bytesToHex(shared.publicKey)!==entry.recipientKey)throw new Error('OUTBOX_GROUP_RECIPIENT_MISMATCH')
      } catch(error) {shared?.secretKey.fill(0);throw error} finally {key.fill(0)}
    }
    let message:Awaited<ReturnType<typeof openOutboxMessage>>
    try {message = await openOutboxMessage({ source: c.source, author: claim.author, batch, leaf, path: { index: c.projection.index, siblings: c.native.siblings },
      recipientPublicKey: shared?.publicKey??hexToBytes(recipient.publicKey), recipientPrivateKey: shared?.secretKey??recipient.privateKey })}
    finally {shared?.secretKey.fill(0)}
    try {
      const text = new TextDecoder('utf-8', { fatal: true }).decode(message.bytes), value = JSON.parse(text) as JsonValue
      if (canonicalJson(value) !== text) throw new Error('OUTBOX_JSON_NOT_CANONICAL')
      return { source: c.source, operation: c.projection.operation, index: c.projection.index, salt: bytesToHex(message.salt), value }
    } finally { message.bytes.fill(0); message.salt.fill(0) }
  }
}
