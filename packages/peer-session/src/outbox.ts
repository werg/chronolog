import { ObservationInputsRequiredError } from './observation-errors.js'
import { sha256Sync } from '@chronolog/canonical'
import { sealOutboxBatch, openOutboxMessage,deriveEpochRecipientKeyPair } from '@chronolog/crypto'
import { bytesToHex, hexToBytes, utf8, canonicalJson, encodeSignedOperation, verifySignedOperation, validateOutboxOperation, outboxAuthority, outboxPolicyOf, commandRequestKey, operationRequestIdentity,
  normalizeOutboxBatch, normalizeOutboxLeaf, outboxLeafNode, type JsonValue, type LogGenesis, type SignedOperation } from '@chronolog/protocol'
import { casRef, parseCasRef, putBlobDag, decodeCasNode, type ContentAddressedStore, type BytesStore } from '@chronolog/records'
import { observationId, putObservationCertificate,
  readSharingBlob, FuelMeter, observationVerificationBudget, coreExecutionIntent, createOutboxObservation, VerifiedObservationContext, MissingDependencyError, type QuickJsSandboxOptions } from '@chronolog/materializer'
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
  readonly sandboxOptions: () => Promise<QuickJsSandboxOptions>
  readonly flush: () => Promise<void>
}
export interface OutboxMessageInput {
  readonly source: string
  readonly requestKey: string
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

  /** Verify the addressed group epoch without creating a reciprocal authorization dependency.
   * Any already retained target knowledge still constrains the supplied source cut. */
  async sendToGroup(input:Omit<Parameters<SessionOutbox['send']>[0],'recipientPublicKey'|'recipientEpoch'> & {readonly group:string;readonly recipientEvidence:ObservationPacket}) {
    const {recipientEvidence,group,...send}=input
    if(group!=='default' && !/^[0-9a-f]{64}$/u.test(group))throw new Error('OUTBOX_GROUP_INVALID')
    if(recipientEvidence.certificate.source!==input.target)throw new Error('OUTBOX_TARGET_MISMATCH')
    let verification:string|undefined
    let packet=recipientEvidence
    let recipient:{readonly recipientKey:string;readonly epoch:number}
    try {
      for(;;) {
        const step=await this.options.session.observations.verifyStep(packet,{verification})
        if(step.status==='requires-inputs')throw new ObservationInputsRequiredError(step)
        verification=step.verification
        if(step.status==='pending') {
          if(step.missing.length)throw new MissingDependencyError(step.missing[0]!,'cas')
          packet={...recipientEvidence,casNodes:[]}
          continue
        }
        await this.options.flush()
        const supplied=await VerifiedObservationContext.verify([step.verified.id],{
          cas:this.options.cas,fuelBudget:observationVerificationBudget(this.options.genesis.limits.maxFuel),
          maxMemoryBytes:this.options.genesis.limits.maxMemoryBytes,sandboxOptions:await this.options.sandboxOptions()})
        const held=this.options.context(),joined=held===undefined?supplied:VerifiedObservationContext.join([held,supplied])
        const projection={kind:'query' as const,topic:'$keys',input:{kind:'currentEpoch',group}}
        const adequate=joined.resolve(input.target,projection).sufficient.find(c=>observationId(c)===step.verified.id)
        if(adequate===undefined)throw new Error('OUTBOX_GROUP_RECIPIENT_STALE')
        if(adequate.result.present!==true)throw new Error('OUTBOX_GROUP_RECIPIENT_UNAVAILABLE')
        recipient=groupRecipient(adequate.result.value,group)
        break
      }
    } finally { if(verification!==undefined)await this.options.session.observations.cancelVerification(verification) }
    return this.send({...send,recipientPublicKey:recipient.recipientKey,recipientEpoch:recipient.epoch})
  }

  /** An exact retry reuses the original encrypted batch. Changed intent requires a new operationId. */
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
    const { session, genesis } = this.options, policy = outboxPolicyOf(genesis)
    if (policy === null) throw new Error('OUTBOX_POLICY_UNAVAILABLE')
    if (!policy.channels.includes(input.channel) || (input.authority !== undefined && input.authority.certificate.source !== outboxAuthority(policy,session.logId)) || (policy.authority !== 'self' && input.authority === undefined)) throw new Error('OUTBOX_POLICY_MISMATCH')
    if(input.authority!==undefined)await session.observations.receive(input.authority)
    const key = this.#preparedKey(input.operationId)
    const intent = bytesToHex(sha256Sync(utf8(canonicalJson({ generation: input.generation, target: input.target, channel: input.channel,
      recipientPublicKey: input.recipientPublicKey, recipientEpoch: input.recipientEpoch, messages: [...input.messages] }))))
    const existing = await this.#prepared(input.operationId)
    if (existing !== null) {
      if (existing.intent !== intent) throw new Error('OUTBOX_OPERATION_ID_CONFLICT')
      return this.retry(input.operationId)
    }
    if (!this.options.cas.retention.supported) throw new Error('OUTBOX_ATOMIC_STORAGE_REQUIRED')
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
        const competing = await this.#prepared(input.operationId)
        if (competing !== null) {
          await publication.abort()
          if (competing.intent !== intent) throw new Error('OUTBOX_OPERATION_ID_CONFLICT')
          break
        }
        if (await publication.finish({ owners: inputOwnership(session.logId, [sealed.batch.root]),
          writes: [{ key, value: utf8(canonicalJson({ format: 'chronolog-outbox-prepared/v2', intent, batch: sealed.batch as unknown as JsonValue })) }] }, { revision })) break
      }
    } catch (error) { await publication.abort(); throw error }
    return this.retry(input.operationId)
  }

  #preparedKey(operationId: string): string {
    if (typeof operationId !== 'string' || operationId.length === 0 || utf8(operationId).length > 512 || [...operationId].some(c => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127)) throw new Error('OUTBOX_OPERATION_ID_INVALID')
    return this.options.prefix + '/outbox-prepared/' + bytesToHex(sha256Sync(utf8(operationId)))
  }

  async #prepared(operationId: string) {
    const raw = await this.options.store.get(this.#preparedKey(operationId))
    if (raw === null) return null
    const record = JSON.parse(new TextDecoder().decode(raw)) as { format?: unknown; intent?: unknown; batch?: unknown }
    if (record.format !== 'chronolog-outbox-prepared/v2' || typeof record.intent !== 'string' || !/^[0-9a-f]{64}$/u.test(record.intent) || Object.keys(record).length !== 3)
      throw new Error('OUTBOX_PREPARATION_INVALID')
    return { intent: record.intent, batch: normalizeOutboxBatch(record.batch) }
  }

  /** Retry the original batch after any ambiguous storage/transport reply, including restart. */
  async retry(operationId: string, authority?: ObservationPacket) {
    const prepared = await this.#prepared(operationId)
    if (prepared === null) throw new Error('OUTBOX_PREPARATION_UNAVAILABLE')
    if (authority !== undefined) await this.options.session.observations.receive(authority)
    const { batch } = prepared
    const operation = await this.options.session.submit({ operationId,
      visibility: 'public', awaitMaterialized: true, updates: [{ topic: '$outbox', input: { command: 'send', arguments: batch as unknown as JsonValue } }] })
    const signed = await this.options.signedOperation(operation.id)
    if (signed === null) throw new Error('OUTBOX_OPERATION_UNAVAILABLE')
    const { core } = await verifySignedOperation(signed)
    const original = validateOutboxOperation(this.options.genesis, core).batch
    if (canonicalJson(original as unknown as JsonValue) !== canonicalJson(batch as unknown as JsonValue)) throw new Error('OUTBOX_OPERATION_ID_CONFLICT')
    const receipt = await operation.materialized()
    if (receipt.outcome !== 'accepted') throw new Error('OUTBOX_SEND_REJECTED:' + (receipt.rejectionCode ?? 'unknown'))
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
    let signed = await this.options.signedOperation(operation)
    if (signed === null) throw new Error('OUTBOX_OPERATION_UNAVAILABLE')
    const { core, opId } = await verifySignedOperation(signed)
    if (bytesToHex(opId) !== operation) throw new Error('OUTBOX_OPERATION_MISMATCH')
    const { batch } = validateOutboxOperation(this.options.genesis, core)
    if (index >= batch.count) throw new Error('OUTBOX_DELIVERY_INVALID')
    const requestKey = commandRequestKey(operationRequestIdentity(core))
    const execution = await this.options.session.observations.prepare({ kind: 'query', topic: '$outbox', input: { query: 'message', arguments: { requestKey, index } } })
    try {
    const rawRecord = execution.certificate.result.present ? execution.certificate.result.value : null
    if (rawRecord !== null && typeof rawRecord === 'object' && !Array.isArray(rawRecord)) {
      const record = rawRecord as Record<string, JsonValue>
      if (record.intent !== coreExecutionIntent(core) || typeof record.operation !== 'string') throw new Error('OUTBOX_OPERATION_ID_CONFLICT')
      operation = record.operation
      signed = await this.options.signedOperation(operation)
      if (signed === null) throw new Error('OUTBOX_OPERATION_UNAVAILABLE')
    }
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
    const operationRef = casRef((await putBlobDag(cas, encodeSignedOperation(signed), 'public')).hash)
    const certificate = await createOutboxObservation({ source: this.options.session.logId,
      outbox: { profile: 'outbox-opening/v2', operationRef, executionRef: observationId(execution.certificate), leafRef, siblings },
      projection: { kind: 'outbox-message', requestKey, index } }, {
      cas, sandboxOptions: await this.options.sandboxOptions(), fuelBudget: observationVerificationBudget(this.options.genesis.limits.maxFuel), maxMemoryBytes: this.options.genesis.limits.maxMemoryBytes })
    const ref = await putObservationCertificate(cas, certificate)
    transfer=await this.#transfers.acquire(ref)
    if(this.#closed)throw new Error('OBSERVATION_PREPARATION_CLOSED')
    await publication.finish()
    return {certificate,transfer,casNodes:await this.readNodes([parseCasRef(ref)])}
    }catch(error){if(transfer)await this.#transfers.release(transfer);await publication.abort();throw error}
    } finally { if (execution.transfer) await this.options.session.observations.releasePrepared(execution.transfer) }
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
    const local = packet.certificate.source === this.options.session.logId
    const verified = await (local ? this.options.session.observations.verify(packet) : this.options.session.observations.receive(packet)), c = verified.certificate
    if (!('outbox' in c)) throw new Error('OUTBOX_DELIVERY_INVALID')
    await this.options.flush()
    const result = local
      ? { present: true, value: (await this.options.session.query('$outbox', { query: 'message', arguments: { requestKey: c.projection.requestKey, index: c.projection.index } })).value }
      : this.options.context()?.resolve(c.source, c.projection).sufficient[0]?.result
    if (result?.present !== true || result.value === null || typeof result.value !== 'object' || Array.isArray(result.value)) throw new Error('OUTBOX_AUTHORITY_UNAVAILABLE')
    const claim = result.value as { author: string; requestKey: string; batch: unknown; commitment: string }, batch = normalizeOutboxBatch(claim.batch)
    if (batch.target !== this.options.session.logId) throw new Error('OUTBOX_TARGET_MISMATCH')
    const rawLeaf = JSON.parse(new TextDecoder().decode(await readSharingBlob(this.options.cas, c.outbox.leafRef, 132096, new FuelMeter(1000000)))) as { leaf?: unknown }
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
    try {message = await openOutboxMessage({ source: c.source, author: claim.author, batch, leaf, path: { index: c.projection.index, siblings: c.outbox.siblings },
      recipientPublicKey: shared?.publicKey??hexToBytes(recipient.publicKey), recipientPrivateKey: shared?.secretKey??recipient.privateKey })}
    finally {shared?.secretKey.fill(0)}
    try {
      const text = new TextDecoder('utf-8', { fatal: true }).decode(message.bytes), value = JSON.parse(text) as JsonValue
      if (canonicalJson(value) !== text) throw new Error('OUTBOX_JSON_NOT_CANONICAL')
      return { source: c.source, requestKey: claim.requestKey, index: c.projection.index, salt: bytesToHex(message.salt), value }
    } finally { message.bytes.fill(0); message.salt.fill(0) }
  }
}
