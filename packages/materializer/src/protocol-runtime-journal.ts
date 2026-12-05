import {
  bytesToHex, decisionConfigurationId, decisionCertificatePhase, interpretationCommitment, immutableDecisionConfiguration, protocolMessageId, signProtocolMessage,
  type DecisionConfiguration, type DecisionSignature, type DecisionStatement, type JsonValue, type ProtocolMessage,
  type SignedProtocolMessage, type SigningPrivateKey, type VerifiedRevision,
} from '@chronolog/protocol'
import type { BytesStore } from '@chronolog/records'
import { ProtocolSafetyJournal, type ProtocolJournalState, type ProtocolLease, type SafetyStatementIntent } from './protocol-host.js'

export interface ProtocolRuntimeBinding {
  readonly binary: string
  readonly protocol: string
  readonly configuration: string
  readonly node: number
  readonly trustAnchor: string
}
export interface ProtocolTransportIntent {
  readonly sequence: number
  readonly recipient: string
  readonly body: string
}
interface RuntimeMessage {
  readonly message: ProtocolMessage
  readonly signature: string | null
}
interface RuntimeEnvelope<State> {
  readonly format: 'chronolog-protocol-runtime/v1'
  readonly binding: ProtocolRuntimeBinding
  readonly state: State
  readonly highestSequence: number
  readonly messages: Readonly<Record<string, RuntimeMessage>>
}
export interface ProtocolRuntimeJournalOptions<State> {
  readonly store: BytesStore
  readonly configuration: DecisionConfiguration
  readonly signingKey: SigningPrivateKey
  readonly binding: ProtocolRuntimeBinding
  readonly owner: string
  readonly expectedFence: number
  readonly create?: true
  readonly initial: State
  readonly validateState: (state: State) => void
  readonly maxPendingMessages?: number
}

/** One strict journal, lease, signing outbox and publication contract for every native engine. */
export class ProtocolRuntimeJournal<State> {
  readonly #options: ProtocolRuntimeJournalOptions<State>
  readonly #journal: ProtocolSafetyJournal
  readonly #lease: ProtocolLease
  readonly #signer: string
  #record: ProtocolJournalState
  #closed = false
  private constructor(options: ProtocolRuntimeJournalOptions<State>, journal: ProtocolSafetyJournal, lease: ProtocolLease, record: ProtocolJournalState) {
    this.#options = { ...options, configuration: immutableDecisionConfiguration(options.configuration), binding: Object.freeze({ ...options.binding }) }
    this.#journal = journal
    this.#lease = lease
    this.#record = record
    this.#signer = bytesToHex(options.signingKey.publicKey())
  }
  static async open<State>(options: ProtocolRuntimeJournalOptions<State>): Promise<ProtocolRuntimeJournal<State>> {
    const maxPending = options.maxPendingMessages ?? 4096
    if (!Number.isSafeInteger(maxPending) || maxPending < 1 || maxPending > 4096) throw new Error('PROTOCOL_RUNTIME_OUTBOX_BUDGET')
    const config = options.configuration, signer = bytesToHex(options.signingKey.publicKey()), configuration = decisionConfigurationId(config)
    if (!config.members.includes(signer) || options.binding.configuration !== configuration || options.binding.protocol !== config.protocol) throw new Error('PROTOCOL_RUNTIME_BINDING')
    const journal = new ProtocolSafetyJournal(options.store, { logId: config.logId, topic: config.topic, configuration, epoch: config.epoch, validator: signer })
    if (options.create === true) {
      options.validateState(options.initial)
      const initial: RuntimeEnvelope<State> = { format: 'chronolog-protocol-runtime/v1', binding: options.binding, state: options.initial, highestSequence: 0, messages: {} }
      await journal.create(initial as unknown as JsonValue)
    }
    const before = await journal.recover(), stored = before.safety as unknown as RuntimeEnvelope<State>
    if (stored?.format !== 'chronolog-protocol-runtime/v1' || Object.keys(stored).length !== 5 || !Number.isSafeInteger(stored.highestSequence) || stored.highestSequence < 0 || stored.messages === null || typeof stored.messages !== 'object' ||
        interpretationCommitment('protocol-runtime-binding', stored.binding) !== interpretationCommitment('protocol-runtime-binding', options.binding)) throw new Error('PROTOCOL_RUNTIME_JOURNAL_BINDING')
    options.validateState(stored.state)
    for (const [sequence, item] of Object.entries(stored.messages)) {
      if (sequence !== String(item.message.sequence) || item.message.configuration !== configuration || item.message.epoch !== config.epoch ||
          item.message.sender !== signer || !config.members.includes(item.message.recipient) || item.message.sequence > stored.highestSequence) throw new Error('PROTOCOL_RUNTIME_OUTBOX_CORRUPT')
      protocolMessageId(item.message)
    }
    const lease = await journal.acquire(options.owner, options.expectedFence)
    return new ProtocolRuntimeJournal(options, journal, lease, await journal.recover())
  }
  get lease(): ProtocolLease { return { ...this.#lease } }
  get closedThrough(): number { return this.#record.closedThrough }
  #envelope(): RuntimeEnvelope<State> { return this.#record.safety as unknown as RuntimeEnvelope<State> }
  get state(): State { return structuredClone(this.#envelope().state) }
  async refresh(): Promise<void> {
    if (this.#closed) throw new Error('PROTOCOL_RUNTIME_CLOSED')
    const record = await this.#journal.recover()
    if (record.owner !== this.#lease.owner || record.fence !== this.#lease.fence || record.generation !== this.#lease.generation) throw new Error('PROTOCOL_FENCED')
    this.#record = record
  }
  async #write(envelope: RuntimeEnvelope<State>, intents: readonly SafetyStatementIntent[] = []): Promise<void> {
    if (this.#closed) throw new Error('PROTOCOL_RUNTIME_CLOSED')
    this.#record = await this.#journal.appendSafetyTransition({ lease: this.#lease, expectedJournalRevision: this.#record.revision,
      nextSafetyState: envelope as unknown as JsonValue, outboundStatementIntents: intents })
  }
  /** Core safety, exact transport intents and optional execution statements share one transaction. */
  async commit(state: State, transport: readonly ProtocolTransportIntent[] = [], statements: readonly SafetyStatementIntent[] = []): Promise<void> {
    this.#options.validateState(state)
    const envelope = this.#envelope(), messages = { ...envelope.messages }, config = this.#options.configuration
    let highestSequence = envelope.highestSequence
    for (const intent of transport) {
      if (!config.members.includes(intent.recipient)) throw new Error('PROTOCOL_RUNTIME_OUTBOUND_MEMBER')
      const message: ProtocolMessage = { format: 'chronolog-protocol-message/v1', configuration: envelope.binding.configuration,
        epoch: config.epoch, sender: this.#signer, recipient: intent.recipient, sequence: intent.sequence, body: intent.body }
      const id = protocolMessageId(message), key = String(intent.sequence), old = messages[key]
      // A retired sequence is never signed again, even if a broken core reuses it with new bytes.
      // Exact historic identities remain in the immutable safety journal; only live retries stay here.
      if (old === undefined && intent.sequence <= envelope.highestSequence) continue
      highestSequence = Math.max(highestSequence, intent.sequence)
      if (old !== undefined && protocolMessageId(old.message) !== id) throw new Error('PROTOCOL_RUNTIME_OUTBOX_EQUIVOCATION')
      messages[key] ??= { message, signature: null }
    }
    if (Object.keys(messages).length > (this.#options.maxPendingMessages ?? 4096)) throw new Error('PROTOCOL_RUNTIME_OUTBOX_LIMIT')
    await this.#write({ ...envelope, state, highestSequence, messages }, statements)
  }
  /** Signature completion is committed under the current lease before any caller sees it. */
  async signPendingMessages(): Promise<void> {
    for (const [sequence, intent] of Object.entries(this.#envelope().messages)) {
      if (intent.signature !== null) continue
      const wire = await signProtocolMessage(intent.message, this.#options.signingKey), envelope = this.#envelope()
      await this.#write({ ...envelope, messages: { ...envelope.messages, [sequence]: { ...intent, signature: wire.signature } } })
    }
  }
  async outbound(): Promise<readonly SignedProtocolMessage[]> {
    await this.refresh()
    await this.signPendingMessages()
    return Object.values(this.#envelope().messages).map(item => {
      if (item.signature === null) throw new Error('PROTOCOL_RUNTIME_UNSIGNED_MESSAGE')
      return { message: structuredClone(item.message), signature: item.signature }
    })
  }
  async acknowledge(sequence: number): Promise<void> {
    await this.refresh()
    const envelope = this.#envelope(), item = envelope.messages[String(sequence)]
    if (!Number.isSafeInteger(sequence) || sequence < 1 || sequence > envelope.highestSequence) throw new Error('PROTOCOL_RUNTIME_UNKNOWN_MESSAGE')
    if (item === undefined) return
    if (item.signature === null) throw new Error('PROTOCOL_RUNTIME_UNSIGNED_MESSAGE')
    const messages = { ...envelope.messages }; delete messages[String(sequence)]
    await this.#write({ ...envelope, messages })
  }
  async signDecision(statement: DecisionStatement): Promise<DecisionSignature> {
    const intent = await this.#journal.getStatementIntent(statement, decisionCertificatePhase(statement))
    if (intent === undefined) throw new Error('PROTOCOL_RUNTIME_EXECUTION_INTENT_MISSING')
    const signature = await this.#journal.signCommittedIntent(this.#lease, intent.id, this.#options.signingKey)
    await this.refresh()
    return signature
  }
  async signedDecision(statement: DecisionStatement): Promise<DecisionSignature | null> {
    return (await this.#journal.getStatementIntent(statement, decisionCertificatePhase(statement)))?.signature ?? null
  }
  async retireThrough(accepted: VerifiedRevision, compact?: (state: State, closedThrough: number) => State): Promise<void> {
    this.#record = await this.#journal.retireThrough(this.#lease, accepted)
    if (compact !== undefined) await this.commit(compact(this.state, this.closedThrough))
  }
  close(): void { this.#closed = true }
}
