import { equalBytes } from '@chronolog/canonical'
import {
  assertDecisionStatement, assertInterpretationRef, bytesToHex, canonicalJson,
  decisionSigningBytes, decisionStatementId, interpretationCommitment, isVerifiedRevision, signDecisionStatement, hexToBytes, verifyMLDSA65Sync,
  type DecisionSignature, type DecisionStatement, type JsonValue, type ProtocolStatementPhase, type SigningPrivateKey, type VerifiedRevision,
} from '@chronolog/protocol'
import type { BytesStore } from '@chronolog/records'

export interface ProtocolInstance {
  readonly logId: string
  readonly topic: string
  readonly configuration: string
  readonly epoch: string
  readonly validator: string
}
export interface ProtocolLease {
  readonly owner: string
  readonly fence: number
  readonly generation: number
}
export interface SafetyStatementIntent {
  readonly statement: DecisionStatement
  readonly phase: ProtocolStatementPhase
}
export interface DurableStatementIntent extends SafetyStatementIntent {
  readonly id: string
  readonly slot: string
  readonly terminal: boolean
  readonly signature: DecisionSignature | null
  readonly attempts: number
  readonly acknowledged: boolean
}
export interface ProtocolJournalState {
  readonly format: 'chronolog-protocol-journal/v1'
  readonly instance: ProtocolInstance
  readonly revision: number
  readonly previous: string | null
  readonly owner: string | null
  readonly fence: number
  readonly generation: number
  readonly closed: boolean
  readonly closedThrough: number
  readonly safety: JsonValue
  readonly slots: Readonly<Record<string, string>>
  readonly intents: Readonly<Record<string, DurableStatementIntent>>
}
interface JournalEnvelope {
  readonly record: ProtocolJournalState
  readonly integrity: string
}
export interface SafetyTransition {
  readonly lease: ProtocolLease
  readonly expectedJournalRevision: number
  readonly nextSafetyState: JsonValue
  readonly outboundStatementIntents: readonly SafetyStatementIntent[]
  readonly close?: boolean
}
export interface ProtocolActorEvent {
  readonly instance: string
  readonly generation: number
  readonly request: string
  readonly input: JsonValue
}
export interface ProtocolActorEffect {
  readonly kind: 'timer' | 'fetch' | 'execute' | 'diagnostic'
  readonly request: string
  readonly input: JsonValue
}
export interface ProtocolActorTransition {
  readonly safety: JsonValue
  readonly statements: readonly SafetyStatementIntent[]
  readonly effects: readonly ProtocolActorEffect[]
  readonly close?: boolean
}
export interface ProtocolProgram {
  /** Pure transition over explicit input, with no network, clock or application installation. */
  step(safety: JsonValue, event: ProtocolActorEvent): ProtocolActorTransition
}

const journalLimits = { maxBytes: 64 * 1024 * 1024, maxNodes: 2_000_000, maxDepth: 64 }
const textEncoder = new TextEncoder()
const textDecoder = new TextDecoder('utf-8', { fatal: true })

function encode(record: ProtocolJournalState): Uint8Array {
  const envelope: JournalEnvelope = { record, integrity: interpretationCommitment('protocol-journal', record) }
  return textEncoder.encode(canonicalJson(envelope as unknown as JsonValue, journalLimits))
}

function decode(bytes: Uint8Array): ProtocolJournalState {
  const envelope = JSON.parse(textDecoder.decode(bytes)) as JournalEnvelope
  if (envelope === null || typeof envelope !== 'object' || Object.keys(envelope).length !== 2 ||
      envelope.record?.format !== 'chronolog-protocol-journal/v1' ||
      interpretationCommitment('protocol-journal', envelope.record) !== envelope.integrity) throw new Error('PROTOCOL_JOURNAL_CORRUPT')
  const record = envelope.record
  if (![record.revision, record.fence, record.generation].every(value => Number.isSafeInteger(value) && value >= 0) ||
      (!Number.isSafeInteger(record.closedThrough) || record.closedThrough < -1) || typeof record.closed !== 'boolean' || (record.owner !== null && typeof record.owner !== 'string')) throw new Error('PROTOCOL_JOURNAL_CORRUPT')
  for (const [id, intent] of Object.entries(record.intents)) {
    if (id !== intent.id || record.slots[intent.slot] !== id ||
        id !== intentIdentity(record.instance, intent) || intent.slot !== signingSlot(intent) ||
        !Number.isSafeInteger(intent.attempts) || intent.attempts < 0 ||
        typeof intent.acknowledged !== 'boolean' || (intent.acknowledged && intent.signature === null)) throw new Error('PROTOCOL_JOURNAL_CORRUPT')
  }
  return record
}

export function protocolInstanceId(instance: ProtocolInstance): string {
  for (const ref of [instance.logId, instance.configuration, instance.epoch]) assertInterpretationRef(ref)
  if (instance.topic.length === 0 || instance.topic.length > 256 || !/^[0-9a-f]{3904}$/u.test(instance.validator)) throw new Error('PROTOCOL_INSTANCE_INVALID')
  return interpretationCommitment('protocol-instance', instance)
}

/** Vote phases have round-scoped slots; executed committed entries remain bound across terms. */
function signingSlot(intent: SafetyStatementIntent): string {
  const statement = intent.statement
  const round = ['proposal', 'prevote', 'precommit'].includes(intent.phase) ? statement.round : null
  return interpretationCommitment('signing-slot', {
    logId: statement.logId, topic: statement.topic, epoch: statement.epoch,
    configuration: statement.configuration, position: statement.position, phase: intent.phase, round,
  })
}

function intentIdentity(instance: ProtocolInstance, intent: SafetyStatementIntent): string {
  decisionSigningBytes(intent.statement, intent.phase)
  return interpretationCommitment('statement-intent', {
    instance: protocolInstanceId(instance), phase: intent.phase, statement: decisionStatementId(intent.statement),
  })
}

/**
 * The durable host primitive, shared by protocol packages. Atomicity comes from the real
 * BytesStore conditional transaction; there is deliberately no read/put or process-lock fallback.
 * The memory adapter is useful for tests but is not a physical durability claim.
 */
export class ProtocolSafetyJournal {
  readonly #store: BytesStore
  readonly #instance: ProtocolInstance
  readonly id: string
  readonly #key: string
  readonly #maxIntents: number

  constructor(store: BytesStore, instance: ProtocolInstance, options: { readonly maxIntents?: number } = {}) {
    if (store.conditionalBatch === undefined) throw new Error('PROTOCOL_ATOMIC_STORE_REQUIRED')
    this.#store = store
    this.#instance = structuredClone(instance)
    this.id = protocolInstanceId(instance)
    this.#key = `chronolog-protocol:${this.id}:head`
    this.#maxIntents = options.maxIntents ?? 4096
    if (!Number.isSafeInteger(this.#maxIntents) || this.#maxIntents < 1) throw new Error('PROTOCOL_INTENT_LIMIT_INVALID')
  }

  /** New identities only. Recovery never calls this when a safety journal is missing. */
  async create(initialSafety: JsonValue): Promise<void> {
    const record: ProtocolJournalState = {
      format: 'chronolog-protocol-journal/v1', instance: this.#instance, revision: 0, previous: null,
      owner: null, fence: 0, generation: 0, closed: false, closedThrough: -1, safety: structuredClone(initialSafety), slots: {}, intents: {},
    }
    const bytes = encode(record)
    if (!await this.#store.conditionalBatch!({ key: this.#key, expected: null }, [
      { key: this.#key, value: bytes }, { key: `chronolog-protocol:${this.id}:entry:0`, value: bytes },
    ], { durability: 'strict' })) throw new Error('PROTOCOL_JOURNAL_EXISTS')
  }

  async #load(): Promise<{ readonly bytes: Uint8Array; readonly record: ProtocolJournalState }> {
    const bytes = await this.#store.get(this.#key)
    if (bytes === null) throw new Error('PROTOCOL_SAFETY_STATE_MISSING')
    const record = decode(bytes)
    if (protocolInstanceId(record.instance) !== this.id) throw new Error('PROTOCOL_JOURNAL_CONTEXT')
    const entry = await this.#store.get(`chronolog-protocol:${this.id}:entry:${record.revision}`)
    if (entry === null || !equalBytes(entry, bytes)) {
      throw new Error('PROTOCOL_JOURNAL_CORRUPT')
    }
    return { bytes, record }
  }

  async recover(): Promise<ProtocolJournalState> { return structuredClone((await this.#load()).record) }

  #assertLease(record: ProtocolJournalState, lease: ProtocolLease): void {
    if (record.owner !== lease.owner || record.fence !== lease.fence || record.generation !== lease.generation) throw new Error('PROTOCOL_FENCED')
  }

  async #write(before: { readonly bytes: Uint8Array; readonly record: ProtocolJournalState }, changes: Partial<ProtocolJournalState>, archive: readonly { readonly key: string; readonly value: Uint8Array }[] = []): Promise<ProtocolJournalState> {
    const next: ProtocolJournalState = {
      ...before.record, ...changes, revision: before.record.revision + 1,
      previous: interpretationCommitment('protocol-journal', before.record),
    }
    if (!Number.isSafeInteger(next.revision)) throw new Error('PROTOCOL_JOURNAL_EXHAUSTED')
    const bytes = encode(next)
    if (!await this.#store.conditionalBatch!({ key: this.#key, expected: before.bytes }, [
      { key: this.#key, value: bytes }, { key: `chronolog-protocol:${this.id}:entry:${next.revision}`, value: bytes }, ...archive,
    ], { durability: 'strict' })) throw new Error('PROTOCOL_STALE_TRANSITION')
    return next
  }

  async acquire(owner: string, expectedFence: number): Promise<ProtocolLease> {
    if (owner.length === 0 || owner.length > 256) throw new Error('PROTOCOL_OWNER_INVALID')
    const before = await this.#load()
    if (before.record.fence !== expectedFence) throw new Error('PROTOCOL_FENCED')
    const next = await this.#write(before, {
      owner, fence: before.record.fence + 1, generation: before.record.generation + 1,
    })
    return { owner, fence: next.fence, generation: next.generation }
  }

  async appendSafetyTransition(transition: SafetyTransition): Promise<ProtocolJournalState> {
    const before = await this.#load()
    this.#assertLease(before.record, transition.lease)
    if (before.record.closed) throw new Error('PROTOCOL_EPOCH_CLOSED')
    if (before.record.revision !== transition.expectedJournalRevision) throw new Error('PROTOCOL_STALE_TRANSITION')
    const slots = { ...before.record.slots }
    const intents = { ...before.record.intents }
    if (transition.close === true && transition.outboundStatementIntents.length === 0) throw new Error('PROTOCOL_TERMINAL_INTENT_REQUIRED')
    for (const proposed of transition.outboundStatementIntents) {
      const intent = structuredClone(proposed)
      assertDecisionStatement(intent.statement)
      if (intent.statement.position <= before.record.closedThrough) throw new Error('PROTOCOL_POSITION_RETIRED')
      if (intent.statement.logId !== this.#instance.logId || intent.statement.topic !== this.#instance.topic ||
          intent.statement.configuration !== this.#instance.configuration || intent.statement.epoch !== this.#instance.epoch) throw new Error('PROTOCOL_INTENT_CONTEXT')
      if (transition.close === true && (!intent.statement.claims.includes('governance') ||
          typeof intent.statement.context !== 'object' || intent.statement.context === null || Array.isArray(intent.statement.context) ||
          (intent.statement.context as Readonly<Record<string, JsonValue>>).kind !== 'epoch-activation')) throw new Error('PROTOCOL_TERMINAL_INTENT_REQUIRED')
      const slot = signingSlot(intent)
      const id = intentIdentity(this.#instance, intent)
      if (slots[slot] !== undefined && slots[slot] !== id) throw new Error('PROTOCOL_EQUIVOCATION')
      slots[slot] = id
      if (intents[id] === undefined) intents[id] = {
        ...intent, id, slot, terminal: transition.close === true, signature: null, attempts: 0, acknowledged: false,
      }
    }
    if (Object.keys(intents).length > this.#maxIntents) throw new Error('PROTOCOL_INTENT_LIMIT')
    return this.#write(before, {
      safety: structuredClone(transition.nextSafetyState), slots, intents, closed: transition.close === true,
    })
  }

  async apply(lease: ProtocolLease, program: ProtocolProgram, event: ProtocolActorEvent): Promise<{
    readonly journal: ProtocolJournalState
    readonly effects: readonly ProtocolActorEffect[]
  }> {
    const current = await this.recover()
    this.#assertLease(current, lease)
    if (event.instance !== this.id || event.generation !== lease.generation || event.request.length === 0) throw new Error('PROTOCOL_STALE_EVENT')
    const next = program.step(structuredClone(current.safety), structuredClone(event))
    const effects = structuredClone(next.effects)
    canonicalJson(effects as unknown as JsonValue, journalLimits)
    const journal = await this.appendSafetyTransition({
      lease, expectedJournalRevision: current.revision, nextSafetyState: next.safety,
      outboundStatementIntents: next.statements, ...(next.close === undefined ? {} : { close: next.close }),
    })
    return { journal, effects }
  }

  async signCommittedIntent(lease: ProtocolLease, id: string, key: SigningPrivateKey): Promise<DecisionSignature> {
    const before = await this.#load()
    this.#assertLease(before.record, lease)
    const intent = before.record.intents[id] ?? await this.#archivedIntent(id)
    if (intent === undefined) throw new Error('PROTOCOL_INTENT_NOT_COMMITTED')
    if (intent.signature !== null) return structuredClone(intent.signature)
    if (intent.statement.position <= before.record.closedThrough) throw new Error('PROTOCOL_POSITION_RETIRED')
    if (before.record.closed && !intent.terminal) throw new Error('PROTOCOL_EPOCH_CLOSED')
    if (bytesToHex(key.publicKey()) !== this.#instance.validator) throw new Error('PROTOCOL_SIGNER_MISMATCH')
    const signature = await signDecisionStatement(intent.statement, key, intent.phase)
    // A racing ownership change rejects this completion before the signature is exposed.
    await this.#write(before, { intents: { ...before.record.intents, [id]: { ...intent, signature } } })
    return signature
  }

  async #archivedIntent(id: string): Promise<DurableStatementIntent | undefined> {
    const bytes = await this.#store.get(`chronolog-protocol:${this.id}:archive:${id}`)
    if (bytes === null) return undefined
    const intent = JSON.parse(textDecoder.decode(bytes)) as DurableStatementIntent
    if (intent.id !== id || intentIdentity(this.#instance, intent) !== id || intent.slot !== signingSlot(intent) ||
        (intent.signature !== null && (intent.signature.signer !== this.#instance.validator || intent.signature.phase !== intent.phase ||
          !verifyMLDSA65Sync(hexToBytes(intent.signature.signer), decisionSigningBytes(intent.statement, intent.phase), hexToBytes(intent.signature.signature))))) throw new Error('PROTOCOL_ARCHIVE_CORRUPT')
    return intent
  }

  /** Original signed bytes remain recoverable after active signing state has been retired. */
  async getStatementIntent(statement: DecisionStatement, phase: ProtocolStatementPhase): Promise<DurableStatementIntent | undefined> {
    const id = intentIdentity(this.#instance, { statement, phase }), current = await this.#load()
    return structuredClone(current.record.intents[id] ?? await this.#archivedIntent(id))
  }

  /**
   * A verified accepted agreement closes all signing positions through its position. The fence
   * commits first; bounded archive chunks can then resume after any crash without reopening it.
   */
  async retireThrough(lease: ProtocolLease, accepted: VerifiedRevision): Promise<ProtocolJournalState> {
    if (!isVerifiedRevision(accepted) || accepted.statement === null ||
        !['agreement', 'execution', 'interpretation'].every(claim => accepted.claims.includes(claim as 'agreement' | 'execution' | 'interpretation'))) throw new Error('PROTOCOL_RETIREMENT_EVIDENCE_REQUIRED')
    const statement = accepted.statement
    if (statement.logId !== this.#instance.logId || statement.topic !== this.#instance.topic ||
        statement.configuration !== this.#instance.configuration || statement.epoch !== this.#instance.epoch) throw new Error('PROTOCOL_RETIREMENT_CONTEXT')
    let before = await this.#load()
    this.#assertLease(before.record, lease)
    if (statement.position > before.record.closedThrough) {
      await this.#write(before, { closedThrough: statement.position })
      before = await this.#load()
    }
    for (;;) {
      this.#assertLease(before.record, lease)
      const retired = Object.values(before.record.intents).filter(intent => intent.statement.position <= before.record.closedThrough).slice(0, 126)
      if (retired.length === 0) return structuredClone(before.record)
      const intents = { ...before.record.intents }, slots = { ...before.record.slots }
      const archive = retired.map(intent => {
        delete intents[intent.id]; delete slots[intent.slot]
        return { key: `chronolog-protocol:${this.id}:archive:${intent.id}`, value: textEncoder.encode(canonicalJson(intent as unknown as JsonValue, journalLimits)) }
      })
      await this.#write(before, { intents, slots }, archive)
      before = await this.#load()
    }
  }

  async #delivery(intent: DurableStatementIntent): Promise<{ readonly id: string; readonly attempts: number; readonly acknowledged: boolean }> {
    const bytes = await this.#store.get(`chronolog-protocol:${this.id}:delivery:${intent.id}`)
    if (bytes === null) return { id: intent.id, attempts: intent.attempts, acknowledged: intent.acknowledged }
    const value = JSON.parse(textDecoder.decode(bytes)) as { id: string; attempts: number; acknowledged: boolean }
    if (Object.keys(value).length !== 3 || value.id !== intent.id || !Number.isSafeInteger(value.attempts) || value.attempts < 0 || typeof value.acknowledged !== 'boolean') throw new Error('PROTOCOL_DELIVERY_CORRUPT')
    return value
  }

  async publish(lease: ProtocolLease, id: string, deliver: (record: {
    readonly id: string; readonly statement: DecisionStatement; readonly signature: DecisionSignature
  }) => Promise<boolean>): Promise<'acknowledged' | 'retry'> {
    const before = await this.#load()
    this.#assertLease(before.record, lease)
    const intent = before.record.intents[id] ?? await this.#archivedIntent(id)
    if (intent === undefined || intent.signature === null) throw new Error('PROTOCOL_INTENT_UNSIGNED')
    const previous = await this.#delivery(intent)
    if (previous.acknowledged) return 'acknowledged'
    const attempt = { id, attempts: previous.attempts + 1, acknowledged: false }
    const key = `chronolog-protocol:${this.id}:delivery:${id}`
    const active = before.record.intents[id]
    const committed = await this.#write(before, active === undefined ? {} : { intents: {
      ...before.record.intents, [id]: { ...active, attempts: attempt.attempts },
    } }, [{ key, value: textEncoder.encode(canonicalJson(attempt)) }])
    const acknowledged = await deliver(structuredClone({ id, statement: intent.statement, signature: intent.signature }))
    if (!acknowledged) return 'retry'
    const latest = await this.#load()
    this.#assertLease(latest.record, lease)
    if (latest.record.revision < committed.revision) throw new Error('PROTOCOL_JOURNAL_CORRUPT')
    const recorded = latest.record.intents[id] ?? await this.#archivedIntent(id)
    if (recorded === undefined || recorded.signature === null) throw new Error('PROTOCOL_DELIVERY_CORRUPT')
    const current = await this.#delivery(recorded), delivered = { ...current, acknowledged: true }
    // Retirement can run while delivery is in flight. Its immutable archive is never mutated
    // or accidentally resurrected; only this separately fenced delivery receipt changes.
    const currentActive = latest.record.intents[id]
    await this.#write(latest, currentActive === undefined ? {} : { intents: {
      ...latest.record.intents, [id]: { ...currentActive, attempts: delivered.attempts, acknowledged: true },
    } }, [{ key, value: textEncoder.encode(canonicalJson(delivered)) }])
    return 'acknowledged'
  }
}
