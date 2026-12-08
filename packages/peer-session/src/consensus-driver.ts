import { base64ToBytes, bytesToBase64, bytesToHex, hexToBytes } from '@chronolog/canonical'
import { consensusContractId, normalizeConsensusContract, normalizeSettlementStatement, settlementStatementId, signSettlementStatement,
  type ConsensusContract, type Partition, type SettlementStatement } from '@chronolog/authority/settlement'
import { canonicalJson, interpretationCommitment, type JsonValue, type SigningPrivateKey } from '@chronolog/protocol'
import type { BytesStore } from '@chronolog/records'
import { ProtocolStepController } from '@chronolog/materializer/protocol-step-controller'
import { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { protocolEngineId, type ProtocolEngineFactory, type ProtocolEffectKind } from '@chronolog/materializer/protocol-engine'
import { consensusDriverConfiguration, consensusTransportId, signConsensusTransport, verifyConsensusTransport, verifySettlementSignature,
  type ConsensusDriverConfiguration, type ConsensusTransport, type SignedConsensusTransport, type SettlementSignature, type SettlementSignatures } from './consensus-config.js'
import type { ApplicationSession } from './session.js'
import type { SettledReadView } from './settled-view.js'

type Pending = { readonly kind: 'missing'; readonly requirements: readonly string[] } | { readonly kind: 'unsupported' | 'pending'; readonly reason: string }
type Invalid = { readonly kind: 'invalid'; readonly reason: string }
interface Proposal { readonly id: string; readonly statement: SettlementStatement; readonly readiness: SettlementSignatures | null }
interface SignatureIntent { readonly statement: SettlementStatement; readonly readiness: SettlementSignatures | null; readonly signature: SettlementSignature | null }
interface Delivery { readonly message: ConsensusTransport; readonly signature: string | null }
interface Position { readonly index: number; readonly term: number; readonly proposal: Proposal | null }
interface BftBody { readonly kind: 'proposal' | 'vote'; readonly height: number; readonly round: number; readonly sender: number; readonly value?: Proposal; readonly voteType?: 'prevote' | 'precommit'; readonly id?: string | null }
interface NativeEffect { readonly sequence: number; readonly kind: string; readonly body?: BftBody; readonly height?: number; readonly round?: number; readonly timeout?: { readonly round: number; readonly kind: string } }
interface NativeState { readonly height?: number; readonly round?: number | null; readonly proposer?: number | null; readonly decision?: { readonly round: number; readonly value: Proposal } | null; readonly timers?: readonly ConsensusTimer[]; readonly leader?: boolean; readonly term?: number; readonly committed?: number; readonly ready?: boolean }
interface NativeResult extends NativeState { readonly kind?: string; readonly state?: NativeState; readonly reason?: string; readonly requirements?: readonly string[]; readonly effects?: readonly NativeEffect[] }
interface Checkpoint { readonly format: 'chronolog-settlement-checkpoint/v1'; readonly contract: ConsensusContract; readonly position: number; readonly term: number; readonly proposal: Proposal; readonly proof: SettlementSignatures }
export interface ConsensusTimer { readonly height: number; readonly round: number; readonly kind: string }
export interface ConsensusReadRequirement { readonly format: 'chronolog-consensus-read/v1'; readonly contract: string; readonly challenge: string }
export interface ConsensusReadBasis { readonly contract: string; readonly challenge: string; readonly method: 'raft-read-index' | 'bft-ordered-barrier'; readonly position: number; readonly settlement: string | null }
export type ConsensusReadResult = { readonly kind: 'ready'; readonly capture: SettledReadView; readonly basis: ConsensusReadBasis } | Pending
export interface ConsensusDriverStatus {
  readonly contract: string
  readonly epoch: number
  readonly profile: 'raft-cft' | 'tendermint-bft'
  readonly signer: string
  readonly participant: boolean
  readonly leader: boolean
  readonly height: number
  readonly round: number | null
  readonly timers: readonly ConsensusTimer[]
  readonly pending: Pending | null
  readonly fence: number
}
export interface AttachConsensusDriverOptions {
  readonly engine: ProtocolEngineFactory
  /** Resolves a newly certified engine pin. It cannot change the on-log contract. */
  readonly resolveEngine?: (contract: ConsensusContract) => Promise<ProtocolEngineFactory | null>
  readonly signingKey: SigningPrivateKey
  readonly store: BytesStore
  readonly owner: string
  readonly expectedFence: number
  readonly create?: true
  /** Target partition scope when the log runs multiple independent consensus scopes. */
  readonly partition?: Partition
}
const textEncoder = new TextEncoder(), textDecoder = new TextDecoder('utf-8', { fatal: true })
const bytes = (value: unknown) => textEncoder.encode(canonicalJson(value as JsonValue, { maxBytes: 2 * 1024 * 1024, maxNodes: 300_000, maxDepth: 64 }))
const clone = <T>(value: T): T => structuredClone(value)
const natural = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
const record = (value: unknown): Record<string, unknown> => {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('CONSENSUS_OBJECT_REQUIRED')
  return value as Record<string, unknown>
}
function proposal(statement: SettlementStatement, readiness: SettlementSignatures | null): Proposal {
  const body = { statement: normalizeSettlementStatement(statement), readiness: readiness === null ? null : clone(readiness) }
  return { id: interpretationCommitment('settlement-proposal', body), ...body }
}
function normalizeProposal(raw: unknown): Proposal {
  const value = record(raw)
  if (Object.keys(value).length !== 3 || typeof value.id !== 'string') throw new Error('CONSENSUS_PROPOSAL_FORMAT')
  const normalized = proposal(normalizeSettlementStatement(value.statement), value.readiness as SettlementSignatures | null)
  if (normalized.id !== value.id) throw new Error('CONSENSUS_PROPOSAL_ID')
  return normalized
}
function pending(result: NativeResult): Pending | null {
  if (result.kind === 'missing') return { kind: 'missing', requirements: result.requirements ?? [] }
  if (result.kind === 'unsupported') return { kind: 'unsupported', reason: result.reason ?? 'engine capability' }
  return null
}
/**
 * The part of a signed BFT transport its body does not determine. Contract, epoch, the
 * broadcast recipient and the sender's 1952-byte key all follow from the contract and the
 * body's member index, so each journaled event stores only its slot and signature.
 */
interface CompactAuthentication { readonly slot: string; readonly signature: string }
function compactAuthentication(wire: SignedConsensusTransport): CompactAuthentication {
  return { slot: wire.message.slot, signature: bytesToBase64(hexToBytes(wire.signature)) }
}
function emptyCore(profile: ConsensusDriverConfiguration['driver']['profile']): Record<string, unknown> {
  return profile === 'raft-cft'
    ? { revision: 0, hard_state: [], snapshot: [], entries: [], applied: 0, outbound_sequence: 0, outbox: [] }
    : { revision: 0, baseRevision: 0, effectOffset: 0, anchor: null, events: [], effects: [] }
}

/**
 * An optional agreement driver for the ApplicationSession's sovereign on-log contract.
 * It orders opaque input settlements and submits ordinary admission evidence. The session
 * alone validates held inputs, executes the pinned program and owns all application reads.
 */
export class SessionConsensusDriver {
  readonly #session: ApplicationSession
  readonly #options: AttachConsensusDriverOptions
  readonly #journal: ProtocolStepJournal
  readonly #signer: string
  readonly #partition: Partition
  #contract: ConsensusContract
  #configuration: ConsensusDriverConfiguration
  #contractId: string
  #core: Record<string, unknown> = {}
  #controller: ProtocolStepController | null = null
  #state: NativeState = {}
  #pending: Pending | null = null
  #initialized = false
  #closed = false
  #queue: Promise<unknown> = Promise.resolve()
  readonly #reads = new Map<string, { readonly request: ConsensusReadRequirement; position: number | null; settlement: { readonly height: number; readonly id: string } | null }>()
  readonly #pendingChallenges = new Set<string>()
  readonly #committedBarriers = new Map<number, { readonly height: number; readonly id: string }>()
  readonly #selfDelivered = new Set<number>()
  readonly #certifiedStatements = new Set<string>()
  #lastReadProposer: number | null = null
  readonly #factories = new Map<string, ProtocolEngineFactory>()
  readonly #abort: () => void
  private constructor(session: ApplicationSession, options: AttachConsensusDriverOptions, journal: ProtocolStepJournal, contract: ConsensusContract) {
    this.#session = session; this.#options = options; this.#journal = journal; this.#signer = bytesToHex(options.signingKey.publicKey())
    this.#contract = Object.freeze(normalizeConsensusContract(contract)); this.#partition = this.#contract.partition; this.#contractId = consensusContractId(this.#contract); this.#configuration = consensusDriverConfiguration(this.#contract)
    this.#factories.set(options.engine.id, options.engine)
    this.#abort = () => this.close(); session.signal.addEventListener('abort', this.#abort, { once: true })
  }
  static async attach(session: ApplicationSession, options: AttachConsensusDriverOptions): Promise<SessionConsensusDriver> {
    const authority = session.admission.consensus(options.partition)
    if (authority === null) throw new Error('CONSENSUS_NOT_CONFIGURED_ON_LOG')
    consensusDriverConfiguration(authority.contract)
    const journal = await ProtocolStepJournal.open({ store: options.store, logId: session.logId, signer: bytesToHex(options.signingKey.publicKey()),
      owner: options.owner, expectedFence: options.expectedFence, ...(options.create === true ? { create: true } : {}) })
    const driver = new SessionConsensusDriver(session, options, journal, authority.contract)
    try { await driver.#resume(); return driver } catch (error) { driver.close(); throw error }
  }
  get signer(): string { return this.#signer }
  get fence(): number { return this.#journal.fence }
  #serial<T>(action: () => Promise<T>): Promise<T> {
    const result = this.#queue.then(async () => {
      if (this.#closed) throw new Error('CONSENSUS_DRIVER_CLOSED')
      await this.#journal.assertCurrent()
      return action()
    })
    this.#queue = result.catch(() => undefined)
    return result
  }
  async #factory(contract: ConsensusContract): Promise<ProtocolEngineFactory | null> {
    const configuration = consensusDriverConfiguration(contract), id = configuration.driver.engine
    let factory = this.#factories.get(id) ?? null
    if (factory === null && this.#options.resolveEngine !== undefined) factory = await this.#options.resolveEngine(contract)
    if (factory === null) return null
    if (factory.id !== id || protocolEngineId(factory.manifest) !== id || factory.manifest.profile !== configuration.driver.profile) throw new Error('CONSENSUS_ENGINE_PIN_MISMATCH')
    this.#factories.set(id, factory)
    return factory
  }
  async #resume(): Promise<void> {
    const authority = this.#session.admission.consensus(this.#partition)
    if (authority === null) throw new Error('CONSENSUS_CONTRACT_DISAPPEARED')
    const current = consensusContractId(authority.contract)
    if (current !== this.#contractId) {
      this.#controller?.close(); this.#controller = null; this.#initialized = false; this.#state = {}; this.#reads.clear(); this.#pendingChallenges.clear(); this.#committedBarriers.clear(); this.#selfDelivered.clear(); this.#certifiedStatements.clear(); this.#lastReadProposer = null
      this.#contract = Object.freeze(normalizeConsensusContract(authority.contract)); this.#contractId = current; this.#configuration = consensusDriverConfiguration(this.#contract)
    }
    this.#pending = null
    if (!authority.ready) { this.#pending = { kind: 'pending', reason: 'session-settlement-inputs' }; return }
    if (await this.#journal.get(this.#contractId + '/contract') === null) await this.#journal.write([{ key: this.#contractId + '/contract', value: this.#contract }])
    if (this.#committedBarriers.size === 0 && this.#configuration.driver.profile === 'raft-cft') {
      for (const row of await this.#journal.entries<Position>(this.#contractId + '/position/')) {
        if (row.value.proposal !== null) {
          this.#committedBarriers.set(row.value.index, { height: row.value.proposal.statement.height, id: settlementStatementId(row.value.proposal.statement) })
        }
      }
    }
    const outstanding = await this.#journal.get<{ readonly key: string }>(this.#contractId + '/pendingCommit')
    if (outstanding !== null) {
      const intent = await this.#journal.get<SignatureIntent>(outstanding.key)
      if (intent === null) throw new Error('CONSENSUS_COMMIT_INTENT_MISSING')
      await this.#completeCommitIntent(outstanding.key, intent)
      if (consensusContractId(this.#session.admission.consensus(this.#partition)!.contract) !== this.#contractId) { await this.#resume(); return }
    }
    const node = this.#configuration.members.indexOf(this.#signer) + 1
    if (node === 0) return
    if (this.#controller === null) {
      const factory = await this.#factory(this.#contract)
      if (factory === null) { this.#pending = { kind: 'unsupported', reason: 'engine/' + this.#configuration.driver.engine }; return }
      const binding = await this.#journal.get(this.#contractId + '/engine')
      this.#core = binding === null ? await this.#journal.initializeCore(this.#contractId, emptyCore(this.#configuration.driver.profile)) : await this.#journal.recoverCore(this.#contractId)
      await this.#journal.write([{ key: this.#contractId + '/contract', value: this.#contract }, { key: this.#contractId + '/engine', value: factory.artifact }])
      this.#controller = new ProtocolStepController(await factory.open(), (kind, value) => this.#effect(kind, value))
    }
    if (!this.#initialized) {
      let result: NativeResult
      try {
        result = await this.#controller.command<NativeResult>('recover', { node, members: this.#configuration.members.map((_, index) => index + 1),
          durable: this.#core })
      } catch (error) { this.#controller = null; this.#initialized = false; throw error }
      this.#pending = pending(result)
      if (this.#pending !== null) return
      if (result.kind === 'invalid') throw new Error('CONSENSUS_RECOVERY_INVALID:' + result.reason)
      this.#initialized = true; this.#state = result.state ?? result
      if (this.#configuration.driver.profile === 'tendermint-bft' && this.#state.round === null) await this.#command('start')
    }
    await this.#drain()
    if (this.#pending === null && await this.#journal.get(this.#contractId + '/closed') !== null) {
      this.#pending = { kind: 'pending', reason: 'committed-epoch-transition-awaiting-evidence' }
    }
  }
  async #effect(kind: ProtocolEffectKind, input: unknown): Promise<unknown> {
    if (kind === 'persist') {
      this.#core = await this.#journal.persistCore(this.#contractId, this.#core, input)
      return { revision: this.#core.revision, ok: true }
    }
    if (kind === 'authenticate') {
      const value = record(input), body = value.body, wire = this.#originalTransport(value.authentication, body, value.sender)
      if (wire === null || !['receive', 'checkpoint'].includes(String(value.scope)) || !verifyConsensusTransport(wire, this.#contract, this.#signer, value.scope === 'checkpoint') ||
          wire.message.kind !== 'bft' || canonicalJson(wire.message.body) !== canonicalJson(body as JsonValue) ||
          this.#configuration.members[Number(value.sender) - 1] !== wire.message.sender || record(body).sender !== value.sender || record(body).kind !== value.kind) return { kind: 'invalid', reason: 'consensus-original-authentication' }
      return { sender: value.sender }
    }
    if (kind === 'validate') {
      let candidate: Proposal
      try { candidate = normalizeProposal(record(input).value) }
      catch (error) { return { kind: 'invalid', reason: error instanceof Error ? error.message : String(error) } }
      if (candidate.statement.contract !== this.#contractId || candidate.statement.logId !== this.#session.logId || candidate.statement.epoch !== this.#contract.epoch) return { kind: 'invalid', reason: 'settlement-context' }
      if (candidate.statement.next !== null && candidate.readiness === null) return { kind: 'invalid', reason: 'successor-readiness-required' }
      const valid = await this.#session.admission.validateSettlement(candidate.statement, candidate.readiness as unknown as JsonValue)
      return valid.kind === 'ready' ? { kind: 'valid' } : valid
    }
    return this.#checkpointEffect(input, kind === 'acceptCheckpoint')
  }
  /** Rebuilds the exact signed transport of a journaled BFT input, which the caller then verifies. */
  #originalTransport(raw: unknown, body: unknown, sender: unknown): SignedConsensusTransport | null {
    try {
      const value = record(raw)
      // Transcripts journaled before compact authentication carry the whole signed transport.
      if (Object.hasOwn(value, 'message')) return value as unknown as SignedConsensusTransport
      const signer = typeof sender === 'number' ? this.#configuration.members[sender - 1] : undefined
      if (Object.keys(value).length !== 2 || typeof value.slot !== 'string' || typeof value.signature !== 'string' || signer === undefined) return null
      return { message: { format: 'chronolog-consensus-transport/v1', contract: this.#contractId, epoch: this.#contract.epoch, sender: signer, recipient: null,
        slot: value.slot, kind: 'bft', body: body as JsonValue }, signature: bytesToHex(base64ToBytes(value.signature)) }
    } catch { return null }
  }
  async #command(method: string, params: unknown = {}): Promise<NativeResult> {
    if (this.#controller === null || !this.#initialized) throw new Error('CONSENSUS_ENGINE_NOT_READY')
    let result: NativeResult
    try { result = await this.#controller.command<NativeResult>(method, params) }
    catch (error) { this.#controller = null; this.#initialized = false; throw error }
    const blocked = pending(result)
    if (blocked !== null) this.#pending = blocked
    if (result.state !== undefined) this.#state = result.state
    else if (result.kind === undefined) this.#state = { ...this.#state, ...result }
    return result
  }
  async #stageCoreDeliveries(): Promise<void> {
    const prefix = this.#contractId, emitted = await this.#journal.get<number>(prefix + '/emitted') ?? 0
    let highest = emitted
    const messages: ConsensusTransport[] = []
    const raft = this.#configuration.driver.profile === 'raft-cft'
    if (raft) {
      for (const raw of this.#core.outbox as readonly { readonly sequence: number; readonly to: number; readonly bytes: readonly number[] }[]) {
        if (raw.sequence <= emitted) continue
        const recipient = this.#configuration.members[raw.to - 1]
        if (recipient === undefined) throw new Error('CONSENSUS_OUTBOUND_MEMBER')
        highest = Math.max(highest, raw.sequence)
        messages.push(this.#message('raft', 'native/' + raw.sequence, bytesToHex(Uint8Array.from(raw.bytes)), recipient))
      }
    } else {
      for (const effect of this.#core.effects as readonly NativeEffect[]) {
        if (effect.sequence <= emitted) continue
        highest = Math.max(highest, effect.sequence)
        if (effect.kind === 'proposal' || effect.kind === 'vote') messages.push(this.#message('bft', 'native/' + effect.sequence, effect.body as unknown as JsonValue, null))
      }
    }
    if (highest === emitted) return
    const changes: { key: string; value: Delivery | null }[] = []
    if (raft) {
      // Raft traffic is lossy: the core retransmits, and its outbox keeps only the newest
      // undelivered message per peer. Deliveries mirror it, so an unreachable peer never
      // accumulates intents and never backpressures the leader.
      const live = new Set((this.#core.outbox as readonly { readonly sequence: number }[]).map(raw => 'native/' + raw.sequence))
      for (const row of await this.#journal.entries<Delivery>('delivery/' + prefix + '/')) {
        if (row.value.message.kind === 'raft' && !live.has(row.value.message.slot)) changes.push({ key: row.key, value: null })
      }
    } else {
      // Signed BFT votes and proposals are must-deliver intents.
      const activeCount = await this.#journal.countPrefix('delivery/' + prefix + '/')
      if (activeCount + messages.length > 4096) { this.#pending = { kind: 'pending', reason: 'transport-backpressure' }; return }
    }
    for (const message of messages) {
      const key = 'delivery/' + prefix + '/' + consensusTransportId(message)
      if (await this.#journal.get(key) === null) changes.push({ key, value: { message, signature: null } })
    }
    for (let from = 0; from < changes.length; from += 120) await this.#journal.write(changes.slice(from, from + 120))
    // Crash before this marker only recreates identical unsigned intents, never changes their meaning.
    await this.#journal.write([{ key: prefix + '/emitted', value: highest }])
  }
  #message(kind: ConsensusTransport['kind'], slot: string, body: JsonValue, recipient: string | null): ConsensusTransport {
    return { format: 'chronolog-consensus-transport/v1', contract: this.#contractId, epoch: this.#contract.epoch, sender: this.#signer, recipient, slot, kind, body }
  }
  async #signDeliveries(): Promise<void> {
    const rows = await this.#journal.entries<Delivery>('delivery/')
    for (let from = 0; from < rows.length; from += 120) {
      const changed: { key: string; value: Delivery }[] = []
      for (const row of rows.slice(from, from + 120)) {
        if (row.value.signature !== null) continue
        const signed = await signConsensusTransport(row.value.message, this.#options.signingKey)
        changed.push({ key: row.key, value: signed })
      }
      if (changed.length > 0) await this.#journal.write(changed)
    }
  }
  async #drain(): Promise<void> {
    if (!this.#initialized || this.#controller === null) return
    for (let work = 0; work < 512; work++) {
      if (this.#configuration.driver.profile === 'raft-cft') {
        const result = await this.#controller.command<NativeResult & { readonly execute: readonly { readonly index: number; readonly term: number; readonly value: readonly number[] }[]; readonly reads: readonly { readonly index: number; readonly context: readonly number[] }[]; readonly executeSnapshot: unknown }>('persist')
        this.#state = { ...this.#state, ...result }
        for (const read of result.reads) {
          const issued = this.#reads.get(bytesToHex(Uint8Array.from(read.context)))
          if (issued !== undefined) issued.position = Math.max(issued.position ?? 0, read.index)
        }
        if (result.executeSnapshot !== null) {
          const accepted = await this.#command('snapshotExecuted', { index: record(result.executeSnapshot).index })
          if (pending(accepted) !== null) return
          if (accepted.kind === 'invalid') throw new Error('CONSENSUS_CHECKPOINT_INVALID:' + accepted.reason)
        }
        // Raft deliveries are signed when handed to the transport (outbound): a superseded
        // heartbeat or append is never signed.
        await this.#stageCoreDeliveries()
        if (this.#pending !== null) return
        const closed = await this.#journal.get<string>(this.#contractId + '/closed')
        if (closed === null) {
          for (const entry of result.execute) {
            if (entry.index <= Number(this.#core.applied)) continue
            let candidate: Proposal | null = null
            try { candidate = normalizeProposal(JSON.parse(textDecoder.decode(Uint8Array.from(entry.value)))) } catch { /* authenticated malformed committed bytes are a deterministic rejection */ }
            if (candidate !== null) {
              const status = await this.#committed(candidate, entry.index, entry.term)
              if (status !== null) { this.#pending = status; return }
            }
            await this.#journal.write([{ key: this.#contractId + '/position', value: { index: entry.index, term: entry.term, proposal: candidate } satisfies Position }])
            await this.#command('executed', { index: entry.index })
            if (candidate !== null && candidate.statement.next !== null) return
          }
          // Raft election entries have no application payload. After every nonempty input
          // has completed, advance over only the remaining committed no-ops; the native
          // guard rejects skipping any unexecuted payload. ReadIndex includes these entries.
          if (result.committed !== undefined && result.committed > Number(this.#core.applied)) await this.#command('executed', { index: result.committed })
        }
        if (!(await this.#controller.command<NativeState>('state')).ready) return
      } else {
        await this.#stageCoreDeliveries(); await this.#signDeliveries()
        if (this.#pending !== null) return
        let progress = false
        for (const effect of this.#core.effects as readonly NativeEffect[]) {
          if (effect.kind !== 'proposal' && effect.kind !== 'vote') continue
          if (this.#selfDelivered.has(effect.sequence)) continue
          const body = effect.body
          if (body === undefined || body.height !== this.#state.height) continue
          const message = this.#message('bft', 'native/' + effect.sequence, body as unknown as JsonValue, null)
          const deliveryKey = 'delivery/' + this.#contractId + '/' + consensusTransportId(message)
          const stored = await this.#journal.get<Delivery>(deliveryKey)
          const signed: SignedConsensusTransport = stored !== null && stored.signature !== null
            ? { message: stored.message, signature: stored.signature }
            : await signConsensusTransport(message, this.#options.signingKey)
          const revision = this.#core.revision
          const result = await this.#command('receive', { authenticatedSender: this.#configuration.members.indexOf(this.#signer) + 1, body, authentication: compactAuthentication(signed) })
          if (pending(result) !== null) return
          if (result.kind === 'invalid') throw new Error('CONSENSUS_SELF_MESSAGE_INVALID:' + result.reason)
          this.#selfDelivered.add(effect.sequence)
          progress ||= revision !== this.#core.revision
        }
        const decision = this.#state.decision
        if (decision !== null && decision !== undefined) {
          const height = this.#state.height!
          const status = await this.#committed(decision.value, height, decision.round)
          if (status !== null) { this.#pending = status; return }
          await this.#journal.write([{ key: this.#contractId + '/position', value: { index: height, term: decision.round, proposal: decision.value } satisfies Position }])
          if (decision.value.statement.next !== null) return
          // A completed height is compacted only after ordinary admission has accepted its evidence.
          const accepted = this.#session.admission.consensus(this.#partition)?.frontier?.id === settlementStatementId(decision.value.statement)
          if (accepted) { await this.#command('advance', { id: decision.value.id }); progress = true }
        } else if (this.#pendingChallenges.size > 0 && await this.#journal.get(this.#contractId + '/closed') === null) {
          if (this.status().leader) {
            const proposed = await this.#proposeReadBarriers()
            if (proposed) progress = true
          } else if (this.#state.proposer !== null && this.#state.proposer !== undefined && this.#state.proposer !== this.#lastReadProposer) {
            this.#lastReadProposer = this.#state.proposer
            const recipient = this.#configuration.members[this.#state.proposer - 1]!
            for (const entry of this.#reads.values()) {
              if (entry.settlement !== null) continue
              const message = this.#message('read', 'read/' + entry.request.challenge + '/p' + this.#state.proposer + '/h' + (this.#state.height ?? 1) + '/r' + (this.#state.round ?? 0), { challenge: entry.request.challenge }, recipient)
              const key = 'delivery/' + this.#contractId + '/' + consensusTransportId(message)
              if (await this.#journal.get(key) === null) await this.#journal.write([{ key, value: { message, signature: null } satisfies Delivery }])
            }
          }
        }
        if (!progress) return
      }
    }
    this.#pending = { kind: 'pending', reason: 'protocol-work-budget' }
  }
  async #committed(candidate: Proposal, position: number, term: number): Promise<Pending | null> {
    const valid = await this.#session.admission.validateSettlement(candidate.statement, candidate.readiness as unknown as JsonValue)
    if (valid.kind === 'missing') return valid
    if (valid.kind === 'unsupported') return { kind: 'unsupported', reason: valid.reason }
    if (valid.kind === 'invalid') return null
    if (candidate.statement.contract !== this.#contractId || candidate.statement.next !== null && candidate.readiness === null) throw new Error('CONSENSUS_COMMIT_CONTEXT')
    const key = this.#contractId + '/commit/' + candidate.statement.height, id = settlementStatementId(candidate.statement)
    let intent = await this.#journal.get<SignatureIntent>(key)
    if (intent !== null && settlementStatementId(intent.statement) !== id) return null
    if (intent === null) {
      intent = { statement: candidate.statement, readiness: candidate.readiness, signature: null }
      await this.#journal.write([{ key, value: intent }, { key: this.#contractId + '/pendingCommit', value: { key } }, { key: this.#contractId + '/position/' + position, value: { index: position, term, proposal: candidate } satisfies Position },
        ...(candidate.statement.next === null ? [] : [{ key: this.#contractId + '/closed', value: id }])])
    }
    if (this.#configuration.driver.profile === 'raft-cft') {
      this.#committedBarriers.set(position, { height: candidate.statement.height, id })
    }
    await this.#completeCommitIntent(key, intent)
    return null
  }
  async #completeCommitIntent(key: string, original: SignatureIntent): Promise<void> {
    let intent = original
    const candidate = proposal(intent.statement, intent.readiness), id = settlementStatementId(intent.statement)
    const closed = await this.#journal.get<string>(this.#contractId + '/closed')
    if (closed !== null && closed !== id) throw new Error('CONSENSUS_EPOCH_CLOSED')
    if (intent.signature === null) {
      const signature = await signSettlementStatement(candidate.statement, this.#options.signingKey)
      intent = { ...intent, signature }; await this.#journal.write([{ key, value: intent }])
    }
    const message = this.#message('settlement', 'commit/' + candidate.statement.height + '/' + id, { statement: candidate.statement, readiness: candidate.readiness, signature: intent.signature } as unknown as JsonValue, null)
    const deliveryKey = 'delivery/' + this.#contractId + '/' + consensusTransportId(message)
    if (await this.#journal.get(deliveryKey) === null && await this.#journal.get(this.#contractId + '/published/' + id) === null) {
      await this.#journal.write([{ key: deliveryKey, value: { message, signature: null } satisfies Delivery }, { key: this.#contractId + '/published/' + id, value: true }])
    }
    await this.#acceptShare(candidate, intent.signature!)
    if (await this.#journal.get(this.#contractId + '/pendingCommit') !== null) await this.#journal.write([{ key: this.#contractId + '/pendingCommit', value: null }])
  }
  async #acceptShare(candidate: Proposal, signature: SettlementSignature): Promise<void> {
    const statement = candidate.statement, contract = statement.contract === this.#contractId ? this.#contract : await this.#journal.get<ConsensusContract>(statement.contract + '/contract')
    if (contract === null || !verifySettlementSignature(statement, signature, contract)) throw new Error('CONSENSUS_SETTLEMENT_SIGNATURE')
    const id = settlementStatementId(statement), prefix = statement.contract + '/shares/' + id + '/', key = prefix + interpretationCommitment('settlement-signer', signature.signer)
    const previous = await this.#journal.get<SettlementSignature>(key)
    if (previous === null) await this.#journal.write([{ key, value: signature }])
    const shares = await this.#journal.entries<SettlementSignature>(prefix), config = consensusDriverConfiguration(contract)
    if (shares.length < config.threshold) return
    const barrier = { height: statement.height, id }
    const currentAuthority = this.#session.admission.consensus(this.#partition)
    if (this.#certifiedStatements.has(id) && currentAuthority !== null && currentAuthority.ready && this.#frontierCovers(currentAuthority, barrier)) return
    const proof: SettlementSignatures = { signatures: shares.map(row => row.value).sort((a, b) => a.signer < b.signer ? -1 : a.signer > b.signer ? 1 : 0) }
    const valid = await this.#session.admission.validateSettlement(statement, candidate.readiness as unknown as JsonValue, { partition: this.#partition })
    if (valid.kind !== 'ready') { if (valid.kind === 'missing') this.#pending = valid; else if (valid.kind === 'unsupported') this.#pending = { kind: 'unsupported', reason: valid.reason }; return }
    await this.#session.admission.submitEvidence([{ kind: 'settlement', payload: statement as unknown as JsonValue,
      data: { commit: proof, readiness: candidate.readiness } as unknown as JsonValue }])
    await this.#journal.write([{ key: statement.contract + '/certificate/' + id, value: proof }])
    const authority = this.#session.admission.consensus(this.#partition)
    if (authority !== null && authority.ready && this.#frontierCovers(authority, barrier)) {
      this.#certifiedStatements.add(id)
      const challenges = typeof statement.context === 'object' && statement.context !== null && !Array.isArray(statement.context)
        ? (statement.context as Readonly<Record<string, JsonValue>>).readChallenges : undefined
      if (Array.isArray(challenges)) for (const challenge of challenges) {
        if (typeof challenge !== 'string') continue
        this.#pendingChallenges.delete(challenge)
        const read = this.#reads.get(challenge)
        if (read !== undefined && read.request.contract === statement.contract) {
          read.position = statement.height
          read.settlement = barrier
        }
      }
    }
  }
  #frontierCovers(authority: { readonly frontier: { readonly id: string; readonly statement: { readonly height: number } } | null }, barrier: { readonly height: number; readonly id: string }): boolean {
    const frontier = authority.frontier
    return frontier !== null && (frontier.statement.height > barrier.height || (frontier.statement.height === barrier.height && frontier.id === barrier.id))
  }
  #requiredRaftBarrier(position: number): { readonly height: number; readonly id: string } | null {
    let bestIndex = -1, best: { readonly height: number; readonly id: string } | null = null
    for (const [index, barrier] of this.#committedBarriers) {
      if (index <= position && index > bestIndex) { bestIndex = index; best = barrier }
    }
    return best
  }
  async #proposeReadBarriers(): Promise<boolean> {
    if (this.#pendingChallenges.size === 0 || !this.status().leader) return false
    const nextHeight = (this.#session.admission.consensus(this.#partition)?.frontier?.statement.height ?? 0) + 1
    if (await this.#journal.get(this.#contractId + '/proposed/' + nextHeight) !== null) return false
    const challenges = [...this.#pendingChallenges].sort((a, b) => a < b ? -1 : a > b ? 1 : 0)
    const prepared = await this.#session.admission.prepareSettlement({
      throughMs: this.#session.admission.consensus(this.#partition)?.frontier?.statement.throughMs ?? 0,
      context: { readChallenges: challenges },
      partition: this.#partition,
    })
    if (prepared.kind !== 'prepared') return false
    const proposed = await this.#propose(proposal(prepared.statement, null))
    return proposed.kind === 'proposed'
  }
  async #checkpointEffect(input: unknown, accept: boolean): Promise<unknown> {
    try {
      const request = record(input), anchor = request.anchor
      if (!Array.isArray(anchor) || anchor.length > 1024 * 1024 || !anchor.every(byte => natural(byte) && byte <= 255)) return { kind: 'invalid', reason: 'checkpoint-bytes' }
      const value = JSON.parse(textDecoder.decode(Uint8Array.from(anchor as number[]))) as Checkpoint
      if (value.format !== 'chronolog-settlement-checkpoint/v1' || consensusContractId(value.contract) !== this.#contractId ||
          value.position !== (request.index ?? request.height) || value.term !== (request.term ?? request.round)) return { kind: 'invalid', reason: 'checkpoint-context' }
      const candidate = normalizeProposal(value.proposal), config = consensusDriverConfiguration(value.contract), seen = new Set<string>()
      for (const signature of value.proof.signatures) {
        if (seen.has(signature.signer) || !verifySettlementSignature(candidate.statement, signature, value.contract)) return { kind: 'invalid', reason: 'checkpoint-certificate' }
        seen.add(signature.signer)
      }
      if (seen.size < config.threshold) return { kind: 'invalid', reason: 'checkpoint-quorum' }
      const valid = await this.#session.admission.validateSettlement(candidate.statement, candidate.readiness as unknown as JsonValue)
      if (valid.kind !== 'ready') return valid
      if (accept) {
        await this.#session.admission.submitEvidence([{ kind: 'settlement', payload: candidate.statement as unknown as JsonValue,
          data: { commit: value.proof, readiness: candidate.readiness } as unknown as JsonValue }])
        await this.#journal.write([{ key: this.#contractId + '/position', value: { index: value.position, term: value.term, proposal: candidate } satisfies Position }])
      }
      return { kind: 'valid' }
    } catch (error) { return { kind: 'invalid', reason: error instanceof Error ? error.message : String(error) } }
  }
  status(): ConsensusDriverStatus {
    return { contract: this.#contractId, epoch: this.#contract.epoch, profile: this.#configuration.driver.profile, signer: this.#signer,
      participant: this.#configuration.members.includes(this.#signer), leader: this.#configuration.driver.profile === 'raft-cft' ? this.#state.leader === true : this.#state.proposer === this.#configuration.members.indexOf(this.#signer) + 1,
      height: this.#state.height ?? this.#state.committed ?? 0, round: this.#state.round ?? null, timers: clone(this.#state.timers ?? []), pending: clone(this.#pending), fence: this.#journal.fence }
  }
  poll(): Promise<ConsensusDriverStatus> { return this.#serial(async () => { await this.#resume(); return this.status() }) }
  campaign(): Promise<ConsensusDriverStatus> { return this.#serial(async () => { await this.#resume(); if (this.#pending === null && this.#configuration.driver.profile === 'raft-cft') { await this.#command('campaign'); await this.#drain() } return this.status() }) }
  tick(electionTimeoutTicks = 10): Promise<ConsensusDriverStatus> {
    if (!Number.isSafeInteger(electionTimeoutTicks) || electionTimeoutTicks < 10 || electionTimeoutTicks >= 20) return Promise.reject(new Error('CONSENSUS_ELECTION_JITTER_INVALID'))
    return this.#serial(async () => {
      await this.#resume()
      const allowTick = this.#pending === null || (this.#pending.kind === 'pending' && this.#pending.reason === 'committed-epoch-transition-awaiting-evidence')
      if (allowTick && this.#initialized && this.#configuration.driver.profile === 'raft-cft') { await this.#command('tick', { electionTimeoutTicks }); await this.#drain() }
      return this.status()
    })
  }
  timeout(timer: ConsensusTimer): Promise<ConsensusDriverStatus> {
    return this.#serial(async () => {
      await this.#resume()
      const allowTimeout = this.#pending === null || (this.#pending.kind === 'pending' && this.#pending.reason === 'committed-epoch-transition-awaiting-evidence')
      if (allowTimeout && this.#initialized && this.#configuration.driver.profile === 'tendermint-bft') { await this.#command('timeout', clone(timer)); await this.#drain() }
      return this.status()
    })
  }
  propose(options: { readonly throughMs: number | bigint; readonly context?: JsonValue; readonly next?: ConsensusContract; readonly readiness?: SettlementSignatures }): Promise<{ readonly kind: 'proposed'; readonly statement: SettlementStatement } | Pending | Invalid> {
    const captured = clone(options)
    return this.#serial(async () => {
      await this.#resume()
      if (this.#pending !== null) return this.#pending
      const prepared = await this.#session.admission.prepareSettlement({ ...captured, partition: this.#partition })
      if (prepared.kind !== 'prepared') return prepared
      return this.#propose(proposal(prepared.statement, captured.readiness ?? null))
    })
  }
  async #propose(candidate: Proposal): Promise<{ readonly kind: 'proposed'; readonly statement: SettlementStatement } | Pending | Invalid> {
    if (!this.status().leader) return { kind: 'pending', reason: 'current-proposer-required' }
    if (candidate.statement.next !== null && candidate.readiness === null) return { kind: 'invalid', reason: 'successor-readiness-required' }
    const valid = await this.#session.admission.validateSettlement(candidate.statement, candidate.readiness as unknown as JsonValue)
    if (valid.kind !== 'ready') return valid
    const key = this.#contractId + '/proposed/' + candidate.statement.height, prior = await this.#journal.get<Proposal>(key)
    if (prior !== null && prior.id !== candidate.id) return { kind: 'pending', reason: 'settlement-already-proposed' }
    if (prior === null) await this.#journal.write([{ key, value: candidate }])
    if (this.#configuration.driver.profile === 'raft-cft') await this.#command('propose', { value: [...bytes(candidate)] })
    else await this.#command('propose', { round: this.#state.round, value: candidate })
    await this.#drain()
    return { kind: 'proposed', statement: candidate.statement }
  }
  /** Stages the exact successor engine and preserves its safety state before acknowledging readiness. */
  readyFor(statement: SettlementStatement): Promise<{ readonly kind: 'ready'; readonly signature: SettlementSignature } | Pending | Invalid> {
    const captured = normalizeSettlementStatement(statement)
    return this.#serial(async () => {
      if (captured.next === null || captured.logId !== this.#session.logId) return { kind: 'invalid', reason: 'successor-contract-required' }
      const config = consensusDriverConfiguration(captured.next)
      if (!config.members.includes(this.#signer)) return { kind: 'invalid', reason: 'successor-member-required' }
      const validated = await this.#session.admission.validateSettlement(captured)
      if (validated.kind !== 'ready') return validated
      const factory = await this.#factory(captured.next)
      if (factory === null) return { kind: 'unsupported', reason: 'engine/' + config.driver.engine }
      const nextId = consensusContractId(captured.next), key = nextId + '/readiness/' + settlementStatementId(captured)
      let intent = await this.#journal.get<{ readonly statement: SettlementStatement; readonly signature: SettlementSignature | null }>(key)
      if (intent === null) {
        let staged = await this.#journal.initializeCore(nextId, emptyCore(config.driver.profile))
        const engine = new ProtocolStepController(await factory.open(), async (kind, input) => {
          if (kind !== 'persist') return { kind: 'unsupported', reason: 'successor-recovery-evidence-required' }
          staged = await this.#journal.persistCore(nextId, staged, input)
          return { revision: staged.revision, ok: true }
        })
        try {
          const recovered = await engine.command<NativeResult>('recover', { node: config.members.indexOf(this.#signer) + 1, members: config.members.map((_, index) => index + 1),
            durable: staged })
          const blocked = pending(recovered)
          if (blocked !== null) return blocked
          if (recovered.kind === 'invalid') return { kind: 'invalid', reason: recovered.reason ?? 'successor-core-recovery' }
        } finally { engine.close() }
        intent = { statement: captured, signature: null }
        await this.#journal.write([{ key: nextId + '/contract', value: captured.next }, { key: nextId + '/engine', value: factory.artifact }, { key, value: intent }])
      }
      if (intent.signature === null) {
        intent = { ...intent, signature: await signSettlementStatement(captured, this.#options.signingKey, 'readiness') }
        await this.#journal.write([{ key, value: intent }])
      }
      return { kind: 'ready', signature: intent.signature! }
    })
  }
  receive(raw: SignedConsensusTransport): Promise<{ readonly kind: 'received' | 'retired' } | Pending | Invalid | { readonly kind: 'deferred'; readonly reason: string }> {
    const wire = clone(raw)
    return this.#serial(async () => {
      await this.#resume()
      const contract = wire.message.contract === this.#contractId ? this.#contract : await this.#journal.get<ConsensusContract>(wire.message.contract + '/contract')
      if (contract === null || !verifyConsensusTransport(wire, contract, this.#signer)) return { kind: 'invalid', reason: 'transport-authentication' }
      if (wire.message.kind === 'settlement') {
        try {
          const body = record(wire.message.body), candidate = proposal(normalizeSettlementStatement(body.statement), body.readiness as SettlementSignatures | null)
          await this.#acceptShare(candidate, body.signature as SettlementSignature)
        } catch (error) { return { kind: 'invalid', reason: error instanceof Error ? error.message : String(error) } }
        await this.#resume(); return { kind: 'received' }
      }
      if (wire.message.contract !== this.#contractId) return { kind: 'retired' }
      const closing = await this.#journal.get(this.#contractId + '/closed') !== null
      if (this.#pending !== null && !closing) return this.#pending
      if (!this.#initialized) return { kind: 'deferred', reason: 'not-participating' }
      if (wire.message.kind === 'read') {
        if (closing) return { kind: 'retired' }
        let body: Record<string, unknown>
        try { body = record(wire.message.body) } catch { return { kind: 'invalid', reason: 'read-challenge' } }
        if (typeof body.challenge !== 'string' || !/^[0-9a-f]{64}$/u.test(body.challenge)) return { kind: 'invalid', reason: 'read-challenge' }
        if (this.#pendingChallenges.size >= 256 && !this.#pendingChallenges.has(body.challenge)) return { kind: 'deferred', reason: 'read-backpressure' }
        this.#pendingChallenges.add(body.challenge)
        if (!this.status().leader) return { kind: 'deferred', reason: 'current-proposer-required' }
        const proposed = await this.#proposeReadBarriers()
        return proposed ? { kind: 'received' } : { kind: 'deferred', reason: 'settlement-already-proposed' }
      }
      const sender = this.#configuration.members.indexOf(wire.message.sender) + 1
      if (wire.message.kind === 'bft') {
        let body: Record<string, unknown>
        try { body = record(wire.message.body) } catch { return { kind: 'invalid', reason: 'bft-message-fields' } }
        if (!natural(body.height) || !natural(body.round) || body.sender !== sender || !['proposal', 'vote'].includes(String(body.kind)) ||
            wire.message.recipient !== null) return { kind: 'invalid', reason: 'bft-message-fields' }
        if (body.height < (this.#state.height ?? 1)) return { kind: 'retired' }
        if (body.height > (this.#state.height ?? 1) || body.round > (this.#state.round ?? 0) + 16) return { kind: 'deferred', reason: 'consensus-window' }
      }
      if (wire.message.kind === 'raft' && (typeof wire.message.body !== 'string' || !/^(?:[0-9a-f]{2})*$/u.test(wire.message.body))) {
        return { kind: 'invalid', reason: 'raft-message-bytes' }
      }
      const result = await this.#command('receive', wire.message.kind === 'raft'
        ? { bytes: [...hexToBytes(wire.message.body as string)], authenticatedSender: sender }
        : { body: wire.message.body, authenticatedSender: sender, authentication: compactAuthentication(wire) })
      const blocked = pending(result)
      if (blocked !== null) return blocked
      if (result.kind === 'invalid' || result.kind === 'deferred') return { kind: result.kind, reason: result.reason ?? 'engine-deferred' }
      await this.#drain(); return this.#pending ?? { kind: 'received' }
    })
  }
  outbound(): Promise<readonly SignedConsensusTransport[]> { return this.#serial(async () => {
    await this.#resume(); await this.#signDeliveries()
    // Old terminal certificates remain deliverable after the on-log contract advances.
    const rows = await this.#journal.entries<Delivery>('delivery/')
    return rows.filter(row => row.value.signature !== null).map(row => ({ message: clone(row.value.message), signature: row.value.signature! }))
  }) }
  acknowledge(message: SignedConsensusTransport): Promise<void> { return this.#serial(async () => {
    const id = consensusTransportId(message.message), key = 'delivery/' + message.message.contract + '/' + id, row = await this.#journal.get<Delivery>(key)
    if (row === null) return
    if (row.signature !== message.signature || row.signature === null) throw new Error('CONSENSUS_DELIVERY_ACK_CONTEXT')
    if (message.message.contract === this.#contractId && message.message.kind === 'raft' && this.#initialized) {
      await this.#command('acknowledge', { sequence: Number(message.message.slot.slice('native/'.length)) })
    }
    await this.#journal.write([{ key, value: null }])
  }) }
  beginRead(): Promise<ConsensusReadRequirement | Pending> { return this.#serial(async () => {
    await this.#resume()
    if (this.#pending !== null) return this.#pending
    if (!this.#initialized) return { kind: 'pending', reason: 'participant-required' }
    if (this.#reads.size >= 256) return { kind: 'pending', reason: 'read-backpressure' }
    const challenge = bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32))), request: ConsensusReadRequirement = Object.freeze({ format: 'chronolog-consensus-read/v1', contract: this.#contractId, challenge })
    if (this.#reads.has(challenge)) throw new Error('CONSENSUS_READ_NONCE_COLLISION')
    this.#reads.set(challenge, { request, position: null, settlement: null })
    if (this.#configuration.driver.profile === 'raft-cft') { await this.#command('readIndex', { context: [...hexToBytes(challenge)] }); await this.#drain() }
    else {
      this.#pendingChallenges.add(challenge)
      if (!this.status().leader) {
        this.#lastReadProposer = this.#state.proposer ?? null
        const recipient = this.#state.proposer === null || this.#state.proposer === undefined ? null : this.#configuration.members[this.#state.proposer - 1]!
        const message = this.#message('read', 'read/' + challenge, { challenge }, recipient)
        await this.#journal.write([{ key: 'delivery/' + this.#contractId + '/' + consensusTransportId(message), value: { message, signature: null } satisfies Delivery }])
      }
      if (this.status().leader) await this.#proposeReadBarriers()
    }
    return request
  }) }
  cancelRead(request: ConsensusReadRequirement): void {
    if (this.#reads.get(request.challenge)?.request === request) {
      this.#reads.delete(request.challenge)
      this.#pendingChallenges.delete(request.challenge)
    }
  }
  readView(request: ConsensusReadRequirement): Promise<ConsensusReadResult> { return this.#serial(async () => {
    await this.#resume()
    const issued = this.#reads.get(request.challenge)
    if (issued?.request !== request || request.contract !== this.#contractId) throw new Error('CONSENSUS_READ_INVOCATION_REQUIRED')
    if (this.#pending !== null) return this.#pending
    if (issued.position === null || this.#configuration.driver.profile === 'raft-cft' && Number(this.#core.applied) < issued.position) return { kind: 'pending', reason: 'fresh-quorum-barrier' }
    const authority = this.#session.admission.consensus(this.#partition)
    if (authority === null || !authority.ready || consensusContractId(authority.contract) !== request.contract) return { kind: 'pending', reason: 'settled-session-view' }
    const requiredBarrier = this.#configuration.driver.profile === 'raft-cft'
      ? this.#requiredRaftBarrier(issued.position)
      : issued.settlement
    if (this.#configuration.driver.profile === 'tendermint-bft' && requiredBarrier === null) return { kind: 'pending', reason: 'fresh-certificate-pending' }
    if (requiredBarrier !== null && !this.#frontierCovers(authority, requiredBarrier)) return { kind: 'pending', reason: 'fresh-certificate-pending' }
    const captured = await this.#session.settledReadView({ partition: this.#partition })
    if (captured.kind !== 'settled') return { kind: 'pending', reason: 'settled-session-view' }
    const capture = captured.capture
    if (capture.stability !== 'prefix') { capture.release(); return { kind: 'unsupported', reason: 'linearizable-read-requires-on-log-execution' } }
    if (requiredBarrier !== null && capture.settlement.statement.height < requiredBarrier.height ||
        (requiredBarrier !== null && capture.settlement.statement.height === requiredBarrier.height && capture.settlement.id !== requiredBarrier.id)) {
      capture.release(); return { kind: 'pending', reason: 'fresh-certificate-pending' }
    }
    const after = this.#session.admission.consensus(this.#partition)
    if (after === null || !after.ready || consensusContractId(after.contract) !== request.contract || after.frontier?.id !== authority.frontier?.id || capture.settlement.id !== after.frontier?.id) {
      capture.release(); return { kind: 'pending', reason: 'settled-view-changed' }
    }
    this.#reads.delete(request.challenge)
    this.#pendingChallenges.delete(request.challenge)
    return { kind: 'ready', capture, basis: { contract: request.contract, challenge: request.challenge, method: this.#configuration.driver.profile === 'raft-cft' ? 'raft-read-index' : 'bft-ordered-barrier', position: issued.position, settlement: authority.frontier?.id ?? null } }
  }) }
  close(): void { if (this.#closed) return; this.#closed = true; this.#controller?.close(); this.#reads.clear(); this.#session.signal.removeEventListener('abort', this.#abort) }
}
export const attachConsensusDriver = (session: ApplicationSession, options: AttachConsensusDriverOptions): Promise<SessionConsensusDriver> => SessionConsensusDriver.attach(session, options)
