import { assertCanonicalCbor, bytesToHex, DEFAULT_DECODE_LIMITS, equalBytes, hexToBytes } from '@chronolog/canonical'
import {
  assertInterpretationRef, assertProtocolInterpretationValue, canonicalInterpretationBytes, cborToJson, decisionConfigurationId,
  genesisLogId, immutableDecisionConfiguration, INTERPRETATION_LIMITS, protocolMessageId,
  verifyProtocolMessage,
  type DecisionCertificate, type DecisionConfiguration, type DecisionSignature, type DecisionStatement, type JsonValue,
  type ProtocolCheckpoint, type ProtocolInterpretationValue, type SignedProtocolMessage, type TopicRevision, type VerifiedRevision,
} from '@chronolog/protocol'
import type { InterpretationProposal } from './interpretation-host.js'
import { ProtocolInterpretationHost, EXECUTED_INTERPRETATION_CLAIMS as claims, type ProtocolInterpretationFailure } from './protocol-interpretation-host.js'
import type { ProtocolLease, SafetyStatementIntent } from './protocol-host.js'
import { ProtocolRuntimeJournal } from './protocol-runtime-journal.js'
import { checkpointAcceptance, decodeNativeCheckpoint, encodeNativeCheckpoint, type NativeCheckpointValidation } from './native-checkpoint.js'
import type { OpenNativeProtocolOptions } from './native-protocol.js'
import { revisionFrontierReader, type RevisionFrontierReader, type RevisionAdoptionResult } from './revision-adoption.js'
import {
  assertNativeRaftDurable, emptyNativeRaftState, nativeRaftProtocol, NativeRaftProcess,
  type NativeRaftCommitted, type NativeRaftDurable, type NativeRaftEffects, type NativeRaftState,
} from './native-raft-process.js'
export { nativeRaftProtocol } from './native-raft-process.js'

interface ExecutedInterpretation {
  readonly kind: 'interpreted'
  readonly proposal: string
  readonly revision: TopicRevision
  readonly statement: DecisionStatement
}
interface RejectedInterpretation { readonly kind: 'rejected'; readonly reason: string }
type ExecutionReceipt = ExecutedInterpretation | RejectedInterpretation
interface NativeSafety {
  readonly native: NativeRaftDurable
  readonly pending: readonly NativeRaftCommitted[]
  readonly inbound: readonly SignedProtocolMessage[]
  readonly executions: Readonly<Record<string, ExecutionReceipt>>
  readonly last: { readonly revision: string; readonly proposal: string } | null
}
export type NativeRaftPending = { readonly kind: 'missing'; readonly requirements: readonly string[] } | { readonly kind: 'unsupported'; readonly reason: string }
export type NativeRaftDeferred = { readonly kind: 'deferred'; readonly reason: 'recovery-pending' | 'checkpoint-pending' | 'inbound-backpressure' }
export interface NativeRaftStatus {
  readonly initialized: boolean
  readonly leader: boolean
  readonly term: number
  readonly committed: number
  readonly executed: number
  readonly pending: NativeRaftPending | null
  readonly lease: ProtocolLease
}
export interface NativeRaftAttestation {
  readonly position: number
  readonly proposal: string
  readonly revision: TopicRevision
  readonly statement: DecisionStatement
  readonly signature: DecisionSignature
}
export type OpenNativeRaftOptions = OpenNativeProtocolOptions
const MAX_PROPOSAL_BYTES = 64 * 1024 * 1024
function assertSafety(value: NativeSafety): void {
  if (value === null || typeof value !== 'object' || Object.keys(value).length !== 5 || !Array.isArray(value.inbound) || value.inbound.length > 256 ||
      !Array.isArray(value.pending) || value.pending.length > 4096 || value.executions === null || typeof value.executions !== 'object') throw new Error('NATIVE_RAFT_JOURNAL_INVALID')
  assertNativeRaftDurable(value.native)
}
function decode<T>(bytes: Uint8Array): T {
  return cborToJson(assertCanonicalCbor(bytes, { ...DEFAULT_DECODE_LIMITS, maxBytes: MAX_PROPOSAL_BYTES,
    maxTextBytes: MAX_PROPOSAL_BYTES, maxBlobBytes: MAX_PROPOSAL_BYTES }), INTERPRETATION_LIMITS) as T
}
function committedProposal(bytes: readonly number[]): ProtocolInterpretationValue | null {
  try {
    const value = decode<ProtocolInterpretationValue>(Uint8Array.from(bytes))
    assertProtocolInterpretationValue(value)
    return value
  } catch { return null }
}

/**
 * Fixed-epoch native CFT runtime: actual Raft agreement, the common production interpreter,
 * execution attestations, and atomic accepted continuations. Network delivery and private
 * CAS replication are explicit host responsibilities. No leader flag installs application state.
 */
export class NativeRaftReplica {
  readonly #configuration: DecisionConfiguration
  readonly #configurationId: string
  readonly #signer: string
  readonly #interpretations: ProtocolInterpretationHost
  readonly #runtime: ProtocolRuntimeJournal<NativeSafety>
  readonly #process: NativeRaftProcess
  readonly frontier: RevisionFrontierReader
  #queue: Promise<unknown> = Promise.resolve()
  #closed = false
  #initialized = false
  #snapshotPending = false
  #blocked: NativeRaftPending | null = null

  private constructor(options: OpenNativeRaftOptions, runtime: ProtocolRuntimeJournal<NativeSafety>, binary: string) {
    this.#configuration = immutableDecisionConfiguration(options.configuration)
    this.#configurationId = decisionConfigurationId(this.#configuration)
    this.#signer = bytesToHex(options.signingKey.publicKey())
    this.#interpretations = new ProtocolInterpretationHost(options)
    this.#runtime = runtime
    this.frontier = revisionFrontierReader(this.#interpretations.frontier)
    this.#process = new NativeRaftProcess(binary, async (expected, next) => {
      await this.#refresh()
      const current = this.#runtime.state
      if (current.native.revision !== expected) throw new Error('NATIVE_RAFT_STALE_PERSISTENCE')
      await this.#persist({ ...current, native: next })
    }, { validateCheckpoint: request => this.#validateCheckpoint(request), acceptCheckpoint: request => this.#acceptCheckpoint(request) }, options.processTimeoutMs)
  }
  static async open(options: OpenNativeRaftOptions): Promise<NativeRaftReplica> {
    const configuration = immutableDecisionConfiguration(options.configuration), configurationId = decisionConfigurationId(configuration)
    assertInterpretationRef(options.trustAnchor)
    if (configuration.profile !== 'raft-cft' || claims.some(claim => !configuration.claims.includes(claim))) throw new Error('NATIVE_RAFT_CONFIGURATION_PROFILE')
    const signer = bytesToHex(options.signingKey.publicKey()), node = configuration.members.indexOf(signer) + 1
    if (node === 0 || bytesToHex(genesisLogId(options.kernel.genesis)) !== configuration.logId || options.kernel.cas.scope !== configuration.logId) throw new Error('NATIVE_RAFT_SCOPE')
    const binary = await nativeRaftProtocol(options.binary)
    if (binary.id !== configuration.protocol) throw new Error('NATIVE_RAFT_PROTOCOL_PIN')
    const binding = { binary: binary.binaryHash, protocol: binary.id, configuration: configurationId, node, trustAnchor: options.trustAnchor }
    const initial: NativeSafety = { native: emptyNativeRaftState(), pending: [], inbound: [], executions: {}, last: null }
    const runtime = await ProtocolRuntimeJournal.open({ ...options, configuration, binding, initial, validateState: assertSafety })
    const replica = new NativeRaftReplica({ ...options, configuration }, runtime, binary.path)
    try {
      await replica.#drain()
      return replica
    } catch (error) { replica.close(); throw error }
  }
  #serial<T>(action: () => Promise<T>): Promise<T> {
    const result = this.#queue.then(async () => {
      if (this.#closed) throw new Error('NATIVE_RAFT_CLOSED')
      await this.#refresh()
      return action()
    })
    this.#queue = result.catch(() => undefined)
    return result
  }
  async #refresh(): Promise<void> {
    try { await this.#runtime.refresh() }
    catch (error) { this.#process.close(); throw error }
  }
  async #persist(next: NativeSafety, intents: readonly SafetyStatementIntent[] = []): Promise<void> {
    if (this.#closed) throw new Error('NATIVE_RAFT_CLOSED')
    const transport = next.native.outbox.map(intent => {
      const recipient = this.#configuration.members[intent.to - 1]
      if (recipient === undefined) throw new Error('NATIVE_RAFT_OUTBOUND_MEMBER')
      return { sequence: intent.sequence, recipient, body: bytesToHex(Uint8Array.from(intent.bytes)) }
    })
    await this.#runtime.commit(next, transport, intents)
  }
  #checkpoint(input: unknown): ProtocolCheckpoint {
    const request = input as { readonly index?: number; readonly term?: number; readonly anchor?: unknown }
    const checkpoint = decodeNativeCheckpoint(request.anchor)
    if (checkpoint.certificate.statement.profile !== 'raft-cft' || checkpoint.certificate.statement.position !== request.index ||
        checkpoint.certificate.statement.round !== request.term) throw new Error('NATIVE_RAFT_CHECKPOINT_BINDING')
    return checkpoint
  }
  async #validateCheckpoint(input: unknown): Promise<NativeCheckpointValidation> {
    let checkpoint: ProtocolCheckpoint
    try { checkpoint = this.#checkpoint(input) } catch { return { kind: 'invalid', reason: 'native-checkpoint-binding' } }
    const result = await this.#interpretations.verifyCheckpoint(checkpoint)
    return result.kind === 'verified' ? { kind: 'valid' } : result
  }
  async #retire(accepted: VerifiedRevision): Promise<void> {
    await this.#runtime.retireThrough(accepted, (state, closedThrough) => {
      const checkpoint = Math.max(-1, ...Object.keys(state.executions).map(Number).filter(position => position <= closedThrough))
      return { ...state, executions: Object.fromEntries(Object.entries(state.executions).filter(([position]) => Number(position) >= checkpoint)) }
    })
  }
  async #acceptCheckpoint(input: unknown): Promise<NativeCheckpointValidation> {
    let checkpoint: ProtocolCheckpoint
    try { checkpoint = this.#checkpoint(input) } catch { return { kind: 'invalid', reason: 'native-checkpoint-binding' } }
    const result = await this.#interpretations.acceptCheckpoint(checkpoint, accepted => this.#retire(accepted))
    const status = checkpointAcceptance(result)
    if (status.kind !== 'valid') return status
    const current = this.#runtime.state, index = checkpoint.certificate.statement.position
    // Revalidating an older retained local snapshot never rewinds newer executed application state.
    if (index >= Math.max(0, ...Object.keys(current.executions).map(Number))) {
      const accepted = await this.frontier.readPosition(checkpoint.certificate.statement)
      if (accepted === null) return { kind: 'missing', requirements: ['acceptance/' + checkpoint.value.revision] }
      await this.#persist({ ...current,
        pending: current.pending.filter(entry => entry.index > index),
        executions: { ...Object.fromEntries(Object.entries(current.executions).filter(([position]) => Number(position) > index)),
          [index]: { kind: 'interpreted', proposal: checkpoint.value.proposal, revision: accepted.revision, statement: checkpoint.certificate.statement } },
        last: { revision: checkpoint.value.revision, proposal: checkpoint.value.proposal },
      })
    }
    return { kind: 'valid' }
  }
  async #recover(): Promise<boolean> {
    if (this.#initialized) return true
    const result = await this.#process.request<{ readonly initialized: true } | ProtocolInterpretationFailure>('recover', {
      node: this.#configuration.members.indexOf(this.#signer) + 1, members: this.#configuration.members.map((_, index) => index + 1), durable: this.#runtime.state.native,
    })
    if ('kind' in result) {
      if (result.kind === 'invalid') throw new Error('NATIVE_RAFT_RECOVERY_INVALID:' + result.reason)
      this.#blocked = result; return false
    }
    this.#initialized = true
    return true
  }
  async #receiveOne(wire: SignedProtocolMessage): Promise<ProtocolInterpretationFailure | null> {
    if (!verifyProtocolMessage(wire, { configuration: this.#configurationId, epoch: this.#configuration.epoch,
      recipient: this.#signer, members: this.#configuration.members })) throw new Error('NATIVE_RAFT_RETAINED_AUTHENTICATION')
    const sender = this.#configuration.members.indexOf(wire.message.sender) + 1
    const result = await this.#process.request<Record<string, unknown> | ProtocolInterpretationFailure>('receive', { bytes: [...hexToBytes(wire.message.body)], authenticatedSender: sender })
    if (result.kind === 'missing' || result.kind === 'unsupported') { this.#blocked = result as NativeRaftPending; return result as NativeRaftPending }
    const current = this.#runtime.state, id = protocolMessageId(wire.message)
    await this.#persist({ ...current, inbound: current.inbound.filter(value => protocolMessageId(value.message) !== id) })
    return result.kind === 'invalid' ? result as ProtocolInterpretationFailure : null
  }
  async #settleReady(): Promise<boolean> {
    for (let steps = 0; ; steps++) {
      if (steps >= 256) throw new Error('NATIVE_RAFT_READY_BUDGET')
      // persist also replays committed-but-unexecuted entries when there is no new Ready.
      const effects = await this.#process.request<NativeRaftEffects>('persist')
      if (effects.executeSnapshot !== null) {
        this.#snapshotPending = true
        const result = await this.#process.request<Record<string, unknown> | ProtocolInterpretationFailure>('snapshotExecuted', { index: effects.executeSnapshot.index })
        if (result.kind === 'missing' || result.kind === 'unsupported') { this.#blocked = result as NativeRaftPending; return false }
        if (result.kind === 'invalid') { this.close(); throw new Error('NATIVE_RAFT_SNAPSHOT_REJECTED:' + String(result.reason)) }
        this.#snapshotPending = false
      }
      if (effects.execute.length > 0) {
        const current = this.#runtime.state, pending = new Map(current.pending.map(entry => [entry.index, entry]))
        for (const entry of effects.execute) {
          if (entry.index <= current.native.applied) continue
          const previous = pending.get(entry.index)
          if (previous !== undefined && !equalBytes(canonicalInterpretationBytes(previous), canonicalInterpretationBytes(entry))) throw new Error('NATIVE_RAFT_COMMITTED_CONFLICT')
          pending.set(entry.index, entry)
        }
        await this.#persist({ ...current, pending: [...pending.values()].sort((a, b) => a.index - b.index) })
      }
      if (!(await this.#process.request<NativeRaftState>('state')).ready) break
    }
    return true
  }
  async #drain(): Promise<void> {
    this.#blocked = null
    if (!await this.#recover() || !await this.#settleReady()) return
    // A persisted snapshot must be accepted before another native mutation, including receive.
    for (const wire of [...this.#runtime.state.inbound]) {
      await this.#receiveOne(wire)
      if (!await this.#settleReady()) return
    }
    await this.#runtime.signPendingMessages()
    for (const entry of [...this.#runtime.state.pending]) {
      if (entry.index <= this.#runtime.state.native.applied) continue
      const receipt = this.#runtime.state.executions[String(entry.index)]
      if (receipt === undefined) {
        const result = await this.#interpret(entry)
        if (result !== null) { this.#blocked = result; return }
      }
      const executed = this.#runtime.state.executions[String(entry.index)]!
      if (executed.kind === 'interpreted' && executed.statement.position > this.#runtime.closedThrough) await this.#runtime.signDecision(executed.statement)
      await this.#process.request('executed', { index: entry.index })
      const current = this.#runtime.state
      await this.#persist({ ...current, pending: current.pending.filter(value => value.index > entry.index) })
    }
  }
  async #reject(entry: NativeRaftCommitted, reason: string): Promise<null> {
    const current = this.#runtime.state
    await this.#persist({ ...current, executions: { ...current.executions, [entry.index]: { kind: 'rejected', reason } } })
    return null
  }
  async #interpret(entry: NativeRaftCommitted): Promise<NativeRaftPending | null> {
    const commitment = committedProposal(entry.value)
    if (commitment === null) return this.#reject(entry, 'committed-proposal-format')
    const current = this.#runtime.state
    const result = await this.#interpretations.validate(commitment, current.last)
    if (result.kind === 'missing' || result.kind === 'unsupported') return result
    if (result.kind === 'invalid') return this.#reject(entry, result.reason)
    try {
      const revision = result.candidate.revision
      const statement = this.#interpretations.statement(commitment, revision, entry.index, entry.term)
      await this.#persist({ ...current, executions: { ...current.executions, [entry.index]: { kind: 'interpreted', proposal: commitment.proposal, revision, statement } },
        last: { revision: commitment.revision, proposal: commitment.proposal } }, [{ statement, phase: 'execution-attestation' }])
      return null
    } finally { result.candidate.dispose() }
  }
  async #status(): Promise<NativeRaftStatus> {
    const state = this.#initialized ? await this.#process.request<NativeRaftState>('state') : { leader: false, term: 0, committed: 0 }
    return { initialized: this.#initialized, leader: state.leader, term: state.term, committed: state.committed, executed: this.#runtime.state.native.applied,
      pending: structuredClone(this.#blocked), lease: this.#runtime.lease }
  }
  poll(): Promise<NativeRaftStatus> { return this.#serial(async () => { await this.#drain(); return this.#status() }) }
  campaign(): Promise<NativeRaftStatus> { return this.#serial(async () => { await this.#drain(); if (!this.#initialized || this.#snapshotPending) return this.#status(); await this.#process.request('campaign'); await this.#drain(); return this.#status() }) }
  /** Explicit bounded election jitter; the core never consults a hidden application clock. */
  tick(electionTimeoutTicks: number): Promise<NativeRaftStatus> {
    if (!Number.isSafeInteger(electionTimeoutTicks) || electionTimeoutTicks < 10 || electionTimeoutTicks >= 20) return Promise.reject(new Error('NATIVE_RAFT_TICK_INVALID'))
    return this.#serial(async () => { await this.#drain(); if (!this.#initialized || this.#snapshotPending) return this.#status(); await this.#process.request('tick', { electionTimeoutTicks }); await this.#drain(); return this.#status() })
  }
  receive(input: SignedProtocolMessage): Promise<NativeRaftStatus | NativeRaftDeferred | { readonly kind: 'invalid'; readonly reason: string }> {
    const wire = structuredClone(input)
    return this.#serial(async () => {
      if (!verifyProtocolMessage(wire, { configuration: this.#configurationId, epoch: this.#configuration.epoch,
        recipient: this.#signer, members: this.#configuration.members })) throw new Error('NATIVE_RAFT_MESSAGE_AUTHENTICATION')
      await this.#drain()
      if (!this.#initialized) return { kind: 'deferred', reason: 'recovery-pending' }
      if (this.#snapshotPending) return { kind: 'deferred', reason: 'checkpoint-pending' }
      const current = this.#runtime.state, retained = current.inbound.find(value => value.message.sender === wire.message.sender && value.message.body === wire.message.body)
      if (retained === undefined) {
        if (current.inbound.length >= 256 || current.inbound.reduce((bytes, value) => bytes + value.message.body.length / 2, wire.message.body.length / 2) > 8 * 1024 * 1024) return { kind: 'deferred', reason: 'inbound-backpressure' }
        await this.#persist({ ...current, inbound: [...current.inbound, wire] })
      }
      const result = await this.#receiveOne(retained ?? wire)
      if (result?.kind === 'invalid') return result
      await this.#drain(); return this.#status()
    })
  }
  propose(input: InterpretationProposal): Promise<{ readonly proposal: string; readonly revision: string }> {
    const snapshot = decode<InterpretationProposal>(canonicalInterpretationBytes(input))
    return this.#serial(async () => {
      await this.#drain()
      if (!this.#initialized || this.#snapshotPending) throw new Error('NATIVE_RAFT_RECOVERY_PENDING')
      if (!(await this.#process.request<NativeRaftState>('state')).leader) throw new Error('NATIVE_RAFT_LEADER_REQUIRED')
      const published = await this.#interpretations.publish(snapshot, this.#runtime.state.last)
      if (published.kind !== 'published') throw new Error('NATIVE_RAFT_PROPOSAL_' + published.kind.toUpperCase() + ':' + JSON.stringify(published))
      await this.#process.request('propose', { value: [...canonicalInterpretationBytes(published.value)] })
      await this.#drain()
      return { proposal: published.value.proposal, revision: published.value.revision }
    })
  }
  /** Exact retained signed messages; acknowledge only after an authorized transport accepts them. */
  outbound(): Promise<readonly SignedProtocolMessage[]> { return this.#serial(async () => { await this.#drain(); return this.#initialized && !this.#snapshotPending ? this.#runtime.outbound() : [] }) }
  acknowledge(sequence: number): Promise<void> { return this.#serial(async () => {
    await this.#drain()
    if (!this.#initialized || this.#snapshotPending) throw new Error('NATIVE_RAFT_CHECKPOINT_PENDING')
    await this.#process.request('acknowledge', { sequence })
    await this.#runtime.acknowledge(sequence)
  }) }
  executionReceipts(): Promise<readonly ({ readonly position: number } & ExecutionReceipt)[]> {
    return this.#serial(async () => Object.entries(this.#runtime.state.executions)
      .filter(([position]) => Number(position) <= this.#runtime.state.native.applied)
      .map(([position, receipt]) => ({ position: Number(position), ...structuredClone(receipt) }))
      .sort((a, b) => a.position - b.position))
  }
  attestations(): Promise<readonly NativeRaftAttestation[]> {
    return this.#serial(async () => {
      const result: NativeRaftAttestation[] = []
      for (const [position, receipt] of Object.entries(this.#runtime.state.executions)) {
        if (receipt.kind !== 'interpreted' || Number(position) > this.#runtime.state.native.applied) continue
        const signature = await this.#runtime.signedDecision(receipt.statement)
        if (signature !== null) result.push({ position: Number(position), proposal: receipt.proposal,
          revision: structuredClone(receipt.revision), statement: structuredClone(receipt.statement), signature })
      }
      return result.sort((a, b) => a.position - b.position)
    })
  }
  acceptCertificate(input: DecisionCertificate, expectedFrontier: string | null): Promise<RevisionAdoptionResult | NativeRaftPending | { readonly kind: 'invalid'; readonly reason: string }> {
    const certificate = structuredClone(input)
    return this.#serial(async () => {
      await this.#drain()
      const position = certificate.statement.position, executed = this.#runtime.state.executions[String(position)]
      if (position > this.#runtime.state.native.applied || executed?.kind !== 'interpreted') return this.#blocked ?? { kind: 'missing', requirements: ['protocol/position/' + String(position)] }
      if (executed.statement.revision !== certificate.statement.revision) return { kind: 'invalid', reason: 'native-committed-revision' }
      return this.#interpretations.acceptCertificate(certificate, expectedFrontier, accepted => this.#retire(accepted))
    })
  }
  /** Compact through a fully accepted application position; lagging peers receive this certified snapshot through Raft. */
  checkpoint(): Promise<{ readonly kind: 'checkpoint'; readonly checkpoint: ProtocolCheckpoint; readonly snapshot: readonly number[] } | ProtocolInterpretationFailure> {
    return this.#serial(async () => {
      await this.#drain()
      if (!this.#initialized || this.#snapshotPending) return this.#blocked ?? { kind: 'unsupported', reason: 'recovery-pending' }
      const exported = await this.#interpretations.exportCheckpoint()
      if (exported.kind !== 'checkpoint') return exported
      const encoded = encodeNativeCheckpoint(exported.checkpoint)
      if (encoded.kind !== 'encoded') return encoded
      const result = await this.#process.request<Record<string, unknown> | ProtocolInterpretationFailure>('checkpoint', {
        index: exported.checkpoint.certificate.statement.position, anchor: encoded.bytes,
      })
      if (result.kind === 'missing' || result.kind === 'unsupported' || result.kind === 'invalid') return result as ProtocolInterpretationFailure
      const state = await this.#process.request<NativeRaftState>('state')
      return { kind: 'checkpoint', checkpoint: exported.checkpoint, snapshot: state.durable.snapshot }
    })
  }

  /** Read only an accepted, fully reconstructed continuation through the common executor. */
  query(topic: string, input: JsonValue = null): Promise<{ readonly acceptance: string; readonly revision: string; readonly value: JsonValue }> {
    const snapshot = structuredClone(input)
    return this.#serial(() => this.#interpretations.query(topic, snapshot))
  }
  close(): void { if (!this.#closed) { this.#closed = true; this.#process.close(); this.#runtime.close() } }
}
