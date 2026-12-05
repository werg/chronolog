import { assertCanonicalCbor, bytesToHex, DEFAULT_DECODE_LIMITS, equalBytes, hexToBytes } from '@chronolog/canonical'
import {
  assertInterpretationRef, assertProtocolInterpretationValue, canonicalInterpretationBytes, cborToJson, decisionConfigurationId, genesisLogId,
  immutableDecisionConfiguration, protocolMessageId, verifyProtocolMessage,
  type DecisionCertificate, type DecisionConfiguration, type DecisionSignature, type DecisionStatement, type JsonValue,
  type ProtocolCheckpoint, type ProtocolInterpretationValue, type SignedProtocolMessage, type TopicRevision, type VerifiedRevision,
} from '@chronolog/protocol'
import type { InterpretationProposal } from './interpretation-host.js'
import { ProtocolInterpretationHost, EXECUTED_INTERPRETATION_CLAIMS, type ProtocolInterpretationFailure } from './protocol-interpretation-host.js'
import { checkpointAcceptance, decodeNativeCheckpoint, encodeNativeCheckpoint, type NativeCheckpointValidation } from './native-checkpoint.js'
import { NativeProtocolProcess } from './native-protocol-process.js'
import { nativeProtocolArtifact, type OpenNativeProtocolOptions } from './native-protocol.js'
import { ProtocolRuntimeJournal, type ProtocolTransportIntent } from './protocol-runtime-journal.js'
import type { ProtocolLease, SafetyStatementIntent } from './protocol-host.js'
import { revisionFrontierReader, type RevisionFrontierReader, type RevisionAdoptionResult } from './revision-adoption.js'

export const nativeBftProtocol = (binary: string) => nativeProtocolArtifact(binary, 'bft', 'malachite-driver@0.5.0')
export type OpenNativeBftOptions = OpenNativeProtocolOptions
export interface NativeBftTimer { readonly height: number; readonly round: number; readonly kind: 'propose' | 'prevote' | 'precommit' | 'rebroadcast' }
interface ProposalBody { readonly kind: 'proposal'; readonly height: number; readonly round: number; readonly polRound: number | null; readonly value: ProtocolInterpretationValue; readonly sender: number }
interface VoteBody { readonly kind: 'vote'; readonly height: number; readonly round: number; readonly voteType: 'prevote' | 'precommit'; readonly id: string | null; readonly sender: number }
type MessageBody = ProposalBody | VoteBody
type NativeEffect = { readonly sequence: number } & (
  { readonly kind: 'proposal' | 'vote'; readonly body: MessageBody }
  | { readonly kind: 'decide'; readonly round: number; readonly body: ProposalBody }
  | { readonly kind: 'newRound'; readonly height: number; readonly round: number }
  | { readonly kind: 'scheduleTimeout'; readonly timeout: Omit<NativeBftTimer, 'height'> }
  | { readonly kind: 'getValue'; readonly height: number; readonly round: number; readonly timeout: Omit<NativeBftTimer, 'height'> }
)
type NativeEvent = { readonly kind: 'receive'; readonly body: MessageBody; readonly authentication: SignedProtocolMessage }
  | { readonly kind: 'start' } | { readonly kind: 'propose'; readonly round: number; readonly value: ProtocolInterpretationValue }
  | { readonly kind: 'timeout'; readonly height: number; readonly timeout: Omit<NativeBftTimer, 'height'> } | { readonly kind: 'advance'; readonly id: string }
interface NativeAnchor {
  readonly height: number
  readonly round: number
  readonly proposal: { readonly body: ProposalBody; readonly authentication: SignedProtocolMessage }
  readonly precommits: readonly { readonly body: VoteBody; readonly authentication: SignedProtocolMessage }[]
  readonly checkpoint: readonly number[] | null
}
export interface NativeBftCheckpoint {
  readonly format: 'chronolog-native-bft-checkpoint/v1'
  readonly anchor: NativeAnchor
  readonly checkpoint: ProtocolCheckpoint
}
interface NativeDurable {
  readonly revision: number; readonly baseRevision: number; readonly effectOffset: number
  readonly anchor: NativeAnchor | null
  readonly events: readonly NativeEvent[]; readonly effects: readonly NativeEffect[]
}
interface NativeState {
  readonly durable: NativeDurable
  readonly height: number
  readonly round: number | null
  readonly proposer: number | null
  readonly decision: { readonly round: number; readonly value: ProtocolInterpretationValue } | null
  readonly locked: { readonly round: number; readonly value: ProtocolInterpretationValue } | null
  readonly timers: readonly NativeBftTimer[]
}
export type NativeBftDeferred = { readonly kind: 'deferred'; readonly reason: 'future-round-window'; readonly height: number; readonly currentRound: number; readonly maximumRound: number }
  | { readonly kind: 'deferred'; readonly reason: 'recovery-pending' | 'inbound-backpressure' }
  | { readonly kind: 'deferred'; readonly reason: 'input-pending'; readonly pending: Exclude<ProtocolInterpretationFailure, { readonly kind: 'invalid' }> }
type NativeResult = { readonly kind: 'ready'; readonly state: NativeState } | { readonly kind: 'applied'; readonly state: NativeState; readonly effects: readonly NativeEffect[] } | ProtocolInterpretationFailure | NativeBftDeferred
interface Precommit { readonly value: ProtocolInterpretationValue; readonly revision: TopicRevision; readonly statement: DecisionStatement }
interface Executed { readonly value: ProtocolInterpretationValue; readonly revision: TopicRevision; readonly round: number }
interface BftSafety {
  readonly native: NativeDurable
  readonly inbound: readonly SignedProtocolMessage[]
  readonly precommits: Readonly<Record<string, Precommit>>
  readonly executions: Readonly<Record<string, Executed>>
}
export interface NativeBftAttestation {
  readonly position: number
  readonly proposal: string
  readonly revision: TopicRevision
  readonly statement: DecisionStatement
  readonly signature: DecisionSignature
}
export interface NativeBftStatus {
  readonly initialized: boolean
  readonly height: number | null
  readonly round: number | null
  readonly proposer: string | null
  readonly decision: ProtocolInterpretationValue | null
  readonly locked: { readonly round: number; readonly value: ProtocolInterpretationValue } | null
  readonly timers: readonly NativeBftTimer[]
  readonly executedHeight: number
  readonly pending: Exclude<ProtocolInterpretationFailure, { readonly kind: 'invalid' }> | null
  readonly lease: ProtocolLease
}
const natural = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
const valueKey = (height: number, id: string): string => String(height) + ':' + id
function assertDurable(value: NativeDurable): void {
  if (value === null || typeof value !== 'object' || Object.keys(value).length !== 6 || !natural(value.revision) || !natural(value.baseRevision) || !natural(value.effectOffset) ||
      !Array.isArray(value.events) || value.events.length > 4096 || value.revision !== value.baseRevision + value.events.length ||
      !Array.isArray(value.effects) || value.effects.length > 65_536) throw new Error('NATIVE_BFT_DURABLE_FORMAT')
  if ((value.effects as readonly NativeEffect[]).some((effect, index) => effect.sequence !== value.effectOffset + index + 1)) throw new Error('NATIVE_BFT_EFFECT_SEQUENCE')
}
function assertSafety(value: BftSafety): void {
  if (value === null || typeof value !== 'object' || Object.keys(value).length !== 4 || !Array.isArray(value.inbound) || value.inbound.length > 256 ||
      value.precommits === null || typeof value.precommits !== 'object' || value.executions === null || typeof value.executions !== 'object') throw new Error('NATIVE_BFT_JOURNAL_FORMAT')
  assertDurable(value.native)
}
function decodeBody(wire: SignedProtocolMessage): MessageBody {
  const body = cborToJson(assertCanonicalCbor(hexToBytes(wire.message.body), DEFAULT_DECODE_LIMITS)) as unknown as MessageBody
  if (body === null || typeof body !== 'object' || Object.keys(body).length !== 6 || !natural(body.height) || body.height < 1 ||
      !natural(body.round) || body.round > 1_000_000 || !natural(body.sender) || body.sender < 1) throw new Error('NATIVE_BFT_MESSAGE_SCHEMA')
  if (body.kind === 'proposal') {
    if (Object.keys(body).some(key => !['kind', 'height', 'round', 'polRound', 'value', 'sender'].includes(key)) ||
        (body.polRound !== null && (!natural(body.polRound) || body.polRound >= body.round))) throw new Error('NATIVE_BFT_MESSAGE_SCHEMA')
    assertProtocolInterpretationValue(body.value)
  } else if (body.kind === 'vote') {
    if (Object.keys(body).some(key => !['kind', 'height', 'round', 'voteType', 'id', 'sender'].includes(key)) ||
        !['prevote', 'precommit'].includes(body.voteType)) throw new Error('NATIVE_BFT_MESSAGE_SCHEMA')
    if (body.id !== null) assertInterpretationRef(body.id)
  } else throw new Error('NATIVE_BFT_MESSAGE_SCHEMA')
  return body
}
function semanticSlot(body: MessageBody): string {
  return [body.height, body.round, body.sender, body.kind, body.kind === 'vote' ? body.voteType : ''].join(':')
}

/** Actual Malachite round/lock protocol over the same execution, journal and adoption services as Raft. */
export class NativeBftReplica {
  readonly #configuration: DecisionConfiguration
  readonly #configurationId: string
  readonly #signer: string
  readonly #node: number
  readonly #runtime: ProtocolRuntimeJournal<BftSafety>
  readonly #interpretations: ProtocolInterpretationHost
  readonly #process: NativeProtocolProcess
  readonly #validated = new Map<string, { readonly value: ProtocolInterpretationValue; readonly revision: TopicRevision }>()
  readonly frontier: RevisionFrontierReader
  #queue: Promise<unknown> = Promise.resolve()
  #state: NativeState | null = null
  #blocked: NativeBftStatus['pending'] = null
  #closed = false
  #checkpointPending = false

  private constructor(options: OpenNativeBftOptions, runtime: ProtocolRuntimeJournal<BftSafety>, binary: string) {
    this.#configuration = immutableDecisionConfiguration(options.configuration)
    this.#configurationId = decisionConfigurationId(this.#configuration)
    this.#signer = bytesToHex(options.signingKey.publicKey())
    this.#node = this.#configuration.members.indexOf(this.#signer) + 1
    this.#runtime = runtime
    this.#interpretations = new ProtocolInterpretationHost(options)
    this.frontier = revisionFrontierReader(this.#interpretations.frontier)
    this.#process = new NativeProtocolProcess(binary, {
      persist: request => this.#persistNative(request),
      validate: request => this.#validateNative(request),
      authenticate: request => Promise.resolve(this.#authenticateNative(request)),
      validateCheckpoint: request => this.#validateCheckpoint(request),
      acceptCheckpoint: request => this.#acceptCheckpoint(request),
    }, options.processTimeoutMs)
  }
  static async open(options: OpenNativeBftOptions): Promise<NativeBftReplica> {
    const configuration = immutableDecisionConfiguration(options.configuration), configurationId = decisionConfigurationId(configuration)
    const signer = bytesToHex(options.signingKey.publicKey()), node = configuration.members.indexOf(signer) + 1
    if (configuration.profile !== 'tendermint-bft' || EXECUTED_INTERPRETATION_CLAIMS.some(claim => !configuration.claims.includes(claim))) throw new Error('NATIVE_BFT_CONFIGURATION_PROFILE')
    if (node === 0 || bytesToHex(genesisLogId(options.kernel.genesis)) !== configuration.logId || options.kernel.cas.scope !== configuration.logId) throw new Error('NATIVE_BFT_SCOPE')
    const binary = await nativeBftProtocol(options.binary)
    if (binary.id !== configuration.protocol) throw new Error('NATIVE_BFT_PROTOCOL_PIN')
    const initial: BftSafety = { native: { revision: 0, baseRevision: 0, effectOffset: 0, anchor: null, events: [], effects: [] }, inbound: [], precommits: {}, executions: {} }
    const runtime = await ProtocolRuntimeJournal.open({ ...options, configuration, initial, validateState: assertSafety,
      binding: { binary: binary.binaryHash, protocol: binary.id, configuration: configurationId, node, trustAnchor: options.trustAnchor } })
    const replica = new NativeBftReplica({ ...options, configuration }, runtime, binary.path)
    try { await replica.#recover(); return replica } catch (error) { replica.close(); throw error }
  }
  #serial<T>(action: () => Promise<T>): Promise<T> {
    const result = this.#queue.then(async () => {
      if (this.#closed) throw new Error('NATIVE_BFT_CLOSED')
      try { await this.#runtime.refresh() } catch (error) { this.#process.close(); throw error }
      return action()
    })
    this.#queue = result.catch(() => undefined)
    return result
  }
  #authenticated(wire: SignedProtocolMessage, checkpoint = false): boolean {
    return verifyProtocolMessage(wire, { configuration: this.#configurationId, epoch: this.#configuration.epoch,
      recipient: checkpoint && this.#configuration.members.includes(wire.message.recipient) ? wire.message.recipient : this.#signer, members: this.#configuration.members })
  }
  #authenticateNative(input: unknown): { readonly sender: number } | { readonly kind: 'invalid'; readonly reason: string } {
    const request = input as { readonly scope?: 'receive' | 'checkpoint'; readonly kind?: string; readonly body?: MessageBody; readonly sender?: number; readonly authentication?: SignedProtocolMessage }
    try {
      const wire = request.authentication, body = request.body
      if (!['receive', 'checkpoint'].includes(request.scope ?? '') || wire === undefined || body === undefined || !this.#authenticated(wire, request.scope === 'checkpoint') || body.kind !== request.kind || body.sender !== request.sender ||
          this.#configuration.members[body.sender - 1] !== wire.message.sender ||
          !equalBytes(canonicalInterpretationBytes(body), hexToBytes(wire.message.body))) return { kind: 'invalid', reason: 'native-message-authentication' }
      return { sender: body.sender }
    } catch { return { kind: 'invalid', reason: 'native-message-authentication' } }
  }
  #checkpoint(input: unknown): ProtocolCheckpoint {
    const request = input as { readonly height?: number; readonly round?: number; readonly value?: ProtocolInterpretationValue; readonly anchor?: unknown }
    const checkpoint = decodeNativeCheckpoint(request.anchor)
    if (checkpoint.certificate.statement.profile !== 'tendermint-bft' || checkpoint.certificate.statement.position !== request.height ||
        checkpoint.certificate.statement.round !== request.round || checkpoint.value.id !== request.value?.id) throw new Error('NATIVE_BFT_CHECKPOINT_BINDING')
    return checkpoint
  }
  async #validateCheckpoint(input: unknown): Promise<NativeCheckpointValidation> {
    let checkpoint: ProtocolCheckpoint
    try { checkpoint = this.#checkpoint(input) } catch { return { kind: 'invalid', reason: 'native-checkpoint-binding' } }
    const result = await this.#interpretations.verifyCheckpoint(checkpoint)
    if (result.kind !== 'verified') return result
    // Only a freshly reverified portable certificate may satisfy a jump over absent local heights.
    this.#validated.set(valueKey(checkpoint.certificate.statement.position, checkpoint.value.id), { value: checkpoint.value, revision: result.accepted.revision })
    return { kind: 'valid' }
  }
  async #retire(accepted: VerifiedRevision): Promise<void> {
    await this.#runtime.retireThrough(accepted, (state, closedThrough) => ({
      ...state,
      precommits: Object.fromEntries(Object.entries(state.precommits).filter(([, receipt]) => receipt.statement.position >= closedThrough)),
      executions: Object.fromEntries(Object.entries(state.executions).filter(([height]) => Number(height) >= closedThrough)),
    }))
  }
  async #acceptCheckpoint(input: unknown): Promise<NativeCheckpointValidation> {
    let checkpoint: ProtocolCheckpoint
    try { checkpoint = this.#checkpoint(input) } catch { return { kind: 'invalid', reason: 'native-checkpoint-binding' } }
    const result = await this.#interpretations.acceptCheckpoint(checkpoint, accepted => this.#retire(accepted))
    const status = checkpointAcceptance(result)
    if (status.kind !== 'valid') return status
    const accepted = await this.frontier.readPosition(checkpoint.certificate.statement)
    if (accepted === null) return { kind: 'missing', requirements: ['acceptance/' + checkpoint.value.revision] }
    const current = this.#runtime.state, height = checkpoint.certificate.statement.position
    if (height >= Math.max(0, ...Object.keys(current.executions).map(Number))) await this.#runtime.commit({ ...current,
      executions: { ...Object.fromEntries(Object.entries(current.executions).filter(([position]) => Number(position) > height)),
        [height]: { value: checkpoint.value, revision: accepted.revision, round: checkpoint.certificate.statement.round } },
    })
    return { kind: 'valid' }
  }
  async #previous(height: number, value?: ProtocolInterpretationValue): Promise<{ readonly proposal: string; readonly revision: string } | null | ProtocolInterpretationFailure> {
    if (height === 1) return null
    const previous = this.#runtime.state.executions[String(height - 1)]
    if (previous !== undefined) return { proposal: previous.value.proposal, revision: previous.value.revision }
    if (value?.predecessor != null) {
      const accepted = await this.frontier.readPosition({ profile: 'tendermint-bft', configuration: this.#configurationId, epoch: this.#configuration.epoch, position: height - 1 })
      if (accepted === null) return { kind: 'missing', requirements: ['revision/' + value.predecessor] }
      const statement = accepted.statement, context = statement?.context
      if (!accepted.agreement || accepted.id !== value.predecessor || statement?.position !== height - 1 || statement.configuration !== this.#configurationId ||
          statement.epoch !== this.#configuration.epoch || context === null || typeof context !== 'object' || Array.isArray(context)) return { kind: 'invalid', reason: 'native-predecessor-context' }
      const object = context as Readonly<Record<string, JsonValue>>
      if (object.kind !== 'protocol-interpretation' || typeof object.proposal !== 'string') return { kind: 'invalid', reason: 'native-predecessor-context' }
      return { proposal: object.proposal, revision: accepted.id }
    }
    return { kind: 'missing', requirements: ['protocol/height/' + String(height - 1)] }
  }
  async #validateNative(input: unknown): Promise<{ readonly kind: 'valid' } | ProtocolInterpretationFailure> {
    const request = input as { readonly height?: number; readonly value?: ProtocolInterpretationValue }
    if (!natural(request.height) || request.height < 1 || request.value === undefined) return { kind: 'invalid', reason: 'native-value-context' }
    try { assertProtocolInterpretationValue(request.value) } catch { return { kind: 'invalid', reason: 'native-value-identity' } }
    const key = valueKey(request.height, request.value.id)
    if (this.#validated.has(key)) return { kind: 'valid' }
    const previous = await this.#previous(request.height, request.value)
    if (previous !== null && 'kind' in previous) return previous
    const prepared = await this.#interpretations.validate(request.value, previous)
    if (prepared.kind !== 'prepared') return prepared
    try { this.#validated.set(key, { value: structuredClone(request.value), revision: prepared.candidate.revision }); return { kind: 'valid' } }
    finally { prepared.candidate.dispose() }
  }
  async #persistNative(input: unknown): Promise<{ readonly revision: number; readonly ok: true }> {
    const request = input as { readonly format?: string; readonly expectedRevision?: number; readonly next?: NativeDurable }
    if (request?.format !== 'chronolog-bft-persistence/v1' || !natural(request.expectedRevision) || request.next === undefined) throw new Error('NATIVE_BFT_PERSISTENCE_FORMAT')
    assertDurable(request.next)
    await this.#runtime.refresh()
    const current = this.#runtime.state
    if (current.native.revision !== request.expectedRevision || request.next.revision !== request.expectedRevision + 1) throw new Error('NATIVE_BFT_PERSISTENCE_REVISION')
    const transport: ProtocolTransportIntent[] = [], statements: SafetyStatementIntent[] = [], precommits = { ...current.precommits }
    for (const effect of request.next.effects) {
      if (effect.kind !== 'proposal' && effect.kind !== 'vote') continue
      const body = effect.body
      if (body.sender !== this.#node || body.kind !== effect.kind) throw new Error('NATIVE_BFT_OUTBOUND_CONTEXT')
      for (const [index, recipient] of this.#configuration.members.entries()) transport.push({
        sequence: (effect.sequence - 1) * this.#configuration.members.length + index + 1,
        recipient, body: bytesToHex(canonicalInterpretationBytes(body)),
      })
      if (body.kind !== 'vote' || body.voteType !== 'precommit' || body.id === null) continue
      const key = String(body.height) + ':' + String(body.round)
      if (precommits[key] !== undefined) continue
      const validated = this.#validated.get(valueKey(body.height, body.id))
      if (validated === undefined) throw new Error('NATIVE_BFT_EXECUTION_BEFORE_PRECOMMIT_REQUIRED')
      const statement = this.#interpretations.statement(validated.value, validated.revision, body.height, body.round)
      precommits[key] = { ...validated, statement }
      statements.push({ statement, phase: 'precommit' })
    }
    await this.#runtime.commit({ ...current, native: request.next, precommits }, transport, statements)
    return { revision: request.next.revision, ok: true }
  }
  async #sign(): Promise<void> {
    for (const receipt of Object.values(this.#runtime.state.precommits)) {
      if (receipt.statement.position > this.#runtime.closedThrough) await this.#runtime.signDecision(receipt.statement)
    }
    await this.#runtime.signPendingMessages()
  }
  async #recover(): Promise<boolean> {
    if (this.#state !== null) return true
    const result = await this.#process.request<NativeResult>('recover', { node: this.#node, members: this.#configuration.members.map((_, index) => index + 1),
      faults: this.#configuration.faults, durable: this.#runtime.state.native })
    if (result.kind === 'missing' || result.kind === 'unsupported') { this.#blocked = result; return false }
    if (result.kind === 'invalid' || result.kind === 'deferred') throw new Error('NATIVE_BFT_RECOVERY_INVALID:' + result.reason)
    this.#state = result.state
    this.#checkpointPending = false
    this.#blocked = null
    await this.#sign()
    await this.#executeDecision()
    return true
  }
  async #observe(result: NativeResult): Promise<NativeResult> {
    if (result.kind === 'missing' || result.kind === 'unsupported') { this.#blocked = result; return result }
    if (result.kind === 'invalid' || result.kind === 'deferred') return result
    this.#state = result.state
    // Missing inputs were returned as deferred: their senders still own retransmission.
    // Retire only unconsumed transport hints outside the documented window, never native locks.
    const current = this.#runtime.state, inbound = current.inbound.filter(wire => {
      const body = decodeBody(wire)
      return body.height >= result.state.height && (body.height !== result.state.height || body.round >= Math.max(0, (result.state.round ?? 0) - 16))
    })
    if (inbound.length !== current.inbound.length) await this.#runtime.commit({ ...current, inbound })
    for (const key of this.#validated.keys()) if (Number(key.split(':', 1)[0]) < result.state.height - 1) this.#validated.delete(key)
    await this.#sign()
    await this.#executeDecision()
    return result
  }
  async #executeDecision(): Promise<void> {
    const state = this.#state
    if (state?.decision === null || state === null) return
    const current = this.#runtime.state, key = String(state.height)
    if (current.executions[key] !== undefined) return
    const previous = await this.#previous(state.height, state.decision.value)
    if (previous !== null && 'kind' in previous) {
      if (previous.kind === 'invalid') throw new Error('NATIVE_BFT_DECIDED_PREDECESSOR')
      this.#blocked = previous; return
    }
    const prepared = await this.#interpretations.validate(state.decision.value, previous)
    if (prepared.kind === 'missing' || prepared.kind === 'unsupported') { this.#blocked = prepared; return }
    if (prepared.kind === 'invalid') throw new Error('NATIVE_BFT_INVALID_DECISION:' + prepared.reason)
    try { await this.#runtime.commit({ ...current, executions: { ...current.executions, [key]: {
      value: state.decision.value, revision: prepared.candidate.revision, round: state.decision.round,
    } } }) } finally { prepared.candidate.dispose() }
  }
  #received(id: string): boolean {
    return this.#runtime.state.native.events.some(event => event.kind === 'receive' && protocolMessageId(event.authentication.message) === id)
  }
  async #receiveOne(wire: SignedProtocolMessage): Promise<NativeResult> {
    const id = protocolMessageId(wire.message)
    if (this.#received(id)) {
      const current = this.#runtime.state
      if (current.inbound.some(value => protocolMessageId(value.message) === id)) await this.#runtime.commit({ ...current, inbound: current.inbound.filter(value => protocolMessageId(value.message) !== id) })
      return { kind: 'ready', state: this.#state! }
    }
    const body = decodeBody(wire), sender = this.#configuration.members.indexOf(wire.message.sender) + 1
    const result = await this.#observe(await this.#process.request<NativeResult>('receive', { authenticatedSender: sender, body, authentication: wire }))
    if (result.kind !== 'missing' && result.kind !== 'unsupported' && result.kind !== 'deferred') {
      const current = this.#runtime.state
      await this.#runtime.commit({ ...current, inbound: current.inbound.filter(value => protocolMessageId(value.message) !== id) })
    }
    return result
  }
  async #poll(): Promise<void> {
    this.#blocked = null
    if (!await this.#recover()) return
    if (this.#checkpointPending) {
      const resumed = await this.#observe(await this.#process.request<NativeResult>('resumeCheckpoint'))
      if (resumed.kind !== 'ready' && resumed.kind !== 'applied') return
      this.#checkpointPending = false
    }
    for (const wire of [...this.#runtime.state.inbound]) {
      if (!this.#authenticated(wire)) throw new Error('NATIVE_BFT_RETAINED_AUTHENTICATION')
      await this.#receiveOne(wire)
    }
    await this.#executeDecision()
  }
  #status(): NativeBftStatus {
    const state = this.#state
    return { initialized: state !== null, height: state?.height ?? null, round: state?.round ?? null,
      proposer: state?.proposer == null ? null : this.#configuration.members[state.proposer - 1]!,
      decision: structuredClone(state?.decision?.value ?? null), locked: structuredClone(state?.locked ?? null), timers: structuredClone(state?.timers ?? []),
      executedHeight: Math.max(0, ...Object.keys(this.#runtime.state.executions).map(Number)), pending: structuredClone(this.#blocked), lease: this.#runtime.lease }
  }
  poll(): Promise<NativeBftStatus> { return this.#serial(async () => { await this.#poll(); return this.#status() }) }
  start(): Promise<NativeBftStatus> {
    return this.#serial(async () => { await this.#poll(); if (this.#state !== null && !this.#checkpointPending) await this.#observe(await this.#process.request<NativeResult>('start')); return this.#status() })
  }
  receive(input: SignedProtocolMessage): Promise<NativeBftStatus | { readonly kind: 'invalid'; readonly reason: string } | NativeBftDeferred> {
    const wire = structuredClone(input)
    return this.#serial(async () => {
      if (!this.#authenticated(wire)) throw new Error('NATIVE_BFT_MESSAGE_AUTHENTICATION')
      let body: MessageBody
      try {
        body = decodeBody(wire)
        if (this.#configuration.members[body.sender - 1] !== wire.message.sender) return { kind: 'invalid', reason: 'message-sender' }
      } catch { return { kind: 'invalid', reason: 'message-encoding' } }
      if (!await this.#recover() || this.#checkpointPending) return { kind: 'deferred', reason: 'recovery-pending' }
      if (body.height === this.#state!.height && body.round > (this.#state!.round ?? 0) + 16) {
        return { kind: 'deferred', reason: 'future-round-window', height: this.#state!.height, currentRound: this.#state!.round ?? 0, maximumRound: (this.#state!.round ?? 0) + 16 }
      }
      const id = protocolMessageId(wire.message), current = this.#runtime.state, slot = semanticSlot(body)
      const retained = current.inbound.find(value => semanticSlot(decodeBody(value)) === slot)
      if (retained !== undefined) {
        if (retained.message.body !== wire.message.body) return { kind: 'invalid', reason: 'message-equivocation' }
        const result = await this.#receiveOne(retained)
        return result.kind === 'missing' || result.kind === 'unsupported' ? { kind: 'deferred', reason: 'input-pending', pending: result }
          : result.kind === 'invalid' || result.kind === 'deferred' ? result : this.#status()
      }
      if (!this.#received(id)) {
        if (current.inbound.length >= 256) return { kind: 'deferred', reason: 'inbound-backpressure' }
        await this.#runtime.commit({ ...current, inbound: [...current.inbound, wire] })
      }
      const result = await this.#receiveOne(wire)
      return result.kind === 'missing' || result.kind === 'unsupported' ? { kind: 'deferred', reason: 'input-pending', pending: result }
        : result.kind === 'invalid' || result.kind === 'deferred' ? result : this.#status()
    })
  }
  propose(input: InterpretationProposal): Promise<{ readonly proposal: string; readonly revision: string }> {
    const snapshot = structuredClone(input)
    return this.#serial(async () => {
      await this.#poll()
      if (this.#checkpointPending) throw new Error('NATIVE_BFT_CHECKPOINT_PENDING')
      if (this.#state?.round == null || this.#state.proposer !== this.#node) throw new Error('NATIVE_BFT_PROPOSER_REQUIRED')
      const previous = await this.#previous(this.#state.height)
      if (previous !== null && 'kind' in previous) throw new Error('NATIVE_BFT_PREDECESSOR_PENDING')
      const published = await this.#interpretations.publish(snapshot, previous)
      if (published.kind !== 'published') throw new Error('NATIVE_BFT_PROPOSAL_' + published.kind.toUpperCase() + ':' + JSON.stringify(published))
      const result = await this.#observe(await this.#process.request<NativeResult>('propose', { round: this.#state.round, value: published.value }))
      if (result.kind !== 'applied') throw new Error('NATIVE_BFT_PROPOSAL_' + result.kind.toUpperCase())
      return { proposal: published.value.proposal, revision: published.value.revision }
    })
  }
  timeout(timer: NativeBftTimer): Promise<NativeBftStatus | ProtocolInterpretationFailure | NativeBftDeferred> {
    const snapshot = structuredClone(timer)
    return this.#serial(async () => {
      await this.#poll()
      if (this.#state === null || this.#checkpointPending) return this.#status()
      const result = await this.#observe(await this.#process.request<NativeResult>('timeout', snapshot))
      return result.kind === 'applied' || result.kind === 'ready' ? this.#status() : result
    })
  }
  advance(): Promise<NativeBftStatus> {
    return this.#serial(async () => {
      await this.#poll()
      if (this.#checkpointPending) throw new Error('NATIVE_BFT_CHECKPOINT_PENDING')
      if (this.#state?.decision == null || this.#runtime.state.executions[String(this.#state.height)] === undefined) throw new Error('NATIVE_BFT_EXECUTED_DECISION_REQUIRED')
      const accepted = await this.frontier.read()
      if (accepted?.agreement !== true || accepted.id !== this.#state.decision.value.revision || accepted.statement?.position !== this.#state.height ||
          accepted.statement.configuration !== this.#configurationId) throw new Error('NATIVE_BFT_ACCEPTED_DECISION_REQUIRED')
      const result = await this.#observe(await this.#process.request<NativeResult>('advance', { id: this.#state.decision.value.id }))
      if (result.kind !== 'applied') throw new Error('NATIVE_BFT_ADVANCE_' + result.kind.toUpperCase())
      return this.#status()
    })
  }
  outbound(): Promise<readonly SignedProtocolMessage[]> { return this.#serial(async () => { await this.#poll(); return this.#state !== null && !this.#checkpointPending ? this.#runtime.outbound() : [] }) }
  acknowledge(sequence: number): Promise<void> { return this.#serial(() => this.#runtime.acknowledge(sequence)) }
  attestations(): Promise<readonly NativeBftAttestation[]> {
    return this.#serial(async () => {
      if (!await this.#recover()) return []
      const attestations: NativeBftAttestation[] = []
      for (const receipt of Object.values(this.#runtime.state.precommits)) {
        const signature = await this.#runtime.signedDecision(receipt.statement)
        if (signature !== null) attestations.push({ position: receipt.statement.position, proposal: receipt.value.proposal, revision: receipt.revision, statement: receipt.statement, signature })
      }
      return attestations.sort((a, b) => a.position - b.position || a.statement.round - b.statement.round)
    })
  }
  acceptCertificate(input: DecisionCertificate, expectedFrontier: string | null): Promise<RevisionAdoptionResult | ProtocolInterpretationFailure> {
    const certificate = structuredClone(input)
    return this.#serial(async () => {
      await this.#poll()
      const position = certificate.statement.position, executed = this.#runtime.state.executions[String(position)]
      if (executed === undefined) return this.#blocked ?? { kind: 'missing', requirements: ['protocol/height/' + String(position)] }
      if (executed.value.revision !== certificate.statement.revision) return { kind: 'invalid', reason: 'native-decided-revision' }
      return this.#interpretations.acceptCertificate(certificate, expectedFrontier, accepted => this.#retire(accepted))
    })
  }
  /** Original quorum proof plus the portable execution certificate; no sender-owned trust verdict. */
  checkpoint(): Promise<{ readonly kind: 'checkpoint'; readonly checkpoint: NativeBftCheckpoint } | ProtocolInterpretationFailure> {
    return this.#serial(async () => {
      await this.#poll()
      if (this.#state === null || this.#checkpointPending) return this.#blocked ?? { kind: 'unsupported', reason: 'recovery-pending' }
      const result = await this.#process.request<{ readonly kind: 'checkpoint'; readonly anchor: NativeAnchor } | ProtocolInterpretationFailure>('checkpoint')
      if (result.kind !== 'checkpoint') return result
      const exported = await this.#interpretations.exportCheckpoint(result.anchor.height)
      if (exported.kind !== 'checkpoint') return exported
      if (exported.checkpoint.value.id !== result.anchor.proposal.body.value.id || exported.checkpoint.certificate.statement.round !== result.anchor.round) return { kind: 'invalid', reason: 'checkpoint-anchor-binding' }
      return { kind: 'checkpoint', checkpoint: { format: 'chronolog-native-bft-checkpoint/v1', anchor: result.anchor, checkpoint: exported.checkpoint } }
    })
  }
  installCheckpoint(input: NativeBftCheckpoint): Promise<NativeBftStatus | ProtocolInterpretationFailure | NativeBftDeferred> {
    const snapshot = structuredClone(input)
    return this.#serial(async () => {
      if (snapshot?.format !== 'chronolog-native-bft-checkpoint/v1' || Object.keys(snapshot).length !== 3) return { kind: 'invalid', reason: 'checkpoint-format' }
      const encoded = encodeNativeCheckpoint(snapshot.checkpoint)
      if (encoded.kind !== 'encoded') return encoded
      await this.#poll()
      if (this.#state === null || this.#checkpointPending) return this.#blocked ?? { kind: 'unsupported', reason: 'recovery-pending' }
      const before = this.#runtime.state.native.revision
      const result = await this.#process.request<NativeResult>('install', { anchor: snapshot.anchor, checkpoint: encoded.bytes })
      const persisted = this.#runtime.state.native.revision > before
      if (persisted && result.kind === 'invalid') { this.close(); throw new Error('NATIVE_BFT_PERSISTED_CHECKPOINT_INVALID:' + result.reason) }
      this.#checkpointPending = persisted && (result.kind === 'missing' || result.kind === 'unsupported')
      await this.#observe(result)
      return result.kind === 'ready' || result.kind === 'applied' ? this.#status() : result
    })
  }
  query(topic: string, input: JsonValue = null): Promise<{ readonly acceptance: string; readonly revision: string; readonly value: JsonValue }> {
    const snapshot = structuredClone(input)
    return this.#serial(() => this.#interpretations.query(topic, snapshot))
  }
  close(): void { if (!this.#closed) { this.#closed = true; this.#process.close(); this.#runtime.close() } }
}
