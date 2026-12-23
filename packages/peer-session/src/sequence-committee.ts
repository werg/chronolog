/**
 * The producer of `bft-qc` batches (docs/CONSENSUS_ENGINES.md): one member of a committee running
 * Malachite over the batches of one `settled-sequence` domain. It ends every height with a
 * `SequenceCertificate`, which carries all its authority: every replica, this one included, settles
 * the batch only through the verifier its binding names.
 *
 * It knows nothing of a session. The host tells it where the chain stands, what could settle next
 * and whether a peer's batch is acceptable, and carries its frames, which may be lost, repeated,
 * reordered or forged.
 *
 * ## One engine per height
 * Each height runs in a fresh engine with its own journal, dropped once the chain is past it, so a
 * member that was away catches up from certificates alone. `height` in the journal only rises and is
 * written before a height is joined: a host whose chain went back (an older copy of its data) gets
 * no vote for a height this member has left. Within a height the engine commits every step before
 * its votes are signed, so a restart signs only what it signed before.
 *
 * ## Loss
 * A member that is still deciding asks its peers, now and then, for the messages it lacks (`want`)
 * and names those it holds. Peers pass on original signed messages, whoever wrote them, so it is
 * enough that some honest member got each one.
 *
 * ## The application's state
 * Under a policy with `stateBefore` a batch names the application's state before it. A member takes the
 * value for its own batches from its host (`SequenceCommitteeHost.appState`) and votes for a peer's
 * batch only when that names the same one: another value is an invalid batch, shown in the status. A
 * member that does not know its own state yet waits, as for a missing fact, and proposes nothing.
 */
import { assertKnownOptions, base64ToBytes, bytesToBase64, hexToBytes, optionKeys, utf8 } from '@chronolog/canonical'
import { signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import type { BytesStore } from '@chronolog/records'
import { Agreement, AGREEMENT_KINDS, agreementPlace, ROUND_WINDOW, sameWord, systemClock, type AgreementKind, type AgreementMessage, type AgreementTiming, type AnswerVerdict, type CommitteeClock } from './agreement.js'
import { ByteReader, ByteWriter } from './finality-call.js'
import {
  maxLeadOf, bftVoteMessage, certificateProblem, encodeQuorumProof, sequenceBatchDigest, sequenceCommitteeId, sequenceId, sequenceMembers,
  type SequenceBatch, type SequenceCertificate, type SequenceChain, type SequenceMember, type SequencePolicy,
} from './settled-sequence.js'

/** What a member makes of a batch. `wait`: a fact or an authority cut is missing; it is asked again on `poke`. */
export type BatchVerdict = AnswerVerdict

/** Two signed messages of one member for one place: proof that it broke the protocol. */
export interface MemberEquivocation {
  readonly member: string
  readonly height: number
  readonly round: number
  readonly step: AgreementKind | 'commit'
  /** The two frames, as sent: each verifies on its own. */
  readonly frames: readonly [Uint8Array, Uint8Array]
}

/** What the driver needs of its surroundings. It calls none of these before `open` has resolved. */
export interface SequenceCommitteeHost {
  /** Where the chain this device settled stands. */
  chain(): SequenceChain
  /**
   * The whole batch to propose over `chain`: null while there is nothing to settle, `app-state` while the application's
   * state it has to name is not known here (`appState`). Members with nothing to settle stay quiet.
   * `agreed`: whether enough members hold a new state key, where the driver knows (`stateKeys`).
   */
  propose(chain: SequenceChain, agreed?: (key: number) => boolean): SequenceBatch | 'app-state' | null | Promise<SequenceBatch | 'app-state' | null>
  /**
   * The application's state over everything final at `chain`, or null while this device does not know
   * it. One value for one chain head, for good; before a private domain's first batch, for the `key` that batch names.
   * Asked only under a policy with `stateBefore`.
   */
  appState?(chain: SequenceChain, format: string, key?: number): string | null
  /** Judge a peer's batch over `chain`. Its height, `prev`, times, form and the application's state are checked already. */
  validate(batch: SequenceBatch, chain: SequenceChain): BatchVerdict | Promise<BatchVerdict>
  /** The new state keys this member holds, for a driver whose members tell each other. */
  stateKeys?(): readonly number[]
  /** This member puts `batch` to the vote (what `propose` gave). */
  proposed?(batch: SequenceBatch): void
  /** A height is decided: keep the certificate, publish it, settle it and `poke`. May be called again after a restart. */
  decided(certificate: SequenceCertificate): void | Promise<void>
  /** Send a frame to one peer (the `from` of a frame it sent) or to every other member. */
  send(frame: Uint8Array, to?: unknown): void
  equivocation?(proof: MemberEquivocation): void
}

export type { CommitteeClock }
export { systemClock }

export interface CommitteeTiming extends AgreementTiming {
  /** How often a member still deciding asks for what it lacks. */
  readonly wantMs: number
  /** One tick of Raft (`CrashCommittee`): a leader is heard every 2, and missed after 10 to 19. */
  readonly tickMs: number
}
export const DEFAULT_COMMITTEE_TIMING: CommitteeTiming = Object.freeze({ proposeMs: 3_000, voteMs: 1_000, roundMs: 500, wantMs: 1_000, tickMs: 250 })

export interface SequenceCommitteeOptions {
  readonly logId: string
  readonly domain: string
  /** A policy of the driver's kind, and the authority position its binding is in force from. */
  readonly policy: SequencePolicy
  readonly epoch: number
  /** This member's signing seed. Its public key must be in the policy. */
  readonly signer: { readonly key: string; readonly signingSeed: Uint8Array }
  readonly engine: ProtocolEngineFactory
  readonly store: BytesStore
  /** Names this writer in the journal; opening it shuts out whoever had it before. */
  readonly owner: string
  /**
   * Start a new journal. Only for a key that has never voted on this domain: a member whose journal
   * is lost must not vote again under the same key (`open` fails with `CONSENSUS_SAFETY_STATE_MISSING`).
   */
  readonly create?: true
  readonly host: SequenceCommitteeHost
  readonly clock?: CommitteeClock
  readonly timing?: Partial<CommitteeTiming>
}
const OPTIONS = optionKeys<SequenceCommitteeOptions>()(['logId', 'domain', 'policy', 'epoch', 'signer', 'engine', 'store', 'owner', 'create', 'host', 'clock', 'timing'])
const TIMING = optionKeys<CommitteeTiming>()(['proposeMs', 'voteMs', 'roundMs', 'wantMs', 'tickMs'])

/** A batch this member gave no vote, because it names another application state than this device's. */
export interface AppStateMismatch {
  readonly height: number
  readonly own: string
  readonly proposed: string
}

export interface SequenceCommitteeStatus {
  readonly height: number
  /** `idle`: nothing to settle. `behind`: this member left the height already and waits for its certificate. */
  readonly phase: 'idle' | 'deciding' | 'decided' | 'behind' | 'exhausted' | 'failed' | 'closed'
  readonly round: number | null
  readonly error: string | null
  /**
   * Null under a policy without `stateBefore`. `known`: this device knows its state at the chain's head;
   * until it does it neither proposes nor votes. `mismatch`: the last one seen since the driver opened.
   */
  readonly appState: { readonly known: boolean; readonly mismatch: AppStateMismatch | null } | null
}

/** A signed message of the protocol; its answer is the batch's digest. */
interface Signed extends AgreementMessage {
  readonly height: number
  readonly batch: SequenceBatch | null
  readonly signature: Uint8Array
}

const FRAME = { proposal: 1, prevote: 2, precommit: 3, want: 4 } as const
const SIGNATURE_BYTES = 3309
const MAX_ROUND = 1_000_000
/** Frames waiting to be read; more are dropped, and asked for again. */
const MAX_QUEUED_FRAMES = 4_096
/** Messages one answer to a `want` carries. */
const MAX_ANSWER = 1_024

/** What a proposer signs. Its votes sign `bftVoteMessage`. */
export function bftProposalMessage(committee: string, p: { readonly height: number; readonly round: number; readonly pol: number; readonly digest: string }): Uint8Array {
  return new ByteWriter().raw(utf8('chronolog/bft-proposal/v1')).id(committee).u64(p.height).u32(p.round).u32(p.pol + 1).id(p.digest).done()
}

function signedBytes(committee: string, m: Omit<Signed, 'signature'>): Uint8Array {
  return m.kind === 'proposal'
    ? bftProposalMessage(committee, { height: m.height, round: m.round, pol: m.backed ?? -1, digest: m.answer! })
    : bftVoteMessage(committee, { type: m.kind, height: m.height, round: m.round, digest: m.answer })
}

function encodeMessage(committee: string, m: Signed): Uint8Array {
  const w = new ByteWriter().u8(FRAME[m.kind]).id(committee).u64(m.height).u32(m.round).u32(m.member).raw(m.signature)
  if (m.kind !== 'proposal') return (m.answer === null ? w.u8(0) : w.u8(1).id(m.answer)).done()
  return writeBatch(w.u32((m.backed ?? -1) + 1), m.batch!).done()
}

interface Want { readonly height: number; readonly round: number; readonly held: ReadonlySet<string> }

function encodeWant(committee: string, height: number, round: number, held: readonly Signed[]): Uint8Array {
  const w = new ByteWriter().u8(FRAME.want).id(committee).u64(height).u32(round).u32(held.length)
  for (const m of held) w.u32(m.round).u8(AGREEMENT_KINDS.indexOf(m.kind)).u32(m.member)
  return w.done()
}

/** Little-endian u64 as two halves: heights stay below 2^53. */
export function readHeight(r: ByteReader): number {
  const lo = r.u32(), n = r.u32() * 2 ** 32 + lo
  if (!Number.isSafeInteger(n) || n < 1) throw new Error('COMMITTEE_FRAME_INVALID: height')
  return n
}
function readRound(r: ByteReader): number {
  const n = r.u32()
  if (n > MAX_ROUND) throw new Error('COMMITTEE_FRAME_INVALID: round')
  return n
}

/** A batch in a frame, whose head states the height. */
export function writeBatch(w: ByteWriter, b: SequenceBatch): ByteWriter {
  const s = b.stateBefore
  w.id(b.prev).u32(b.recovery).time(b.atMs).time(b.authorityMs).id(b.programs).u32(b.ids.length)
  for (const id of b.ids) w.id(id)
  return s === undefined ? w.u8(0) : w.u8(1).bytes(utf8(s.format)).id(s.root).u32(s.key).id(s.authority)
}
export function readBatch(r: ByteReader, height: number): SequenceBatch {
  const prev = r.id(), recovery = r.u32(), atMs = r.time(), authorityMs = r.time(), programs = r.id()
  const ids = Array.from({ length: r.count(32) }, () => r.id())
  const flag = r.u8()
  if (flag > 1) throw new Error('COMMITTEE_FRAME_INVALID: batch')
  return { height, prev, recovery, atMs, authorityMs, programs, ids, ...(flag === 1 ? { stateBefore: { format: new TextDecoder().decode(r.bytes()), root: r.id(), key: r.u32(), authority: r.id() } } : {}) }
}

/** Decode a frame of `committee` (its signature unchecked), or throw. */
function decodeFrame(bytes: Uint8Array, committee: string, members: number, logId: string, domain: string): Signed | Want {
  const r = new ByteReader(bytes)
  const type = r.u8()
  if (r.id() !== committee) throw new Error('COMMITTEE_FRAME_INVALID: committee')
  const height = readHeight(r), round = readRound(r)
  if (type === FRAME.want) {
    const held = new Set<string>()
    for (let n = r.count(9); n > 0; n--) {
      const at = readRound(r), kind = AGREEMENT_KINDS[r.u8()], member = r.u32()
      if (kind === undefined) throw new Error('COMMITTEE_FRAME_INVALID: kind')
      held.add(agreementPlace({ round: at, kind, member }))
    }
    r.done()
    return { height, round, held }
  }
  const kind = AGREEMENT_KINDS.find(k => FRAME[k] === type)
  const member = r.u32()
  if (kind === undefined || member >= members) throw new Error('COMMITTEE_FRAME_INVALID: sender')
  const signature = new Uint8Array(SIGNATURE_BYTES)
  for (let i = 0; i < SIGNATURE_BYTES; i++) signature[i] = r.u8()
  if (kind !== 'proposal') {
    const some = r.u8()
    if (some > 1) throw new Error('COMMITTEE_FRAME_INVALID: vote')
    const digest = some === 1 ? r.id() : null
    r.done()
    return { kind, height, round, member, answer: digest, backed: null, batch: null, signature }
  }
  const pol = readRound(r) - 1, batch = readBatch(r, height)
  r.done()
  if (pol >= round || certificateProblem({ v: 1, logId, domain, batch, proof: new Uint8Array() }) !== null) throw new Error('COMMITTEE_FRAME_INVALID: batch')
  return { kind, height, round, member, answer: sequenceBatchDigest(logId, domain, batch), backed: pol < 0 ? null : pol, batch, signature }
}

/** One height being decided. */
interface Deciding {
  readonly chain: SequenceChain
  readonly height: number
  readonly journalKey: string
  agreement: Agreement<Signed> | null
  /** Batches of proposals taken, by digest: the engine sees only the digest. */
  readonly batches: Map<string, SequenceBatch>
  certificate: SequenceCertificate | null
}

// --- What both drivers do alike (`CrashCommittee` runs Raft) ---

export function checkCommitteeOptions(options: SequenceCommitteeOptions, driver: { readonly kind: SequencePolicy['kind']; readonly profile: string; readonly name: string }): void {
  assertKnownOptions(options, OPTIONS, driver.name)
  assertKnownOptions(options.timing ?? {}, TIMING, 'committee timing')
  if (options.policy.kind !== driver.kind) throw new Error(`COMMITTEE_POLICY_UNSUPPORTED: a ${driver.kind} policy`)
  if (options.engine.manifest.profile !== driver.profile) throw new Error(`COMMITTEE_ENGINE_UNSUPPORTED: a ${driver.profile} engine`)
  if (!sequenceMembers(options.policy).some(m => m.key === options.signer.key)) throw new Error('COMMITTEE_MEMBER_REQUIRED: the signer is not in the policy')
}

/** One journal per domain and key: members of several domains run side by side. */
export async function openCommitteeJournal(options: SequenceCommitteeOptions): Promise<ProtocolStepJournal> {
  const identity = { store: options.store, logId: sequenceId(options.logId, options.domain), signer: options.signer.key }
  const fence = await ProtocolStepJournal.fenceOf(identity)
  return ProtocolStepJournal.open({ ...identity, owner: options.owner, expectedFence: fence ?? 0, ...(options.create === true && fence === null ? { create: true as const } : {}) })
}

/** Take part at `height` and never below it again; the answer is the new floor. The journals of heights left behind go. */
export async function enterHeight(journal: ProtocolStepJournal, committee: string, height: number, floor: number): Promise<number> {
  // After a write whose outcome is unknown, what the journal reads back may not be durable yet:
  // nothing is resumed, so nothing signed, until it is opened again
  await journal.assertCurrent()
  if (height <= floor && await journal.get(`${committee}/height`) !== null) return floor
  await journal.write([{ key: `${committee}/height`, value: height }])
  const old = (await journal.entries(`${committee}/`)).filter(e => e.key !== `${committee}/height` && !e.key.startsWith(`${committee}/${height}/`))
  for (let i = 0; i < old.length; i += 100) await journal.write(old.slice(i, i + 100).map(e => ({ key: e.key, value: null })))
  return height
}

/** The application's state here at `chain`; null while it is not known. */
export function ownAppState({ host, policy }: SequenceCommitteeOptions, chain: SequenceChain, batch?: SequenceBatch): string | null {
  return policy.stateBefore === undefined ? null : host.appState?.(chain, policy.stateBefore, batch?.stateBefore?.key) ?? null
}

/** What `batch` over `chain` names where this member knows another state; null while they agree or it knows none. */
export function otherAppState(options: SequenceCommitteeOptions, chain: SequenceChain, batch: SequenceBatch): AppStateMismatch | null {
  const own = batch.stateBefore === undefined ? null : ownAppState(options, chain, batch)
  return own === null || own === batch.stateBefore!.root ? null : { height: batch.height, own, proposed: batch.stateBefore!.root }
}

/**
 * How long until this member may begin the height after `chain` by itself; null with nothing to
 * settle. A batch's time is past the last one's, and no honest member dates one ahead of its clock.
 */
export async function beginsIn(options: SequenceCommitteeOptions, now: number, retryMs: number, chain: SequenceChain): Promise<number | null> {
  const due = chain.atMs + Math.max(1, options.policy.intervalMs) - now
  if (due > 0) return due
  const batch = await options.host.propose(chain)
  // The host may say sooner that it knows the state
  return batch === null ? null : batch === 'app-state' ? retryMs : 0
}

/** What `batchVerdict` found on the way. */
export interface VerdictNotes {
  mismatch(m: AppStateMismatch): void
  /** The batch waits for this member's clock alone, for `ms` more. */
  early?(ms: number): void
}

/** What a member makes of a batch over `chain`: its place, form, time and application state here, the rest by the host. */
export async function batchVerdict(options: SequenceCommitteeOptions, now: number, chain: SequenceChain, batch: SequenceBatch, seen: VerdictNotes): Promise<BatchVerdict> {
  if (batch.height !== chain.height + 1 || batch.prev !== chain.head || batch.atMs <= chain.atMs || batch.authorityMs < chain.authorityMs) return 'invalid'
  if (certificateProblem({ v: 1, logId: options.logId, domain: options.domain, batch, proof: new Uint8Array() }) !== null) return 'invalid'
  if (batch.stateBefore?.format !== options.policy.stateBefore) return 'invalid'
  // A proposer's clock may run ahead of this one, or it lies: the batch waits for the rest, and is not
  // given up, so a clock that is far behind delays its member's votes and loses none
  const early = batch.atMs - now - maxLeadOf(options.policy)
  if (early > 0) { seen.early?.(early); return 'wait' }
  if (batch.stateBefore !== undefined) {
    // Not known yet is no mismatch: `invalid` could give up a batch this member would certify in a moment
    if (ownAppState(options, chain, batch) === null) return 'wait'
    const other = otherAppState(options, chain, batch)
    if (other !== null) { seen.mismatch(other); return 'invalid' }
  }
  return await options.host.validate(batch, chain)
}

export function appStateStatus(options: SequenceCommitteeOptions, mismatch: AppStateMismatch | null): SequenceCommitteeStatus['appState'] {
  return options.policy.stateBefore !== undefined ? { known: ownAppState(options, options.host.chain()) !== null, mismatch } : null
}

/** One member of a `bft-qc` committee, for one domain under one binding. A new binding takes a new driver. */
export class SequenceCommittee {
  readonly #options: SequenceCommitteeOptions
  readonly #host: SequenceCommitteeHost
  readonly #clock: CommitteeClock
  readonly #timing: CommitteeTiming
  readonly #journal: ProtocolStepJournal
  readonly #committee: string
  readonly #members: readonly SequenceMember[]
  readonly #keys: readonly Uint8Array[]
  readonly #self: number
  /** The least height this member may still vote at. */
  #floor: number
  #deciding: Deciding | null = null
  /** Verified messages for the height after the chain's, before this member takes part in it. */
  readonly #early = new Map<string, Signed>()
  #earlyHeight = 0
  #behind = false
  readonly #accused = new Set<string>()
  readonly #answered = new Map<unknown, number>()
  #wantTimer: (() => void) | null = null
  #earlyTimer: (() => void) | null = null
  #startTimer: (() => void) | null = null
  #queue: Promise<void> = Promise.resolve()
  #frames = 0
  #poked = false
  #closed = false
  #error: string | null = null
  #mismatch: AppStateMismatch | null = null

  private constructor(options: SequenceCommitteeOptions, journal: ProtocolStepJournal, floor: number) {
    const members = sequenceMembers(options.policy)
    this.#options = options
    this.#host = options.host
    this.#clock = options.clock ?? systemClock
    this.#timing = { ...DEFAULT_COMMITTEE_TIMING, ...options.timing }
    this.#journal = journal
    this.#committee = sequenceCommitteeId(options.logId, options.domain, options.policy, options.epoch)
    this.#members = members
    this.#keys = members.map(m => hexToBytes(m.key))
    this.#self = members.findIndex(m => m.key === options.signer.key)
    this.#floor = floor
  }

  static async open(options: SequenceCommitteeOptions): Promise<SequenceCommittee> {
    checkCommitteeOptions(options, { kind: 'bft-qc', profile: 'tendermint-bft', name: 'SequenceCommittee.open' })
    const journal = await openCommitteeJournal(options)
    const committee = sequenceCommitteeId(options.logId, options.domain, options.policy, options.epoch)
    const driver = new SequenceCommittee(options, journal, await journal.get<number>(`${committee}/height`) ?? 1)
    driver.poke()
    return driver
  }

  status(): SequenceCommitteeStatus {
    const d = this.#deciding
    const phase = this.#closed ? (this.#error === null ? 'closed' : 'failed')
      : this.#behind ? 'behind'
      : d === null ? 'idle' : d.certificate !== null ? 'decided' : d.agreement?.full != null ? 'exhausted' : 'deciding'
    return { height: d?.height ?? this.#host.chain().height + 1, phase, round: d?.agreement?.round ?? null, error: this.#error ?? d?.agreement?.full ?? null, appState: appStateStatus(this.#options, this.#mismatch) }
  }

  /** Look again: the chain moved, facts or authority cuts arrived, or there is something to settle. */
  poke(): void {
    if (this.#poked) return
    this.#poked = true
    this.#enqueue(async () => { this.#poked = false; await this.#look() })
  }

  /** A frame from a peer. `from` is handed back to `send` with an answer. */
  receive(frame: Uint8Array, from?: unknown): void {
    if (this.#closed || this.#frames >= MAX_QUEUED_FRAMES) return
    this.#frames++
    this.#enqueue(async () => { this.#frames--; await this.#read(frame, from) })
  }

  /** Resolves when everything given so far is dealt with. */
  async settled(): Promise<void> {
    for (let last = null as Promise<void> | null; last !== this.#queue;) { last = this.#queue; await last }
  }

  close(): void {
    if (this.#closed) return
    this.#closed = true
    this.#leave()
    this.#startTimer?.()
    this.#startTimer = null
  }

  #enqueue(run: () => Promise<void>): void {
    this.#queue = this.#queue.then(async () => {
      if (this.#closed) return
      try { await run() } catch (err) { this.#failed(err) }
    })
  }

  /** A step whose outcome is unknown: the engine is dropped and the height resumes from its journal, or not at all if that is gone. */
  #failed(err: unknown): void {
    const message = err instanceof Error ? err.message : String(err)
    this.#error = message
    this.#leave()
    // Another writer has the journal, or it is damaged: voting again could contradict it
    if (/^CONSENSUS_(FENCED|JOURNAL|SAFETY|CORE_)/u.test(message)) { this.close(); return }
    this.#startTimer?.()
    this.#startTimer = this.#clock.after(this.#timing.wantMs, () => { this.#startTimer = null; this.poke() })
  }

  #leave(): void {
    const d = this.#deciding
    this.#deciding = null
    this.#wantTimer?.()
    this.#wantTimer = null
    this.#earlyTimer?.()
    this.#earlyTimer = null
    d?.agreement?.close()
  }

  // --- Joining a height ---

  async #look(): Promise<void> {
    const chain = this.#host.chain(), height = chain.height + 1
    if (this.#deciding !== null && this.#deciding.height !== height) this.#leave()
    if (this.#earlyHeight !== height) { this.#early.clear(); this.#earlyHeight = height }
    this.#behind = height < this.#floor
    if (this.#behind) return
    if (this.#deciding === null) {
      const joined = this.#floor === height && await this.#journal.get(`${this.#committee}/${height}/core`) !== null
      if (!joined && this.#early.size === 0) {
        const wait = await beginsIn(this.#options, this.#clock.now(), this.#timing.wantMs, chain)
        if (wait === null) return
        if (wait > 0) {
          this.#startTimer ??= this.#clock.after(wait, () => { this.#startTimer = null; this.poke() })
          return
        }
      }
      await this.#join(chain)
    }
    const d = this.#deciding
    if (d === null) return
    if (d.certificate !== null) { await this.#host.decided(d.certificate); return }
    d.agreement!.retry()
    await d.agreement!.run()
  }

  async #join(chain: SequenceChain): Promise<void> {
    const height = chain.height + 1
    this.#floor = await enterHeight(this.#journal, this.#committee, height, this.#floor)
    const journalKey = `${this.#committee}/${height}`
    const batches = new Map((await this.#journal.entries<SequenceBatch>(`${journalKey}/batch/`)).map(e => [e.key.slice(`${journalKey}/batch/`.length), e.value]))
    const d: Deciding = { chain, height, journalKey, batches, agreement: null, certificate: null }
    this.#deciding = d
    const agreement = d.agreement = await Agreement.open<Signed>({
      engine: this.#options.engine, journal: this.#journal, key: journalKey, weights: this.#members.map(m => m.weight), self: this.#self,
      // Proposers take turns from height to height too
      first: (height - 1) % this.#members.length, clock: this.#clock, timing: this.#timing,
      enter: step => { this.#enqueue(async () => { if (this.#deciding === d) await step() }) },
      hooks: {
        propose: () => this.#propose(d),
        judge: async digest => { const batch = d.batches.get(digest); return batch === undefined ? 'invalid' : await this.#verdict(d, batch) },
        keep: async m => { if (m.batch !== null) await this.#saveBatch(d, m.answer!, m.batch) },
        proof: m => ({ signature: bytesToBase64(m.signature) }),
        read: (m, proof) => this.#signed(d, m, base64ToBytes(proof['signature'] as string)),
        holds: m => this.#verify(m),
        say: m => this.#say(d, m),
        decided: (round, digest, precommits) => this.#decide(d, round, digest, precommits),
      },
    })
    await agreement.begin()
    for (const m of this.#early.values()) agreement.offer(m)
    this.#early.clear()
    this.#error = null
    this.#armWant(d)
    await agreement.run()
  }

  #signed(d: Deciding, m: AgreementMessage, signature: Uint8Array): Signed {
    return { ...m, height: d.height, batch: m.kind === 'proposal' ? d.batches.get(m.answer!) ?? null : null, signature }
  }

  #verify(m: Signed): boolean {
    return verifyMLDSA65Sync(this.#keys[m.member]!, signedBytes(this.#committee, m), m.signature)
  }

  // --- Messages in ---

  async #read(frame: Uint8Array, from: unknown): Promise<void> {
    let message: Signed | Want
    try { message = decodeFrame(frame, this.#committee, this.#members.length, this.#options.logId, this.#options.domain) } catch { return }
    if (this.#deciding === null || this.#deciding.height !== this.#host.chain().height + 1) await this.#look()
    const d = this.#deciding, height = this.#host.chain().height + 1
    if ('held' in message) { this.#answer(message, from); return }
    if (message.height !== height || this.#behind) return
    const place = agreementPlace(message)
    const known = d !== null ? d.agreement!.at(place) : this.#early.get(place)
    if (known !== undefined && sameWord(known, message)) return
    // Only a member's own words take up space, and only for rounds this one could still reach
    if (known === undefined && message.round > (d?.agreement!.round ?? 0) + 4 * ROUND_WINDOW) return
    const accused = known !== undefined && this.#accused.has(`${message.height}/${place}`), needed = known !== undefined && d?.agreement!.restsOn(message) === true
    if (accused && !needed) return
    if (!this.#verify(message)) return
    if (known !== undefined && !accused) {
      this.#accused.add(`${message.height}/${place}`)
      if (this.#accused.size > 1_024) this.#accused.delete(this.#accused.values().next().value!)
      this.#host.equivocation?.({
        member: this.#members[message.member]!.key, height: message.height, round: message.round, step: message.kind,
        frames: [encodeMessage(this.#committee, known), frame.slice()],
      })
    }
    // Another word counts for its own answer, where a proposal rests on it
    if (known !== undefined && !needed) return
    if (d === null) {
      this.#early.set(place, message)
      await this.#look()
      return
    }
    d.agreement!.offer(message)
    await d.agreement!.run()
  }

  /** A peer names what it holds: send it the rest. A member that has not begun asks back instead. */
  #answer(want: Want, from: unknown): void {
    const d = this.#deciding, now = this.#clock.now()
    if (want.height !== this.#host.chain().height + 1 || now - (this.#answered.get(from) ?? Number.NEGATIVE_INFINITY) < this.#timing.wantMs / 2) return
    if (this.#answered.size > 1_024) this.#answered.clear()
    this.#answered.set(from, now)
    if (d === null) {
      if (want.held.size > 0 && !this.#behind) this.#host.send(encodeWant(this.#committee, want.height, 0, []), from)
      return
    }
    // The newest rounds it can use first: they are what may still decide
    const lacking = d.agreement!.messages().filter(m => m.round <= want.round + ROUND_WINDOW && !want.held.has(agreementPlace(m))).sort((a, b) => b.round - a.round)
    for (const m of lacking.slice(0, MAX_ANSWER)) this.#host.send(encodeMessage(this.#committee, m), from)
  }

  #armWant(d: Deciding): void {
    this.#wantTimer?.()
    this.#wantTimer = this.#clock.after(this.#timing.wantMs, () => {
      this.#wantTimer = null
      this.#enqueue(async () => {
        if (this.#deciding !== d || d.certificate !== null) return
        this.#armWant(d)
        this.#host.send(encodeWant(this.#committee, d.height, d.agreement!.round ?? 0, d.agreement!.held()))
        // A held batch may have become decidable without a poke: its time came
        d.agreement!.retry()
        await d.agreement!.run()
      })
    })
  }

  // --- What the engine asks for ---

  /** Sign what the engine committed to, tell the others and hear it too. */
  #say(d: Deciding, m: AgreementMessage): Signed {
    const unsigned = this.#signed(d, m, new Uint8Array())
    const message: Signed = { ...unsigned, signature: signMLDSA65Sync(this.#options.signer.signingSeed, signedBytes(this.#committee, unsigned)) }
    this.#host.send(encodeMessage(this.#committee, message))
    return message
  }

  async #propose(d: Deciding): Promise<string | null> {
    const batch = await this.#options.host.propose(d.chain)
    // Nothing to propose, or not yet: the round times out
    if (batch === null || batch === 'app-state' || this.#deciding !== d) return null
    const digest = sequenceBatchDigest(this.#options.logId, this.#options.domain, batch)
    await this.#saveBatch(d, digest, batch)
    this.#host.proposed?.(batch)
    return digest
  }

  async #saveBatch(d: Deciding, digest: string, batch: SequenceBatch): Promise<void> {
    if (d.batches.has(digest)) return
    await this.#journal.write([{ key: `${d.journalKey}/batch/${digest}`, value: batch }])
    d.batches.set(digest, batch)
  }

  async #decide(d: Deciding, round: number, digest: string, precommits: readonly Signed[]): Promise<void> {
    const batch = d.batches.get(digest)
    if (batch === undefined) throw new Error('COMMITTEE_DECISION_UNPROVEN')
    d.certificate = { v: 1, logId: this.#options.logId, domain: this.#options.domain, batch, proof: encodeQuorumProof('bft-qc', precommits, round) }
    this.#wantTimer?.()
    this.#wantTimer = null
    await this.#host.decided(d.certificate)
  }

  async #verdict(d: Deciding, batch: SequenceBatch): Promise<BatchVerdict> {
    return await batchVerdict(this.#options, this.#clock.now(), d.chain, batch, { mismatch: m => { this.#mismatch = m }, early: ms => { this.#wake(d, ms) } })
  }

  /** Vote as soon as a batch's time comes: the round may not last until the next `want`. A later one waits for that. */
  #wake(d: Deciding, ms: number): void {
    if (ms >= this.#timing.wantMs || this.#earlyTimer !== null) return
    this.#earlyTimer = this.#clock.after(ms, () => {
      this.#earlyTimer = null
      this.#enqueue(async () => {
        if (this.#deciding !== d || d.certificate !== null) return
        d.agreement!.retry()
        await d.agreement!.run()
      })
    })
  }
}
