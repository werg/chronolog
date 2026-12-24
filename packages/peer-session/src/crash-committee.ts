/**
 * The producer of `crash-quorum` batches (docs/CONSENSUS_ENGINES.md): one member of a committee
 * running Raft over the batches of one `settled-sequence` domain, for servers that may stop but do
 * not lie. The host is the same as `BatchVoter`'s, and so is what it ends a height with: a
 * `SequenceCertificate`, here a majority of the members' signed commits.
 *
 * ## What the certificate rests on
 * A member signs one batch a height, written down before it is signed. Two certificates for one
 * height would share a member that signed twice, so there are none, whatever Raft did. Raft makes
 * the members sign the same one: each signs the first batch of the committed log it finds valid. A
 * batch whose facts a member lacks is signed once they come, so a certificate also says that a
 * majority holds them.
 *
 * ## One log per height
 * Every height runs a fresh Raft instance with its own journal, dropped once the chain is past it: a
 * member that was away catches up from certificates, never from Raft snapshots. Whoever led the last
 * height asks for the next at once, so elections wait for a timeout only when a leader is gone.
 *
 * A leader whose batch the others will not sign (their application's state is another) gives way after
 * a while: the next leader proposes its own, and a majority that agrees signs that one.
 *
 * ## New state keys
 * A member without a new group key signs no batch that names it, and the others signed it already: with
 * too few of either, the height would settle nothing. So every Raft message says which new keys its
 * sender holds, and a leader names one only once a majority does. A leader that lacks such a key can
 * never name it, so it doesn't ask for the next height, and stands back in the election.
 *
 * ## Loss
 * Raft repeats its own messages. Signed commits are asked for again (`want`). Raft messages are not
 * passed on by others: every member needs a link to every other.
 */
import { hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import type { ProtocolEffectKind } from '@chronolog/materializer/protocol-engine'
import { ProtocolStepController } from '@chronolog/materializer/protocol-step-controller'
import type { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { ByteReader, ByteWriter } from './finality-call.js'
import {
  appStateStatus, batchVerdict, beginsIn, checkCommitteeOptions, checkVotes, DEFAULT_COMMITTEE_TIMING, enterHeight, journalError, otherAppState, readBatch, readHeight, systemClock, writeBatch,
  type AppStateMismatch, type CommitteeClock, type CommitteeTiming, type SequenceCommitteeHost, type SequenceCommitteeOptions, type SequenceCommitteeStatus,
} from './sequence-committee.js'
import {
  certificateProblem, crashCommitMessage, encodeQuorumProof, sequenceBatchDigest, sequenceCommitteeId, sequenceMembers, sequenceQuorum,
  type SequenceBatch, type SequenceCertificate, type SequenceChain,
} from './settled-sequence.js'

const FRAME = { raft: 1, commit: 2, want: 3 } as const
const SIGNATURE_BYTES = 3309
const MAX_QUEUED_FRAMES = 4_096
/** More new state keys than this at once are not told: the newest are. */
const MAX_KEYS = 16
/** The core's election timeout, in ticks: one of `[10, 20)`, drawn for each member and term. */
const ELECTION_TICKS = 10
/** How long a leader whose batch gets no majority keeps the lead at first (twice as long each time after), and then leaves it to others. */
const LEAD_TICKS = 4 * ELECTION_TICKS, YIELD_TICKS = 2 * ELECTION_TICKS + 2

function writeKeys(w: ByteWriter, keys: readonly number[]): ByteWriter {
  w.u32(keys.length)
  for (const key of keys) w.u32(key)
  return w
}

/** What a member signs to send a Raft message: only its author, its reader and its height take it. */
export function raftFrameMessage(committee: string, m: { readonly height: number; readonly from: number; readonly to: number; readonly keys: readonly number[]; readonly bytes: Uint8Array }): Uint8Array {
  return writeKeys(new ByteWriter().raw(utf8('chronolog/raft-frame/v2')).id(committee).u64(m.height).u32(m.from).u32(m.to), m.keys).raw(sha256Sync(m.bytes)).done()
}

function readSignature(r: ByteReader): Uint8Array {
  const signature = r.bytes()
  if (signature.length !== SIGNATURE_BYTES) throw new Error('COMMITTEE_FRAME_INVALID: signature')
  return signature
}

const frameHead = (kind: keyof typeof FRAME, committee: string, height: number): ByteWriter => new ByteWriter().u8(FRAME[kind]).id(committee).u64(height)

/** The frame that tells the others of a member's signed commit. */
export function commitFrame(committee: string, height: number, c: { readonly member: number; readonly batch: SequenceBatch; readonly signature: Uint8Array }): Uint8Array {
  return writeBatch(frameHead('commit', committee, height).u32(c.member), c.batch).bytes(c.signature).done()
}

/** One member's signed commit. */
interface Commit { readonly member: number; readonly batch: SequenceBatch; readonly digest: string; readonly signature: Uint8Array }
type Frame =
  | { readonly kind: 'raft'; readonly height: number; readonly member: number; readonly to: number; readonly keys: readonly number[]; readonly bytes: Uint8Array; readonly signature: Uint8Array }
  | ({ readonly kind: 'commit'; readonly height: number } & Commit)
  | { readonly kind: 'want'; readonly height: number; readonly held: ReadonlySet<number> }

// --- The engine's records (protocols/src/step/raft.rs) ---

interface Outbound { readonly sequence: number; readonly to: number; readonly bytes: readonly number[] }
interface EngineCore extends Record<string, unknown> { readonly outbox: readonly Outbound[] }
interface EngineStep { readonly ready: boolean; readonly leader: boolean; readonly term: number }
interface EnginePersisted { readonly outbound: readonly Outbound[]; readonly execute: readonly { readonly value: readonly number[] }[]; readonly ready: boolean; readonly term: number }
const EMPTY_CORE = { revision: 0, hard_state: [], snapshot: [], entries: [], applied: 0, outbound_sequence: 0, outbox: [] }

/** One height being decided. */
interface Deciding {
  readonly chain: SequenceChain
  readonly height: number
  readonly journalKey: string
  core: EngineCore
  controller: ProtocolStepController
  ready: boolean
  leader: boolean
  term: number
  /** The committed log's batches, in order; null for a value that is none. */
  committed: readonly (SequenceBatch | null)[]
  /** The term and log this member last proposed in, as leader. */
  proposed: { readonly term: number; readonly committed: number } | null
  /** Whether the first committed batch that may stand waits for something here. */
  waits: boolean
  /** Ticks this member led since it began or last gave way, and how many it leads before it does. */
  led: number
  patience: number
  /** The one batch this member signs at this height. */
  signed: SequenceBatch | null
  /** The first signed commit of every member. */
  readonly commits: Map<number, Commit>
  /** Whether it asked to lead without waiting for a timeout. */
  asked: boolean
  tickTimer: (() => void) | null
  wantTimer: (() => void) | null
  certificate: SequenceCertificate | null
}

/** Raft doesn't ask the others what it said before: the key may have learned in another domain that its journal doesn't know all. */
function assertWhole(journal: ProtocolStepJournal): void {
  if (journal.lost) throw new Error('CONSENSUS_JOURNAL_LOST')
}

/** One member of a `crash-quorum` committee, for one domain under one binding. A new binding takes a new driver. */
export class CrashCommittee {
  readonly #options: SequenceCommitteeOptions
  readonly #host: SequenceCommitteeHost
  readonly #clock: CommitteeClock
  readonly #timing: CommitteeTiming
  readonly #journal: ProtocolStepJournal
  readonly #committee: string
  readonly #members: readonly { readonly key: string }[]
  readonly #keys: readonly Uint8Array[]
  readonly #quorum: number
  readonly #self: number
  /** The least height this member may still sign at. */
  #floor: number
  /** Whether this member led the last height, so asks for the next at once. */
  #leads: boolean
  #deciding: Deciding | null = null
  #behind = false
  readonly #accused = new Set<string>()
  readonly #answered = new Map<unknown, number>()
  /** Where each member was last heard, to send it what is only for it. */
  readonly #heard = new Map<number, { readonly from: unknown; readonly at: number }>()
  /** The new state keys each other member said it holds. */
  readonly #keysOf = new Map<number, readonly number[]>()
  #startTimer: (() => void) | null = null
  #queue: Promise<void> = Promise.resolve()
  #frames = 0
  #poked = false
  #closed = false
  #error: string | null = null
  #mismatch: AppStateMismatch | null = null

  private constructor(options: SequenceCommitteeOptions, journal: ProtocolStepJournal, committee: string, floor: number) {
    const members = sequenceMembers(options.policy)
    this.#options = options
    this.#host = options.host
    this.#clock = options.clock ?? systemClock
    this.#timing = { ...DEFAULT_COMMITTEE_TIMING, ...options.timing }
    this.#journal = journal
    this.#committee = committee
    this.#members = members
    this.#keys = members.map(m => hexToBytes(m.key))
    this.#quorum = sequenceQuorum(options.policy)
    this.#self = members.findIndex(m => m.key === options.signer.key)
    this.#floor = floor
    this.#leads = this.#self === 0 && options.host.chain().height === 0
  }

  static async open(options: SequenceCommitteeOptions): Promise<CrashCommittee> {
    checkCommitteeOptions(options, { kind: 'crash-quorum', profile: 'raft-cft', name: 'CrashCommittee.open' })
    // Raft counts members: with weights, those it needs and those a certificate needs would differ
    if (sequenceMembers(options.policy).some(m => m.weight !== 1)) throw new Error('COMMITTEE_POLICY_UNSUPPORTED: members of a crash-quorum committee weigh the same')
    const { journal } = options
    assertWhole(journal)
    const committee = sequenceCommitteeId(options.logId, options.domain, options.policy, options.step, options.epoch)
    const driver = new CrashCommittee(options, journal, committee, await journal.get<number>(`${committee}/height`) ?? 1)
    driver.poke()
    return driver
  }

  /** `round` is the Raft term. */
  status(): SequenceCommitteeStatus {
    const d = this.#deciding, error = this.#error ?? (this.#closed ? null : journalError(this.#journal))
    const phase = error !== null && (this.#closed || this.#error === null) ? 'failed' : this.#closed ? 'closed'
      : this.#behind ? 'behind' : d === null ? 'idle' : d.certificate !== null ? 'decided' : 'deciding'
    return { height: d?.height ?? this.#host.chain().height + 1, phase, round: d?.term ?? null, error, waiting: null, appState: appStateStatus(this.#options, this.#mismatch) }
  }

  /** Look again: the chain moved, facts or authority cuts arrived, or there is something to settle. */
  poke(): void {
    if (this.#poked) return
    this.#poked = true
    this.#enqueue(async () => { this.#poked = false; await this.#look() })
  }

  /** A frame from a peer. `from` is handed back to `send`. */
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
      try { assertWhole(this.#journal); await run() } catch (err) { this.#failed(err) }
    })
  }

  /** A step whose outcome is unknown: the engine is dropped and the height resumes from its journal, or not at all if that is gone. */
  #failed(err: unknown): void {
    const message = err instanceof Error ? err.message : String(err)
    this.#error = message
    this.#leave()
    if (/^CONSENSUS_(FENCED|JOURNAL|SAFETY|CORE_)/u.test(message)) { this.close(); return }
    this.#startTimer?.()
    this.#startTimer = this.#clock.after(this.#timing.wantMs, () => { this.#startTimer = null; this.poke() })
  }

  #leave(): void {
    const d = this.#deciding
    this.#deciding = null
    if (d === null) return
    this.#quieten(d)
    d.controller.close()
  }
  #quieten(d: Deciding): void {
    d.tickTimer?.()
    d.wantTimer?.()
    d.tickTimer = d.wantTimer = null
  }

  // --- Joining a height ---

  async #look(): Promise<void> {
    const chain = this.#host.chain(), height = chain.height + 1
    if (this.#deciding !== null && this.#deciding.height !== height) {
      // The others said which keys were new before that one
      if (chain.stateKey !== this.#deciding.chain.stateKey) this.#keysOf.clear()
      this.#leads = this.#deciding.leader && !this.#lacksKey()
      this.#leave()
    }
    this.#behind = height < this.#floor
    if (this.#behind) return
    if (this.#deciding === null) {
      const joined = this.#floor === height && await this.#journal.get(`${this.#committee}/${height}/core`) !== null
      if (!joined) {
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
    await this.#run(d)
    await this.#lead(d)
  }

  async #join(chain: SequenceChain): Promise<void> {
    const height = chain.height + 1, journalKey = `${this.#committee}/${height}`
    await checkVotes(this.#journal, this.#host, await this.#journal.get<number>(`${this.#committee}/height`) ?? 0)
    assertWhole(this.#journal)
    this.#floor = await enterHeight(this.#journal, this.#committee, height, this.#floor)
    const core = await this.#journal.initializeCore(journalKey, EMPTY_CORE) as EngineCore
    const d: Deciding = {
      chain, height, journalKey, core,
      controller: new ProtocolStepController(await this.#options.engine.open(), (kind, value) => this.#effect(d, kind, value)),
      ready: true, leader: false, term: 0, committed: [], proposed: null, waits: false, led: 0, patience: LEAD_TICKS,
      signed: await this.#journal.get<SequenceBatch>(`${journalKey}/signed`),
      commits: new Map(), asked: false, tickTimer: null, wantTimer: null, certificate: null,
    }
    this.#deciding = d
    await d.controller.command('recover', { node: this.#self + 1, members: this.#members.map((_, i) => i + 1), durable: core })
    this.#error = null
    // What a restart interrupted: messages maybe never sent, and this member's own commit
    for (const m of core.outbox) this.#sendRaft(d, m)
    if (d.signed !== null) this.#say(d, d.signed)
    this.#armTick(d)
    this.#armWant(d)
    await this.#run(d)
    await this.#lead(d)
  }

  /** The last height's leader does not wait for an election timeout once it has something to settle. */
  async #lead(d: Deciding): Promise<void> {
    if (!this.#leads || d.asked || d.leader || this.#deciding !== d || d.certificate !== null) return
    const batch = await this.#proposal(d)
    if (batch === null || batch === 'app-state' || this.#deciding !== d) return
    d.asked = true
    await this.#step(d, 'campaign', {})
    await this.#run(d)
  }

  // --- The engine ---

  async #step(d: Deciding, method: string, params: unknown): Promise<void> {
    const { ready, leader, term } = await d.controller.command<EngineStep>(method, params)
    Object.assign(d, { ready, leader, term })
  }

  /** Make what the engine holds durable, send what it says, and act on what the committee committed. */
  async #run(d: Deciding): Promise<void> {
    do {
      while (d.ready && this.#deciding === d) {
        const step = await d.controller.command<EnginePersisted>('persist')
        d.ready = step.ready
        d.term = step.term
        d.committed = step.execute.map(e => this.#value(d, Uint8Array.from(e.value)))
        for (const m of step.outbound) this.#sendRaft(d, m)
      }
    } while (this.#deciding === d && d.certificate === null && await this.#consider(d))
  }

  #value(d: Deciding, bytes: Uint8Array): SequenceBatch | null {
    try {
      const r = new ByteReader(bytes), batch = readBatch(r, d.height)
      r.done()
      return batch
    } catch { return null }
  }

  /** Sign the first valid batch of the committed log, or propose one as leader. True when the engine has more to do. */
  async #consider(d: Deciding): Promise<boolean> {
    if (d.signed !== null) return false
    d.waits = false
    for (const batch of d.committed) {
      const verdict = batch === null ? 'invalid' : await this.#verdict(d, batch)
      d.waits = verdict === 'wait'
      if (this.#deciding !== d || d.waits) return false
      if (verdict === 'invalid') continue
      await this.#journal.write([{ key: `${d.journalKey}/signed`, value: batch }])
      d.signed = batch
      this.#say(d, batch!)
      await this.#decide(d)
      return false
    }
    if (!d.leader || (d.proposed?.term === d.term && d.proposed.committed === d.committed.length)) return false
    const batch = await this.#proposal(d)
    if (batch === null || batch === 'app-state' || this.#deciding !== d || await this.#verdict(d, batch) !== 'valid') return false
    d.proposed = { term: d.term, committed: d.committed.length }
    this.#options.host.proposed?.(batch)
    await this.#step(d, 'propose', { value: Array.from(writeBatch(new ByteWriter(), batch).done()) })
    return true
  }

  #proposal(d: Deciding) {
    return this.#host.propose(d.chain, key => this.#hold(key) >= this.#quorum)
  }
  /** How many members hold a new state key, as far as they said. */
  #hold(key: number): number {
    return [this.#host.stateKeys?.() ?? [], ...this.#keysOf.values()].filter(keys => keys.includes(key)).length
  }
  /** Whether a majority holds a new state key that this member lacks. */
  #lacksKey(): boolean {
    const own = this.#host.stateKeys?.() ?? []
    return [...this.#keysOf.values()].some(keys => keys.some(key => !own.includes(key) && this.#hold(key) >= this.#quorum))
  }

  // Its members don't lie: the leader held back for what it knew, and what is in its log is not given up for what came since
  #verdict(d: Deciding, batch: SequenceBatch) { return batchVerdict(this.#options, this.#clock.now(), d.chain, batch, true, { mismatch: m => { this.#mismatch = m } }) }

  #armTick(d: Deciding): void {
    d.tickTimer = this.#clock.after(this.#timing.tickMs, () => {
      this.#enqueue(async () => {
        if (this.#deciding !== d || d.certificate !== null) return
        this.#armTick(d)
        if (this.#keepsTicking(d)) await this.#step(d, 'tick', { electionTimeoutTicks: this.#electionTicks(d) })
        await this.#run(d)
      })
    })
  }
  /**
   * A leader with nothing to propose falls silent, so that a member that has something takes over; so
   * does one whose batch finds no majority, now and then.
   */
  #keepsTicking(d: Deciding): boolean {
    if (!d.leader) { d.led = 0; return true }
    if (d.proposed?.term !== d.term && d.signed === null && !d.waits) return false
    if (++d.led <= d.patience) return true
    if (d.led > d.patience + YIELD_TICKS) { d.led = 0; d.patience *= 2 }
    return false
  }
  /** Another for each member and term, so that a split vote is not repeated. The longest for one that lacks a key: one that holds it leads then, if there is one. */
  #electionTicks(d: Deciding): number {
    if (this.#lacksKey()) return 2 * ELECTION_TICKS - 1
    return ELECTION_TICKS + sha256Sync(new ByteWriter().id(this.#committee).u64(d.height).u32(this.#self).u64(d.term).done())[0]! % ELECTION_TICKS
  }

  /** What the engine needs done before it goes on. */
  async #effect(d: Deciding, kind: ProtocolEffectKind, input: unknown): Promise<unknown> {
    if (kind !== 'persist') return { kind: 'unsupported', reason: 'heights hand over no checkpoint' }
    d.core = await this.#journal.persistCore(d.journalKey, d.core, input) as EngineCore
    return { revision: d.core['revision'], ok: true }
  }

  // --- Frames ---

  #head(kind: keyof typeof FRAME, height: number): ByteWriter { return frameHead(kind, this.#committee, height) }

  #sendRaft(d: Deciding, m: Outbound): void {
    const bytes = Uint8Array.from(m.bytes), to = m.to - 1, keys = (this.#host.stateKeys?.() ?? []).slice(0, MAX_KEYS)
    const signature = signMLDSA65Sync(this.#options.signer.signingSeed, raftFrameMessage(this.#committee, { height: d.height, from: this.#self, to, keys, bytes }))
    const heard = this.#heard.get(to)
    // To its reader alone while that one answers there; links change, so to all otherwise
    const known = heard !== undefined && heard.from !== undefined && this.#clock.now() - heard.at < 2 * this.#timing.wantMs
    this.#host.send(writeKeys(this.#head('raft', d.height).u32(this.#self).u32(to), keys).bytes(bytes).bytes(signature).done(), ...(known ? [heard.from] : []))
  }

  #encodeCommit(height: number, c: Commit): Uint8Array { return commitFrame(this.#committee, height, c) }

  /** Tell the others this member committed `batch`: written down already. */
  #say(d: Deciding, batch: SequenceBatch): void {
    const digest = sequenceBatchDigest(this.#options.logId, this.#options.domain, batch)
    const commit: Commit = { member: this.#self, batch, digest, signature: signMLDSA65Sync(this.#options.signer.signingSeed, crashCommitMessage(this.#committee, digest), this.#keys[this.#self]) }
    d.commits.set(this.#self, commit)
    this.#host.send(this.#encodeCommit(d.height, commit))
  }

  /** Decode a frame (its signature unchecked), or throw. */
  #decode(bytes: Uint8Array): Frame {
    const r = new ByteReader(bytes), type = r.u8()
    if (r.id() !== this.#committee) throw new Error('COMMITTEE_FRAME_INVALID: committee')
    const height = readHeight(r)
    if (type === FRAME.want) {
      const held = new Set(Array.from({ length: r.count(4) }, () => r.u32()))
      r.done()
      return { kind: 'want', height, held }
    }
    const member = r.u32()
    if (member >= this.#members.length || (type !== FRAME.raft && type !== FRAME.commit)) throw new Error('COMMITTEE_FRAME_INVALID: sender')
    if (type === FRAME.raft) {
      const to = r.u32(), keys = Array.from({ length: r.count(4) }, () => r.u32()), message = r.bytes(), signature = readSignature(r)
      r.done()
      return { kind: 'raft', height, member, to, keys, bytes: message, signature }
    }
    const { logId, domain } = this.#options, batch = readBatch(r, height), signature = readSignature(r)
    r.done()
    if (certificateProblem({ v: 1, logId, domain, batch, proof: new Uint8Array() }) !== null) throw new Error('COMMITTEE_FRAME_INVALID: batch')
    return { kind: 'commit', height, member, batch, digest: sequenceBatchDigest(logId, domain, batch), signature }
  }

  async #read(bytes: Uint8Array, from: unknown): Promise<void> {
    let frame: Frame
    try { frame = this.#decode(bytes) } catch { return }
    if (this.#deciding === null || this.#deciding.height !== this.#host.chain().height + 1) await this.#look()
    const chain = this.#host.chain()
    if (frame.height !== chain.height + 1 || this.#behind) return
    if (frame.kind === 'want') { this.#answer(frame, from); return }
    const { member } = frame
    if (member === this.#self || (frame.kind === 'raft' && frame.to !== this.#self)) return
    const known = frame.kind === 'commit' ? this.#deciding?.commits.get(member) : undefined
    if (known !== undefined && frame.kind === 'commit' && known.digest === frame.digest) return
    const signed = frame.kind === 'raft'
      ? raftFrameMessage(this.#committee, { height: frame.height, from: member, to: frame.to, keys: frame.keys, bytes: frame.bytes })
      : crashCommitMessage(this.#committee, frame.digest)
    if (!verifyMLDSA65Sync(this.#keys[member]!, signed, frame.signature)) return
    // Another member is at work on this height
    if (this.#deciding === null) await this.#join(chain)
    const d = this.#deciding
    if (d === null || d.certificate !== null) return
    if (frame.kind === 'raft') {
      this.#heard.set(member, { from, at: this.#clock.now() })
      this.#keysOf.set(member, frame.keys)
      await this.#step(d, 'receive', { bytes: Array.from(frame.bytes), authenticatedSender: member + 1 })
      await this.#run(d)
      return
    }
    if (known !== undefined) { this.#accuse(frame.height, known, frame, bytes); return }
    if (frame.batch.prev !== chain.head) return
    // The rest may settle this one before the log brings it here
    this.#mismatch = otherAppState(this.#options, chain, frame.batch) ?? this.#mismatch
    d.commits.set(member, frame)
    await this.#decide(d)
  }

  /** Two signed commits of one member at one height: it lied, or lost its journal and went on. */
  #accuse(height: number, known: Commit, other: Commit, frame: Uint8Array): void {
    const place = `${height}/${other.member}`
    if (this.#accused.has(place)) return
    this.#accused.add(place)
    if (this.#accused.size > 1_024) this.#accused.delete(this.#accused.values().next().value!)
    this.#host.equivocation?.({ member: this.#members[other.member]!.key, height, round: 0, step: 'commit', frames: [this.#encodeCommit(height, known), frame.slice()] })
  }

  /** A peer names the commits it holds: send it the rest. */
  #answer(want: { readonly held: ReadonlySet<number> }, from: unknown): void {
    const d = this.#deciding, now = this.#clock.now()
    if (d === null || now - (this.#answered.get(from) ?? Number.NEGATIVE_INFINITY) < this.#timing.wantMs / 2) return
    if (this.#answered.size > 1_024) this.#answered.clear()
    this.#answered.set(from, now)
    for (const c of d.commits.values()) if (!want.held.has(c.member)) this.#host.send(this.#encodeCommit(d.height, c), from)
  }

  #armWant(d: Deciding): void {
    d.wantTimer = this.#clock.after(this.#timing.wantMs, () => {
      this.#enqueue(async () => {
        if (this.#deciding !== d || d.certificate !== null) return
        this.#armWant(d)
        const w = this.#head('want', d.height).u32(d.commits.size)
        for (const member of d.commits.keys()) w.u32(member)
        this.#host.send(w.done())
        // A batch that waited may be decidable without a poke: its time came
        await this.#run(d)
      })
    })
  }

  /** End the height once a majority signed one batch. */
  async #decide(d: Deciding): Promise<void> {
    const by = new Map<string, Commit[]>()
    for (const c of d.commits.values()) by.set(c.digest, [...by.get(c.digest) ?? [], c])
    const agreed = [...by.values()].find(same => same.length >= this.#quorum)
    if (agreed === undefined) return
    d.certificate = {
      v: 1, logId: this.#options.logId, domain: this.#options.domain, batch: agreed[0]!.batch,
      proof: encodeQuorumProof('crash-quorum', agreed.slice(0, this.#quorum)),
    }
    this.#quieten(d)
    await this.#host.decided(d.certificate)
  }
}
