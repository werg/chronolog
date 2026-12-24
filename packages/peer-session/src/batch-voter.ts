/**
 * One member of a `bft-qc` committee (docs/CONSENSUS_ENGINES.md). Which batch comes after the last one
 * is a question like any other: `VoteAgreements` settles it among the policy's members, and nobody
 * gives a first word on it. The votes say the same as those in a log, and only where they are kept
 * differs. Here each step is a short message of its own, signed for `bftVoteMessage`, sent from
 * member to member, and gone once the batch is settled. The precommits that decide make its
 * certificate, which carries all its authority: every replica, this one included, settles the batch
 * only through the verifier its binding names.
 *
 * ## One question per height
 * A member that was away catches up from certificates alone. `height` in the journal only rises, and
 * is written before the member takes part there: a host whose chain went back (an older copy of its
 * data) gets no vote for a height this member has left.
 *
 * ## Loss
 * Frames may be lost, repeated, reordered or forged. A member still deciding asks its peers, now and
 * then, for the messages it lacks (`want`) and names those it holds. Peers pass on original signed
 * messages, whoever wrote them, so it is enough that some honest member got each one. After a start
 * it asks them what it said itself (`ask`), and says nothing until more than two thirds have told it.
 * If its journal is lost, or they show a message that isn't in it, it is silent until a batch holds an
 * entry it wrote since, and says so (`lost`).
 *
 * ## The application's state
 * Under a policy with `stateBefore` a batch names the application's state before it. A member takes the
 * value for its own batches from its host (`SequenceCommitteeHost.appState`) and votes for a peer's
 * batch only when that names the same one: another value is an invalid batch, shown in the status. A
 * member that does not know its own state yet waits, as for a missing fact, and proposes nothing.
 */
import { base64ToBytes, bytesToBase64, bytesToHex, concatBytes, equalBytes, hexToBytes, NO_STEP, principalIdHexSync, sha256Sync, utf8 } from '@chronolog/canonical'
import { signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import type { AgreementStep, ClosingSpan, VoteQuestion } from '@chronolog/kernel'
import type { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { AGREEMENT_KINDS, agreementPlace, agreementQuorum, ROUND_WINDOW, systemClock, type AgreementKind, type AgreementMessage, type CommitteeClock } from './agreement.js'
import { ByteReader, ByteWriter } from './finality-call.js'
import type { SignerSegment } from './log-anchors.js'
import {
  appStateStatus, batchVerdict, beginsIn, checkCommitteeOptions, DEFAULT_COMMITTEE_TIMING, journalError, readBatch, readHeight, writeBatch,
  type AppStateMismatch, type CommitteeTiming, type CommitteeWaiting, type SequenceCommitteeOptions, type SequenceCommitteeStatus,
} from './sequence-committee.js'
import {
  bftVoteMessage, certificateProblem, encodeQuorumProof, sequenceBatchDigest, sequenceCommitteeId, sequenceMembers,
  type SequenceBatch, type SequenceCertificate, type SequenceChain, type SequenceMember,
} from './settled-sequence.js'
import { firstToPropose, VoteAgreements, type AgreedAnswer, type AgreeingVote, type AnswerProposal } from './vote-agreements.js'

/** A step of an agreement, signed alone. Its answer is the batch's digest. */
export interface BatchMessage extends AgreementMessage {
  readonly height: number
  /** With a proposal. */
  readonly batch: SequenceBatch | null
  readonly signature: Uint8Array
}
/** "This is what I hold, send me the rest." */
interface Want { readonly height: number; readonly round: number; readonly held: ReadonlySet<string> }
/** "What have you got from me?" `silent` are those who haven't answered. */
interface Ask { readonly asker: number; readonly nonce: Uint8Array; readonly silent: ReadonlySet<number>; readonly signature: Uint8Array }
interface Answer { readonly by: number; readonly asker: number; readonly nonce: Uint8Array; readonly words: readonly Uint8Array[]; readonly signature: Uint8Array }
/** "My journal is lost, I don't vote at this height." */
interface Lost { readonly member: number; readonly height: number; readonly signature: Uint8Array }
type Frame = { readonly signed: BatchMessage } | { readonly want: Want } | { readonly ask: Ask } | { readonly answer: Answer } | { readonly lost: Lost }

const FRAME = { proposal: 1, prevote: 2, precommit: 3, want: 4, ask: 5, answer: 6, lost: 7 } as const
const STEP = { proposal: 'propose', prevote: 'prevote', precommit: 'precommit' } as const
const KIND: Readonly<Record<AgreementStep['step'], AgreementKind>> = { propose: 'proposal', prevote: 'prevote', precommit: 'precommit' }
const SIGNATURE_BYTES = 3309, NONCE_BYTES = 32
const MAX_ROUND = 1_000_000
/** Frames waiting to be read; more are dropped, and asked for again. */
const MAX_QUEUED_FRAMES = 4_096
/** Messages one answer to a `want` carries. */
const MAX_ANSWER = 1_024
/** The longest between two times it asks those who say nothing. */
const MAX_ASK_MS = 8_000
/** What names a held message in a `want`: nobody can find another one with the same bytes that its author signed. */
const SHORT = 16

/** What a proposer signs. Its votes sign `bftVoteMessage`. */
export function bftProposalMessage(committee: string, p: { readonly height: number; readonly round: number; readonly pol: number; readonly digest: string }): Uint8Array {
  return new ByteWriter().raw(utf8('chronolog/bft-proposal/v1')).id(committee).u64(p.height).u32(p.round).u32(p.pol + 1).id(p.digest).done()
}
const askMessage = (committee: string, a: Pick<Ask, 'asker' | 'nonce'>): Uint8Array => new ByteWriter().raw(utf8('chronolog/bft-ask/v1')).id(committee).u32(a.asker).raw(a.nonce).done()
const answerMessage = (committee: string, a: Omit<Answer, 'signature' | 'by'>): Uint8Array =>
  new ByteWriter().raw(utf8('chronolog/bft-answer/v1')).id(committee).u32(a.asker).raw(a.nonce).id(bytesToHex(sha256Sync(concatBytes(...a.words.map(w => sha256Sync(w)))))).done()

const lostMessage = (committee: string, l: Omit<Lost, 'signature'>): Uint8Array => new ByteWriter().raw(utf8('chronolog/bft-lost/v1')).id(committee).u32(l.member).u64(l.height).done()

function signedBytes(committee: string, m: Omit<BatchMessage, 'signature'>): Uint8Array {
  return m.kind === 'proposal'
    ? bftProposalMessage(committee, { height: m.height, round: m.round, pol: m.backed ?? -1, digest: m.answer! })
    : bftVoteMessage(committee, { type: m.kind, height: m.height, round: m.round, digest: m.answer })
}
/** One id for one word of one member, whichever of its signatures a copy has. */
const idOf = (committee: string, m: Omit<BatchMessage, 'signature'>): string => bytesToHex(sha256Sync(new ByteWriter().u32(m.member).raw(signedBytes(committee, m)).done()))

/** `m` as its member signs it. With its `publicKey`, nobody in this process checks that signature again. */
export const signBatchMessage = (committee: string, signingSeed: Uint8Array, m: Omit<BatchMessage, 'signature'>, publicKey?: Uint8Array): BatchMessage => ({ ...m, signature: signMLDSA65Sync(signingSeed, signedBytes(committee, m), publicKey) })

export function encodeBatchMessage(committee: string, m: BatchMessage): Uint8Array {
  const w = new ByteWriter().u8(FRAME[m.kind]).id(committee).u64(m.height).u32(m.round).u32(m.member).raw(m.signature)
  if (m.kind !== 'proposal') return (m.answer === null ? w.u8(0) : w.u8(1).id(m.answer)).done()
  return writeBatch(w.u32((m.backed ?? -1) + 1), m.batch!).done()
}
function encodeWant(committee: string, height: number, round: number, held: Iterable<string>): Uint8Array {
  const ids = [...held], w = new ByteWriter().u8(FRAME.want).id(committee).u64(height).u32(round).u32(ids.length)
  for (const id of ids) w.raw(hexToBytes(id.slice(0, SHORT)))
  return w.done()
}
function encodeAsk(committee: string, a: Ask): Uint8Array {
  const w = new ByteWriter().u8(FRAME.ask).id(committee).u32(a.asker).raw(a.nonce).raw(a.signature).u32(a.silent.size)
  for (const member of a.silent) w.u32(member)
  return w.done()
}
function encodeAnswer(committee: string, a: Answer): Uint8Array {
  const w = new ByteWriter().u8(FRAME.answer).id(committee).u32(a.by).u32(a.asker).raw(a.nonce).raw(a.signature).u32(a.words.length)
  for (const word of a.words) w.bytes(word)
  return w.done()
}

const encodeLost = (committee: string, l: Lost): Uint8Array => new ByteWriter().u8(FRAME.lost).id(committee).u32(l.member).u64(l.height).raw(l.signature).done()

function readRound(r: ByteReader): number {
  const n = r.u32()
  if (n > MAX_ROUND) throw new Error('COMMITTEE_FRAME_INVALID: round')
  return n
}
function readRaw(r: ByteReader, length: number): Uint8Array {
  const bytes = new Uint8Array(length)
  for (let i = 0; i < length; i++) bytes[i] = r.u8()
  return bytes
}

/** Decode a frame of `committee` (its signature unchecked), or throw. */
export function decodeBatchFrame(bytes: Uint8Array, committee: string, members: number, logId: string, domain: string): Frame {
  const r = new ByteReader(bytes), type = r.u8()
  const readMember = () => {
    const member = r.u32()
    if (member >= members) throw new Error('COMMITTEE_FRAME_INVALID: sender')
    return member
  }
  const done = <T>(value: T): T => { r.done(); return value }
  if (r.id() !== committee) throw new Error('COMMITTEE_FRAME_INVALID: committee')
  if (type === FRAME.ask) {
    const asker = readMember(), nonce = readRaw(r, NONCE_BYTES), signature = readRaw(r, SIGNATURE_BYTES)
    return done({ ask: { asker, nonce, signature, silent: new Set(Array.from({ length: r.count(4) }, readMember)) } })
  }
  if (type === FRAME.answer) {
    const by = readMember(), asker = readMember(), nonce = readRaw(r, NONCE_BYTES), signature = readRaw(r, SIGNATURE_BYTES)
    return done({ answer: { by, asker, nonce, signature, words: Array.from({ length: r.count(4) }, () => r.bytes()) } })
  }
  if (type === FRAME.lost) return done({ lost: { member: readMember(), height: readHeight(r), signature: readRaw(r, SIGNATURE_BYTES) } })
  const height = readHeight(r), round = readRound(r)
  if (type === FRAME.want) return done({ want: { height, round, held: new Set(Array.from({ length: r.count(SHORT / 2) }, () => bytesToHex(readRaw(r, SHORT / 2)))) } })
  const kind = AGREEMENT_KINDS.find(k => FRAME[k] === type), member = readMember()
  if (kind === undefined) throw new Error('COMMITTEE_FRAME_INVALID: kind')
  const signature = readRaw(r, SIGNATURE_BYTES)
  if (kind !== 'proposal') {
    const some = r.u8()
    if (some > 1) throw new Error('COMMITTEE_FRAME_INVALID: vote')
    return done({ signed: { kind, height, round, member, answer: some === 1 ? r.id() : null, backed: null, batch: null, signature } })
  }
  const pol = readRound(r) - 1, batch = readBatch(r, height)
  if (pol >= round || certificateProblem({ v: 1, logId, domain, batch, proof: new Uint8Array() }) !== null) throw new Error('COMMITTEE_FRAME_INVALID: batch')
  return done({ signed: { kind, height, round, member, answer: sequenceBatchDigest(logId, domain, batch), backed: pol < 0 ? null : pol, batch, signature } })
}

/** A batch stands for itself, not for a stretch of time. */
const atOnce = (atMs: number): ClosingSpan => ({ afterMs: atMs, throughMs: atMs })

/** The height this member takes part in. */
interface Joined {
  readonly chain: SequenceChain
  readonly height: number
  readonly question: VoteQuestion
  /** Batches it knows, by digest: the driver sees only the digest. */
  readonly batches: Map<string, SequenceBatch>
  certificate: SequenceCertificate | null
}
/** In the journal: the least height this member may still vote at, and where the chain stood. `left` is the question before, whose record may still have to go. */
interface HeightRecord { readonly height: number; readonly after: string; readonly left: string | null }

/** One member of a `bft-qc` committee, for one domain under one binding. A new binding takes a new one. */
export class BatchVoter {
  readonly #options: SequenceCommitteeOptions
  readonly #clock: CommitteeClock
  readonly #timing: CommitteeTiming
  readonly #journal: ProtocolStepJournal
  readonly #committee: string
  readonly #members: readonly SequenceMember[]
  readonly #keys: readonly Uint8Array[]
  /** The members as voters: their ids ascend, their numbers in the policy need not. */
  readonly #ids: readonly string[]
  readonly #voters: SignerSegment<string>
  readonly #self: number
  readonly #votes: VoteAgreements
  #record: HeightRecord | null
  #joined: Joined | null = null
  /** Messages with a good signature for the height after the chain's, by id, before this member takes part in it too. */
  readonly #held = new Map<string, BatchMessage>()
  /** What each member said first at each place. */
  readonly #first = new Map<string, BatchMessage>()
  #heldHeight = 0
  /** What others had from this member, for heights its chain hasn't come to. */
  #ahead: BatchMessage[] = []
  readonly #accused = new Set<string>()
  readonly #answered = new Map<string, Map<unknown, number>>()
  #ask: { readonly nonce: Uint8Array; readonly signature: Uint8Array; readonly silent: Set<number>; readonly heard: (by: Uint8Array) => void } | null = null
  #askTimer: (() => void) | null = null
  /** Members who said that they don't vote at this height; this one's own frame, too. */
  readonly #lost = new Map<number, Uint8Array>()
  #wantTimer: (() => void) | null = null
  #earlyTimer: (() => void) | null = null
  #startTimer: (() => void) | null = null
  #queue: Promise<void> = Promise.resolve()
  #frames = 0
  #poked = false
  #closed = false
  #error: string | null = null
  #mismatch: AppStateMismatch | null = null

  private constructor(options: SequenceCommitteeOptions, committee: string, journal: ProtocolStepJournal, record: HeightRecord | null) {
    this.#options = options
    this.#clock = options.clock ?? systemClock
    this.#timing = { ...DEFAULT_COMMITTEE_TIMING, ...options.timing }
    this.#journal = journal
    this.#committee = committee
    this.#members = sequenceMembers(options.policy)
    this.#keys = this.#members.map(m => hexToBytes(m.key))
    this.#ids = this.#keys.map(key => principalIdHexSync(key))
    this.#self = this.#members.findIndex(m => m.key === options.signer.key)
    this.#record = record
    const order = this.#ids.map((id, i) => ({ id, weight: this.#members[i]!.weight })).sort((a, b) => a.id < b.id ? -1 : 1)
    this.#voters = { from: 0, signers: order.map(v => v.id), weights: order.map(v => v.weight) }
    this.#votes = new VoteAgreements({
      domain: committee, self: hexToBytes(this.#ids[this.#self]!), voters: this.#voters, under: NO_STEP,
      engine: () => Promise.resolve(options.engine), journal, clock: this.#clock,
      timing: { proposeMs: this.#timing.proposeMs, voteMs: this.#timing.voteMs, roundMs: this.#timing.roundMs, askMs: this.#timing.wantMs },
      host: {
        votes: q => this.#votesOn(q),
        propose: q => this.#propose(q),
        judge: (q, proposal) => this.#judge(q, bytesToHex(proposal.answer)),
        vote: ({ agreements }) => Promise.resolve(agreements.map(step => this.#say(step))),
        askOwn: heard => { this.#askOwn(heard) },
        // Whoever is still deciding asks for what it lacks
        handOn: () => undefined,
        agreed: (q, answer) => this.#decide(q, answer),
        after: (number, q) => this.#isAfter(number, q),
      },
    })
  }

  static async open(options: SequenceCommitteeOptions): Promise<BatchVoter> {
    checkCommitteeOptions(options, { kind: 'bft-qc', profile: 'tendermint-bft', name: 'BatchVoter.open' })
    const { journal } = options, committee = sequenceCommitteeId(options.logId, options.domain, options.policy, options.step, options.epoch)
    const voter = new BatchVoter(options, committee, journal, await journal.get<HeightRecord>(`${committee}/height`))
    voter.poke()
    return voter
  }

  status(): SequenceCommitteeStatus {
    const at = this.#joined, vote = at === null ? null : this.#votes.status(at.question), height = this.#options.host.chain().height + 1
    const error = this.#error ?? this.#votes.error ?? journalError(this.#journal)
    const phase = error !== null ? 'failed' : this.#closed ? 'closed' : this.#isBehind(height) ? 'behind'
      : at === null || vote === null ? 'idle' : at.certificate !== null ? 'decided' : vote.phase === 'asking' || vote.phase === 'lost' ? 'silent' : vote.phase === 'stopped' ? 'stopped' : 'deciding'
    const waiting = at === null || at.certificate !== null || this.#closed ? null : this.#waiting(vote?.phase)
    return { height: at?.height ?? height, phase, round: vote?.try ?? null, error: error ?? vote?.error ?? null, waiting, appState: appStateStatus(this.#options, this.#mismatch) }
  }

  #waiting(phase: string | undefined): CommitteeWaiting | null {
    const weights = this.#members.map(m => m.weight), needed = agreementQuorum(weights), keys = (members: Iterable<number>) => [...members].map(i => this.#members[i]!.key)
    const without = (out: { has(i: number): boolean }) => weights.reduce((sum, w, i) => out.has(i) ? sum : sum + w, 0)
    if (without(this.#lost) < needed) return { state: 'needs-step', lost: keys(this.#lost.keys()), needed }
    if (phase === 'lost') return { state: 'journal-lost', until: this.#options.host.ownEntry === undefined ? 'new-key' : 'next-batch' }
    const silent = this.#ask?.silent
    return phase === 'asking' && silent !== undefined ? { state: 'asking', answered: without(silent), needed, silent: keys(silent) } : null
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
    for (let last = null as Promise<void> | null; last !== this.#queue;) { last = this.#queue; await last; await this.#votes.settled() }
  }

  close(): void {
    if (this.#closed) return
    this.#closed = true
    this.#leave()
    this.#votes.close()
    for (const cancel of [this.#startTimer, this.#askTimer]) cancel?.()
    this.#startTimer = this.#askTimer = null
  }

  #enqueue(run: () => Promise<void>): void {
    this.#queue = this.#queue.then(async () => {
      if (this.#closed) return
      try { await run() } catch (err) { this.#failed(err) }
    })
  }

  #failed(err: unknown): void {
    const message = err instanceof Error ? err.message : String(err)
    // Another writer has the journal, it is damaged, or what was written is unknown: voting again could contradict it
    if (this.#votes.error !== null || /^CONSENSUS_/u.test(message)) { this.#error = message; this.close(); return }
    // The host failed; the height goes on from the journal
    this.#leave()
    this.#startTimer?.()
    this.#startTimer = this.#clock.after(this.#timing.wantMs, () => { this.#startTimer = null; this.poke() })
  }

  #leave(): void {
    const at = this.#joined
    this.#joined = null
    for (const cancel of [this.#wantTimer, this.#earlyTimer]) cancel?.()
    this.#wantTimer = this.#earlyTimer = null
    if (at !== null) this.#votes.leave(at.question)
  }

  // --- Taking part in a height ---

  #isBehind(height: number): boolean { return height < (this.#record?.height ?? 1) }

  async #look(): Promise<void> {
    const chain = this.#options.host.chain(), height = chain.height + 1
    if (this.#joined !== null && this.#joined.height !== height) this.#leave()
    if (this.#heldHeight !== height) {
      this.#held.clear()
      this.#first.clear()
      this.#lost.clear()
      this.#heldHeight = height
      this.#ahead = this.#ahead.filter(m => m.height >= height)
      for (const m of this.#ahead) if (m.height === height) this.#hold(m)
    }
    if (this.#isBehind(height)) return
    if (this.#joined === null) {
      if (this.#record?.height !== height && this.#held.size === 0) {
        const wait = await beginsIn(this.#options, this.#clock.now(), this.#timing.wantMs, chain)
        if (wait === null) return
        if (wait > 0) {
          this.#startTimer ??= this.#clock.after(wait, () => { this.#startTimer = null; this.poke() })
          return
        }
      }
      await this.#join(chain)
      return
    }
    if (this.#joined.certificate !== null) await this.#options.host.decided(this.#joined.certificate)
    else this.#votes.poke()
  }

  #questionAfter(head: string): VoteQuestion { return { under: NO_STEP, topic: null, after: hexToBytes(head), from: 0 } }

  async #join(chain: SequenceChain): Promise<void> {
    const height = chain.height + 1, journal = this.#journal, of = `${this.#committee}/`
    // After a write whose outcome is unknown, what the journal reads back may not be durable yet:
    // nothing is resumed, so nothing signed, until it is opened again
    await journal.assertCurrent()
    if (this.#record?.height !== height) {
      const record: HeightRecord = { height, after: chain.head, left: this.#record?.after ?? null }
      await journal.write([{ key: `${of}height`, value: record }])
      this.#record = record
    }
    if (this.#record.left !== null) {
      await this.#votes.forget(this.#questionAfter(this.#record.left))
      const old = (await journal.entries(of)).filter(e => e.key !== `${of}height` && !e.key.startsWith(`${of}${height}/`))
      for (let i = 0; i < old.length; i += 100) await journal.write(old.slice(i, i + 100).map(e => ({ key: e.key, value: null })))
      this.#record = { ...this.#record, left: null }
    }
    const batches = new Map((await journal.entries<SequenceBatch>(`${of}${height}/batch/`)).map(e => [e.key.slice(`${of}${height}/batch/`.length), e.value]))
    for (const { value } of await journal.entries<string>(`${of}${height}/said/`)) {
      const frame = decodeBatchFrame(base64ToBytes(value), this.#committee, this.#members.length, this.#options.logId, this.#options.domain)
      if ('signed' in frame) this.#hold(frame.signed)
    }
    for (const m of this.#held.values()) if (m.batch !== null) batches.set(m.answer!, m.batch)
    const at = this.#joined = { chain, height, question: this.#questionAfter(chain.head), batches, certificate: null }
    // Proposers take turns from height to height too
    this.#votes.open(at.question, this.#voters, height - 1)
    this.#armWant(at)
  }

  // --- Messages in ---

  async #read(bytes: Uint8Array, from: unknown): Promise<void> {
    let frame: Frame
    try { frame = decodeBatchFrame(bytes, this.#committee, this.#members.length, this.#options.logId, this.#options.domain) } catch { return }
    if (this.#heldHeight !== this.#options.host.chain().height + 1) await this.#look()
    if ('want' in frame) this.#answerWant(frame.want, from)
    else if ('ask' in frame) this.#answerAsk(frame.ask, from)
    else if ('answer' in frame) this.#heard(frame.answer)
    else if ('lost' in frame) this.#takeLost(frame.lost, bytes)
    else if (frame.signed.height === this.#heldHeight && !this.#isBehind(this.#heldHeight) && this.#take(frame.signed)) {
      if (this.#joined === null) await this.#look()
      else this.#votes.receive(this.#voteOf(this.#joined, frame.signed))
    }
  }

  /** Check and keep a message of the height being decided; whether it's new and of use. */
  #take(m: BatchMessage): boolean {
    if (this.#held.has(idOf(this.#committee, m))) return false
    const place = agreementPlace(m), first = this.#first.get(place), accused = this.#accused.has(`${m.height}/${place}`)
    // Only a member's own words take up space, only for rounds this one could still reach, and proposals only by whoever has the turn
    if (m.round > (this.#joined === null ? 0 : this.#votes.status(this.#joined.question)?.try ?? 0) + 4 * ROUND_WINDOW) return false
    if (m.kind === 'proposal' && this.#ids[m.member] !== this.#voters.signers[(firstToPropose(this.#committee, this.#questionAfter(this.#options.host.chain().head), this.#voters, m.height - 1) + m.round) % this.#members.length]) return false
    // A second word counts once enough named its batch first. So a liar fills nothing, and what comes too early is asked for again
    const counts = first === undefined || (m.answer !== null && this.#isNamed(m.round, m.answer))
    if ((accused && !counts) || !this.#verify(m)) return false
    if (first !== undefined && !accused) {
      this.#accused.add(`${m.height}/${place}`)
      if (this.#accused.size > 1_024) this.#accused.delete(this.#accused.values().next().value!)
      this.#options.host.equivocation?.({ member: this.#members[m.member]!.key, height: m.height, round: m.round, step: m.kind, frames: [encodeBatchMessage(this.#committee, first), encodeBatchMessage(this.#committee, m)] })
    }
    if (!counts) return false
    this.#hold(m)
    if (this.#joined !== null && m.batch !== null) this.#joined.batches.set(m.answer!, m.batch)
    return true
  }

  /** Whether more than a third of the weight has named this batch in that round, first. */
  #isNamed(round: number, answer: string): boolean {
    const weigh = (kind: AgreementKind) => this.#members.reduce((sum, m, member) => this.#first.get(agreementPlace({ round, kind, member }))?.answer === answer ? sum + m.weight : sum, 0)
    return 3 * Math.max(weigh('prevote'), weigh('precommit')) > this.#members.reduce((sum, m) => sum + m.weight, 0)
  }

  /** It gets into the journal together with the first step that rests on it. */
  #hold(m: BatchMessage): void {
    const id = idOf(this.#committee, m), place = agreementPlace(m)
    if (this.#held.has(id)) return
    this.#held.set(id, m)
    if (!this.#first.has(place)) this.#first.set(place, m)
    this.#journal.stage([{ key: `${this.#committee}/${m.height}/said/${id}`, value: bytesToBase64(encodeBatchMessage(this.#committee, m)) }])
  }

  #verify(m: BatchMessage): boolean { return verifyMLDSA65Sync(this.#keys[m.member]!, signedBytes(this.#committee, m), m.signature) }
  #sign(message: Uint8Array): Uint8Array { return signMLDSA65Sync(this.#options.signer.signingSeed, message, this.#keys[this.#self]) }

  /** Whether `from` may be answered again: a frame costs its sender nothing. */
  #mayAnswer(what: 'want' | 'ask', from: unknown): boolean {
    const answered = this.#answered.get(what) ?? new Map<unknown, number>(), now = this.#clock.now()
    if (now - (answered.get(from) ?? Number.NEGATIVE_INFINITY) < this.#timing.wantMs / 2) return false
    if (answered.size > 1_024) answered.clear()
    this.#answered.set(what, answered.set(from, now))
    return true
  }

  /** A peer names what it holds: send it the rest. A member that has not begun asks back instead. */
  #answerWant(want: Want, from: unknown): void {
    if (want.height !== this.#heldHeight || !this.#mayAnswer('want', from)) return
    if (this.#joined === null) {
      if (want.held.size > 0 && !this.#isBehind(want.height)) this.#options.host.send(encodeWant(this.#committee, want.height, 0, []), from)
      return
    }
    // The newest rounds it can use first: they are what may still decide
    const lacking = [...this.#held].filter(([id, m]) => m.round <= want.round + ROUND_WINDOW && !want.held.has(id.slice(0, SHORT))).map(([, m]) => m).sort((a, b) => b.round - a.round)
    for (const m of lacking.slice(0, MAX_ANSWER)) this.#options.host.send(encodeBatchMessage(this.#committee, m), from)
  }

  #armWant(at: Joined): void {
    this.#wantTimer?.()
    this.#wantTimer = this.#clock.after(this.#timing.wantMs, () => {
      this.#wantTimer = null
      if (this.#joined !== at || at.certificate !== null || this.#votes.error !== null) return
      this.#armWant(at)
      this.#options.host.send(encodeWant(this.#committee, at.height, this.#votes.status(at.question)?.try ?? 0, this.#held.keys()))
      const lost = this.#lost.get(this.#self)
      if (lost !== undefined) this.#options.host.send(lost)
      // A held batch may have become decidable without a poke
      this.#votes.poke()
    })
  }

  // --- What it said before a start ---

  #askOwn(heard: (by: Uint8Array) => void): void {
    const nonce = globalThis.crypto.getRandomValues(new Uint8Array(NONCE_BYTES)), silent = new Set(this.#members.keys())
    silent.delete(this.#self)
    this.#ask = { nonce, silent, heard, signature: this.#sign(askMessage(this.#committee, { asker: this.#self, nonce })) }
    // Nobody else to ask
    if (silent.size === 0) heard(hexToBytes(this.#ids[this.#self]!))
    else this.#askSilent(this.#timing.wantMs)
  }

  #askSilent(ms: number): void {
    const { nonce, signature, silent } = this.#ask!
    this.#askTimer = null
    if (this.#closed || silent.size === 0 || this.#votes.error !== null) return
    this.#options.host.send(encodeAsk(this.#committee, { asker: this.#self, nonce, silent, signature }))
    this.#askTimer = this.#clock.after(ms, () => { this.#askSilent(Math.min(MAX_ASK_MS, 2 * ms)) })
  }

  #answerAsk(ask: Ask, from: unknown): void {
    if (!ask.silent.has(this.#self) || !this.#mayAnswer('ask', from) || !verifyMLDSA65Sync(this.#keys[ask.asker]!, askMessage(this.#committee, ask), ask.signature)) return
    const words = [...this.#held.values()].filter(m => m.member === ask.asker).map(m => encodeBatchMessage(this.#committee, m))
    const answer = { asker: ask.asker, nonce: ask.nonce, words }
    this.#options.host.send(encodeAnswer(this.#committee, { ...answer, by: this.#self, signature: this.#sign(answerMessage(this.#committee, answer)) }), from)
  }

  #heard(answer: Answer): void {
    const ask = this.#ask
    if (ask === null || answer.asker !== this.#self || !ask.silent.has(answer.by) || !equalBytes(answer.nonce, ask.nonce)) return
    if (!verifyMLDSA65Sync(this.#keys[answer.by]!, answerMessage(this.#committee, answer), answer.signature)) return
    for (const bytes of answer.words) {
      let frame: Frame
      try { frame = decodeBatchFrame(bytes, this.#committee, this.#members.length, this.#options.logId, this.#options.domain) } catch { continue }
      if (!('signed' in frame) || frame.signed.member !== this.#self || !this.#verify(frame.signed)) continue
      if (frame.signed.height > this.#heldHeight) this.#ahead.push(frame.signed)
      else if (frame.signed.height === this.#heldHeight && this.#take(frame.signed) && this.#joined !== null) this.#votes.receive(this.#voteOf(this.#joined, frame.signed))
    }
    ask.silent.delete(answer.by)
    ask.heard(hexToBytes(this.#ids[answer.by]!))
  }

  /** Whether the batch that `question` is about comes after one with this member's entry. */
  #isAfter(number: string, question: VoteQuestion): boolean {
    const at = this.#at(question), height = this.#options.host.ownEntry?.(number) ?? null
    if (at === null || (height !== null && at.height > height)) return at !== null
    if (!this.#lost.has(this.#self)) {
      const lost = { member: this.#self, height: at.height }, frame = encodeLost(this.#committee, { ...lost, signature: this.#sign(lostMessage(this.#committee, lost)) })
      this.#lost.set(this.#self, frame)
      this.#options.host.send(frame)
    }
    return false
  }

  #takeLost(lost: Lost, frame: Uint8Array): void {
    if (lost.height !== this.#heldHeight || this.#lost.has(lost.member) || !verifyMLDSA65Sync(this.#keys[lost.member]!, lostMessage(this.#committee, lost), lost.signature)) return
    this.#lost.set(lost.member, frame.slice())
  }

  // --- What the driver asks for ---

  #voteOf(at: Joined, m: BatchMessage): AgreeingVote {
    const word = { ...at.question, try: m.round, answer: m.answer }
    return {
      id: hexToBytes(idOf(this.#committee, m)), by: hexToBytes(this.#ids[m.member]!), places: [],
      agreements: [m.kind === 'proposal' ? { ...word, step: 'propose', answer: hexToBytes(m.answer!), backed: m.backed, votes: [], span: atOnce(m.batch!.atMs) } : { ...word, step: STEP[m.kind], answer: m.answer === null ? null : hexToBytes(m.answer) }],
    }
  }

  #at(question: VoteQuestion): Joined | null {
    return this.#joined !== null && equalBytes(this.#joined.question.after, question.after) ? this.#joined : null
  }

  #votesOn(question: VoteQuestion): AgreeingVote[] {
    const at = this.#at(question)
    return at === null ? [] : [...this.#held.values()].map(m => this.#voteOf(at, m))
  }

  async #propose(question: VoteQuestion): Promise<AnswerProposal | null> {
    const at = this.#at(question)
    if (at === null) return null
    const batch = await this.#options.host.propose(at.chain)
    // Nothing to propose, or not yet: the round times out
    if (batch === null || batch === 'app-state') return null
    const digest = sequenceBatchDigest(this.#options.logId, this.#options.domain, batch)
    at.batches.set(digest, batch)
    return { answer: hexToBytes(digest), votes: [], span: atOnce(batch.atMs) }
  }

  /** Whether more than two thirds were for this batch in one round. Some of them may hold to it now, so it is refused no more for what came to be known since. */
  #stands(at: Joined, digest: string): boolean {
    const rounds = new Map<number, Set<number>>()
    for (const m of this.#held.values()) if (m.height === at.height && m.kind === 'prevote' && m.answer === digest) rounds.set(m.round, (rounds.get(m.round) ?? new Set()).add(m.member))
    const needed = agreementQuorum(this.#members.map(m => m.weight))
    return [...rounds.values()].some(members => [...members].reduce((sum, i) => sum + this.#members[i]!.weight, 0) >= needed)
  }

  async #judge(question: VoteQuestion, digest: string): Promise<'valid' | 'invalid' | 'wait'> {
    const at = this.#at(question), batch = at?.batches.get(digest)
    if (at === null || batch === undefined) return 'invalid'
    const verdict = await batchVerdict(this.#options, this.#clock.now(), at.chain, batch, this.#stands(at, digest), { mismatch: m => { this.#mismatch = m }, early: ms => { this.#wake(at, ms) } })
    // The driver writes down that it holds, and may have to propose it again after a restart
    if (verdict === 'valid') this.#journal.stage([{ key: `${this.#committee}/${at.height}/batch/${digest}`, value: batch }])
    return verdict
  }

  /** Vote as soon as a batch's time comes: the round may not last until the next `want`. A later one waits for that. */
  #wake(at: Joined, ms: number): void {
    if (ms >= this.#timing.wantMs || this.#earlyTimer !== null) return
    this.#earlyTimer = this.#clock.after(ms, () => {
      this.#earlyTimer = null
      if (this.#joined === at && at.certificate === null) this.#votes.poke()
    })
  }

  /** Sign a step the engine committed to and tell the others. */
  #say(step: AgreementStep): AgreeingVote {
    const at = this.#at(step), answer = step.answer === null ? null : bytesToHex(step.answer)
    if (at === null) throw new Error('COMMITTEE_HEIGHT_LEFT')
    const batch = step.step === 'propose' ? at.batches.get(answer!) ?? null : null
    if (step.step === 'propose' && batch === null) throw new Error('COMMITTEE_BATCH_MISSING')
    const word = { kind: KIND[step.step], height: at.height, round: step.try, member: this.#self, answer, backed: step.step === 'propose' ? step.backed : null, batch }
    const known = this.#held.get(idOf(this.#committee, word)), m = known ?? signBatchMessage(this.#committee, this.#options.signer.signingSeed, word, this.#keys[this.#self])
    this.#hold(m)
    if (batch !== null) this.#options.host.proposed?.(batch)
    this.#options.host.send(encodeBatchMessage(this.#committee, m))
    return this.#voteOf(at, m)
  }

  async #decide(question: VoteQuestion, { answer, try: round, votes }: AgreedAnswer): Promise<void> {
    const at = this.#at(question), batch = at?.batches.get(bytesToHex(answer)), precommits = votes.map(id => this.#held.get(bytesToHex(id)))
    if (at === null) return
    if (batch === undefined || precommits.some(m => m === undefined)) throw new Error('COMMITTEE_DECISION_UNPROVEN')
    at.certificate = { v: 1, logId: this.#options.logId, domain: this.#options.domain, batch, proof: encodeQuorumProof('bft-qc', precommits as BatchMessage[], round) }
    this.#wantTimer?.()
    this.#wantTimer = null
    await this.#options.host.decided(at.certificate)
  }
}
