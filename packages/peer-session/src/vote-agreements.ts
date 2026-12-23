/**
 * What first votes leave open, agreed on by the same voters (docs/ENTRY_FORMAT.md §11, `agree/n`).
 * Malachite's messages are parts of ordinary votes here: they travel, are kept and are proved like
 * every other vote, and one vote carries the steps of all questions that have one at the time.
 *
 * The voters come with each question (`SignerSegment`) and may be others for the next one; nobody is named beforehand,
 * and each takes a turn to propose. Who is no voter in a question sees its answer by the precommits
 * alone, and never loads the engine.
 *
 * A session tells it nothing but votes it has checked and stored (`receive`). A vote is somebody's
 * word on several questions, so each step counts by whether its author is a voter in that one.
 */
import { bytesToHex, compareBytes, hexToBytes, sha256Sync } from '@chronolog/canonical'
import { encodeKernelCbor, type AgreementStep, type VoteQuestion } from '@chronolog/kernel'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import type { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { Agreement, agreementPlace, agreementQuorum, ROUND_WINDOW, sameWord, systemClock, type AgreementKind, type AgreementMessage, type AgreementTiming, type AnswerVerdict, type CommitteeClock } from './agreement.js'
import { signerWeight, voteWeight, type SignerSegment } from './log-anchors.js'

/** A vote that is its author's, as far as an agreement goes. */
export interface AgreeingVote {
  readonly id: Uint8Array
  readonly by: Uint8Array
  readonly agreements: readonly AgreementStep[]
}

/** An answer with the first votes that allow it; `throughMs` is null in a topic's history. */
export interface AnswerProposal {
  readonly answer: Uint8Array
  readonly votes: readonly Uint8Array[]
  readonly throughMs: number | null
}

export interface AgreedAnswer {
  readonly answer: Uint8Array
  readonly try: number
  /** The votes with the precommits that decide: enough for anybody (`agreedBy`). */
  readonly votes: readonly Uint8Array[]
  /** Up to when the closing goes; null in a topic's history. */
  readonly throughMs: number | null
}

export interface VoteAgreementsHost {
  /** Every vote held with a step on `question`. They have to be there again after a restart. */
  votes(question: VoteQuestion): Iterable<AgreeingVote>
  /** An answer that the first votes held allow, or null while they allow none. */
  propose(question: VoteQuestion): AnswerProposal | null | Promise<AnswerProposal | null>
  /**
   * Judge a proposal by the votes it names, so that all judge alike, but for what is dated ahead of the
   * own clock. `invalid` holds for this try, and a later one asks again. `wait` while
   * something for that is missing: the host asks for it, first of all `by`, who has to have it. It is
   * asked again on `poke`, and by itself after `askMs`, then after twice as long, up to an hour. When
   * the try ends this voter says "none in this try", and the next one proposes. So what never comes
   * holds up nothing else, and with enough others who can judge not even this question.
   */
  judge(question: VoteQuestion, proposal: AnswerProposal, by: Uint8Array): AnswerVerdict | Promise<AnswerVerdict>
  /** Make one vote of these steps, store it for good and send it. The answer is its id. */
  vote(steps: readonly AgreementStep[]): Promise<Uint8Array>
  /**
   * See that the others get these votes, with the entries they name: a proposal rests on them, or they
   * made something final here. Somebody may have shown them to this device alone.
   */
  handOn(votes: readonly Uint8Array[]): void | Promise<void>
  /** May be called again after a restart, until `forget`. */
  agreed(question: VoteQuestion, answer: AgreedAnswer): void | Promise<void>
  /** `by` gave two answers in one step: its votes prove it. */
  lied?(question: VoteQuestion, by: Uint8Array, votes: readonly [Uint8Array, Uint8Array]): void
}

export interface VoteAgreementsOptions {
  /** The domain that is voted on; the journal is one for all of a log. */
  readonly domain: string
  /** This device's own id as a voter. */
  readonly self: Uint8Array
  /** Asked for once, when this device is a voter in an open question. */
  readonly engine: () => Promise<ProtocolEngineFactory>
  readonly journal: ProtocolStepJournal
  readonly host: VoteAgreementsHost
  readonly clock?: CommitteeClock
  readonly timing?: Partial<VoteAgreementTiming>
}

export interface VoteAgreementStatus {
  /** `watching`: this device is no voter in it. `stopped`: it gives no more steps here (`error`), and waits for the others' answer. */
  readonly phase: 'watching' | 'deciding' | 'stopped' | 'agreed'
  readonly try: number | null
  readonly error: string | null
}

/** `proposeMs` is what a voter gets of whom nothing is known yet; after that see `Pace`. */
export interface VoteAgreementTiming extends AgreementTiming {
  /** When a proposal that can't be judged yet is looked at again first. */
  readonly askMs: number
}
const DEFAULT_TIMING: VoteAgreementTiming = { proposeMs: 3_000, voteMs: 1_000, roundMs: 500, askMs: 1_000 }
const MAX_ASK_MS = 60 * 60_000
const LEAST_WAIT_MS = 500, MOST_WAIT_MS = 6_000

/**
 * How long each voter gets for its proposal: half as much again as its last ones took here. So one on
 * a slow line gets through, and one that says nothing holds up less each time. Devices may wait for
 * different times: that costs a try at most, and never changes an answer.
 */
class Pace {
  readonly #ms = new Map<string, number>()
  readonly #first: number
  constructor(first: number) { this.#first = first }
  of(by: string): number { return this.#ms.get(by) ?? this.#first }
  /** Its proposal came `ms` after this device began to wait, also if that was too late. */
  took(by: string, ms: number): void { this.#set(by, Math.max(1.5 * ms, 0.75 * this.of(by))) }
  silent(by: string): void { this.#set(by, this.of(by) / 2) }
  #set(by: string, ms: number): void { this.#ms.set(by, Math.round(Math.min(MOST_WAIT_MS, Math.max(LEAST_WAIT_MS, ms)))) }
}
/** Steps in one vote; more go into the next one. */
const MAX_STEPS = 256
/** Precommits of one voter that are counted at once: a liar can give any number. */
const MAX_WORDS = 1_024
/** Closings heard of with one digest. */
const MAX_PROPOSALS = 1_024

const STEP = { proposal: 'propose', prevote: 'prevote', precommit: 'precommit' } as const
const KIND: Readonly<Record<AgreementStep['step'], AgreementKind>> = { propose: 'proposal', prevote: 'prevote', precommit: 'precommit' }

/** A step as the engine's caller carries it. */
interface Heard extends AgreementMessage {
  /** The vote it stands in. */
  readonly vote: string
  readonly proposal: HeardProposal | null
}
interface HeardProposal extends AnswerProposal { readonly by: Uint8Array }
interface StoredProposal { readonly votes: readonly string[]; readonly throughMs: number | null }

interface Open {
  readonly key: string
  readonly question: VoteQuestion
  readonly voters: SignerSegment
  readonly places: ReadonlyMap<string, number>
  readonly count: PrecommitCount
  agreement: Agreement<Heard> | null
  /** Proposals found valid, by their answer. An answer that some first votes allow stays allowed. */
  readonly valid: Map<string, HeardProposal>
  /** The proposal the engine is about to ask for. */
  asked: HeardProposal | null
  askTimer: (() => void) | null
  /** How often it looked again since something came. */
  asks: number
  /** For closings, every proposal heard by its answer and its vote. */
  readonly proposals: Map<string, Map<string, HeardProposal>>
  /** Enough precommits are in for it. */
  decided: { readonly answer: string; readonly round: number; readonly votes: readonly Uint8Array[] } | null
  /** The voter that proposes first; the next ones follow in turn. */
  readonly first: number
  /** When this device began to wait for the proposal of each try, and the tries whose proposal came. */
  readonly waiting: Map<number, number>
  readonly proposed: Set<number>
  /** A step was too far ahead to be kept; the host still has it. */
  dropped: boolean
  /** The waiting proposals (`Agreement.unbacked`) for which the votes held were gone through. */
  sought: string | null
  agreed: AgreedAnswer | null
  error: string | null
}

/**
 * The voter that proposes first. With every place of a history the turn moves on by one, whoever
 * writes there: with a turn that hangs on the entries, their author could try out ids until a liar
 * is first, each time.
 */
export function firstToPropose(domain: string, q: VoteQuestion, voters: SignerSegment, turn: number): number {
  const start = sha256Sync(encodeKernelCbor(['chronolog/vote-turn/v1', domain, q.topic, q.from]))
  return (new DataView(start.buffer, start.byteOffset).getUint32(0) + turn) % voters.signers.length
}

/** The name of a question in this device's journal. */
export function questionKey(domain: string, q: VoteQuestion): string {
  return bytesToHex(sha256Sync(encodeKernelCbor(['chronolog/vote-question/v1', domain, q.topic, q.after, q.from])))
}
const sameQuestion = (a: VoteQuestion, b: VoteQuestion): boolean => a.topic === b.topic && a.from === b.from && compareBytes(a.after, b.after) === 0
const weightsOf = (voters: SignerSegment): number[] => voters.signers.map((_, i) => signerWeight(voters, i))
/** Those whose votes count. The others still weigh in what an answer needs, so nobody decides alone by stopping them. */
const placesOf = (voters: SignerSegment): Map<string, number> => new Map(voters.signers.map((id, i) => [id, i] as const).filter(([, i]) => voteWeight(voters, i) > 0))

/**
 * Precommits of one question. A voter who gives two answers in a try lies, and each counts for the
 * answer it names: others may have decided by the one this device heard second.
 */
class PrecommitCount {
  readonly #question: VoteQuestion
  readonly #weights: readonly number[]
  readonly #places: ReadonlyMap<string, number>
  readonly #quorum: number
  /** Every vote held, for precommits that aren't counted any more. */
  readonly #held: () => Iterable<AgreeingVote>
  /** The vote of each voter, by try and answer. */
  readonly #votes = new Map<string, Map<number, string>>()
  /** What each voter said, oldest first. */
  readonly #said: Set<string>[]
  readonly #forgotten = new Set<number>()
  constructor(question: VoteQuestion, weights: readonly number[], places: ReadonlyMap<string, number>, held: () => Iterable<AgreeingVote>) {
    this.#question = question
    this.#weights = weights
    this.#places = places
    this.#quorum = agreementQuorum(weights)
    this.#held = held
    this.#said = weights.map(() => new Set<string>())
  }
  /** The votes that decide, once this one completes them. */
  add(member: number, round: number, answer: string | null, vote: string): readonly string[] | null {
    if (answer === null) return null
    const key = `${round}/${answer}`, votes = this.#votes.get(key) ?? new Map<number, string>(), said = this.#said[member]!
    if (votes.has(member)) return null
    this.#votes.set(key, votes.set(member, vote))
    said.add(key)
    if (said.size > MAX_WORDS) {
      const oldest = said.values().next().value!, others = this.#votes.get(oldest)!
      said.delete(oldest)
      others.delete(member)
      if (others.size === 0) this.#votes.delete(oldest)
      this.#forgotten.add(member)
    }
    // Only liars say that much. If theirs could complete it, look at what is stored
    let missing = this.#quorum - this.#weightOf(votes.keys())
    if (missing > 0 && missing <= this.#weightOf([...this.#forgotten].filter(m => !votes.has(m)))) {
      for (const v of this.#held()) {
        const by = this.#places.get(bytesToHex(v.by))
        if (by === undefined || votes.has(by) || !v.agreements.some(s => s.step === 'precommit' && s.try === round && s.answer !== null && bytesToHex(s.answer) === answer && sameQuestion(s, this.#question))) continue
        votes.set(by, bytesToHex(v.id))
      }
      missing = this.#quorum - this.#weightOf(votes.keys())
    }
    if (missing > 0) return null
    const deciding: string[] = []
    let weight = 0
    for (const m of [...votes.keys()].sort((a, b) => a - b)) {
      if (weight >= this.#quorum) break
      deciding.push(votes.get(m)!)
      weight += this.#weights[m]!
    }
    return deciding
  }
  #weightOf(members: Iterable<number>): number {
    let weight = 0
    for (const m of members) weight += this.#weights[m]!
    return weight
  }
}

/** What `votes` agreed on for `question` among `voters`, or null: needs neither engine nor journal. */
export function agreedBy(question: VoteQuestion, voters: SignerSegment, votes: readonly AgreeingVote[]): Pick<AgreedAnswer, 'answer' | 'try' | 'votes'> | null {
  if (voters.from !== question.from || voters.signers.length === 0) return null
  const places = placesOf(voters), count = new PrecommitCount(question, weightsOf(voters), places, () => votes)
  for (const vote of votes) {
    const member = places.get(bytesToHex(vote.by))
    if (member === undefined) continue
    for (const step of vote.agreements) {
      if (step.step !== 'precommit' || !sameQuestion(step, question)) continue
      const deciding = count.add(member, step.try, step.answer === null ? null : bytesToHex(step.answer), bytesToHex(vote.id))
      if (deciding !== null) return { answer: step.answer!, try: step.try, votes: deciding.map(hexToBytes) }
    }
  }
  return null
}

/** One device's part in every open question of a domain. */
export class VoteAgreements {
  readonly #options: VoteAgreementsOptions
  readonly #host: VoteAgreementsHost
  readonly #clock: CommitteeClock
  readonly #timing: VoteAgreementTiming
  readonly #self: string
  readonly #open = new Map<string, Open>()
  readonly #pace: Pace
  #engine: Promise<ProtocolEngineFactory> | null = null
  /** Steps the engines committed to, for the next vote. */
  readonly #steps: AgreementStep[] = []
  #flushing = false
  #queue: Promise<void> = Promise.resolve()
  #error: string | null = null
  #closed = false

  constructor(options: VoteAgreementsOptions) {
    this.#options = options
    this.#host = options.host
    this.#clock = options.clock ?? systemClock
    this.#timing = { ...DEFAULT_TIMING, ...options.timing }
    this.#pace = new Pace(this.#timing.proposeMs)
    this.#self = bytesToHex(options.self)
  }

  /**
   * First votes leave `question` open among `voters`, the segment it names (by `authorId`, as hex).
   * Everybody has to give the same ones, in one order, and the same `turn`: how many places, or
   * closings, that history has already.
   */
  open(question: VoteQuestion, voters: SignerSegment, turn: number): void {
    const key = questionKey(this.#options.domain, question)
    if (this.#closed || this.#open.has(key)) return
    const { signers, from } = voters, weights = weightsOf(voters)
    if (from !== question.from || signers.length === 0 || signers.some((id, i) => i > 0 && signers[i - 1]! >= id) || weights.some(w => !Number.isSafeInteger(w) || w < 1)) {
      throw new Error('AGREEMENT_VOTERS: the voters of the question\'s segment, ascending, each with a positive weight')
    }
    if (!Number.isSafeInteger(turn) || turn < 0) throw new Error('AGREEMENT_TURN')
    const places = placesOf(voters)
    const o: Open = { key, question, voters, places, count: new PrecommitCount(question, weights, places, () => this.#host.votes(question)), agreement: null, valid: new Map(), asked: null, askTimer: null, asks: 0, proposals: new Map(), decided: null, first: firstToPropose(this.#options.domain, question, voters, turn), waiting: new Map(), proposed: new Set(), dropped: false, sought: null, agreed: null, error: null }
    this.#open.set(key, o)
    this.#enqueue(o, () => this.#begin(o))
  }

  /** A checked and stored vote, this device's own ones too. */
  receive(vote: AgreeingVote): void {
    if (vote.agreements.length === 0) return
    this.#enqueue(null, () => this.#take(vote))
  }

  /** First votes, entries or a topic's state arrived: what waited for one may go on. */
  poke(): void {
    for (const o of this.#open.values()) this.#enqueue(o, () => { o.asks = 0; return this.#again(o) })
  }

  /** What `question` was asked for stands in the log for good, and it is never opened again: its record goes. */
  forget(question: VoteQuestion): Promise<void> {
    const key = questionKey(this.#options.domain, question)
    return new Promise((resolve, reject) => {
      this.#enqueue(null, async () => {
        try {
          this.#leave(this.#open.get(key))
          this.#open.delete(key)
          await this.#drop(key, false)
          resolve()
        } catch (err) { reject(err instanceof Error ? err : new Error(String(err))) }
      })
    })
  }

  status(question: VoteQuestion): VoteAgreementStatus | null {
    const o = this.#open.get(questionKey(this.#options.domain, question))
    if (o === undefined) return null
    const error = o.error ?? this.#error ?? o.agreement?.full ?? null
    return { phase: o.agreed !== null ? 'agreed' : error !== null ? 'stopped' : o.places.has(this.#self) ? 'deciding' : 'watching', try: o.agreed?.try ?? o.agreement?.round ?? null, error }
  }

  /** Resolves when everything given so far is dealt with. */
  async settled(): Promise<void> {
    for (let last = null as Promise<void> | null; last !== this.#queue;) { last = this.#queue; await last }
  }

  close(): void {
    this.#closed = true
    for (const o of this.#open.values()) this.#leave(o)
  }

  async #again(o: Open): Promise<void> {
    await this.#settle(o)
    o.agreement?.retry()
    await o.agreement?.run()
    this.#askLater(o)
  }

  /** What was asked for may be here without anybody saying so. */
  #askLater(o: Open): void {
    if (o.askTimer !== null || (o.agreement?.waiting !== true && (o.decided === null || o.agreed !== null))) return
    o.askTimer = this.#clock.after(Math.min(MAX_ASK_MS, this.#timing.askMs * 2 ** o.asks++), () => {
      o.askTimer = null
      this.#enqueue(o, () => this.#again(o))
    })
  }

  // --- Steps, one after another ---

  /** What fails in one question stops that one. What fails outside of any may concern all, as the journal does. */
  #enqueue(o: Open | null, run: () => Promise<void>): void {
    this.#queue = this.#queue.then(async () => {
      if (this.#closed || (o !== null && (o.error !== null || this.#open.get(o.key) !== o))) return
      try { await run() } catch (err) { this.#failed(o, err) }
      this.#flushSoon()
    })
  }

  #failed(o: Open | null, err: unknown): void {
    const message = err instanceof Error ? err.message : String(err)
    // Another process has the journal, it is damaged, or what was written is unknown: voting again could contradict it
    if (o === null || /^CONSENSUS_(FENCED|JOURNAL|SAFETY|CORE_|SIGNED_ELSEWHERE)/u.test(message)) {
      this.#error = message
      this.#steps.length = 0
      for (const each of this.#open.values()) this.#leave(each)
      return
    }
    o.error = message
    this.#leave(o)
  }

  #leave(o: Open | undefined): void {
    o?.agreement?.close()
    o?.askTimer?.()
    if (o !== undefined) { o.agreement = null; o.askTimer = null }
  }

  async #begin(o: Open): Promise<void> {
    const journal = this.#options.journal
    // Agreed before a restart: the votes that show it are still there, and nothing is said any more
    if (!o.places.has(this.#self) || await journal.get(`agree/${o.key}/agreed`) !== null) { await this.#catchUp(o); return }
    this.#engine ??= this.#options.engine()
    const engine = await this.#engine.catch((err: unknown) => { this.#engine = null; throw err })
    const stored = `agree/${o.key}/valid/`
    for (const { key, value } of await journal.entries<StoredProposal>(stored)) o.valid.set(key.slice(stored.length), { answer: hexToBytes(key.slice(stored.length)), votes: value.votes.map(hexToBytes), throughMs: value.throughMs, by: this.#options.self })
    const self = o.places.get(this.#self)!, agreement = await Agreement.open<Heard>({
      engine, journal, key: `agree/${o.key}`, weights: weightsOf(o.voters), self,
      first: o.first, clock: this.#clock, timing: this.#timing,
      enter: step => { this.#enqueue(o, step) },
      hooks: {
        propose: async () => {
          const own = await this.#host.propose(o.question)
          o.asked = own === null ? null : { ...own, by: this.#options.self }
          return own === null ? null : bytesToHex(own.answer)
        },
        judge: answer => this.#judge(o, answer),
        keep: m => { if (m.proposal !== null) o.asked = m.proposal; return Promise.resolve() },
        proof: m => ({ vote: m.vote }),
        read: (m, proof) => ({ ...m, vote: proof['vote'] as string, proposal: m.kind === 'proposal' ? o.valid.get(m.answer!) ?? null : null }),
        // The vote was checked before it came here, and the journal holds only what came
        holds: () => true,
        say: m => {
          // Said before a restart already
          const said = own.get(agreementPlace(m))
          if (said !== undefined && sameWord(said, m)) return said
          const step = this.#stepOf(o, m)
          this.#steps.push(step)
          if (step.step === 'propose') {
            // A liar may have shown the prevotes it rests on to this device alone
            const prevotes = step.backed === null ? [] : agreement.prevotes(step.backed, m.answer!).map(p => hexToBytes(p.vote))
            this.#enqueue(o, async () => { await this.#host.handOn([...step.votes, ...prevotes]) })
          }
          return null
        },
        waitFor: (round, member) => {
          if (!o.waiting.has(round)) o.waiting.set(round, this.#clock.now())
          return this.#pace.of(o.voters.signers[member]!)
        },
        silent: (_, member) => { this.#pace.silent(o.voters.signers[member]!) },
        // `#take` counts precommits for voters and others alike
        decided: () => Promise.resolve(),
      },
    })
    o.agreement = agreement
    const own = new Map<string, Heard>()
    for (const vote of this.#host.votes(o.question)) {
      if (bytesToHex(vote.by) !== this.#self) continue
      for (const step of vote.agreements) {
        if (!sameQuestion(step, o.question)) continue
        const m = this.#heard(vote, step, self)
        own.set(agreementPlace(m), m)
      }
    }
    await agreement.begin()
    // Before anything goes out: a vote of its own that this journal doesn't know stops it (`#hear`)
    await this.#catchUp(o)
    await agreement.run()
    this.#askLater(o)
  }

  /** Everything the log already has on it. */
  async #catchUp(o: Open): Promise<void> {
    o.dropped = false
    for (const vote of [...this.#host.votes(o.question)]) for (const step of vote.agreements) if (sameQuestion(step, o.question)) await this.#hear(o, vote, step)
  }

  async #judge(o: Open, answer: string): Promise<AnswerVerdict> {
    if (o.valid.has(answer)) return 'valid'
    const proposal = o.asked
    if (proposal === null || bytesToHex(proposal.answer) !== answer) return 'invalid'
    const verdict = await this.#host.judge(o.question, proposal, proposal.by)
    if (verdict !== 'valid') return verdict
    // Whoever is locked on it may have to propose it again, after a restart too
    await this.#options.journal.write([{ key: `agree/${o.key}/valid/${answer}`, value: { votes: proposal.votes.map(bytesToHex), throughMs: proposal.throughMs } satisfies StoredProposal }])
    o.valid.set(answer, proposal)
    return 'valid'
  }

  #stepOf(o: Open, m: AgreementMessage): AgreementStep {
    const at = { ...o.question, try: m.round }, answer = m.answer === null ? null : hexToBytes(m.answer)
    if (m.kind !== 'proposal') return { ...at, step: STEP[m.kind], answer }
    const proposal = o.valid.get(m.answer!)
    if (proposal === undefined) throw new Error('AGREEMENT_PROPOSAL_MISSING')
    return { ...at, step: 'propose', answer: proposal.answer, backed: m.backed, votes: proposal.votes, throughMs: proposal.throughMs }
  }

  #heard(vote: AgreeingVote, step: AgreementStep, member: number): Heard {
    const answer = step.answer === null ? null : bytesToHex(step.answer), at = { round: step.try, member, answer, vote: bytesToHex(vote.id) }
    return step.step === 'propose'
      ? { ...at, kind: 'proposal', backed: step.backed, proposal: { answer: step.answer, votes: step.votes, throughMs: step.throughMs, by: vote.by } }
      : { ...at, kind: KIND[step.step], backed: null, proposal: null }
  }

  // --- Votes in ---

  async #take(vote: AgreeingVote): Promise<void> {
    const touched = new Set<Open>()
    for (const step of vote.agreements) {
      const o = this.#open.get(questionKey(this.#options.domain, step))
      if (o === undefined) continue
      if (step.step === 'propose') this.#proposed(o, bytesToHex(vote.by), step.try)
      await this.#hear(o, vote, step)
      touched.add(o)
    }
    for (const o of touched) await this.#step(o)
  }

  /** A proposal came, perhaps after its try, or after others had settled the question. */
  #proposed(o: Open, by: string, round: number): void {
    const { signers } = o.voters
    if (signers[(o.first + round) % signers.length] !== by || o.proposed.has(round) || round > (o.agreement?.round ?? 0) + 4 * ROUND_WINDOW) return
    o.proposed.add(round)
    this.#pace.took(by, this.#clock.now() - (o.waiting.get(round) ?? this.#clock.now()))
  }

  async #step(o: Open): Promise<void> {
    if (o.agreement === null) { this.#askLater(o); return }
    try {
      const before = o.agreement.round
      await o.agreement.run()
      // What was too far ahead may be in reach now
      if (o.dropped && o.agreement !== null && o.agreement.round !== before) { await this.#catchUp(o); await o.agreement?.run() }
      // Prevotes held for another answer than their author's first one
      const unbacked = o.agreement?.unbacked ?? null
      if (unbacked !== o.sought) {
        o.sought = unbacked
        if (unbacked !== null) { await this.#catchUp(o); await o.agreement?.run() }
      }
      this.#askLater(o)
    } catch (err) { this.#failed(o, err) }
  }

  async #hear(o: Open, vote: AgreeingVote, step: AgreementStep): Promise<void> {
    const member = o.places.get(bytesToHex(vote.by))
    // A voter of another segment has no say here
    if (member === undefined || o.agreed !== null) return
    const m = this.#heard(vote, step, member), known = o.agreement?.at(agreementPlace(m))
    if (known !== undefined && !sameWord(known, m) && known.vote !== m.vote) this.#host.lied?.(o.question, vote.by, [hexToBytes(known.vote), vote.id])
    if (m.proposal !== null && o.question.topic === null) {
      const heard = o.proposals.get(m.answer!) ?? new Map<string, HeardProposal>()
      if (heard.size < MAX_PROPOSALS) o.proposals.set(m.answer!, heard.set(m.vote, m.proposal))
    }
    if (m.kind === 'precommit') {
      const votes = o.count.add(member, m.round, m.answer, m.vote)
      if (votes !== null) o.decided ??= { answer: m.answer!, round: m.round, votes: votes.map(hexToBytes) }
    }
    if (o.decided !== null) {
      await this.#settle(o)
      if (o.agreed !== null) return
    }
    if (o.agreement === null || (known !== undefined && sameWord(known, m))) return
    if (m.round > (o.agreement.round ?? 0) + 4 * ROUND_WINDOW) { o.dropped = true; return }
    // This key said something here that this journal doesn't know: it is an old copy, or the key is in use twice
    if (member === o.places.get(this.#self) && !o.agreement.committed(m)) throw new Error('CONSENSUS_SIGNED_ELSEWHERE')
    o.agreement.offer(m)
  }
  /** Enough precommits: final here. This device says nothing more on it, and sees that the others can know it too. */
  async #settle(o: Open): Promise<void> {
    if (o.decided === null || o.agreed !== null) return
    const { answer, round, votes } = o.decided, throughMs = o.question.topic === null ? await this.#throughOf(o, answer) : null
    if (o.question.topic === null && throughMs === null) return
    o.agreed = { answer: hexToBytes(answer), try: round, votes, throughMs }
    this.#leave(o)
    for (let i = this.#steps.length - 1; i >= 0; i--) if (sameQuestion(this.#steps[i]!, o.question)) this.#steps.splice(i, 1)
    if (o.places.has(this.#self)) {
      await this.#options.journal.write([{ key: `agree/${o.key}/agreed`, value: answer }])
      await this.#drop(o.key, true)
    }
    await this.#host.handOn(votes)
    await this.#host.agreed(o.question, o.agreed)
  }

  /** Up to when the closing with this digest goes. A proposal can say so wrongly, thus only one that holds counts. */
  async #throughOf(o: Open, answer: string): Promise<number | null> {
    const known = o.valid.get(answer)
    if (known !== undefined) return known.throughMs
    for (const proposal of o.proposals.get(answer)?.values() ?? []) if (await this.#host.judge(o.question, proposal, proposal.by) === 'valid') return proposal.throughMs
    return null
  }

  async #drop(key: string, keepAgreed: boolean): Promise<void> {
    const journal = this.#options.journal, old = (await journal.entries(`agree/${key}/`)).filter(e => !keepAgreed || e.key !== `agree/${key}/agreed`)
    if (await journal.get(`agree/${key}/core`) !== null) old.push({ key: `agree/${key}/core`, value: null })
    const keys = [...new Set(old.map(e => e.key))]
    for (let i = 0; i < keys.length; i += 100) await journal.write(keys.slice(i, i + 100).map(k => ({ key: k, value: null })))
  }

  // --- Votes out ---

  /** One vote for all that is to say once the steps before it are done. */
  #flushSoon(): void {
    if (this.#flushing || this.#steps.length === 0) return
    this.#flushing = true
    this.#enqueue(null, async () => {
      this.#flushing = false
      const agreements = this.#steps.splice(0, MAX_STEPS)
      if (agreements.length > 0 && this.#error === null) await this.#take({ id: await this.#host.vote(agreements), by: this.#options.self, agreements })
    })
  }
}
