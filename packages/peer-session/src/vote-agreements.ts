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
 *
 * All a voter ever says on a question goes through here, its first vote too (`first`): one journal
 * holds it before it goes out. That journal can be lost, or come back from an old copy. So after every
 * start the voter first asks the others what they have of it (`askOwn`).
 */
import { bytesToHex, compareBytes, hexToBytes, sameStep, sha256Sync, type StepName } from '@chronolog/canonical'
import { byStep, encodeKernelCbor, HISTORY_START, overClosing, type AgreementStep, type TopicPlace, type VoteQuestion } from '@chronolog/kernel'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import type { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { Agreement, agreementPlace, agreementQuorum, ROUND_WINDOW, sameWord, systemClock, type AgreementKind, type AgreementMessage, type AgreementTiming, type AnswerVerdict, type CommitteeClock } from './agreement.js'
import { signerWeight, voteWeight, type SignerSegment } from './log-anchors.js'

/** A vote that is its author's, as far as an agreement goes. */
export interface AgreeingVote {
  readonly id: Uint8Array
  readonly by: Uint8Array
  /** Its author's first words on what comes in some places. */
  readonly places: readonly TopicPlace[]
  readonly agreements: readonly AgreementStep[]
}

/** An answer with the first votes that allow it, none for a question `byStep`; `throughMs` is null in a topic's history. */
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

/**
 * What shows that the voters of a newer segment have the say: the closing by which those before ended
 * theirs, or the one that everything under a step goes on from (`byStep`). Without it two sets of
 * voters could each answer for the same time.
 */
export interface SegmentShown {
  /** Those who agreed on it, whom this device follows already. */
  readonly voters: SignerSegment<string>
  readonly question: VoteQuestion
  /** `null`: a step came before anything was closed, so its voters begin where the log's first ones did. */
  readonly closing: { readonly throughMs: number; readonly count: number; readonly root: Uint8Array } | null
  readonly votes: readonly AgreeingVote[]
}

/** What a call here throws or rejects with stops nothing: it is tried again. */
export interface VoteAgreementsHost {
  /** Every vote held with a first word or a step on `question`. They have to be there again after a restart. */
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
  /** Make votes of these words, in a log one after the last one of its chain. Store them for good, send them and return them. If this fails, the voter says nothing more until a restart. */
  vote(said: { readonly places: readonly TopicPlace[]; readonly agreements: readonly AgreementStep[] }): Promise<readonly AgreeingVote[]>
  /**
   * Ask everybody who holds this log for the votes of this voter since the last closing. Store what is
   * missing here and give it to `receive`. Then say with `heard` who answered, those too that had
   * nothing new. Whoever is silent is asked again, until `close`.
   */
  askOwn(heard: (by: Uint8Array) => void): void
  /**
   * This voter's journal was lost, or is an old copy. Write an entry of its own with this random
   * number, unless it is there. The answer is whether what `question` comes after includes that entry:
   * then it was made after the loss, and this voter can't have said anything on it before. Without this
   * a voter without its journal stays silent for good, and needs a new key.
   */
  after?(number: string, question: VoteQuestion): boolean
  /**
   * See that the others get these votes, with the entries they name: a proposal rests on them, or they
   * made something final here. Somebody may have shown them to this device alone. Done once they are
   * on their way for sure: until then it is asked again.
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
  /** The segment this device starts from: the log's first one, or that of the checkpoint it took. Others follow (`follow`). */
  readonly voters: SignerSegment<string>
  /** The step under which those have the say, `NO_STEP` before the log's first one. */
  readonly under: StepName
  /** Asked for once, when this device is a voter in an open question. */
  readonly engine: () => Promise<ProtocolEngineFactory>
  readonly journal: ProtocolStepJournal
  readonly host: VoteAgreementsHost
  readonly clock?: CommitteeClock
  readonly timing?: Partial<VoteAgreementTiming>
}

export interface VoteAgreementStatus {
  /** `watching`: this device is no voter in it. `asking`: it hasn't heard yet what it said here before (`askOwn`). `lost`: its journal is, and it may have said something here (`after`). `stopped`: it gives no more steps here (`error`), and waits for the others' answer. */
  readonly phase: 'watching' | 'asking' | 'lost' | 'deciding' | 'stopped' | 'agreed'
  readonly try: number | null
  readonly error: string | null
}

/** `proposeMs` is what a voter gets of whom nothing is known yet, and `voteMs` the most that the rest of a step's votes get; after that see `Pace`. */
export interface VoteAgreementTiming extends AgreementTiming {
  /** When a proposal that can't be judged yet is looked at again first. */
  readonly askMs: number
}
const DEFAULT_TIMING: VoteAgreementTiming = { proposeMs: 3_000, voteMs: 1_000, roundMs: 500, askMs: 1_000 }
const MAX_ASK_MS = 60 * 60_000
const LEAST_WAIT_MS = 500, MOST_WAIT_MS = 6_000
/**
 * How long a voter waits after a start before it speaks, while the others say what it said before. It takes
 * more than two thirds of the weight, its own included, and nothing gets agreed with less. Where that is
 * everybody, as in a log of three, more than half are enough for a first word after `FEWER_MS`:
 * such a log goes on by first words while one is away, and has nobody to spare for a liar or an old
 * copy anyway. Whoever has enough weight alone still waits `ALONE_MS` for somebody who holds the log.
 */
const FEWER_MS = 30_000, ALONE_MS = 5_000

/**
 * How long each voter gets for its proposal, by how long after this device's own first word on a place
 * its word came. Those come in every place, proposals only where first votes leave something open. A
 * proposal needs the way there and back, since its proposer has to have the others' votes, and gets
 * half as much again.
 *
 * Nobody gets more than three times what the middle one of the voters needs. Fewer than a third lie, so the
 * middle one is no slower than some honest one, and a liar that is always just in time holds up a
 * place no longer than that. An honest one on a much slower line then has to leave it to the others.
 * Devices may wait for different times: that costs a try at most, and never changes an answer.
 * Should all lines get slow at once, the waits grow with each try.
 */
class Pace {
  readonly #ms = new Map<string, number>()
  /** How many of its turns to propose went by in silence since its last proposal. */
  readonly #silent = new Map<string, number>()
  readonly #first: number
  readonly #self: string
  constructor(first: number, self: string) { this.#first = first; this.#self = self }
  /** `by` needed `ms` for its first word. */
  took(by: string, ms: number): void { this.#ms.set(by, clamped(3 * ms)) }
  silent(by: string): void { this.#silent.set(by, (this.#silent.get(by) ?? 0) + 1) }
  /** A proposal came, however late. */
  proposed(by: string): void { this.#silent.delete(by) }
  /** This device gives itself the most there is: whether it is quick enough is for the others to say. */
  for(by: string, voters: SignerSegment<string>): number { return by === this.#self ? clamped(2 * this.middle(voters)) : clamped(Math.min(this.#of(by), 2 * this.middle(voters)) / 2 ** (this.#silent.get(by) ?? 0)) }
  /** What at least half of the weight gets by with. */
  middle(voters: SignerSegment<string>): number {
    const waits = voters.signers.map((id, i) => ({ ms: this.#of(id), weight: signerWeight(voters, i) })).sort((a, b) => a.ms - b.ms)
    let left = waits.reduce((sum, w) => sum + w.weight, 0) / 2
    for (const w of waits) if ((left -= w.weight) <= 0) return w.ms
    return this.#first
  }
  #of(by: string): number { return this.#ms.get(by) ?? this.#first }
}
const clamped = (ms: number): number => Math.round(Math.min(MOST_WAIT_MS, Math.max(LEAST_WAIT_MS, ms)))
/** In the journal: the random number of the entry this voter wrote after it lost what it had said. */
const LOST = 'lost'
/** For a new journal under a key that may have voted already. */
export const lostJournal = (): { readonly records: readonly { readonly key: string; readonly value: string }[] } => ({ records: [{ key: LOST, value: randomNumber() }] })
const randomNumber = (): string => bytesToHex(globalThis.crypto.getRandomValues(new Uint8Array(32)))
const SIGNED_ELSEWHERE = 'CONSENSUS_SIGNED_ELSEWHERE'
/** Words in one vote; more go into the next one. */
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
  readonly voters: SignerSegment<string>
  readonly places: ReadonlyMap<string, number>
  readonly count: PrecommitCount
  agreement: Agreement<Heard> | null
  /** Proposals found valid, by their answer. An answer that some first votes allow stays allowed. */
  readonly valid: Map<string, HeardProposal>
  /** This voter knew an answer that the first votes allow. */
  able: boolean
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
  /** A step was too far ahead to be kept; the host still has it. */
  dropped: boolean
  /** How many answers were named (`Agreement.named`) when the votes held were last gone through for second words. */
  named: number
  agreed: AgreedAnswer | null
  /** Why this voter can't speak yet: its voters haven't said what it said before, or it lost that. */
  silent: 'asking' | 'lost' | null
  error: string | null
  /** What has to get through and is to be tried again (`#insist`). */
  readonly insisting: Set<() => void>
}

/** What waits until this voter knows what it said before a start. */
interface Unsure { readonly voters: SignerSegment<string>; readonly first: boolean; readonly go: () => void }

/**
 * The voter that proposes first. With every place of a history the turn moves on by one, whoever
 * writes there: with a turn that hangs on the entries, their author could try out ids until a liar
 * is first, each time.
 */
export function firstToPropose(domain: string, q: VoteQuestion, voters: SignerSegment<string>, turn: number): number {
  const start = sha256Sync(encodeKernelCbor(['chronolog/vote-turn/v1', domain, q.topic, q.from]))
  return (new DataView(start.buffer, start.byteOffset).getUint32(0) + turn) % voters.signers.length
}

/** The name of a question in this device's journal. */
export function questionKey(domain: string, q: VoteQuestion): string {
  return bytesToHex(sha256Sync(encodeKernelCbor(['chronolog/vote-question/v1', domain, q.under.number, q.under.hash, q.topic, q.after, q.from])))
}
const sameQuestion = (a: VoteQuestion, b: VoteQuestion): boolean => a.topic === b.topic && a.from === b.from && compareBytes(a.after, b.after) === 0 && sameStep(a.under, b.under)
/** Voters by the step that they have the say under and their start; 0 for whom the step itself names. */
const segmentKey = (under: StepName, from: number): string => `${under.number}-${under.hash}/${from}`
const sameVoters = (a: SignerSegment<string>, b: SignerSegment<string>): boolean => a === b || a.from === b.from && a.signers.join() === b.signers.join() && weightsOf(a).join() === weightsOf(b).join()
const weightsOf = (voters: SignerSegment<string>): number[] => voters.signers.map((_, i) => signerWeight(voters, i))
/** Those whose votes count. The others still weigh in what an answer needs, so nobody decides alone by stopping them. */
const placesOf = (voters: SignerSegment<string>): Map<string, number> => new Map(voters.signers.map((id, i) => [id, i] as const).filter(([, i]) => voteWeight(voters, i) > 0))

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

/** Take the first words given under `under` out of `words`, at most `count`. */
function takeUnder<T extends VoteQuestion>(words: T[], under: StepName, count: number): T[] {
  const taken: T[] = [], left: T[] = []
  for (const w of words) (taken.length < count && sameStep(w.under, under) ? taken : left).push(w)
  words.splice(0, words.length, ...left)
  return taken
}

/** What `votes` agreed on for `question` among `voters`, or null: needs neither engine nor journal. */
export function agreedBy(question: VoteQuestion, voters: SignerSegment<string>, votes: readonly AgreeingVote[]): Pick<AgreedAnswer, 'answer' | 'try' | 'votes'> | null {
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
  /** First words, and steps the engines committed to, for the next vote. */
  readonly #places: TopicPlace[] = []
  readonly #steps: AgreementStep[] = []
  /** The segments whose voters have the say (`segmentKey`). */
  readonly #segments = new Map<string, SignerSegment<string>>()
  /** When it began to ask the others what it said before, who answered, and what waits for that. */
  #askedMs: number | null = null
  readonly #heardFrom = new Set<string>()
  readonly #unsure = new Set<Unsure>()
  readonly #unsureTimers: (() => void)[] = []
  /** When it gave its first word on each place, until `forget`. */
  readonly #saidMs = new Map<string, number>()
  /** Its votes since the start. */
  readonly #mine = new Set<string>()
  #flushing = false
  #queue: Promise<void> = Promise.resolve()
  #error: string | null = null
  #closed = false

  constructor(options: VoteAgreementsOptions) {
    this.#options = options
    this.#host = options.host
    this.#clock = options.clock ?? systemClock
    this.#timing = { ...DEFAULT_TIMING, ...options.timing }
    this.#self = bytesToHex(options.self)
    this.#pace = new Pace(this.#timing.proposeMs, this.#self)
    this.#segments.set(segmentKey(options.under, options.voters.from), options.voters)
  }

  /**
   * `under` names these voters, by a step this device has checked (`NO_STEP`: the log's start does). They
   * answer the questions `byStep`: where everything under it goes on, and what the next step is. They
   * have no say on anything else until the first of them is agreed and shown (`follow`).
   */
  named(under: StepName, voters: SignerSegment<string>): void {
    const key = segmentKey(under, 0), known = this.#segments.get(key)
    if (voters.from !== 0 || (known !== undefined && !sameVoters(known, voters))) throw new Error('AGREEMENT_SEGMENT: a step names its voters once, whatever the time')
    this.#segments.set(key, voters)
  }

  /**
   * From `voters.from` on these have the say. They begin right behind a closing, and this refuses them
   * until it is shown who agreed on that one.
   */
  follow(voters: SignerSegment<string>, shown: SegmentShown): void {
    const { question, closing } = shown, { under } = question, before = this.#segments.get(segmentKey(under, shown.voters.from)), agreed = agreedBy(question, shown.voters, shown.votes)
    const answer = closing === null ? HISTORY_START : overClosing(closing.throughMs, closing.count, closing.root), from = closing === null ? this.#options.voters.from : closing.throughMs + 1
    if (before === undefined || !sameVoters(before, shown.voters) || question.topic !== null || voters.from <= before.from || voters.from !== from || agreed === null || compareBytes(agreed.answer, answer) !== 0 ||
      // Whom a step names begin themselves
      (byStep(question) && !sameVoters({ ...before, from }, voters))) {
      throw new Error('AGREEMENT_SEGMENT: new voters begin only behind a closing by the ones before, up to where they start')
    }
    this.#segments.set(segmentKey(under, voters.from), voters)
  }

  #checkVoters(question: VoteQuestion, voters: SignerSegment<string>): void {
    const { signers, from } = voters
    if (from !== question.from || signers.length === 0 || signers.some((id, i) => i > 0 && signers[i - 1]! >= id) || weightsOf(voters).some(w => !Number.isSafeInteger(w) || w < 1)) {
      throw new Error('AGREEMENT_VOTERS: the voters of the question\'s segment, ascending, each with a positive weight')
    }
    const known = this.#segments.get(segmentKey(question.under, from))
    if (known === undefined || !sameVoters(known, voters)) throw new Error('AGREEMENT_SEGMENT: nothing shows that these voters have the say then (`follow`)')
  }

  /**
   * This voter's first and only word on what comes in a place. `choose` says which entry, once this
   * voter may speak (`askOwn`). It is written down before it goes out: after a crash the same one goes
   * out, whatever would be chosen then. The answer is what it said, perhaps long ago, or null if it
   * is no voter there, may have forgotten what it said there (`after`), or `choose` gave none.
   */
  first(question: VoteQuestion & { readonly topic: string }, voters: SignerSegment<string>, choose: () => Uint8Array | null): Promise<Uint8Array | null> {
    this.#checkVoters(question, voters)
    if (byStep(question)) throw new Error('AGREEMENT_FIRST: nobody gives a first word on what a step\'s voters settle')
    const key = questionKey(this.#options.domain, question), at = `place/${key}`, journal = this.#options.journal
    return new Promise((resolve, reject) => {
      const say = async () => {
        if (this.#error !== null || !placesOf(voters).has(this.#self)) { resolve(null); return }
        const written = await journal.get<string>(at), out = this.#ownPlace(question)
        // The others know a word that this journal doesn't
        if (out !== undefined && written === null) await this.#lose()
        else if (out !== undefined || this.#places.some(p => sameQuestion(p, question))) { resolve(hexToBytes(written!)); return }
        if (await this.#mayHaveSpoken(question)) { resolve(null); return }
        if (!this.#sure(voters, true)) { this.#unsure.add({ voters, first: true, go: () => { this.#enqueue(null, step) } }); return }
        const entry = written !== null ? hexToBytes(written) : choose()
        if (entry !== null) {
          if (written === null) await journal.write([{ key: at, value: bytesToHex(entry) }])
          this.#places.push({ under: question.under, topic: question.topic, after: question.after, from: question.from, entry })
          this.#saidMs.set(key, this.#clock.now())
          // Whoever spoke before this device is no slower
          for (const vote of this.#host.votes(question)) if (vote.places.some(p => sameQuestion(p, question))) this.#pace.took(bytesToHex(vote.by), 0)
        }
        resolve(entry)
      }
      const step = async () => {
        try { await say() } catch (err) {
          reject(err instanceof Error ? err : new Error(String(err)))
          // `choose` failing concerns this place alone, the journal all
          if (err instanceof Error && err.message.startsWith('CONSENSUS_')) throw err
        }
      }
      this.#enqueue(null, step)
    })
  }

  /** What this voter named there in a vote that is out. */
  #ownPlace(question: VoteQuestion): Uint8Array | undefined {
    for (const vote of this.#host.votes(question)) if (bytesToHex(vote.by) === this.#self) for (const p of vote.places) if (sameQuestion(p, question)) return p.entry
    return undefined
  }

  /**
   * First votes leave `question` open among `voters`, the segment it names (by `authorId`, as hex).
   * Everybody has to give the same ones, in one order, and the same `turn`: how many places that
   * history has, from its beginning on. The signed state says how many it had at the last closing, so
   * whoever starts from a checkpoint counts alike, and `finalHistory` has those since. A closing is a
   * place in the domain's own history.
   */
  open(question: VoteQuestion, voters: SignerSegment<string>, turn: number): void {
    const key = questionKey(this.#options.domain, question)
    if (this.#closed || this.#open.has(key)) return
    this.#checkVoters(question, voters)
    if (!Number.isSafeInteger(turn) || turn < 0) throw new Error('AGREEMENT_TURN')
    const places = placesOf(voters), weights = weightsOf(voters)
    const o: Open = { key, question, voters, places, count: new PrecommitCount(question, weights, places, () => this.#host.votes(question)), agreement: null, valid: new Map(), able: false, asked: null, askTimer: null, asks: 0, proposals: new Map(), decided: null, first: firstToPropose(this.#options.domain, question, voters, turn), dropped: false, named: 0, agreed: null, silent: null, error: null, insisting: new Set() }
    this.#open.set(key, o)
    this.#enqueue(o, () => this.#begin(o))
  }

  /** A checked and stored vote, each once. Those that `vote` made here are known. */
  receive(vote: AgreeingVote): void {
    if (vote.agreements.length === 0 && vote.places.length === 0) return
    this.#enqueue(null, () => this.#take(vote))
  }

  /** First votes, entries or a topic's state arrived: what waited for one may go on. */
  poke(): void {
    for (const o of this.#open.values()) this.#enqueue(o, () => { o.asks = 0; return this.#again(o) })
  }

  /** Say nothing more on `question` for now, as after a change of steps. `open` takes it up where it was. */
  leave(question: VoteQuestion): void {
    const key = questionKey(this.#options.domain, question)
    this.#quit(this.#open.get(key))
    this.#open.delete(key)
    for (let i = this.#steps.length - 1; i >= 0; i--) if (sameQuestion(this.#steps[i]!, question)) this.#steps.splice(i, 1)
  }

  /** What `question` was asked for stands in the log for good, and nobody asks it again: its record goes, the first word too. */
  forget(question: VoteQuestion): Promise<void> {
    const key = questionKey(this.#options.domain, question)
    return new Promise((resolve, reject) => {
      this.#enqueue(null, async () => {
        try {
          this.#quit(this.#open.get(key))
          this.#open.delete(key)
          this.#saidMs.delete(key)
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
    return { phase: o.agreed !== null ? 'agreed' : error !== null ? 'stopped' : o.silent ?? (o.places.has(this.#self) ? 'deciding' : 'watching'), try: o.agreed?.try ?? o.agreement?.round ?? null, error }
  }

  /** Why this voter says nothing more on any question until a restart. */
  get error(): string | null { return this.#error }

  /** Resolves when everything given so far is dealt with. */
  async settled(): Promise<void> {
    for (let last = null as Promise<void> | null; last !== this.#queue;) { last = this.#queue; await last }
  }

  close(): void {
    this.#closed = true
    for (const o of this.#open.values()) this.#quit(o)
    this.#unsure.clear()
    for (const cancel of this.#unsureTimers) cancel()
  }

  // --- What it said before a start ---

  /** Whether enough others said what they have of this voter (`FEWER_MS`), for a `first` word or an agreement. */
  #sure(voters: SignerSegment<string>, first: boolean): boolean {
    if (this.#askedMs === null) {
      this.#askedMs = this.#clock.now()
      for (const ms of [ALONE_MS, FEWER_MS]) this.#unsureTimers.push(this.#clock.after(ms, () => { this.#lookAgain() }))
      this.#host.askOwn(by => { this.#heardFrom.add(bytesToHex(by)); this.#lookAgain() })
    }
    const weights = weightsOf(voters), waited = this.#clock.now() - this.#askedMs, quorum = agreementQuorum(weights)
    let weight = 0, all = 0
    for (const [i, id] of voters.signers.entries()) {
      all += weights[i]!
      if (id === this.#self || this.#heardFrom.has(id)) weight += weights[i]!
    }
    return (weight >= quorum || (first && all - Math.min(...weights) < quorum && waited >= FEWER_MS && 2 * weight > all)) && (this.#heardFrom.size > 0 || waited >= ALONE_MS)
  }

  /** What still can't go comes back by itself. */
  #lookAgain(): void {
    if (this.#closed) return
    const waiting = [...this.#unsure]
    this.#unsure.clear()
    for (const u of waiting) if (this.#sure(u.voters, u.first)) u.go(); else this.#unsure.add(u)
  }

  /** What has to get through however often it fails, for as long as `o` is of use. It holds up nothing else. */
  #insist(o: Open, run: () => void | Promise<void>, failed = 0): void {
    if (this.#closed || this.#open.get(o.key) !== o) return
    const again = () => {
      const cancel = this.#clock.after(Math.min(MAX_ASK_MS, this.#timing.askMs * 2 ** failed), () => { o.insisting.delete(cancel); this.#insist(o, run, failed + 1) })
      o.insisting.add(cancel)
    }
    try { Promise.resolve(run()).catch(again) } catch { again() }
  }

  async #again(o: Open): Promise<void> {
    await this.#settle(o)
    if (o.silent === 'lost') { await this.#begin(o); return }
    o.agreement?.retry()
    await o.agreement?.run()
    // What it lacked may be here while somebody proposes who is away
    if (o.agreement !== null && !o.able && await this.#proposal(o) !== null) {
      o.able = true
      o.agreement?.hurry()
    }
    this.#askLater(o)
  }

  /** What was asked for may be here without anybody saying so. */
  #askLater(o: Open): void {
    if (o.askTimer !== null || (o.agreement?.waiting !== true && (o.silent !== 'lost' || o.agreed !== null) && (o.decided === null || o.agreed !== null))) return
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
    if (o === null || this.#options.journal.failed || /^CONSENSUS_(FENCED|JOURNAL|SAFETY|CORE_|SIGNED_ELSEWHERE)/u.test(message)) {
      this.#error = message
      this.#steps.length = 0
      this.#places.length = 0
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

  #quit(o: Open | undefined): void {
    this.#leave(o)
    for (const cancel of o?.insisting ?? []) cancel()
    o?.insisting.clear()
  }

  async #begin(o: Open): Promise<void> {
    const journal = this.#options.journal
    // Agreed before a restart: the votes that show it are still there, and nothing is said any more
    if (!o.places.has(this.#self) || this.#error !== null || await journal.get(`agree/${o.key}/agreed`) !== null) { await this.#catchUp(o); return }
    if (await this.#mayHaveSpoken(o.question)) { o.silent = 'lost'; await this.#catchUp(o); this.#askLater(o); return }
    o.silent = this.#sure(o.voters, false) ? null : 'asking'
    if (o.silent !== null) {
      this.#unsure.add({ voters: o.voters, first: false, go: () => { this.#enqueue(o, () => this.#begin(o)) } })
      await this.#catchUp(o)
      return
    }
    if (o.agreed !== null) return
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
          // It is asked again (`Agreement.retry`)
          const own = await this.#proposal(o)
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
            // What decides goes out on its own (`#settle`)
            const restsOn = [...step.votes, ...prevotes]
            if (restsOn.length > 0) this.#insist(o, () => o.agreed === null ? this.#host.handOn(restsOn) : undefined)
          }
          return null
        },
        waitFor: (_, member) => member === null ? Math.min(this.#timing.voteMs, this.#pace.middle(o.voters)) : this.#pace.for(o.voters.signers[member]!, o.voters),
        able: () => o.able || o.valid.size > 0,
        silent: (_, member) => { this.#pace.silent(o.voters.signers[member]!) },
      },
    })
    o.agreement = agreement
    const own = new Map<string, Heard>()
    for (const vote of this.#host.votes(o.question)) {
      if (bytesToHex(vote.by) !== this.#self) continue
      for (const step of vote.agreements) {
        if (!sameQuestion(step, o.question)) continue
        const m = this.#heard(vote, step, self)
        // Said here before the start, and this journal doesn't know: it is an old copy, and there may be more that nobody has yet
        if (!agreement.committed(m)) { await this.#lose(); return }
        own.set(agreementPlace(m), m)
      }
    }
    await agreement.begin()
    await this.#catchUp(o)
    await agreement.run()
    this.#askLater(o)
  }

  /** Whether what this voter said on `question` may be forgotten: its journal is lost, and the question may be older than that. */
  async #mayHaveSpoken(question: VoteQuestion): Promise<boolean> {
    const number = await this.#options.journal.get<string>(LOST)
    if (number === null) return false
    try { return this.#host.after?.(number, question) !== true } catch { return true }
  }

  /** The journal is an old copy. From here on it is like a lost one, for every open question. */
  async #lose(): Promise<void> {
    await this.#options.journal.write([{ key: LOST, value: randomNumber() }])
    this.#steps.length = 0
    this.#places.length = 0
    for (const o of this.#open.values()) {
      this.#leave(o)
      if (o.agreed === null) this.#enqueue(o, () => this.#begin(o))
    }
  }

  /** One of its own. A call that fails is as if there were none yet. */
  async #proposal(o: Open): Promise<AnswerProposal | null> {
    try { return await this.#host.propose(o.question) } catch { return null }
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
    const verdict = await this.#verdict(o, proposal)
    if (verdict !== 'valid') return verdict
    // Whoever is locked on it may have to propose it again, after a restart too
    await this.#options.journal.write([{ key: `agree/${o.key}/valid/${answer}`, value: { votes: proposal.votes.map(bytesToHex), throughMs: proposal.throughMs } satisfies StoredProposal }])
    o.valid.set(answer, proposal)
    return 'valid'
  }

  async #verdict(o: Open, proposal: HeardProposal): Promise<AnswerVerdict> {
    try { return await this.#host.judge(o.question, proposal, proposal.by) } catch { return 'wait' }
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
    // After it spoke, this is somebody else with the same key, or an answer to `askOwn` that came late. A new start tells which
    if (this.#mine.size > 0 && bytesToHex(vote.by) === this.#self && !this.#mine.has(bytesToHex(vote.id))) this.#failed(null, new Error(SIGNED_ELSEWHERE))
    // One place tells how long the vote took
    const said = vote.places.length === 0 ? undefined : this.#saidMs.get(questionKey(this.#options.domain, vote.places[0]!))
    if (said !== undefined) this.#pace.took(bytesToHex(vote.by), this.#clock.now() - said)
    const touched = new Set<Open>()
    for (const step of vote.agreements) {
      const o = this.#open.get(questionKey(this.#options.domain, step))
      if (o === undefined) continue
      if (step.step === 'propose') this.#pace.proposed(bytesToHex(vote.by))
      try { await this.#hear(o, vote, step) } catch (err) { this.#failed(o, err) }
      touched.add(o)
    }
    for (const o of touched) await this.#step(o)
  }

  async #step(o: Open): Promise<void> {
    if (o.agreement === null) { this.#askLater(o); return }
    try {
      const before = o.agreement.round
      await o.agreement.run()
      // What was too far ahead may be in reach now
      if (o.dropped && o.agreement !== null && o.agreement.round !== before) { await this.#catchUp(o); await o.agreement?.run() }
      // Another word of the same voter may be held for an answer that enough have named by now
      while (o.agreement !== null && o.agreement.named > o.named) {
        o.named = o.agreement.named
        await this.#catchUp(o)
        await o.agreement?.run()
      }
      this.#askLater(o)
    } catch (err) { this.#failed(o, err) }
  }

  async #hear(o: Open, vote: AgreeingVote, step: AgreementStep): Promise<void> {
    const member = o.places.get(bytesToHex(vote.by))
    // A voter of another segment has no say here
    if (member === undefined || o.agreed !== null) return
    const m = this.#heard(vote, step, member), known = o.agreement?.at(agreementPlace(m))
    if (known !== undefined && !sameWord(known, m) && known.vote !== m.vote) this.#insist(o, () => this.#host.lied?.(o.question, vote.by, [hexToBytes(known.vote), vote.id]))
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
    if (o.agreement === null || o.agreement.holds(m)) return
    // The key is in use twice. That counts in whatever try it was said
    if (member === o.places.get(this.#self) && !o.agreement.committed(m)) {
      if (this.#mine.size > 0) throw new Error(SIGNED_ELSEWHERE)
      await this.#lose()
      return
    }
    if (m.round > (o.agreement.round ?? 0) + 4 * ROUND_WINDOW) { o.dropped = true; return }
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
    const { agreed } = o
    this.#insist(o, () => this.#host.agreed(o.question, agreed))
    this.#insist(o, () => this.#host.handOn(votes))
  }

  /** Up to when the closing with this digest goes. A proposal can say so wrongly, thus only one that holds counts. */
  async #throughOf(o: Open, answer: string): Promise<number | null> {
    const known = o.valid.get(answer)
    if (known !== undefined) return known.throughMs
    for (const proposal of o.proposals.get(answer)?.values() ?? []) if (await this.#verdict(o, proposal) === 'valid') return proposal.throughMs
    return null
  }

  async #drop(key: string, keepAgreed: boolean): Promise<void> {
    const journal = this.#options.journal, old = (await journal.entries(`agree/${key}/`)).filter(e => !keepAgreed || e.key !== `agree/${key}/agreed`)
    if (!keepAgreed && await journal.get(`place/${key}`) !== null) old.push({ key: `place/${key}`, value: null })
    if (await journal.get(`agree/${key}/core`) !== null) old.push({ key: `agree/${key}/core`, value: null })
    const keys = [...new Set(old.map(e => e.key))]
    for (let i = 0; i < keys.length; i += 100) await journal.write(keys.slice(i, i + 100).map(k => ({ key: k, value: null })))
  }

  // --- Votes out ---

  /** One vote for all that is to say once the steps before it are done, under one step of the log. */
  #flushSoon(): void {
    if (this.#flushing || this.#steps.length + this.#places.length === 0) return
    this.#flushing = true
    this.#enqueue(null, async () => {
      this.#flushing = false
      const next = this.#places[0] ?? this.#steps[0]
      if (next === undefined) return
      const places = takeUnder(this.#places, next.under, MAX_STEPS), agreements = takeUnder(this.#steps, next.under, MAX_STEPS - places.length)
      const made = await this.#host.vote({ places, agreements })
      for (const { id } of made) this.#mine.add(bytesToHex(id))
      for (const vote of made) await this.#take(vote)
    })
  }
}
