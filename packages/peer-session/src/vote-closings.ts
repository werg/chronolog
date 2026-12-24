/**
 * The closings of a domain (docs/FINALITY.md): which of them were agreed on, as the votes held show, and
 * this device's part in agreeing on the next one. Only a domain whose policy reckons with voters that lie
 * ever needs one, so nothing else loads this file.
 *
 * What was agreed on follows from the votes alone. The voters begin a closing only once they know the one
 * before it, so none overlaps another, and each counts by itself: a device that starts at a cut needs none
 * from before.
 */
import { bytesToHex, compareBytes, hexToBytes, NO_STEP } from '@chronolog/canonical'
import { HISTORY_START, type AgreementStep, type ClosingSpan, type VoteQuestion } from '@chronolog/kernel'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import type { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import type { CommitteeClock } from './clock.js'
import { segmentWeight, type Stretch } from './log-anchors.js'
import { VOTE_AGAIN_MS } from './own-votes.js'
import { agreedBy, VoteAgreements, type AgreeingVote } from './vote-agreements.js'
import type { VoteBook } from './vote-book.js'
import { closingBy, digestOf, judgeClosing, proposeClosing, type Closing, type ClosingQuestion } from './vote-closing.js'
import { mayLie, reachedBy } from './vote-decision.js'

/** What a device holds of a domain. */
export interface ClosingsHeld extends Pick<ClosingQuestion, 'votes' | 'signersKnownThrough' | 'startedAt' | 'timeOf' | 'withdrawn'> {
  readonly votes: VoteBook
  readonly stretches: readonly Stretch[]
  readonly genesisMs: number
  /** Through which time the domain is final here, by votes and the closings that count. */
  readonly finalThroughMs: number | null
  /** `ClosingQuestion.untilIf`, for the stretch that begins at `from`. */
  readonly untilIf?: (from: number, ...of: Parameters<NonNullable<ClosingQuestion['untilIf']>>) => number
}

export interface DecidedClosing {
  readonly question: VoteQuestion
  readonly closing: Closing
  readonly answer: Uint8Array
  /** The votes that show it, by their ids: those of the voters who agreed on it, and the one that proposed it. */
  readonly votes: readonly string[]
}

interface Asked {
  readonly question: VoteQuestion
  readonly votes: AgreeingVote[]
  agreed: { readonly answer: Uint8Array; readonly votes: readonly Uint8Array[] } | null
  /** What was agreed on, once it could be worked out here, and the vote that proposed it. */
  made: { readonly closing: Closing; readonly by: Uint8Array } | null
  counted: boolean
}

const keyOf = (q: VoteQuestion): string => `${q.under.number}-${q.under.hash}/${q.from}/${bytesToHex(q.after)}`
const finalMs = (held: ClosingsHeld): number => Math.max(held.finalThroughMs ?? Number.NEGATIVE_INFINITY, held.genesisMs - 1)

/** The stretch where the domain is not final yet, if its voters may need closings: where nobody is reckoned to lie, votes always suffice. */
function stretchNow(held: ClosingsHeld): Stretch | null {
  const next = finalMs(held) + 1, at = held.stretches.find(s => s.from <= next && next <= s.untilMs)
  // Who votes there follows from what is dated before
  return at === undefined || at.from - 1 > held.signersKnownThrough || mayLie(at.policy, at.voters) === 0 ? null : at
}

const questionOf = (held: ClosingsHeld, { from, untilMs, policy, voters }: Stretch, afterMs: number | null): ClosingQuestion => ({
  policy, votes: held.votes, from, afterMs, genesisMs: held.genesisMs, signersKnownThrough: held.signersKnownThrough, finalThroughMs: held.finalThroughMs, timeOf: held.timeOf,
  segments: [{ ...voters, from }, ...Number.isFinite(untilMs) ? [{ from: untilMs + 1, signers: [] }] : []],
  ...held.startedAt === undefined ? {} : { startedAt: held.startedAt },
  ...held.withdrawn === undefined ? {} : { withdrawn: held.withdrawn },
  ...held.untilIf === undefined ? {} : { untilIf: (span, taken) => held.untilIf!(from, span, taken) },
})

/** The closings that the votes on one domain show, in order. */
export class Closings {
  readonly #asked = new Map<string, Asked>()
  #counted: DecidedClosing[] = []
  #read = 0

  /** `all`: every vote held with a step on a closing, in the order they came. */
  read(all: readonly AgreeingVote[]): void {
    for (; this.#read < all.length; this.#read++) for (const step of all[this.#read]!.agreements) {
      if (step.topic !== null) continue
      const key = keyOf(step), votes = this.#asked.get(key)?.votes
      if (votes === undefined) this.#asked.set(key, { question: { under: step.under, topic: null, after: step.after, from: step.from }, votes: [all[this.#read]!], agreed: null, made: null, counted: false })
      else if (votes.at(-1) !== all[this.#read]) votes.push(all[this.#read]!)
    }
  }

  /** Those that count here so far. */
  get counted(): readonly DecidedClosing[] { return this.#counted }
  /** Everything through this time is settled by them, or by the votes before them. */
  get throughMs(): number { return this.#counted.at(-1)?.closing.span.throughMs ?? Number.NEGATIVE_INFINITY }
  /** Count them again, from the first one on. */
  restart(): void {
    this.#counted = []
    for (const a of this.#asked.values()) a.counted = false
  }

  /** The next closing that counts, or null while the votes show none that goes on from where the domain is final here. */
  next(held: ClosingsHeld): DecidedClosing | null {
    const at = stretchNow(held)
    if (at === null) return null
    for (const a of this.#asked.values()) {
      if (a.counted || a.question.from !== at.from || !this.#isAgreed(a, at)) continue
      a.made ??= this.#work(a, held, at)
      // Votes alone settled that much here, and to the same
      if (a.made === null || a.made.closing.span.throughMs <= finalMs(held)) continue
      a.counted = true
      const decided = { question: a.question, closing: a.made.closing, answer: a.agreed!.answer, votes: showing(a) }
      this.#counted.push(decided)
      return decided
    }
    return null
  }

  #isAgreed(a: Asked, at: Stretch): boolean { return (a.agreed ??= agreedBy(a.question, { ...at.voters, from: at.from }, a.votes)) !== null }

  /** Work out what was agreed on: a proposal can name other votes or another span, thus only one that comes to the answer counts. */
  #work(a: Asked, held: ClosingsHeld, at: Stretch): Asked['made'] {
    for (const { by, span, votes } of proposalsOf(a)) {
      const made = closingBy(questionOf(held, at, null), span, votes.map(bytesToHex))
      if ('closing' in made && compareBytes(digestOf(made.closing), a.agreed!.answer) === 0) return { closing: made.closing, by }
    }
    return null
  }

  /** What they say about an entry with these copies: null where none is about its date. */
  of(copies: readonly string[], t: number): 'accepted' | 'refused' | null {
    const about = this.#counted.find(({ closing: { span } }) => t > span.afterMs && t <= span.throughMs)
    return about === undefined ? null : copies.some(copy => about.closing.in.includes(copy)) ? 'accepted' : 'refused'
  }

  /** Every vote held on `question`. */
  votesOn(question: VoteQuestion): readonly AgreeingVote[] { return this.#asked.get(keyOf(question))?.votes ?? [] }

  /**
   * What comes next in the stretch `at`: after the last closing that its voters agreed on, and up to when that
   * one goes. Null while this device can't tell: whoever voted then could settle a time again that others hold to be settled.
   */
  question(held: ClosingsHeld, at: Stretch): { readonly question: VoteQuestion; readonly afterMs: number | null } | null {
    const agreed = [...this.#asked.values()].filter(a => a.question.from === at.from && this.#isAgreed(a, at)), before = new Set(agreed.map(a => bytesToHex(a.question.after)))
    const last = agreed.findLast(a => !before.has(bytesToHex(a.agreed!.answer))), question = { under: NO_STEP, topic: null, after: last?.agreed?.answer ?? HISTORY_START, from: at.from }
    if (last === undefined) return { question, afterMs: null }
    last.made ??= this.#work(last, held, at)
    const afterMs = endOf(last, held.startedAt)
    return afterMs === null || afterMs > finalMs(held) ? null : { question, afterMs }
  }

  /** The votes a device needs beside those dated after `throughMs` to know the last closing of before. */
  shows(throughMs: number, startedAt?: number): readonly string[] {
    const last = [...this.#asked.values()].findLast(a => a.agreed !== null && (endOf(a, startedAt) ?? Number.POSITIVE_INFINITY) <= throughMs)
    return last === undefined ? [] : showing(last)
  }
}

const showing = (a: Asked): string[] => [...new Set([...a.agreed!.votes, ...a.made === null ? proposalsOf(a).map(p => p.by) : [a.made.by]].map(bytesToHex))].sort()

/**
 * Through which time what was agreed on goes, or null while that can't be told. One that began before this device's cut
 * can't be worked out here; but all votes from after the cut are held, so what it says of its end is among them.
 */
function endOf(a: Asked, startedAt: number | undefined): number | null {
  if (a.made !== null) return a.made.closing.span.throughMs
  const ends = startedAt === undefined ? [] : proposalsOf(a).filter(p => p.span.afterMs < startedAt).map(p => p.span.throughMs)
  return ends.length === 0 ? null : Math.max(...ends)
}

/** What was proposed with the answer agreed on. */
const proposalsOf = (a: Asked): { readonly by: Uint8Array; readonly span: ClosingSpan; readonly votes: readonly Uint8Array[] }[] =>
  a.votes.flatMap(vote => vote.agreements.flatMap(step => step.step === 'propose' && step.topic === null && step.span !== null && compareBytes(step.answer, a.agreed!.answer) === 0 && keyOf(step) === keyOf(a.question)
    ? [{ by: vote.id, span: step.span, votes: step.votes }] : []))

export interface ClosingVoterHost {
  readonly domain: string
  /** This device's id as a voter. */
  readonly self: string
  readonly clock: CommitteeClock
  readonly closings: Closings
  held(): ClosingsHeld | null
  journal(): Promise<ProtocolStepJournal>
  /** Rejects where this device has none: then it lists and closes, and leaves the agreeing to others. */
  engine(): Promise<ProtocolEngineFactory>
  /** Give these in a vote. Null where this key can't vote now. */
  vote(agreements: readonly AgreementStep[]): Promise<string | null>
  /** One of these votes is stored, and may be the last that a closing needs. */
  given(): void
}

/** This device's part in agreeing on what comes next. */
export class ClosingVoter {
  readonly #host: ClosingVoterHost
  #driver: { readonly from: number; readonly votes: VoteAgreements; question: VoteQuestion | null } | null = null
  /** How many votes of others the driver was given on its question. */
  #given = 0
  #lookedMs = Number.NEGATIVE_INFINITY
  /** When to try again after a word that this key couldn't give: its clock was behind its last vote, say. */
  #againMs = Number.NEGATIVE_INFINITY
  /** What the votes left open though enough voters closed past it, and since when this device sees that. */
  #left: { readonly next: number; readonly sinceMs: number } | null = null
  #looking: Promise<void> = Promise.resolve()
  #closed = false

  constructor(host: ClosingVoterHost) { this.#host = host }

  /** Its stretch and up to when it can be closed now, if this device votes there. */
  #turn(held: ClosingsHeld): { readonly at: Stretch; readonly throughMs: number; readonly dueMs: number } | null {
    const at = stretchNow(held)
    if (at === null || !at.voters.signers.includes(this.#host.self) || at.voters.stopped?.includes(this.#host.self) === true) return null
    const all = segmentWeight(at.voters), next = finalMs(held) + 1
    const throughMs = Math.min(at.untilMs, held.signersKnownThrough, reachedBy(at.voters, by => held.votes.closedThrough(by), all - mayLie(at.policy, at.voters)))
    if (throughMs < next) this.#left = null
    else if (this.#left?.next !== next) this.#left = { next, sinceMs: this.#host.clock.now() }
    // The votes of those who are there and heard of it a little later have come by then
    return { at, throughMs, dueMs: this.#left === null ? Number.POSITIVE_INFINITY : this.#left.sinceMs + at.policy.quietMs }
  }

  /** When this device would ask for a closing if nothing else comes, or null. */
  dueAt(): number | null {
    const held = this.#host.held(), turn = held === null ? null : this.#turn(held), due = Math.max(turn?.dueMs ?? 0, this.#againMs)
    return turn === null || !Number.isFinite(turn.dueMs) || this.#driver?.question != null || due <= this.#lookedMs ? null : due
  }

  /**
   * Something came, or time went on: ask for a closing where the votes left something open, join in where somebody asked, and leave what is settled.
   * What this device then says goes out by itself, each word in a vote of its own time.
   */
  look(): Promise<void> {
    const run = this.#looking.then(() => this.#look())
    this.#looking = run.catch(() => undefined)
    return run
  }

  async #look(): Promise<void> {
    if (this.#closed) return
    this.#lookedMs = this.#host.clock.now()
    const { closings, clock, self } = this.#host, held = this.#host.held(), turn = held === null ? null : this.#turn(held)
    if (this.#driver !== null && (turn === null || turn.at.from !== this.#driver.from)) this.#leave()
    const { at } = turn ?? {}, next = held === null || at === undefined ? null : closings.question(held, at)
    if (turn === null || at === undefined || next === null) return
    const { question } = next, votes = closings.votesOn(question)
    let driver = this.#driver
    if (driver?.question != null && keyOf(driver.question) !== keyOf(question)) {
      const old = driver.question
      driver.question = null
      // Not waited for: what it says takes as long as its vote does. If this fails, the driver says why (`error`)
      void driver.votes.forget(old).catch(() => undefined)
    }
    if (driver === null && votes.length === 0 && clock.now() < turn.dueMs) return
    if (driver === null) {
      const journal = await this.#host.journal()
      if (this.#closed) return
      driver = this.#driver = { from: at.from, votes: this.#open(at, journal), question: null }
    }
    if (driver.question === null) {
      if (votes.length === 0 && clock.now() < turn.dueMs) return
      driver.question = question
      this.#given = votes.length
      driver.votes.open(question, { ...at.voters, from: at.from }, new DataView(question.after.buffer, question.after.byteOffset).getUint32(0))
      return
    }
    for (const vote of votes.slice(this.#given)) if (bytesToHex(vote.by) !== self) driver.votes.receive(vote)
    this.#given = votes.length
    driver.votes.poke()
  }

  #open(at: Stretch, journal: ProtocolStepJournal): VoteAgreements {
    const { closings, self } = this.#host
    /** The question as it stands now, or null once it is another one. */
    const now = (): ClosingQuestion | null => {
      const held = this.#host.held(), is = held?.stretches.find(s => s.from === at.from)
      const next = held === null || is === undefined ? null : closings.question(held, is)
      return next === null ? null : questionOf(held!, is!, next.afterMs)
    }
    return new VoteAgreements({
      domain: this.#host.domain, self: hexToBytes(self), voters: { ...at.voters, from: at.from }, under: NO_STEP, journal, clock: this.#host.clock, engine: () => this.#host.engine(),
      host: {
        votes: question => closings.votesOn(question),
        propose: () => {
          const held = this.#host.held(), turn = held === null ? null : this.#turn(held), question = now()
          return turn === null || question === null || turn.at.from !== at.from ? null : proposeClosing(question, turn.throughMs)
        },
        judge: (_, proposal) => { const question = now(); return question === null ? 'wait' : judgeClosing(question, proposal).verdict },
        vote: async agreements => {
          const id = await this.#host.vote(agreements)
          if (id === null) { this.#leave(); this.#againMs = this.#host.clock.now() + VOTE_AGAIN_MS; throw new Error('CLOSING_LEFT: this key votes no more, or not now') }
          this.#host.given()
          return [{ id: hexToBytes(id), by: hexToBytes(self), agreements }]
        },
        // The session votes only once it has read what this key gave (`LogSession.publishVotes`)
        askOwn: heard => { for (const by of at.voters.signers) if (by !== self) heard(hexToBytes(by)) },
        // Every vote goes on to the service and over all links as it comes
        handOn: () => undefined,
        agreed: () => undefined,
      },
    })
  }


  /** Resolves when everything known so far is dealt with. */
  async settled(): Promise<void> {
    for (let last = null as Promise<void> | null; last !== this.#looking;) { last = this.#looking; await last; await this.#driver?.votes.settled() }
  }

  /** What keeps this device from taking part, or null. */
  get error(): string | null { const d = this.#driver; return d === null ? null : d.votes.error ?? (d.question === null ? null : d.votes.status(d.question)?.error ?? null) }

  #leave(): void {
    this.#driver?.votes.close()
    this.#driver = null
  }
  close(): void { this.#closed = true; this.#leave() }
}
