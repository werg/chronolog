/**
 * This device's part in the histories of a domain's topics (chronolog-ledger, docs/specs/10-MEMBER-CONSENSUS.md
 * section 3): what it names, when it closes a time, and how it settles with the others what their words left open.
 *
 * Its own chain of votes is the record of what it said: its first word on a place counts, and a second one changes
 * nothing. So nothing else has to outlast a restart, but for the steps of an agreement (`VoteAgreements`).
 */
import { bytesToHex, compareBytes, hexToBytes, NO_STEP, utf8 } from '@chronolog/canonical'
import { NEXT_CLOSING, settlementDigest, type AgreementStep, type SettledPlace, type TopicPlace, type VoteQuestion } from '@chronolog/kernel'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import type { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import type { AnswerVerdict, CommitteeClock } from './agreement.js'
import { voteWeight, type Stretch } from './log-anchors.js'
import { closingAt, mayStand, wordOn, wordsOn, type Place, type PlaceHistories } from './place-histories.js'
import { closingFrom, closingUpTo, type PlaceTimes } from './voting-periods.js'
import { CLOSES, enoughToSettle, firstNamed, namedByMost, placeSettled, placeVote, type MayComeNext, type PlaceJudging, type PlaceVotes, type TopicEntry } from './topic-histories.js'
import { VoteAgreements, type AnswerProposal, type VoteAgreementTiming } from './vote-agreements.js'
import { placeKey, type VoteBook } from './vote-book.js'
import { mayLie, reachedBy } from './vote-decision.js'

export interface PlaceVoterTimes extends PlaceTimes {
  /** How far ahead a change by one key may be dated (`PlaceClock`). */
  readonly aheadMs: number
  /** How long entries that can't be judged hold up the others (`PlaceNaming`), and those that this voter named in an earlier turn. */
  readonly unknownMs: number
  readonly decidingMs: number
  /** How long a word waits for those of the others before this voter wants a settlement: what an exchange takes. */
  readonly exchangeMs: number
}

export interface PlaceVoterHost {
  readonly domain: string
  /** This device's id as a voter. */
  readonly self: string
  readonly clock: CommitteeClock
  readonly times: PlaceVoterTimes
  readonly timing?: Partial<VoteAgreementTiming>
  readonly histories: PlaceHistories
  book(): VoteBook
  /** Every entry held that writes some topic and is dated after `PlaceHistories.closedMs`, and since when. */
  held(): Iterable<{ readonly entry: TopicEntry; readonly sinceMs: number }>
  /** An entry held and checked, by its id. */
  entryOf(id: string): TopicEntry | undefined
  /** What the application says of an entry by the topic's state at `place` (`MayComeNext`). */
  mayComeNext(entry: TopicEntry, place: Place): ReturnType<MayComeNext>
  stretchAt(ms: number): Stretch | null
  journal(): Promise<ProtocolStepJournal>
  engine(): Promise<ProtocolEngineFactory>
  /** Give this in a vote, and read it. False where another session votes for this key by now. */
  vote(said: { readonly places?: readonly TopicPlace[]; readonly closed?: number; readonly agreements?: readonly AgreementStep[] }): Promise<{ readonly id: string } | null>
  /** See that the others hold these votes and what they name. */
  handOn(votes: readonly string[]): void
  /** These are missing here, for a proposal by `by`. */
  want(missing: { readonly votes: readonly string[]; readonly entries: readonly string[] }, by: string): void
}

/** Judge an entry in a place: by its turn, then by the application. */
export function comes(histories: PlaceHistories, times: PlaceTimes, app: PlaceVoterHost['mayComeNext'], entry: TopicEntry, place: Place): ReturnType<MayComeNext> {
  if (!mayStand(place, entry, times)) return false
  const { topic } = place.question
  for (const turn of entry.turns ?? []) {
    if (turn.includes(topic)) break
    let open = false
    for (const before of turn) {
      const history = histories.history(before)
      if (history.some(e => e.id === entry.id)) continue
      if (histories.standing({ ...entry, writes: [before] }) === 'out') return false
      open = true
    }
    if (open) return null
  }
  return app(entry, place)
}

type Judging = Pick<PlaceVoterHost, 'histories' | 'times' | 'entryOf' | 'mayComeNext'>
/** How this device judges what is named in a place, as of `nowMs`. */
const judging = ({ histories, times, entryOf, mayComeNext }: Judging, place: Place, nowMs: number): PlaceJudging => ({
  topic: place.question.topic, last: place.last, clock: { nowMs, aheadMs: times.aheadMs },
  entryOf: id => id === CLOSES ? closingAt(place.question.topic, place.closesMs) : entryOf(id),
  mayComeNext: entry => entry.closes === true ? { waitMs: 0 } : comes(histories, times, mayComeNext, entry, place),
})
const settledIn = (host: Judging, place: Place, votes: PlaceVotes, nowMs: number) => placeSettled({ ...judging(host, place, nowMs), policy: place.stretch.policy, segment: place.stretch.voters, votes })

/**
 * What time it was for a settlement by these votes: more than the weight that may lie voted no earlier. So at least one
 * honest clock was there, and everybody comes to the same, whenever they look.
 */
const timeOf = (book: VoteBook, { policy, voters }: Stretch): number => reachedBy(voters, by => book.tip(by)?.atMs ?? Number.NEGATIVE_INFINITY, mayLie(policy, voters) + 1)

/**
 * A settlement of what is open: `places`, oldest first, and through `closing` those topics in which nobody named anything. Null
 * while the votes allow none. It goes by the last votes of all who have a word on the first of them for which that is enough.
 * Whoever named something there that this device can't judge is left out: a liar can name what nobody has.
 */
export function proposeSettlement(host: Judging, book: VoteBook, stretch: Stretch, number: number, places: readonly Place[], closing: number | null): AnswerProposal | null {
  const able = stretch.voters.signers.filter((_, i) => voteWeight(stretch.voters, i) > 0), tried = new Set<string>()
  const judged = (place: Place, by: string) => { const word = wordOn(book, place, by), is = word === undefined ? {} : firstNamed(judging(host, place, Number.POSITIVE_INFINITY), [word.entry]); return is === null || 'id' in is }
  for (const voters of function* () {
    for (const place of places) yield able.filter(by => judged(place, by))
    if (closing !== null) yield able.filter(by => book.closedThrough(by) >= closing)
  }()) {
    if (tried.has(voters.join()) || !enoughToSettle(stretch.policy, stretch.voters, voters)) continue
    tried.add(voters.join())
    const made = settlementBy(host, book, stretch, number, places, closing, voters)
    if (made !== null) return made
  }
  return null
}

function settlementBy(host: Judging, book: VoteBook, stretch: Stretch, number: number, places: readonly Place[], closing: number | null, voters: readonly string[]): AnswerProposal | null {
  const votes = voters.map(by => book.tip(by)!.id).sort(), named = book.asOf(votes)
  if (named === 'invalid' || 'missing' in named) return null
  const nowMs = timeOf(named, stretch), listed: SettledPlace[] = []
  let settles = closing !== null && voters.every(by => named.closedThrough(by) >= closing)
  for (const place of places) {
    const words = wordsOn(named, place, voters)
    if (words.size < voters.length) continue
    const answer = settledIn(host, place, words, nowMs)
    if (typeof answer !== 'string') continue
    settles = true
    if (namedByMost(stretch.voters, words) === null) listed.push({ topic: place.question.topic, after: place.question.after, answer: answer === CLOSES ? NEXT_CLOSING : hexToBytes(answer) })
  }
  if (!settles) return null
  const says = { number, places: listed.sort((a, b) => compareBytes(utf8(a.topic), utf8(b.topic))) }, ids = votes.map(hexToBytes)
  return { answer: settlementDigest(ids, says), votes: ids, span: null, settles: says }
}

/**
 * Whether a proposal says what its votes allow, wherever it lists a place. What it leaves out, the next one settles.
 * With `wait` nobody votes for it yet: something is missing here, or this device isn't that far in some topic.
 */
export function judgeSettlement(host: Judging, book: VoteBook, stretch: Stretch, number: number, { votes, settles }: AnswerProposal): { readonly verdict: 'valid' | 'invalid' } | { readonly verdict: 'wait'; readonly votes: readonly string[]; readonly entries: readonly string[] } {
  if (settles === undefined || settles.number !== number) return { verdict: 'invalid' }
  const named = book.asOf(votes.map(bytesToHex))
  if (named === 'invalid') return { verdict: 'invalid' }
  if ('missing' in named) return { verdict: 'wait', votes: named.missing, entries: [] }
  const voters = named.voters(), nowMs = timeOf(named, stretch)
  if (!enoughToSettle(stretch.policy, stretch.voters, voters)) return { verdict: 'invalid' }
  let waits = false
  const entries: string[] = []
  for (const { topic, after, answer } of settles.places) {
    const place = host.histories.place(topic), says = compareBytes(answer, NEXT_CLOSING) === 0 ? CLOSES : bytesToHex(answer)
    if (place === null) { waits = true; continue }
    if (compareBytes(place.question.after, after) !== 0) {
      const was = host.histories.answered(placeKey({ ...place.question, after }))
      if (was === undefined) waits = true
      else if (was !== says) return { verdict: 'invalid' }
      continue
    }
    const words = wordsOn(named, place, voters)
    if (words.size < voters.length || namedByMost(stretch.voters, words) !== null) return { verdict: 'invalid' }
    const first = settledIn(host, place, words, nowMs)
    if (first !== null && typeof first === 'object') { waits = true; if (first.missing !== undefined) entries.push(first.missing) } else if (first !== says) return { verdict: 'invalid' }
  }
  return waits ? { verdict: 'wait', votes: [], entries } : { verdict: 'valid' }
}

/** What this voter wants to say now, and when to look again if nothing comes. */
export interface Saying {
  readonly places: readonly TopicPlace[]
  readonly closed: number | null
  readonly againMs: number
}

/**
 * After which closing an entry dated `ms` comes, in a topic that is quiet until then: the first one that it needn't wait for
 * another behind, and no sooner than the one where its own voters begin. Everybody names it there.
 */
const closingBefore = ({ times, stretchAt }: Pick<PlaceVoterHost, 'times' | 'stretchAt'>, ms: number): number => Math.max(closingUpTo(times, ms - times.waitMs - 1), (stretchAt(ms)?.from ?? Number.NEGATIVE_INFINITY) - 1)

/** What a voter says by what it holds. It changes nothing. */
export function whatToSay(host: Pick<PlaceVoterHost, 'self' | 'histories' | 'times' | 'held' | 'mayComeNext' | 'stretchAt'>, book: VoteBook, nowMs: number): Saying {
  const { histories, times, self } = host, dueMs = closingUpTo(times, nowMs - times.waitMs), clock = { nowMs, aheadMs: times.aheadMs }
  /** What this voter named, where its own words wait to be reached, and which places others named something for. */
  const mine = new Set<string>(), waiting = new Set<string>(), contested = new Set<string>()
  for (const { by, key, topic, entry } of book.named()) {
    if (by !== self) { contested.add(key); continue }
    if (entry !== CLOSES) mine.add(entry)
    if (histories.answered(key) === undefined && histories.place(topic)?.key !== key) waiting.add(topic)
  }

  // --- What has a claim to a word ---
  const topics = new Map<string, { readonly place: Place; readonly held: TopicEntry[] }>(), since = new Map<string, number>()
  let keepsMs = Number.POSITIVE_INFINITY, oldestMs = Number.POSITIVE_INFINITY, wantsMs = Number.NEGATIVE_INFINITY, againMs = Number.POSITIVE_INFINITY
  const may = (entry: TopicEntry, place: Place) => comes(histories, times, (e, p) => host.mayComeNext(e, p), entry, place)
  for (const topic of histories.topics()) { const place = histories.place(topic); if (place !== null) topics.set(topic, { place, held: [] }) }
  for (const { entry, sinceMs } of host.held()) {
    oldestMs = Math.min(oldestMs, entry.atMs)
    // What came before its closing was due has a claim. What comes later has none, so nobody can put a closing off
    if (histories.standing(entry) !== 'open' || !(mine.has(entry.id) || sinceMs <= closingFrom(times, entry.atMs) + times.waitMs)) continue
    since.set(entry.id, sinceMs)
    let keeps = mine.has(entry.id), never = false
    for (const topic of entry.writes) {
      const place = topics.get(topic)?.place ?? histories.place(topic)
      if (place === null) { keeps = true; continue }
      topics.set(topic, { place, held: [...topics.get(topic)?.held ?? [], entry] })
      if (entry.atMs > place.closesMs && !mayStand(place, entry, times)) { wantsMs = Math.max(wantsMs, closingBefore(host, entry.atMs)); keeps = true; continue }
      const says = may(entry, place)
      if (says === false) never = true
      // One that nobody here can judge keeps the closing no longer than it keeps others from their place
      else if (says !== null || nowMs < sinceMs + times.unknownMs + times.waitMs) keeps = true
    }
    if (keeps && (!never || mine.has(entry.id))) keepsMs = Math.min(keepsMs, entry.atMs)
  }

  // --- One word for all topics, as far as nothing with a claim is still open ---
  const stretch = host.stretchAt(histories.quietMs + 1), closedMs = Math.max(book.closedThrough(self), histories.closedMs)
  let closed: number | null = null
  if (stretch !== null && votesIn(stretch, self)) {
    const through = Math.min(stretch.untilMs <= nowMs - times.waitMs ? stretch.untilMs : dueMs, keepsMs === Number.POSITIVE_INFINITY ? keepsMs : closingUpTo(times, keepsMs - 1))
    const wanted = Math.min(through, Math.max(wantsMs, oldestMs <= through ? through : Number.NEGATIVE_INFINITY, ...stretch.voters.signers.filter(by => by !== self).map(by => book.closedThrough(by))))
    if (wanted > closedMs) closed = wanted
    const nextMs = closingFrom(times, Math.max(oldestMs, closedMs + 1)) + times.waitMs
    if (nextMs > nowMs) againMs = Math.min(againMs, nextMs)
    if (wantsMs > closedMs && wantsMs + times.waitMs > nowMs) againMs = Math.min(againMs, wantsMs + times.waitMs)
  }

  // --- A word for each place that has something to name ---
  const places: TopicPlace[] = [], myClosedMs = Math.max(book.closedThrough(self), closed ?? Number.NEGATIVE_INFINITY)
  for (const [topic, { place: reached, held }] of topics) {
    let place = reached, word = wordOn(book, place, self)
    if (word === undefined && closed !== null && closed >= place.closesMs) word = { entry: CLOSES, atMs: nowMs }
    if (word?.entry === CLOSES && !waiting.has(topic)) {
      // It said that all before that closes: what comes after it can be named at once
      const firstMs = held.reduce((ms, e) => e.atMs > place.closesMs ? Math.min(ms, e.atMs) : ms, Number.POSITIVE_INFINITY), afterMs = Number.isFinite(firstMs) ? closingBefore(host, firstMs) : firstMs
      const ahead = Number.isFinite(firstMs) && afterMs >= place.closesMs && afterMs <= myClosedMs ? histories.placeAhead(place, afterMs) : null
      if (ahead !== null) { place = ahead; word = wordOn(book, place, self) }
    }
    if (word !== undefined || !votesIn(place.stretch, self)) continue
    const due = place.closesMs <= dueMs, closing = closingAt(topic, place.closesMs), standing = held.filter(e => mayStand(place, e, times) && (!due || e.atMs <= place.closesMs))
    const said = placeVote({
      topic, last: place.last, held: due ? [...standing, closing] : standing, clock, mayComeNext: e => e === closing ? { waitMs: 0 } : may(e, place),
      sinceMs: id => since.get(id) ?? place.closesMs, unknownMs: times.unknownMs, decidingMs: times.decidingMs, deciding: e => mine.has(e.id),
    })
    if (said.againMs !== null) againMs = Math.min(againMs, said.againMs)
    if (!due && contested.has(place.key)) againMs = Math.min(againMs, place.closesMs + times.waitMs)
    // That a single place closes is said only where others wait for it
    if (said.entry !== null && (said.entry !== closing || contested.has(place.key))) places.push({ ...place.question, entry: said.entry === closing ? NEXT_CLOSING : hexToBytes(said.entry.id) })
  }
  return { places, closed, againMs }
}

const votesIn = ({ voters }: Stretch, self: string): boolean => { const i = voters.signers.indexOf(self); return i >= 0 && voteWeight(voters, i) > 0 }

/** Names, closes and settles by itself, as long as this device votes. */
export class PlaceVoter {
  readonly #host: PlaceVoterHost
  #driver: { readonly from: number; readonly votes: VoteAgreements; question: VoteQuestion | null } | null = null
  /** How many votes the driver was given on its question. */
  #given = 0
  #dueMs = Number.POSITIVE_INFINITY
  /** How long after this voter's own word on a place that of each other came last, and in which vote. */
  readonly #took = new Map<string, number>()
  readonly #heard = new Map<string, string>()
  #looking: Promise<void> = Promise.resolve()
  #closed = false

  constructor(host: PlaceVoterHost) { this.#host = host }

  /** When this device has to look again if nothing comes, or null. */
  dueAt(): number | null { return Number.isFinite(this.#dueMs) ? this.#dueMs : null }

  /** Something came, or time went on. What this device then says goes out by itself. */
  look(): Promise<void> {
    const run = this.#looking.then(() => this.#look())
    this.#looking = run.catch(() => undefined)
    return run
  }

  async #look(): Promise<void> {
    for (;;) {
      if (this.#closed) return
      this.#hear()
      const { clock } = this.#host, said = whatToSay(this.#host, this.#host.book(), clock.now())
      this.#dueMs = said.againMs
      if (said.places.length === 0 && said.closed === null) break
      if (await this.#host.vote({ places: said.places, ...said.closed === null ? {} : { closed: said.closed } }) === null) return
    }
    await this.#settle()
  }

  /** How fast the others are, for how long to wait for their proposals. */
  #hear(): void {
    const book = this.#host.book(), { self, clock } = this.#host
    for (const by of book.voters()) {
      const tip = by === self ? undefined : book.tip(by)
      if (tip === undefined || this.#heard.get(by) === tip.id) continue
      this.#heard.set(by, tip.id)
      const mine = tip.places?.flatMap(({ key }) => book.word(self, key, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY)?.atMs ?? []) ?? []
      if (mine.length === 0) continue
      const ms = Math.max(0, clock.now() - Math.max(...mine))
      this.#took.set(by, ms)
      this.#driver?.votes.took(by, ms)
    }
  }

  /** The places that this voter has a word on and that nothing decided, those with its oldest word first; and what it closed of topics where nobody named anything. */
  #open(stretch: Stretch): { readonly places: readonly Place[]; readonly closing: number | null; readonly sinceMs: number } {
    const { histories, self } = this.#host, book = this.#host.book(), closedMs = Math.min(book.closedThrough(self), stretch.untilMs)
    const places = [...histories.topics()].flatMap(topic => {
      const place = histories.place(topic), word = place === null || place.stretch.from !== stretch.from ? undefined : wordOn(book, place, self)
      return word === undefined ? [] : [{ place: place!, atMs: word.atMs }]
    }).sort((a, b) => a.atMs - b.atMs)
    const closing = closedMs > histories.quietMs ? closedMs : null
    return { places: places.map(p => p.place), closing, sinceMs: Math.min(places[0]?.atMs ?? Number.POSITIVE_INFINITY, closing === null ? Number.POSITIVE_INFINITY : book.closing(self, closing)!.atMs) }
  }

  /** Ask for a settlement where the words left something open for longer than an exchange, and join in where others ask. */
  async #settle(): Promise<void> {
    const { histories, times, clock, self } = this.#host, stretch = this.#host.stretchAt(histories.quietMs + 1)
    if (this.#driver !== null && this.#driver.from !== stretch?.from) this.#leave()
    if (stretch === null || !votesIn(stretch, self)) return
    const { question, number, ahead } = histories.question(stretch), votes = histories.votesOn(question), open = this.#open(stretch), dueMs = open.sinceMs + times.exchangeMs
    let driver = this.#driver
    if (driver?.question != null && compareBytes(driver.question.after, question.after) !== 0) {
      const old = driver.question
      driver.question = null
      // Not waited for: what it says takes as long as its vote does. If this fails, the driver says why (`error`)
      void driver.votes.forget(old).catch(() => undefined)
    }
    // More than may lie ask for one: this voter may not have heard what they lack
    const asking = stretch.voters.signers.reduce((w, by, i) => votes.some(v => bytesToHex(v.by) === by) ? w + voteWeight(stretch.voters, i) : w, 0)
    if ((driver === null || driver.question === null) && clock.now() < dueMs && asking <= mayLie(stretch.policy, stretch.voters)) { this.#dueMs = Math.min(this.#dueMs, dueMs); return }
    if (driver === null) {
      const journal = await this.#host.journal()
      if (this.#closed) return
      driver = this.#driver = { from: stretch.from, votes: this.#agreements(stretch, journal), question: null }
    }
    if (driver.question === null) {
      driver.question = question
      this.#given = votes.length
      driver.votes.open(question, { ...stretch.voters, from: stretch.from }, number, ahead)
      for (const [by, ms] of this.#took) driver.votes.took(by, ms)
      return
    }
    for (const vote of votes.slice(this.#given)) if (bytesToHex(vote.by) !== self) driver.votes.receive(vote)
    this.#given = votes.length
    driver.votes.poke()
  }

  #agreements(stretch: Stretch, journal: ProtocolStepJournal): VoteAgreements {
    const { domain, self, histories, clock, timing } = this.#host
    return new VoteAgreements({
      domain, self: hexToBytes(self), voters: { ...stretch.voters, from: stretch.from }, under: NO_STEP, journal, clock, engine: () => this.#host.engine(), ...timing === undefined ? {} : { timing },
      host: {
        votes: question => histories.votesOn(question),
        propose: question => {
          const next = histories.question(stretch), { places, closing } = this.#open(stretch)
          return compareBytes(next.question.after, question.after) !== 0 ? null : proposeSettlement(this.#host, this.#host.book(), stretch, next.number, places, closing)
        },
        judge: (question, proposal, by): AnswerVerdict => {
          const next = histories.question(stretch)
          if (compareBytes(next.question.after, question.after) !== 0) return 'wait'
          const judged = judgeSettlement(this.#host, this.#host.book(), stretch, next.number, proposal)
          if (judged.verdict === 'wait') this.#host.want(judged, bytesToHex(by))
          return judged.verdict
        },
        vote: async agreements => {
          const made = await this.#host.vote({ agreements })
          if (made === null) { this.#leave(); throw new Error('PLACES_LEFT: this key votes no more, or not now') }
          return [{ id: hexToBytes(made.id), by: hexToBytes(self), agreements }]
        },
        // The session votes only once it has read what this key gave
        askOwn: heard => { for (const by of stretch.voters.signers) if (by !== self) heard(hexToBytes(by)) },
        handOn: votes => { this.#host.handOn(votes.map(bytesToHex)) },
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

  #leave(): void { this.#driver?.votes.close(); this.#driver = null }
  close(): void { this.#closed = true; this.#leave() }
}
