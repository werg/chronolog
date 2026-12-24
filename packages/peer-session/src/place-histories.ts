/**
 * The histories of a domain's topics as the votes held show them (chronolog-ledger,
 * docs/specs/10-MEMBER-CONSENSUS.md section 3). Needs no engine, no clock and no judgement of any entry: whoever
 * holds the votes and the entries they name comes to the same.
 *
 * **What a voter says of a place** is one word, the first that its chain gives: the entry it named there, or the
 * closing that comes next there, once it closed so far. So one `closed` is its word in every topic, also in those that
 * nobody here has heard of, and nothing is listed by topic.
 *
 * **Closings come by the calendar** (`PlaceTimes.everyMs`), and at the end of a stretch of voters. A topic that is closed
 * through a time has one history up to there, so its digest is made of the time alone (`historyClosed`).
 *
 * **What is final in a place** is what enough voters name (`placeWeight`), or what the first settlement says that
 * covers it. A settlement names a vote of all voters but the weight that may lie, each with its chain up to there, and
 * covers every place where all of them have a word: it is what more than half of them name, or else what the
 * settlement lists. The settlements of a stretch follow one another, so everybody finds the same one first.
 *
 * **Where the voters are drawn into groups** (member-groups.ts) each group closes and settles its own topics, and no word of
 * anybody else counts there. A topic goes to another group only at the end of a period. That is a closing, and what stands for
 * the history up to it follows from the time alone, so the next group needs nothing of the former one but that it closed.
 *
 * **Whoever isn't in a group** needn't have its votes: its members say which entries came in with each closing (`CameIn`), and what more of them say than may lie is so.
 */
import { bytesToHex, compareBytes, hexToBytes, NO_STEP } from '@chronolog/canonical'
import { closingDigest, HISTORY_START, historyAfter, historyClosed, NEXT_CLOSING, type CameIn, type ClosingSpan, type Settles, type VoteQuestion } from '@chronolog/kernel'
import { sameStretch, voteWeight, type Stretch } from './log-anchors.js'
import type { Groups } from './member-groups.js'
import { comesNext, inHistories, namedByMost, placeWeight, type TopicEntry } from './topic-histories.js'
import { agreedBy, type AgreeingVote } from './vote-agreements.js'
import { CLOSES, placeKey, type CameWord, type Vote, type VoteBook } from './vote-book.js'
import { mayLie, reachedBy } from './vote-decision.js'
import { closingFrom, closingUpTo, type PlaceTimes } from './periods.js'


export const closingAt = (topic: string, atMs: number): TopicEntry => ({ id: CLOSES, atMs, writes: [topic], closes: true })

/** Where a topic's history goes on. */
export interface Place {
  readonly stretch: Stretch
  readonly question: VoteQuestion & { readonly topic: string }
  readonly key: string
  /** The last entry or closing in it. */
  readonly last: TopicEntry
  /** The closing that comes next here, and the last one before. */
  readonly closesMs: number
  readonly sinceMs: number
}

/** The entries that may come before the closing that is next here: a little later ones too, but none of the next voters' time. */
export const mayStand = (place: Place, entry: TopicEntry, { waitMs }: PlaceTimes): boolean =>
  comesNext(entry, place.question.topic, place.last) && entry.atMs <= place.closesMs + (place.closesMs === place.stretch.untilMs ? 0 : waitMs)


export interface Settlement {
  readonly question: VoteQuestion
  readonly answer: Uint8Array
  readonly number: number
  readonly stretch: Stretch
  /** What the named votes say, and whose they are. */
  readonly book: VoteBook
  readonly voters: readonly string[]
  readonly listed: ReadonlyMap<string, string>
  /** What closes every topic in which none of them named anything. */
  readonly closedMs: number
  /** The date of the latest vote named. */
  readonly namedMs: number
  /** The votes that show it: those who agreed, the one that proposed it, and those it names. */
  readonly votes: readonly string[]
}

export interface PlaceHistoriesHost {
  readonly times: PlaceTimes
  /** Where the domain begins, or the time after the closing that this device starts from. */
  readonly startsMs: number
  /** Who votes on what is dated then, or null while that isn't known. */
  groupsAt(ms: number): Groups | null
  /** An entry held and checked, by its id. */
  entryOf(id: string): TopicEntry | undefined
  /** The entries held and checked that are dated in `span`: what a voter says came in is first compared with them. */
  entriesIn?(span: ClosingSpan): Iterable<TopicEntry>
  /** The ids that a digest of what came in stands for, where somebody sent them (`wantedLists`). */
  listOf?(digest: string): readonly string[] | undefined
}

/** What the voters say of a place, counted along as their votes come: the first word of each stands. */
interface Tally {
  readonly place: Place
  readonly need: number
  readonly said: Set<string>
  readonly weights: Map<string, number>
  /** So many settlements say nothing of it. */
  settlements: number
}

interface Topic {
  readonly entries: TopicEntry[]
  place: Place | null
  tally: Tally | null
}

/** The digest of the history after which a place is, by its key. */
const afterOf = (key: string): string => key.slice(0, 64)
const partOf = ({ from, group = 0 }: Stretch): string => `${from}/${group}`
/** Whether the votes of `by` count there. */
export const votesIn = ({ voters }: Stretch, by: string): boolean => { const i = voters.signers.indexOf(by); return i >= 0 && voteWeight(voters, i) > 0 }

const WEIGHTS = new WeakMap<Stretch, ReadonlyMap<string, number>>()
/** The voters of a stretch that have a weight. */
function weightsOf(stretch: Stretch): ReadonlyMap<string, number> {
  let weights = WEIGHTS.get(stretch)
  if (weights === undefined) WEIGHTS.set(stretch, weights = new Map(stretch.voters.signers.flatMap((by, i) => { const weight = voteWeight(stretch.voters, i); return weight > 0 ? [[by, weight] as const] : [] })))
  return weights
}

/** What `by` says of a place, or undefined while it has said nothing. */
export const wordOn = (book: VoteBook, { key, closesMs, sinceMs }: Place, by: string): ReturnType<VoteBook['word']> => book.word(by, key, closesMs, sinceMs)

/** The words of `voters` on a place; one without a word is left out. */
export function wordsOn(book: VoteBook, place: Place, voters: readonly string[] = place.stretch.voters.signers): Map<string, string> {
  const words = new Map<string, string>()
  for (const by of voters) { const word = wordOn(book, place, by); if (word !== undefined) words.set(by, word.entry) }
  return words
}

export class PlaceHistories {
  readonly #host: PlaceHistoriesHost
  readonly #topics = new Map<string, Topic>()
  /**
   * The topics that aren't as if nobody had ever named anything there, each with the places, from the one it is at on, for
   * which some voter did. One that is closed as far as the quiet ones and has nothing named after that is none of them, whatever came there before.
   */
  readonly #named = new Map<string, Set<string>>()
  /** Who named something in a place: null where several did. */
  readonly #namers = new Map<string, string | null>()
  /** How many of the book's votes were read, and how many lies it knew. */
  #linked = 0
  #lies = 0
  /** Through which time each voter had closed. */
  readonly #closedBy = new Map<string, number>()
  /** Topics that may go on, and whether all may. */
  readonly #news = new Set<string>()
  #allNew = true
  /** Whether somebody closed more since the last look at the quiet topics, and whether the voters of what comes next weren't known then. */
  #closedMoved = true
  #missing = false
  /** Enough agreed on a settlement that names votes which aren't here. */
  #owed = false
  /** The digests of the closings gone by, with their times. */
  readonly #closings = new Map<string, number>()
  #closingsMs: number
  readonly #settlements: Settlement[] = []
  readonly #asked: AgreeingVote[] = []
  #read = 0
  #book: VoteBook | null = null
  /** Through which time every group closed the topics in which nobody named anything: the end of a stretch, or this device's start. */
  #doneMs: number
  /** The same for each group that is or was further. */
  readonly #quiet = new Map<string, number>()
  /** By topic, the entry that is final there and missing here. */
  readonly #wanted = new Map<string, string>()
  /** By group and by topic, what others said came in, oldest first, and through which time. */
  readonly #given = new Map<string, { throughMs: number; readonly topics: Map<string, TopicEntry[]> }>()
  /** The questions about what came in that nothing was made of yet. */
  readonly #came = new Set<string>()
  #cameRead = 0
  readonly #wantedLists = new Map<string, readonly string[]>()
  /** What came in where this device closed it, by group and closing. */
  readonly #says = new Map<string, { readonly closedMs: number; readonly due: readonly CameIn[]; readonly lists: ReadonlyMap<string, readonly string[]> }>()
  /** What came in the places gone by after which somebody named something. */
  readonly #answers = new Map<string, string>()

  constructor(host: PlaceHistoriesHost) {
    this.#host = host
    this.#doneMs = this.#closingsMs = host.startsMs - 1
  }

  /** Take what is new: `all` is every vote held with a step on a settlement, in the order they came. */
  read(book: VoteBook, all: readonly AgreeingVote[]): void {
    if (book !== this.#book || book.lies !== this.#lies) this.#anew(book)
    for (; this.#linked < book.linked.length; this.#linked++) this.#hear(book, book.linked[this.#linked]!)
    const asked = this.#read < all.length
    for (; this.#read < all.length; this.#read++) this.#asked.push(all[this.#read]!)
    for (let first = asked || this.#missing || this.#owed; ; first = false) {
      this.#takeCame(book)
      this.#closeQuiet()
      const settles = first || this.#allNew, topics = this.#allNew ? [...this.#named.keys()] : [...this.#news, ...this.#wanted.keys()]
      this.#allNew = false
      this.#news.clear()
      for (const topic of topics) this.#advance(this.#topic(topic), topic)
      if (!settles || !this.#settle()) return
      this.#allNew = true
    }
  }

  /** Everything from the start: it is another book, or somebody's votes count no longer. What was final stays so. */
  #anew(book: VoteBook): void {
    this.#book = book
    this.#lies = book.lies
    this.#linked = book.linked.length
    this.#named.clear()
    this.#namers.clear()
    this.#closedBy.clear()
    for (const by of book.voters()) this.#closedBy.set(by, book.closedThrough(by))
    for (const t of this.#topics.values()) t.tally = null
    // Whoever is somewhere in a history has something to close there
    for (const [topic, { place }] of this.#topics) if (place !== null && place.last.closes !== true) this.#named.set(topic, new Set())
    this.#cameRead = 0
    this.#name(book)
    // What a settlement goes by counts there, also what a voter said that has shown another history since
    for (const s of this.#settlements) this.#name(s.book)
    this.#allNew = this.#closedMoved = true
  }

  #name(book: VoteBook): void { for (const { by, key, topic } of book.named()) this.#noteName(by, key, topic) }
  #noteName(by: string, key: string, topic: string): void {
    const namer = this.#namers.get(key)
    if (namer === undefined) this.#namers.set(key, by)
    else if (namer !== by) this.#namers.set(key, null)
    if (this.#answers.has(key)) return
    const keys = this.#named.get(topic)
    if (keys === undefined) this.#named.set(topic, new Set([key]))
    else keys.add(key)
  }

  /** One vote more. */
  #hear(book: VoteBook, vote: Vote): void {
    if (!book.counts(vote)) return
    const { by } = vote, closedMs = Math.min(vote.closed ?? Number.NEGATIVE_INFINITY, vote.atMs), wasMs = this.#closedBy.get(by) ?? Number.NEGATIVE_INFINITY
    for (const { key, topic } of vote.places ?? []) {
      this.#noteName(by, key, topic)
      this.#news.add(topic)
      this.#count(topic, by)
    }
    if (closedMs <= wasMs) return
    this.#closedBy.set(by, closedMs)
    this.#closedMoved = true
    for (const topic of this.#named.keys()) {
      const place = this.#topics.get(topic)?.tally?.place
      if (place !== undefined && place.closesMs <= closedMs && this.#count(topic, by)) this.#news.add(topic)
    }
  }

  /** Count the word of `by` on the place where `topic` is, if it is counted along and the word is new. */
  #count(topic: string, by: string): boolean {
    const tally = this.#topics.get(topic)?.tally
    if (tally == null || tally.said.has(by)) return false
    const weight = weightsOf(tally.place.stretch).get(by), word = weight === undefined ? undefined : wordOn(this.#book!, tally.place, by)
    if (word === undefined) return false
    tally.said.add(by)
    tally.weights.set(word.entry, (tally.weights.get(word.entry) ?? 0) + weight!)
    return true
  }
  #tally(t: Topic, topic: string, place: Place): Tally {
    if (t.tally?.place.key === place.key) return t.tally
    const { policy, voters } = place.stretch
    const tally = t.tally = { place, need: placeWeight(policy, voters), said: new Set<string>(), weights: new Map<string, number>(), settlements: 0 }
    for (const by of weightsOf(place.stretch).keys()) this.#count(topic, by)
    return tally
  }

  /** Whether somebody but `by` named something in this place. */
  namedByOthers(key: string, by: string): boolean { const namer = this.#namers.get(key); return namer !== undefined && namer !== by }

  get settlements(): readonly Settlement[] { return this.#settlements }
  /** The question that the next settlement among the voters of `stretch` answers, and who proposes before the others: whose votes the last one went by. */
  question(stretch: Stretch): { readonly question: VoteQuestion; readonly number: number; readonly ahead: readonly string[] } {
    const last = this.#settlements.findLast(s => sameStretch(s.stretch, stretch))
    return { question: { under: NO_STEP, topic: null, after: last?.answer ?? HISTORY_START, from: stretch.from }, number: (last?.number ?? -1) + 1, ahead: last?.voters ?? [] }
  }
  /** The votes on it by the voters of `stretch`: other groups may ask the same of themselves. */
  votesOn({ topic, after, from }: VoteQuestion, { group, voters }: Stretch): AgreeingVote[] {
    return this.#asked.filter(v => (group === undefined || voters.signers.includes(bytesToHex(v.by))) && v.agreements.some(s => s.topic === topic && s.from === from && compareBytes(s.after, after) === 0))
  }

  /** Through which time a topic is closed in which nobody named anything. */
  get quietMs(): number {
    const groups = this.#host.groupsAt(this.#doneMs + 1)
    return groups === null ? this.#doneMs : Math.min(...groups.all.map(stretch => this.quietOf(stretch)))
  }
  /** The same for the topics of these voters, as far as their time goes. */
  quietOf(stretch: Stretch): number { return Math.max(this.#quiet.get(partOf(stretch)) ?? Number.NEGATIVE_INFINITY, stretch.from - 1, this.#host.startsMs - 1) }
  /** The same for one topic, whoever decided about it. */
  #quietIn(topic: string): number {
    let ms = this.#doneMs
    for (let groups = this.#host.groupsAt(ms + 1); groups !== null; groups = this.#host.groupsAt(ms + 1)) {
      ms = this.quietOf(groups.of(topic))
      if (ms < groups.untilMs) break
    }
    return ms
  }
  /** Through which time every topic is closed: everything dated up to then is in or out. */
  get closedMs(): number {
    let ms = this.quietMs
    for (const topic of this.#named.keys()) ms = Math.min(ms, this.#behind(topic) ?? ms)
    return ms
  }
  /** Through which time the topics of these voters are. */
  closedOf(stretch: Stretch): number {
    let ms = this.quietOf(stretch)
    for (const topic of this.#named.keys()) if (sameStretch(this.place(topic)?.stretch, stretch)) ms = Math.min(ms, this.#behind(topic)!)
    return ms
  }
  #behind(topic: string): number | undefined { const last = this.place(topic)?.last; return last === undefined ? undefined : last.closes === true ? last.atMs : last.atMs - 1 }
  /**
   * The stretches begun by `nowMs` in which `by` votes and something isn't settled, oldest first. An old one can have a place that is open still, though all its other
   * topics are closed: somebody who lies named something there and closed the time as well.
   */
  openTo(by: string, nowMs: number): readonly Stretch[] {
    const open = new Set<string>(), out: Stretch[] = []
    let fromMs = this.#doneMs + 1
    for (const topic of this.#named.keys()) { const place = this.place(topic); if (place !== null) { open.add(partOf(place.stretch)); fromMs = Math.min(fromMs, place.stretch.from) } }
    for (let ms = Math.max(fromMs, this.#host.startsMs); ms <= nowMs;) {
      const groups = this.#host.groupsAt(ms)
      if (groups === null) break
      ms = groups.untilMs + 1
      const own = groups.all.find(stretch => votesIn(stretch, by))
      if (own !== undefined && (this.quietOf(own) < own.untilMs || open.has(partOf(own)))) out.push(own)
    }
    return out
  }
  /** Through which time `topic` is closed: nothing dated up to then can still come in there. */
  closedIn(topic: string): number {
    return (this.#topics.has(topic) ? this.#behind(topic) : undefined) ?? this.#quietIn(topic)
  }
  /** The last closing up to `ms` that every topic has behind it. Whoever starts there comes to the same as those who were there before. */
  closingBy(ms: number): number {
    const through = Math.min(ms, this.closedMs)
    let last = this.#host.startsMs - 1
    for (const at of this.#closings.values()) if (at <= through) last = Math.max(last, at)
    return last
  }
  /** The votes dated up to the closing `throughMs` that whoever starts there needs, to know how the settlements go on: of the last one that names no later vote, and of those after it. */
  shows(throughMs: number): readonly string[] {
    const now = this.#settlements.filter(s => s.stretch.untilMs > throughMs)
    return [...new Set(now.map(s => partOf(s.stretch)))].flatMap(part => {
      const own = now.filter(s => partOf(s.stretch) === part), first = own.findLastIndex(s => s.namedMs <= throughMs)
      return own.slice(Math.max(first, 0)).flatMap(s => s.votes)
    })
  }
  /** Entries that votes made final here and that are missing. What comes after them waits. */
  get wanted(): readonly string[] { return [...new Set(this.#wanted.values())] }

  /** Every topic in which something is open: some voter named something from its place on, or its last entry isn't closed over yet. */
  topics(): Iterable<string> { return this.#named.keys() }
  /** Where the history of `topic` goes on, or null while nobody knows who votes there. */
  place(topic: string): Place | null {
    const t = this.#topic(topic)
    this.#advance(t, topic)
    return t.place
  }
  /** The history of `topic` after the closing that was forgotten last. */
  history(topic: string): readonly TopicEntry[] {
    const place = this.place(topic), { entries } = this.#topic(topic)
    return place?.last.closes === true ? [...entries, place.last] : entries
  }
  /** What came in a place gone by, where that was said of it: an entry's id, or `CLOSES`. */
  answered(key: string): string | undefined { return this.#answers.get(key) }
  /** Whether an entry counts: `in` once it is in the history of every topic it writes, `out` once one of them has gone past it. */
  standing(entry: TopicEntry): 'in' | 'out' | 'open' { return inHistories(entry, topic => this.history(topic)) }

  /**
   * The place after the closing of `ms`, for a voter whose word on all before it is that they close: a quiet topic then
   * needs one exchange and not two. If enough name something there, all of them said so of what is before, and it closed.
   */
  placeAhead(place: Place, ms: number): Place | null {
    const ahead = this.#closedAt(place.question.topic, ms)
    return ahead !== null && sameStretch(ahead.stretch, place.stretch) ? ahead : null
  }

  /**
   * What the members of `stretch` can say of what came in there, oldest first: once all its topics are closed here, so everybody who says it says the same. A device that started in
   * the middle of a stretch begins after the first closing in which something came in, since it doesn't know the one before that.
   */
  cameIn(stretch: Stretch): readonly CameIn[] {
    const { times } = this.#host, { from, untilMs, group = 0 } = stretch, part = partOf(stretch), known = this.#says.get(part), groups = this.#host.groupsAt(from), closedMs = groups === null ? from - 1 : Math.min(untilMs, this.#settledIn(stretch, groups))
    if (known?.closedMs === closedMs) return known.due
    const closings = new Map<number, Set<string>>(), due: CameIn[] = [], lists = new Map<string, readonly string[]>()
    for (const [topic, { entries }] of this.#topics) {
      if ((entries.at(-1)?.atMs ?? -1) < from || groups === null || !sameStretch(groups.of(topic), stretch)) continue
      for (let i = entries.length - 1; i >= 0 && entries[i]!.atMs >= from; i--) {
        const { id, atMs, writes } = entries[i]!, at = Math.min(untilMs, closingFrom(times, atMs))
        // Of the next voters
        if (atMs > untilMs) continue
        if (at > closedMs || writes.some(other => other !== topic && sameStretch(groups.of(other), stretch) && !this.#topic(other).entries.some(e => e.id === id))) continue
        closings.set(at, (closings.get(at) ?? new Set()).add(id))
      }
    }
    let afterMs: number | null = from >= this.#host.startsMs ? from - 1 : null
    const says = (throughMs: number, given: Iterable<string>) => {
      if (afterMs === null) return
      const span = { afterMs, throughMs }, ids = [...given].sort(), digest = closingDigest(span, ids.map(hexToBytes))
      due.push({ from, group, span, digest })
      lists.set(bytesToHex(digest), ids)
    }
    for (const [at, ids] of [...closings].sort((a, b) => a[0] - b[0])) { says(at, ids); afterMs = at }
    const lastMs = closedMs === untilMs ? untilMs : closingUpTo(times, closedMs)
    if (lastMs > (afterMs ?? Number.POSITIVE_INFINITY)) says(lastMs, [])
    this.#says.set(part, { closedMs, due, lists })
    return due
  }
  /** The ids behind a digest of what came in, for somebody who has another one: what this device can say itself, or went by. */
  listOf(digest: string): readonly string[] | undefined {
    for (const { lists } of this.#says.values()) { const ids = lists.get(digest); if (ids !== undefined) return ids }
    return undefined
  }
  /** Through which time all is settled in the topics of `stretch`, also in those that haven't come so far as its period: they may still go on in the one before. */
  #settledIn(stretch: Stretch, groups: Groups): number {
    let ms = this.quietOf(stretch)
    for (const topic of this.#named.keys()) if (sameStretch(groups.of(topic), stretch)) ms = Math.min(ms, this.#behind(topic) ?? ms)
    return ms
  }
  /** Digests of what came in for which this device needs the ids, each with those who said it. */
  get wantedLists(): ReadonlyMap<string, readonly string[]> { return this.#wantedLists }

  /** Go by what more of a group say came in than may lie: at least one of them is honest, and has all of it settled. */
  #takeCame(book: VoteBook): void {
    for (; this.#cameRead < book.cameKeys.length; this.#cameRead++) this.#came.add(book.cameKeys[this.#cameRead]!)
    this.#wantedLists.clear()
    for (let more = this.#came.size > 0; more;) {
      more = false
      for (const key of this.#came) {
        const [from, group, throughMs] = key.split('/').map(Number) as [number, number, number], groups = this.#host.groupsAt(from)
        if (groups === null) continue
        const stretch = groups.from === from ? groups.all.find(s => (s.group ?? 0) === group) : undefined
        // It is about no group, or about what this device has behind it
        if (stretch === undefined || this.#settledIn(stretch, groups) >= Math.min(throughMs, stretch.untilMs)) { this.#came.delete(key); continue }
        const said = this.#agreedCame(stretch, book.came.get(key)!)
        if (said === null || this.#settledIn(stretch, groups) < said.word.span.afterMs) continue
        const ids = this.#idsOf(stretch, groups, said.word)
        if (ids === null) { this.#wantedLists.set(said.word.digest, said.by); continue }
        const entries = ids.map(id => this.#host.entryOf(id)), missing = ids.filter((_, i) => entries[i] === undefined)
        if (missing.length > 0) { for (const id of missing) this.#wanted.set(`${key}/${id}`, id); continue }
        const part = partOf(stretch), given = this.#given.get(part) ?? { throughMs, topics: new Map<string, TopicEntry[]>() }
        given.throughMs = throughMs
        for (const entry of (entries as TopicEntry[]).sort((a, b) => a.atMs - b.atMs || (a.id < b.id ? -1 : 1))) for (const topic of entry.writes) if (sameStretch(groups.of(topic), stretch)) given.topics.set(topic, [...given.topics.get(topic) ?? [], entry])
        this.#given.set(part, given)
        this.#quiet.set(part, Math.max(this.quietOf(stretch), throughMs))
        this.#came.delete(key)
        // Everything there goes on
        for (const topic of given.topics.keys()) this.#advance(this.#topic(topic), topic)
        // What was said of earlier voters' time is behind every topic by now
        if (this.closedMs >= from - 1) for (const old of this.#given.keys()) if (Number(old.split('/')[0]) < from) this.#given.delete(old)
        this.#allNew = this.#closedMoved = more = true
      }
    }
  }
  #agreedCame(stretch: Stretch, words: ReadonlyMap<string, CameWord | null>): { readonly word: CameWord; readonly by: readonly string[] } | null {
    const weights = weightsOf(stretch), by = new Map<string, { readonly word: CameWord; readonly by: string[]; weight: number }>()
    for (const [who, word] of words) {
      const weight = weights.get(who)
      if (weight === undefined || word === null) continue
      const same = by.get(word.digest) ?? { word, by: [], weight: 0 }
      same.by.push(who)
      same.weight += weight
      by.set(word.digest, same)
    }
    return [...by.values()].find(s => s.weight > mayLie(stretch.policy, stretch.voters)) ?? null
  }
  /** The ids behind what they said: what is held here if it comes to the same, or else what somebody sent. */
  #idsOf(stretch: Stretch, groups: Groups, { span, digest }: CameWord): readonly string[] | null {
    const same = (ids: readonly string[]) => bytesToHex(closingDigest(span, ids.map(hexToBytes))) === digest
    if (same([])) return []
    const held = [...this.#host.entriesIn?.(span) ?? []].filter(e => e.writes.some(topic => sameStretch(groups.of(topic), stretch))).map(e => e.id).sort()
    if (same(held)) return held
    const sent = this.#host.listOf?.(digest)
    return sent !== undefined && sent.every((id, i) => /^[0-9a-f]{64}$/u.test(id) && (i === 0 || sent[i - 1]! < id)) && same(sent) ? sent : null
  }
  /** What others said comes next in a place: an entry, or its closing. */
  #givenAt(topic: string, { stretch, last, closesMs }: Place): TopicEntry | typeof CLOSES | null {
    const given = this.#given.get(partOf(stretch))
    if (given === undefined || given.throughMs < closesMs) return null
    const next = given.topics.get(topic)?.find(e => comesNext(e, topic, last))
    return next !== undefined && next.atMs <= closesMs ? next : CLOSES
  }

  #topic(topic: string): Topic {
    let t = this.#topics.get(topic)
    if (t === undefined) this.#topics.set(topic, t = { entries: [], place: this.#closedAt(topic, this.#host.startsMs - 1), tally: null })
    return t
  }
  #closedAt(topic: string, ms: number): Place | null { return this.#placeAt(topic, historyClosed(ms), closingAt(topic, ms), ms) }
  #placeAt(topic: string, after: Uint8Array, last: TopicEntry, sinceMs: number): Place | null {
    const nextMs = last.closes === true ? last.atMs + 1 : last.atMs, stretch = this.#host.groupsAt(nextMs)?.of(topic)
    if (stretch === undefined) return null
    const question = { under: NO_STEP, topic, after, from: stretch.from }
    return { stretch, question, key: placeKey(question), last, closesMs: Math.min(stretch.untilMs, closingFrom(this.#host.times, nextMs)), sinceMs }
  }

  #advance(t: Topic, topic: string): void {
    this.#wanted.delete(topic)
    this.#goOn(t, topic)
    const keys = this.#named.get(topic)
    if (keys === undefined || t.place === null) return
    // What was named in a place gone by says nothing any more
    for (const key of keys) if (this.#answers.has(key) || Number(key.split('/', 2)[1]) < t.place.stretch.from || (this.#closings.get(afterOf(key)) ?? Number.POSITIVE_INFINITY) < t.place.sinceMs) keys.delete(key)
    if (keys.size === 0 && t.place.last.closes === true) this.#named.delete(topic)
  }
  #goOn(t: Topic, topic: string): void {
    // Who votes there may have come to be known
    if (t.place === null) { const last = t.entries.at(-1); if (last === undefined) t.place = this.#closedAt(topic, this.#host.startsMs - 1) }
    const named = this.#named.get(topic)
    for (let place = t.place; place !== null; t.place = place) {
      const { question: { after }, closesMs } = place, given = this.#givenAt(topic, place)
      if (named?.has(place.key) !== true && (given === null || given === CLOSES)) {
        // Up to the next closing after which somebody named something, all is as in a topic where nobody did
        let through = Math.min(this.#quietIn(topic), place.stretch.untilMs)
        for (const other of named ?? []) { const at = this.#closings.get(afterOf(other)); if (at !== undefined && at >= closesMs) through = Math.min(through, at) }
        const next = given === null ? undefined : this.#given.get(partOf(place.stretch))!.topics.get(topic)?.find(e => comesNext(e, topic, place!.last))
        if (next !== undefined) through = Math.min(through, closingFrom(this.#host.times, next.atMs) - this.#host.times.everyMs)
        if (through < closesMs) return
        place = this.#closedAt(topic, through)
        if (place === null) return
        continue
      }
      const answer = given === null ? this.#answer(t, topic, place) : given === CLOSES ? CLOSES : given.id
      if (answer === null) return
      if (answer !== CLOSES && this.#host.entryOf(answer) === undefined) { this.#wanted.set(topic, answer); return }
      this.#answers.set(place.key, answer)
      if (answer === CLOSES) place = this.#closedAt(topic, closesMs)
      else {
        const entry = this.#host.entryOf(answer)!
        t.entries.push(entry)
        place = this.#placeAt(topic, historyAfter(after, hexToBytes(answer)), entry, place.sinceMs)
      }
      if (place === null) return
    }
  }

  /** What is final in a place, or null. */
  #answer(t: Topic, topic: string, place: Place): string | null {
    const { voters } = place.stretch, tally = this.#tally(t, topic, place)
    for (const [entry, weight] of tally.weights) if (weight >= tally.need) return entry
    for (; tally.settlements < this.#settlements.length; tally.settlements++) {
      const s = this.#settlements[tally.settlements]!
      if (!sameStretch(s.stretch, place.stretch)) continue
      const listed = s.listed.get(place.key)
      if (listed !== undefined) return listed
      const words = wordsOn(s.book, place, s.voters), most = words.size < s.voters.length ? null : namedByMost(voters, words)
      if (most !== null) return most
    }
    return null
  }

  /** How far enough voters closed, or all that a settlement names. */
  #closeQuiet(): void {
    if (!this.#closedMoved && !this.#missing) return
    this.#closedMoved = this.#missing = false
    const host = this.#host, { times } = host
    let latestMs = this.#doneMs
    for (let groups = host.groupsAt(this.#doneMs + 1); groups !== null; groups = host.groupsAt(groups.untilMs + 1)) {
      const { untilMs, all } = groups
      let done = 0
      for (const stretch of all) {
        if (this.quietOf(stretch) < untilMs) {
          let ms = reachedBy(stretch.voters, by => this.#book!.closedThrough(by), placeWeight(stretch.policy, stretch.voters))
          for (const s of this.#settlements) if (sameStretch(s.stretch, stretch)) ms = Math.max(ms, s.closedMs)
          const through = ms >= untilMs ? untilMs : closingUpTo(times, ms)
          if (through > this.quietOf(stretch)) { this.#quiet.set(partOf(stretch), through); this.#allNew = true }
        }
        latestMs = Math.max(latestMs, this.quietOf(stretch))
        if (this.quietOf(stretch) >= untilMs) done++
      }
      if (done === all.length && this.#doneMs + 1 >= groups.from) this.#doneMs = untilMs
      // The topics of a group that is through go on with the next voters
      if (done === 0) break
    }
    for (;;) {
      const groups = host.groupsAt(this.#closingsMs + 1)
      if (groups === null) { this.#missing = true; return }
      const next = Math.min(groups.untilMs, closingFrom(times, this.#closingsMs + 1))
      if (next > latestMs) return
      this.#closings.set(bytesToHex(historyClosed(next)), this.#closingsMs = next)
    }
  }

  /**
   * What the next settlement answers, and what it says, if the votes here show one. Where this device starts in the middle of a stretch, it goes on from one that names nothing later
   * than the start, which it is given with all its votes (`shows`). Those may show as well that an earlier one was agreed, whose own votes nobody sends: it says nothing of what comes here.
   */
  #next(stretch: Stretch): Settlement | null {
    const next = this.question(stretch)
    if (next.number > 0 || stretch.from >= this.#host.startsMs) return this.#made(stretch, next.question, next.number)
    const steps = this.#asked.filter(v => votesIn(stretch, bytesToHex(v.by))).flatMap(v => v.agreements.filter(s => s.topic === null && s.from === stretch.from))
    for (const after of new Set(steps.map(s => bytesToHex(s.after)))) {
      const made = this.#made(stretch, { ...next.question, after: hexToBytes(after) }, after === bytesToHex(HISTORY_START) ? 0 : null)
      if (made !== null && (made.number === 0 || made.namedMs < this.#host.startsMs)) return made
    }
    return null
  }
  #made(stretch: Stretch, question: VoteQuestion, number: number | null): Settlement | null {
    const votes = this.votesOn(question, stretch), agreed = agreedBy(question, { ...stretch.voters, from: stretch.from }, votes)
    if (agreed === null) return null
    this.#owed = true
    for (const vote of votes) for (const step of vote.agreements) {
      if (step.step !== 'propose' || step.settles === undefined || compareBytes(step.answer, agreed.answer) !== 0 || (number !== null && step.settles.number !== number)) continue
      const says = settledBy(this.#book!, stretch, step.votes.map(bytesToHex), step.settles)
      if (says !== null) return { question, answer: agreed.answer, number: step.settles.number, stretch, ...says, votes: [...new Set([...agreed.votes, vote.id, ...step.votes].map(bytesToHex))].sort() }
    }
    return null
  }

  /** Count the settlement that comes next, if the votes show one and those that it names are here. */
  #settle(): boolean {
    this.#owed = false
    const froms = new Set(this.#asked.flatMap(v => v.agreements.map(s => s.from)))
    for (const stretch of [...froms].flatMap(from => { const groups = this.#host.groupsAt(from); return groups?.from === from ? groups.all : [] })) {
      const made = this.#next(stretch)
      if (made === null) continue
      this.#name(made.book)
      this.#closedMoved = true
      this.#settlements.push(made)
      return true
    }
    return false
  }
}

/** What a settlement among the voters of `stretch` says, or null while a vote it names is missing. If one is from before this device's start, so is all it says. */
function settledBy(book: VoteBook, stretch: Stretch, votes: readonly string[], { places }: Settles): Pick<Settlement, 'book' | 'voters' | 'listed' | 'closedMs' | 'namedMs'> | null {
  const named = book.asOf(votes)
  if (named === 'invalid' || 'missing' in named) return null
  const voters = votes.map(id => book.voterOf(id)!), question = { under: NO_STEP, from: stretch.from }, namedMs = Math.max(...votes.map(id => book.dateOf(id)!))
  if (named.voters().length < votes.length) return { book: named, voters, listed: new Map(), closedMs: Number.NEGATIVE_INFINITY, namedMs }
  return {
    book: named, voters, namedMs, closedMs: Math.min(...voters.map(by => named.closedThrough(by))),
    listed: new Map(places.map(p => [placeKey({ ...question, topic: p.topic, after: p.after }), compareBytes(p.answer, NEXT_CLOSING) === 0 ? CLOSES : bytesToHex(p.answer)])),
  }
}
