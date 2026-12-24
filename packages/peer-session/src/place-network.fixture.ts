import { bytesToHex, hexToBytes, principalIdSync } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { decodeAnyEntry, encodeEntry, entryCopy, entryId, entryRoot, sealEntries, voteParts, type EntryHead, type EntryPart } from '@chronolog/kernel'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { MemoryBytesStore } from '@chronolog/records'
import { Clock } from './committee-network.fixture.js'
import { committeePolicy, resolveSettlement, type Stretch } from './log-anchors.js'
import { groupsOf, oneGroup, type Groups } from './member-groups.js'
import { signVote } from './own-votes.js'
import { PlaceHistories, type Place } from './place-histories.js'
import { PlaceVoter, type PlaceVoterTimes } from './place-voter.js'
import type { MayComeNext, TopicEntry } from './topic-histories.js'
import type { AgreeingVote } from './vote-agreements.js'
import { agreeingOf, VoteBook, voteOf } from './vote-book.js'

const openVote = (bytes: Uint8Array) => { const entry = decodeAnyEntry(bytes); if ('sealing' in entry) throw new Error('a vote is open here'); return entry }
/** At the start of a closing's time. */
export const GENESIS = 1_766_400_000_000
const LOG_ID = new Uint8Array(32).fill(0xaa), DOMAIN = 'pay'
export const TIMES: PlaceVoterTimes = { everyMs: 60_000, waitMs: 2_000, aheadMs: 5_000, unknownMs: 1_000, decidingMs: 300, exchangeMs: 400 }

type Said = Parameters<typeof voteParts>[0]

export class Device {
  readonly seed: Uint8Array
  readonly key: Uint8Array
  readonly id: string
  readonly principal: Uint8Array
  book = new VoteBook()
  agreeing: AgreeingVote[] = []
  histories: PlaceHistories
  voter: PlaceVoter | null = null
  readonly entries = new Map<string, { readonly entry: TopicEntry; readonly sinceMs: number }>()
  readonly votes = new Map<string, Uint8Array>()
  readonly store = new MemoryBytesStore()
  #kept = false
  /** How far its clock is ahead, and whether it runs. */
  aheadMs = 0
  awake = true
  /** Its votes that went out with tags alone, the last one last. */
  bare: Uint8Array[] = []
  /** Its last vote, and its last date. */
  last: Uint8Array | null = null
  lastMs = 0
  /** When each entry was in or out here. */
  readonly decided = new Map<string, { readonly is: 'in' | 'out'; readonly atMs: number }>()
  constructor(readonly index: number, readonly net: PlaceNetwork) {
    this.seed = new Uint8Array(32).fill(index + 1)
    this.key = mldsa65PublicKeyFromSeedSync(this.seed)
    this.principal = principalIdSync(this.key)
    this.id = bytesToHex(this.principal)
    this.histories = this.#read()
  }
  #read(): PlaceHistories { return new PlaceHistories({ times: this.net.times, startsMs: GENESIS, groupsAt: ms => this.net.groupsAt(ms), entryOf: id => this.entries.get(id)?.entry }) }
  now = (): number => this.net.clock.now() + this.aheadMs

  /** Sign a vote after its last one, or after `after`: a liar's other history. */
  async sign(said: Said, after = this.last, signed = true): Promise<{ readonly id: string; readonly bytes: Uint8Array }> {
    const at = this.lastMs = Math.max(this.now(), this.lastMs + 1)
    const head: EntryHead = { log: LOG_ID, domain: `votes/${DOMAIN}`, by: this.principal, at }, parts: EntryPart[] = [['after', after], ...voteParts(said)]
    const { id, entry } = await signVote({ publicKey: this.key, signingSeed: this.seed }, head, parts, undefined, signed)
    this.last = id
    this.net.count(said, entry.length)
    if (!signed) this.net.made.bare++
    return { id: bytesToHex(id), bytes: entry }
  }
  /** One after another, as `OwnVotes` does it: two at once would follow the same vote. */
  vote(said: Said): Promise<{ readonly id: string }> { return this.#voting = this.#voting.then(() => this.#vote(said)) }
  #voting: Promise<{ readonly id: string }> = Promise.resolve({ id: '' })
  async #vote(said: Said): Promise<{ readonly id: string }> {
    const names = said.closed == null && said.came == null && (said.agreements ?? []).length === 0, { id, bytes } = await this.sign(said, this.last, !this.net.tags || !names)
    this.take(bytes)
    if (this.net.tags && names) { this.bare.push(bytes); this.net.send(this, { vote: bytes }, this.net.tagged(this)) } else this.#give(bytes)
    return { id }
  }
  /** A signed vote, with those before it that only had tags. */
  #give(bytes: Uint8Array): void { this.net.send(this, { vote: bytes, before: this.bare.splice(0).reverse() }) }
  /** Sign the last vote, if it only had tags. */
  show(): Promise<void> {
    const last = this.bare.pop()
    if (last !== undefined) {
      const entry = openVote(last), id = entryId(entry.head, entryRoot(entry.seed, entry.parts)), bytes = encodeEntry({ ...entry, seal: sealEntries([entryCopy(id, null)], this.seed)[0]! })
      this.book.shown(bytesToHex(id))
      this.net.made.shown++
      this.#give(bytes)
    }
    return Promise.resolve()
  }
  /** A signed vote, and with it those that came with tags alone: its signature stands for as much of them as one follows from the next. */
  takeShown(bytes: Uint8Array, before: readonly Uint8Array[] = []): void {
    let next = openVote(bytes)
    for (const b of before) {
      const entry = openVote(b), after = voteOf({ id: this.principal, head: next.head, parts: next.parts })?.after
      if (after !== bytesToHex(entryId(entry.head, entryRoot(entry.seed, entry.parts)))) break
      this.take(b, true)
      next = entry
    }
    this.take(bytes)
  }
  /** `shown`: a signature stands for it, its own or that of a later one. */
  take(bytes: Uint8Array, shown = false): void {
    const entry = openVote(bytes), raw = entryId(entry.head, entryRoot(entry.seed, entry.parts)), id = bytesToHex(raw)
    if (shown || entry.seal !== null) this.book.shown(id)
    if (this.votes.has(id)) { if (entry.seal !== null) this.votes.set(id, bytes); return }
    this.votes.set(id, bytes)
    const of = { id: raw, head: entry.head, parts: entry.parts }, steps = agreeingOf(of), vote = voteOf(of)
    if (steps !== null) this.agreeing.push(steps)
    if (vote !== null) { if (shown || entry.seal !== null) this.book.add(vote); else this.book.addTagged(vote) }
    this.read()
  }
  hold(entry: TopicEntry): void {
    if (!this.entries.has(entry.id)) this.entries.set(entry.id, { entry, sinceMs: this.now() })
    this.read()
  }
  read(): void {
    this.histories.read(this.book, this.agreeing)
    for (const { entry } of this.entries.values()) {
      if (this.decided.has(entry.id)) continue
      const is = this.histories.standing(entry)
      if (is !== 'open') this.decided.set(entry.id, { is, atMs: this.net.clock.now() })
    }
  }
  /** What somebody finds who starts at the closing `throughMs` with this device's later votes, and the earlier ones it is told to take along. */
  startedAt(throughMs: number): PlaceHistories {
    const from = new Set([...this.book.startAt(throughMs), ...this.histories.shows(throughMs)]), book = new VoteBook({ from: throughMs }), agreeing: AgreeingVote[] = []
    for (const [id, bytes] of this.votes) {
      const { head, parts } = openVote(bytes)
      if (this.book.onlyTagged(id) || head.at! <= throughMs && !from.has(id)) continue
      const of = { id: hexToBytes(id), head, parts }, steps = agreeingOf(of), vote = voteOf(of)
      if (steps !== null) agreeing.push(steps)
      if (vote !== null) book.add(vote)
    }
    const histories = new PlaceHistories({ times: this.net.times, startsMs: throughMs + 1, groupsAt: ms => this.net.groupsAt(ms), entryOf: id => { const entry = this.entries.get(id)?.entry; return entry === undefined || entry.atMs <= throughMs ? undefined : entry } })
    histories.read(book, agreeing)
    return histories
  }
  /**
   * What somebody finds who has no votes of these groups but what `said` voters say came in. Such a device has every entry, and asks for the ids where it can't tell what they stand for.
   * `lists`: how often it had to.
   */
  listening(said: ReadonlySet<string>): { readonly histories: PlaceHistories; readonly lists: number } {
    const book = new VoteBook(), honest = this.net.devices.filter(d => d.voter !== null)
    let lists = 0
    const histories = new PlaceHistories({
      times: this.net.times, startsMs: GENESIS, groupsAt: ms => this.net.groupsAt(ms), entryOf: id => this.entries.get(id)?.entry,
      entriesIn: ({ afterMs, throughMs }) => [...this.entries.values()].map(e => e.entry).filter(e => e.atMs > afterMs && e.atMs <= throughMs),
      listOf: digest => { const ids = honest.map(d => d.histories.listOf(digest)).find(l => l !== undefined); if (ids !== undefined) lists++; return ids },
    })
    for (const [id, bytes] of this.votes) {
      const { head, parts } = openVote(bytes), vote = voteOf({ id: hexToBytes(id), head, parts })
      if (vote?.came === undefined || !said.has(vote.by)) continue
      book.add({ ...vote, lists: [], also: [], closed: null, places: [], root: null })
      histories.read(book, [])
    }
    return { histories, lists }
  }
  /** Runs, or runs again from what it stored. */
  start(): void {
    this.histories = this.#read()
    this.read()
    let journal: Promise<ProtocolStepJournal> | null = null
    const { net } = this
    this.voter?.close()
    this.voter = new PlaceVoter({
      domain: DOMAIN, self: this.id, clock: { now: this.now, after: net.clock.after }, times: net.times, histories: this.histories, book: () => this.book,
      saysCame: net.saysCame, held: () => [...this.entries.values()].filter(h => h.entry.atMs > this.histories.closedMs), entryOf: id => this.entries.get(id)?.entry,
      mayComeNext: (e, place) => net.mayComeNext(e, place, this), groupsAt: ms => net.groupsAt(ms),
      journal: () => journal ??= ProtocolStepJournal.open({ store: this.store, logId: bytesToHex(LOG_ID), signer: bytesToHex(this.key), owner: `run ${net.runs++}`, ...this.#kept ? {} : { create: true } }).then(j => { this.#kept = true; return j }),
      engine: net.engine, vote: said => this.vote(said), show: () => this.show(), handOn: () => undefined, want: () => undefined,
    })
  }
}

/** Devices over a network that takes `delayMs` and loses what `cut` says. Votes are real entries. */
export class PlaceNetwork {
  readonly clock = new Clock()
  readonly devices: Device[]
  delayMs = (_from: Device, _to: Device): number => 100
  cut = (_from: Device, _to: Device): boolean => false
  mayComeNext: (entry: TopicEntry, place: Place, by: Device) => ReturnType<MayComeNext> = () => ({ waitMs: 0 })
  runs = 0
  saysCame = false
  /** Whether votes go out with tags alone where they may. */
  tags = false
  /** Whom a voter tags its votes for: all others, or those a liar picks. */
  tagged = (_from: Device): readonly Device[] => this.devices
  readonly made = { bare: 0, shown: 0, votes: 0, bytes: 0, steps: 0, words: 0, closings: 0 }
  #groups: readonly Groups[]
  #entries = 0
  constructor(readonly engine: () => Promise<ProtocolEngineFactory>, count: number, readonly liars: number, readonly times: PlaceVoterTimes = TIMES) {
    this.clock.time = GENESIS
    this.#groups = []
    this.devices = Array.from({ length: count }, (_, i) => new Device(i, this))
    this.voters([GENESIS, this.devices])
  }
  /** Who votes from when on, all together or in the groups that are given. A liar may be in each. */
  voters(...from: (readonly [number, readonly Device[], (readonly (readonly Device[])[])?])[]): void {
    this.#groups = from.map(([at, who, groups], i) => {
      const stretch: Stretch = {
        from: at, untilMs: (from[i + 1]?.[0] ?? Number.POSITIVE_INFINITY) - 1, policy: resolveSettlement(committeePolicy(who.map(d => bytesToHex(d.key)), 'majority', { equivocators: this.liars }))!,
        voters: { from: at, signers: who.map(d => d.id).sort() },
      }
      return groups === undefined ? oneGroup(stretch) : groupsOf(stretch, bytesToHex(new Uint8Array(32).fill(i)), groups.map(g => ({ from: at, signers: g.map(d => d.id).sort(), liars: this.liars })))
    })
  }
  groupsAt(ms: number): Groups | null { return this.#groups.find(s => s.from <= ms && ms <= s.untilMs) ?? null }
  count({ places, agreements, closed }: Said, bytes: number): void {
    this.made.votes++
    this.made.bytes += bytes
    this.made.steps += agreements?.length ?? 0
    this.made.words += places?.length ?? 0
    if (closed != null) this.made.closings++
  }
  send(from: Device, what: { readonly vote: Uint8Array; readonly before?: readonly Uint8Array[] } | { readonly entry: TopicEntry }, to: readonly Device[] = this.devices): void {
    for (const other of to) if (other !== from && !this.cut(from, other)) this.clock.after(this.delayMs(from, other), () => {
      if (!other.awake || this.cut(from, other)) return
      if ('vote' in what) { if (what.before === undefined) other.take(what.vote); else other.takeShown(what.vote, what.before) } else other.hold(what.entry)
      void other.voter?.look()
    })
  }
  /** Somebody at `by` writes an entry now, and it goes to all, or to `to`. */
  write(by: Device, writes: readonly string[], over: Partial<TopicEntry> = {}, to?: readonly Device[]): TopicEntry {
    const entry: TopicEntry = { id: (++this.#entries).toString(16).padStart(4, '0').repeat(16), atMs: by.now(), writes, ...over }
    by.hold(entry)
    void by.voter?.look()
    this.send(by, { entry }, to)
    return entry
  }
  /** The two come to hold the same. */
  meet(a: Device, b: Device): void {
    for (const [x, y] of [[a, b], [b, a]] as const) {
      for (const { entry } of x.entries.values()) y.hold(entry)
      for (const [id, bytes] of x.votes) if (!x.book.onlyTagged(id)) y.take(bytes, true)
      void y.voter?.look()
    }
  }
  start(...who: readonly Device[]): void { for (const d of who.length === 0 ? this.devices : who) d.start() }
  async run(ms: number, done: () => boolean = () => false): Promise<void> {
    const until = this.clock.time + ms
    for (;;) {
      for (const d of this.devices) if (d.awake) await d.voter?.settled()
      if (done()) return
      // Each looks when it said it would
      const due = Math.min(...this.devices.map(d => d.awake ? (d.voter?.dueAt() ?? Number.POSITIVE_INFINITY) - d.aheadMs : Number.POSITIVE_INFINITY))
      const timer = Math.min(...[...this.clock.timers].map(t => t.at))
      if (Math.min(due, timer) > until) { this.clock.time = until; return }
      if (timer <= due) { this.clock.next(until); continue }
      this.clock.time = Math.max(this.clock.time, due)
      for (const d of this.devices) if (d.awake && (d.voter?.dueAt() ?? Number.POSITIVE_INFINITY) - d.aheadMs <= this.clock.time) await d.voter!.look()
    }
  }
  stop(): void { for (const d of this.devices) d.voter?.close() }
}
