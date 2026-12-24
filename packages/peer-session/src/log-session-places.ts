/**
 * Domains that settle each topic by itself, in a session (docs/FINALITY.md#histories-by-topic): what the votes say of
 * their entries, and this device's own voice.
 */
import type { PrincipalId } from '@chronolog/canonical'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import type { CommitteeClock } from './clock.js'
import type { SessionTags } from './log-session-tags.js'
import type { SessionVotes } from './log-session-votes.js'
import { PlaceHistories, votesIn, type Place } from './place-histories.js'
import { PlaceVoter, type PlaceVoterTimes } from './place-voter.js'
import { placeWeight, type MayComeNext, type TopicEntry } from './topic-histories.js'
import type { Groups } from './member-groups.js'
import { voteWeight, type DomainDecisions, type FactDecision, type HeldFact, type Stretch } from './log-anchors.js'
import { VotingPeriods, type VotersThen } from './voting-periods.js'
import { VOTING_PERIODS } from './periods.js'

export interface SessionPlacesHost {
  readonly votes: SessionVotes
  readonly clock: CommitteeClock
  /** What voters settle by; null: this device names and closes, and leaves the rest to others. */
  readonly engine: (() => Promise<ProtocolEngineFactory>) | null
  /** Whether this device may vote yet. */
  mayVote(): boolean
  /** This device gave a vote: count it. */
  given(domain: string): void
  /** Votes by tag, for the domains whose votes everybody may read; null: this device signs each of its own. */
  tags(domain: string): SessionTags | null
  /** From how many voters on a group's votes go by tag. */
  readonly tagsFrom?: number | undefined
}

/** With fewer voters a signature on each vote costs little, and everybody can check it. */
const TAGS_FROM = 16
/** So long this device signs every vote after somebody asked who doesn't vote with it: that one can't check a tag. */
const ASKED_MS = 2_000
/** So often at most a device looks which keys it still lacks. */
const PREPARE_MS = 1_000

/** An entry with all that its outcome rests on. */
export interface UsedEntry extends TopicEntry {
  /** What it adds to: others may add before it, and it counts there at once. */
  readonly adds: readonly string[]
  /** What it only reads. */
  readonly reads: readonly string[]
  /** Of all these the topics where something earlier that comes later could still make it fail: it lasts only once they are closed up to its date. */
  readonly awaits: readonly string[]
  /** Through which time the authority has to be final so that nothing it says can change this entry any more. */
  readonly ruledMs: number
}

/** What a session holds of a domain when it decides it. */
export interface PlacesNow {
  readonly genesisMs: number
  /** The time after the closing that this device starts from, or the genesis. */
  readonly startsMs: number
  /** The calendar of closings, how long after one what is dated before it may still come, and how far ahead a date may be. */
  readonly times: Pick<PlaceVoterTimes, 'everyMs' | 'waitMs' | 'aheadMs'>
  /** Through which time the authority is final here: nothing in the domain is final past that. */
  readonly authorityFinalMs: number
  votersAt(ms: number): VotersThen | null | 'later'
  readonly facts: readonly HeldFact[]
  /** An entry held, with the topics it writes. One that writes none has no place anywhere, and is out. */
  entryOf(id: string): UsedEntry | undefined
  mayComeNext(entry: TopicEntry, place: Place): ReturnType<MayComeNext>
}

interface Line {
  readonly domain: string
  now: PlacesNow
  readonly periods: VotingPeriods
  readonly histories: PlaceHistories
  readonly voter: PlaceVoter
  /** Since when this device holds each entry whose time isn't closed. */
  readonly since: Map<string, number>
  /** What is in or out stays so. */
  readonly decided: Map<string, FactDecision>
  /** Those that `lasting` found, and what it went by. */
  lasts: { readonly by: string; readonly ids: ReadonlySet<string> }
  /** How often it was decided. */
  turn: number
  /** Until when every vote is signed. */
  signsUntilMs: number
}

/** A device's own pace: what can't be judged holds up a topic so long, and an exchange takes about so long. */
const PACE = { unknownMs: 1_000, decidingMs: 300, exchangeMs: 400 }

export class SessionPlaces {
  readonly #host: SessionPlacesHost
  readonly #lines = new Map<string, Line>()
  /** Something that others named is missing here: the next sync may bring it. */
  #wantsMs = Number.POSITIVE_INFINITY
  #closed = false

  constructor(host: SessionPlacesHost) { this.#host = host }

  /** What the votes held say of every entry of `domain`. */
  decide(domain: string, now: PlacesNow): DomainDecisions {
    const line = this.#line(domain, now), decisions = new Map<string, FactDecision>()
    line.now = now
    line.turn++
    const { votes, clock } = this.#host, { histories, decided, since } = line
    histories.read(votes.book(domain), votes.agreeing(domain))
    for (const { id, t } of now.facts) {
      if (t > histories.closedMs && !since.has(id)) since.set(id, clock.now())
      let is = decided.get(id)
      if (is === undefined) {
        const entry = now.entryOf(id), standing = entry === undefined ? 'open' : entry.writes.length === 0 ? 'out' : histories.standing(entry)
        if (standing === 'open') continue
        decided.set(id, is = standing === 'in' ? 'accepted' : 'refused')
      }
      decisions.set(id, is)
    }
    // Always at a closing: there everybody has one history
    const finalMs = histories.closingBy(now.authorityFinalMs)
    // The genesis itself closes nothing, and the state this device started from everything before it
    return { decisions, finalThroughMs: finalMs < now.genesisMs ? null : finalMs, waitingOn: [] }
  }

  /**
   * Whether `id`, which is in, also keeps its effect. Its places are settled, so nothing comes before it in the topics it writes. What can still change it is
   * something earlier that adds to one of them, what others write in a topic it only reads, or a rule its voters needn't have known. So it lasts once all of these are settled as well, and
   * at the latest when its time is closed.
   *
   * `succeeded` says it of the fold here. A refusal can still turn into a success, by what somebody adds, and then those after it in its topics may come to something else.
   * `moves` changes with that fold.
   */
  lasting(domain: string, id: string, moves: number, succeeded: (id: string) => boolean): boolean {
    const line = this.#lines.get(domain)
    if (line === undefined) return false
    const { now, histories, decided } = line, by = `${line.turn}/${moves}`
    if (line.lasts.by !== by) {
      const ids = new Set<string>(), open = new Set<string>()
      const facts = now.facts.filter(f => f.t > histories.closedMs && decided.get(f.id) !== 'refused').sort((a, b) => a.t - b.t || (a.id < b.id ? -1 : 1))
      for (const { id, t } of facts) {
        const entry = now.entryOf(id)
        // It may touch anything
        if (entry === undefined) break
        if (decided.get(id) === 'accepted' && entry.ruledMs <= now.authorityFinalMs && ![...entry.writes, ...entry.reads].some(topic => open.has(topic)) && entry.awaits.every(topic => histories.closedIn(topic) >= t) && succeeded(id)) ids.add(id)
        else for (const topic of [...entry.writes, ...entry.adds]) open.add(topic)
      }
      line.lasts = { by, ids }
    }
    const fact = now.entryOf(id)
    return line.lasts.ids.has(id) || (fact !== undefined && fact.atMs <= histories.closedMs && decided.get(id) === 'accepted')
  }

  #line(domain: string, now: PlacesNow): Line {
    const known = this.#lines.get(domain)
    if (known !== undefined) return known
    const { votes, clock, engine } = this.#host, { genesisMs, startsMs } = now, times = { ...now.times, ...PACE }
    const at = (): PlacesNow => line.now
    const periods = new VotingPeriods({ genesisMs, startsMs, times: VOTING_PERIODS, authorityFinalMs: () => at().authorityFinalMs, votersAt: ms => at().votersAt(ms) })
    const groupsAt = (ms: number) => periods.at(ms), entryOf = (id: string) => at().entryOf(id)
    const histories = new PlaceHistories({ times, startsMs, groupsAt, entryOf })
    const line: Line = {
      domain, now, periods, histories, decided: new Map(), since: new Map(), lasts: { by: '', ids: new Set() }, turn: 0, signsUntilMs: Number.NEGATIVE_INFINITY,
      voter: new PlaceVoter({
        domain, self: votes.self, clock, times, histories, book: () => votes.book(domain), groupsAt, entryOf,
        held: () => this.#open(line), mayComeNext: (entry, place) => at().mayComeNext(entry, place),
        journal: () => votes.journal(), engine: engine ?? (() => Promise.reject(new Error('CONSENSUS_ENGINE_MISSING: this session has none to settle with'))),
        vote: async said => { const vote = await votes.vote(domain, () => said); if (vote !== null) this.#host.given(domain); return vote },
        show: async () => { await votes.show(domain); this.#host.given(domain) },
        // Every vote goes on to the service and over all links as it comes
        handOn: () => undefined,
        want: () => { this.#wantsMs = Math.min(this.#wantsMs, clock.now() + 200) },
      }),
    }
    this.#lines.set(domain, line)
    return line
  }

  /** What isn't closed yet, also where it is in or out already: a closing is owed for it. */
  * #open({ now, histories, since }: Line): Generator<{ readonly entry: TopicEntry; readonly sinceMs: number }> {
    for (const { id, t } of now.facts) {
      if (t <= histories.closedMs) { since.delete(id); continue }
      const entry = now.entryOf(id)
      if (entry !== undefined) yield { entry, sinceMs: since.get(id)! }
    }
  }

  // --- Votes by tag ---

  /** The groups that may still settle something, and those of the next period once they are drawn. */
  #groups({ histories, periods }: Line): readonly Groups[] {
    const nowMs = this.#host.clock.now(), now = periods.at(nowMs), next = now === null ? null : periods.at(now.untilMs + 1)
    return [...new Set([...histories.openTo(this.#host.votes.self, nowMs).map(stretch => periods.at(stretch.from)), now, next])].filter(groups => groups !== null)
  }
  #own(groups: Groups): Stretch | undefined { return groups.all.find(stretch => votesIn(stretch, this.#host.votes.self)) }

  /** With whom this device settles `domain`, now or in the next period, where their votes go by tag. */
  companions(domain: string): readonly PrincipalId[] {
    const line = this.#lines.get(domain), { self } = this.#host.votes
    if (line === undefined || this.#host.tags(domain) === null) return []
    const own = this.#groups(line).flatMap(groups => this.#own(groups) ?? []).filter(({ voters }) => voters.signers.length >= (this.#host.tagsFrom ?? TAGS_FROM))
    return [...new Set(own.flatMap(({ voters }) => voters.signers))].filter(id => id !== self) as PrincipalId[]
  }
  /** Everybody who settles something, now or in the next period. */
  voters(): ReadonlySet<PrincipalId> {
    const groups = [...this.#lines.values()].flatMap(line => this.#groups(line)), known = this.#voters
    if (known.groups.length === groups.length && known.groups.every((one, i) => one === groups[i])) return known.all
    const all = new Set(groups.flatMap(one => one.all.flatMap(({ voters }) => voters.signers)) as PrincipalId[])
    this.#voters = { groups, all }
    return all
  }
  #voters: { readonly groups: readonly Groups[]; readonly all: ReadonlySet<PrincipalId> } = { groups: [], all: new Set() }

  /** Whether enough of the others get a vote of this device by tag to settle what it names, in every group where it may still name something. */
  byTag(domain: string): boolean {
    const line = this.#lines.get(domain), tags = this.#host.tags(domain), { votes: { self }, clock, tagsFrom = TAGS_FROM } = this.#host
    if (line === undefined || tags === null || clock.now() < line.signsUntilMs) return false
    const open = line.histories.openTo(self, clock.now())
    if (open.length === 0 || open.some(({ voters }) => voters.signers.length < tagsFrom)) return false
    const reached = new Set<string>([self, ...tags.reaches(domain)])
    return open.every(({ policy, voters }) => voters.signers.reduce((sum, id, i) => sum + (reached.has(id) ? voteWeight(voters, i) : 0), 0) >= placeWeight(policy, voters))
  }
  /** `by` waits for something in `domain`, or somebody this device doesn't know: whoever doesn't settle it with this device needs signatures. */
  async asked(domain: string, by: PrincipalId | null): Promise<void> {
    const line = this.#lines.get(domain)
    if (line === undefined || (by !== null && (by === this.#host.votes.self || this.companions(domain).includes(by)))) return
    line.signsUntilMs = this.#host.clock.now() + ASKED_MS
    await this.#host.votes.show(domain)
    this.#host.given(domain)
  }
  /** Have keys with those whom this device's votes go to. */
  #prepare(): void {
    const nowMs = this.#host.clock.now()
    if (Math.abs(nowMs - this.#preparedMs) < PREPARE_MS) return
    this.#preparedMs = nowMs
    for (const domain of this.#lines.keys()) {
      const others = this.companions(domain)
      if (others.length > 0) void this.#host.tags(domain)!.prepare(others).catch(() => undefined)
    }
  }
  #preparedMs = Number.NEGATIVE_INFINITY

  /** `domain` is decided anew, from the first vote on. */
  restart(domain: string): void {
    this.#lines.get(domain)?.voter.close()
    this.#lines.delete(domain)
  }

  /** The votes that whoever starts at the closing `throughMs` needs from before. */
  shows(domain: string, throughMs: number): readonly string[] { return this.#lines.get(domain)?.histories.shows(throughMs) ?? [] }
  /** The last closing up to `ms`: only there can anybody start. */
  closingBy(domain: string, ms: number): number { return this.#lines.get(domain)?.histories.closingBy(ms) ?? Number.NEGATIVE_INFINITY }

  /** Name, close and settle what is due. */
  async look(): Promise<void> {
    if (this.#closed || !this.#host.mayVote()) return
    this.#wantsMs = Number.POSITIVE_INFINITY
    this.#prepare()
    for (const { voter } of [...this.#lines.values()]) await voter.look()
  }

  /** Resolves when it has named and settled what there is by now. */
  async settled(): Promise<void> { for (const { voter } of [...this.#lines.values()]) await voter.settled() }

  /** When this device has to look again if nothing comes, or null. */
  dueAt(): number | null {
    const due = Math.min(this.#wantsMs, ...[...this.#lines.values()].map(line => line.voter.dueAt() ?? Number.POSITIVE_INFINITY))
    return Number.isFinite(due) ? due : null
  }

  /** Why this device takes no part in settling, or null. */
  get error(): string | null { return [...this.#lines.values()].find(line => line.voter.error !== null)?.voter.error ?? null }

  close(): void {
    this.#closed = true
    for (const { voter } of this.#lines.values()) voter.close()
  }
}
