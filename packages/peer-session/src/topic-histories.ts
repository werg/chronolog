/**
 * In or out by topic (chronolog-ledger, docs/specs/10-MEMBER-CONSENSUS.md section 3). What takes time in
 * closing a window is to know that nothing earlier comes any more, in the whole domain. An entry only
 * has to know that for the topics it writes. So signers vote on what comes next in each topic's
 * history, and an entry is final as soon as enough of them agree, long before its window closes.
 *
 * A *place* is a topic and all of its history so far. One entry at most is ever final in a place. An
 * entry counts when it is final in every topic it writes.
 *
 * **Closing is an entry like any other**, one that writes every topic. Once it is final in them all,
 * everything dated before it is in or out, and the state there has one root. So there is no second
 * decision beside the histories that could say something else. With late messages one that let
 * entries in by listings of its own did.
 *
 * **A change of who may write goes first.** Otherwise whoever has a stolen device could hold up the very
 * entry that takes it away. The dates still rise in every history: a change that is dated ahead puts
 * out what waits with an earlier date, and that is dated anew.
 *
 * Nothing here reads a clock (the caller gives the time) or checks a signature. Votes are those of one stretch of signers, and
 * none of a signer that showed two chains or was stopped; its weight still counts in what is needed.
 */
import { segmentWeight, voteWeight, type SignerSegment } from './log-anchors.js'
import { mayLie, type VotePolicy } from './vote-decision.js'

export interface TopicEntry {
  readonly id: string
  readonly atMs: number
  /** The topics it writes. What it only adds to has no place there. */
  readonly writes: readonly string[]
  /** The same topics by turns, where it has to be final in all of one turn before it can come next in one of the later: those of its signers, then contracts, then what it takes. Without it all at once. */
  readonly turns?: readonly (readonly string[])[]
  /**
   * Where it changes who may write, and how strongly: 1 for a single key, 2 for two at once, enough
   * helpers, or the end of a change that has waited. Switching a device off counts 2 also by a single
   * key: whoever stole one could otherwise put its own change before that.
   */
  readonly changes?: Readonly<Record<string, 1 | 2>>
  /** A closing: it writes every topic, and everything dated before it is in or out. */
  readonly closes?: true
}

/** A signer's clock, and how far ahead of it a change by a single key may be dated; twice as far for a strong one. That has to be more than one message takes and twice what two clocks differ by. */
export interface PlaceClock { readonly nowMs: number; readonly aheadMs: number }

/** Stands for the closing that comes next in a place, where else an entry's id does. In the order it comes behind every entry of its date. */
export const CLOSES = '~'
/** Each signer's one word on a place, for those who have one. */
export type PlaceVotes = ReadonlyMap<string, string>

/** The order in every topic: by date, then id. */
export const comesBefore = (a: Pick<TopicEntry, 'atMs' | 'id'>, b: Pick<TopicEntry, 'atMs' | 'id'>): boolean =>
  a.atMs < b.atMs || (a.atMs === b.atMs && a.id < b.id)

/** The weight that makes an entry final in a place: more than `(n + 3 L) / 2`. Then whoever holds the votes of all but `L` sees more than `(n - L) / 2` for it, and for no other. */
export function placeWeight(policy: VotePolicy, seg: SignerSegment<string>): number {
  return Math.floor((segmentWeight(seg) + 3 * mayLie(policy, seg)) / 2) + 1
}

/** Whether `entry` can come next in a topic after `last`: it writes the topic and is dated later. So the dates rise in every history, one order fits them all, and what a history has passed never comes back. */
export const comesNext = (entry: TopicEntry, topic: string, last: TopicEntry | null): boolean =>
  entry.writes.includes(topic) && (last === null || comesBefore(last, entry))

const strength = (e: TopicEntry, topic: string): number => e.changes?.[topic] ?? 0

/**
 * From when on a signer may vote for `entry`. Its date has come, or it is a change and not too far
 * ahead, or it stands right after `last`: else whatever follows a change would wait for that one's
 * date. If it writes a second topic, it still waits there for its own date: right behind a change by
 * two keys that is up to twice `aheadMs`, 10 s with 5.
 */
const dueMs = (entry: TopicEntry, topic: string, last: TopicEntry | null, clock: PlaceClock): number =>
  last !== null && entry.atMs <= last.atMs + 1 ? -Infinity : entry.atMs - strength(entry, topic) * clock.aheadMs

export const inTime = (entry: TopicEntry, topic: string, last: TopicEntry | null, clock: PlaceClock): boolean => dueMs(entry, topic, last, clock) <= clock.nowMs

/** Of two entries that can both come next, the stronger change, else one that has the first claim (`MayComeNext`), else the earlier one. */
const goesFirst = (a: TopicEntry, b: TopicEntry, topic: string, claims: ReadonlySet<TopicEntry>): boolean => {
  const more = strength(a, topic) - strength(b, topic) || Number(claims.has(a)) - Number(claims.has(b))
  return more > 0 || (more === 0 && comesBefore(a, b))
}

/**
 * What the application says of an entry in the next place of `topic`, by the state there: above all,
 * whether its author may write the topic. Otherwise a stranger who names somebody's account as written
 * would hold it up. It comes out the same for all who can say.
 * - `false`: it can't come there.
 * - `null`: what tells is missing here. Then it gets no vote, and the application asks for that.
 * - `waitMs`: it can. How long past its date a voter waits before naming it, so that an earlier one has
 *   time to come. Voters who differ in that are only slower. None where the first one ends the topic
 *   anyway, as for a thing that is sold whole.
 * - `workMs`: it may be much work, so for this long past its date it is as one that isn't here yet, and
 *   smaller ones go past it. Otherwise all of them would stand behind it, whoever paid for it.
 * - `first`: it goes before all others but a change. Where many entries want several things together
 *   and come to nothing, whoever wants one of them alone would otherwise wait for each. If it hangs on
 *   what came before, say `null` until that is settled: on `first` too, all who can say have to agree.
 */
export type MayComeNext = (entry: TopicEntry, topic: string) => { readonly waitMs: number; readonly workMs?: number; readonly first?: true } | false | null

export interface PlaceNaming {
  readonly topic: string
  readonly last: TopicEntry | null
  readonly held: Iterable<TopicEntry>
  readonly mayComeNext: MayComeNext
  readonly clock: PlaceClock
  /** Since when this voter holds an entry. */
  readonly sinceMs: (id: string) => number
  /** How long entries the application can't judge keep this voter from naming a later one, all of them together. Then it goes past them, or anybody could stop a topic with some that nobody can judge. 0 where dates decide nothing. */
  readonly unknownMs: number
  /**
   * Of those it can't judge: this voter has named it in its author's topic, where it isn't decided yet.
   * It keeps the voter from naming a later one for `decidingMs`, again all together. Otherwise whoever
   * watches a buyer could be quicker each time. A closing waits for it however long that takes, or it
   * would overtake a payment.
   */
  readonly deciding?: (entry: TopicEntry) => boolean
  readonly decidingMs?: number
  /** What only this voter knows against naming it. A proposal of it counts all the same, since it may be final by the others' votes. */
  readonly pointless?: (entry: TopicEntry) => boolean
}

/**
 * What a signer votes for in a place: of the entries it holds that can come next and are in time, the
 * strongest change, else the earliest. Without a vote so far, `againMs` is when to look again, null if only something new can change it.
 */
export function placeVote({ topic, last, held, mayComeNext, clock, sinceMs, unknownMs, deciding, decidingMs = unknownMs, pointless }: PlaceNaming): { readonly entry: TopicEntry | null; readonly againMs: number | null } {
  const { nowMs } = clock
  // `first` of those the application can judge; the others may go before it
  let first: TopicEntry | null = null, fromMs = 0, dueNext = Infinity
  const judged: TopicEntry[] = [], unknown: TopicEntry[] = [], claims = new Set<TopicEntry>()
  for (const e of held) {
    if (!comesNext(e, topic, last)) continue
    const due = dueMs(e, topic, last, clock)
    if (due > nowMs) { dueNext = Math.min(dueNext, due); continue }
    const may = mayComeNext(e, topic)
    if (may === false) continue
    if (may === null) { unknown.push(e); continue }
    if (pointless?.(e) === true) continue
    const fit = due + (may.workMs ?? 0)
    if (fit > nowMs) { dueNext = Math.min(dueNext, fit); continue }
    judged.push(e)
    if (may.first === true) claims.add(e)
    if (first !== null && goesFirst(first, e, topic, claims)) continue
    first = e
    // By its date and not by when it came: whoever sends one after another, each dated earlier, puts nothing off
    fromMs = fit + may.waitMs
  }
  if (first === null) return { entry: null, againMs: dueNext === Infinity ? null : dueNext }
  // However many of the others come one after another, they hold up the place once, from when the first that can be judged was here
  const ahead = first, before = unknown.filter(e => goesFirst(e, ahead, topic, NONE))
  // It names the closing once those are decided. Not for one that nobody can judge, or somebody could stop all closings
  if (ahead.closes === true && unknown.some(e => e.atMs <= ahead.atMs && deciding?.(e) === true)) return { entry: null, againMs: dueNext === Infinity ? null : dueNext }
  if (before.length > 0) {
    const sinceFirst = judged.reduce((ms, e) => Math.min(ms, sinceMs(e.id)), Infinity)
    fromMs = Math.max(fromMs, before.reduce((ms, e) => Math.max(ms, Math.min(sinceFirst, sinceMs(e.id)) + (deciding?.(e) === true ? decidingMs : unknownMs)), 0))
  }
  return nowMs >= fromMs ? { entry: first, againMs: null } : { entry: null, againMs: Math.min(dueNext, fromMs) }
}

const NONE: ReadonlySet<TopicEntry> = new Set()

function weightsFor(seg: SignerSegment<string>, votes: PlaceVotes): ReadonlyMap<string, number> {
  const weights = new Map<string, number>()
  seg.signers.forEach((s, i) => {
    const vote = votes.get(s)
    if (vote !== undefined) weights.set(vote, (weights.get(vote) ?? 0) + voteWeight(seg, i))
  })
  return weights
}

/**
 * What enough signers voted for in a place, or null. More votes never change it. It can come
 * next there, since honest signers vote for no other and liars alone are too few.
 *
 * Whoever sees a place final hands on the votes that made it so. A liar may have shown its own to
 * some only, and where they were needed the others would wait for good.
 */
export function finalByVotes(policy: VotePolicy, seg: SignerSegment<string>, votes: PlaceVotes): string | null {
  const need = placeWeight(policy, seg)
  for (const [id, weight] of weightsFor(seg, votes)) if (weight >= need) return id
  return null
}

/** What more than half of `votes` name, by weight, or null. What is final by votes already is this one, in any votes that leave out no more than may lie. */
export function namedByMost(seg: SignerSegment<string>, votes: PlaceVotes): string | null {
  const weights = weightsFor(seg, votes), all = [...weights.values()].reduce((sum, w) => sum + w, 0)
  for (const [id, weight] of weights) if (2 * weight > all) return id
  return null
}

/** Whether a settlement may go by the votes of `by`: they are all but the weight that may lie, or more. */
export function enoughToSettle(policy: VotePolicy, seg: SignerSegment<string>, by: Iterable<string>): boolean {
  let weight = 0
  for (const id of by) { const i = seg.signers.indexOf(id); if (i < 0) return false; weight += voteWeight(seg, i) }
  return weight > 0 && weight >= segmentWeight(seg) - mayLie(policy, seg)
}

export interface PlaceJudging {
  readonly topic: string
  readonly last: TopicEntry | null
  /** An entry held, or the closing that comes next there. */
  readonly entryOf: (id: string) => TopicEntry | undefined
  readonly mayComeNext: MayComeNext
  readonly clock: PlaceClock
}
/** What keeps this device from saying what comes first: an entry that isn't here, or one that the application can't judge yet. */
export interface NotYet { readonly missing?: string; readonly unjudged?: string }

/** The one that goes first of those named that can come next and are in time; null if none can. */
export function firstNamed({ topic, last, entryOf, mayComeNext, clock }: PlaceJudging, named: Iterable<string>): TopicEntry | NotYet | null {
  const claims = new Set<TopicEntry>()
  let first: TopicEntry | null = null
  for (const id of named) {
    const entry = entryOf(id)
    if (entry === undefined) return { missing: id }
    const may = comesNext(entry, topic, last) && mayComeNext(entry, topic)
    if (may === null) return { unjudged: id }
    if (may === false || !inTime(entry, topic, last, clock)) continue
    if (may.first === true) claims.add(entry)
    if (first === null || goesFirst(entry, first, topic, claims)) first = entry
  }
  return first
}

/**
 * What a settlement says of a place on which the signers did not agree, or null where `votes` allow nothing.
 * They settle it with a protocol that stands `L` liars of more than `3 L` (Malachite), and a proposal of
 * anything else is not valid. `votes` are those of enough signers (`enoughToSettle`), each with a word on it.
 *
 * - What more than half of these votes name is the one, and nobody has to judge it. What is final by votes for
 *   anybody has more than half in every such set, so nothing else can be proposed, however late
 *   messages are. Both steps together are Bosco (Song and van Renesse, 2008).
 * - Otherwise it is the one that goes first of those named that can come next and are in time (`firstNamed`).
 *   Were it the proposer's choice, one that lies could take a later entry and put the others out.
 *
 * So a liar who names a change dated a year ahead puts nothing out. The first rule asks no clock: an honest
 * signer is among more than half, and the entry may be final already.
 */
export function placeSettled(input: PlaceJudging & { readonly policy: VotePolicy; readonly segment: SignerSegment<string>; readonly votes: PlaceVotes }): string | NotYet | null {
  const { policy, segment, votes } = input
  if (!enoughToSettle(policy, segment, votes.keys())) return null
  const most = namedByMost(segment, votes)
  if (most !== null) return most
  const first = firstNamed(input, weightsFor(segment, votes).keys())
  return first !== null && 'id' in first ? first.id : first
}

/**
 * What the final histories say of an entry. It is *in* when it stands in that of every topic it
 * writes, and *out* as soon as one of them has gone past its date without it, since a history only
 * grows at its end. An entry that is in one topic's history and out in another has no effect in
 * either. Whether an entry is out, and what it comes to, depends only on earlier dated ones. So
 * entries over several topics can never wait for each other in a circle.
 */
export function inHistories(entry: TopicEntry, histories: (topic: string) => readonly TopicEntry[]): 'in' | 'out' | 'open' {
  let open = false
  for (const topic of entry.writes) {
    const history = histories(topic)
    if (history.some(e => e.id === entry.id)) continue
    const last = history.at(-1)
    if (last !== undefined && comesBefore(entry, last)) return 'out'
    open = true
  }
  return open ? 'open' : 'in'
}
