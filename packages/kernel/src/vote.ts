/** What a vote says (docs/ENTRY_FORMAT.md §11): the parts that only entries in `votes/<domain>` have. */
import { blake3Sync, bytesToHex, compareBytes, hexToBytes, NO_STEP, sameStep, utf8, type StepName } from '@chronolog/canonical'
import { encodeKernelCbor } from './cbor-helper.js'
import { copiesRoot, copiesRootBy, entryUse, hashPair, isDigest, type EntryHead, type EntryPart } from './entry.js'

/** What voters are asked: what comes after `after` there? */
export interface VoteQuestion {
  /** The log's last step, or `NO_STEP` before the first. After another one the same place is asked about anew: what came there may not be allowed any more. */
  readonly under: StepName
  /** Whose history; `null` is the domain's own, which goes on by closings. */
  readonly topic: string | null
  readonly after: Uint8Array
  /** The start of the segment whose voters answer, in ms. 0 on the log's next step (`byStep`). */
  readonly from: number
}

/** Under this topic of the authority several parties settle their log's next step: the answer is its hash. */
export const STEPS_TOPIC = 'steps'

/** Whether it is about the log's next step: those vote whom the step `under` names, whatever the time. `after` is that step's hash then, and nobody gives a first word. */
export const byStep = (q: VoteQuestion): boolean => q.from === 0

/** The voter's first and only word on it: `entry` stands in the topic's history right after `after`. */
export interface TopicPlace extends VoteQuestion {
  readonly topic: string
  /** By its id, not by its copy: whoever votes has opened it, and all good copies are the same inside. `NEXT_CLOSING`: nothing before that. */
  readonly entry: Uint8Array
}

/** The `number`-th settlement of a stretch of voters, from 0, and the places on which no more than half of its votes agree, ascending by topic. */
export interface Settles { readonly number: number; readonly places: readonly SettledPlace[] }
/** What a settlement says of a place that voters named different things for. */
export interface SettledPlace {
  readonly topic: string
  readonly after: Uint8Array
  /** An entry's id, or `NEXT_CLOSING`. */
  readonly answer: Uint8Array
}

/** Everything dated after `afterMs` and up to `throughMs`. */
export interface ClosingSpan { readonly afterMs: number; readonly throughMs: number }

/** One step of an agreement on a question that the first votes left open. */
export type AgreementStep = VoteQuestion & {
  /** Counted from 0. */
  readonly try: number
} & ({
  readonly step: 'propose'
  /** The digest of a closing (`closingDigest`) or of a settlement (`settlementDigest`), or a step's hash. */
  readonly answer: Uint8Array
  /** The earlier try whose prevotes back this answer. */
  readonly backed: number | null
  /** The first votes it rests on, one of each voter. For a closing they say what is in it. None `byStep`. */
  readonly votes: readonly Uint8Array[]
  /** What the closing is about, where a domain isn't settled by topic. */
  readonly span: ClosingSpan | null
  /** What a settlement says, where voters name what comes next in each topic. */
  readonly settles?: Settles
} | {
  readonly step: 'prevote' | 'precommit'
  /** `null`: none in this try. It never says that nothing comes there. */
  readonly answer: Uint8Array | null
})

export interface VoteListing {
  /** The copy (`entryCopy`), so its every byte. */
  readonly copy: Uint8Array
  /** The entry's date; `null` where it shows none (a hidden author). */
  readonly at: number | null
}

/** The root of everything up to a cut. `picture`: the content its signer made of this very state, for who waits for the state (the hash of its bytes as stored). */
export interface RootAt { readonly through: number; readonly authority: number; readonly picture?: Uint8Array }

/**
 * With `through` null it is an early one: over what this voter has listed up to this vote, after its last
 * root with a cut. `authority` is null too where the domain is the authority's own, which that list then says.
 */
export type VoteRoot = { readonly root: Uint8Array } & (RootAt | { readonly through: null; readonly authority: number | null })

/**
 * What came in among the topics of a group of voters: `digest` is the `closingDigest` of the ids of all entries dated in `span` that are in the histories of every topic of
 * the group that they write. All of it is final where the voter says so. Whoever isn't in the group goes by as many equal ones as show that an honest voter is among them.
 */
export interface CameIn {
  /** The start of the segment of voters, and the group's number among those of that segment, from 0. */
  readonly from: number
  readonly group: number
  /** From the last closing before this one in which something came in, or the segment's start. So nothing did in between. */
  readonly span: ClosingSpan
  readonly digest: Uint8Array
}

/**
 * Whom the word of one of the owner's proofs puts out in the logs that go by this one's authority, and nobody else, whatever its root says (docs/SHOWN.md §1). Whoever
 * is asked for that word sees them here, and can't see a state.
 */
export interface VoteOut {
  /** The devices, by their ids, ascending. */
  readonly devices: readonly Uint8Array[]
  /** The device that takes the place of the one among them that signs. */
  readonly place: Uint8Array | null
}

export interface Vote {
  /** The step all of this vote is given under: its questions and its root. */
  readonly under: StepName
  readonly list: readonly VoteListing[]
  /** Votes whose own listings this one lists too. */
  readonly also: readonly Uint8Array[]
  /** Everything dated up to then that the voter will ever list is listed. */
  readonly closed: number | null
  /** The domain's root at the cut `through`, under the authority as of `authority`. */
  readonly root: VoteRoot | null
  readonly out?: VoteOut
  /** The last votes of others that the voter had, of those who voted since its vote before. It lists nothing. */
  readonly seen: readonly Uint8Array[]
  readonly came: CameIn | null
  /** Copies of the same voter's votes on other domains that this vote's signature stands for too. Only a vote on the authority has any: everybody reads those. */
  readonly signs: readonly Uint8Array[]
  readonly places: readonly TopicPlace[]
  readonly agreements: readonly AgreementStep[]
}

export const MAX_SEEN = 16
/** So many devices one word puts out at most: as many as one person can have, since somebody goes only with all of theirs. */
export const MAX_OUT = 1_024
/** So many of a voter's other votes one signature stands for at most. */
export const MAX_SIGNS = 256
const PLACE = entryUse('place'), CLOSING = entryUse('closing'), SETTLED = entryUse('settled')
/** What stands for an empty history. */
export const HISTORY_START: Uint8Array = new Uint8Array(32)
/** What stands for a history that `entry` went on from `after`. */
export const historyAfter = (after: Uint8Array, entry: Uint8Array): Uint8Array => hashPair(PLACE, after, entry)
/**
 * What stands for the history of any topic that is closed through `throughMs`. The time says it all: everybody who
 * has a topic closed through a time has the same history of it. So who starts at a closing knows it for every topic.
 */
export const historyClosed = (throughMs: number): Uint8Array => historyAfter(HISTORY_START, blake3Sync(encodeKernelCbor(['closed', throughMs])))
/** A word on a place, instead of an entry: the closing that comes next there by the domain's calendar. */
export const NEXT_CLOSING: Uint8Array = new Uint8Array(32)
/** The digest of a settlement: which votes it goes by, one of each voter, and what it says where they differ. */
export const settlementDigest = (votes: readonly Uint8Array[], settles: Settles): Uint8Array =>
  hashPair(SETTLED, blake3Sync(encodeKernelCbor([...votes])), blake3Sync(encodeKernelCbor(settlesValue(settles))))
const settlesValue = ({ number, places }: Settles) => [number, places.map(p => [p.topic, p.after, p.answer])]
/** The digest of a closing from what it says: which time it is about, how many copies are in and their root (`HISTORY_START` for none). */
export const overClosing = ({ afterMs, throughMs }: ClosingSpan, count: number, root: Uint8Array): Uint8Array => hashPair(CLOSING, blake3Sync(encodeKernelCbor([afterMs, throughMs, count])), root)
/** A closing: of everything of a domain dated in `span` these copies are in, ascending, and all others are out. */
export const closingDigest = (span: ClosingSpan, copies: readonly Uint8Array[]): Uint8Array => overClosing(span, copies.length, copies.length === 0 ? HISTORY_START : copiesRoot(copies))
/** Whether `copy` is in the closing `digest` stands for: the `index`-th of `count`, with its way (`copyPath`). */
export function closingHolds(digest: Uint8Array, span: ClosingSpan, copy: Uint8Array, { count, index, path }: { readonly count: number; readonly index: number; readonly path: readonly Uint8Array[] }): boolean {
  const root = index >= 0 && index < count ? copiesRootBy(copy, index, count, path) : null
  return root !== null && compareBytes(overClosing(span, count, root), digest) === 0
}

const STEPS = ['propose', 'prevote', 'precommit'] as const
const isCount = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0
const compareQuestions = (a: VoteQuestion, b: VoteQuestion) => Number(a.topic !== null) - Number(b.topic !== null) || compareBytes(utf8(a.topic ?? ''), utf8(b.topic ?? '')) ||
  compareBytes(a.after, b.after) || a.from - b.from
const compareSteps = (a: AgreementStep, b: AgreementStep) => compareQuestions(a, b) || a.try - b.try || STEPS.indexOf(a.step) - STEPS.indexOf(b.step)
/** Those without a date first. */
const compareListings = (a: VoteListing, b: VoteListing) => (a.at ?? -1) - (b.at ?? -1) || compareBytes(a.copy, b.copy)

function ascending<T>(values: readonly T[], compare: (a: T, b: T) => number): boolean {
  return values.every((value, i) => i === 0 || compare(values[i - 1]!, value) < 0)
}
const isDigests = (value: unknown): value is readonly Uint8Array[] => Array.isArray(value) && value.every(isDigest) && ascending(value, compareBytes)

/** The parts only votes have, besides `under`, without which none of them says anything. */
const SAYS = /^(?:(?:list|place|agree)\/|(?:also|closed|root|out|seen|came)$)/

/** The parts of a vote, besides `request` and `after`. Questions under two steps take two votes. */
export function voteParts(vote: Partial<Vote>): EntryPart[] {
  const { list = [], also = [], closed = null, root = null, out, seen = [], came = null, signs = [], places = [], agreements = [] } = vote, questions = [...places, ...agreements]
  const under = vote.under ?? questions[0]?.under ?? NO_STEP
  if (questions.some(q => !sameStep(q.under, under))) throw new Error('VOTE_STEP: one vote is given under one step of the log')
  return [
    sameStep(under, NO_STEP) ? ['under', null] : ['under', under.number, hexToBytes(under.hash)],
    ...[...list].sort(compareListings).map((l, n): EntryPart => [`list/${n}`, l.copy, l.at]),
    ...also.length === 0 ? [] : [['also', [...also].sort(compareBytes)] as EntryPart],
    ...closed === null ? [] : [['closed', closed] as EntryPart],
    ...root === null ? [] : [['root', root.through, root.authority, root.root, root.through === null ? null : root.picture ?? null] as EntryPart],
    ...out === undefined ? [] : [['out', [...out.devices].sort(compareBytes), out.place] as EntryPart],
    ...seen.length === 0 ? [] : [['seen', [...seen].sort(compareBytes)] as EntryPart],
    ...came === null ? [] : [['came', came.from, came.group, came.span.afterMs, came.span.throughMs, came.digest] as EntryPart],
    ...signs.length === 0 ? [] : [['signs', [...signs].sort(compareBytes)] as EntryPart],
    ...[...places].sort(compareQuestions).map((p, n): EntryPart => [`place/${n}`, p.topic, p.after, p.from, p.entry]),
    ...[...agreements].sort(compareSteps).map((a, n): EntryPart => [`agree/${n}`, a.topic, a.after, a.from, a.try, a.step, a.answer,
      ...a.step === 'propose' ? [a.backed, [...a.votes].sort(compareBytes), a.settles !== undefined ? settlesValue(a.settles) : a.span === null ? null : [a.span.afterMs, a.span.throughMs]] : []]),
  ]
}

function readQuestion([topic, after, from]: readonly unknown[], under: StepName, ofAuthority: boolean): VoteQuestion | null {
  if (!(topic === null || (typeof topic === 'string' && topic.length > 0)) || !isDigest(after) || !isCount(from)) return null
  const question = { under, topic, after, from }, onSteps = ofAuthority && topic === STEPS_TOPIC
  return byStep(question) === onSteps && (!onSteps || bytesToHex(after) === under.hash) ? question : null
}
function readStep(values: readonly unknown[], under: StepName, ofAuthority: boolean): AgreementStep | null {
  const question = readQuestion(values, under, ofAuthority), [, , , number, step, answer, backed, votes, about] = values
  // On one topic voters give their word (`place/n`). What that leaves open they settle for many topics at once
  if (question === null || !isCount(number) || (question.topic !== null && !byStep(question))) return null
  const at = { ...question, try: number }
  if (step === 'prevote' || step === 'precommit') return values.length === 6 && (answer === null || isDigest(answer)) ? { ...at, step, answer } : null
  if (step !== 'propose' || values.length !== 9 || !isDigest(answer) || !isDigests(votes) || (votes.length === 0) !== byStep(question)) return null
  if (backed !== null && !(isCount(backed) && backed < number)) return null
  const says = { ...at, step, answer, backed, votes, span: null } as const
  if (question.topic !== null) return about === null ? says : null
  if (!Array.isArray(about) || about.length !== 2) return null
  const [first, second] = about as readonly unknown[]
  if (!isCount(first)) return null
  if (!Array.isArray(second)) return isCount(second) && first <= second ? { ...says, span: { afterMs: first, throughMs: second } } : null
  const places = readSettled(second), settles = places === null ? null : { number: first, places }
  return settles !== null && !byStep(question) && compareBytes(settlementDigest(votes, settles), answer) === 0 ? { ...says, settles } : null
}
function readSettled(values: readonly unknown[]): readonly SettledPlace[] | null {
  const places: SettledPlace[] = []
  for (const value of values) {
    const [topic, after, answer] = Array.isArray(value) ? value as readonly unknown[] : []
    if (!Array.isArray(value) || value.length !== 3 || typeof topic !== 'string' || topic.length === 0 || !isDigest(after) || !isDigest(answer)) return null
    places.push({ topic, after, answer })
  }
  return ascending(places, (a, b) => compareBytes(utf8(a.topic), utf8(b.topic))) ? places : null
}

/** A part shown alone can't tell that `under` is missing, so a vote from before the first step says so. Null where it is missing or malformed. */
function readUnder(parts: readonly EntryPart[]): StepName | null {
  const step = parts.find(p => p[0] === 'under')
  if (step === undefined) return null
  const [, number, hash] = step
  if (step.length === 2 && number === null) return NO_STEP
  return step.length === 3 && isCount(number) && number > 0 && isDigest(hash) ? { number, hash: bytesToHex(hash) } : null
}

function readRoot(values: readonly unknown[]): VoteRoot | null {
  const [through, authority, root, picture] = values
  if (values.length !== 4 || !isDigest(root) || !(authority === null || isCount(authority)) || !(picture === null || isDigest(picture))) return null
  if (through === null) return picture === null ? { through, authority, root } : null
  return isCount(through) && authority !== null ? { through, authority, root, ...(picture === null ? {} : { picture }) } : null
}

/** Null where nobody is named; false: the part is malformed. */
function readOut(parts: readonly EntryPart[]): VoteOut | null | false {
  const part = parts.find(p => p[0] === 'out')
  if (part === undefined) return null
  const [, devices, place] = part
  return part.length === 3 && isDigests(devices) && devices.length > 0 && devices.length <= MAX_OUT && (place === null || isDigest(place)) ? { devices, place } : false
}

/** The copies of other votes that this one is signed for too (`Vote.signs`). They count even where another part makes the vote say nothing, as `after` does. */
export function signsOf({ head, parts }: { readonly head: Pick<EntryHead, 'domain'>; readonly parts: readonly EntryPart[] }): readonly Uint8Array[] {
  const copies = head.domain === 'votes/authority' ? parts.find(p => p[0] === 'signs')?.[1] : undefined
  return isDigests(copies) && copies.length <= MAX_SIGNS ? copies : []
}

/** The root with a cut in a vote and the step it is given under. They count even where another part makes the vote say nothing: only its signer can bring that about, and it did sign this root. */
export function readVoteRoot(parts: readonly EntryPart[]): { readonly under: StepName; readonly root: VoteRoot & RootAt; readonly out?: VoteOut } | null {
  const out = readOut(parts), under = readUnder(parts), part = parts.find(p => p[0] === 'root'), root = part === undefined ? null : readRoot(part.slice(1))
  return under === null || root === null || root.through === null || out === false ? null : { under, root, ...(out === null ? {} : { out }) }
}

/**
 * What the entry says as a vote, or null if one of these parts is malformed: then it says nothing at
 * all, but it is an entry and keeps its place in its author's chain. One with none of them says
 * nothing either, and is no fault.
 */
export function readVote(head: Pick<EntryHead, 'domain' | 'at'>, parts: readonly EntryPart[]): Vote | null {
  const list: VoteListing[] = [], places: TopicPlace[] = [], agreements: AgreementStep[] = [], copies = new Set<string>()
  let also: readonly Uint8Array[] = [], closed: number | null = null, root: Vote['root'] = null, seen: readonly Uint8Array[] = [], came: CameIn | null = null, signs: readonly Uint8Array[] = []
  const ofAuthority = head.domain === 'votes/authority', under = readUnder(parts) ?? (parts.some(([name]) => name === 'under' || SAYS.test(name)) ? null : NO_STEP)
  const out = readOut(parts)
  // It says of the state at a cut who is gone there
  if (under === null || out === false) return null
  for (const [name, ...values] of parts) {
    const [a, b, , d] = values, has = (count: number) => values.length === count
    if (name.startsWith('list/')) {
      if (!has(2) || !isDigest(a) || (b !== null && !isCount(b))) return null
      const copyKey = bytesToHex(a)
      if (copies.has(copyKey)) return null
      copies.add(copyKey)
      list.push({ copy: a, at: b })
    } else if (name.startsWith('place/')) {
      const question = readQuestion(values, under, ofAuthority)
      if (!has(4) || question === null || question.topic === null || byStep(question) || !isDigest(d)) return null
      places.push({ ...question, topic: question.topic, entry: d })
    } else if (name.startsWith('agree/')) {
      const step = readStep(values, under, ofAuthority)
      if (step === null) return null
      agreements.push(step)
    } else if (name === 'also') {
      if (!has(1) || !isDigests(a) || a.length === 0) return null
      also = a
    } else if (name === 'closed') {
      // Nobody closes what is later than their own clock
      if (!has(1) || !isCount(a) || head.at === null || a > head.at) return null
      closed = a
    } else if (name === 'root') {
      root = readRoot(values)
      if (root === null) return null
    } else if (name === 'seen') {
      if (!has(1) || !isDigests(a) || a.length === 0 || a.length > MAX_SEEN) return null
      seen = a
    } else if (name === 'came') {
      const [from, group, afterMs, throughMs, digest] = values
      // Nothing is final that is later than the voter's own clock
      if (!has(5) || !isCount(from) || !isCount(group) || !isCount(afterMs) || !isCount(throughMs) || !isDigest(digest) || afterMs >= throughMs || throughMs < from || head.at === null || throughMs > head.at) return null
      came = { from, group, span: { afterMs, throughMs }, digest }
    } else if (name === 'signs') {
      if (!ofAuthority || !has(1) || !isDigests(a) || a.length === 0 || a.length > MAX_SIGNS) return null
      signs = a
    }
  }
  if (out !== null && (root === null || root.through === null)) return null
  return ascending(list, compareListings) && ascending(places, compareQuestions) && ascending(agreements, compareSteps) ? { under, list, also, closed, root, ...(out === null ? {} : { out }), seen, came, signs, places, agreements } : null
}
