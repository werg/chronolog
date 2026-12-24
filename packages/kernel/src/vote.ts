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
  /** The start of the segment whose voters answer, in ms. 0 where the step itself says who they are (`byStep`). */
  readonly from: number
}

/** Under this topic of the authority several parties settle their log's next step: the answer is its hash. */
export const STEPS_TOPIC = 'steps'

/**
 * Whether those vote whom the step `under` names, whatever the time: on the next step, or on the closing
 * that everything under this one goes on from. `after` is the step's hash then, and nobody gives a first word.
 */
export const byStep = (q: VoteQuestion): boolean => q.from === 0

/** The voter's first and only word on it: `entry` stands in the topic's history right after `after`. */
export interface TopicPlace extends VoteQuestion {
  readonly topic: string
  /** By its id, not by its copy: whoever votes has opened it, and all good copies are the same inside. */
  readonly entry: Uint8Array
}

/** Everything dated after `afterMs` and up to `throughMs`. */
export interface ClosingSpan { readonly afterMs: number; readonly throughMs: number }

/** One step of an agreement on a question that the first votes left open. */
export type AgreementStep = VoteQuestion & {
  /** Counted from 0. */
  readonly try: number
} & ({
  readonly step: 'propose'
  /** An entry's id, or the digest of a closing (`closingDigest`). */
  readonly answer: Uint8Array
  /** The earlier try whose prevotes back this answer. */
  readonly backed: number | null
  /** The first votes it rests on, one of each voter. For a closing they say what is in it. None `byStep`. */
  readonly votes: readonly Uint8Array[]
  /** What the closing is about; `null` in a topic's history. */
  readonly span: ClosingSpan | null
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
  /** The last votes of others that the voter had, of those who voted since its vote before. It lists nothing. */
  readonly seen: readonly Uint8Array[]
  readonly places: readonly TopicPlace[]
  readonly agreements: readonly AgreementStep[]
}

export const MAX_SEEN = 16
const PLACE = entryUse('place'), CLOSING = entryUse('closing')
/** What stands for an empty history. */
export const HISTORY_START: Uint8Array = new Uint8Array(32)
/** What stands for a history that `entry` went on from `after`. */
export const historyAfter = (after: Uint8Array, entry: Uint8Array): Uint8Array => hashPair(PLACE, after, entry)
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
const SAYS = /^(?:(?:list|place|agree)\/|(?:also|closed|root|seen)$)/

/** The parts of a vote, besides `request` and `after`. Questions under two steps take two votes. */
export function voteParts(vote: Partial<Vote>): EntryPart[] {
  const { list = [], also = [], closed = null, root = null, seen = [], places = [], agreements = [] } = vote, questions = [...places, ...agreements]
  const under = vote.under ?? questions[0]?.under ?? NO_STEP
  if (questions.some(q => !sameStep(q.under, under))) throw new Error('VOTE_STEP: one vote is given under one step of the log')
  return [
    sameStep(under, NO_STEP) ? ['under', null] : ['under', under.number, hexToBytes(under.hash)],
    ...[...list].sort(compareListings).map((l, n): EntryPart => [`list/${n}`, l.copy, l.at]),
    ...also.length === 0 ? [] : [['also', [...also].sort(compareBytes)] as EntryPart],
    ...closed === null ? [] : [['closed', closed] as EntryPart],
    ...root === null ? [] : [['root', root.through, root.authority, root.root, root.through === null ? null : root.picture ?? null] as EntryPart],
    ...seen.length === 0 ? [] : [['seen', [...seen].sort(compareBytes)] as EntryPart],
    ...[...places].sort(compareQuestions).map((p, n): EntryPart => [`place/${n}`, p.topic, p.after, p.from, p.entry]),
    ...[...agreements].sort(compareSteps).map((a, n): EntryPart => [`agree/${n}`, a.topic, a.after, a.from, a.try, a.step, a.answer,
      ...a.step === 'propose' ? [a.backed, [...a.votes].sort(compareBytes), a.span?.afterMs ?? null, a.span?.throughMs ?? null] : []]),
  ]
}

function readQuestion([topic, after, from]: readonly unknown[], under: StepName, ofAuthority: boolean): VoteQuestion | null {
  if (!(topic === null || (typeof topic === 'string' && topic.length > 0)) || !isDigest(after) || !isCount(from)) return null
  const question = { under, topic, after, from }, onSteps = ofAuthority && topic === STEPS_TOPIC
  if (!byStep(question)) return onSteps ? null : question
  return (onSteps || (topic === null && !sameStep(under, NO_STEP))) && bytesToHex(after) === under.hash ? question : null
}
function readStep(values: readonly unknown[], under: StepName, ofAuthority: boolean): AgreementStep | null {
  const question = readQuestion(values, under, ofAuthority), [, , , number, step, answer, backed, votes, afterMs, throughMs] = values
  if (question === null || !isCount(number)) return null
  const at = { ...question, try: number }
  if (step === 'prevote' || step === 'precommit') return values.length === 6 && (answer === null || isDigest(answer)) ? { ...at, step, answer } : null
  if (step !== 'propose' || values.length !== 10 || !isDigest(answer) || !isDigests(votes) || (votes.length === 0) !== byStep(question)) return null
  if (backed !== null && !(isCount(backed) && backed < number)) return null
  if (question.topic !== null) return afterMs === null && throughMs === null ? { ...at, step, answer, backed, votes, span: null } : null
  return isCount(afterMs) && isCount(throughMs) && afterMs <= throughMs ? { ...at, step, answer, backed, votes, span: { afterMs, throughMs } } : null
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

/** The root with a cut in a vote and the step it is given under. They count even where another part makes the vote say nothing: only its signer can bring that about, and it did sign this root. */
export function readVoteRoot(parts: readonly EntryPart[]): { readonly under: StepName; readonly root: VoteRoot & RootAt } | null {
  const under = readUnder(parts), part = parts.find(p => p[0] === 'root'), root = part === undefined ? null : readRoot(part.slice(1))
  return under === null || root === null || root.through === null ? null : { under, root }
}

/**
 * What the entry says as a vote, or null if one of these parts is malformed: then it says nothing at
 * all, but it is an entry and keeps its place in its author's chain. One with none of them says
 * nothing either, and is no fault.
 */
export function readVote(head: Pick<EntryHead, 'domain' | 'at'>, parts: readonly EntryPart[]): Vote | null {
  const list: VoteListing[] = [], places: TopicPlace[] = [], agreements: AgreementStep[] = [], copies = new Set<string>()
  let also: readonly Uint8Array[] = [], closed: number | null = null, root: Vote['root'] = null, seen: readonly Uint8Array[] = []
  const ofAuthority = head.domain === 'votes/authority', under = readUnder(parts) ?? (parts.some(([name]) => name === 'under' || SAYS.test(name)) ? null : NO_STEP)
  if (under === null) return null
  for (const [name, ...values] of parts) {
    const [a, b, , d] = values, has = (count: number) => values.length === count
    if (name.startsWith('list/')) {
      if (!has(2) || !isDigest(a) || (b !== null && !isCount(b)) || copies.has(a.join())) return null
      copies.add(a.join())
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
    }
  }
  return ascending(list, compareListings) && ascending(places, compareQuestions) && ascending(agreements, compareSteps) ? { under, list, also, closed, root, seen, places, agreements } : null
}
