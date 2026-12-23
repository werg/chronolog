/** What a vote says (docs/ENTRY_FORMAT.md §11): the parts that only entries in `votes/<domain>` have. */
import { compareBytes, utf8 } from '@chronolog/canonical'
import { entryUse, hashPair, isDigest, type EntryHead, type EntryPart } from './entry.js'

/** `entry` stands in the topic's history right after `after`, or with `null` nothing does in this round. */
export interface TopicPlace {
  readonly topic: string
  readonly after: Uint8Array
  /** By its id, not by its copy: whoever votes has opened it, and all good copies are the same inside. */
  readonly entry: Uint8Array | null
  /** The start of the segment whose validators vote, in ms. */
  readonly from: number
  readonly round: number
}

export interface VoteListing {
  /** The copy (`entryCopy`), so its every byte. */
  readonly copy: Uint8Array
  /** The entry's date; `null` where it shows none (a hidden author). */
  readonly at: number | null
}

export interface Vote {
  readonly list: readonly VoteListing[]
  /** Votes whose own listings this one lists too. */
  readonly also: readonly Uint8Array[]
  /** Everything dated up to then that the voter will ever list is listed. */
  readonly closed: number | null
  /** The round the voter is in, and the time it goes by there: for the other voters, never for counting. */
  readonly round: { readonly number: number; readonly reachedMs: number } | null
  /** The domain's root at the cut `through`, under the authority as of `authority`. */
  readonly root: { readonly through: number; readonly authority: number; readonly root: Uint8Array } | null
  /** The root of the list of the others' last votes. */
  readonly seen: Uint8Array | null
  readonly places: readonly TopicPlace[]
}

const PLACE = entryUse('place')
/** What stands for an empty history. */
export const HISTORY_START: Uint8Array = new Uint8Array(32)
/** What stands for a history that `entry` went on from `after`. */
export const historyAfter = (after: Uint8Array, entry: Uint8Array): Uint8Array => hashPair(PLACE, after, entry)

const isCount = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0
const comparePlaces = (a: TopicPlace, b: TopicPlace) => compareBytes(utf8(a.topic), utf8(b.topic)) || compareBytes(a.after, b.after) || a.from - b.from || a.round - b.round
/** Those without a date first. */
const compareListings = (a: VoteListing, b: VoteListing) => (a.at ?? -1) - (b.at ?? -1) || compareBytes(a.copy, b.copy)

function ascending<T>(values: readonly T[], compare: (a: T, b: T) => number): boolean {
  return values.every((value, i) => i === 0 || compare(values[i - 1]!, value) < 0)
}

/** The parts of a vote, besides `request` and `after`. */
export function voteParts(vote: Partial<Vote>): EntryPart[] {
  const { list = [], also = [], closed = null, round = null, root = null, seen = null, places = [] } = vote
  return [
    ...[...list].sort(compareListings).map((l, n): EntryPart => [`list/${n}`, l.copy, l.at]),
    ...also.length === 0 ? [] : [['also', [...also].sort(compareBytes)] as EntryPart],
    ...closed === null ? [] : [['closed', closed] as EntryPart],
    ...round === null ? [] : [['round', round.number, round.reachedMs] as EntryPart],
    ...root === null ? [] : [['root', root.through, root.authority, root.root] as EntryPart],
    ...seen === null ? [] : [['seen', seen] as EntryPart],
    ...[...places].sort(comparePlaces).map((p, n): EntryPart => [`place/${n}`, p.topic, p.after, p.entry, p.from, p.round]),
  ]
}

/**
 * What the entry says as a vote, or null if one of these parts is malformed: then it says nothing at
 * all, but it is an entry and keeps its place in its author's chain. One with none of them says
 * nothing either, and is no fault.
 */
export function readVote(head: Pick<EntryHead, 'at'>, parts: readonly EntryPart[]): Vote | null {
  const list: VoteListing[] = [], places: TopicPlace[] = [], copies = new Set<string>()
  let also: readonly Uint8Array[] = [], closed: number | null = null, round: Vote['round'] = null, root: Vote['root'] = null, seen: Uint8Array | null = null
  for (const [name, ...values] of parts) {
    const [a, b, c, d, e] = values, has = (count: number) => values.length === count
    if (name.startsWith('list/')) {
      if (!has(2) || !isDigest(a) || (b !== null && !isCount(b)) || copies.has(a.join())) return null
      copies.add(a.join())
      list.push({ copy: a, at: b })
    } else if (name.startsWith('place/')) {
      if (!has(5) || typeof a !== 'string' || a.length === 0 || !isDigest(b) || (c !== null && !isDigest(c)) || !isCount(d) || !isCount(e)) return null
      places.push({ topic: a, after: b, entry: c, from: d, round: e })
    } else if (name === 'also') {
      if (!has(1) || !Array.isArray(a) || a.length === 0 || !a.every(isDigest) || !ascending(a, compareBytes)) return null
      also = a
    } else if (name === 'closed') {
      // Nobody closes what is later than their own clock
      if (!has(1) || !isCount(a) || head.at === null || a > head.at) return null
      closed = a
    } else if (name === 'round') {
      if (!has(2) || !isCount(a) || !isCount(b)) return null
      round = { number: a, reachedMs: b }
    } else if (name === 'root') {
      if (!has(3) || !isCount(a) || !isCount(b) || !isDigest(c)) return null
      root = { through: a, authority: b, root: c }
    } else if (name === 'seen') {
      if (!has(1) || !isDigest(a)) return null
      seen = a
    }
  }
  return ascending(list, compareListings) && ascending(places, comparePlaces) ? { list, also, closed, round, root, seen, places } : null
}
