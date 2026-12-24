/**
 * The votes one replica holds about one domain, chained per voter (docs/FINALITY.md).
 *
 * A vote is an entry of the domain's votes domain (docs/ENTRY_FORMAT.md §11): "I hold these copies, I have now listed
 * all I ever will that are dated up to `closed`, and my vote before this one is `after`". Whoever passes an entry
 * in has checked its id, and says whether its signature was right. An id covers all its vote says, so a
 * signature stands for every vote before it as well: a voter's history needs only its last one checked.
 *
 * A voter has one history, and its dates go up: two votes after the same one, or one dated no later
 * than the one it follows, prove that it lied, and from that date on nothing it says counts. When a voter
 * closes a time is its own business: here only what it signed counts, and no clock.
 *
 * A device that starts at a cut needs none of the votes dated up to it for what they say, since no vote
 * speaks of anything dated later than itself. It needs them only to see how each history goes on: `startAt`
 * names them, and `from` makes a book of them and all later ones. Each proves itself, so nobody's word counts.
 *
 * A history goes on over all steps of the log (`under`), and means the same under each. Only what a vote
 * answers goes by its step: here the roots, which stand beside the history and need none of it
 * (`latestRoot`). Steps of an agreement are for `VoteAgreements`.
 */
import { bytesToHex, compareBytes, NO_STEP, perfCount, sameStep, type StepName } from '@chronolog/canonical'
import { NEXT_CLOSING, readVote, readVoteRoot, type CameIn, type ClosingSpan, type EntryHead, type EntryPart, type VoteQuestion } from '@chronolog/kernel'
import type { AgreeingVote } from './vote-agreements.js'
import { collectListed, counting, firstFrom, noteListed, says, vetoes, type Listing, type Said, type VoteEvidence, type Votes } from './vote-decision.js'

/** Most entries one vote lists itself: all its parts have to fit into an entry. */
export const LISTED_AT_ONCE = 1_000

/** A domain's root as a voter signed it, by the date `through` and under the authority as of `authority`. With `through` null it is an early one, over what its chain lists up to there: that takes the chain, so it stays with the vote. */
export interface VotedRoot { readonly through: number | null; readonly authority: number | null; readonly root: string }

/** Stands for the closing that comes next in a place, where else an entry's id does. In the order it comes behind every entry of its date. */
export const CLOSES = '~'
/** A voter's word on what comes next in a topic: an entry's id, or `CLOSES`. */
export interface PlaceWord { readonly key: string; readonly topic: string; readonly entry: string }
/** A voter's word on what came in among the topics of a group (`CameIn`), and the name of that question in a book. */
export interface CameWord { readonly key: string; readonly from: number; readonly group: number; readonly span: ClosingSpan; readonly digest: string }
export const cameKey = ({ from, group, span }: Pick<CameIn, 'from' | 'group' | 'span'>): string => `${from}/${group}/${span.throughMs}`
/** The name of a place in a book. */
export const placeKey = ({ under, topic, after, from }: VoteQuestion): string => `${bytesToHex(after)}/${from}/${under.number}-${under.hash}/${topic}`

/** What a votes entry says, read from its parts. */
export interface Vote {
  /** The entry's id. */
  readonly id: string
  /** The voter's id. */
  readonly by: string
  /** The voter's vote before this one; null for its first. */
  readonly after: string | null
  /** The voter's clock, later than in the vote before. */
  readonly atMs: number
  /** The log's last step as the voter knew it. A later vote can name an earlier one: that is no lie. */
  readonly under: StepName
  /** Copies it lists for the first time, ascending. */
  readonly lists: readonly Listing[]
  /** Other votes, ascending by id, whose `lists` it takes over: it holds all they list. Not what they take over themselves. */
  readonly also: readonly string[]
  /** Through which author time it has listed all it ever will; null when it says nothing about that. The highest one in a chain so far counts. */
  readonly closed: number | null
  readonly root: VotedRoot | null
  /** Where voters name what comes next in each topic. */
  readonly places?: readonly PlaceWord[]
  readonly came?: CameWord
}

/**
 * What an entry of `votes/<domain>` says to a book. One with a wrong part says nothing and keeps its
 * place in the chain, but a root with a cut in it counts: its signer did sign that. Null for an entry
 * that can stand in no chain of votes.
 */
export function voteOf({ id, head, parts }: { readonly id: Uint8Array; readonly head: EntryHead; readonly parts: readonly EntryPart[] }): Vote | null {
  if (head.at === null) return null
  perfCount('vote.read')
  const said = readVote(head, parts), alone = said === null ? readVoteRoot(parts) : null, root = said?.root ?? alone?.root ?? null, after = parts.find(p => p[0] === 'after')?.[1]
  return {
    id: bytesToHex(id), by: bytesToHex(head.by), after: after instanceof Uint8Array ? bytesToHex(after) : null, atMs: head.at, under: said?.under ?? alone?.under ?? NO_STEP,
    lists: [...said?.list ?? []].sort((a, b) => compareBytes(a.copy, b.copy)).map(l => [bytesToHex(l.copy), l.at] as const),
    also: (said?.also ?? []).map(bytesToHex), closed: said?.closed ?? null, root: root === null ? null : { ...root, root: bytesToHex(root.root) },
    ...said?.came == null ? {} : { came: { ...said.came, key: cameKey(said.came), digest: bytesToHex(said.came.digest) } },
    ...said === null || said.places.length === 0 ? {} : { places: said.places.map(p => ({ key: placeKey(p), topic: p.topic, entry: compareBytes(p.entry, NEXT_CLOSING) === 0 ? CLOSES : bytesToHex(p.entry) })) },
  }
}

/** A vote with a step on a closing, as those who count closings read it (vote-closings.ts); null for every other. */
export function agreeingOf({ id, head, parts }: { readonly id: Uint8Array; readonly head: EntryHead; readonly parts: readonly EntryPart[] }): AgreeingVote | null {
  const agreements = parts.some(([name]) => name.startsWith('agree/')) ? readVote(head, parts)?.agreements ?? [] : []
  return agreements.some(step => step.topic === null) ? { id, by: head.by, agreements } : null
}

/**
 * Two votes of one voter that no honest one signs both: they follow the same vote, or `b` follows `a` and
 * is dated no later. From the earlier of their dates on nothing the voter says counts. In a
 * book that starts at a cut also: `b` is dated after the cut, and follows an older vote than the one
 * before the cut, `a`.
 */
export interface VoteFork {
  readonly by: string
  readonly a: Vote
  readonly b: Vote
}

/**
 * The most entries a vote lists with those it takes over, doubles counted. One with more keeps its
 * place in the chain, and says nothing: a small vote could otherwise name many large ones and have
 * everybody go through them.
 */
export const MAX_LISTED = 4096
/** The most roots kept of one signer. Past it the one with the earliest cut goes. */
export const MAX_ROOTS = 4096
/** The most votes held of one voter whose vote before is missing. */
export const MAX_WAITING_VOTES = 4096
/** The most votes kept that nobody's signature stands for yet. Past it the oldest goes, and is taken again when it comes with a signature. */
export const MAX_UNSIGNED_VOTES = 4096

const ID = /^[0-9a-f]{64}$/u
const time = (t: unknown): t is number => Number.isSafeInteger(t) && (t as number) >= 0
const validLists = (lists: unknown, limit = Number.POSITIVE_INFINITY): boolean => {
  if (!Array.isArray(lists) || lists.length > limit) return false
  let last = ''
  for (const s of lists as unknown[]) {
    if (!Array.isArray(s) || s.length !== 2 || typeof s[0] !== 'string' || !ID.test(s[0]) || s[0] <= last || (s[1] !== null && !time(s[1]))) return false
    last = s[0]
  }
  return true
}

/** Whether an entry's parts make a vote (its id and signature are the entry's own business). */
export function validVote(v: Vote): boolean {
  const id = (x: unknown) => typeof x === 'string' && ID.test(x)
  const root = (r: VotedRoot | null) => r === null || (typeof r === 'object' && id(r.root) && (r.authority === null ? r.through === null : time(r.authority)) && (r.through === null || time(r.through)))
  return id(v.id) && id(v.by) && (v.after === null || id(v.after)) && v.after !== v.id && time(v.atMs) && v.atMs < 1e15 && time(v.under?.number) && id(v.under.hash) && (v.closed === null || time(v.closed)) && root(v.root) && validLists(v.lists)
    && Array.isArray(v.also) && v.also.every((x, i) => id(x) && x !== v.id && (i === 0 || v.also[i - 1]! < x))
}

interface Chain extends Said {
  readonly votes: Vote[]
  readonly dates: number[]
  /** Through which time the voter had closed with each vote (-Infinity: nothing yet). */
  readonly closed: number[]
  /** What each vote lists, what it takes over included. */
  readonly lists: (readonly Listing[])[]
  /** The next vote, while one it names is missing: everything after it waits with it. */
  pending: Vote | null
  /** The position of each vote linked. */
  readonly places: Map<string, number>
  /** What it named for each place, in order, and the position of the vote. */
  readonly words: Map<string, { readonly place: number; readonly topic: string; readonly entry: string }[]>
  /** Votes whose vote before is missing, by its id. */
  readonly waiting: Map<string, Vote[]>
  waits: number
  /** By a vote's id ('': none), the first one seen that follows it. */
  readonly follows: Map<string, Vote>
  /** The latest vote held from before the cut this book starts at. */
  before: Vote | null
  /** Of the votes after that cut that follow one from before it, the one that follows the oldest. */
  first: Vote | null
  until: number
}

/** Two votes, by their ids, of one signer that give one cut two roots under the same step: no honest one signs both. */
export interface TwoRoots { readonly by: string; readonly a: string; readonly b: string }
/** Somebody whose roots count, with its weight there and when that right ends, if it does: from then on neither its votes nor a cut counts. */
export interface RootSigner { readonly weight: number; readonly untilMs?: number }
/** The root that enough signers gave a domain. */
export interface AgreedRoot {
  readonly through: number
  readonly authority: number
  readonly root: string
  /** The fewest votes that show it to anybody, ascending by id: of the heaviest signers who gave it. One that isn't signed itself takes a later signed one of the same signer along. */
  readonly votes: readonly string[]
}
/** What a signer gave the cut `through` under one step and one state of the authority. */
export interface GivenRoot { readonly under: StepName; readonly through: number; readonly authority: number; readonly root: string; readonly atMs: number; readonly vote: string }
interface CutRoot extends GivenRoot { vote: string; atMs: number; two: boolean }

/** `unsigned`: it counts for nothing until a signed vote of the same voter follows it. */
export type VoteAdded = 'added' | 'known' | 'waiting' | 'fork' | 'invalid' | 'unsigned'

const byId = (a: Listing, b: Listing) => (a[0] < b[0] ? -1 : 1)

export class VoteBook implements Votes {
  readonly #chains = new Map<string, Chain>()
  readonly #forks: VoteFork[] = []
  /** Every vote held, by its id. */
  readonly #votes = new Map<string, Vote>()
  /** Votes that name one that is missing, by its id. */
  readonly #naming = new Map<string, Vote[]>()
  /** Every vote that found its place in its voter's chain, in the order they did. */
  readonly #linked: Vote[] = []
  /** Votes no signature stands for yet, oldest first. */
  readonly #unsigned = new Map<string, Vote>()
  /** Votes that count here since a tag showed this device whose they are, and that nobody else can check (docs/FINALITY.md, "Votes by tag"). */
  readonly #tagged = new Set<string>()
  /** The roots with a cut of each signer, by step, cut and authority. A lie in its history takes none of them away. */
  readonly #roots = new Map<string, Map<string, CutRoot>>()
  readonly #twoRoots: TwoRoots[] = []
  /** What each voter said came in, by the question; null where it said two things. Like a root it counts by itself, whatever is missing before its vote. */
  readonly #came = new Map<string, Map<string, CameWord | null>>()
  readonly #cameKeys: string[] = []
  /** Called with each vote linked and each fork found, for a verifier that is fed as they come. */
  readonly #onEvidence: ((e: VoteEvidence) => void) | undefined
  /** Everything dated up to here is decided. A vote dated up to it has no place in a chain, and only shows what the first one after it follows. */
  readonly #from: number
  #version = 0

  constructor({ onEvidence, from = Number.NEGATIVE_INFINITY }: { readonly onEvidence?: (e: VoteEvidence) => void; readonly from?: number } = {}) {
    this.#onEvidence = onEvidence
    this.#from = from
  }

  /** Changes whenever a decision could (callers cache decisions on it). */
  get version(): number { return this.#version }
  /** For each voter that lied, the proof that ends its history. */
  get forks(): readonly VoteFork[] { return [...new Map(this.#forks.map(f => [f.by, f])).values()] }
  voters(): string[] { return [...this.#chains.keys()] }
  /** Every vote that found its place in its voter's chain, in the order they did. It only grows, so whoever reads along goes on where it was, as long as nobody new is caught lying (`lies`). */
  get linked(): readonly Vote[] { return this.#linked }
  /** Grows with each lie that takes votes away that counted. */
  get lies(): number { return this.#forks.length }
  /** Whether `v`, which is linked, counts: its voter hasn't lied up to then. */
  counts(v: Vote): boolean { return v.atMs < this.#chain(v.by).until }
  /** For each signer that gave one cut two roots, the first proof of it found here. */
  get twoRoots(): readonly TwoRoots[] { return this.#twoRoots }

  /**
   * Take a vote whose id was checked, in whatever order they come. `signed`: its signature was right.
   * Without that it waits for a later vote of its voter that is, and then counts as if it always had been.
   */
  add(v: Vote, signed = true): VoteAdded {
    if (!validVote(v)) return 'invalid'
    if (!signed && !this.#votes.has(v.id) && !this.#stoodFor(v)) {
      this.#unsigned.delete(v.id)
      this.#unsigned.set(v.id, v)
      if (this.#unsigned.size > MAX_UNSIGNED_VOTES) this.#unsigned.delete(this.#unsigned.keys().next().value!)
      return 'unsigned'
    }
    const run: Vote[] = []
    for (let next: string | null = v.after; next !== null;) {
      const before: Vote | undefined = this.#unsigned.get(next)
      if (before === undefined || before.by !== v.by) break
      this.#unsigned.delete(next)
      run.push(before)
      next = before.after
    }
    this.#unsigned.delete(v.id)
    for (const before of run.reverse()) this.#add(before)
    const added = this.#add(v)
    if (v.after !== null && !this.#tagged.has(v.id)) this.shown(v.after)
    return added
  }

  /** Only a tag shows whose this vote is, until `shown`. It counts here like any other. */
  addTagged(v: Vote): VoteAdded {
    if (!this.#votes.has(v.id) && !this.#stoodFor(v)) this.#tagged.add(v.id)
    return this.add(v)
  }
  /** Whether this device alone knows whose vote this is. */
  onlyTagged(id: string): boolean { return this.#tagged.has(id) }
  /** A signature stands for this vote now, and with it for all before it in its chain. Whether that is new. */
  shown(id: string): boolean {
    const before = this.#tagged.size
    for (let v = this.#votes.get(id); v !== undefined && this.#tagged.delete(v.id);) v = v.after === null ? undefined : this.#votes.get(v.after)
    return this.#tagged.size < before
  }
  /** The voter's last vote that counts and that anybody can check. */
  shownTip(by: string): Vote | undefined {
    const u = this.#of(by)
    for (let n = u?.n ?? 0; n-- > 0;) if (!this.#tagged.has(u!.c.votes[n]!.id)) return u!.c.votes[n]
    const before = this.#chains.get(by)?.before
    return before !== undefined && before !== null && before.atMs < this.#chain(by).until ? before : undefined
  }
  /** What the votes say that anybody can check: this book itself, where that is all of them. */
  shownOnly(): VoteBook {
    if (this.#tagged.size === 0) return this
    const book = this.asOf(this.voters().flatMap(by => this.shownTip(by)?.id ?? []))
    if (book === 'invalid' || 'missing' in book) throw new Error('VOTE_BOOK_TORN: a vote that counts names one that is not here')
    return book
  }

  /** Whether a signed vote, or one that a signature stands for, follows `v`. */
  #stoodFor(v: Vote): boolean { const next = this.#chains.get(v.by)?.follows.get(v.id); return next !== undefined && !this.#tagged.has(next.id) }

  #chain(by: string): Chain {
    let c = this.#chains.get(by)
    if (c === undefined) this.#chains.set(by, c = chain())
    return c
  }

  #add(v: Vote): VoteAdded {
    if (this.#votes.has(v.id)) return 'known'
    this.#votes.set(v.id, v)
    this.#takeRoot(v)
    if (v.came !== undefined) this.#takeCame(v.by, v.came)
    for (const id of v.also) if (!this.#votes.has(id)) this.#naming.set(id, [...this.#naming.get(id) ?? [], v])
    const added = this.#place(this.#chain(v.by), v)
    const named = this.#naming.get(v.id) ?? []
    this.#naming.delete(v.id)
    for (const w of named) {
      if (this.#votes.get(w.id) !== w) continue
      const theirs = this.#chain(w.by)
      if (theirs.pending !== w || !this.#complete(w)) continue
      theirs.pending = null
      this.#link(theirs, w)
      this.#release(theirs, w)
    }
    return added
  }

  #takeCame(by: string, came: CameWord): void {
    const words = this.#came.get(came.key) ?? new Map<string, CameWord | null>(), held = words.get(by)
    if (held === null || (held !== undefined && held.digest === came.digest)) return
    this.#cameKeys.push(came.key)
    this.#came.set(came.key, words.set(by, held === undefined ? came : null))
    this.#version++
  }
  /** What voters said came in, by the question (`CameWord.key`), each voter once. Null for one that said two things. */
  get came(): ReadonlyMap<string, ReadonlyMap<string, CameWord | null>> { return this.#came }
  /** The question of each such word, in the order they came: whoever reads along goes on where it was. */
  get cameKeys(): readonly string[] { return this.#cameKeys }

  /** A root with a cut says by itself all there is to say, so it counts at once, whatever is missing before its vote. */
  #takeRoot(v: Vote): void {
    const r = v.root
    if (r === null || r.through === null || r.authority === null) return
    const key = `${v.under.number}/${v.under.hash}/${r.through}/${r.authority}`, roots = this.#roots.get(v.by) ?? new Map<string, CutRoot>(), held = roots.get(key)
    if (held === undefined) {
      this.#roots.set(v.by, roots.set(key, { under: v.under, through: r.through, authority: r.authority, root: r.root, vote: v.id, atMs: v.atMs, two: false }))
      if (roots.size > MAX_ROOTS) roots.delete([...roots].reduce((a, b) => (b[1].through < a[1].through ? b : a))[0])
    } else if (!held.two && held.root !== r.root) {
      held.two = true
      if (!this.#twoRoots.some(t => t.by === v.by)) this.#twoRoots.push({ by: v.by, a: held.vote, b: v.id })
    } else if (!held.two && v.atMs < held.atMs) [held.vote, held.atMs] = [v.id, v.atMs]
    else return
    this.#version++
  }

  /**
   * The latest cut whose root signers weighing `enough` agree on, under the step `under`. Who signs, with
   * what weight, and how much is enough is in that step (docs/ENTRY_FORMAT.md §11). Of a signer that gave
   * one cut two roots, neither counts there. An early root never does. It doesn't get old: with a signer away it stays the latest.
   * `only`: whether they agree on this one.
   */
  latestRoot({ under, signers, enough, only }: { readonly under: StepName; readonly signers: ReadonlyMap<string, RootSigner>; readonly enough: number; readonly only?: Pick<AgreedRoot, 'through' | 'authority' | 'root'> }): AgreedRoot | null {
    const given = new Map<string, { readonly at: CutRoot; readonly votes: { readonly id: string; readonly weight: number }[] }>()
    for (const [by, { weight, untilMs = Number.POSITIVE_INFINITY }] of signers) for (const at of this.#roots.get(by)?.values() ?? []) {
      if (at.two || !sameStep(at.under, under) || Math.max(at.atMs, at.through) >= untilMs) continue
      if (only !== undefined && (at.through !== only.through || at.authority !== only.authority || at.root !== only.root)) continue
      const key = `${at.through}/${at.authority}/${at.root}`, one = given.get(key) ?? { at, votes: [] }
      one.votes.push({ id: at.vote, weight })
      given.set(key, one)
    }
    const [last] = [...given.values()].filter(g => g.votes.reduce((sum, v) => sum + v.weight, 0) >= enough).sort((a, b) => b.at.through - a.at.through || b.at.authority - a.at.authority || (a.at.root < b.at.root ? -1 : 1))
    if (last === undefined) return null
    const votes: string[] = []
    let left = enough
    for (const { id, weight } of last.votes.sort((a, b) => b.weight - a.weight || (a.id < b.id ? -1 : 1))) { if (left <= 0) break; votes.push(id); left -= weight }
    return { through: last.at.through, authority: last.at.authority, root: last.at.root, votes: votes.sort() }
  }

  /** The roots with a cut that `by` gave, whoever that is, under any step. */
  rootsBy(by: string): Iterable<GivenRoot> { return this.#roots.get(by)?.values() ?? [] }

  /** Whoever gave a root with a cut. */
  get gaveRoots(): Iterable<string> { return this.#roots.keys() }

  /** Forget the roots of cuts before `throughMs`, once this device goes by one there. */
  forgetRoots(throughMs: number): void {
    for (const roots of this.#roots.values()) for (const [key, { through }] of roots) if (through < throughMs) roots.delete(key)
  }

  /** Whether `v` is dated up to the cut this book starts at. */
  #early(v: Vote): boolean { return v.atMs <= this.#from }
  /** The place after the vote that `v` follows; null while that has none here. */
  #after(c: Chain, v: Vote): number | null {
    if (v.after === null) return 0
    const before = this.#votes.get(v.after), place = c.places.get(v.after)
    return place !== undefined ? place + 1 : before !== undefined && before.by === v.by && this.#early(before) ? 0 : null
  }

  /** Find `v` its place in `c`, or have it wait for one. */
  #place(c: Chain, v: Vote): VoteAdded {
    this.#compare(c, v)
    if (!this.#early(v)) {
      const place = this.#after(c, v)
      if (place === null) {
        if (c.waits >= MAX_WAITING_VOTES) { this.#votes.delete(v.id); return 'invalid' }
        c.waiting.set(v.after!, [...c.waiting.get(v.after!) ?? [], v])
        c.waits++
      } else this.#take(c, v, place)
    }
    this.#release(c, v)
    return v.atMs >= c.until ? 'fork' : this.#early(v) || c.places.has(v.id) ? 'added' : 'waiting'
  }

  /** Whether `v` and another vote held prove a lie. It takes nothing but the two, so it's the same in whatever order they come. */
  #compare(c: Chain, v: Vote): void {
    const key = v.after ?? '', other = c.follows.get(key), next = c.follows.get(v.id), before = v.after === null ? undefined : this.#votes.get(v.after)
    if (other === undefined) c.follows.set(key, v)
    else if (other.id !== v.id) this.#fork(c, other, v)
    if (next !== undefined && next.atMs <= v.atMs) this.#fork(c, v, next)
    if (before !== undefined && before.by === v.by && v.atMs <= before.atMs) this.#fork(c, before, v)
    // The first vote after the cut follows the last one before it
    const oldest = (w: Vote) => (w.after === null ? Number.NEGATIVE_INFINITY : this.#votes.get(w.after)!.atMs)
    const older = (w: Vote | undefined | null) => { if (w !== undefined && w !== null && (c.first === null || oldest(w) < oldest(c.first))) c.first = w }
    if (this.#early(v)) {
      if (c.before === null || v.atMs > c.before.atMs) c.before = v
      if (next !== undefined && !this.#early(next)) older(next)
    } else if (v.after === null || (before !== undefined && before.by === v.by && this.#early(before))) older(v)
    if (c.first !== null && c.before !== null && c.before.atMs > oldest(c.first)) this.#fork(c, c.before, c.first)
  }

  /** Link what waited for `v`, and what waited for that. */
  #release(c: Chain, v: Vote): void {
    for (let last: Vote | undefined = v; last !== undefined && (this.#early(last) || c.places.has(last.id));) {
      const next: readonly Vote[] = c.waiting.get(last.id) ?? []
      c.waiting.delete(last.id)
      c.waits -= next.length
      for (const n of next) this.#take(c, n, this.#after(c, n)!)
      last = next.find(n => c.places.has(n.id))
    }
  }

  /** Link `v` at `place`, or have it wait there for a vote it names. If another one is there the voter lied, and neither counts. */
  #take(c: Chain, v: Vote, place: number): void {
    if (place < c.votes.length || c.pending !== null || (place > 0 && v.atMs <= c.dates[place - 1]!)) return
    if (this.#complete(v)) this.#link(c, v)
    else c.pending = v
  }

  #complete(v: Vote): boolean { return v.also.every(id => this.#votes.has(id)) }

  #link(c: Chain, v: Vote): void {
    const place = c.votes.length
    this.#append(c, v)
    this.#linked.push(v)
    this.#version++
    this.#onEvidence?.({ kind: 'vote', by: v.by, place, at: v.atMs, closed: c.closed[place]!, lists: c.lists[place]! })
  }

  /** Put `v` at the end of `c`, with what it lists itself and by the votes it names. */
  #append(c: Chain, v: Vote): void {
    const place = c.votes.length, named = v.also.map(id => this.#votes.get(id)!.lists)
    const tooLong = v.lists.length + named.reduce((n, l) => n + l.length, 0) > MAX_LISTED
    const lists = tooLong ? [] : named.length === 0 ? v.lists : [...new Map([...named.reverse(), v.lists].flat()).entries()].sort(byId)
    c.votes.push(v)
    c.dates.push(v.atMs)
    c.closed.push(Math.max(c.closed.at(-1) ?? Number.NEGATIVE_INFINITY, // It says nothing about what is dated later than itself
      tooLong || v.closed === null ? Number.NEGATIVE_INFINITY : Math.min(v.closed, v.atMs)))
    c.lists.push(lists)
    c.places.set(v.id, place)
    noteListed(c.listed, lists, place)
    for (const { key, topic, entry } of v.places ?? []) c.words.set(key, [...c.words.get(key) ?? [], { place, topic, entry }])
  }

  #fork(c: Chain, a: Vote, b: Vote): void {
    const at = Math.min(a.atMs, b.atMs)
    if (c.until <= at) return
    c.until = at
    this.#forks.push({ by: b.by, a, b })
    this.#version++
    this.#onEvidence?.({ kind: 'fork', by: b.by, at })
  }

  /**
   * The votes dated up to `throughMs`, by id, that a device needs to start there with all later ones
   * (`from`): each voter's last one, those that prove a lie, and those that later ones name.
   */
  startAt(throughMs: number): string[] {
    const out = new Set<string>(), last = new Map<string, Vote>()
    for (const v of this.#votes.values()) {
      if (v.atMs > throughMs) { for (const id of v.also) if ((this.#votes.get(id)?.atMs ?? Number.POSITIVE_INFINITY) <= throughMs) out.add(id) }
      else if (v.atMs > (last.get(v.by)?.atMs ?? -1)) last.set(v.by, v)
    }
    for (const v of [...last.values(), ...this.#forks.flatMap(f => [f.a, f.b])]) if (v.atMs <= throughMs) out.add(v.id)
    return [...out].sort()
  }

  /** The votes, by id, that others held here wait for: to be asked for. */
  wanted(): string[] {
    const out = new Set<string>(), counts = (v: Vote) => !this.#early(v) && v.atMs < this.#chain(v.by).until
    for (const c of this.#chains.values()) for (const [id, by] of c.waiting) if (!this.#votes.has(id) && by.some(counts)) out.add(id)
    for (const [id, by] of this.#naming) if (by.some(counts)) out.add(id)
    return [...out].sort()
  }

  /** Whether the vote `id` counts in this book. */
  countsHere(id: string): boolean {
    const v = this.#votes.get(id), chains = v === undefined ? this.#chains.values() : [this.#chain(v.by)]
    for (const c of chains) if ((c.places.get(id) ?? Number.POSITIVE_INFINITY) < counting(c)) return true
    return false
  }

  #of(by: string): { readonly c: Chain; readonly n: number } | null {
    const c = this.#chains.get(by), n = c === undefined ? 0 : counting(c)
    return n === 0 ? null : { c: c!, n }
  }

  /** Whose vote this is, if it is held. */
  voterOf(id: string): string | undefined { return this.#votes.get(id)?.by }
  dateOf(id: string): number | undefined { return this.#votes.get(id)?.atMs }

  /** The voter's last vote that counts, also when it is from before the cut this book starts at. */
  tip(by: string): Vote | undefined {
    const u = this.#of(by), before = this.#chains.get(by)?.before
    return u?.c.votes[u.n - 1] ?? (before !== undefined && before !== null && before.atMs < this.#chain(by).until ? before : undefined)
  }

  closedThrough(by: string): number {
    const u = this.#of(by)
    return u === null ? Number.NEGATIVE_INFINITY : u.c.closed[u.n - 1]!
  }

  /** The latest time that any voter has closed; -Infinity before the first. */
  newestClosed(): number { return Math.max(Number.NEGATIVE_INFINITY, ...[...this.#chains.keys()].map(by => this.closedThrough(by))) }

  /** The first vote of `by` that counts and closes the time `t`. */
  closing(by: string, t: number): Vote | undefined {
    const u = this.#of(by), at = u === null ? null : firstFrom(u.c.closed, u.n, t)
    return at === null ? undefined : u!.c.votes[at]
  }

  /**
   * What the votes `ids` say, each with its voter's votes before it as far back as their dates go down,
   * and nothing else. It is the same for everybody, also when a voter has lied since, or here. `missing`:
   * these votes are not held, as far as can be told. `invalid`: two are of one voter, or one follows another's.
   */
  asOf(ids: readonly string[]): VoteBook | { readonly missing: readonly string[] } | 'invalid' {
    const book = new VoteBook(), voters = new Set<string>(), missing = new Set<string>()
    each: for (const id of ids) {
      const v = this.#votes.get(id)
      if (v === undefined) { missing.add(id); continue }
      if (voters.has(v.by)) return 'invalid'
      voters.add(v.by)
      if (this.#early(v)) continue
      const c = this.#chain(v.by), place = c.places.get(id), run: Vote[] = []
      if (place !== undefined) { book.#chains.set(v.by, { ...c, until: v.atMs + 1 }); continue }
      // Of a second history: what it has in common with the one here, and then its own
      let before: Vote = v, shared = 0
      for (;;) {
        for (const other of before.also) if (!this.#votes.has(other)) missing.add(other)
        run.push(before)
        if (before.after === null) break
        const next = this.#votes.get(before.after)
        if (next === undefined) { missing.add(before.after); continue each }
        if (next.by !== v.by) return 'invalid'
        if (next.atMs >= before.atMs) break
        shared = (c.places.get(next.id) ?? -1) + 1
        if (shared > 0 || this.#early(next)) break
        before = next
      }
      if (missing.size > 0) continue
      const other = chain()
      for (const [n, w] of c.votes.slice(0, shared).entries()) {
        other.votes.push(w)
        other.dates.push(w.atMs)
        other.closed.push(c.closed[n]!)
        other.lists.push(c.lists[n]!)
        noteListed(other.listed, c.lists[n]!, n)
      }
      for (const [key, words] of c.words) { const of = words.filter(w => w.place < shared); if (of.length > 0) other.words.set(key, of) }
      for (const w of run.reverse()) this.#append(other, w)
      book.#chains.set(v.by, other)
    }
    return missing.size > 0 ? { missing: [...missing] } : book
  }

  /**
   * This book with nothing of `voters` but what `said` (`asOf`) has of them. The others left before: what they said decides times before those of
   * these voters, and counts as it did. `mark` is another text once they say more.
   */
  only(said: VoteBook, voters: ReadonlySet<string>): { readonly book: VoteBook; readonly mark: string } {
    const book = new VoteBook(), others = [...this.#chains].filter(([by]) => !voters.has(by) && !said.#chains.has(by))
    for (const [by, c] of [...said.#chains, ...others]) book.#chains.set(by, c)
    return { book, mark: others.map(([by, c]) => `${by}/${counting(c)}/${c.until}`).join() }
  }

  /**
   * The one word of `by` on a place where the closing of `closesMs` comes next: what it named there, or `CLOSES` if it
   * closed so far first. Undefined while it has none. `sinceMs`: the last closing before the place. What was said up to then says nothing
   * of it, or whoever starts at that closing would come to something else than those who were there before.
   */
  word(by: string, key: string, closesMs: number, sinceMs: number): { readonly entry: string; readonly atMs: number } | undefined {
    const u = this.#of(by)
    if (u === null) return undefined
    const named = u.c.words.get(key)?.find(w => w.place < u.n && u.c.dates[w.place]! > sinceMs), closed = firstFrom(u.c.closed, u.n, closesMs)
    if (named !== undefined && (closed === null || named.place <= closed)) return { entry: named.entry, atMs: u.c.dates[named.place]! }
    return closed === null ? undefined : { entry: CLOSES, atMs: u.c.dates[closed]! }
  }

  /** Every place that the votes that count named something for, by its key and topic. `only`: those of this voter. */
  *named(only?: string): Iterable<{ readonly by: string; readonly key: string; readonly topic: string; readonly entry: string }> {
    const own = only === undefined ? undefined : this.#chains.get(only)
    for (const [by, c] of only === undefined ? this.#chains : own === undefined ? [] : [[only, own] as const]) {
      const n = counting(c)
      for (const [key, words] of c.words) { const { place, topic, entry } = words[0]!; if (place < n) yield { by, key, topic, entry } }
    }
  }

  listedBy(by: string, id: string): boolean {
    const u = this.#of(by)
    return u?.c.listed.get(id)?.some(({ place }) => place < u.n) === true
  }

  /** The dates of the first and the last vote of `by` that count and list the copy `id`. */
  datesListed(by: string, id: string): { readonly first: number; readonly last: number } | null {
    const u = this.#of(by), places = u?.c.listed.get(id)?.filter(({ place }) => place < u.n)
    return places === undefined || places.length === 0 ? null : { first: u!.c.dates[places[0]!.place]!, last: u!.c.dates[places.at(-1)!.place]! }
  }

  /** Whether somebody other than `self` listed the copy `id` by `atMs`, in a vote that counts. */
  othersListed(id: string, self: string, atMs: number): boolean {
    for (const by of this.#chains.keys()) if (by !== self && (this.datesListed(by, id)?.first ?? Number.POSITIVE_INFINITY) <= atMs) return true
    return false
  }

  /** Whether a vote that counts lists the copy `id`. */
  lists(id: string): boolean {
    for (const by of this.#chains.keys()) if (this.listedBy(by, id)) return true
    return false
  }

  vote(by: string, id: string, t: number): 'accept' | 'veto' | null {
    const u = this.#of(by)
    return u === null ? null : says(u.c, u.n, id, t)
  }

  vetoesThrough(by: string, id: string, from: number): number {
    const u = this.#of(by)
    return u === null ? Number.NEGATIVE_INFINITY : vetoes(u.c, u.n, id, from)
  }

  listed(): Map<string, Set<number | null>> {
    const out = new Map<string, Set<number | null>>()
    for (const c of this.#chains.values()) collectListed(c, counting(c), out)
    return out
  }

  /** How many linked votes are dated after `afterMs` and up to `throughMs`, counted up to `limit`. */
  countBetween(afterMs: number, throughMs: number, limit: number): number {
    let n = 0
    for (const { dates } of this.#chains.values()) {
      const end = (at: number) => firstFrom(dates, dates.length, at + 1) ?? dates.length
      n += end(throughMs) - end(afterMs)
    }
    return Math.min(n, limit)
  }

  /** What the deciding program is fed: every linked vote in order, then the forks. */
  evidence(): VoteEvidence[] {
    const out: VoteEvidence[] = []
    for (const [by, { dates, closed, lists }] of this.#chains) lists.forEach((l, place) => out.push({ kind: 'vote', by, place, at: dates[place]!, closed: closed[place]!, lists: l }))
    for (const [by, { until }] of this.#chains) if (until !== Number.POSITIVE_INFINITY) out.push({ kind: 'fork', by, at: until })
    return out
  }
}

const chain = (): Chain => ({ votes: [], dates: [], closed: [], lists: [], pending: null, places: new Map(), words: new Map(), listed: new Map(), waiting: new Map(), waits: 0, follows: new Map(), before: null, first: null, until: Number.POSITIVE_INFINITY })
