/**
 * The votes one replica holds about one domain, chained per voter (docs/FINALITY.md).
 *
 * A vote is an entry of the domain's votes domain (docs/ENTRY_FORMAT.md §11): "I hold these copies, I have now listed
 * all I ever will that are dated up to `closed`, and my vote before this one is `after`". Whoever passes an entry
 * in has checked its id, and says whether its signature was right. An id covers all its vote says, so a
 * signature stands for every vote before it as well: a voter's history needs only its last one checked.
 *
 * A voter has one history, and its dates go up: two votes after the same one, or one dated no later
 * than the one it follows, prove that it lied, and from there on nothing it says counts. When a voter
 * closes a time is its own business: here only what it signed counts, and no clock.
 *
 * A history goes on over all steps of the log (`under`), and means the same under each. Only what a vote
 * answers goes by its step: here the roots, which stand beside the history and need none of it
 * (`latestRoot`). First words on places and steps of an agreement are for `VoteAgreements`.
 */
import { bytesToHex, compareBytes, NO_STEP, sameStep, type StepName } from '@chronolog/canonical'
import { readVote, readVoteRoot, type EntryHead, type EntryPart } from '@chronolog/kernel'
import { firstFrom, says, type HeldCopy, type Listing, type VoteEvidence, type Votes } from './vote-decision.js'

/** A domain's root as a voter signed it, by the date `through` and under the authority as of `authority`. With `through` null it is an early one, over what its chain lists up to there: that takes the chain, so it stays with the vote. */
export interface VotedRoot { readonly through: number | null; readonly authority: number | null; readonly root: string }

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
}

/**
 * What an entry of `votes/<domain>` says to a book. One with a wrong part says nothing and keeps its
 * place in the chain, but a root with a cut in it counts: its signer did sign that. Null for an entry
 * that can stand in no chain of votes.
 */
export function voteOf({ id, head, parts }: { readonly id: Uint8Array; readonly head: EntryHead; readonly parts: readonly EntryPart[] }): Vote | null {
  if (head.at === null) return null
  const said = readVote(head, parts), alone = said === null ? readVoteRoot(parts) : null, root = said?.root ?? alone?.root ?? null, after = parts.find(p => p[0] === 'after')?.[1]
  return {
    id: bytesToHex(id), by: bytesToHex(head.by), after: after instanceof Uint8Array ? bytesToHex(after) : null, atMs: head.at, under: said?.under ?? alone?.under ?? NO_STEP,
    lists: [...said?.list ?? []].sort((a, b) => compareBytes(a.copy, b.copy)).map(l => [bytesToHex(l.copy), l.at] as const),
    also: (said?.also ?? []).map(bytesToHex), closed: said?.closed ?? null, root: root === null ? null : { ...root, root: bytesToHex(root.root) },
  }
}

/** Two votes of one voter that no honest one signs both: they follow the same vote, or `b` follows `a` and is dated no later. */
export interface VoteFork {
  readonly by: string
  readonly a: Vote
  readonly b: Vote
}

/** Whether `f` is that proof. Its votes are entries of their own, checked by whoever brings them. */
export function provesLie({ by, a, b }: VoteFork): boolean {
  if (!validVote(a) || !validVote(b) || a.by !== by || b.by !== by || a.id === b.id) return false
  return b.after === a.after || (b.after === a.id && b.atMs <= a.atMs)
}

/**
 * Where a voter's chain starts on a device that began at a checkpoint: its last vote that
 * closes nothing past the checkpoint's cut, and what it had listed by then that the checkpoint does not settle
 * (`carried`, ascending by id, each at its first listing). The vote itself is not needed: a chain
 * started here votes on every fact past the cut as the whole one does (`voteHeadsAt`).
 */
export interface VoteHead {
  readonly by: string
  readonly id: string
  readonly atMs: number
  readonly closed: number | null
  readonly carried: readonly Listing[]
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

interface Chain {
  /** The time of the checkpoint's head this chain starts at, which then stands in the first place; null when it starts with the voter's first vote. */
  readonly from: number | null
  readonly votes: Vote[]
  /** Through which time the voter had closed with each vote (-Infinity: nothing yet). */
  readonly closed: number[]
  /** What each vote lists, what it takes over included. */
  readonly lists: (readonly Listing[])[]
  /** The next vote, while one it names is missing: everything after it waits with it. */
  pending: Vote | null
  /** The position of each vote linked. */
  readonly places: Map<string, number>
  /** The first position listing each id, with the time listed. */
  readonly listed: Map<string, { readonly place: number; readonly t: number | null }>
  /** Votes whose vote before is missing, by its id. */
  readonly waiting: Map<string, Vote[]>
  waits: number
  /** Votes from this position on do not count. */
  forkedAt: number | null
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
interface CutRoot { readonly under: StepName; readonly through: number; readonly authority: number; readonly root: string; vote: string; atMs: number; two: boolean }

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
  /** Votes no signature stands for yet, oldest first. */
  readonly #unsigned = new Map<string, Vote>()
  /** Votes held that stand in no chain: from before a head. They go once nothing needs them (`settle`). */
  readonly #loose = new Set<string>()
  /** The roots with a cut of each signer, by step, cut and authority. A lie in its history takes none of them away. */
  readonly #roots = new Map<string, Map<string, CutRoot>>()
  readonly #twoRoots: TwoRoots[] = []
  /** Called with each vote linked and each fork found, for a verifier that is fed as they come. */
  readonly #onEvidence: ((e: VoteEvidence) => void) | undefined
  #version = 0

  constructor(onEvidence?: (e: VoteEvidence) => void) {
    this.#onEvidence = onEvidence
  }

  /** Changes whenever a decision could (callers cache decisions on it). */
  get version(): number { return this.#version }
  /** For each voter that lied, the proof that ends its history. */
  get forks(): readonly VoteFork[] { return [...new Map(this.#forks.map(f => [f.by, f])).values()] }
  voters(): string[] { return [...this.#chains.keys()] }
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
    for (const before of run.reverse()) this.#add(before, false)
    return this.#add(v, false)
  }

  /** Whether a signed vote, or one that a signature stands for, follows `v`. */
  #stoodFor(v: Vote): boolean {
    const follows = (id: string) => { const w = this.#votes.get(id); return w !== undefined && w.after === v.id && w.by === v.by }
    return this.#chains.get(v.by)?.waiting.has(v.id) === true || [...this.#loose].some(follows)
  }

  /** End a voter's history by the proof a checkpoint carries. False when `f` proves nothing. */
  addFork(f: VoteFork): boolean {
    if (!provesLie(f)) return false
    const c = this.#chain(f.by), { a, b } = f, first = b.after === a.id ? a.atMs : Math.min(a.atMs, b.atMs)
    if (c.from !== null && placeOf(c, b) === null && (b.after === null || first <= c.from)) {
      // It lied before its head: nothing the head stands for counts
      this.#fork(c, 0, a, b)
      return true
    }
    this.#add(a, true)
    this.#add(b, true)
    return true
  }

  #chain(by: string): Chain {
    let c = this.#chains.get(by)
    if (c === undefined) this.#chains.set(by, c = chain(null))
    return c
  }

  /** `proof`: `v` belongs after a vote that may not be here yet, however it is dated. */
  #add(v: Vote, proof: boolean): VoteAdded {
    if (this.#votes.has(v.id)) return 'known'
    this.#votes.set(v.id, v)
    this.#takeRoot(v)
    for (const id of v.also) if (!this.#votes.has(id)) this.#naming.set(id, [...this.#naming.get(id) ?? [], v])
    const c = this.#chain(v.by), added = c.places.has(v.id) ? 'known' : this.#place(c, v, proof)
    if (added === 'known') this.#loose.add(v.id)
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
   */
  latestRoot({ under, signers, enough }: { readonly under: StepName; readonly signers: ReadonlyMap<string, RootSigner>; readonly enough: number }): AgreedRoot | null {
    const given = new Map<string, { readonly at: CutRoot; readonly votes: { readonly id: string; readonly weight: number }[] }>()
    for (const [by, { weight, untilMs = Number.POSITIVE_INFINITY }] of signers) for (const at of this.#roots.get(by)?.values() ?? []) {
      if (at.two || !sameStep(at.under, under) || Math.max(at.atMs, at.through) >= untilMs) continue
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

  /** Forget the roots of cuts before `throughMs`, once this device goes by one there. */
  forgetRoots(throughMs: number): void {
    for (const roots of this.#roots.values()) for (const [key, { through }] of roots) if (through < throughMs) roots.delete(key)
  }

  /** Find `v` its place in `c`, or have it wait for one. */
  #place(c: Chain, v: Vote, proof = false): VoteAdded {
    const place = placeOf(c, v)
    if (place !== null) {
      const taken = this.#take(c, v, place)
      if (taken === 'added') this.#release(c, v)
      return taken
    }
    // From before the checkpoint this chain starts at: another vote may name it, and it has no place here
    if (c.from !== null && !proof && (v.after === null || v.atMs <= c.from)) return 'known'
    if (c.waits >= MAX_WAITING_VOTES) { this.#votes.delete(v.id); return 'invalid' }
    c.waiting.set(v.after!, [...c.waiting.get(v.after!) ?? [], v])
    c.waits++
    return 'waiting'
  }

  /** Link what waited for `v`, and what waited for that. */
  #release(c: Chain, v: Vote): void {
    for (let last: Vote | undefined = v; last !== undefined;) {
      const before: Vote = last, next = c.waiting.get(before.id) ?? []
      last = undefined
      c.waiting.delete(before.id)
      c.waits -= next.length
      for (const n of next) if (this.#take(c, n, c.places.get(before.id)! + 1) === 'added') last = n
    }
  }

  /** Link `v` at `place`, have it wait there for a vote it names, or note why its voter's history ends there. */
  #take(c: Chain, v: Vote, place: number): 'added' | 'waiting' | 'fork' {
    // A vote that waits holds its place, or one that names a vote nobody ever sees would hide a second history
    const before = c.votes[place - 1], other = place < c.votes.length ? c.votes[place]! : c.pending
    if (before !== undefined && v.atMs <= before.atMs) this.#fork(c, place, before, v)
    else if (other !== null) this.#fork(c, place, other, v)
    else if (!this.#complete(v)) { c.pending = v; return 'waiting' }
    else { this.#link(c, v); return 'added' }
    return 'fork'
  }

  #complete(v: Vote): boolean { return v.also.every(id => this.#votes.has(id)) }

  #link(c: Chain, v: Vote): void {
    const place = c.votes.length
    this.#append(c, v)
    this.#version++
    this.#onEvidence?.({ kind: 'vote', by: v.by, place, closed: c.closed[place]!, lists: c.lists[place]! })
  }

  /** Put `v` at the end of `c`, with what it lists itself and by the votes it names. */
  #append(c: Chain, v: Vote): void {
    const place = c.votes.length, named = v.also.map(id => this.#votes.get(id)!.lists)
    const tooLong = v.lists.length + named.reduce((n, l) => n + l.length, 0) > MAX_LISTED
    const lists = tooLong ? [] : named.length === 0 ? v.lists : [...new Map([...named.reverse(), v.lists].flat()).entries()].sort(byId)
    c.votes.push(v)
    c.closed.push(Math.max(c.closed.at(-1) ?? Number.NEGATIVE_INFINITY, (tooLong ? null : v.closed) ?? Number.NEGATIVE_INFINITY))
    c.lists.push(lists)
    c.places.set(v.id, place)
    for (const [id, t] of lists) if (!c.listed.has(id)) c.listed.set(id, { place, t })
  }

  #fork(c: Chain, place: number, a: Vote, b: Vote): void {
    if (c.forkedAt !== null && c.forkedAt <= place) return
    c.forkedAt = place
    this.#forks.push({ by: b.by, a, b })
    this.#version++
    this.#onEvidence?.({ kind: 'fork', by: b.by, place })
  }

  /**
   * Begin `head.by`'s chain at the vote a checkpoint names. With a chain there already, it begins
   * again at `head` and keeps what it holds from there on. False, and nothing changes, when that
   * chain ended by a lie before `head`.
   */
  startAt(head: VoteHead): boolean {
    const old = this.#chains.get(head.by), ended = this.#forks.findLast(f => f.by === head.by)
    if (old !== undefined && old.forkedAt !== null && (old.places.get(head.id) ?? old.forkedAt) >= old.forkedAt) return false
    const c = chain(head.atMs)
    this.#chains.set(head.by, c)
    this.#link(c, { id: head.id, by: head.by, after: null, atMs: head.atMs, under: NO_STEP, closed: head.closed, root: null, lists: head.carried, also: [] })
    for (const v of old === undefined ? [] : [...old.votes, ...old.pending === null ? [] : [old.pending], ...[...old.waiting.values()].flat()]) {
      // The head an earlier checkpoint named is no vote held here
      if (this.#votes.get(v.id) === v && (c.places.has(v.id) || this.#place(c, v) === 'known')) this.#loose.add(v.id)
    }
    if (ended !== undefined) this.addFork(ended)
    return true
  }

  /** How many of a voter's votes count: those before a fork. */
  #counting(c: Chain): number {
    return c.forkedAt === null ? c.votes.length : Math.min(c.forkedAt, c.votes.length)
  }
  #of(by: string): { readonly c: Chain; readonly n: number } | null {
    const c = this.#chains.get(by), n = c === undefined ? 0 : this.#counting(c)
    return n === 0 ? null : { c: c!, n }
  }

  /** The voter's last vote that counts. */
  tip(by: string): Vote | undefined {
    const u = this.#of(by)
    return u?.c.votes[u.n - 1]
  }

  closedThrough(by: string): number {
    const u = this.#of(by)
    return u === null ? Number.NEGATIVE_INFINITY : u.c.closed[u.n - 1]!
  }

  /** Forget the votes from before a head that no other names. */
  settle(): void {
    if (this.#loose.size === 0) return
    const named = new Set([...this.#votes.values()].flatMap(v => v.also))
    for (const id of this.#loose) if (!named.has(id)) { this.#loose.delete(id); this.#votes.delete(id) }
    for (const [id, by] of this.#naming) {
      const held = by.filter(v => this.#votes.get(v.id) === v)
      if (held.length === 0) this.#naming.delete(id)
      else this.#naming.set(id, held)
    }
  }

  /** The first vote of `by` that counts and closes the time `t`. */
  closing(by: string, t: number): Vote | undefined {
    const u = this.#of(by), at = u === null ? null : firstFrom(u.c.closed, u.n, t)
    return at === null ? undefined : u!.c.votes[at]
  }

  /**
   * What the votes `ids` say, each with its voter's votes before it, and nothing else. It is the same
   * for everybody, also when a voter has lied since, or here. `missing`: these votes are not held, as far as can be told.
   * `invalid`: two are of one voter, or one breaks the rules by itself.
   */
  asOf(ids: readonly string[]): VoteBook | { readonly missing: readonly string[] } | 'invalid' {
    const book = new VoteBook(), voters = new Set<string>(), missing = new Set<string>()
    each: for (const id of ids) {
      const v = this.#votes.get(id)
      if (v === undefined) { missing.add(id); continue }
      if (voters.has(v.by)) return 'invalid'
      voters.add(v.by)
      const c = this.#chain(v.by), place = c.places.get(id), run: Vote[] = []
      if (place !== undefined) { book.#chains.set(v.by, { ...c, forkedAt: place + 1 }); continue }
      // Of a second history: what it has in common with the one here, and then its own
      let before: Vote = v
      for (;;) {
        for (const other of before.also) if (!this.#votes.has(other)) missing.add(other)
        run.push(before)
        if (before.after === null || c.places.has(before.after)) break
        const next = this.#votes.get(before.after)
        if (next === undefined) { missing.add(before.after); continue each }
        if (next.by !== v.by || next.atMs >= before.atMs) return 'invalid'
        before = next
      }
      const shared = before.after === null ? 0 : c.places.get(before.after)! + 1
      if (shared > 0 && c.votes[shared - 1]!.atMs >= before.atMs) return 'invalid'
      if (missing.size > 0) continue
      const other = chain(null)
      for (const [n, w] of c.votes.slice(0, shared).entries()) {
        other.votes.push(w)
        other.closed.push(c.closed[n]!)
        other.lists.push(c.lists[n]!)
        for (const [x, t] of c.lists[n]!) if (!other.listed.has(x)) other.listed.set(x, { place: n, t })
      }
      for (const w of run.reverse()) this.#append(other, w)
      book.#chains.set(v.by, other)
    }
    return missing.size > 0 ? { missing: [...missing] } : book
  }

  listedBy(by: string, id: string): boolean {
    const u = this.#of(by)
    return u !== null && (u.c.listed.get(id)?.place ?? u.n) < u.n
  }

  vote(by: string, id: string, t: number): 'accept' | 'veto' | null {
    const u = this.#of(by)
    return u === null ? null : says(u.c, u.n, id, t)
  }

  vetoesThrough(by: string, id: string): number {
    const u = this.#of(by)
    if (u === null) return Number.NEGATIVE_INFINITY
    const at = u.c.listed.get(id), before = (at !== undefined && at.place < u.n ? at.place : u.n) - 1
    return u.c.closed[before] ?? Number.NEGATIVE_INFINITY
  }

  /** Every id listed by a vote that counts, with the times listed for it. */
  listed(): Map<string, Set<number | null>> {
    const out = new Map<string, Set<number | null>>()
    for (const c of this.#chains.values()) {
      const n = this.#counting(c)
      for (const [id, at] of c.listed) {
        if (at.place >= n) continue
        const times = out.get(id)
        if (times === undefined) out.set(id, new Set([at.t]))
        else times.add(at.t)
      }
    }
    return out
  }

  /** How many votes a checkpoint through `throughMs` leaves behind that one through `afterMs` did not, counted up to `limit`. */
  countBetween(afterMs: number, throughMs: number, limit: number): number {
    let n = 0
    for (const c of this.#chains.values()) {
      const all = this.#counting(c), end = (at: number) => firstFrom(c.closed, all, at + 1) ?? all
      n += end(throughMs) - end(afterMs)
    }
    return Math.min(n, limit)
  }

  /** Each voter's votes that count, with the time it had closed at each and what it listed; a head it started from stands for its first ones. */
  histories(): { readonly by: string; readonly votes: readonly Vote[]; readonly closed: readonly number[]; readonly lists: readonly (readonly Listing[])[] }[] {
    return [...this.#chains].map(([by, c]) => { const n = this.#counting(c); return { by, votes: c.votes.slice(0, n), closed: c.closed.slice(0, n), lists: c.lists.slice(0, n) } })
  }

  /** What the deciding program is fed: every linked vote in order, then the forks. */
  evidence(): VoteEvidence[] {
    const out: VoteEvidence[] = []
    for (const [by, { closed, lists }] of this.#chains) lists.forEach((l, place) => out.push({ kind: 'vote', by, place, closed: closed[place]!, lists: l }))
    for (const [by, { forkedAt }] of this.#chains) if (forkedAt !== null) out.push({ kind: 'fork', by, place: forkedAt })
    return out
  }
}

const chain = (from: number | null): Chain => ({ from, votes: [], closed: [], lists: [], pending: null, places: new Map(), listed: new Map(), waiting: new Map(), waits: 0, forkedAt: null })

/** Where `v` belongs in the chain: null while its vote before is missing. */
function placeOf(c: Chain, v: Vote): number | null {
  if (v.after === null) return c.from === null ? 0 : null
  const before = c.places.get(v.after)
  return before === undefined ? null : before + 1
}

/** The most listings one head carries: past it the voter's chain is read from its start. */
export const MAX_CARRIED_LISTINGS = 2048

/**
 * The heads a checkpoint through `floor` names, beside the proofs of who lied (`forks`): for each
 * voter its last vote that counts and closes nothing past `floor`, with every listing up to it that
 * `placedAt` does not settle (an id it does not know as a fact dated at or before `floor`). A chain
 * started there says about every fact past `floor` what the whole one says:
 * - no vote up to the head closes a time past `floor`, so all it lists is listed in time;
 * - a listing of a fact past `floor` is carried, at its first listed time;
 * - a listing dropped is of a fact the checkpoint settled, and a time at or before `floor` blocks
 *   nothing there.
 */
export function voteHeadsAt(book: VoteBook, floor: number, placedAt: (id: string) => number | undefined): VoteHead[] {
  const out: VoteHead[] = []
  for (const { by, votes, closed, lists } of book.histories()) {
    const at = (firstFrom(closed, closed.length, floor + 1) ?? closed.length) - 1
    if (at < 0) continue
    const first = new Map<string, number | null>()
    for (const [id, t] of lists.slice(0, at + 1).flat()) if (!first.has(id)) first.set(id, t)
    const open = [...first].filter(([id]) => (placedAt(id) ?? Number.POSITIVE_INFINITY) > floor).sort(byId)
    if (open.length <= MAX_CARRIED_LISTINGS) out.push({ by, id: votes[at]!.id, atMs: votes[at]!.atMs, closed: closed[at]! === Number.NEGATIVE_INFINITY ? null : closed[at]!, carried: open })
  }
  return out.sort((a, b) => (a.by < b.by ? -1 : 1))
}

/** The most ids a checkpoint names settled past its heads (`settledTailAt`). */
export const MAX_SETTLED_TAIL = 4096

/**
 * The ids of facts at or before a checkpoint's cut that a voter named in `heads` may still list after
 * it: those past what it had closed that it had not listed. A reader that starts
 * from the checkpoint holds none of these facts, and such a listing would hold its cut where a
 * replica holding the fact passes it, so it takes these ids as decided. `placed` are the facts the
 * checkpoint settles whose listings hide their time. Null when there are more than `MAX_SETTLED_TAIL`.
 */
export function settledVotesAt(book: VoteBook, heads: readonly VoteHead[], placed: Iterable<HeldCopy>): string[] | null {
  const chains = new Map(book.histories().map(c => [c.by, c]))
  const named = heads.map(h => {
    const c = chains.get(h.by), at = c?.votes.findIndex(v => v.id === h.id) ?? -1
    return { from: h.closed ?? Number.NEGATIVE_INFINITY, listed: new Set(c?.lists.slice(0, at + 1).flatMap(l => l.map(([id]) => id))) }
  })
  const out = new Set<string>()
  for (const f of placed) {
    if (!named.some(n => f.t > n.from && !n.listed.has(f.id))) continue
    out.add(f.id)
    if (out.size > MAX_SETTLED_TAIL) return null
  }
  return [...out].sort()
}

/** Whether `heads` is well formed in a checkpoint through `floor` (one for each voter). */
export function validVoteHeads(heads: unknown, floor: number): heads is readonly VoteHead[] {
  if (!Array.isArray(heads) || heads.length > 256) return false
  const voters = new Set<string>()
  return (heads as (Partial<VoteHead> | null)[]).every(h => {
    if (h === null || typeof h !== 'object' || typeof h.by !== 'string' || !ID.test(h.by) || voters.has(h.by)) return false
    voters.add(h.by)
    return typeof h.id === 'string' && ID.test(h.id) && time(h.atMs) && (h.closed === null || (time(h.closed) && h.closed <= floor)) && validLists(h.carried, MAX_CARRIED_LISTINGS)
  })
}
