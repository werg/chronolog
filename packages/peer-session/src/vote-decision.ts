/**
 * What a domain's votes decide, and up to when it is final (docs/FINALITY.md).
 *
 * Each voter speaks through its own chain of votes. It accepts a fact it listed while it had not
 * closed the fact's time, in the vote that closes it at the latest, and vetoes one it had not listed
 * by then. Each voter weighs a positive integer (`W` the segment's total). A fact is accepted once
 * the accepting voters weigh enough, and refused (`late`) once the vetoing ones do (`voteWeights`).
 * No fact is both on two replicas even when voters of the weight that may lie show them different
 * chains, and every replica holding the same votes decides the same. What votes leave open a closing
 * settles (vote-closing.ts). Nothing here reads a clock: when a voter closes a time is its own business.
 */
import { ByteReader, ByteWriter } from './finality-call.js'
import type { VerifierJet } from './finality-runtime.js'
import { quorumOf, segmentWeight, voteWeight, type FactDecision, type ResolvedSettlement, type SignerSegment } from './log-anchors.js'

/**
 * What a vote lists: one copy of an entry (docs/ENTRY_FORMAT.md §3), and the date that shows (null: hidden).
 * An entry sealed twice has two copies, and each is listed and counted by itself: whoever can't open it
 * couldn't say that they are the same.
 */
export type Listing = readonly [copy: string, atMs: number | null]
/** A copy that is held, and its date. */
export interface HeldCopy { readonly id: string; readonly t: number }

/**
 * What the deciding program is fed: a vote at the next place of its voter's chain, with the time the
 * voter has closed by then (-Infinity: none), or the place from which on a voter's votes don't count.
 */
export type VoteEvidence =
  | { readonly kind: 'vote'; readonly by: string; readonly place: number; readonly closed: number; readonly lists: readonly Listing[] }
  | { readonly kind: 'fork'; readonly by: string; readonly place: number }

/** What `decideVotes` reads of the votes. */
export interface Votes {
  /** Through which author time `by` has listed all it ever will (-Infinity: none). */
  closedThrough(by: string): number
  /**
   * What `by` says about the copy `id`, dated `t`: `accept` when it listed it, with that
   * time or a hidden one, no later than in the vote that closed `t`; `veto` when it closed `t` and had
   * not; else null.
   */
  vote(by: string, id: string, t: number): 'accept' | 'veto' | null
  /** Through which author time `by` vetoes `id`, whatever time it carries: what it had closed before it listed it. */
  vetoesThrough(by: string, id: string): number
  /** Every id listed by a vote that counts, with the times listed for it. */
  listed(): ReadonlyMap<string, ReadonlySet<number | null>>
}

/** The first of the first `n` values that is `at` or more (they never go down), or null. */
export function firstFrom(values: readonly number[], n: number, at: number): number | null {
  let lo = 0, hi = n
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (values[mid]! >= at) hi = mid
    else lo = mid + 1
  }
  return lo < n ? lo : null
}

/** `Votes.vote` for the first `n` votes of a chain. */
export function says(c: { readonly closed: readonly number[]; readonly listed: Chain['listed'] }, n: number, id: string, t: number): 'accept' | 'veto' | null {
  const at = c.listed.get(id), last = firstFrom(c.closed, n, t), listed = at !== undefined && at.place < n && (at.t === null || at.t === t) && at.place <= (last ?? n)
  return listed ? 'accept' : last === null ? null : 'veto'
}

interface Chain {
  readonly closed: number[]
  readonly lists: (readonly Listing[])[]
  /** The first place listing each id, with the time listed. */
  readonly listed: Map<string, { readonly place: number; readonly t: number | null }>
  forkedAt: number | null
}

/**
 * The deciding program's state: each voter's chain as fed, and the last cut. The pinned program
 * (`rust/finality-verifiers`) keeps the same in bytes; `encodeVoteState` writes both.
 */
export class VoteChains implements Votes {
  readonly #chains = new Map<string, Chain>()
  /** The last cut decided (null: none yet). A cut never moves back. */
  cut: number | null = null

  static of(evidence: Iterable<VoteEvidence>): VoteChains {
    const chains = new VoteChains()
    for (const e of evidence) chains.absorb(e)
    return chains
  }

  /** Take one item: a vote only at its chain's next place, a fork only an earlier one. Returns how to undo it, or null when nothing changed. */
  absorb(e: VoteEvidence): (() => void) | null {
    const held = this.#chains.get(e.by), c: Chain = held ?? { closed: [], lists: [], listed: new Map(), forkedAt: null }
    const drop = () => { if (held === undefined) this.#chains.delete(e.by) }
    if (e.kind === 'fork') {
      const before = c.forkedAt
      if (before !== null && before <= e.place) return null
      c.forkedAt = e.place
      this.#chains.set(e.by, c)
      return () => { c.forkedAt = before; drop() }
    }
    if (e.place !== c.closed.length) return null
    this.#chains.set(e.by, c)
    c.closed.push(Math.max(c.closed.at(-1) ?? Number.NEGATIVE_INFINITY, e.closed))
    c.lists.push(e.lists)
    const added = e.lists.filter(([id]) => !c.listed.has(id))
    for (const [id, t] of added) c.listed.set(id, { place: e.place, t })
    return () => {
      c.closed.pop()
      c.lists.pop()
      for (const [id] of added) c.listed.delete(id)
      drop()
    }
  }

  voters(): string[] { return [...this.#chains.keys()].sort() }
  chain(by: string): Pick<Chain, 'forkedAt'> & { readonly closed: readonly number[]; readonly lists: readonly (readonly Listing[])[] } | undefined { return this.#chains.get(by) }

  #of(by: string): { readonly c: Chain; readonly n: number } | null {
    const c = this.#chains.get(by), n = c === undefined ? 0 : Math.min(c.forkedAt ?? c.closed.length, c.closed.length)
    return n === 0 ? null : { c: c!, n }
  }

  closedThrough(by: string): number {
    const u = this.#of(by)
    return u === null ? Number.NEGATIVE_INFINITY : u.c.closed[u.n - 1]!
  }

  vote(by: string, id: string, t: number): 'accept' | 'veto' | null {
    const u = this.#of(by)
    return u === null ? null : says(u.c, u.n, id, t)
  }

  vetoesThrough(by: string, id: string): number {
    const u = this.#of(by)
    if (u === null) return Number.NEGATIVE_INFINITY
    const at = u.c.listed.get(id)
    return u.c.closed[(at !== undefined && at.place < u.n ? at.place : u.n) - 1] ?? Number.NEGATIVE_INFINITY
  }

  listed(): Map<string, Set<number | null>> {
    const out = new Map<string, Set<number | null>>()
    for (const by of this.#chains.keys()) {
      const u = this.#of(by)
      for (const [id, at] of u?.c.listed ?? []) {
        if (at.place >= u!.n) continue
        const times = out.get(id)
        if (times === undefined) out.set(id, new Set([at.t]))
        else times.add(at.t)
      }
    }
    return out
  }
}

// --- Deciding ---

/** What of a domain's policy decides (its times are the voters' business). */
export type VotePolicy = Pick<ResolvedSettlement, 'quorum' | 'equivocators'>

/**
 * The weight in `seg` that may lie: what the policy states, as far as the voters there are allow it,
 * less than a third. So a voter can always be taken out, and once enough are back the stated number
 * holds again.
 */
export function mayLie(policy: VotePolicy, seg: SignerSegment<string>): number {
  return Math.max(0, Math.min(seg.liars ?? policy.equivocators ?? 0, Math.floor((segmentWeight(seg) - 1) / 3)))
}

/**
 * The weight that accepts a fact in `seg`, and the one that refuses it or closes a time. Of the total
 * `W`, `e` may lie. Together the two are more than `W + 3e`: so whoever holds the votes of `W - e` can
 * tell of each fact that it is accepted nowhere, or that it is refused nowhere, and a closing need not
 * wait for those who are away. A lower number in the policy is raised to that.
 */
export function voteWeights(policy: VotePolicy, seg: SignerSegment<string>): { readonly accept: number; readonly refuse: number } {
  const w = segmentWeight(seg), e = mayLie(policy, seg)
  const accept = Math.max(quorumOf(policy.quorum, w), e === 0 ? 1 : Math.floor((w + 3 * e) / 2) + 1)
  return { accept, refuse: Math.max(1, w + 3 * e + 1 - accept) }
}

export interface VoteDecisions {
  readonly decisions: ReadonlyMap<string, FactDecision>
  /** The domain is final through this author time; null while nothing is. */
  readonly finalThroughMs: number | null
  /** Voters who hold back the cut by not having closed the time after it. */
  readonly waitingOn: readonly string[]
}

export interface VoteQuestion {
  readonly votes: Votes
  readonly policy: VotePolicy
  readonly facts: readonly HeldCopy[]
  /** The voters for each author time (sorted by `from`, the first from -Infinity). */
  readonly segments: readonly SignerSegment<string>[]
  /** Through which time `segments` are settled (an application domain's come from the authority's cut). */
  readonly signersKnownThrough: number
  /** The authority domain, whose voters come from its own earlier facts: a fact is decided only when every time before it is final. */
  readonly selfDetermined?: boolean
  /** The cut never passes it (the authority's cut, for an application domain). */
  readonly ceiling?: number
  /** Everything through this time is settled, by a checkpoint or a decided closing (vote-closing.ts): it is final, and listings of it block nothing. */
  readonly floor?: number
  /**
   * Copies this replica holds but decided itself, outside `facts` (past the guest
   * limits, log-guest-quota.ts): a voter listing one does not block the cut.
   */
  readonly decidedElsewhere?: ReadonlySet<string>
  /** The log's genesis: a fact authored before it is refused (`before_genesis`) whatever its votes, and a listing of one blocks nothing. */
  readonly genesisMs?: number
}

/** The greatest value that voters of `seg` weighing `need` together reach (-Infinity: they never weigh that much). */
function reachedBy(seg: SignerSegment<string>, valueOf: (by: string) => number, need: number): number {
  let w = 0
  for (const [value, weight] of seg.signers.map((s, i) => [valueOf(s), voteWeight(seg, i)] as const).filter(([, weight]) => weight > 0).sort((a, b) => b[0] - a[0])) {
    w += weight
    if (w >= need) return value
  }
  return Number.NEGATIVE_INFINITY
}

/**
 * For an entry listed with a hidden time: through which time it is refused whatever its time, so a
 * listing of it holds the cut only after that. Times at or before a checkpoint's floor and before
 * the genesis block nothing either.
 */
function hiddenRefusedThrough({ votes, policy, segments, floor, genesisMs }: VoteQuestion, id: string): number {
  const free = Math.max(floor ?? Number.NEGATIVE_INFINITY, (genesisMs ?? Number.NEGATIVE_INFINITY) - 1)
  let through = Number.NEGATIVE_INFINITY
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!, end = i + 1 < segments.length ? segments[i + 1]!.from - 1 : Number.POSITIVE_INFINITY
    const bound = reachedBy(seg, by => votes.vetoesThrough(by, id), voteWeights(policy, seg).refuse)
    if (Math.max(bound, free) < end) { through = Math.max(bound, seg.from - 1); break }
    through = end
  }
  return Math.max(through, free)
}

/** Decide each held fact, and up to when the domain is final. */
export function decideVotes(q: VoteQuestion): VoteDecisions {
  const { votes, policy, segments } = q
  const facts = [...q.facts].sort((a, b) => a.t - b.t || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
  const segmentAt = (t: number): SignerSegment<string> | null => {
    if (t > q.signersKnownThrough) return null
    let found: SignerSegment<string> | null = null
    for (const s of segments) { if (s.from <= t) found = s; else break }
    return found
  }
  // Every time up to here is closed by voters of its segment weighing the refusal quorum
  let sealedThrough = Math.min(q.ceiling ?? Number.POSITIVE_INFINITY, q.signersKnownThrough)
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!, end = i + 1 < segments.length ? segments[i + 1]!.from - 1 : Number.POSITIVE_INFINITY
    if (seg.from > sealedThrough) break
    const bound = Math.max(q.floor ?? Number.NEGATIVE_INFINITY, reachedBy(seg, by => votes.closedThrough(by), voteWeights(policy, seg).refuse))
    if (bound < end) { sealedThrough = Math.min(sealedThrough, Math.max(bound, seg.from - 1)); break }
  }
  // Each voter of the segment counts once, with its weight
  const tally = (seg: SignerSegment<string>, id: string, t: number) => {
    let accepts = 0, vetoes = 0
    for (let i = 0; i < seg.signers.length; i++) {
      const vote = votes.vote(seg.signers[i]!, id, t)
      if (vote === 'accept') accepts += voteWeight(seg, i)
      else if (vote === 'veto') vetoes += voteWeight(seg, i)
    }
    return { accepts, vetoes }
  }
  const decisions = new Map<string, FactDecision>()
  const beforeGenesis = (t: number) => q.genesisMs !== undefined && t < q.genesisMs
  let cut = sealedThrough, prefixDecided = true
  for (const f of facts) {
    if (beforeGenesis(f.t)) { decisions.set(f.id, 'refused'); continue }
    let decision: FactDecision = 'undecided'
    const seg = segmentAt(f.t)
    if (seg !== null && (q.selfDetermined !== true || (prefixDecided && f.t - 1 <= sealedThrough))) {
      const { accepts, vetoes } = tally(seg, f.id, f.t)
      if (accepts >= voteWeights(policy, seg).accept) decision = 'accepted'
      else if (vetoes >= voteWeights(policy, seg).refuse) decision = 'refused'
    }
    decisions.set(f.id, decision)
    if (decision === 'undecided') {
      if (prefixDecided) cut = Math.min(cut, f.t - 1)
      prefixDecided = false
    }
  }
  // A listed entry this replica does not hold blocks the cut at its listed time until it is fetched,
  // unless it is refused already: that one never folds, so a late listing of it moves nothing
  const held = new Set(facts.map(f => f.id))
  for (const [id, times] of votes.listed()) {
    if (held.has(id) || q.decidedElsewhere?.has(id) === true) continue
    for (const t of times) {
      if (t === null) { cut = Math.min(cut, hiddenRefusedThrough(q, id)); continue }
      if ((q.floor !== undefined && t <= q.floor) || beforeGenesis(t)) continue
      const seg = segmentAt(t)
      if (seg !== null && tally(seg, id, t).vetoes >= voteWeights(policy, seg).refuse) continue
      cut = Math.min(cut, t - 1)
    }
  }
  const finalThroughMs = Number.isFinite(cut) ? cut : null
  const target = (finalThroughMs ?? (facts[0]?.t ?? 0) - 1) + 1
  const next = segmentAt(finalThroughMs === null ? Number.NEGATIVE_INFINITY : target) ?? segments.at(-1)
  return { decisions, finalThroughMs, waitingOn: (next?.signers ?? []).filter((by, i) => voteWeight(next!, i) > 0 && votes.closedThrough(by) < target) }
}

// --- The deciding program's bytes, as `rust/finality-verifiers` reads and writes them ---

function writeLists(w: ByteWriter, lists: readonly Listing[]): void {
  w.u32(lists.length)
  for (const [id, t] of lists) {
    w.id(id)
    if (t === null) w.u8(0)
    else w.u8(1).time(t)
  }
}

function readLists(r: ByteReader): Listing[] {
  return Array.from({ length: r.count(33) }, () => {
    const id = r.id(), flag = r.u8()
    if (flag > 1) throw new Error('FINALITY_OUTPUT_INVALID: listing')
    return [id, flag === 0 ? null : r.time()] as const
  })
}

const NO_FORK = 0xffff_ffff

export function encodeVoteState(chains: VoteChains): Uint8Array {
  const voters = chains.voters(), w = new ByteWriter().u8(1).time(chains.cut ?? Number.NEGATIVE_INFINITY).u32(voters.length)
  for (const by of voters) {
    const c = chains.chain(by)!
    w.id(by).u32(c.forkedAt ?? NO_FORK).u32(c.closed.length)
    c.closed.forEach((closed, i) => writeLists(w.time(closed), c.lists[i]!))
  }
  return w.done()
}

export function decodeVoteState(bytes: Uint8Array): VoteChains {
  const chains = new VoteChains()
  if (bytes.length === 0) return chains
  const r = new ByteReader(bytes)
  if (r.u8() !== 1) throw new Error('FINALITY_OUTPUT_INVALID: state version')
  const cut = r.time()
  chains.cut = Number.isFinite(cut) ? cut : null
  let last = ''
  for (let n = r.count(40); n > 0; n--) {
    const by = r.id(), forkedAt = r.u32(), votes = r.count(12)
    if (by <= last) throw new Error('FINALITY_OUTPUT_INVALID: voter order')
    last = by
    for (let place = 0; place < votes; place++) chains.absorb({ kind: 'vote', by, place, closed: r.time(), lists: readLists(r) })
    if (forkedAt !== NO_FORK) chains.absorb({ kind: 'fork', by, place: forkedAt })
  }
  r.done()
  return chains
}

export function encodeVoteEvidence(e: VoteEvidence): Uint8Array {
  const w = new ByteWriter().u8(e.kind === 'vote' ? 0 : 1).id(e.by).u32(e.place)
  if (e.kind === 'vote') writeLists(w.time(e.closed), e.lists)
  return w.done()
}

/** What the deciding program is told beside the votes. How much weight a decision takes is worked out here, so the program knows no kinds of quorum. */
export type VoteContext = VotePolicy & Pick<VoteQuestion, 'segments' | 'signersKnownThrough' | 'floor' | 'genesisMs'> & { readonly selfDetermined: boolean }

export function encodeVoteContext(ctx: VoteContext): Uint8Array {
  const w = new ByteWriter().time(ctx.signersKnownThrough).u8(ctx.selfDetermined ? 1 : 0)
  w.time(ctx.floor ?? Number.NEGATIVE_INFINITY).time(ctx.genesisMs ?? Number.NEGATIVE_INFINITY).u32(ctx.segments.length)
  for (const s of ctx.segments) {
    const { accept, refuse } = voteWeights(ctx, s), voting = s.signers.flatMap((by, i) => voteWeight(s, i) > 0 ? [[by, voteWeight(s, i)] as const] : [])
    w.time(s.from).u64(accept).u64(refuse).u32(voting.length)
    for (const [by, weight] of voting) w.id(by).u64(weight)
  }
  return w.done()
}

/** The decision's extra: the voters waited on. */
export function encodeWaitingOn(voters: readonly string[]): Uint8Array {
  const w = new ByteWriter().u32(voters.length)
  for (const by of voters) w.id(by)
  return w.done()
}

/**
 * `decideVotes` as the deciding program's jet: takes the evidence into the state in place, decides the
 * proposal, and answers what the program answers. Held facts outside the proposal are decided already.
 * The cut never moves back, and `quietAboveMs` is the newest time any voter closed.
 */
export function voteJetCall(call: Parameters<VerifierJet<VoteChains, VoteEvidence, VoteContext>['invoke']>[0]) {
  const { state, context: ctx } = call, undos: (() => void)[] = []
  const undo = () => { for (const u of undos.splice(0).reverse()) u() }
  const taken = call.evidence === null ? null : state.absorb(call.evidence)
  if (taken !== null) undos.push(taken)
  if (!call.decide) return { state, decision: null, undo }
  const proposal = new Set(call.proposal)
  const r = decideVotes({
    ...ctx, votes: state, policy: ctx, ceiling: call.ceiling, facts: call.held.filter(f => proposal.has(f.id)),
    decidedElsewhere: new Set(call.held.filter(f => !proposal.has(f.id)).map(f => f.id)),
  })
  const before = state.cut, finalThroughMs = before !== null && (r.finalThroughMs === null || r.finalThroughMs < before) ? before : r.finalThroughMs
  state.cut = finalThroughMs
  undos.push(() => { state.cut = before })
  const decided = (as: FactDecision) => [...r.decisions].filter(([, d]) => d === as).map(([id]) => id).sort()
  const quietAboveMs = ctx.segments.reduce((ms, seg) => seg.signers.reduce((m, by, i) => voteWeight(seg, i) > 0 ? Math.max(m, state.closedThrough(by)) : m, ms), Number.NEGATIVE_INFINITY)
  return { state, decision: { finalThroughMs, accepted: decided('accepted'), refused: decided('refused'), quietAboveMs, extra: encodeWaitingOn(r.waitingOn) }, undo }
}
