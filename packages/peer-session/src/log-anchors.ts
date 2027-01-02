/**
 * A log's settlement policy (docs/FINALITY.md): who votes on a domain, what each voter weighs, how
 * much of that weight accepts or refuses, and how long a fact may take to reach them. What the votes
 * come to is worked out in `vote-decision.ts` and `vote-closing.ts`.
 *
 * What accepts a fact and what refuses it weigh more than `W + 3e` together (`voteWeights`), with `W` the
 * weight of all and `e` what may lie. So no fact is both on two devices.
 */
import { isWord } from '@chronolog/protocol'
import { assertKnownOptions, isPrincipalId, optionKeys, perfCount, principalOf, type PrincipalId } from '@chronolog/canonical'

export type SettlementQuorum = number | 'majority' | 'all' | 'any'

/**
 * A signer a policy names: the id of its key, weighing 1, or `{ key, weight }` for any other
 * positive integer weight (a weight of 1 is written as the bare id: one encoding per policy). The whole key comes with
 * the signer's first vote.
 */
export type SettlementKey = string | WeightedSigner

/** A key that weighs `weight` (a positive integer) in a policy's quorums (`committeePolicy`). */
export interface WeightedSigner {
  readonly key: string
  readonly weight: number
}

/**
 * The most the keys of one policy may weigh together. Weights are JSON numbers in the genesis and
 * the authority registers, so sums stay exact integers below 2^53 with room for the holders
 * (at most `MAX_HOLDER_WEIGHT` each); the verifier's byte ABI carries them as u64.
 */
export const MAX_SETTLEMENT_WEIGHT = 2 ** 52
export const MAX_HOLDER_WEIGHT = 2 ** 16
/** Words that one policy asks of its holders. */
const MAX_HOLDER_WORDS = 8

/** Who votes on a log or domain, and when they vote (genesis `settlement`, `DomainRecord.settlement`). */
export type SettlementPolicy =
  | 'none'
  | {
      readonly signers: {
        /**
         * Everybody who has `anchor` and each of these words at the topic that began the domain (`/` for the authority): 1 to 8, in ascending order. `['anchor']` is whoever
         * may sign at all, `['govern']` whoever may and governs there. Without it nobody signs for what they may do, only `keys`.
         */
        readonly holders?: readonly string[]
        /** What each of the holders weighs whom `keys` doesn't name (an integer of at least 2; absent: 1). */
        readonly weight?: number
        readonly keys?: readonly SettlementKey[]
        /**
         * Whoever has `anchor` at the topic that began the domain and says that they would validate votes while they are there, one key a person, if they are drawn. `keys` are those who vote until that is settled for
         * the first time (docs/FINALITY.md#members-who-validate-while-present). One in `oneLiarIn` of those who would may lie. `groups` of those drawn share the topics out among
         * themselves (absent: one decides all). The authority's policy has the same.
         */
        readonly present?: { readonly oneLiarIn: number; readonly groups?: number }
      }
      readonly quorum?: SettlementQuorum
      /** Once a signer has heard of nothing new for this long, it closes the time up to the last entry it heard of: what is dated earlier and comes later is late. */
      readonly quietMs?: number
      /** While entries keep coming, a signer votes this often, and no two votes for one domain are closer unless somebody waits for one. */
      readonly intervalMs?: number
      /** Facts and votes dated further ahead of a replica's clock are held until due. */
      readonly maxFutureSkewMs?: number
      /**
       * The weight of signers that may lie (show two devices different votes) without the devices
       * deciding a fact differently: default 0, `committeePolicy` declares `floor((W - 1) / 3)`, which is
       * also the most that counts (`mayLie`). With more, votes alone need more weight on either side, and what
       * they leave open is settled by closings (docs/FINALITY.md#the-edge-of-a-closing).
       */
      readonly equivocators?: number
      /**
       * `topics`: voters say what comes next in each topic an entry writes, so an entry counts after one exchange, and what they
       * leave open they settle for all topics at once (docs/FINALITY.md#histories-by-topic). Topics close every `closingEveryMs`,
       * and `quietMs` (default 2 s) is how much later voters still name what is dated before that. Chosen at the domain's start, and not for the authority.
       */
      readonly settles?: 'topics'
      /** With `settles: 'topics'` alone: all topics close at the multiples of this (default 60 s). No entry waits for it: it is where a new device can start, and what a root covers. */
      readonly closingEveryMs?: number
    }

type SettlementPolicyBag = Exclude<SettlementPolicy, 'none'>
const SETTLEMENT_POLICY_OPTIONS = optionKeys<SettlementPolicyBag>()(['signers', 'quorum', 'quietMs', 'intervalMs', 'maxFutureSkewMs', 'equivocators', 'settles', 'closingEveryMs'])
const SETTLEMENT_SIGNER_OPTIONS = optionKeys<SettlementPolicyBag['signers']>()(['holders', 'weight', 'keys', 'present'])

/** Refuse a finality policy given as an option with a key it does not know (`OPTION_UNKNOWN:<key>`), its signers included. */
export function assertSettlementOptions(policy: SettlementPolicy | undefined, where: string): void {
  if (policy === undefined || policy === 'none') return
  assertKnownOptions(policy, SETTLEMENT_POLICY_OPTIONS, where)
  assertKnownOptions(policy.signers, SETTLEMENT_SIGNER_OPTIONS, `${where} signers`)
}

export interface ResolvedSettlement {
  /** The words that whoever signs without being named has; none: only who is named signs. */
  readonly holders: readonly string[]
  /** The ids of the keys the policy names. */
  readonly keys: readonly PrincipalId[]
  /** Each named key's weight, by its id. */
  readonly weights: ReadonlyMap<string, number>
  /** The weight of a holder whom no key names. */
  readonly weight: number
  /** Members vote while they are there, and one in so many may lie; null: whoever is named votes. */
  readonly oneLiarIn: number | null
  /** How many groups of those share the topics out, at most. */
  readonly groups: number
  readonly quorum: SettlementQuorum
  readonly quietMs: number
  readonly intervalMs: number
  readonly maxFutureSkewMs: number
  /** What the policy says may lie, or null: nobody. */
  readonly equivocators: number | null
  /** Where voters settle each topic by itself: how often all topics close. Null: a voter closes the whole domain, `quietMs` after the last entry it heard of. */
  readonly closingEveryMs: number | null
}

export const DEFAULT_SETTLEMENT = Object.freeze({
  signers: Object.freeze({ holders: Object.freeze(['anchor'] as const) }),
  quorum: 'majority',
  quietMs: 500,
  intervalMs: 10_000,
  maxFutureSkewMs: 60_000,
}) satisfies SettlementPolicy
/** Those who are there have to say so and agree on it within minutes. */
const BY_PRESENCE = { maxFutureSkewMs: 5_000 }
const MAX_PRESENCE_QUIET_MS = 5_000
/** Groups that decide side by side. */
const MAX_GROUPS = 64
/** Here `quietMs` is how long after a closing voters still name what is dated before it. */
const BY_TOPIC = { quietMs: 2_000, closingEveryMs: 60_000, maxFutureSkewMs: 5_000 }

/** The timing options of `notaryPolicy` and `committeePolicy`: the policy less its signers and quorum. */
export type SettlementTimingOptions = Omit<SettlementPolicyBag, 'signers' | 'quorum'>
const SETTLEMENT_TIMING_OPTIONS = optionKeys<SettlementTimingOptions>()(['quietMs', 'intervalMs', 'maxFutureSkewMs', 'equivocators', 'settles', 'closingEveryMs'])

/** A policy where one key (typically a service's `voterId`) anchors alone. */
export function notaryPolicy(keyOrId: string, options: SettlementTimingOptions = {}): SettlementPolicy {
  assertKnownOptions(options, SETTLEMENT_TIMING_OPTIONS, 'notaryPolicy')
  return { ...options, signers: { keys: [principalOf(keyOrId)] }, quorum: 1 }
}

/**
 * Whoever has `anchor` signs (the log's owners and administrators), and `service` (a service's `voterId`) breaks
 * their ties: each of them weighs 2, the service 1, and more than half of the total decides. The
 * service never decides against most of them, nor alone, and is needed only where they are split
 * evenly: with two administrators the log goes on when one of them is gone. In exchange, a service
 * that signs two histories can have replicas decide a fact differently (docs/FINALITY.md#policies).
 */
export function sharedPolicy(service: string, options: SettlementTimingOptions = {}): SettlementPolicy {
  assertKnownOptions(options, SETTLEMENT_TIMING_OPTIONS, 'sharedPolicy')
  return { ...options, signers: { holders: [...DEFAULT_SETTLEMENT.signers.holders], weight: 2, keys: [principalOf(service)] }, quorum: 'majority' }
}

/**
 * A fixed committee of keys with a quorum of their weight: each signer a key (weighing 1) or
 * `{ key, weight }`, and `quorum` the weight that accepts (`'majority'`: more than half the total).
 * Weight `floor((W - 1) / 3)` may lie, as with a consensus engine's validators, unless
 * `options.equivocators` says otherwise.
 */
export function committeePolicy(signers: readonly SettlementKey[], quorum: SettlementQuorum, options: SettlementTimingOptions = {}): SettlementPolicy {
  assertKnownOptions(options, SETTLEMENT_TIMING_OPTIONS, 'committeePolicy')
  const keys = signers.map(s => typeof s === 'string' ? principalOf(s) : s.weight === 1 ? principalOf(s.key) : { ...s, key: principalOf(s.key) })
  const total = keys.reduce((w, s) => w + (typeof s === 'string' ? 1 : s.weight), 0)
  return { equivocators: Math.floor((total - 1) / 3), ...options, signers: { keys }, quorum }
}

/** A policy key's id and weight, or null when it is neither a key nor a canonical `{ key, weight }`. */
function settlementKeyOf(k: unknown): { readonly key: PrincipalId; readonly weight: number } | null {
  if (typeof k === 'string') return isPrincipalId(k) ? { key: k, weight: 1 } : null
  if (k === null || typeof k !== 'object' || Array.isArray(k)) return null
  const { key, weight } = k as Record<string, unknown>
  if (Object.keys(k).some(f => f !== 'key' && f !== 'weight') || typeof key !== 'string' || !isPrincipalId(key)) return null
  if (typeof weight !== 'number' || !Number.isSafeInteger(weight) || weight < 2) return null
  return { key, weight }
}

/** Why `policy` cannot be used, or null. */
export function settlementPolicyProblem(policy: SettlementPolicy): string | null {
  perfCount('anchor.policy.checked')
  if (policy === 'none') return null
  if (typeof policy !== 'object' || policy === null || typeof policy.signers !== 'object' || policy.signers === null) return 'signers required'
  const { holders, weight, keys = [] } = policy.signers
  if (holders !== undefined && !(Array.isArray(holders) && holders.length > 0 && holders.length <= MAX_HOLDER_WORDS && (holders as readonly unknown[]).every((w, i, all) => typeof w === 'string' && isWord(w) && (i === 0 || (all[i - 1] as string) < w)))) {
    return `holders must be 1 to ${MAX_HOLDER_WORDS} words, in ascending order`
  }
  if (weight !== undefined && (holders === undefined || !Number.isSafeInteger(weight) || weight < 2 || weight > MAX_HOLDER_WEIGHT)) {
    return `weight must be an integer from 2 to ${MAX_HOLDER_WEIGHT}, with holders`
  }
  if (!Array.isArray(keys)) return 'keys must be a list'
  const named = keys.map(settlementKeyOf)
  if (!named.every(k => k !== null)) return 'keys must be the ids of keys, or { key, weight } with an integer weight of at least 2'
  if (new Set(named.map(k => k.key)).size !== keys.length) return 'keys must be distinct'
  if (named.reduce((w, k) => w + k.weight, 0) > MAX_SETTLEMENT_WEIGHT) return `keys may weigh at most ${MAX_SETTLEMENT_WEIGHT} together`
  if (holders === undefined && keys.length === 0) return 'signers are holders of words, or keys'
  const { present } = policy.signers
  if (present !== undefined) {
    if (typeof present !== 'object' || present === null || Object.keys(present).some(k => k !== 'oneLiarIn' && k !== 'groups') || !Number.isSafeInteger(present.oneLiarIn) || present.oneLiarIn < 4) return 'present is { oneLiarIn, groups }, with oneLiarIn an integer of at least 4: fewer than a third may lie'
    if (present.groups !== undefined && (!Number.isSafeInteger(present.groups) || present.groups < 1 || present.groups > MAX_GROUPS)) return `groups must be an integer from 1 to ${MAX_GROUPS}`
    if (holders !== undefined || named.some(k => k.weight !== 1)) return 'with present, every person has one vote, and keys are the first of them'
    if (policy.equivocators !== undefined) return 'with present, oneLiarIn says how many may lie'
    if (policy.quietMs !== undefined && policy.quietMs > MAX_PRESENCE_QUIET_MS) return `with present, quietMs is at most ${MAX_PRESENCE_QUIET_MS}`
  }
  const q = policy.quorum ?? 'majority'
  if (typeof q === 'number' ? !Number.isSafeInteger(q) || q < 1 : !['majority', 'all', 'any'].includes(q)) return 'quorum must be a positive integer, majority, all or any'
  for (const [name, value] of [['quietMs', policy.quietMs], ['intervalMs', policy.intervalMs], ['maxFutureSkewMs', policy.maxFutureSkewMs], ['closingEveryMs', policy.closingEveryMs]] as const) {
    if (value !== undefined && (!Number.isSafeInteger(value) || value < 0 || value > 365 * 86_400_000)) return `${name} must be a non-negative integer of at most a year`
  }
  if (policy.equivocators !== undefined && (!Number.isSafeInteger(policy.equivocators) || policy.equivocators < 0)) return 'equivocators must be a non-negative integer'
  if (policy.settles !== undefined && policy.settles !== 'topics') return 'settles must be topics, or left out'
  if (policy.settles === undefined && policy.closingEveryMs !== undefined) return 'closingEveryMs goes with settles: topics'
  if (policy.settles === 'topics' && policy.intervalMs !== undefined) return 'intervalMs is not for topics: they close every closingEveryMs'
  if (policy.closingEveryMs === 0) return 'closingEveryMs must be at least 1'
  return null
}

/** A policy with its defaults; null for one that no votes decide (`'none'`, or a `SequencePolicy`, which certifies batches). */
export function resolveSettlement(policy: SettlementPolicy | { readonly kind: string } | undefined): ResolvedSettlement | null {
  const p: SettlementPolicy | { readonly kind: string } = policy ?? DEFAULT_SETTLEMENT
  if (p === 'none' || 'kind' in p) return null
  const problem = settlementPolicyProblem(p)
  if (problem !== null) throw new Error(`SETTLEMENT_POLICY_INVALID: ${problem}`)
  const named = (p.signers.keys ?? []).map(k => settlementKeyOf(k)!), byTopic = p.settles === 'topics', { present } = p.signers, usual = { ...DEFAULT_SETTLEMENT, ...present === undefined ? {} : BY_PRESENCE, ...byTopic ? BY_TOPIC : {} }
  return {
    holders: [...(p.signers.holders ?? [])],
    keys: named.map(k => k.key),
    weights: new Map(named.map(k => [k.key, k.weight])),
    weight: p.signers.weight ?? 1,
    oneLiarIn: present?.oneLiarIn ?? null,
    groups: present?.groups ?? 1,
    quorum: p.quorum ?? 'majority',
    quietMs: p.quietMs ?? usual.quietMs,
    intervalMs: p.intervalMs ?? usual.intervalMs,
    maxFutureSkewMs: p.maxFutureSkewMs ?? usual.maxFutureSkewMs,
    equivocators: p.equivocators ?? null,
    closingEveryMs: byTopic ? p.closingEveryMs ?? BY_TOPIC.closingEveryMs : null,
  }
}

/** Whether some of the voters may lie under this policy: then they agree on what they close (vote-closing.ts). */
export const reckonsWithLiars = (p: Pick<ResolvedSettlement, 'equivocators' | 'oneLiarIn'> | null): boolean => p !== null && ((p.equivocators ?? 0) > 0 || p.oneLiarIn !== null)

const SETTLEMENTS = new WeakMap<object, ResolvedSettlement>()

/**
 * The settlement of a finality binding a log has (`resolveSettlement`), worked out once for each
 * policy object. Whether a fact is final rests on it, so the policy is frozen first: other signers are
 * another object. What is remembered goes with the policy.
 */
export function settlementOf(binding: { readonly policy: SettlementPolicy | { readonly kind: string } }): ResolvedSettlement | null {
  const { policy } = binding
  if (policy === 'none' || 'kind' in policy) return null
  let settlement = SETTLEMENTS.get(policy)
  if (settlement === undefined) {
    for (const part of [policy, policy.signers, policy.signers?.holders, policy.signers?.keys, policy.signers?.present, ...policy.signers?.keys ?? []]) Object.freeze(part)
    settlement = resolveSettlement(policy)!
    SETTLEMENTS.set(policy, Object.freeze(settlement))
  }
  return settlement
}

/** What the policy asks for among signers weighing `w` in all, to accept a fact (`voteWeights`). */
export function quorumOf(quorum: SettlementQuorum, w: number): number {
  if (w <= 0) return 1
  if (quorum === 'all') return w
  if (quorum === 'any') return 1
  if (quorum === 'majority') return Math.floor(w / 2) + 1
  return Math.min(quorum, w)
}

// --- Who votes, and what is decided ---

/** A fact a replica holds: its id, the copies votes name it by (the envelopes it came in, or in a public domain the fact itself) and its author time. */
export interface HeldFact {
  readonly id: string
  readonly copies: readonly string[]
  readonly t: number
  /** There are no other copies: this device made them all. */
  readonly whole?: boolean
}

/** The signers for author times from `from` (inclusive) until the next segment. */
export interface SignerSegment<Id extends string = PrincipalId> {
  readonly from: number
  readonly signers: readonly Id[]
  /** Each signer's weight, in `signers` order (positive integers); absent, each weighs 1. */
  readonly weights?: readonly number[]
  /** The weight that may lie among these signers, where it follows from more than the policy (members who vote while they are there: a share of all enrolled, member-presence.ts). */
  readonly liars?: number
  /**
   * Those of `signers` whose votes no longer count (stopped, for a stolen key say). They still weigh
   * in what a fact needs, so nobody comes to decide alone by stopping others.
   */
  readonly stopped?: readonly string[]
}

/** The weight a vote of the `i`-th signer of `seg` has. */
export function voteWeight(seg: SignerSegment<string>, i: number): number {
  return seg.stopped?.includes(seg.signers[i]!) === true ? 0 : signerWeight(seg, i)
}

/** `segments` with each of `stops` in force from its time on, until its end if it has one. */
export function withStops<Id extends string>(segments: readonly SignerSegment<Id>[], stops: readonly { readonly signer: string; readonly fromMs: number; readonly untilMs?: number }[]): SignerSegment<Id>[] {
  const edges = [...new Set(stops.flatMap(s => s.untilMs === undefined ? [s.fromMs] : [s.fromMs, s.untilMs]))].sort((a, b) => a - b)
  return segments.flatMap((seg, i) => {
    const end = segments[i + 1]?.from ?? Number.POSITIVE_INFINITY
    return [seg.from, ...edges.filter(t => t > seg.from && t < end)].map(from => {
      const out = seg.signers.filter(k => stops.some(s => s.signer === k && s.fromMs <= from && from < (s.untilMs ?? Number.POSITIVE_INFINITY)))
      return out.length === 0 ? { ...seg, from } : { ...seg, from, stopped: out }
    })
  })
}

/** A segment of `signers` (sorted), weighed as `policy` says. */
export function withWeights(from: number, signers: readonly PrincipalId[], policy: Pick<ResolvedSettlement, 'weights' | 'weight'>): SignerSegment {
  const w = signers.map(s => policy.weights.get(s) ?? policy.weight)
  return w.every(x => x === 1) ? { from, signers } : { from, signers, weights: w }
}

/** The one segment of a policy that names keys only (its signers never change). */
/** Where a step has a domain go on because too few of its voters were left: they decide up to `throughMs`, and after it those who vote after the step of `atMs`. */
export interface NamedEnd { readonly throughMs: number; readonly atMs: number }

export function staticSignerSegments(policy: Pick<ResolvedSettlement, 'keys' | 'weights' | 'weight'>): SignerSegment[] {
  return [withWeights(Number.NEGATIVE_INFINITY, [...policy.keys].sort(), policy)]
}

/** A stretch of time with the same voters under the same policy. */
export interface Stretch {
  readonly from: number
  readonly untilMs: number
  readonly policy: ResolvedSettlement
  readonly voters: SignerSegment<string>
  /** Which of the groups these are that the voters of a period are drawn into (member-groups.ts); left out where they are all of them. */
  readonly group?: number
}
/** Whether these are the same voters for the same time. */
export const sameStretch = (a: Pick<Stretch, 'from' | 'group'> | undefined, b: Pick<Stretch, 'from' | 'group'> | undefined): boolean => a !== undefined && b !== undefined && a.from === b.from && a.group === b.group

/** The stretches of a domain with these bindings, oldest first; one that others decide has a null policy. */
export function stretchesOf(bindings: readonly { readonly from: number; readonly policy: ResolvedSettlement | null }[], segmentsOf: (policy: ResolvedSettlement, from: number) => readonly SignerSegment<string>[], genesisMs: number): Stretch[] {
  return bindings.flatMap(({ from, policy }, i) => {
    if (policy === null) return []
    const until = (bindings[i + 1]?.from ?? Number.POSITIVE_INFINITY) - 1, segments = segmentsOf(policy, from)
    return segments.map((voters, k) => ({ from: Math.max(from, voters.from, genesisMs), untilMs: Math.min(until, (segments[k + 1]?.from ?? Number.POSITIVE_INFINITY) - 1), policy, voters })).filter(s => s.from <= s.untilMs)
  })
}

/** The weight of the `i`-th signer of `seg`. */
export function signerWeight(seg: SignerSegment<string>, i: number): number {
  return seg.weights?.[i] ?? 1
}

/** What a segment's signers weigh together (`W`). */
export function segmentWeight(seg: SignerSegment<string>): number {
  if (seg.weights === undefined) return seg.signers.length
  let w = 0
  for (let i = 0; i < seg.signers.length; i++) w += signerWeight(seg, i)
  return w
}

export type FactDecision = 'accepted' | 'refused' | 'undecided'

export interface DomainDecisions {
  readonly decisions: ReadonlyMap<string, FactDecision>
  /** The domain is final through this author time; null while nothing is. */
  readonly finalThroughMs: number | null
  /** Voters whose next vote would move the cut now. */
  readonly waitingOn: readonly PrincipalId[]
}
