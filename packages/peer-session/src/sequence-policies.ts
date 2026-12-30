import { assertKnownOptions, optionKeys } from '@chronolog/canonical'
import { MAX_SETTLEMENT_WEIGHT, type SettlementKey } from './log-anchors.js'

export type SequenceKind = 'sequencer' | 'bft-qc' | 'crash-quorum'
export const SEQUENCE_KINDS: readonly SequenceKind[] = Object.freeze(['sequencer', 'bft-qc', 'crash-quorum'])

/** Who certifies a `settled-sequence` domain's batches, and its times (`VerifierBinding.policy` on that lane). */
export interface SequencePolicy {
  /** How a batch is certified: its verifier's kind. */
  readonly kind: SequenceKind
  /** One sequencer, or the committee: whole public keys (hex), each weighing 1 or `{ key, weight }`. Not ids: every reader needs them all, and nobody could be asked for the key of who isn't on the log. */
  readonly members: readonly SettlementKey[]
  /** How long before a batch's time a fact it settles may be dated; an older undecided one is refused (`late`). */
  readonly windowMs: number
  /** The least time between two batches of one producer. */
  readonly intervalMs: number
  /** Under a policy with `stateBefore`: how long nothing comes after a batch before one without ids names the state it led to. */
  readonly quietMs: number
  /** Facts and batches dated further ahead of a replica's clock are held until due. */
  readonly maxFutureSkewMs: number
  /**
   * `bft-qc` alone (`DEFAULT_MAX_LEAD_MS` where absent): how far ahead of its own clock a member votes for a batch. Nobody
   * begins the next height before a batch's time, so this is what a lying proposer can hold the chain
   * up by when its batch passes; one dated later waits, and costs it its round. Choose it well above what honest members' clocks differ by; past `maxFutureSkewMs` it says nothing. The other kinds trust
   * their members' clocks as they trust their word.
   */
  readonly maxLeadMs?: number
  /**
   * Every batch must carry a root over the application's state before it (`SequenceBatch.stateBefore`)
   * in this format, and a member certifies only a root equal to its own (`LogSession.attachAppState`).
   * A batch without one, or in another format, is invalid under such a policy, and one with a root
   * under any other. The name is the application's to choose: what its root is, and how it is made.
   */
  readonly stateBefore?: string
}

export type SequencePolicyOptions = Partial<Pick<SequencePolicy, 'windowMs' | 'intervalMs' | 'quietMs' | 'maxFutureSkewMs' | 'maxLeadMs' | 'stateBefore'>>

export const DEFAULT_SEQUENCE_TIMING = Object.freeze({ windowMs: 600_000, intervalMs: 1_000, quietMs: 1_000, maxFutureSkewMs: 60_000 })
export const DEFAULT_MAX_LEAD_MS = 1_000

/** How far ahead of its own clock a member of a committee under `policy` certifies a batch. */
export function maxLeadOf({ kind, maxLeadMs = DEFAULT_MAX_LEAD_MS, maxFutureSkewMs }: SequencePolicy): number {
  return kind === 'bft-qc' ? Math.min(maxLeadMs, maxFutureSkewMs) : maxFutureSkewMs
}

const TIMING_OPTIONS = optionKeys<SequencePolicyOptions>()(['windowMs', 'intervalMs', 'quietMs', 'maxFutureSkewMs', 'maxLeadMs', 'stateBefore'])

const canonicalMember = (m: SettlementKey): SettlementKey => typeof m !== 'string' && m?.weight === 1 ? m.key : m

function policyOf(kind: SequenceKind, members: readonly SettlementKey[], options: SequencePolicyOptions): SequencePolicy {
  assertKnownOptions(options, TIMING_OPTIONS, `${kind} policy`)
  const policy: SequencePolicy = { kind, members: members.map(canonicalMember), ...DEFAULT_SEQUENCE_TIMING, ...options }
  const problem = sequencePolicyProblem(policy)
  if (problem !== null) throw new Error(`SEQUENCE_POLICY_INVALID: ${problem}`)
  return policy
}

/** One key orders the domain: `final` rests on that key alone not signing two batches at one height. */
export function sequencerPolicy(keyHex: string, options: SequencePolicyOptions = {}): SequencePolicy {
  return policyOf('sequencer', [keyHex], options)
}

/** A Byzantine-fault-tolerant committee: more than two thirds of the weight precommits a batch. */
export function bftPolicy(members: readonly SettlementKey[], options: SequencePolicyOptions = {}): SequencePolicy {
  return policyOf('bft-qc', members, options)
}

/** A crash-fault-tolerant committee: a majority of the weight commits a batch, and no member lies. */
export function crashQuorumPolicy(members: readonly SettlementKey[], options: SequencePolicyOptions = {}): SequencePolicy {
  return policyOf('crash-quorum', members, options)
}

const HEX_KEY = /^[0-9a-f]{3904}$/u
export const MAX_SEQUENCE_MEMBERS = 256
/** The most ids one batch orders. */
export const MAX_BATCH_FACTS = 4096
/** The most bytes one certificate may carry: a full batch and a proof of every member. */
export const MAX_CERTIFICATE_BYTES = 1024 * 1024
const YEAR_MS = 365 * 86_400_000

export interface SequenceMember { readonly key: string; readonly weight: number }

/** A policy's members with their weights, in the order the verifier numbers them. */
export function sequenceMembers(policy: SequencePolicy): readonly SequenceMember[] {
  return policy.members.map(m => typeof m === 'string' ? { key: m, weight: 1 } : m)
}

/** The least weight that certifies a batch (`Context::quorum` in the verifier). */
export function sequenceQuorum(policy: SequencePolicy): number {
  const total = sequenceMembers(policy).reduce((w, m) => w + m.weight, 0)
  if (policy.kind === 'sequencer') return total
  // Whole numbers throughout: 2 * total stays below 2^53
  return policy.kind === 'bft-qc' ? Number(BigInt(total) * 2n / 3n) + 1 : Math.floor(total / 2) + 1
}

export function isSequencePolicy(policy: unknown): policy is SequencePolicy {
  return policy !== null && typeof policy === 'object' && 'kind' in policy
}

/** A format of state roots: 1 to 32 characters, so a header holds it as it is. */
const STATE_FORMAT = /^[a-z0-9][a-z0-9._/-]{0,31}$/u
export const isStateFormat = (v: unknown): v is string => typeof v === 'string' && STATE_FORMAT.test(v)

/** Why `policy` is not a canonical sequence policy, or null. */
export function sequencePolicyProblem(policy: unknown): string | null {
  if (policy === null || typeof policy !== 'object' || Array.isArray(policy)) return 'malformed policy'
  const p = policy as Record<string, unknown>
  if (Object.keys(p).some(k => !['kind', 'members', 'windowMs', 'intervalMs', 'quietMs', 'maxFutureSkewMs', 'maxLeadMs', 'stateBefore'].includes(k))) return 'malformed policy'
  if (!SEQUENCE_KINDS.includes(p['kind'] as SequenceKind)) return `kind is one of ${SEQUENCE_KINDS.join(', ')}`
  const members = p['members']
  if (!Array.isArray(members) || members.length === 0 || members.length > MAX_SEQUENCE_MEMBERS) return `1 to ${MAX_SEQUENCE_MEMBERS} members`
  if (p['kind'] === 'sequencer' && (members.length !== 1 || typeof members[0] !== 'string')) return 'a sequencer is one key'
  const keys = new Set<string>()
  let weight = 0
  for (const m of members as unknown[]) {
    const key = typeof m === 'string' ? m : (m as SequenceMember | null)?.key
    const w = typeof m === 'string' ? 1 : (m as SequenceMember | null)?.weight
    if (typeof key !== 'string' || !HEX_KEY.test(key)) return 'members are ML-DSA-65 public keys (hex), or { key, weight }'
    if (typeof m !== 'string' && (Object.keys(m as object).length !== 2 || !Number.isSafeInteger(w) || w! < 2)) return 'a member weighs an integer of at least 2 ({ key, weight }), or 1 (its bare key)'
    if (keys.has(key)) return 'members must be distinct'
    keys.add(key)
    weight += w!
  }
  if (weight > MAX_SETTLEMENT_WEIGHT) return `members may weigh at most ${MAX_SETTLEMENT_WEIGHT} together`
  for (const name of ['windowMs', 'intervalMs', 'quietMs', 'maxFutureSkewMs']) {
    const v = p[name]
    if (!Number.isSafeInteger(v) || (v as number) < 0 || (v as number) > YEAR_MS) return `${name} must be a non-negative integer of at most a year`
  }
  if ('maxLeadMs' in p) {
    if (p['kind'] !== 'bft-qc') return 'maxLeadMs belongs to bft-qc alone'
    if (!Number.isSafeInteger(p['maxLeadMs']) || (p['maxLeadMs'] as number) < 0 || (p['maxLeadMs'] as number) > (p['maxFutureSkewMs'] as number)) return 'maxLeadMs must be a non-negative integer of at most maxFutureSkewMs'
  }
  if ('stateBefore' in p && !isStateFormat(p['stateBefore'])) return `stateBefore names a format: ${STATE_FORMAT}`
  return null
}
