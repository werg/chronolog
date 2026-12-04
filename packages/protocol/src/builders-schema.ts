import type { JsonValue } from './v2.js'

const SIGNING_KEY_HEX = /^[0-9a-f]{3904}$/u
const CAS_REF_RE = /^cas:sha256-[0-9a-f]{64}$/u

export type ChallengeStatus = 'open' | 'claim-upheld' | 'claim-refuted' | 'both-refuted' | 'faulted'

export interface NormalizedChallengeRound {
  readonly status: ChallengeStatus
  readonly votes: Readonly<Record<string, string>>
  readonly resolvedOutput: string | null
}

export interface NormalizedChallenge {
  readonly id: string
  readonly kind: string
  readonly drvRef: string
  readonly signer: string
  readonly challenger: string
  readonly claimedOutput: string
  readonly status: ChallengeStatus
  readonly votes: Readonly<Record<string, string>>
  readonly resolvedOutput: string | null
  readonly fault: string | null
  readonly proof: JsonValue | null
  readonly rounds: readonly NormalizedChallengeRound[]
}

export interface TopicUpgradePolicy {
  /** Authorized release-authority / builder ML-DSA-65 public keys (3904-hex). Defaults to `$builders.builders`. */
  readonly authorities?: readonly string[]
  /** Authorized auditor ML-DSA-65 public keys (3904-hex). Defaults to `$builders.auditors`. */
  readonly auditors?: readonly string[]
  /** Minimum distinct valid build attestations required. Defaults to `$builders.threshold`. */
  readonly threshold?: number
  /** Require at least one approved auditor claim (and zero revoked). Defaults to `$builders.requireAudit`. */
  readonly requireAudit?: boolean
  /** Require package approval in this mounted registry log. Defaults to `$builders.requireMountApproval`. */
  readonly requireMountApproval?: string | null
  /** Require a verifiable derivation on this topic's binding. Defaults to `$builders.requireVerifiable.reducers`. */
  readonly requireVerifiable?: boolean
  /**
   * When false (the default for any topic listed in `topicPolicies`), log administrators cannot
   * bypass authority attestations or delete the protected topic.
   */
  readonly allowAdminBypass?: boolean
  /**
   * When true, only an administrator may submit an upgrade op for this topic (still requiring
   * authority attestations when `allowAdminBypass` is false). Defaults to `true` for `$*`
   * control topics and `false` for application topics.
   */
  readonly adminSubmitOnly?: boolean
}

export interface NormalizedBuildersState {
  readonly builders: readonly string[]
  readonly auditors: readonly string[]
  readonly verifiers: readonly string[]
  readonly quorum: number
  readonly threshold: number
  readonly distrusted: Readonly<Record<string, true>>
  readonly faults: Readonly<Record<string, readonly string[]>>
  readonly challenges: Readonly<Record<string, NormalizedChallenge>>
  readonly topicPolicies: Readonly<Record<string, TopicUpgradePolicy>>
}

function cleanHexList(raw: JsonValue | undefined): readonly string[] {
  if (!Array.isArray(raw)) return []
  return [...new Set((raw as readonly JsonValue[]).filter((x): x is string => typeof x === 'string' && SIGNING_KEY_HEX.test(x)))].sort()
}

function cleanVotes(raw: JsonValue | undefined): Readonly<Record<string, string>> {
  if (raw === null || raw === undefined || typeof raw !== 'object' || Array.isArray(raw)) return {}
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw as Readonly<Record<string, JsonValue>>)) {
    if (SIGNING_KEY_HEX.test(k) && typeof v === 'string' && CAS_REF_RE.test(v)) out[k] = v
  }
  return out
}

const CHALLENGE_STATUSES = new Set<string>(['open', 'claim-upheld', 'claim-refuted', 'both-refuted', 'faulted'])

//@ requires true
//@ ensures res.quorum >= 1 && res.threshold >= 1
export function normalizeBuildersState(raw: JsonValue | undefined): NormalizedBuildersState {
  if (raw === null || raw === undefined || typeof raw !== 'object' || Array.isArray(raw)) {
    return { builders: [], auditors: [], verifiers: [], quorum: 2, threshold: 1, distrusted: {}, faults: {}, challenges: {}, topicPolicies: {} }
  }
  const obj = raw as Readonly<Record<string, JsonValue>>
  const quorum = typeof obj.quorum === 'number' && Number.isSafeInteger(obj.quorum) && obj.quorum >= 1 ? obj.quorum : 2
  const threshold = typeof obj.threshold === 'number' && Number.isSafeInteger(obj.threshold) && obj.threshold >= 1 ? obj.threshold : 1
  const distrusted: Record<string, true> = {}
  if (obj.distrusted && typeof obj.distrusted === 'object' && !Array.isArray(obj.distrusted)) {
    for (const k of Object.keys(obj.distrusted)) {
      if (SIGNING_KEY_HEX.test(k)) distrusted[k] = true
    }
  }
  const faults: Record<string, readonly string[]> = {}
  if (obj.faults && typeof obj.faults === 'object' && !Array.isArray(obj.faults)) {
    for (const [fnRef, entry] of Object.entries(obj.faults)) {
      if (!CAS_REF_RE.test(fnRef) || entry === null || typeof entry !== 'object' || Array.isArray(entry)) continue
      const chs = (entry as Readonly<Record<string, JsonValue>>).challenges
      faults[fnRef] = Array.isArray(chs)
        ? [...new Set((chs as readonly JsonValue[]).filter((x): x is string => typeof x === 'string' && x.length > 0))].sort()
        : []
    }
  }
  const challenges: Record<string, NormalizedChallenge> = {}
  if (obj.challenges && typeof obj.challenges === 'object' && !Array.isArray(obj.challenges)) {
    for (const [cid, rawCh] of Object.entries(obj.challenges)) {
      if (rawCh === null || typeof rawCh !== 'object' || Array.isArray(rawCh)) continue
      const ch = rawCh as Readonly<Record<string, JsonValue>>
      if (typeof ch.status !== 'string' || !CHALLENGE_STATUSES.has(ch.status)) continue
      if (typeof ch.drvRef !== 'string' || typeof ch.claimedOutput !== 'string') continue
      const rounds: NormalizedChallengeRound[] = []
      if (Array.isArray(ch.rounds)) {
        for (const r of ch.rounds as readonly JsonValue[]) {
          if (r === null || typeof r !== 'object' || Array.isArray(r)) continue
          const ro = r as Readonly<Record<string, JsonValue>>
          if (typeof ro.status !== 'string' || !CHALLENGE_STATUSES.has(ro.status)) continue
          rounds.push({
            status: ro.status as ChallengeStatus,
            votes: cleanVotes(ro.votes),
            resolvedOutput: typeof ro.resolvedOutput === 'string' ? ro.resolvedOutput : null,
          })
        }
      }
      challenges[cid] = {
        id: cid,
        kind: typeof ch.kind === 'string' ? ch.kind : 'verify',
        drvRef: ch.drvRef,
        signer: typeof ch.signer === 'string' ? ch.signer : '',
        challenger: typeof ch.challenger === 'string' ? ch.challenger : '',
        claimedOutput: ch.claimedOutput,
        status: ch.status as ChallengeStatus,
        votes: cleanVotes(ch.votes),
        resolvedOutput: typeof ch.resolvedOutput === 'string' ? ch.resolvedOutput : null,
        fault: typeof ch.fault === 'string' ? ch.fault : null,
        proof: ch.proof ?? null,
        rounds,
      }
    }
  }
  const topicPolicies: Record<string, TopicUpgradePolicy> = {}
  if (obj.topicPolicies && typeof obj.topicPolicies === 'object' && !Array.isArray(obj.topicPolicies)) {
    for (const [topic, rawPolicy] of Object.entries(obj.topicPolicies)) {
      if (topic.length === 0 || topic.length > 128 || rawPolicy === null || typeof rawPolicy !== 'object' || Array.isArray(rawPolicy)) continue
      const p = rawPolicy as Readonly<Record<string, JsonValue>>
      topicPolicies[topic] = {
        ...(Array.isArray(p.authorities) ? { authorities: cleanHexList(p.authorities) } : {}),
        ...(Array.isArray(p.auditors) ? { auditors: cleanHexList(p.auditors) } : {}),
        ...(typeof p.threshold === 'number' && Number.isSafeInteger(p.threshold) && p.threshold >= 1 ? { threshold: p.threshold } : {}),
        ...(typeof p.requireAudit === 'boolean' ? { requireAudit: p.requireAudit } : {}),
        ...(p.requireMountApproval === null || typeof p.requireMountApproval === 'string' ? { requireMountApproval: p.requireMountApproval } : {}),
        ...(typeof p.requireVerifiable === 'boolean' ? { requireVerifiable: p.requireVerifiable } : {}),
        ...(typeof p.allowAdminBypass === 'boolean' ? { allowAdminBypass: p.allowAdminBypass } : {}),
        ...(typeof p.adminSubmitOnly === 'boolean' ? { adminSubmitOnly: p.adminSubmitOnly } : {}),
      }
    }
  }
  return {
    builders: cleanHexList(obj.builders),
    auditors: cleanHexList(obj.auditors),
    verifiers: cleanHexList(obj.verifiers),
    quorum,
    threshold,
    distrusted,
    faults,
    challenges,
    topicPolicies,
  }
}

/**
 * Pure check of whether a normalized challenge currently refutes its claim—including while
 * `'open'` during a `reopen` round whose immediately preceding settled round was refuted.
 */
//@ requires true
export function effectiveNormalizedRefutation(ch: NormalizedChallenge): {
  readonly status: 'claim-refuted' | 'both-refuted'
  readonly votes: Readonly<Record<string, string>>
  readonly resolvedOutput: string | null
  readonly proof: JsonValue | null
} | null {
  if (ch.status === 'claim-refuted' || ch.status === 'both-refuted') {
    return { status: ch.status, votes: ch.votes, resolvedOutput: ch.resolvedOutput, proof: ch.proof }
  }
  if (ch.status === 'open' && ch.rounds.length > 0) {
    const last = ch.rounds[ch.rounds.length - 1]!
    if (last.status === 'claim-refuted' || last.status === 'both-refuted') {
      return { status: last.status, votes: last.votes, resolvedOutput: last.resolvedOutput, proof: ch.proof }
    }
  }
  return null
}
