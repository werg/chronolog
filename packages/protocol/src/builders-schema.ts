import type { JsonValue } from './v2.js'

const HEX32_RE = /^[0-9a-f]{64}$/u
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

export interface NormalizedBuildersState {
  readonly builders: readonly string[]
  readonly auditors: readonly string[]
  readonly verifiers: readonly string[]
  readonly quorum: number
  readonly threshold: number
  readonly distrusted: Readonly<Record<string, true>>
  readonly faults: Readonly<Record<string, readonly string[]>>
  readonly challenges: Readonly<Record<string, NormalizedChallenge>>
}

function cleanHexList(raw: JsonValue | undefined): readonly string[] {
  if (!Array.isArray(raw)) return []
  return [...new Set((raw as readonly JsonValue[]).filter((x): x is string => typeof x === 'string' && HEX32_RE.test(x)))].sort()
}

function cleanVotes(raw: JsonValue | undefined): Readonly<Record<string, string>> {
  if (raw === null || raw === undefined || typeof raw !== 'object' || Array.isArray(raw)) return {}
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(raw as Readonly<Record<string, JsonValue>>)) {
    if (HEX32_RE.test(k) && typeof v === 'string' && CAS_REF_RE.test(v)) out[k] = v
  }
  return out
}

const CHALLENGE_STATUSES = new Set<string>(['open', 'claim-upheld', 'claim-refuted', 'both-refuted', 'faulted'])

//@ requires true
//@ ensures res.quorum >= 1 && res.threshold >= 1
export function normalizeBuildersState(raw: JsonValue | undefined): NormalizedBuildersState {
  if (raw === null || raw === undefined || typeof raw !== 'object' || Array.isArray(raw)) {
    return { builders: [], auditors: [], verifiers: [], quorum: 2, threshold: 1, distrusted: {}, faults: {}, challenges: {} }
  }
  const obj = raw as Readonly<Record<string, JsonValue>>
  const quorum = typeof obj.quorum === 'number' && Number.isSafeInteger(obj.quorum) && obj.quorum >= 1 ? obj.quorum : 2
  const threshold = typeof obj.threshold === 'number' && Number.isSafeInteger(obj.threshold) && obj.threshold >= 1 ? obj.threshold : 1
  const distrusted: Record<string, true> = {}
  if (obj.distrusted && typeof obj.distrusted === 'object' && !Array.isArray(obj.distrusted)) {
    for (const k of Object.keys(obj.distrusted)) {
      if (HEX32_RE.test(k)) distrusted[k] = true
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
  return {
    builders: cleanHexList(obj.builders),
    auditors: cleanHexList(obj.auditors),
    verifiers: cleanHexList(obj.verifiers),
    quorum,
    threshold,
    distrusted,
    faults,
    challenges,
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
