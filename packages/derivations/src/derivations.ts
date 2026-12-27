import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { computeDerivationHash, type DerivationRecord, type EntryStatement, type LogEntry, type UnifiedDerivationInputSalted } from '@chronolog/kernel'

export interface SanctionVerdict {
  readonly revokedSignerHex: string
  readonly derivationHash: string
  readonly reason: 'invalid_claim_output'
}

export type ClaimVerificationPolicy =
  | { readonly mode: 'replay' }
  | { readonly mode: 'm-of-n'; readonly threshold: number; readonly trustedSigners: ReadonlySet<string> }
  | { readonly mode: 'spot-check'; readonly trustedSigners: ReadonlySet<string>; readonly threshold: number }

// ---------------------------------------------------------------------------
// Claims and challenges, each a note in an entry (`note/n`)
// ---------------------------------------------------------------------------

export type ClaimKind = 'build' | 'publication' | 'execution'

/** What ran (or was built) and what came out. */
export interface Claim {
  readonly kind: ClaimKind
  readonly derivationHash: string
  readonly outputRoot: string
  readonly runtime?: string | null
  readonly context?: unknown
}
export interface Challenge {
  readonly derivationHash: string
  /** The entry with the claim it disputes. */
  readonly entry: string
  readonly claimedOutputRoot: string
  readonly expectedOutputRoot: string
}
/** Which entry says it, and whose: the author's id. */
export interface Said { readonly entryId: string; readonly signerHex: string }
export type SaidClaim = Required<Claim> & Said

export const claimNote = ({ kind, derivationHash, outputRoot, runtime = null, context = null }: Claim): EntryStatement =>
  ({ relation: 'claim', value: { kind, derivationHash, outputRoot, runtime, context } })
export const challengeNote = ({ derivationHash, entry, claimedOutputRoot, expectedOutputRoot }: Challenge): EntryStatement =>
  ({ relation: 'challenge', value: { derivationHash, entry: hexToBytes(entry), claimedOutputRoot, expectedOutputRoot } })

const CLAIM_KINDS: ReadonlySet<unknown> = new Set<ClaimKind>(['build', 'publication', 'execution'])

/**
 * Canonical claim reference: a lowercase SHA-256 digest, bare (derivation hashes) or as a `cas:sha256-<digest>` CAS ref (package builds). Anything else
 * (wrong length, uppercase, other algorithms, free text) is not a root a verifier can compare.
 */
const CLAIM_REF_RE = /^(?:cas:sha256-)?[0-9a-f]{64}$/u
const isClaimRef = (value: unknown): value is string => typeof value === 'string' && CLAIM_REF_RE.test(value)
const textOr = (value: unknown): string | null => typeof value === 'string' ? value : null

function notesOf<T>(entry: LogEntry, relation: string, read: (value: Record<string, unknown>) => T | null): readonly (T & Said)[] {
  return entry.notes.flatMap(note => {
    if (note.relation !== relation || note.value === null || typeof note.value !== 'object') return []
    const said = read(note.value as Record<string, unknown>)
    return said === null ? [] : [{ ...said, entryId: entry.id, signerHex: entry.by }]
  })
}

/** The well-formed claims in an entry. One whose references are not canonical (`isClaimRef`) is left out. The entry's signature was checked before a log took it. */
export const claimsIn = (entry: LogEntry): readonly SaidClaim[] => notesOf(entry, 'claim', ({ kind, derivationHash, outputRoot, runtime, context }) =>
  CLAIM_KINDS.has(kind) && isClaimRef(derivationHash) && isClaimRef(outputRoot) ? { kind: kind as ClaimKind, derivationHash, outputRoot, runtime: textOr(runtime), context: context ?? null } : null)

export const challengesIn = (entry: LogEntry): readonly (Challenge & Said)[] => notesOf(entry, 'challenge', ({ derivationHash, entry: of, claimedOutputRoot, expectedOutputRoot }) =>
  isClaimRef(derivationHash) && of instanceof Uint8Array && of.length === 32 && isClaimRef(claimedOutputRoot) && isClaimRef(expectedOutputRoot)
    ? { derivationHash, entry: bytesToHex(of), claimedOutputRoot, expectedOutputRoot } : null)

export interface EvaluateClaimsResult {
  readonly accepted: boolean
  /** Explicitly separates independent replay verification from configured quorum trust. */
  readonly basis: 'executed' | 'claimed' | 'none'
  readonly ambiguous: boolean
  readonly outputRoot: string | null
  readonly trustedClaimers: readonly string[]
  /**
   * Signers who signed two different `outputRoot`s for this same derivation. Their claims count
   * for nothing (no quorum vote, no trusted claimer, no stale-tie advantage): a signer that
   * contradicts itself vouches for neither output. Reported so callers can act on the evidence.
   */
  readonly equivocators: readonly string[]
  /** Claims validly signed against a different derivationHash (e.g. pre-reordering revision); NEVER sanctioned as fraud. */
  readonly staleClaims: readonly SaidClaim[]
  readonly sanctions: readonly SanctionVerdict[]
}

/**
 * What the claims in a log's entries say about a derivation.
 * - Separates stale claims (different `derivationHash` after history reordering) from actual fraud.
 * - Rejects ambiguous quorum ties (`ambiguous: true`) instead of choosing by encounter order.
 * - Reports explicit verification `basis` (`'executed'` vs `'claimed'` vs `'none'`).
 * - Drops every claim of a signer that equivocates (two outputs for one derivation) and reports it.
 * - Throws `CLAIM_POLICY_THRESHOLD_INVALID` for a quorum threshold that is not an integer >= 1.
 */
export function evaluateClaims(
  derivation: DerivationRecord,
  entries: readonly LogEntry[],
  policy: ClaimVerificationPolicy,
  replayFn?: (derivation: DerivationRecord) => string,
  sanctionedSigners: ReadonlySet<string> = new Set(),
): EvaluateClaimsResult {
  if (policy.mode !== 'replay' && !(Number.isSafeInteger(policy.threshold) && policy.threshold >= 1)) {
    throw new Error('CLAIM_POLICY_THRESHOLD_INVALID')
  }
  const drvHash = computeDerivationHash(derivation)
  const allMatching: SaidClaim[] = []
  const staleClaims: SaidClaim[] = []

  for (const entry of entries) {
    for (const c of claimsIn(entry)) {
      if (sanctionedSigners.has(c.signerHex)) continue
      if (c.derivationHash === drvHash) allMatching.push(c)
      else staleClaims.push(c)
    }
  }

  // A signer that claims two different outputs for one derivation contradicts itself.
  const outputsBySigner = new Map<string, Set<string>>()
  for (const c of allMatching) {
    let outputs = outputsBySigner.get(c.signerHex)
    if (!outputs) {
      outputs = new Set<string>()
      outputsBySigner.set(c.signerHex, outputs)
    }
    outputs.add(c.outputRoot)
  }
  const equivocatorSet = new Set<string>()
  for (const [signer, outputs] of outputsBySigner) if (outputs.size > 1) equivocatorSet.add(signer)
  const equivocators = [...equivocatorSet].sort()
  const matchingClaims = allMatching.filter(c => !equivocatorSet.has(c.signerHex))

  if (policy.mode === 'replay') {
    if (!replayFn) throw new Error('REPLAY_POLICY_REQUIRES_REPLAY_FN')
    const expected = replayFn(derivation)
    const sanctions: SanctionVerdict[] = []
    const matchedSigners = new Set<string>()
    // Replay proves fraud even for an equivocating signer, but its correct claim never counts.
    for (const c of allMatching) {
      if (c.outputRoot === expected) {
        if (!equivocatorSet.has(c.signerHex)) matchedSigners.add(c.signerHex)
      } else {
        sanctions.push({ revokedSignerHex: c.signerHex, derivationHash: drvHash, reason: 'invalid_claim_output' })
      }
    }
    return {
      accepted: true,
      basis: 'executed',
      ambiguous: false,
      outputRoot: expected,
      trustedClaimers: [...matchedSigners].sort(),
      equivocators,
      staleClaims,
      sanctions,
    }
  }

  // M-of-N or spot-check quorum trust
  const byOutput = new Map<string, Set<string>>()
  for (const c of matchingClaims) {
    if (!policy.trustedSigners.has(c.signerHex)) continue
    let set = byOutput.get(c.outputRoot)
    if (!set) {
      set = new Set<string>()
      byOutput.set(c.outputRoot, set)
    }
    set.add(c.signerHex)
  }

  const qualifying = [...byOutput.entries()]
    .filter(([, signers]) => signers.size >= policy.threshold)
    .sort((a, b) => b[1].size - a[1].size || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))

  const hasAmbiguousTie =
    qualifying.length >= 2 && qualifying[0]![1].size === qualifying[1]![1].size

  const sanctions: SanctionVerdict[] = []
  if (policy.mode === 'spot-check' && replayFn && qualifying.length > 0) {
    const expected = replayFn(derivation)
    const matched = new Set<string>()
    for (const c of allMatching) {
      if (c.outputRoot === expected) {
        if (policy.trustedSigners.has(c.signerHex) && !equivocatorSet.has(c.signerHex)) matched.add(c.signerHex)
      } else {
        sanctions.push({ revokedSignerHex: c.signerHex, derivationHash: drvHash, reason: 'invalid_claim_output' })
      }
    }
    return {
      accepted: true,
      basis: 'executed',
      ambiguous: false,
      outputRoot: expected,
      trustedClaimers: [...matched].sort(),
      equivocators,
      staleClaims,
      sanctions,
    }
  }

  if (qualifying.length === 0 || hasAmbiguousTie) {
    return {
      accepted: false,
      basis: 'none',
      ambiguous: hasAmbiguousTie,
      outputRoot: null,
      trustedClaimers: [],
      equivocators,
      staleClaims,
      sanctions,
    }
  }

  const [bestOutput, bestSigners] = qualifying[0]!
  return {
    accepted: true,
    basis: 'claimed',
    ambiguous: false,
    outputRoot: bestOutput,
    trustedClaimers: [...bestSigners].sort(),
    equivocators,
    staleClaims,
    sanctions,
  }
}

/**
 * Enumerate every CAS hash that must be retained for permanent challengeability of a
 * `chronolog-drv/v2` derivation — including both public links (`fn`, public `inputs`) and
 * opened private `DerivationSaltedInput` hashes (which are NOT ordinary public CAS links).
 */
export function collectDerivationRetentionPins(
  derivation: DerivationRecord,
  openSaltedInput?: (input: UnifiedDerivationInputSalted) => string | null,
): {
  readonly publicRefs: readonly string[]
  readonly privateRefs: readonly string[]
  readonly unresolvedSalted: readonly string[]
} {
  const publicRefs = new Set<string>([derivation.fn])
  const privateRefs = new Set<string>()
  const unresolvedSalted: string[] = []
  for (const input of derivation.inputs) {
    if ('ref' in input) {
      publicRefs.add(input.ref)
    } else {
      const opened = openSaltedInput?.(input) ?? null
      if (opened !== null) privateRefs.add(opened)
      else unresolvedSalted.push(input.name)
    }
  }
  return {
    publicRefs: [...publicRefs].sort(),
    privateRefs: [...privateRefs].sort(),
    unresolvedSalted: unresolvedSalted.sort(),
  }
}

/** What a claim of a private domain names beside its run (`context.sealed`): the hashes of the copies that its readers can open. */
export type SealedClaim = readonly [output: string, reads: string]
/** The two hashes a claim of a private domain names beside its run, or none if it says something else. */
export function sealedClaim(value: unknown): SealedClaim | undefined {
  return Array.isArray(value) && value.length === 2 && value.every(at => typeof at === 'string' && /^[0-9a-f]{64}$/u.test(at)) ? value as unknown as SealedClaim : undefined
}
