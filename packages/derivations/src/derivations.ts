import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import {
  computeDerivationHash,
  computeFactId,
  computeIntentId,
  encodeKernelCbor,
  MLDSA65_PUBLIC_KEY_BYTES,
  MLDSA65_SIGNATURE_BYTES,
  signFact,
  verifySignedFact,
  type DerivationRecord,
  type DerivationRecordV2,
  type FactLabel,
  type FactPart,
  type FactTarget,
  type SignedFact,
  type UnifiedDerivationInputSalted,
} from '@chronolog/kernel'
import type { CasPartition, ContentAddressedStore } from '@chronolog/records'

export interface CleanForkSqliteHandle {
  query(sql: string, params?: readonly unknown[]): { readonly columns: readonly string[]; readonly rows: ReadonlyArray<readonly unknown[]> }
  exec(sql: string, params?: readonly unknown[]): unknown
  commit(): string | null
  close(): void
}

export interface CleanForkSqliteDriver {
  openDb(options: {
    readonly dbRoot: string | null
    readonly cas: ContentAddressedStore
    readonly partition: CasPartition
    readonly readOnly: boolean
    readonly actor: string
    readonly opId: string
    readonly opTimeMs: bigint
    readonly onMissingCas: (hash: string) => never
  }): CleanForkSqliteHandle
}

export interface ClaimAssertion {
  readonly v: 1
  readonly kind: 'claim'
  readonly derivationHash: string
  readonly outputRoot: string
  readonly height: number
  readonly signer: Uint8Array
  readonly signature: Uint8Array
}

export interface ChallengeAssertion {
  readonly v: 1
  readonly kind: 'challenge'
  readonly derivationHash: string
  readonly disputedClaimSigner: Uint8Array
  readonly claimedOutputRoot: string
  readonly expectedOutputRoot: string
  readonly stepIndex?: number
  readonly challenger: Uint8Array
  readonly signature: Uint8Array
}

export interface SanctionVerdict {
  readonly revokedSignerHex: string
  readonly derivationHash: string
  readonly reason: 'invalid_claim_output'
}

export type ClaimVerificationPolicy =
  | { readonly mode: 'replay' }
  | { readonly mode: 'm-of-n'; readonly threshold: number; readonly trustedSigners: ReadonlySet<string> }
  | { readonly mode: 'spot-check'; readonly trustedSigners: ReadonlySet<string>; readonly threshold: number }

const CLAIM_DOMAIN = utf8('chronolog/claim/v1')
const CHALLENGE_DOMAIN = utf8('chronolog/challenge/v1')

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length)
  out.set(a, 0)
  out.set(b, a.length)
  return out
}

export function signClaim(params: {
  readonly derivation: DerivationRecord
  readonly outputRoot: string
  readonly height: number
  readonly signerPublicKey: Uint8Array
  readonly signingSeed: Uint8Array
}): ClaimAssertion {
  const derivationHash = computeDerivationHash(params.derivation)
  const payload = encodeKernelCbor({
    v: 1,
    kind: 'claim',
    derivationHash,
    outputRoot: params.outputRoot,
    height: params.height,
    signer: params.signerPublicKey,
  })
  const signature = signMLDSA65Sync(params.signingSeed, concatBytes(CLAIM_DOMAIN, payload))
  return {
    v: 1,
    kind: 'claim',
    derivationHash,
    outputRoot: params.outputRoot,
    height: params.height,
    signer: params.signerPublicKey,
    signature,
  }
}

export function verifyClaimSignature(claim: ClaimAssertion): boolean {
  if (claim.signer.length !== MLDSA65_PUBLIC_KEY_BYTES || claim.signature.length !== MLDSA65_SIGNATURE_BYTES) {
    return false
  }
  const payload = encodeKernelCbor({
    v: 1,
    kind: 'claim',
    derivationHash: claim.derivationHash,
    outputRoot: claim.outputRoot,
    height: claim.height,
    signer: claim.signer,
  })
  return verifyMLDSA65Sync(claim.signer, concatBytes(CLAIM_DOMAIN, payload), claim.signature)
}

export function signChallenge(params: {
  readonly derivationHash: string
  readonly disputedClaimSigner: Uint8Array
  readonly claimedOutputRoot: string
  readonly expectedOutputRoot: string
  readonly stepIndex?: number
  readonly challengerPublicKey: Uint8Array
  readonly signingSeed: Uint8Array
}): ChallengeAssertion {
  const payload = encodeKernelCbor({
    v: 1,
    kind: 'challenge',
    derivationHash: params.derivationHash,
    disputedClaimSigner: params.disputedClaimSigner,
    claimedOutputRoot: params.claimedOutputRoot,
    expectedOutputRoot: params.expectedOutputRoot,
    stepIndex: params.stepIndex ?? null,
    challenger: params.challengerPublicKey,
  })
  const signature = signMLDSA65Sync(params.signingSeed, concatBytes(CHALLENGE_DOMAIN, payload))
  return {
    v: 1,
    kind: 'challenge',
    derivationHash: params.derivationHash,
    disputedClaimSigner: params.disputedClaimSigner,
    claimedOutputRoot: params.claimedOutputRoot,
    expectedOutputRoot: params.expectedOutputRoot,
    ...(params.stepIndex !== undefined ? { stepIndex: params.stepIndex } : {}),
    challenger: params.challengerPublicKey,
    signature,
  }
}

export function evaluateClaims(
  derivation: DerivationRecord,
  claims: readonly ClaimAssertion[],
  policy: ClaimVerificationPolicy,
  replayFn?: (derivation: DerivationRecord) => string,
  sanctionedSigners: ReadonlySet<string> = new Set(),
): {
  readonly accepted: boolean
  readonly outputRoot: string | null
  readonly trustedClaimers: readonly string[]
  readonly sanctions: readonly SanctionVerdict[]
} {
  const drvHash = computeDerivationHash(derivation)
  const validClaims = claims.filter(c => {
    if (c.derivationHash !== drvHash) return false
    const pkHex = bytesToHex(c.signer)
    if (sanctionedSigners.has(pkHex)) return false
    return verifyClaimSignature(c)
  })

  if (policy.mode === 'replay') {
    if (!replayFn) throw new Error('REPLAY_POLICY_REQUIRES_REPLAY_FN')
    const expected = replayFn(derivation)
    const sanctions: SanctionVerdict[] = []
    const matchedSigners: string[] = []
    for (const c of validClaims) {
      const pkHex = bytesToHex(c.signer)
      if (c.outputRoot === expected) {
        matchedSigners.push(pkHex)
      } else {
        sanctions.push({ revokedSignerHex: pkHex, derivationHash: drvHash, reason: 'invalid_claim_output' })
      }
    }
    return { accepted: true, outputRoot: expected, trustedClaimers: matchedSigners, sanctions }
  }

  // M-of-N or spot-check policy
  const byOutput = new Map<string, Set<string>>()
  for (const c of validClaims) {
    const pkHex = bytesToHex(c.signer)
    if (!policy.trustedSigners.has(pkHex)) continue
    let set = byOutput.get(c.outputRoot)
    if (!set) {
      set = new Set<string>()
      byOutput.set(c.outputRoot, set)
    }
    set.add(pkHex)
  }

  let bestOutput: string | null = null
  let bestSigners: string[] = []
  for (const [root, signers] of byOutput.entries()) {
    if (signers.size >= policy.threshold && signers.size > bestSigners.length) {
      bestOutput = root
      bestSigners = [...signers].sort()
    }
  }

  const sanctions: SanctionVerdict[] = []
  if (policy.mode === 'spot-check' && replayFn && bestOutput !== null) {
    const expected = replayFn(derivation)
    for (const c of validClaims) {
      const pkHex = bytesToHex(c.signer)
      if (c.outputRoot !== expected) {
        sanctions.push({ revokedSignerHex: pkHex, derivationHash: drvHash, reason: 'invalid_claim_output' })
      }
    }
    if (expected !== bestOutput) {
      return { accepted: true, outputRoot: expected, trustedClaimers: [], sanctions }
    }
  }

  return {
    accepted: bestOutput !== null,
    outputRoot: bestOutput,
    trustedClaimers: bestSigners,
    sanctions,
  }
}

// ---------------------------------------------------------------------------
// Unified First-Class SignedFact Claims, Audits & Challenges (Phase 3)
// ---------------------------------------------------------------------------

export type UnifiedClaimKind =
  | 'build'
  | 'publication'
  | 'state'
  | 'control'
  | 'checkpoint'
  | 'verify'
  | 'execution'

export interface UnifiedClaimPartInput {
  readonly kind: UnifiedClaimKind
  readonly derivationHash: string
  readonly outputRoot: string
  readonly height?: number | null
  readonly runtime?: string | null
  /** Optional semantic invocation identity (`computeIntentId`) this execution claim memoizes. */
  readonly intentId?: string | null
  /** Optional CAS reference to step-commitment transcript (`chronolog-replay-steps/v1`). */
  readonly stepsRef?: string | null
  readonly context?: unknown
}

export interface UnifiedAuditPartInput {
  readonly outputRoot: string
  readonly derivationHash?: string | null
  readonly verdict: 'approved' | 'revoked'
  readonly notes?: string | null
}

export interface UnifiedChallengePartInput {
  readonly derivationHash: string
  readonly disputedFactId: string
  readonly claimedOutputRoot: string
  readonly expectedOutputRoot: string
  readonly stepIndex?: number | null
}

export interface ParsedClaimFact {
  readonly factId: string
  readonly intentId: string
  readonly signerHex: string
  readonly kind: UnifiedClaimKind
  readonly derivationHash: string
  readonly outputRoot: string
  readonly height: number | null
  readonly runtime: string | null
  readonly targetIntentId: string | null
  readonly stepsRef: string | null
  readonly context: unknown
}

export interface ParsedChallengeFact {
  readonly factId: string
  readonly signerHex: string
  readonly derivationHash: string
  readonly disputedFactId: string
  readonly claimedOutputRoot: string
  readonly expectedOutputRoot: string
  readonly stepIndex: number | null
}

export function buildClaimPart(input: UnifiedClaimPartInput): FactPart {
  return {
    kind: 'assertion',
    relation: 'claim',
    tuple: [
      input.kind,
      input.derivationHash,
      input.outputRoot,
      input.height ?? null,
      input.runtime ?? null,
      input.intentId ?? null,
      input.stepsRef ?? null,
      input.context ?? null,
    ],
  }
}

export function buildAuditPart(input: UnifiedAuditPartInput): FactPart {
  return {
    kind: 'assertion',
    relation: 'audit',
    tuple: [
      input.outputRoot,
      input.derivationHash ?? null,
      input.verdict,
      input.notes ?? null,
    ],
  }
}

export function buildChallengePart(input: UnifiedChallengePartInput): FactPart {
  return {
    kind: 'assertion',
    relation: 'challenge',
    tuple: [
      input.derivationHash,
      input.disputedFactId,
      input.claimedOutputRoot,
      input.expectedOutputRoot,
      input.stepIndex ?? null,
    ],
  }
}

/** Sign an executor-attested claim as a first-class `SignedFact` (single ML-DSA-65 signature). */
export function signClaimFact(params: {
  readonly target: FactTarget
  readonly label: FactLabel
  readonly authorPublicKey: Uint8Array
  readonly signingSeed: Uint8Array
  readonly authorTime?: number | null
  readonly claim: UnifiedClaimPartInput
  readonly extraParts?: readonly FactPart[]
  readonly nonce?: Uint8Array
}): SignedFact {
  return signFact(
    {
      v: 1,
      author: params.authorPublicKey,
      authorTime: params.authorTime ?? null,
      target: params.target,
      label: params.label,
      parts: [...(params.extraParts ?? []), buildClaimPart(params.claim)],
      ...(params.nonce !== undefined ? { nonce: params.nonce } : {}),
    },
    params.signingSeed,
  )
}

/** Sign a dispute challenge as a first-class `SignedFact` (single ML-DSA-65 signature). */
export function signChallengeFact(params: {
  readonly target: FactTarget
  readonly label: FactLabel
  readonly authorPublicKey: Uint8Array
  readonly signingSeed: Uint8Array
  readonly authorTime?: number | null
  readonly challenge: UnifiedChallengePartInput
  readonly nonce?: Uint8Array
}): SignedFact {
  return signFact(
    {
      v: 1,
      author: params.authorPublicKey,
      authorTime: params.authorTime ?? null,
      target: params.target,
      label: params.label,
      parts: [buildChallengePart(params.challenge)],
      ...(params.nonce !== undefined ? { nonce: params.nonce } : {}),
    },
    params.signingSeed,
  )
}

const VALID_CLAIM_KINDS = new Set<string>(['build', 'publication', 'state', 'control', 'checkpoint', 'verify', 'execution'])

/** Verify `fact` once and extract all well-formed `claim` assertions it carries. */
export function extractClaimAssertions(fact: SignedFact): readonly ParsedClaimFact[] {
  if (!verifySignedFact(fact)) return []
  const factId = computeFactId(fact)
  const intentId = computeIntentId(fact)
  const signerHex = bytesToHex(fact.author)
  const out: ParsedClaimFact[] = []
  for (const part of fact.parts) {
    if (part.kind !== 'assertion' || part.relation !== 'claim') continue
    const [kind, derivationHash, outputRoot, height, runtime, targetIntentId, stepsRef, context] = part.tuple
    if (
      typeof kind !== 'string' || !VALID_CLAIM_KINDS.has(kind) ||
      typeof derivationHash !== 'string' || typeof outputRoot !== 'string'
    ) continue
    out.push({
      factId,
      intentId,
      signerHex,
      kind: kind as UnifiedClaimKind,
      derivationHash,
      outputRoot,
      height: typeof height === 'number' ? height : null,
      runtime: typeof runtime === 'string' ? runtime : null,
      targetIntentId: typeof targetIntentId === 'string' ? targetIntentId : null,
      stepsRef: typeof stepsRef === 'string' ? stepsRef : null,
      context: context ?? null,
    })
  }
  return out
}

/** Verify `fact` once and extract all well-formed `challenge` assertions it carries. */
export function extractChallengeAssertions(fact: SignedFact): readonly ParsedChallengeFact[] {
  if (!verifySignedFact(fact)) return []
  const factId = computeFactId(fact)
  const signerHex = bytesToHex(fact.author)
  const out: ParsedChallengeFact[] = []
  for (const part of fact.parts) {
    if (part.kind !== 'assertion' || part.relation !== 'challenge') continue
    const [derivationHash, disputedFactId, claimedOutputRoot, expectedOutputRoot, stepIndex] = part.tuple
    if (
      typeof derivationHash !== 'string' ||
      typeof disputedFactId !== 'string' ||
      typeof claimedOutputRoot !== 'string' ||
      typeof expectedOutputRoot !== 'string'
    ) continue
    out.push({
      factId,
      signerHex,
      derivationHash,
      disputedFactId,
      claimedOutputRoot,
      expectedOutputRoot,
      stepIndex: typeof stepIndex === 'number' ? stepIndex : null,
    })
  }
  return out
}

export interface ParsedAuditFact {
  readonly factId: string
  readonly signerHex: string
  readonly outputRoot: string
  readonly derivationHash: string | null
  readonly verdict: 'approved' | 'revoked'
  readonly notes: string | null
}

/** Sign a package/output audit assertion as a first-class `SignedFact` (single ML-DSA-65 signature). */
export function signAuditFact(params: {
  readonly target: FactTarget
  readonly label: FactLabel
  readonly authorPublicKey: Uint8Array
  readonly signingSeed: Uint8Array
  readonly authorTime?: number | null
  readonly audit: UnifiedAuditPartInput
  readonly nonce?: Uint8Array
}): SignedFact {
  return signFact(
    {
      v: 1,
      author: params.authorPublicKey,
      authorTime: params.authorTime ?? null,
      target: params.target,
      label: params.label,
      parts: [buildAuditPart(params.audit)],
      ...(params.nonce !== undefined ? { nonce: params.nonce } : {}),
    },
    params.signingSeed,
  )
}

/** Verify `fact` once and extract all well-formed `audit` assertions it carries. */
export function extractAuditAssertions(fact: SignedFact): readonly ParsedAuditFact[] {
  if (!verifySignedFact(fact)) return []
  const factId = computeFactId(fact)
  const signerHex = bytesToHex(fact.author)
  const out: ParsedAuditFact[] = []
  for (const part of fact.parts) {
    if (part.kind !== 'assertion' || part.relation !== 'audit') continue
    const [outputRoot, derivationHash, verdict, notes] = part.tuple
    if (typeof outputRoot !== 'string') continue
    if (verdict !== 'approved' && verdict !== 'revoked') continue
    out.push({
      factId,
      signerHex,
      outputRoot,
      derivationHash: typeof derivationHash === 'string' ? derivationHash : null,
      verdict,
      notes: typeof notes === 'string' ? notes : null,
    })
  }
  return out
}

export interface EvaluateClaimFactsResult {
  readonly accepted: boolean
  /** Explicitly separates independent replay verification from configured quorum trust. */
  readonly basis: 'replay' | 'quorum-trust' | 'none'
  readonly ambiguous: boolean
  readonly outputRoot: string | null
  readonly trustedClaimers: readonly string[]
  /** Claims validly signed against a different derivationHash (e.g. pre-reordering revision); NEVER sanctioned as fraud. */
  readonly staleClaims: readonly ParsedClaimFact[]
  readonly sanctions: readonly SanctionVerdict[]
}

/**
 * Unified claim evaluator over first-class `SignedFact`s.
 * - Separates stale claims (different `derivationHash` after history reordering) from actual fraud.
 * - Rejects ambiguous quorum ties (`ambiguous: true`) instead of choosing by encounter order.
 * - Reports explicit verification `basis` (`'replay'` vs `'quorum-trust'` vs `'none'`).
 */
export function evaluateClaimFacts(
  derivation: DerivationRecord,
  claimFacts: readonly SignedFact[],
  policy: ClaimVerificationPolicy,
  replayFn?: (derivation: DerivationRecord) => string,
  sanctionedSigners: ReadonlySet<string> = new Set(),
): EvaluateClaimFactsResult {
  const drvHash = computeDerivationHash(derivation)
  const matchingClaims: ParsedClaimFact[] = []
  const staleClaims: ParsedClaimFact[] = []

  for (const fact of claimFacts) {
    for (const c of extractClaimAssertions(fact)) {
      if (sanctionedSigners.has(c.signerHex)) continue
      if (c.derivationHash === drvHash) matchingClaims.push(c)
      else staleClaims.push(c)
    }
  }

  if (policy.mode === 'replay') {
    if (!replayFn) throw new Error('REPLAY_POLICY_REQUIRES_REPLAY_FN')
    const expected = replayFn(derivation)
    const sanctions: SanctionVerdict[] = []
    const matchedSigners = new Set<string>()
    for (const c of matchingClaims) {
      if (c.outputRoot === expected) {
        matchedSigners.add(c.signerHex)
      } else {
        sanctions.push({ revokedSignerHex: c.signerHex, derivationHash: drvHash, reason: 'invalid_claim_output' })
      }
    }
    return {
      accepted: true,
      basis: 'replay',
      ambiguous: false,
      outputRoot: expected,
      trustedClaimers: [...matchedSigners].sort(),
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
    for (const c of matchingClaims) {
      if (c.outputRoot === expected) {
        if (policy.trustedSigners.has(c.signerHex)) matched.add(c.signerHex)
      } else {
        sanctions.push({ revokedSignerHex: c.signerHex, derivationHash: drvHash, reason: 'invalid_claim_output' })
      }
    }
    return {
      accepted: true,
      basis: 'replay',
      ambiguous: false,
      outputRoot: expected,
      trustedClaimers: [...matched].sort(),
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
      staleClaims,
      sanctions,
    }
  }

  const [bestOutput, bestSigners] = qualifying[0]!
  return {
    accepted: true,
    basis: 'quorum-trust',
    ambiguous: false,
    outputRoot: bestOutput,
    trustedClaimers: [...bestSigners].sort(),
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
  derivation: DerivationRecordV2,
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

export interface LadderCheckpoint {
  readonly height: number
  readonly stateRoot: string
  readonly claim: ClaimAssertion
}

/**
 * Logarithmic checkpoint ladder (§11.3) so author-clock rewinds cost O(1) extra fetch.
 * Keeps the tip plus roughly one checkpoint per power-of-2 distance bucket behind tip.
 */
export class CheckpointLadder {
  readonly #entries = new Map<number, LadderCheckpoint>()

  add(entry: LadderCheckpoint): void {
    this.#entries.set(entry.height, entry)
    this.#compact()
  }

  list(): readonly LadderCheckpoint[] {
    return [...this.#entries.values()].sort((a, b) => a.height - b.height)
  }

  bestAtOrBefore(height: number): LadderCheckpoint | null {
    let best: LadderCheckpoint | null = null
    for (const entry of this.#entries.values()) {
      if (entry.height <= height && (best === null || entry.height > best.height)) {
        best = entry
      }
    }
    return best
  }

  #compact(): void {
    const sorted = this.list()
    if (sorted.length <= 4) return
    const tip = sorted[sorted.length - 1]!.height
    const keep = new Set<number>([sorted[0]!.height, tip])
    const buckets = new Map<number, number>()
    for (const entry of sorted) {
      const dist = tip - entry.height
      if (dist <= 2) {
        keep.add(entry.height)
        continue
      }
      const bucket = Math.floor(Math.log2(dist))
      const existing = buckets.get(bucket)
      if (existing === undefined || entry.height > existing) {
        buckets.set(bucket, entry.height)
      }
    }
    for (const h of buckets.values()) keep.add(h)
    for (const h of [...this.#entries.keys()]) {
      if (!keep.has(h)) this.#entries.delete(h)
    }
  }
}

export interface CleanForkReconstructionOptions {
  readonly driver: CleanForkSqliteDriver
  readonly cas: ContentAddressedStore
  readonly sourceDbRoot: string
  /** Optional target CAS store for clean-fork output (defaults to `cas`). */
  readonly targetCas?: ContentAddressedStore
  readonly sourcePartition?: CasPartition
  readonly targetPartition?: CasPartition
  /** Optional allowlist of tables/virtual tables to keep; omits disallowed or removed tables. */
  readonly permittedTables?: ReadonlySet<string>
  /** Optional CAS hash filter for content references reachable from reconstructed rows. */
  readonly permittedContentRefs?: ReadonlySet<string>
}

export interface CleanForkReconstructionResult {
  readonly cleanDbRoot: string
  readonly tablesReconstructed: readonly string[]
  readonly rowsCopied: number
  readonly permittedClosureRoots: readonly string[]
}

function quoteSqliteIdent(ident: string): string {
  return `"${ident.replaceAll('"', '""')}"`
}

/**
 * Disclosure-scoped clean-fork reconstruction derivation (§8.4).
 *
 * Re-encrypting existing SQLite-CAS pages leaks deleted secrets in freeblocks, unallocated
 * page space and FTS shadow tables. This derivation rebuilds ONLY permitted live schema,
 * rows and FTS indexes into a brand-new empty SQLite-CAS database, guaranteeing zero
 * residual deleted bytes in the child's reachable CAS closure.
 */
export function reconstructCleanForkDb(
  options: CleanForkReconstructionOptions,
): CleanForkReconstructionResult {
  const missingCas = (hash: string): never => {
    throw new Error(`CLEAN_FORK_MISSING_CAS:${hash}`)
  }

  // Step 1: Read schema and live visible rows from source DB, then close it before opening destination
  // (sqlite-cas Emscripten module tracks one active MerklePageFile at a time).
  const schemaEntries: Array<{ type: string; name: string; tblName: string; sql: string }> = []
  const tableSnapshots: Array<{
    readonly name: string
    readonly sql: string
    readonly columns: readonly string[]
    readonly rows: readonly (readonly { readonly value: unknown; readonly isBlob: boolean }[])[]
  }> = []
  const virtualTables = new Set<string>()
  const shadowTables = new Set<string>()

  const srcHandle = options.driver.openDb({
    dbRoot: options.sourceDbRoot,
    cas: options.cas,
    partition: options.sourcePartition ?? 'public',
    readOnly: true,
    actor: 'clean-fork',
    opId: 'clean-fork-read',
    opTimeMs: 0n,
    onMissingCas: missingCas,
  })
  try {
    const schemaRes = srcHandle.query(
      `SELECT type, name, tbl_name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY rowid ASC`,
    )
    for (const row of schemaRes.rows) {
      const type = typeof row[0] === 'string' ? row[0] : ''
      const name = typeof row[1] === 'string' ? row[1] : ''
      const tblName = typeof row[2] === 'string' ? row[2] : ''
      const sql = typeof row[3] === 'string' ? row[3] : ''
      schemaEntries.push({ type, name, tblName, sql })
      if (type === 'table' && /^CREATE\s+VIRTUAL\s+TABLE\b/iu.test(sql)) {
        virtualTables.add(name)
      }
    }

    // SQLite FTS5 / rtree / sqlite-vec shadow suffixes; never drop arbitrary user tables sharing a prefix.
    const SHADOW_SUFFIXES = ['_data', '_idx', '_content', '_docsize', '_config', '_rowid', '_node', '_parent', '_chunks', '_rowids', '_vector_chunks00', '_info']
    const isShadowOfVirtualTable = (tableName: string): boolean => {
      if (shadowTables.has(tableName)) return true
      for (const vt of virtualTables) {
        if (tableName !== vt && SHADOW_SUFFIXES.some(suffix => tableName === `${vt}${suffix}`)) return true
      }
      return false
    }

    const generatedColsOf = (createSql: string): Set<string> => {
      const out = new Set<string>()
      const open = createSql.indexOf('(')
      const close = createSql.lastIndexOf(')')
      if (open < 0 || close <= open) return out
      const body = createSql.slice(open + 1, close)
      for (const part of body.split(',')) {
        if (/\bGENERATED\s+ALWAYS\s+AS\b|\bAS\s*\(/iu.test(part)) {
          const m = /^\s*(?:"([^"]+)"|`([^`]+)`|\[([^\]]+)\]|([A-Za-z_][A-Za-z0-9_]*))/u.exec(part)
          const col = m?.[1] ?? m?.[2] ?? m?.[3] ?? m?.[4]
          if (col) out.add(col.toLowerCase())
        }
      }
      return out
    }

    for (const entry of schemaEntries) {
      if (entry.type !== 'table') continue
      if (isShadowOfVirtualTable(entry.name)) continue
      if (options.permittedTables && !options.permittedTables.has(entry.name)) continue
      const generated = virtualTables.has(entry.name) ? new Set<string>() : generatedColsOf(entry.sql)
      const probe = srcHandle.query(`SELECT * FROM ${quoteSqliteIdent(entry.name)} LIMIT 0`)
      const writableCols: string[] = []
      for (const col of probe.columns) {
        if (!generated.has(col.toLowerCase())) writableCols.push(col)
      }
      let typedRows: { readonly value: unknown; readonly isBlob: boolean }[][] = []
      if (writableCols.length > 0) {
        const selectExprs = writableCols
          .map(col => `typeof(${quoteSqliteIdent(col)}), ${quoteSqliteIdent(col)}`)
          .join(', ')
        const data = srcHandle.query(`SELECT ${selectExprs} FROM ${quoteSqliteIdent(entry.name)}`)
        typedRows = data.rows.map(r => {
          const out: { readonly value: unknown; readonly isBlob: boolean }[] = []
          for (let i = 0; i < writableCols.length; i++) {
            out.push({
              isBlob: r[i * 2] === 'blob',
              value: r[i * 2 + 1]!,
            })
          }
          return out
        })
      }
      tableSnapshots.push({
        name: entry.name,
        sql: entry.sql,
        columns: writableCols,
        rows: typedRows,
      })
    }
  } finally {
    srcHandle.close()
  }

  // Step 2: Reconstruct ONLY permitted live schema + rows into a brand-new empty SQLite-CAS DB.
  const dstHandle = options.driver.openDb({
    dbRoot: null,
    cas: options.targetCas ?? options.cas,
    partition: options.targetPartition ?? options.sourcePartition ?? 'public',
    readOnly: false,
    actor: 'clean-fork',
    opId: 'clean-fork-write',
    opTimeMs: 0n,
    onMissingCas: missingCas,
  })
  try {
    const tablesReconstructed: string[] = []
    let rowsCopied = 0

    for (const snap of tableSnapshots) {
      dstHandle.exec(snap.sql)
      tablesReconstructed.push(snap.name)
      if (snap.columns.length > 0 && snap.rows.length > 0) {
        const colList = snap.columns.map(quoteSqliteIdent).join(', ')
        const plainPlaceholders = snap.columns.map(() => '?').join(', ')
        const plainInsertSql = `INSERT INTO ${quoteSqliteIdent(snap.name)} (${colList}) VALUES (${plainPlaceholders})`
        for (const r of snap.rows) {
          const hasBlob = r.some(cell => cell.isBlob)
          if (!hasBlob) {
            dstHandle.exec(plainInsertSql, r.map(cell => cell.value))
          } else {
            const valuesSql: string[] = []
            const params: unknown[] = []
            for (const cell of r) {
              if (cell.isBlob && typeof cell.value === 'string' && /^[0-9a-f]*$/iu.test(cell.value)) {
                valuesSql.push(`X'${cell.value}'`)
              } else {
                valuesSql.push('?')
                params.push(cell.value)
              }
            }
            dstHandle.exec(`INSERT INTO ${quoteSqliteIdent(snap.name)} (${colList}) VALUES (${valuesSql.join(', ')})`, params)
          }
          rowsCopied++
        }
      }
    }

    const reconstructedSet = new Set(tablesReconstructed)
    for (const entry of schemaEntries) {
      if (entry.type === 'index' || entry.type === 'trigger') {
        if (!reconstructedSet.has(entry.tblName)) continue
        dstHandle.exec(entry.sql)
      } else if (entry.type === 'view') {
        if (options.permittedTables && !options.permittedTables.has(entry.name)) continue
        dstHandle.exec(entry.sql)
      }
    }

    const cleanDbRoot = dstHandle.commit()
    if (!cleanDbRoot) {
      throw new Error('CLEAN_FORK_EMPTY_COMMIT')
    }

    const closure = new Set<string>([cleanDbRoot])
    if (options.permittedContentRefs) {
      for (const ref of options.permittedContentRefs) {
        closure.add(ref)
      }
    }

    return {
      cleanDbRoot,
      tablesReconstructed,
      rowsCopied,
      permittedClosureRoots: [...closure].sort(),
    }
  } finally {
    try {
      dstHandle.close()
    } catch {
      // ignore if already closed by commit/driver
    }
  }
}

export function computeCleanForkDerivationHash(
  sourceDbRoot: string,
  permittedTables: readonly string[],
): string {
  return bytesToHex(
    sha256Sync(
      encodeKernelCbor({
        v: 1,
        kind: 'clean-fork',
        sourceDbRoot,
        permittedTables: [...permittedTables].sort(),
      }),
    ),
  )
}
