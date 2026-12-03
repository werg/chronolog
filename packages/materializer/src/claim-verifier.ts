import { claimId, createDerivationChallenge, verifyClaim, type DerivationChallenge, type SignedClaim } from '@chronolog/protocol'
import { casRef, parseCasRef } from '@chronolog/records'
import { DerivationNotVerifiableError } from './derivation.js'

/**
 * How much a client re-derives before it uses a claimed output.
 * - `trust`: use any claim the page policy authorizes; recompute only when none does (fast path).
 * - `sample`: like `trust`, but re-derive a random `sampleRate` fraction, and always a claim
 *   that is challenged or contradicted by another claim.
 * - `full`: re-derive every derivation.
 */
export type VerificationMode = 'trust' | 'sample' | 'full'

export interface ClaimVerifierOptions {
  readonly mode: VerificationMode
  /** `sample` only: fraction re-derived (default 0.1). */
  readonly sampleRate?: number
  /** Recompute a derivation's output ref (e.g. `evaluateDerivation(...).outputRef`). */
  readonly recompute: (drvRef: string) => Promise<string>
  /**
   * Does the page policy authorize this (signature-valid) claim? E.g. its signer is a `$builders`
   * builder, the sealer an administrator, the notary the policy's checkpoint signer. Default: no
   * claim is authorized, so every derivation is recomputed.
   */
  readonly authorized?: (claim: SignedClaim) => boolean | Promise<boolean>
  /** Signers the log sanctioned (`$builders.distrusted`). */
  readonly distrusted?: () => Iterable<string>
  /** Is this claim under an open on-log challenge? */
  readonly challenged?: (claimId: string) => boolean
  /**
   * Must this derivation be re-derived whatever the mode? E.g. its `fn` was declared faulty
   * (`$builders.faults`): claims made with a known-buggy function are re-verified under the fix.
   */
  readonly reverify?: (drvRef: string) => boolean | Promise<boolean>
  /** Source of randomness for `sample` (default `crypto.getRandomValues`). */
  readonly random?: () => number
  /** Called once per refuted claim (the client already uses its own output). */
  readonly onMismatch?: (mismatch: ClaimMismatch) => void
}

export interface ClaimMismatch {
  readonly claim: SignedClaim
  readonly claimId: string
  readonly drvRef: string
  readonly claimedOutput: string
  readonly recomputedOutput: string
}

/**
 * How a client came to accept a derivation's output. One vocabulary for claims, snapshots and
 * checkpoints (`ReplayCheckpointBase.verification`):
 * - `replayed`: this client re-derived it (recomputation; `full`, a sample, or a fallback);
 * - `admitted`: a claim the page policy authorizes (builders' threshold, admission evidence such
 *   as a notary or quorum checkpoint, or a seal this device made);
 * - `administrator-trusted`: a seal by a current administrator under `snapshotTrust: 'administrators'`.
 */
export type ClaimVerification = 'replayed' | 'admitted' | 'administrator-trusted'

export interface ResolvedDerivation {
  readonly drvRef: string
  /** `replayed` when recomputed here, `admitted` when an authorized claim supplied it. */
  readonly verification: ClaimVerification
  readonly outputRef: string
  /** `claim`: a claim's output was used without recomputation; `recomputed`: this client derived it. */
  readonly source: 'claim' | 'recomputed'
  /** The claim whose output was used (`source: 'claim'`), or the first one recomputation confirmed. */
  readonly claim: SignedClaim | null
  /** The output was recomputed here (or is memoized from a recomputation). */
  readonly verified: boolean
  /** Refuted claims among those given. */
  readonly mismatches: readonly ClaimMismatch[]
}

/**
 * Applies one client's verification policy to derivation claims. A refuted claim never
 * supplies the output: the client uses what it recomputed, distrusts the signer locally, and can
 * publish `challengeFor(mismatch, me)` to `$builders` so the log can sanction the signer.
 */
export class ClaimVerifier {
  readonly #o: ClaimVerifierOptions
  readonly #distrusted = new Map<string, string>()
  readonly #verified = new Map<string, string>()
  #recomputations = 0

  constructor(options: ClaimVerifierOptions) {
    if (options.mode !== 'trust' && options.mode !== 'sample' && options.mode !== 'full') throw new Error('VERIFICATION_MODE_INVALID')
    const rate = options.sampleRate ?? 0.1
    if (!(rate >= 0 && rate <= 1)) throw new Error('VERIFICATION_SAMPLE_RATE_INVALID')
    this.#o = options
  }

  get mode(): VerificationMode { return this.#o.mode }
  /** Derivations this verifier re-derived (memo hits excluded). */
  get recomputations(): number { return this.#recomputations }
  /** Signers this client distrusts after refuting one of their claims (signer -> claim id). */
  get distrusted(): ReadonlyMap<string, string> { return this.#distrusted }

  /** Distrust a signer locally (e.g. the sealer of a snapshot a replay disproved). */
  distrust(signer: string, reason: string): void { if (!this.#distrusted.has(signer)) this.#distrusted.set(signer, reason) }

  isDistrusted(signer: string): boolean {
    if (this.#distrusted.has(signer)) return true
    for (const pk of this.#o.distrusted?.() ?? []) if (pk === signer) return true
    return false
  }

  /**
   * The output to use for `drvRef` given zero or more claims about it. Claims with a bad
   * signature, another `drvRef`, or a distrusted signer are ignored.
   */
  async resolve(drvRef: string, claims: readonly SignedClaim[] = []): Promise<ResolvedDerivation> {
    const ref = casRef(parseCasRef(drvRef))
    const usable = claims.filter(c => verifyClaim(c) && c.payload.kind !== 'audit' && c.payload.drvRef === ref && !this.isDistrusted(c.signer))
    const memo = this.#verified.get(ref)
    if (memo !== undefined) return this.#settle(ref, usable, memo)

    const outputs = new Set(usable.map(c => c.payload.outputRef))
    let candidate: SignedClaim | null = null
    for (const claim of usable) {
      if (await (this.#o.authorized?.(claim) ?? false)) { candidate = claim; break }
    }
    const mustVerify = this.#o.mode === 'full' || candidate === null || outputs.size > 1 ||
      (this.#o.reverify !== undefined && await this.#o.reverify(ref)) ||
      (this.#o.mode === 'sample' && (usable.some(c => this.#o.challenged?.(claimId(c)) === true) || this.#sample()))
    if (!mustVerify && candidate !== null) {
      return { drvRef: ref, verification: 'admitted', outputRef: candidate.payload.outputRef, source: 'claim', claim: candidate, verified: false, mismatches: [] }
    }
    let recomputed: string
    try {
      this.#recomputations++
      recomputed = casRef(parseCasRef(await this.#o.recompute(ref)))
    } catch (error) {
      // An `external` build cannot be re-derived: only an authorized claim vouches for it.
      if (error instanceof DerivationNotVerifiableError && candidate !== null) {
        return { drvRef: ref, verification: 'admitted', outputRef: candidate.payload.outputRef, source: 'claim', claim: candidate, verified: false, mismatches: [] }
      }
      throw error
    }
    this.#verified.set(ref, recomputed)
    return this.#settle(ref, usable, recomputed)
  }

  #settle(drvRef: string, usable: readonly SignedClaim[], recomputed: string): ResolvedDerivation {
    const mismatches: ClaimMismatch[] = []
    for (const claim of usable) {
      if (claim.payload.outputRef === recomputed) continue
      const id = claimId(claim)
      const mismatch = { claim, claimId: id, drvRef, claimedOutput: claim.payload.outputRef, recomputedOutput: recomputed }
      mismatches.push(mismatch)
      this.distrust(claim.signer, id)
      try { this.#o.onMismatch?.(mismatch) } catch { /* observer */ }
    }
    return {
      drvRef, verification: 'replayed', outputRef: recomputed, source: 'recomputed', claim: usable.find(c => c.payload.outputRef === recomputed) ?? null,
      verified: true, mismatches,
    }
  }

  #sample(): boolean {
    const rate = this.#o.sampleRate ?? 0.1
    if (rate === 0) return false
    if (rate === 1) return true
    const r = this.#o.random?.() ?? crypto.getRandomValues(new Uint32Array(1))[0]! / 2 ** 32
    return r < rate
  }

  /** The `$builders` challenge input for a mismatch, made by `challenger`. */
  static challengeFor(mismatch: ClaimMismatch, challenger: string): DerivationChallenge {
    return createDerivationChallenge(mismatch.claim, mismatch.recomputedOutput, challenger)
  }
}
