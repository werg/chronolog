import { claimId, createDerivationChallenge, verifyClaim, type DerivationChallenge, type SignedClaim } from '@chronolog/protocol'
import { casRef, parseCasRef } from '@chronolog/records'

/** Claims authenticate provenance; only independent recomputation establishes outputs. */
export interface ClaimVerifierOptions {
  readonly recompute: (drvRef: string) => Promise<string>
  readonly distrusted?: () => Iterable<string>
  /** Invalidate this verifier's process-local recomputation memo. */
  readonly reverify?: (drvRef: string) => boolean | Promise<boolean>
  readonly onMismatch?: (mismatch: ClaimMismatch) => void
}

export interface ClaimMismatch {
  readonly claim: SignedClaim
  readonly claimId: string
  readonly drvRef: string
  readonly claimedOutput: string
  readonly recomputedOutput: string
}

export type ClaimVerification = 'replayed'

export interface ResolvedDerivation {
  readonly drvRef: string
  /** Independently recomputed in this verifier. */
  readonly verification: ClaimVerification
  readonly outputRef: string
  /** This client derived the output. */
  readonly source: 'recomputed'
  /** The first signed claim whose output recomputation confirmed. */
  readonly claim: SignedClaim | null
  /** The output was recomputed here (or is memoized from a recomputation). */
  readonly verified: true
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
    this.#o = options
  }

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
    if (memo !== undefined && await this.#o.reverify?.(ref) !== true) return this.#settle(ref, usable, memo)
    this.#recomputations++
    const recomputed = casRef(parseCasRef(await this.#o.recompute(ref)))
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

  /** The `$builders` challenge input for a mismatch, made by `challenger`. */
  static challengeFor(mismatch: ClaimMismatch, challenger: string): DerivationChallenge {
    return createDerivationChallenge(mismatch.claim, mismatch.recomputedOutput, challenger)
  }
}
