import { isSigningPublicKeyHex } from '@chronolog/protocol'
import type { SigningPrivateKey } from '@chronolog/protocol'
import { ClaimVerifier, derivationInputs, type ClaimVerifierOptions, type VerificationMode } from '@chronolog/materializer'
import { signClaim, type JsonValue, type SignedClaim } from '@chronolog/protocol'
import { putDerivationNode, type ContentAddressedStore, type DerivationProfile } from '@chronolog/records'

export type { VerificationMode }

/** A signer the log sanctioned (`$builders.distrusted`), as every replica materializes it. */
export interface DerivationSanction {
  readonly signer: string
  readonly reason: 'refuted-claim' | 'false-challenge'
  /** The resolved challenge (its claim id). */
  readonly challenge: string
  /** Kind of the challenged claim (`checkpoint` / `state` / `control` for a notary or sealer). */
  readonly kind: string
  readonly atMs: number
}

export interface DerivationTrustOptions {
  /** This client's verification policy (default `trust`). */
  readonly mode?: VerificationMode
  /** `sample` only: fraction of derivations re-derived (default 0.1). */
  readonly sampleRate?: number
  /** The `$builders` state this replica materialized itself (null before any). */
  readonly buildersState: () => unknown
}

/**
 * One client's derivation trust: its verification mode, the signers it distrusts after refuting
 * one of their claims itself (local), and the signers the log sanctioned (on-log, deterministic).
 * Snapshot adoption, checkpoint evidence and claim verifiers all consult it, so a sealer, notary
 * or builder caught once is never trusted again on this page, while a `trust` client never
 * re-derives anything an authorized, unsanctioned signer vouches for.
 */
export class DerivationTrust {
  readonly #o: DerivationTrustOptions
  readonly #local = new Map<string, string>()

  constructor(options: DerivationTrustOptions) {
    const mode = options.mode ?? 'trust'
    if (mode !== 'trust' && mode !== 'sample' && mode !== 'full') throw new Error('VERIFICATION_MODE_INVALID')
    this.#o = { ...options, mode }
  }

  get mode(): VerificationMode { return this.#o.mode! }
  get sampleRate(): number { return this.#o.sampleRate ?? 0.1 }

  /** Distrust a signer on this client (it refuted one of their claims or snapshots itself). */
  distrust(signer: string, reason: string): void {
    if (isSigningPublicKeyHex(signer) && !this.#local.has(signer)) this.#local.set(signer, reason)
  }

  /** Signers this client distrusts on its own evidence (signer -> reason). */
  get locallyDistrusted(): ReadonlyMap<string, string> { return this.#local }

  /** The log's sanctions (`$builders.distrusted`), sorted by signer. */
  sanctions(): readonly DerivationSanction[] {
    const state = this.#o.buildersState()
    const map = state !== null && typeof state === 'object' && !Array.isArray(state) ? (state as { distrusted?: unknown }).distrusted : undefined
    if (map === null || typeof map !== 'object' || Array.isArray(map)) return []
    return Object.entries(map as Record<string, Record<string, unknown>>).sort(([a], [b]) => a < b ? -1 : 1).map(([signer, entry]) => ({
      signer,
      reason: entry.reason === 'false-challenge' ? 'false-challenge' : 'refuted-claim',
      challenge: typeof entry.challenge === 'string' ? entry.challenge : '',
      kind: typeof entry.kind === 'string' ? entry.kind : '',
      atMs: typeof entry.atMs === 'number' ? entry.atMs : 0,
    }))
  }

  /**
   * Functions (`fn` hashes of reducers, replay engines, builders or verifiers) the log declared
   * faulty (`$builders.faults`): verdicts they caused were pardoned, and derivations using them
   * must be re-verified under the fixed version.
   */
  faults(): Readonly<Record<string, { readonly atMs: number; readonly challenges: readonly string[] }>> {
    const state = this.#o.buildersState()
    const map = state !== null && typeof state === 'object' && !Array.isArray(state) ? (state as { faults?: unknown }).faults : undefined
    return map !== null && typeof map === 'object' && !Array.isArray(map) ? map as Record<string, { readonly atMs: number; readonly challenges: readonly string[] }> : {}
  }

  isDistrusted(signer: string): boolean {
    return this.#local.has(signer) || this.sanctions().some(s => s.signer === signer)
  }

  /** Every distrusted signer (local and on-log). */
  distrusted(): readonly string[] {
    return [...new Set([...this.#local.keys(), ...this.sanctions().map(s => s.signer)])].sort()
  }

  /**
   * A claim verifier applying this client's mode and sharing its distrust: a mismatch it finds
   * distrusts the signer here too.
   */
  verifier(options: Omit<ClaimVerifierOptions, 'mode' | 'distrusted' | 'sampleRate'> & {
    /** The derivation's `fn` (e.g. from its decoded node); with it, a faulted fn forces re-derivation. */
    readonly fnOf?: (drvRef: string) => Promise<string | null> | string | null
  }): ClaimVerifier {
    const { fnOf, ...rest } = options
    return new ClaimVerifier({
      ...rest,
      reverify: async drvRef => {
        if (await options.reverify?.(drvRef) === true) return true
        if (fnOf === undefined) return false
        const fn = await fnOf(drvRef)
        return fn !== null && Object.hasOwn(this.faults(), fn)
      },
      mode: this.mode,
      sampleRate: this.sampleRate,
      distrusted: () => this.distrusted(),
      onMismatch: mismatch => {
        this.distrust(mismatch.claim.signer, `claim_refuted:${mismatch.claimId}`)
        options.onMismatch?.(mismatch)
      },
    })
  }
}

/**
 * Publication derivations: the input is the source commit's CAS tree, the output the published
 * `chronolog-tree/v1`. A publication drv node is public (mirrors serve it), so a private source
 * tree must be salted under a key group's epoch key (`salt`); `putDerivationNode` refuses an
 * unsalted input it holds only privately. A build by a tool Chronolog cannot pin or re-run is
 * `external` and `verifiable: false` (trust-only; `$builders.requireVerifiable.publications`
 * refuses it).
 */
export interface PublicationDerivationInput {
  /** The source commit's tree (`cas:sha256-…`). */
  readonly source: string
  /** The pinned builder function, or an identifier of the external tool. */
  readonly fn: string
  readonly profile?: DerivationProfile
  readonly params?: Readonly<Record<string, JsonValue>>
  readonly limits?: { readonly maxMemoryBytes: number; readonly maxFuel: number }
  /** Salt the source under this key group epoch (required when the source is private). */
  readonly salt?: { readonly group: string; readonly epoch: number; readonly epochKey: Uint8Array }
  /** Further named public inputs (dependency trees, lockfiles). */
  readonly inputs?: Readonly<Record<string, string>>
}

export async function putPublicationDerivation(cas: ContentAddressedStore, input: PublicationDerivationInput): Promise<{ readonly hash: string; readonly ref: string }> {
  const profile = input.profile ?? 'external'
  const inputs = await derivationInputs([
    { name: 'source', ref: input.source, ...(input.salt === undefined ? {} : { private: input.salt }) },
    ...Object.entries(input.inputs ?? {}).map(([name, ref]) => ({ name, ref })),
  ])
  const drv = await putDerivationNode(cas, {
    format: 'chronolog-drv/v2', profile, fn: input.fn, inputs, params: input.params ?? {},
    limits: input.limits ?? { maxMemoryBytes: 256 * 1024 * 1024, maxFuel: 10_000_000 }, verifiable: profile !== 'external',
  }, 'public')
  return { hash: drv.hash, ref: drv.ref }
}

/** The `$publications` publish fields `{ treeRoot, derivation, claim }` for a release built from source. */
export async function publicationProvenance(
  options: { readonly derivation: string; readonly treeRoot: string; readonly runtime: string },
  signer: { readonly publicKey: string; readonly privateKey: SigningPrivateKey },
): Promise<{ readonly treeRoot: string; readonly derivation: string; readonly claim: SignedClaim<'publication'> }> {
  const claim = await signClaim<'publication'>({ kind: 'publication', drvRef: options.derivation, outputRef: options.treeRoot, runtime: options.runtime }, signer.publicKey, signer.privateKey)
  return { treeRoot: options.treeRoot, derivation: options.derivation, claim }
}
