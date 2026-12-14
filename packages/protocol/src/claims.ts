import type { SigningPrivateKey } from './primitives.js'
import { signMLDSA65 } from './primitives.js'
import { bytesToHex, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from './json.js'
import { verifyMLDSA65Sync } from './primitives.js'

/**
 * One derivation's exact identity and result: the `chronolog-drv/v2` node, the output it
 * yields, and the runtime that evaluates it. Hashes identify; recomputation verifies.
 */
export interface ComputationResult {
  readonly drvRef: string
  readonly outputRef: string
  readonly runtime: string
}

/**
 * Kinds of derivation claim. Every kind binds a deterministic, pinned derivation to its output,
 * so anyone who re-derives can check it:
 * - `build`: a reducer or library package (`chronolog-pkg/v1`) built from source;
 * - `publication`: a page release tree (`chronolog-tree/v1`) built from a source commit tree;
 * - `state` / `control`: a sealed state or control snapshot (`chronolog/replay/v1`);
 * - `checkpoint`: a notary or quorum history checkpoint (`context` is the checkpoint payload);
 * - `verify`: a deterministic verification derivation (`chronolog-verify-result/v1`).
 */
export type DerivationClaimKind = 'build' | 'publication' | 'state' | 'control' | 'checkpoint' | 'verify'
/** `audit` is a verdict on an output (and optionally the derivation that produced it). */
export type ClaimKind = DerivationClaimKind | 'audit'
export const DERIVATION_CLAIM_KINDS: readonly DerivationClaimKind[] = Object.freeze(['build', 'publication', 'state', 'control', 'checkpoint', 'verify'])

/**
 * The claim envelope. Its wire format keeps the name `chronolog-attestation/v1` (the domain every
 * reducer, mirror and notary already verifies); it is the single signed statement for every
 * derivation kind and for audits.
 */
export const CLAIM_FORMAT = 'chronolog-attestation/v1'
const CLAIM_DOMAIN = 'chronolog/attestation/v1:'
const CLAIM_ID_DOMAIN = 'chronolog/claim-id/v1:'

export interface ClaimPayload<K extends ClaimKind = ClaimKind> {
  readonly format: typeof CLAIM_FORMAT
  readonly kind: K
  /** Required for derivation kinds; optional on an audit (the derivation the auditor reviewed). */
  readonly drvRef?: string
  readonly outputRef: string
  /** Required for derivation kinds (e.g. `chronolog/replay/v1`, a builder id). */
  readonly runtime?: string
  /** Audits only. */
  readonly verdict?: 'approved' | 'revoked'
  readonly notes?: string
  /** Kind-specific signed context (a checkpoint's payload). */
  readonly context?: JsonValue
  /**
   * Derivation kinds: the claimer's step commitment (`chronolog-replay-steps/v1` for replay
   * derivations), which lets anyone prove a wrong claim on-log by verifying one step. A claim
   * without it can only be challenged by quorum.
   */
  readonly steps?: string
}

export interface SignedClaim<K extends ClaimKind = ClaimKind> {
  readonly payload: ClaimPayload<K>
  readonly signer: string
  readonly signature: string
}

const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/u
const SIGNING_KEY_HEX = /^[0-9a-f]{3904}$/u
const SIGNATURE_HEX = /^[0-9a-f]{6618}$/u
const PAYLOAD_KEYS = new Set(['format', 'kind', 'drvRef', 'outputRef', 'runtime', 'verdict', 'notes', 'context', 'steps'])

export function isDerivationClaimKind(kind: unknown): kind is DerivationClaimKind {
  return typeof kind === 'string' && (DERIVATION_CLAIM_KINDS as readonly string[]).includes(kind)
}

/** The exact signed message (throws `CLAIM_INVALID` for a malformed payload). */
export function canonicalClaimMessage(payload: ClaimPayload): string {
  if (payload === null || typeof payload !== 'object' || payload.format !== CLAIM_FORMAT ||
      Object.keys(payload).some(key => !PAYLOAD_KEYS.has(key)) ||
      typeof payload.outputRef !== 'string' || !CAS_REF.test(payload.outputRef) ||
      (payload.drvRef !== undefined && (typeof payload.drvRef !== 'string' || !CAS_REF.test(payload.drvRef))) ||
      (payload.steps !== undefined && (typeof payload.steps !== 'string' || !CAS_REF.test(payload.steps) || payload.kind === 'audit')) ||
      (payload.runtime !== undefined && (typeof payload.runtime !== 'string' || payload.runtime.length === 0 || payload.runtime.length > 256)) ||
      (payload.notes !== undefined && (typeof payload.notes !== 'string' || payload.notes.length > 4096))) {
    throw new Error('CLAIM_INVALID')
  }
  if (payload.kind === 'audit') {
    if (payload.verdict !== 'approved' && payload.verdict !== 'revoked') throw new Error('CLAIM_INVALID')
  } else if (!isDerivationClaimKind(payload.kind) || payload.drvRef === undefined || payload.runtime === undefined || payload.verdict !== undefined) {
    throw new Error('CLAIM_INVALID')
  }
  return `${CLAIM_DOMAIN}${canonicalJson(payload as unknown as JsonValue)}`
}

/** Sign a claim. The payload is copied, so later mutation of the input cannot change the claim. */
export async function signClaim<K extends ClaimKind>(
  payload: Omit<ClaimPayload<K>, 'format'>,
  signer: string,
  privateKey: SigningPrivateKey,
): Promise<SignedClaim<K>> {
  if (!SIGNING_KEY_HEX.test(signer)) throw new Error('CLAIM_SIGNER_INVALID')
  const full = structuredClone({ ...payload, format: CLAIM_FORMAT }) as ClaimPayload<K>
  const message = utf8(canonicalClaimMessage(full))
  const signature = bytesToHex(new Uint8Array(await signMLDSA65(privateKey, new Uint8Array(new Uint8Array(message)))))
  const signed = { payload: full, signer, signature }
  if (!verifyClaim(signed)) throw new Error('CLAIM_SIGNER_KEY_MISMATCH')
  return signed
}

/** Verify a claim's signature (and kind, when given). Never throws. */
export function verifyClaim(claim: SignedClaim, kind?: ClaimKind): claim is SignedClaim {
  try {
    if (claim === null || typeof claim !== 'object') return false
    if (kind !== undefined && claim.payload.kind !== kind) return false
    if (typeof claim.signer !== 'string' || !SIGNING_KEY_HEX.test(claim.signer) || typeof claim.signature !== 'string' || !SIGNATURE_HEX.test(claim.signature)) return false
    return verifyMLDSA65Sync(hexToBytes(claim.signer), utf8(canonicalClaimMessage(claim.payload)), hexToBytes(claim.signature))
  } catch { return false }
}

/**
 * Stable claim identity: `sha256("chronolog/claim-id/v1:" ‖ signer ‖ ":" ‖ message)` (hex). Two
 * signers of the same statement make two claims. `chronolog/builders` computes the same id.
 */
export function claimId(claim: Pick<SignedClaim, 'payload' | 'signer'>): string {
  return bytesToHex(sha256Sync(utf8(`${CLAIM_ID_DOMAIN}${claim.signer}:${canonicalClaimMessage(claim.payload)}`)))
}

/** The computation a derivation claim asserts. */
export function claimComputation(claim: SignedClaim): ComputationResult {
  const { drvRef, outputRef, runtime } = claim.payload
  if (drvRef === undefined || runtime === undefined) throw new Error('CLAIM_NOT_A_DERIVATION')
  return { drvRef, outputRef, runtime }
}

/**
 * A challenge (the `$builders` `challenge` action): the challenger re-derived `drvRef` and got
 * `recomputedOutput`, not the claim's `claimedOutput`. The operation author is the challenger.
 */
export interface DerivationChallenge {
  readonly action: 'challenge'
  readonly drvRef: string
  readonly claimedOutput: string
  readonly recomputedOutput: string
  readonly challenger: string
  readonly claim: SignedClaim
}

export function createDerivationChallenge(claim: SignedClaim, recomputedOutput: string, challenger: string): DerivationChallenge {
  if (!verifyClaim(claim) || claim.payload.kind === 'audit') throw new Error('CHALLENGE_CLAIM_INVALID')
  if (!CAS_REF.test(recomputedOutput) || recomputedOutput === claim.payload.outputRef) throw new Error('CHALLENGE_OUTPUT_INVALID')
  if (!SIGNING_KEY_HEX.test(challenger) || challenger === claim.signer) throw new Error('CHALLENGE_CHALLENGER_INVALID')
  return {
    action: 'challenge', drvRef: claim.payload.drvRef!, claimedOutput: claim.payload.outputRef, recomputedOutput, challenger,
    claim: structuredClone(claim),
  }
}

export type ReplayPartition = 'log' | 'public'

/** Public replays certify control state. Whole-log replays certify application state. */
export function replayClaimKind(partition: ReplayPartition): 'state' | 'control' {
  return partition === 'public' ? 'control' : 'state'
}
