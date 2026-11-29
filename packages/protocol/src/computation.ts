import { bytesToHex, hexToBytes, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from './v2.js'
import { verifyEd25519Sync } from './primitives.js'

export interface ComputationResult {
  readonly drvRef: string
  readonly outputRef: string
  readonly runtime: string
}

/** One signature envelope for deterministic builds and state checkpoints. Trust remains purpose-specific. */
export interface ComputationAttestationPayload<K extends 'build' | 'checkpoint' = 'build' | 'checkpoint'> extends ComputationResult {
  readonly format: 'chronolog-attestation/v1'
  readonly kind: K
  readonly context?: JsonValue
}

export interface SignedComputationAttestation<K extends 'build' | 'checkpoint' = 'build' | 'checkpoint'> {
  readonly payload: ComputationAttestationPayload<K>
  readonly signer: string
  readonly signature: string
}

export function canonicalComputationAttestationMessage(payload: ComputationAttestationPayload): string {
  if (payload.format !== 'chronolog-attestation/v1' || (payload.kind !== 'build' && payload.kind !== 'checkpoint') ||
    !/^cas:sha256-[0-9a-f]{64}$/u.test(payload.drvRef) || !/^cas:sha256-[0-9a-f]{64}$/u.test(payload.outputRef) ||
    typeof payload.runtime !== 'string' || payload.runtime.length === 0 || payload.runtime.length > 256) {
    throw new Error('COMPUTATION_ATTESTATION_INVALID')
  }
  return `chronolog/attestation/v1:${canonicalJson(payload as unknown as JsonValue)}`
}

export async function signComputationAttestation<K extends 'build' | 'checkpoint'>(
  payload: Omit<ComputationAttestationPayload<K>, 'format'>,
  signer: string,
  privateKey: CryptoKey,
): Promise<SignedComputationAttestation<K>> {
  if (!/^[0-9a-f]{64}$/u.test(signer)) throw new Error('COMPUTATION_SIGNER_INVALID')
  const full: ComputationAttestationPayload<K> = structuredClone({ ...payload, format: 'chronolog-attestation/v1' })
  const message = utf8(canonicalComputationAttestationMessage(full))
  const signature = bytesToHex(new Uint8Array(await crypto.subtle.sign('Ed25519', privateKey, new Uint8Array(message))))
  const signed = { payload: full, signer, signature }
  if (!verifyComputationAttestation(signed)) throw new Error('COMPUTATION_SIGNER_KEY_MISMATCH')
  return signed
}

export function verifyComputationAttestation(attestation: SignedComputationAttestation, kind?: 'build' | 'checkpoint'): boolean {
  try {
    if (kind !== undefined && attestation.payload.kind !== kind) return false
    if (!/^[0-9a-f]{64}$/u.test(attestation.signer) || !/^[0-9a-f]{128}$/u.test(attestation.signature)) return false
    return verifyEd25519Sync(hexToBytes(attestation.signer), utf8(canonicalComputationAttestationMessage(attestation.payload)), hexToBytes(attestation.signature))
  } catch { return false }
}
