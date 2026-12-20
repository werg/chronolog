/**
 * The standard proof verifier `chronolog/attest/quorum` (docs/VERIFIABLE_SHARING.md, Tier A;
 * rust/proof-verifiers, pinned as `ATTEST_QUORUM_CAS_REF`): a statement is attested when at least
 * `k` distinct eligible keys signed `ATTEST_DOMAIN ‖ statement` (ML-DSA-65, Chronolog's context).
 * The caller derives `eligible` from the log's authority and `k` from the log's declaration; the
 * program decides only whether the attestations meet them.
 */
import { concatBytes, encodeCanonicalCbor, utf8, type CborValue } from '@chronolog/canonical'
import { ATTEST_QUORUM_CAS_REF } from './attest-quorum-artifact.js'
import { runPinnedProgram, type PinnedProgram, type PinnedProgramOptions } from './pinned-program.js'

/** The domain prefix of an attested message. */
export const ATTEST_DOMAIN = 'chronolog/attest/v1'

/** What a key signs to attest `statement`. */
export function attestationMessage(statement: Uint8Array): Uint8Array {
  return concatBytes(utf8(ATTEST_DOMAIN), statement)
}

export interface Attestation { readonly key: Uint8Array; readonly signature: Uint8Array }

export interface AttestationQuorum {
  readonly format: 'chronolog-attest-quorum/v1'
  /** SHA-256 of the statement, hex. */
  readonly statement: string
  readonly k: number
  /** SHA-256 of each signer's key, hex, ascending. */
  readonly signers: readonly string[]
}

const ATTEST_QUORUM: PinnedProgram = {
  code: 'ATTEST_QUORUM', casRef: ATTEST_QUORUM_CAS_REF,
  embedded: () => import(/*! @chronolog-lazy */ './attest-quorum-wasm.js').then(m => m.ATTEST_QUORUM_WASM_BASE64),
}

/**
 * Whether `attestations` attest `statement` with at least `k` distinct signers among `eligible`.
 * Throws `ATTEST_QUORUM_REFUSED:<reason>` (`invalid_signature`, `ineligible_signer`,
 * `duplicate_signer`, `quorum_not_met`, ...): one bad attestation refuses the set.
 */
export async function verifyAttestationQuorum(input: {
  readonly statement: Uint8Array
  readonly k: number
  readonly eligible: readonly Uint8Array[]
  readonly attestations: readonly Attestation[]
}, options: PinnedProgramOptions = {}): Promise<AttestationQuorum> {
  if (!Number.isSafeInteger(input.k) || input.k < 1) throw new Error('ATTEST_QUORUM_REFUSED:k_invalid')
  const request = encodeCanonicalCbor(new Map<string, CborValue>([
    ['statement', input.statement],
    ['k', BigInt(input.k)],
    ['eligible', [...input.eligible]],
    ['attestations', input.attestations.map(a => new Map<string, CborValue>([['key', a.key], ['signature', a.signature]]))],
  ]))
  const result = JSON.parse(new TextDecoder().decode(await runPinnedProgram(ATTEST_QUORUM, request, options))) as AttestationQuorum
  if (result.format !== 'chronolog-attest-quorum/v1' || result.k !== input.k) throw new Error('ATTEST_QUORUM_RESULT_INVALID')
  return result
}
