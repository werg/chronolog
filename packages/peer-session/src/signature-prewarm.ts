/**
 * Pre-verify, asynchronously and in parallel, the Ed25519 signatures a merge batch will make the
 * kernel and the std reducers check synchronously: host attestations in `$admission` updates, host
 * passes carried by ops, and checkpoint signatures in admission evidence. Results land in `verifyEd25519Sync`'s memo (the
 * same rule; the platform verifier when the runtime has one), so the synchronous checks find
 * them. A candidate that the reducer never checks only costs one wasted verification; a check
 * with no pre-verified result computes it in pure JS. Results never depend on prewarming.
 */
import { canonicalAdmissionCheckpointMessage, hostAttestationMessage, type AdmissionCheckpointPayload, type AdmissionEvidence, type HostAttestationPayload } from '@chronolog/authority'
import { hexToBytes } from '@chronolog/canonical'
import { decodeSignedOperation, decodeTrustedOperationCore, prewarmEd25519, utf8 } from '@chronolog/protocol'

const HEX32 = /^[0-9a-f]{64}$/u
const HEX64 = /^[0-9a-f]{128}$/u

type Candidate = { readonly publicKey: Uint8Array; readonly message: Uint8Array; readonly signature: Uint8Array }

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

/** Signature candidates of `publicOps` (raw signed ops) and `evidence`, for `hostKeys`. */
export function reducerSignatureCandidates(publicOps: readonly Uint8Array[], evidence: readonly AdmissionEvidence[], hostKeys: readonly string[]): Candidate[] {
  const out: Candidate[] = []
  const keys = hostKeys.filter(k => HEX32.test(k)).map(hexToBytes)
  if (keys.length > 0) {
    for (const raw of publicOps) {
      let core: ReturnType<typeof decodeTrustedOperationCore>
      try { core = decodeTrustedOperationCore(decodeSignedOperation(raw).coreBytes) } catch { continue }
      // Member attestations in `$admission` updates, and the host pass an op carries itself.
      const atts: unknown[] = core.attestation === undefined ? [] : [core.attestation]
      for (const u of core.updates) if (u.topic === '$admission' && isRecord(u.input)) atts.push(u.input.attestation)
      for (const att of atts) {
        if (!isRecord(att) || typeof att.signature !== 'string' || !HEX64.test(att.signature) || !isRecord(att.payload)) continue
        let message: Uint8Array
        try { message = hostAttestationMessage(att.payload as HostAttestationPayload) } catch { continue }
        for (const publicKey of keys) out.push({ publicKey, message, signature: hexToBytes(att.signature) })
      }
    }
  }
  for (const ev of evidence) {
    if (!isRecord(ev) || !isRecord(ev.payload) || !isRecord(ev.data)) continue
    const data = ev.data
    const sigs = Array.isArray(data.signatures) ? data.signatures as unknown[] : [data]
    let message: Uint8Array
    try { message = utf8(canonicalAdmissionCheckpointMessage(ev.payload as unknown as AdmissionCheckpointPayload)) } catch { continue }
    for (const s of sigs) {
      if (!isRecord(s) || typeof s.signer !== 'string' || !HEX32.test(s.signer) || typeof s.signature !== 'string' || !HEX64.test(s.signature)) continue
      out.push({ publicKey: hexToBytes(s.signer), message, signature: hexToBytes(s.signature) })
    }
  }
  return out
}

export async function prewarmReducerSignatures(publicOps: readonly Uint8Array[], evidence: readonly AdmissionEvidence[], hostKeys: readonly string[]): Promise<void> {
  const candidates = reducerSignatureCandidates(publicOps, evidence, hostKeys)
  if (candidates.length > 0) await prewarmEd25519(candidates)
}
