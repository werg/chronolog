import { bytesToHex, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyBinding, verifyMLDSA65Representative } from '@chronolog/crypto'
import { canonicalJson } from '@chronolog/protocol'
import type { FuelMeter } from './wasm-sandbox.js'
import type { SequenceAuthentication } from './sequence-proof.js'

export interface SequenceSignatureRow {
  readonly operationId: string
  readonly publicKey: string
  readonly mu: string
  readonly signature: string
}
export interface SequenceExternalAuthentication {
  readonly format: 'chronolog-sequence-external-auth/v1'
  readonly authentication: SequenceAuthentication
  readonly bindingsRoot: string
}
export const MAX_SEQUENCE_SIGNATURE_BYTES = 3 * 1024 * 1024
const hex = (value: unknown, length: number): value is string => typeof value === 'string' && value.length === 2 * length && /^[0-9a-f]*$/u.test(value)

/** Copy, strictly bound and normalize untrusted table inputs before any crypto or caching. */
export function normalizeSequenceSignatures(raw: unknown): readonly SequenceSignatureRow[] {
  if (!Array.isArray(raw) || raw.length > 256) throw new Error('SEQUENCE_SIGNATURE_TABLE_INVALID')
  return raw.map((v: unknown, i) => {
    if (v === null || typeof v !== 'object' || Array.isArray(v)) throw new Error('SEQUENCE_SIGNATURE_TABLE_INVALID')
    const r = v as Record<string, unknown>
    if (Object.keys(r).length !== 4 || !hex(r.operationId, 32) || !hex(r.publicKey, 1952) || !hex(r.mu, 64) || !hex(r.signature, 3309) ||
        (i > 0 && (raw[i - 1] as SequenceSignatureRow).operationId >= r.operationId)) throw new Error('SEQUENCE_SIGNATURE_TABLE_INVALID')
    return { operationId: r.operationId, publicKey: r.publicKey, mu: r.mu, signature: r.signature }
  })
}

/** This checks the disclosed half only. The caller must independently verify the exact
 * external-auth journal under its distinct locally pinned preimage-proof image. */
export function verifySequenceSignatures(statement: SequenceExternalAuthentication, rows: readonly SequenceSignatureRow[], fuel: FuelMeter): SequenceAuthentication {
  const a = statement.authentication
  if (statement.format !== 'chronolog-sequence-external-auth/v1' || a?.format !== 'chronolog-sequence-auth/v1' ||
      !Array.isArray(a.coverage) || a.coverage.length !== rows.length || rows.some((r, i) => r.operationId !== a.coverage[i])) throw new Error('SEQUENCE_SIGNATURE_COVERAGE_MISMATCH')
  const bindings = rows.map(r => [r.operationId, bytesToHex(mldsa65PublicKeyBinding(hexToBytes(r.publicKey))), r.mu])
  const domain = utf8('chronolog/sequence-external-bindings/v1'), body = utf8(canonicalJson(bindings))
  const bytes = new Uint8Array(4 + domain.length + 1 + body.length)
  new DataView(bytes.buffer).setUint32(0, domain.length)
  bytes.set(domain, 4); bytes.set(body, 5 + domain.length)
  if (bytesToHex(sha256Sync(bytes)) !== statement.bindingsRoot) throw new Error('SEQUENCE_SIGNATURE_BINDINGS_MISMATCH')
  for (const r of rows) {
    // Same deterministic native-signature charge as the reducer crypto bridge.
    fuel.charge(20)
    if (!verifyMLDSA65Representative(hexToBytes(r.publicKey), hexToBytes(r.mu), hexToBytes(r.signature))) throw new Error('SEQUENCE_SIGNATURE_INVALID')
  }
  return a
}
