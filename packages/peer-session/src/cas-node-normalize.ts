import { equalBytes } from '@chronolog/canonical'
import {
  CAS_TRANSFER_MAX_INFLATED_BYTES,
  computeCasHash,
  decodeCasBody,
  decodeCasNode,
  encodeCasNode,
  hashCasNode,
  isCompressedCasBody,
} from '@chronolog/records'

const HEX32 = /^[0-9a-f]{64}$/u

export interface MirrorCasNode {
  readonly hash: string
  readonly bytes: Uint8Array
}

/**
 * Verify raw, pre-encoded or compressed (`encodeCasBody`) CAS node bytes against expectedHash and
 * return canonical CasNode bytes. A compressed body is inflated within `maxBytes` and checked by
 * the hash of what it inflates to; `budget.inflated` totals one transfer's inflated bytes.
 */
export function normalizeVerifiedCasNode(
  expectedHash: string, raw: Uint8Array, maxBytes = 4 * 1024 * 1024,
  budget: { inflated: number; readonly max?: number } = { inflated: 0 },
): Uint8Array | null {
  if (!HEX32.test(expectedHash)) return null
  if (raw.byteLength > maxBytes + 65_536) return null
  if (isCompressedCasBody(raw)) {
    let plain: Uint8Array | null = null
    try { plain = decodeCasBody(raw, maxBytes + 65_536) } catch { /* maybe a bare leaf that looks like a frame */ }
    if (plain !== null) {
      budget.inflated += plain.byteLength
      if (budget.inflated > (budget.max ?? CAS_TRANSFER_MAX_INFLATED_BYTES)) return null
      if (hashCasNode(plain) === expectedHash) return normalizeVerifiedCasNode(expectedHash, plain, maxBytes)
    }
  }
  if (hashCasNode(raw) === expectedHash) {
    try {
      const node = decodeCasNode(raw)
      if (!equalBytes(encodeCasNode(node.bytes, node.links), raw)) return null
      return raw.slice()
    } catch {
      return null
    }
  }
  if (raw.byteLength <= maxBytes && computeCasHash(raw, []) === expectedHash) {
    return encodeCasNode(raw, [])
  }
  return null
}
