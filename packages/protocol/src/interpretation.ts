import { encodeCanonicalCbor, hashDomainSync } from '@chronolog/canonical'
import { bytesToHex } from './bytes.js'
import { canonicalJson, jsonToCbor, type JsonValue } from './json.js'

/**
 * Domain-bound commitments (`interpretation` hash domain) over typed semantic values, such as the
 * protocol step journal's.
 */
export const INTERPRETATION_LIMITS = Object.freeze({
  maxFacts: 262_144,
  maxImports: 4096,
  maxBytes: 64 * 1024 * 1024,
  maxNodes: 2_000_000,
  maxDepth: 64,
})

const REF = /^[0-9a-f]{64}$/u

export function assertInterpretationRef(value: unknown, label = 'reference'): asserts value is string {
  if (typeof value !== 'string' || !REF.test(value)) throw new Error(`INTERPRETATION_INVALID:${label}`)
}

/** The larger bounds are deliberate: an exact cut can contain hundreds of thousands of facts. */
export function canonicalInterpretationBytes(value: unknown): Uint8Array {
  canonicalJson(value as JsonValue, INTERPRETATION_LIMITS)
  return encodeCanonicalCbor(jsonToCbor(value as JsonValue, INTERPRETATION_LIMITS))
}

/** Domain-bound commitment for an explicitly typed semantic object. */
export function interpretationCommitment(kind: string, value: unknown): string {
  if (!/^[a-z][a-z0-9/-]{0,127}$/u.test(kind)) throw new Error('INTERPRETATION_INVALID:domain')
  return bytesToHex(hashDomainSync('interpretation', canonicalInterpretationBytes({ kind, value })))
}
