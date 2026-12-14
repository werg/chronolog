/** Shared deterministic values; the pinned compiler supplies the same primitive port. */
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from './json.js'
export const EFFECT_CANONICAL_LIMITS = Object.freeze({ maxBytes: 65_536, maxNodes: 65_536, maxDepth: 32 })

export function effectCanonical(value: JsonValue): string {
  return canonicalJson(value, EFFECT_CANONICAL_LIMITS)
}
export function effectHash(domain: string, value: JsonValue): string {
  return bytesToHex(sha256Sync(utf8('chronolog/effects/v1/' + domain + ':' + effectCanonical(value))))
}
