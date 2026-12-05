/** Deterministic host primitive port; the pinned compiler supplies the same domains via crypto. */
import { bytesToHex, hashDomainSync, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from './v2.js'
export { utf8, canonicalJson }
export function authorityHash(value: JsonValue): string {
  return bytesToHex(hashDomainSync('authorityCommand', utf8(canonicalJson(value))))
}
