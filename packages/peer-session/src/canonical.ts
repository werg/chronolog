/**
 * `@chronolog/peer-session/canonical`: Chronolog's canonical encoding and byte helpers, for pages
 * and programs that hash, sign or compare what the log stores without importing the whole session.
 */
export {
  sha256Sync,
  encodeCanonicalCbor,
  decodeCanonicalCbor,
  assertCanonicalCbor,
  DEFAULT_DECODE_LIMITS,
  CanonicalError,
  bytesToHex,
  hexToBytes,
  utf8,
  concatBytes,
  compareBytes,
  equalBytes,
  principalOf,
  compileWasm,
  compileWasmSync,
  instantiateWasm,
  AMOUNT,
  AMOUNTS,
  amount,
  amounts,
  stepBytes,
} from '@chronolog/canonical'
export type { CborValue, CborMapKey, DecodeLimits, KeyHex, Path, PrincipalId, Step } from '@chronolog/canonical'
