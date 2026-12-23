import { bytesToHex, concatBytes, hexToBytes, utf8 } from './bytes.js'
import { encodeCanonicalCbor } from './cbor.js'
import { hasNativeSha256, sha256TwoSync } from './sync-hash.js'
import { finePerfTimers, perfCount, perfNow } from './perf.js'

export const HASH_DOMAINS = Object.freeze({
  transaction: 'chronolog/transaction',
  schema: 'chronolog/schema',
  executionManifest: 'chronolog/execution-manifest',
  queryResult: 'chronolog/query-result',
  expectation: 'chronolog/expectation',
  module: 'chronolog/module',
  entropy: 'chronolog/entropy',
  platformObject: 'chronolog/platform-object',
  genesis: 'chronolog/genesis/v1',
  forkOrigin: 'chronolog/fork-origin/v1',
  fork: 'chronolog/fork/v1',
  op: 'chronolog/op/v1',
  envelope: 'chronolog/envelope/v1',
  state: 'chronolog/state/v4',
  partitionState: 'chronolog/partition-state/v1',
  domainHeader: 'chronolog/domain-header/v1',
  executionFrontier: 'chronolog/execution-frontier/v1',
  inputFrontier: 'chronolog/input-frontier/v1',
  topic: 'chronolog/topic/v2',
  cas: 'chronolog/cas/v1',
  history: 'chronolog/history/v2',
  partitionHistory: 'chronolog/partition-history/v1',
  revision: 'chronolog/revision/v1',
  interpretation: 'chronolog/interpretation/v1',
} as const)

export type HashDomainKey = keyof typeof HASH_DOMAINS

const DOMAIN_PREFIXES: Readonly<Record<HashDomainKey, Uint8Array>> = Object.freeze(
  Object.fromEntries(
    (Object.keys(HASH_DOMAINS) as HashDomainKey[]).map(key => {
      const name = utf8(HASH_DOMAINS[key])
      const prefix = new Uint8Array(4 + name.length + 1)
      new DataView(prefix.buffer).setUint32(0, name.length, false)
      prefix.set(name, 4)
      prefix[4 + name.length] = 0
      return [key, prefix]
    }),
  ) as Record<HashDomainKey, Uint8Array>,
)

function bufferSource(value: Uint8Array): ArrayBuffer {
  if (value.byteOffset === 0 && value.byteLength === value.buffer.byteLength && value.buffer instanceof ArrayBuffer) {
    return value.buffer
  }
  return new Uint8Array(value).buffer
}

export function domainSeparatedBytes(domain: HashDomainKey, payload: Uint8Array): Uint8Array {
  return concatBytes(DOMAIN_PREFIXES[domain], payload)
}

export async function sha256(payload: Uint8Array): Promise<Uint8Array> {
  perfCount('sha256Async')
  perfCount('sha256Async.bytes', payload.length)
  const start = finePerfTimers() ? perfNow() : -1
  try { return new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', bufferSource(payload))) }
  finally { if (start >= 0) perfCount('sha256Async.ms', perfNow() - start) }
}

export function hashDomainSync(domain: HashDomainKey, payload: Uint8Array): Uint8Array {
  return sha256TwoSync(DOMAIN_PREFIXES[domain], payload)
}

/** Digests in flight at once in one `hashDomainMany` batch. */
const HASH_MANY_PARALLEL = 256

/**
 * `hashDomainSync(domain, payload)` of each payload, the same bytes, hashed in one batch where it
 * is fastest. Where SHA-256 runs natively and synchronously (Node) each is hashed so. Elsewhere,
 * with WebCrypto (browsers), the batch's digests run in parallel, HASH_MANY_PARALLEL at a time;
 * the portable JavaScript hasher is 5-10 times slower there on nodes of 4 KB or more. `webCrypto`
 * forces (true) or forbids (false) WebCrypto. The caller's buffers are copied before it returns, never kept.
 */
export async function hashDomainMany(domain: HashDomainKey, payloads: readonly Uint8Array[], options: { readonly webCrypto?: boolean } = {}): Promise<Uint8Array[]> {
  const subtle = globalThis.crypto?.subtle
  if (options.webCrypto === false || subtle === undefined || (options.webCrypto === undefined && hasNativeSha256())) {
    return payloads.map(payload => hashDomainSync(domain, payload))
  }
  perfCount('sha256Many')
  // Private prefixed copies of every payload, before the first await: what is hashed is what the
  // caller passed, whatever it writes while the batch runs
  const joined = payloads.map(payload => {
    perfCount('sha256Many.bytes', payload.length)
    return domainSeparatedBytes(domain, payload)
  })
  const out = new Array<Uint8Array>(payloads.length)
  const start = finePerfTimers() ? perfNow() : -1
  try {
    for (let at = 0; at < joined.length; at += HASH_MANY_PARALLEL) {
      await Promise.all(joined.slice(at, at + HASH_MANY_PARALLEL).map(async (bytes, index) => {
        out[at + index] = new Uint8Array(await subtle.digest('SHA-256', bytes as Uint8Array<ArrayBuffer>))
      }))
    }
  } finally { if (start >= 0) perfCount('sha256Many.ms', perfNow() - start) }
  return out
}

/** The one kind of signature so far. */
export const KEY_SCHEME = 'ml-dsa-65'
const ID_LABEL = utf8('chronolog/principal/v2')
/** What stands before a key of this kind in what its id is the hash of. */
const ID_HEAD = concatBytes(ID_LABEL, encodeCanonicalCbor([KEY_SCHEME, new Uint8Array(1952)]).slice(0, -1952))

/** The id of whoever signs (docs/ENTRY_FORMAT.md §4): it covers the scheme's name, so one id never stands for two kinds of signature. */
export function authorId(scheme: string, key: Uint8Array): Uint8Array {
  return scheme === KEY_SCHEME && key.length === 1952 ? sha256TwoSync(ID_HEAD, key) : sha256TwoSync(ID_LABEL, encodeCanonicalCbor([scheme, key]))
}

export const principalIdSync = (pubKeyBytes: Uint8Array): Uint8Array => authorId(KEY_SCHEME, pubKeyBytes)

/** The id of a signing key, and a key itself, both in hex. Whoever compares one with the other, or looks one up by the other, makes a mistake that the compiler sees. */
export type PrincipalId = string & { readonly [KEY_FORM]: 'id' }
export type KeyHex = string & { readonly [KEY_FORM]: 'key' }
declare const KEY_FORM: unique symbol

export function principalIdHexSync(pubKeyBytes: Uint8Array): PrincipalId {
  return bytesToHex(principalIdSync(pubKeyBytes)) as PrincipalId
}

const PRINCIPAL_IDS = new Map<string, PrincipalId>()

/** Whether `value` is written as the id of a key. */
export function isPrincipalId(value: unknown): value is PrincipalId {
  return typeof value === 'string' && /^[0-9a-f]{64}$/u.test(value)
}

/**
 * The id of a key, or the id itself: whoever names somebody may use either. Anything else has the id of nobody. A key is hashed
 * once: folds ask for the same few authors again and again.
 */
export function principalOf(keyOrId: string): PrincipalId {
  if (keyOrId.length === 64) return keyOrId as PrincipalId
  let id = PRINCIPAL_IDS.get(keyOrId)
  if (id === undefined) {
    if (!/^(?:[0-9a-f]{2})+$/u.test(keyOrId)) return '0'.repeat(64) as PrincipalId
    if (PRINCIPAL_IDS.size >= 1 << 14) PRINCIPAL_IDS.clear()
    PRINCIPAL_IDS.set(keyOrId, id = principalIdHexSync(hexToBytes(keyOrId)))
  }
  return id
}
