import { bytesToHex, concatBytes, hexToBytes, utf8 } from './bytes.js'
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

// Principal IDs use a raw ASCII prefix, without hashDomain's length and separator.
const PRINCIPAL_PREFIX = utf8('chronolog/principal/v1')

export function principalIdSync(pubKeyBytes: Uint8Array): Uint8Array {
  return sha256TwoSync(PRINCIPAL_PREFIX, pubKeyBytes)
}

export function principalIdHexSync(pubKeyBytes: Uint8Array): string {
  return bytesToHex(principalIdSync(pubKeyBytes))
}

const PRINCIPAL_IDS = new Map<string, string>()

/** `principalIdHexSync` of a key given as hex, hashed once per key: folds and authority hooks ask for the same few authors again and again. */
export function principalIdOfKeyHex(keyHex: string): string {
  let id = PRINCIPAL_IDS.get(keyHex)
  if (id === undefined) {
    if (PRINCIPAL_IDS.size >= 1 << 14) PRINCIPAL_IDS.clear()
    PRINCIPAL_IDS.set(keyHex, id = principalIdHexSync(hexToBytes(keyHex)))
  }
  return id
}
