import { perfCount, sha256, sha256Sync } from '@chronolog/canonical'
import * as ed from '@noble/ed25519'
import { sha512 } from '@noble/hashes/sha512'

import { concatBytes, utf8 } from './bytes.js'
import { ProtocolError, protocolInvariant } from './errors.js'

export const DOMAINS = {
  transaction: 'chronolog/transaction-core/v1',
  materializedLog: 'chronolog/materialized-log/v1',
  publication: 'chronolog/publication/v1',
  /** Seal of a snapshot bundle (v4, see `@chronolog/peer-session` snapshot-codec.ts). */
  snapshotBundle: 'chronolog/snapshot-bundle/v5',
} as const

export type ProtocolDomain = (typeof DOMAINS)[keyof typeof DOMAINS]

export function domainSeparatedBytes(domain: ProtocolDomain, payload: Uint8Array): Uint8Array {
  return concatBytes(utf8(domain), Uint8Array.of(0), payload)
}

export async function hashDomain(domain: ProtocolDomain, payload: Uint8Array): Promise<Uint8Array> {
  return sha256(domainSeparatedBytes(domain, payload))
}

export interface Ed25519KeyPair {
  readonly publicKey: CryptoKey
  readonly privateKey: CryptoKey
  readonly publicKeyBytes: Uint8Array
}

const ED25519: AlgorithmIdentifier = { name: 'Ed25519' }

function bufferSource(value: Uint8Array): ArrayBuffer {
  return Uint8Array.from(value).buffer
}

export async function generateEd25519KeyPair(extractable = true): Promise<Ed25519KeyPair> {
  const pair = await globalThis.crypto.subtle.generateKey(ED25519, extractable, ['sign', 'verify']) as CryptoKeyPair
  const publicKeyBytes = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', pair.publicKey))
  return { publicKey: pair.publicKey, privateKey: pair.privateKey, publicKeyBytes }
}

export async function importEd25519PublicKey(raw: Uint8Array): Promise<CryptoKey> {
  protocolInvariant(raw.length === 32, 'INVALID_KEY', 'Ed25519 public key must contain 32 bytes')
  try {
    return await globalThis.crypto.subtle.importKey('raw', bufferSource(raw), ED25519, true, ['verify'])
  } catch {
    throw new ProtocolError('INVALID_KEY', 'Unable to import Ed25519 public key')
  }
}

export async function importEd25519PrivateKey(pkcs8: Uint8Array, extractable = true): Promise<CryptoKey> {
  try {
    return await globalThis.crypto.subtle.importKey('pkcs8', bufferSource(pkcs8), ED25519, extractable, ['sign'])
  } catch {
    throw new ProtocolError('INVALID_KEY', 'Unable to import Ed25519 private key')
  }
}

export async function exportEd25519PrivateKey(privateKey: CryptoKey): Promise<Uint8Array> {
  try {
    return new Uint8Array(await globalThis.crypto.subtle.exportKey('pkcs8', privateKey))
  } catch {
    throw new ProtocolError('INVALID_KEY', 'Ed25519 private key is not extractable')
  }
}

export async function signDomain(
  domain: ProtocolDomain,
  payload: Uint8Array,
  privateKey: CryptoKey,
): Promise<Uint8Array> {
  perfCount('ed25519.sign')
  try {
    const signature = await globalThis.crypto.subtle.sign(ED25519, privateKey, bufferSource(domainSeparatedBytes(domain, payload)))
    return new Uint8Array(signature)
  } catch {
    throw new ProtocolError('INVALID_KEY', 'Unable to sign with Ed25519 key')
  }
}

ed.hashes.sha512 = (message: Uint8Array) => sha512(message) as Uint8Array<ArrayBuffer>

const ED_P = (1n << 255n) - 19n
const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n

/** Canonical encodings of the eight points of small order (the 8-torsion subgroup). */
const SMALL_ORDER_ENCODINGS = new Set([
  '0000000000000000000000000000000000000000000000000000000000000000',
  '0000000000000000000000000000000000000000000000000000000000000080',
  '0100000000000000000000000000000000000000000000000000000000000000',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
  '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
  'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa',
  'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
])

function littleEndian(bytes: Uint8Array): bigint {
  let n = 0n
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]!)
  return n
}

/** RFC 8032 canonical point encoding: `y < p`, and no sign bit on the two points with `x = 0`. */
function canonicalPointEncoding(encoded: Uint8Array): boolean {
  const sign = (encoded[31]! & 0x80) !== 0
  const masked = Uint8Array.from(encoded)
  masked[31]! &= 0x7f
  const y = littleEndian(masked)
  if (y >= ED_P) return false
  return !(sign && (y === 1n || y === ED_P - 1n))
}

/**
 * The deterministic prechecks of Chronolog's Ed25519 rule, decided on the bytes alone before any
 * backend runs: 32-byte key, 64-byte signature, `S < L`, canonical encodings of `A` and `R`, and
 * neither `A` nor `R` one of the eight small-order points.
 */
export function ed25519Precheck(publicKey: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.length !== 32 || signature.length !== 64) return false
  if (littleEndian(signature.subarray(32)) >= ED_L) return false
  const r = signature.subarray(0, 32)
  if (!canonicalPointEncoding(publicKey) || !canonicalPointEncoding(r)) return false
  return !SMALL_ORDER_ENCODINGS.has(bytesToHexLower(publicKey)) && !SMALL_ORDER_ENCODINGS.has(bytesToHexLower(r))
}

function bytesToHexLower(bytes: Uint8Array): string {
  let out = ''
  for (const b of bytes) out += b.toString(16).padStart(2, '0')
  return out
}

/** Cofactorless group equation `[S]B = R + [k]A` (prechecked inputs), in pure JS (noble points). */
function verifyEquationSync(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  try {
    const A = ed.Point.fromBytes(publicKey, false)
    const R = ed.Point.fromBytes(signature.subarray(0, 32), false)
    const s = littleEndian(signature.subarray(32))
    const k = littleEndian(sha512(concatBytes(signature.subarray(0, 32), publicKey, message))) % ED_L
    const SB = ed.Point.BASE.multiply(s, false)
    return SB.equals(R.add(A.multiply(k, false)))
  } catch {
    return false
  }
}

/** Results of the Ed25519 rule by (key, signature, message SHA-256): the rule is a pure function. */
const VERIFY_MEMO_ENTRIES = 16_384
const verifyMemo = new Map<string, boolean>()

function memoKey(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): string {
  return bytesToHexLower(publicKey) + bytesToHexLower(signature) + bytesToHexLower(sha256Sync(message))
}

function remember(key: string, ok: boolean): boolean {
  verifyMemo.set(key, ok)
  if (verifyMemo.size > VERIFY_MEMO_ENTRIES) verifyMemo.delete(verifyMemo.keys().next().value!)
  return ok
}

function recalled(key: string): boolean | undefined {
  const known = verifyMemo.get(key)
  if (known !== undefined) {
    verifyMemo.delete(key)
    verifyMemo.set(key, known)
    perfCount('ed25519.memo')
  }
  return known
}

/** Forget remembered Ed25519 results (benches measuring first verifications; tests). */
export function clearEd25519Memo(): void { verifyMemo.clear() }

/**
 * Chronolog's single Ed25519 verification rule (CRDT contract, "Signatures"): the RFC 8032
 * prechecks of `ed25519Precheck`, then the cofactorless equation `[S]B = R + [k]A` with
 * `k = SHA-512(R || A || M) mod L`. Every correct cofactorless verifier (noble, BoringSSL,
 * NSS/HACL*, OpenSSL, Apple, workerd) gives the same answer on prechecked inputs, because what
 * remains is exact group arithmetic; `ed25519-vectors.test.ts` and
 * `tools/test-ed25519-differential.mjs` check that on the Wycheproof and "Taming the many EdDSAs"
 * vectors. Synchronous callers (the kernel, reducers' `chronolog:crypto`) read results that
 * `verifyEd25519` / `prewarmEd25519` computed on the platform, and compute a miss in pure JS.
 */
export function verifyEd25519Sync(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (!ed25519Precheck(publicKey, signature)) return false
  const key = memoKey(publicKey, message, signature)
  const known = recalled(key)
  if (known !== undefined) return known
  perfCount('ed25519.verify')
  perfCount('ed25519.verify.js')
  return remember(key, verifyEquationSync(publicKey, message, signature))
}

/** Platform Ed25519 (WebCrypto), detected once with a known-good signature; null when absent. */
let platform: Promise<boolean> | null = null
const platformKeys = new Map<string, Promise<CryptoKey | null>>()
const PLATFORM_KEYS = 4096

const PROBE = {
  publicKey: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
  signature: 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b',
}

function hexToBytesLower(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16)
  return out
}

function platformKey(publicKey: Uint8Array): Promise<CryptoKey | null> {
  const hex = bytesToHexLower(publicKey)
  let key = platformKeys.get(hex)
  if (key === undefined) {
    key = globalThis.crypto.subtle.importKey('raw', bufferSource(publicKey), ED25519, false, ['verify']).then(k => k, () => null)
    platformKeys.set(hex, key)
    if (platformKeys.size > PLATFORM_KEYS) platformKeys.delete(platformKeys.keys().next().value!)
  }
  return key
}

/** Whether this runtime has a working WebCrypto Ed25519 verifier (decided once). */
export function hasPlatformEd25519(): Promise<boolean> {
  platform ??= (async () => {
    try {
      if (globalThis.crypto?.subtle === undefined) return false
      const key = await globalThis.crypto.subtle.importKey('raw', bufferSource(hexToBytesLower(PROBE.publicKey)), ED25519, false, ['verify'])
      const sig = hexToBytesLower(PROBE.signature)
      const good = await globalThis.crypto.subtle.verify(ED25519, key, bufferSource(sig), new Uint8Array(0))
      sig[0]! ^= 1
      const bad = await globalThis.crypto.subtle.verify(ED25519, key, bufferSource(sig), new Uint8Array(0))
      return good && !bad
    } catch {
      return false
    }
  })()
  return platform
}

/** One verification on the platform backend (prechecked inputs); null when it cannot run. */
async function verifyOnPlatform(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean | null> {
  if (!await hasPlatformEd25519()) return null
  const key = await platformKey(publicKey)
  if (key === null) return false
  try {
    return await globalThis.crypto.subtle.verify(ED25519, key, bufferSource(signature), bufferSource(message))
  } catch {
    return false
  }
}

/** The Ed25519 rule on the raw bytes, async: the platform verifier when present, else pure JS. */
async function verifyEd25519Bytes(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
  if (!ed25519Precheck(publicKey, signature)) return false
  const key = memoKey(publicKey, message, signature)
  const known = recalled(key)
  if (known !== undefined) return known
  const onPlatform = await verifyOnPlatform(publicKey, message, signature)
  perfCount('ed25519.verify')
  if (onPlatform !== null) { perfCount('ed25519.verify.platform'); return remember(key, onPlatform) }
  perfCount('ed25519.verify.js')
  return remember(key, verifyEquationSync(publicKey, message, signature))
}

/**
 * Verify many signatures concurrently ahead of synchronous use (a merge batch: operation
 * signatures, attestations, checkpoint evidence), so the kernel and reducers find the results.
 * Same rule and results as `verifyEd25519Sync`.
 */
export async function prewarmEd25519(items: Iterable<{ readonly publicKey: Uint8Array; readonly message: Uint8Array; readonly signature: Uint8Array }>): Promise<void> {
  const work: Promise<boolean>[] = []
  for (const item of items) {
    work.push(verifyEd25519Bytes(item.publicKey, item.message, item.signature))
    if (work.length >= 256) await Promise.all(work.splice(0))
  }
  await Promise.all(work)
}

/** Raw public key bytes per imported verification `CryptoKey` (one export per key object). */
const rawKeys = new WeakMap<CryptoKey, Promise<Uint8Array | null>>()
function rawPublicKey(key: CryptoKey): Promise<Uint8Array | null> {
  let raw = rawKeys.get(key)
  if (raw === undefined) {
    raw = globalThis.crypto.subtle.exportKey('raw', key).then(buf => new Uint8Array(buf), () => null)
    rawKeys.set(key, raw)
  }
  return raw
}

/**
 * The Ed25519 rule, async (platform verifier when available). Also accepts an extractable
 * `CryptoKey` (a non-extractable key cannot be verified and returns false).
 */
export async function verifyEd25519(
  publicKey: CryptoKey | Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  const raw = publicKey instanceof Uint8Array ? publicKey : await rawPublicKey(publicKey)
  return raw !== null && verifyEd25519Bytes(raw, message, signature)
}

export async function verifyDomain(
  domain: ProtocolDomain,
  payload: Uint8Array,
  signature: Uint8Array,
  publicKey: CryptoKey | Uint8Array,
): Promise<boolean> {
  return verifyEd25519(publicKey, domainSeparatedBytes(domain, payload), signature)
}
