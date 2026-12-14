import { perfCount, sha256, sha256Sync } from '@chronolog/canonical'
import { mldsa65ForgetSeed, mldsa65KeyExpansions, mldsa65PublicKey, mldsa65Sign, mldsa65Verify, mldsa65VerifyMu } from './mldsa65.js'
export { installMLDSA65Module, mldsa65ForgetKeys } from './mldsa65.js'

import { concatBytes, utf8 } from './bytes.js'
import { ProtocolError, protocolInvariant } from './errors.js'
import { MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, MLDSA65_SEED_BYTES } from './standard-constants.js'
export { MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, MLDSA65_SEED_BYTES } from './standard-constants.js'

/** Chronolog has one signature scheme; there is no algorithm negotiation or classical fallback. */
export const SIGNING_ALGORITHM = 'ML-DSA-65' as const
/** FIPS 204 external ML-DSA context, in addition to each record's signed purpose/domain. */
export const SIGNING_CONTEXT = 'chronolog/ML-DSA-65/v1'
const signingContext = utf8(SIGNING_CONTEXT)

const PUBLIC_KEY_HEX_LEN = MLDSA65_PUBLIC_KEY_BYTES * 2
const SIGNATURE_HEX_LEN = MLDSA65_SIGNATURE_BYTES * 2
const validPublicKeyHexCache = new Set<string>()

function isLowerHexExact(value: string, expectedLength: number): boolean {
  if (value.length !== expectedLength) return false
  for (let i = 0; i < expectedLength; i++) {
    const c = value.charCodeAt(i)
    if (!((c >= 48 && c <= 57) || (c >= 97 && c <= 102))) return false
  }
  return true
}

export function isSigningPublicKeyHex(value: unknown): value is string {
  if (typeof value !== 'string' || value.length !== PUBLIC_KEY_HEX_LEN) return false
  if (validPublicKeyHexCache.has(value)) return true
  if (!isLowerHexExact(value, PUBLIC_KEY_HEX_LEN)) return false
  if (validPublicKeyHexCache.size >= 2048) validPublicKeyHexCache.clear()
  validPublicKeyHexCache.add(value)
  return true
}
export function isSignatureHex(value: unknown): value is string {
  return typeof value === 'string' && isLowerHexExact(value, SIGNATURE_HEX_LEN)
}

export const DOMAINS = {
  transaction: 'chronolog/transaction-core/v1',
  materializedLog: 'chronolog/materialized-log/v1',
  publication: 'chronolog/publication/v1',
  snapshotBundle: 'chronolog/snapshot-bundle/v6',
} as const
export type ProtocolDomain = (typeof DOMAINS)[keyof typeof DOMAINS]

export function domainSeparatedBytes(domain: ProtocolDomain, payload: Uint8Array): Uint8Array {
  return concatBytes(utf8(domain), Uint8Array.of(0), payload)
}
export async function hashDomain(domain: ProtocolDomain, payload: Uint8Array): Promise<Uint8Array> {
  return sha256(domainSeparatedBytes(domain, payload))
}

/**
 * Opaque signing capability. Methods execute in the owning module, so separately bundled
 * authority, signals and session packages can use one handle without sharing private bytes.
 * Sign always applies Chronolog's fixed FIPS 204 context; no caller-selected scheme exists.
 */
export interface SigningPrivateKey {
  readonly algorithm: 'ML-DSA-65'
  readonly type: 'private'
  readonly extractable: boolean
  sign(message: Uint8Array): Uint8Array
  publicKey(): Uint8Array
  exportSeed(): Uint8Array
  destroy(): void
}
export interface SigningKeyPair {
  readonly publicKey: Uint8Array
  readonly privateKey: SigningPrivateKey
  readonly publicKeyBytes: Uint8Array
}

function assertPrivateKey(key: SigningPrivateKey): void {
  protocolInvariant(typeof key === 'object' && key !== null && key.algorithm === SIGNING_ALGORITHM &&
    key.type === 'private' && typeof key.sign === 'function' && typeof key.publicKey === 'function' &&
    typeof key.exportSeed === 'function' && typeof key.destroy === 'function', 'INVALID_KEY', 'Invalid ML-DSA-65 private key')
}

export async function generateSigningKeyPair(extractable = true): Promise<SigningKeyPair> {
  const seed = globalThis.crypto.getRandomValues(new Uint8Array(MLDSA65_SEED_BYTES))
  try {
    const privateKey = await importSigningPrivateKey(seed, extractable)
    const publicKeyBytes = privateKey.publicKey()
    return { privateKey, publicKey: publicKeyBytes.slice(), publicKeyBytes }
  } finally {
    seed.fill(0)
  }
}
export async function importSigningPublicKey(raw: Uint8Array): Promise<Uint8Array> {
  protocolInvariant(raw.length === MLDSA65_PUBLIC_KEY_BYTES, 'INVALID_KEY', 'ML-DSA-65 public key must contain 1952 bytes')
  return Uint8Array.from(raw)
}
export async function importSigningPrivateKey(seed: Uint8Array, extractable = true): Promise<SigningPrivateKey> {
  protocolInvariant(seed.length === MLDSA65_SEED_BYTES, 'INVALID_KEY', 'ML-DSA-65 private seed must contain 32 bytes')
  const captured = Uint8Array.from(seed)
  const publicKey = mldsa65PublicKey(captured)
  let alive = true
  const requireAlive = () => protocolInvariant(alive, 'INVALID_KEY', 'Invalid ML-DSA-65 private key')
  return Object.freeze({
    algorithm: SIGNING_ALGORITHM,
    type: 'private' as const,
    extractable,
    sign(message: Uint8Array): Uint8Array {
      requireAlive()
      return hedgedSign(captured, message)
    },
    publicKey(): Uint8Array { requireAlive(); return publicKey.slice() },
    exportSeed(): Uint8Array {
      requireAlive()
      protocolInvariant(extractable, 'INVALID_KEY', 'ML-DSA-65 private key is not extractable')
      return captured.slice()
    },
    destroy(): void {
      alive = false
      mldsa65ForgetSeed(captured)
      captured.fill(0)
    },
  })
}
export async function exportSigningPrivateKey(privateKey: SigningPrivateKey): Promise<Uint8Array> {
  assertPrivateKey(privateKey)
  return privateKey.exportSeed()
}
export function signingPublicKey(privateKey: SigningPrivateKey): Uint8Array {
  assertPrivateKey(privateKey)
  return privateKey.publicKey()
}
/** Erase the library-owned private material and invalidate this key handle in every consumer. */
export function destroySigningPrivateKey(privateKey: SigningPrivateKey): void {
  assertPrivateKey(privateKey)
  privateKey.destroy()
}

/** Hedged FIPS 204 signing: fresh randomness for every signature, using the external API. */
export async function signMLDSA65(privateKey: SigningPrivateKey, message: Uint8Array): Promise<Uint8Array> {
  assertPrivateKey(privateKey)
  const start = perfNow()
  try { return privateKey.sign(message) }
  catch { throw new ProtocolError('INVALID_KEY', 'Unable to sign with ML-DSA-65 key') }
  finally { countMLDSA65('sign', message, start) }
}
const perfNow: () => number = typeof globalThis.performance?.now === 'function' ? () => globalThis.performance.now() : () => Date.now()
/**
 * The protocol purpose of a signed message, for the `mldsa65.*` perf counters: the first
 * `chronolog/...` domain string within its first 64 bytes (every Chronolog signed message starts with
 * its domain, raw or as the first CBOR string), else `other`.
 */
function signedPurpose(message: Uint8Array): string {
  const end = Math.min(message.length, 64)
  for (let i = 0; i + 10 <= end; i++) {
    if (message[i] !== 0x63 || message[i + 1] !== 0x68 || message[i + 9] !== 0x2f) continue // 'ch' ... '/'
    let j = i
    while (j < message.length && j - i < 48) {
      const c = message[j]!
      if (!((c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c === 0x2f || c === 0x2d || c === 0x5f || c === 0x2e)) break
      j++
    }
    let out = ''
    for (let k = i; k < j; k++) out += String.fromCharCode(message[k]!)
    // A CBOR-embedded domain runs into the next item's header byte: end it at its version
    const versioned = /^chronolog\/[a-z0-9/_.-]*?\/v\d+/u.exec(out)
    if (versioned !== null) return versioned[0]
    if (out.startsWith('chronolog/')) return out
  }
  return 'other'
}
/** Count an ML-DSA-65 operation and its time, in total and by purpose (`mldsa65.sign`, `mldsa65.sign:chronolog/fact/v1`, `.ms`). */
function countMLDSA65(op: 'sign' | 'verify' | 'memo', message: Uint8Array, start: number): void {
  const name = `mldsa65.${op}`
  const purpose = `${name}:${signedPurpose(message)}`
  perfCount(name); perfCount(purpose)
  if (op !== 'memo') { const ms = perfNow() - start; perfCount(`${name}.ms`, ms); perfCount(`${purpose}.ms`, ms) }
}
/**
 * Hedged FIPS 204 signing with fresh randomness. The module keeps the expanded keys of the seeds it
 * signs with (a long-lived identity signs many times; expanding a key costs about a third of a
 * signature) and counts each expansion, reported here as `mldsa65.keygen`.
 */
function hedgedSign(seed: Uint8Array, message: Uint8Array): Uint8Array {
  const before = mldsa65KeyExpansions()
  const rnd = globalThis.crypto.getRandomValues(new Uint8Array(32))
  try { return mldsa65Sign(seed, message, signingContext, rnd) }
  finally {
    rnd.fill(0)
    countExpansions(before)
  }
}
function countExpansions(before: number): void {
  const expanded = (mldsa65KeyExpansions() - before) >>> 0
  if (expanded > 0) perfCount('mldsa65.keygen', expanded)
}
export function signMLDSA65Sync(seed: Uint8Array, message: Uint8Array): Uint8Array {
  protocolInvariant(seed.length === MLDSA65_SEED_BYTES, 'INVALID_KEY', 'ML-DSA-65 private seed must contain 32 bytes')
  const start = perfNow()
  try { return hedgedSign(seed, message) }
  finally { countMLDSA65('sign', message, start) }
}
export function mldsa65PublicKeyFromSeedSync(seed: Uint8Array): Uint8Array {
  protocolInvariant(seed.length === MLDSA65_SEED_BYTES, 'INVALID_KEY', 'ML-DSA-65 private seed must contain 32 bytes')
  perfCount('mldsa65.keygen')
  return mldsa65PublicKey(seed)
}
export async function signDomain(domain: ProtocolDomain, payload: Uint8Array, privateKey: SigningPrivateKey): Promise<Uint8Array> {
  return signMLDSA65(privateKey, domainSeparatedBytes(domain, payload))
}

// Fixed-size digest cache keys keep large PQ keys/signatures from multiplying cache memory.
const VERIFY_MEMO_ENTRIES = 4096
/** How many signature verdicts the memo keeps: receipts taken beyond this many are forgotten again. */
export const MLDSA65_VERIFY_MEMO_ENTRIES = VERIFY_MEMO_ENTRIES
const verifyMemo = new Map<string, boolean>()
function memoKey(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): string {
  const digest = sha256Sync(concatBytes(publicKey, signature, sha256Sync(message)))
  let out = ''
  for (const byte of digest) out += byte.toString(16).padStart(2, '0')
  return out
}
export function clearMLDSA65Memo(): void { verifyMemo.clear() }

let receipts: string[] | null = null
/**
 * Run `fn`, collecting a receipt for each ML-DSA-65 signature it accepted: a digest of the key, the
 * signature and the message (never the message itself). A front tier that checks signatures before
 * a service (a stateless edge Worker in front of a page's Durable Object) hands the receipts to the
 * tier behind it, which takes them with `acceptMLDSA65Receipts` and so does not check those
 * signatures again. Synchronous only: receipts of work `fn` leaves pending are not collected.
 */
export function collectMLDSA65Receipts<T>(fn: () => T): { readonly value: T; readonly receipts: readonly string[] } {
  const outer = receipts
  const mine: string[] = []
  receipts = mine
  try {
    return { value: fn(), receipts: mine }
  } finally {
    receipts = outer
  }
}

/**
 * Take receipts (`collectMLDSA65Receipts`) as checked signatures. Only over a channel the receiving
 * tier controls end to end: a receipt asserts a signature verified, so one from anyone else would let
 * them forge any signature. Malformed receipts are ignored.
 */
export function acceptMLDSA65Receipts(list: readonly string[]): number {
  let taken = 0
  for (const r of list.slice(0, VERIFY_MEMO_ENTRIES)) {
    if (!/^[0-9a-f]{64}$/u.test(r)) continue
    verifyMemo.delete(r); verifyMemo.set(r, true)
    taken += 1
  }
  while (verifyMemo.size > VERIFY_MEMO_ENTRIES) verifyMemo.delete(verifyMemo.keys().next().value!)
  return taken
}

/** The one deterministic signature acceptance rule used by every host, reducer and replica. */
export function verifyMLDSA65Sync(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.length !== MLDSA65_PUBLIC_KEY_BYTES || signature.length !== MLDSA65_SIGNATURE_BYTES) return false
  const key = memoKey(publicKey, message, signature)
  const known = verifyMemo.get(key)
  if (known !== undefined) {
    verifyMemo.delete(key); verifyMemo.set(key, known)
    countMLDSA65('memo', message, 0)
    if (known) receipts?.push(key)
    return known
  }
  const start = perfNow()
  const before = mldsa65KeyExpansions()
  const ok = mldsa65Verify(publicKey, message, signature, signingContext)
  countExpansions(before)
  countMLDSA65('verify', message, start)
  if (ok) receipts?.push(key)
  verifyMemo.set(key, ok)
  if (verifyMemo.size > VERIFY_MEMO_ENTRIES) verifyMemo.delete(verifyMemo.keys().next().value!)
  return ok
}
/**
 * FIPS 204 verification of a 64-byte message representative µ (no context or message applied here):
 * only `verifyMLDSA65Representative` of `@chronolog/crypto` uses it, alongside a preimage binding.
 */
export function verifyMLDSA65MuSync(publicKey: Uint8Array, mu: Uint8Array, signature: Uint8Array): boolean {
  const start = perfNow()
  try { return mldsa65VerifyMu(publicKey, mu, signature) }
  finally {
    perfCount('mldsa65.verify'); perfCount('mldsa65.verify:mu')
    perfCount('mldsa65.verify.ms', perfNow() - start)
  }
}
export async function verifyMLDSA65(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): Promise<boolean> {
  return verifyMLDSA65Sync(publicKey, message, signature)
}
export async function prewarmMLDSA65(items: Iterable<{ readonly publicKey: Uint8Array; readonly message: Uint8Array; readonly signature: Uint8Array }>): Promise<void> {
  for (const item of items) verifyMLDSA65Sync(item.publicKey, item.message, item.signature)
}
export async function verifyDomain(domain: ProtocolDomain, payload: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): Promise<boolean> {
  return verifyMLDSA65(publicKey, domainSeparatedBytes(domain, payload), signature)
}
