import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js'

import { utf8 } from './bytes.js'
import { finePerfTimers, perfCount, perfNow } from './perf.js'

type NativeHash = { update(bytes: Uint8Array | string): NativeHash; digest(): Uint8Array }
type NativeCrypto = { createHash(algorithm: 'sha256'): NativeHash }

/**
 * Node's OpenSSL SHA-256 (SHA-NI / AVX2: ~1 GB/s vs ~90 MB/s for portable JS), resolved synchronously via
 * `process.getBuiltinModule` so browser/WASM bundles never import `node:crypto` and keep the portable path.
 */
const nativeCrypto: NativeCrypto | null = (() => {
  try {
    const proc = (globalThis as { process?: { getBuiltinModule?: (id: string) => unknown } }).process
    const mod = proc?.getBuiltinModule?.('node:crypto') as NativeCrypto | undefined
    return mod && typeof mod.createHash === 'function' ? mod : null
  } catch {
    return null
  }
})()

/** Whether SHA-256 runs natively here, synchronously (Node's OpenSSL): faster than any batch of WebCrypto calls. */
export function hasNativeSha256(): boolean {
  return nativeCrypto !== null
}

/** Below this size the portable hasher wins (native call overhead dominates); measured crossover ~512-1024 B. */
const NATIVE_MIN_BYTES = 768

function toPlainBytes(digest: Uint8Array): Uint8Array {
  return digest.constructor === Uint8Array ? digest : new Uint8Array(digest.buffer, digest.byteOffset, digest.byteLength)
}

/** Synchronous hashing for synchronous SQL engine callbacks on native and WASM. */
export function sha256Sync(bytes: Uint8Array): Uint8Array {
  perfCount('sha256Sync')
  perfCount('sha256Sync.bytes', bytes.length)
  const start = finePerfTimers() ? perfNow() : -1
  try {
    if (nativeCrypto !== null && bytes.length >= NATIVE_MIN_BYTES) {
      return toPlainBytes(nativeCrypto.createHash('sha256').update(bytes).digest())
    }
    return nobleSha256(bytes)
  } finally { if (start >= 0) perfCount('sha256Sync.ms', perfNow() - start) }
}

/** Synchronous two-chunk SHA-256 without concatenating/copying the payload. */
export function sha256TwoSync(first: Uint8Array, second: Uint8Array): Uint8Array {
  perfCount('sha256Sync')
  perfCount('sha256Sync.bytes', first.length + second.length)
  const start = finePerfTimers() ? perfNow() : -1
  try {
    if (nativeCrypto !== null && first.length + second.length >= NATIVE_MIN_BYTES) {
      return toPlainBytes(nativeCrypto.createHash('sha256').update(first).update(second).digest())
    }
    return nobleSha256.create().update(first).update(second).digest()
  } finally { if (start >= 0) perfCount('sha256Sync.ms', perfNow() - start) }
}

export function createSha256(): { update(bytes: Uint8Array | string): ReturnType<typeof createSha256>; digest(): Uint8Array } {
  if (nativeCrypto !== null) {
    const hash = nativeCrypto.createHash('sha256')
    const writer = {
      update(bytes: Uint8Array | string) { hash.update(typeof bytes === 'string' ? utf8(bytes) : bytes); return writer },
      digest() { return toPlainBytes(hash.digest()) },
    }
    return writer
  }
  const hash = nobleSha256.create()
  const writer = {
    update(bytes: Uint8Array | string) { hash.update(typeof bytes === 'string' ? utf8(bytes) : bytes); return writer },
    digest() { return hash.digest() },
  }
  return writer
}
