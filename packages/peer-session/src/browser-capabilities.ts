import { probeIndexedDbBytesStore } from '@chronolog/records/indexeddb-browser'

export interface BrowserCapabilityReport {
  readonly secureContext: boolean
  readonly dedicatedWorker: boolean
  readonly sharedWorker: boolean
  readonly indexedDb: { readonly supported: boolean; readonly writable: boolean }
  readonly webLocks: boolean
  readonly crypto: { readonly mldsa65: boolean; readonly mlkem: boolean }
  readonly wasm: boolean
  readonly events: { readonly supported: boolean; readonly backend: 'indexeddb' | null; readonly reason?: string }
  readonly sql: { readonly apiEligible: boolean; readonly qualified: boolean; readonly reason: string }
}

async function mldsa65(): Promise<boolean> {
  const { generateSigningKeyPair, signMLDSA65, verifyMLDSA65, destroySigningPrivateKey } = await import('@chronolog/protocol')
  try {
    const pair = await generateSigningKeyPair(false)
    try {
      const message = Uint8Array.of(1, 2, 3)
      return await verifyMLDSA65(pair.publicKeyBytes, message, await signMLDSA65(pair.privateKey, message))
    } finally { destroySigningPrivateKey(pair.privateKey) }
  } catch { return false }
}
async function mlkem(): Promise<boolean> {
  const { generateMlKemKeyPair, hpkeSealBase, hpkeOpenBase } = await import('@chronolog/crypto')
  try {
    const pair = generateMlKemKeyPair()
    try {
      const message = Uint8Array.of(1, 2, 3), context = new TextEncoder().encode('chronolog/browser-capability')
      const box = await hpkeSealBase(pair.publicKey, message, context, context)
      const plain = await hpkeOpenBase(pair.secretKey, pair.publicKey, box.encapsulatedKey, box.ciphertext, context, context)
      return plain.length === message.length && plain.every((b, i) => b === message[i])
    } finally { pair.secretKey.fill(0) }
  } catch { return false }
}

/**
 * Explicit scratch-only probe for an owning dedicated Worker.
 * Chronolog uses multi-tab IndexedDB + WASM sqlite-cas (no OPFS sync handles or exclusive storage locks).
 */
export async function probeBrowserCapabilities(): Promise<BrowserCapabilityReport> {
  const secureContext = globalThis.isSecureContext === true
  const dedicatedWorker = typeof document === 'undefined' && typeof self !== 'undefined' &&
    typeof (self as { postMessage?: unknown }).postMessage === 'function'
  const sharedWorker = typeof document === 'undefined' && typeof self !== 'undefined' && 'onconnect' in self
  const ownerWorker = dedicatedWorker || sharedWorker
  const webLocks = typeof navigator !== 'undefined' && typeof navigator.locks?.request === 'function'
  const indexedSupported = typeof indexedDB !== 'undefined'
  const wasm = typeof WebAssembly !== 'undefined'

  const [ed, x] = await Promise.all([mldsa65(), mlkem()])
  let idbWritable = false, reason: string | undefined
  try {
    if (indexedSupported) idbWritable = await probeIndexedDbBytesStore()
  } catch (error) {
    reason = error instanceof Error ? error.name + ': ' + error.message : String(error)
  }
  const backend = reason === undefined && idbWritable ? 'indexeddb' : null
  const supported = secureContext && ownerWorker && ed && x && backend !== null
  const unavailable = reason ?? (!secureContext ? 'Secure context required' : !ownerWorker ? 'Dedicated owner Worker required'
    : !ed || !x ? 'Required post-quantum cryptography unavailable'
    : !idbWritable ? 'Writable IndexedDB is required for device and application storage' : undefined)
  const eligible = ownerWorker && wasm && idbWritable
  return {
    secureContext, dedicatedWorker, sharedWorker, indexedDb: { supported: indexedSupported, writable: idbWritable },
    webLocks, crypto: { mldsa65: ed, mlkem: x }, wasm,
    events: { supported, backend: supported ? backend : null, ...(supported ? {} : { reason: unavailable ?? 'Event prerequisites unavailable' }) },
    sql: {
      apiEligible: eligible,
      qualified: eligible,
      reason: eligible
        ? 'SQLite-CAS WASM over multi-tab IndexedDB is supported'
        : 'SQLite-CAS requires a Worker, WebAssembly, and writable IndexedDB',
    },
  }
}
