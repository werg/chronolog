/**
 * Per-operation cost of Chronolog's signature and channel primitives, for docs/PQC_AT_SCALE.md.
 *
 *   nice -n 5 pnpm tsx bench/mldsa.bench.ts [--rounds 7] [--ms 1500] [--json out.json]
 *
 * Each row runs `--rounds` rounds of at least `--ms` milliseconds and reports the median
 * microseconds per operation (and the spread of the rounds). Rows:
 *
 * - Chronolog's implementation (`mldsa65.ts`, the RustCrypto ml-dsa wasm module): public key from a
 *   seed, `signMLDSA65Sync` (expanded key held), verification with the key held and with a new key
 *   every call, and a `verifyMLDSA65Sync` memo hit.
 * - noble post-quantum 0.7.1 (the implementation Chronolog used before, now its differential
 *   reference): keygen, sign with the expanded key held, verify.
 * - `node:crypto` ML-DSA-65 (OpenSSL 3.5; Node >= 24.7), with the FIPS 204 context Chronolog uses,
 *   checked to interoperate both ways. WebCrypto `ML-DSA-65` when the runtime has it.
 * - What the alternatives cost instead: SHA-256 of a fact-sized message, HMAC-SHA256 and
 *   AES-256-GCM of a frame, ML-KEM-768 keygen/encapsulate/decapsulate (a link handshake).
 */
// First: this run's temporary files (its tools' included) live in an owned run directory
import '../tools/lib/contain-tmp.mjs'
import { createHash, createHmac, createCipheriv, randomBytes } from 'node:crypto'
import { performance } from 'node:perf_hooks'
import { writeFile } from 'node:fs/promises'
import os from 'node:os'
import { ml_dsa65 } from '../packages/protocol/node_modules/@noble/post-quantum/ml-dsa.js'
import { ml_kem768 } from '../packages/protocol/node_modules/@noble/post-quantum/ml-kem.js'
import { SIGNING_CONTEXT, signMLDSA65Sync, verifyMLDSA65Sync, mldsa65PublicKeyFromSeedSync } from '../packages/protocol/src/primitives.js'
import { mldsa65ForgetKeys, mldsa65Verify } from '../packages/protocol/src/mldsa65.js'

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 && process.argv[i + 1] !== undefined ? process.argv[i + 1]! : fallback
}
const ROUNDS = Number(arg('rounds', '7'))
const MIN_MS = Number(arg('ms', '1500'))
const jsonOut = process.argv.includes('--json') ? arg('json', 'mldsa-results.json') : undefined

const ctx = new TextEncoder().encode(SIGNING_CONTEXT)
/** A fact-sized message (an operation core is a few hundred bytes). */
const message = randomBytes(512)
const frame = randomBytes(1024)

interface Row { name: string; medianUs: number; minUs: number; maxUs: number; opsPerSec: number }
const rows: Row[] = []

async function measure(name: string, op: (i: number) => unknown | Promise<unknown>, isAsync = false): Promise<void> {
  // Warm up (JIT, caches)
  const warmEnd = performance.now() + Math.min(300, MIN_MS)
  for (let i = 0; performance.now() < warmEnd; i++) isAsync ? await op(i) : op(i)
  const perOp: number[] = []
  for (let r = 0; r < ROUNDS; r++) {
    let n = 0
    const start = performance.now()
    let t = start
    while (t - start < MIN_MS) {
      if (isAsync) await op(n)
      else op(n)
      n++
      if ((n & 3) === 0 || n < 8) t = performance.now()
    }
    t = performance.now()
    perOp.push(((t - start) * 1000) / n)
  }
  perOp.sort((a, b) => a - b)
  const median = perOp[Math.floor(perOp.length / 2)]!
  const row = { name, medianUs: round(median), minUs: round(perOp[0]!), maxUs: round(perOp.at(-1)!), opsPerSec: Math.round(1e6 / median) }
  rows.push(row)
  console.log(`${name.padEnd(58)} ${String(row.medianUs).padStart(10)} us  (${row.minUs}..${row.maxUs})  ${row.opsPerSec}/s`)
}
const round = (x: number) => (x >= 100 ? Math.round(x) : Math.round(x * 100) / 100)

console.log(`node ${process.version} openssl ${process.versions.openssl} ${os.cpus()[0]?.model} load ${os.loadavg().map(x => x.toFixed(1)).join(' ')}`)
console.log(`rounds ${ROUNDS} x >= ${MIN_MS} ms; median us/op (min..max of rounds)`)

// --- noble, as Chronolog uses it
const seed = randomBytes(32)
const publicKey = mldsa65PublicKeyFromSeedSync(seed)
const sig = signMLDSA65Sync(seed, message)
if (!verifyMLDSA65Sync(publicKey, message, sig)) throw new Error('round trip failed')
const nobleKeys = ml_dsa65.keygen(seed)
if (!ml_dsa65.verify(sig, message, publicKey, { context: ctx })) throw new Error('noble refused a Chronolog signature')

await measure('chronolog public key from seed (wasm)', () => mldsa65PublicKeyFromSeedSync(seed))
await measure('chronolog signMLDSA65Sync (wasm, expanded key held)', () => signMLDSA65Sync(seed, message))
await measure('chronolog verify (wasm, key held)', () => mldsa65Verify(publicKey, message, sig, ctx))
await measure('chronolog verify (wasm, key expanded every call)', () => { mldsa65ForgetKeys(); return mldsa65Verify(publicKey, message, sig, ctx) })
await measure('verifyMLDSA65Sync memo hit (sha256 of key+sig+msg)', () => verifyMLDSA65Sync(publicKey, message, sig))
await measure('noble keygen (from seed)', () => ml_dsa65.keygen(seed))
await measure('noble sign (expanded key held)', () => ml_dsa65.sign(message, nobleKeys.secretKey, { context: ctx }))
await measure('noble ml_dsa65.verify', () => ml_dsa65.verify(sig, message, publicKey, { context: ctx }))

// --- node:crypto
const nodeCrypto = await import('node:crypto')
let nativeOk = false
try {
  nodeCrypto.generateKeyPairSync('ml-dsa-65' as never)
  nativeOk = true
} catch { console.log('node:crypto ML-DSA-65: not available in this runtime') }
if (nativeOk) {
  // Import Chronolog's 32-byte seed and 1952-byte key as KeyObjects (raw formats, Node >= 24.7)
  const priv = nodeCrypto.createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: 'ml-dsa-65' } as never)
  const pub = nodeCrypto.createPublicKey({ key: Buffer.from(publicKey), format: 'raw-public', asymmetricKeyType: 'ml-dsa-65' } as never)
  const nsig = nodeCrypto.sign(null, message, { key: priv, context: ctx } as never)
  // Interoperability: native-signed verifies under noble, noble-signed under native
  if (!verifyMLDSA65Sync(publicKey, message, Uint8Array.from(nsig))) throw new Error('native signature refused by chronolog')
  if (!nodeCrypto.verify(null, message, { key: pub, context: ctx } as never, sig)) throw new Error('chronolog signature refused by native')
  const bad = Uint8Array.from(sig); bad[100] = bad[100]! ^ 1
  if (nodeCrypto.verify(null, message, { key: pub, context: ctx } as never, bad)) throw new Error('native accepted an altered signature')
  console.log('node:crypto ML-DSA-65 interoperates with chronolog (context, raw seed, raw public key)')
  await measure('node:crypto keygen (generateKeyPairSync)', () => nodeCrypto.generateKeyPairSync('ml-dsa-65' as never))
  await measure('node:crypto keygen from seed (createPrivateKey raw-seed)', () => nodeCrypto.createPrivateKey({ key: seed, format: 'raw-seed', asymmetricKeyType: 'ml-dsa-65' } as never))
  await measure('node:crypto sign (KeyObject held)', () => nodeCrypto.sign(null, message, { key: priv, context: ctx } as never))
  await measure('node:crypto verify (KeyObject held)', () => nodeCrypto.verify(null, message, { key: pub, context: ctx } as never, sig))
  await measure('node:crypto verify (key imported each call)', () => nodeCrypto.verify(null, message, { key: nodeCrypto.createPublicKey({ key: Buffer.from(publicKey), format: 'raw-public', asymmetricKeyType: 'ml-dsa-65' } as never), context: ctx } as never, sig))
  const subtle = globalThis.crypto.subtle
  try {
    const sk = await subtle.importKey('raw-seed' as never, seed as Uint8Array<ArrayBuffer>, { name: 'ML-DSA-65' } as never, false, ['sign'])
    const pk = await subtle.importKey('raw-public' as never, publicKey as Uint8Array<ArrayBuffer>, { name: 'ML-DSA-65' } as never, false, ['verify'])
    const alg = { name: 'ML-DSA-65', context: ctx } as never
    if (!await subtle.verify(alg, pk, sig as Uint8Array<ArrayBuffer>, message as Uint8Array<ArrayBuffer>)) throw new Error('WebCrypto refused a chronolog signature')
    await measure('WebCrypto (Node) sign, awaited', () => subtle.sign(alg, sk, message as Uint8Array<ArrayBuffer>), true)
    await measure('WebCrypto (Node) verify, awaited', () => subtle.verify(alg, pk, sig as Uint8Array<ArrayBuffer>, message as Uint8Array<ArrayBuffer>), true)
  } catch (e) { console.log(`WebCrypto ML-DSA-65: ${(e as Error).message}`) }
}

// --- what the alternatives cost
const hmacKey = randomBytes(32)
const aesKey = randomBytes(32)
await measure('SHA-256 of 512 B (node:crypto)', () => createHash('sha256').update(message).digest())
await measure('HMAC-SHA256 of 1 KiB (node:crypto)', () => createHmac('sha256', hmacKey).update(frame).digest())
await measure('AES-256-GCM seal 1 KiB (node:crypto)', i => {
  const iv = Buffer.alloc(12); iv.writeUInt32BE(i, 8)
  const c = createCipheriv('aes-256-gcm', aesKey, iv); c.update(frame); c.final(); return c.getAuthTag()
})
const kem = ml_kem768.keygen()
const enc = ml_kem768.encapsulate(kem.publicKey)
await measure('noble ML-KEM-768 keygen', () => ml_kem768.keygen())
await measure('noble ML-KEM-768 encapsulate', () => ml_kem768.encapsulate(kem.publicKey))
await measure('noble ML-KEM-768 decapsulate', () => ml_kem768.decapsulate(enc.cipherText, kem.secretKey))

if (jsonOut !== undefined) {
  await writeFile(jsonOut, JSON.stringify({ node: process.version, openssl: process.versions.openssl, cpu: os.cpus()[0]?.model, loadavg: os.loadavg(), rounds: ROUNDS, minMs: MIN_MS, rows }, null, 2))
}
