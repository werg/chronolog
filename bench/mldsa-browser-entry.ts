/** Browser half of `bench/mldsa-browser.mjs`: ML-DSA-65 availability and cost in a real page. */
import { ml_dsa65 } from '../packages/protocol/node_modules/@noble/post-quantum/ml-dsa.js'
import { SIGNING_CONTEXT, signMLDSA65Sync, verifyMLDSA65Sync, mldsa65PublicKeyFromSeedSync } from '../packages/protocol/src/primitives.js'
import { mldsa65ForgetKeys, mldsa65Verify } from '../packages/protocol/src/mldsa65.js'

type Row = { name: string; medianUs: number; minUs: number; maxUs: number }
declare global { interface Window { runBench(opts: { rounds: number; ms: number }): Promise<unknown> } }

window.runBench = async ({ rounds, ms }) => {
  const rows: Row[] = []
  const notes: string[] = []
  const measure = async (name: string, op: () => unknown, isAsync = false) => {
    const warm = performance.now() + 300
    while (performance.now() < warm) isAsync ? await op() : op()
    const per: number[] = []
    for (let r = 0; r < rounds; r++) {
      let n = 0
      const start = performance.now()
      while (performance.now() - start < ms) { isAsync ? await op() : op(); n++ }
      per.push(((performance.now() - start) * 1000) / n)
    }
    per.sort((a, b) => a - b)
    rows.push({ name, medianUs: Math.round(per[Math.floor(per.length / 2)]!), minUs: Math.round(per[0]!), maxUs: Math.round(per.at(-1)!) })
  }
  const ctx = new TextEncoder().encode(SIGNING_CONTEXT)
  const message = crypto.getRandomValues(new Uint8Array(512))
  const seed = crypto.getRandomValues(new Uint8Array(32))
  const publicKey = mldsa65PublicKeyFromSeedSync(seed)
  const sig = signMLDSA65Sync(seed, message)

  // WebCrypto ML-DSA-65 (WICG "Modern Algorithms in WebCrypto"): check, don't assume
  let webcrypto: string
  try {
    const sk = await crypto.subtle.importKey('raw-seed' as never, seed as Uint8Array<ArrayBuffer>, { name: 'ML-DSA-65' } as never, false, ['sign'])
    const pk = await crypto.subtle.importKey('raw-public' as never, publicKey as Uint8Array<ArrayBuffer>, { name: 'ML-DSA-65' } as never, false, ['verify'])
    const alg = { name: 'ML-DSA-65', context: ctx } as never
    const ok = await crypto.subtle.verify(alg, pk, sig as Uint8Array<ArrayBuffer>, message as Uint8Array<ArrayBuffer>)
    const wsig = new Uint8Array(await crypto.subtle.sign(alg, sk, message as Uint8Array<ArrayBuffer>))
    webcrypto = `available; verifies chronolog: ${ok}; chronolog verifies it: ${verifyMLDSA65Sync(publicKey, message, wsig)}`
    await measure('WebCrypto sign, awaited', () => crypto.subtle.sign(alg, sk, message as Uint8Array<ArrayBuffer>), true)
    await measure('WebCrypto verify, awaited', () => crypto.subtle.verify(alg, pk, sig as Uint8Array<ArrayBuffer>, message as Uint8Array<ArrayBuffer>), true)
  } catch (e) {
    try { await crypto.subtle.generateKey({ name: 'ML-DSA-65' } as never, false, ['sign', 'verify']); webcrypto = `generateKey works but import failed: ${(e as Error).message}` }
    catch (e2) { webcrypto = `unavailable: ${(e2 as Error).name}: ${(e2 as Error).message}` }
  }

  const nobleKeys = ml_dsa65.keygen(seed)
  if (!ml_dsa65.verify(sig, message, publicKey, { context: ctx })) throw new Error('noble refused a Chronolog signature')
  await measure('chronolog signMLDSA65Sync (wasm, key held)', () => signMLDSA65Sync(seed, message))
  await measure('chronolog verify (wasm, key held)', () => mldsa65Verify(publicKey, message, sig, ctx))
  await measure('chronolog verify (wasm, key expanded every call)', () => { mldsa65ForgetKeys(); return mldsa65Verify(publicKey, message, sig, ctx) })
  await measure('noble sign (expanded key held)', () => ml_dsa65.sign(message, nobleKeys.secretKey, { context: ctx }))
  await measure('noble ml_dsa65.verify', () => ml_dsa65.verify(sig, message, publicKey, { context: ctx }))
  return { userAgent: navigator.userAgent, hardwareConcurrency: navigator.hardwareConcurrency, webcrypto, notes, rows }
}
