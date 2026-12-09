/**
 * ML-DSA-65 verification (FIPS 204 Algorithm 8) with the work that depends only on the public key
 * kept per key: the matrix A expanded from ρ (about half of a verification), tr = H(pk) and
 * NTT(t1·2^d). A verifier that sees the same keys again and again (every statement of one
 * sequencer, every fact of one author) checks each signature in well under half the time.
 *
 * The arithmetic is noble-post-quantum 0.7.1's `ml_dsa65.verify` (MIT, © 2024 Paul Miller,
 * https://github.com/paulmillr/noble-post-quantum), the verify path only, unchanged but for the
 * cache; its shared CRYSTALS helpers (NTT, bit coders, XOF) are imported from that package. It must
 * accept and refuse exactly what noble does: `mldsa65-verify.test.ts` checks it against noble on
 * valid, altered and malformed signatures, keys and messages.
 */
import { shake256 } from '@noble/hashes/sha3.js'
import { genCrystals, XOF128 } from '@noble/post-quantum/_crystals.js'
import { equalBytes, splitCoder, vecCoder } from '@noble/post-quantum/utils.js'
import { sha256Sync } from '@chronolog/canonical'

type Poly = Int32Array
/* eslint-disable @typescript-eslint/no-explicit-any, @typescript-eslint/no-unsafe-assignment, @typescript-eslint/no-unsafe-call, @typescript-eslint/no-unsafe-member-access, @typescript-eslint/no-unsafe-return, @typescript-eslint/no-unsafe-argument */

const N = 256
const Q = 8380417
const ROOT_OF_UNITY = 1753
const F = 8347681
const D = 13
// ML-DSA-65 (FIPS 204 Table 1)
const K = 6
const L = 5
const GAMMA1 = 2 ** 19
const GAMMA2 = Math.floor((Q - 1) / 32) | 0
const TAU = 49
const ETA = 4
const OMEGA = 55
const BETA = TAU * ETA
const C_TILDE_BYTES = 48
const TR_BYTES = 64
const CRH_BYTES = 64

const newPoly = (n: number): Poly => new Int32Array(n)
const crystals: any = genCrystals({ N, Q, F, ROOT_OF_UNITY, newPoly, isKyber: false, brvBits: 8 } as any)
const id = (n: number) => n
const polyCoder = (d: number, compress: (n: number) => number = id, verify: (n: number) => number = id) => crystals.bitsCoder(d, {
  encode: (i: number) => compress(verify(i)),
  decode: (i: number) => verify(compress(i)),
})
const polyAdd = (a: Poly, b: Poly): Poly => {
  for (let i = 0; i < a.length; i++) a[i] = crystals.mod(a[i]! + b[i]!)
  return a
}
const polySub = (a: Poly, b: Poly): Poly => {
  for (let i = 0; i < a.length; i++) a[i] = crystals.mod(a[i]! - b[i]!)
  return a
}
const polyShiftl = (p: Poly): Poly => {
  for (let i = 0; i < N; i++) p[i] = p[i]! << D
  return p
}
const polyChknorm = (p: Poly, B: number): boolean => {
  for (let i = 0; i < N; i++) if (Math.abs(crystals.smod(p[i])) >= B) return true
  return false
}
const MultiplyNTTs = (a: Poly, b: Poly): Poly => {
  const c = newPoly(N)
  for (let i = 0; i < a.length; i++) c[i] = crystals.mod(a[i]! * b[i]!)
  return c
}
function RejNTTPoly(xof: () => Uint8Array): Poly {
  const r = newPoly(N)
  for (let j = 0; j < N;) {
    const b = xof()
    if (b.length % 3) throw new Error('RejNTTPoly: unaligned block')
    for (let i = 0; j < N && i <= b.length - 3; i += 3) {
      const t = (b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16)) & 0x7fffff
      if (t < Q) r[j++] = t
    }
  }
  return r
}
const decompose = (r: number) => {
  const rPlus = crystals.mod(r)
  const r0 = crystals.smod(rPlus, 2 * GAMMA2) | 0
  if (rPlus - r0 === Q - 1) return { r1: 0 | 0, r0: (r0 - 1) | 0 }
  const r1 = Math.floor((rPlus - r0) / (2 * GAMMA2)) | 0
  return { r1, r0 }
}
const HINT_M = Math.floor((Q - 1) / (2 * GAMMA2))
const UseHint = (h: number, r: number): number => {
  const { r1, r0 } = decompose(r)
  if (h === 1) return r0 > 0 ? crystals.mod(r1 + 1, HINT_M) | 0 : crystals.mod(r1 - 1, HINT_M) | 0
  return r1 | 0
}
const hintCoder = {
  bytesLen: OMEGA + K,
  encode: (h: Poly[] | false) => {
    if (h === false) throw new Error('hint.encode: hint is false')
    const res = new Uint8Array(OMEGA + K)
    for (let i = 0, k = 0; i < K; i++) {
      for (let j = 0; j < N; j++) if (h[i]![j] !== 0) res[k++] = j
      res[OMEGA + i] = k
    }
    return res
  },
  decode: (buf: Uint8Array): Poly[] | false => {
    const h: Poly[] = []
    let k = 0
    for (let i = 0; i < K; i++) {
      const hi = newPoly(N)
      if (buf[OMEGA + i]! < k || buf[OMEGA + i]! > OMEGA) return false
      for (let j = k; j < buf[OMEGA + i]!; j++) {
        if (j > k && buf[j]! <= buf[j - 1]!) return false
        hi[buf[j]!] = 1
      }
      k = buf[OMEGA + i]!
      h.push(hi)
    }
    for (let j = k; j < OMEGA; j++) if (buf[j] !== 0) return false
    return h
  },
}
const T1Coder = polyCoder(10)
const ZCoder = polyCoder(GAMMA1 === 1 << 17 ? 18 : 20, (i: number) => crystals.smod(GAMMA1 - i))
const W1Coder = polyCoder(GAMMA2 === Math.floor((Q - 1) / 88) ? 6 : 4)
const W1Vec: any = vecCoder(W1Coder, K)
const publicCoder: any = splitCoder('publicKey', 32, vecCoder(T1Coder, K))
const sigCoder: any = splitCoder('signature', C_TILDE_BYTES, vecCoder(ZCoder, L), hintCoder as any)
const SampleInBall = (seed: Uint8Array): Poly => {
  const pre = newPoly(N)
  const s = shake256.create({}).update(seed)
  const buf = new Uint8Array(shake256.blockLen)
  s.xofInto(buf)
  const masks = buf.slice(0, 8)
  for (let i = N - TAU, pos = 8, maskPos = 0, maskBit = 0; i < N; i++) {
    let b = i + 1
    for (; b > i;) {
      b = buf[pos++]!
      if (pos < shake256.blockLen) continue
      s.xofInto(buf)
      pos = 0
    }
    pre[i] = pre[b]!
    pre[b] = 1 - (((masks[maskPos]! >> maskBit++) & 1) << 1)
    if (maskBit >= 8) {
      maskPos++
      maskBit = 0
    }
  }
  return pre
}
const polyUseHint = (u: Poly, h: Poly): Poly => {
  for (let i = 0; i < N; i++) u[i] = UseHint(h[i]!, u[i]!)
  return u
}

/** What verification needs of one public key, worked out once (never changed after). */
interface KeyWork {
  readonly tr: Uint8Array
  /** A[i][j], in NTT form. */
  readonly A: readonly (readonly Poly[])[]
  /** NTT(t1[i]·2^d). */
  readonly t1Ntt: readonly Poly[]
}
const KEY_CACHE_ENTRIES = 64
const keyCache = new Map<string, KeyWork>()

function keyWork(publicKey: Uint8Array): KeyWork {
  const digest = sha256Sync(publicKey)
  let key = ''
  for (const b of digest) key += b.toString(16).padStart(2, '0')
  const hit = keyCache.get(key)
  if (hit !== undefined) {
    keyCache.delete(key)
    keyCache.set(key, hit)
    return hit
  }
  const [rho, t1] = publicCoder.decode(publicKey) as [Uint8Array, Poly[]]
  const tr = shake256(publicKey, { dkLen: TR_BYTES })
  const A: Poly[][] = []
  const xof: any = XOF128(rho)
  for (let i = 0; i < K; i++) {
    const row: Poly[] = []
    for (let j = 0; j < L; j++) row.push(RejNTTPoly(xof.get(j, i)))
    A.push(row)
  }
  xof.clean()
  const t1Ntt = t1.map(p => crystals.NTT.encode(polyShiftl(p)) as Poly)
  const work = { tr, A, t1Ntt }
  keyCache.set(key, work)
  if (keyCache.size > KEY_CACHE_ENTRIES) keyCache.delete(keyCache.keys().next().value!)
  return work
}

/** Forget the per-key work (tests, and a host that wants its memory back). */
export function clearMLDSA65KeyCache(): void {
  keyCache.clear()
}

/**
 * `ml_dsa65.verify(signature, message, publicKey, { context })` of noble-post-quantum, with the
 * per-key work cached. Throws where noble throws (malformed key or context); callers treat a throw as
 * a refusal.
 */
export function verifyMLDSA65Cached(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array, context: Uint8Array): boolean {
  if (context.length > 255) throw new RangeError('context should be 255 bytes or less')
  const { tr, A, t1Ntt } = keyWork(publicKey)
  if (signature.length !== sigCoder.bytesLen) return false
  const [cTilde, z, h] = sigCoder.decode(signature) as [Uint8Array, Poly[], Poly[] | false]
  if (h === false) return false
  for (let i = 0; i < L; i++) if (polyChknorm(z[i]!, GAMMA1 - BETA)) return false
  // M' = 0 || |ctx| || ctx || M (FIPS 204 Algorithm 3)
  const mu = shake256.create({ dkLen: CRH_BYTES }).update(tr).update(new Uint8Array([0, context.length])).update(context).update(message).digest()
  const c = crystals.NTT.encode(SampleInBall(cTilde)) as Poly
  const zNtt = z.map(p => p.slice())
  for (let i = 0; i < L; i++) crystals.NTT.encode(zNtt[i])
  const wTick1: Poly[] = []
  for (let i = 0; i < K; i++) {
    const ct12d = MultiplyNTTs(t1Ntt[i]!, c)
    const Az = newPoly(N)
    for (let j = 0; j < L; j++) polyAdd(Az, MultiplyNTTs(A[i]![j]!, zNtt[j]!))
    const wApprox = crystals.NTT.decode(polySub(Az, ct12d)) as Poly
    wTick1.push(polyUseHint(wApprox, h[i]!))
  }
  const c2 = shake256.create({ dkLen: C_TILDE_BYTES }).update(mu).update(W1Vec.encode(wTick1)).digest()
  for (const t of h) {
    const sum = t.reduce((acc, i) => acc + i, 0)
    if (!(sum <= OMEGA)) return false
  }
  for (const t of z) if (polyChknorm(t, GAMMA1 - BETA)) return false
  return equalBytes(cTilde, c2)
}
