/**
 * Differential check of the Ed25519 rule on one runtime: for every vector, the pure-JS rule
 * (`verifyEd25519Sync`), the async rule (`verifyEd25519`, platform backend when present) and,
 * where the prechecks pass, the raw platform `crypto.subtle.verify('Ed25519')` verdict. Used by
 * `tools/test-ed25519-differential.mjs` on Node, Chromium, Firefox, WebKit and workerd.
 */
import * as ed from '@noble/ed25519'
import { sha512 } from '@noble/hashes/sha512'
import { clearEd25519Memo, ed25519Precheck, hasPlatformEd25519, verifyEd25519, verifyEd25519Sync } from './primitives.js'

const L = (1n << 252n) + 27742317777372353535851937790883648493n
const le = (b: Uint8Array): bigint => { let n = 0n; for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]!); return n }
const leBytes = (n: bigint): Uint8Array => { const out = new Uint8Array(32); for (let i = 0; i < 32; i++) { out[i] = Number(n & 0xffn); n >>= 8n } return out }
const hex = (b: Uint8Array): string => Array.from(b, x => x.toString(16).padStart(2, '0')).join('')

/**
 * Deterministic torsion vectors: keys `A = aB + T1` and nonces `R = rB + T2` with `T1, T2` in the
 * 8-torsion subgroup and `S = r + k·a mod L`, so the cofactorless equation holds exactly when
 * `T2 + [k]T1 = 0` (it depends on `k mod 8`); plus each with S and the message perturbed.
 */
export function torsionVectors(count: number): DifferentialVector[] {
  const T = ed.Point.fromHex('c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a')
  const out: DifferentialVector[] = []
  for (let i = 0; i < count; i++) {
    const h = sha512(Uint8Array.of(i & 0xff, i >> 8, 0x5a))
    const a = le(h.subarray(0, 32)) % L, r = le(h.subarray(32)) % L
    const t1 = T.multiply(BigInt(i % 8 === 0 ? 8 : i % 8), false), t2 = T.multiply(BigInt(((i >> 3) % 8) || 8), false)
    const A = ed.Point.BASE.multiply(a).add(t1), R = ed.Point.BASE.multiply(r).add(t2)
    const msg = Uint8Array.of(i, 1, 2, 3)
    const Ab = A.toBytes(), Rb = R.toBytes()
    const k = le(sha512(Uint8Array.from([...Rb, ...Ab, ...msg]))) % L
    const S = (r + k * a) % L
    const sig = Uint8Array.from([...Rb, ...leBytes(S)])
    out.push({ name: `torsion-${i}`, pub: hex(Ab), msg: hex(msg), sig: hex(sig) })
    out.push({ name: `torsion-${i}-s`, pub: hex(Ab), msg: hex(msg), sig: hex(Uint8Array.from([...Rb, ...leBytes((S + 1n) % L)])) })
    out.push({ name: `torsion-${i}-m`, pub: hex(Ab), msg: hex(Uint8Array.of(i, 9)), sig: hex(sig) })
  }
  return out
}

export interface DifferentialVector { readonly name: string; readonly pub: string; readonly msg: string; readonly sig: string }

export interface DifferentialResult {
  readonly platform: boolean
  readonly vectors: number
  readonly prechecked: number
  /** Accepted vector names (identical on every runtime when the claim holds). */
  readonly accepted: readonly string[]
  /** Vectors where the platform disagrees with the pure-JS rule after the prechecks. */
  readonly disagreements: readonly string[]
  /** Mean milliseconds per verification of distinct honest signatures (memo bypassed). */
  readonly perVerifyMs: { readonly js: number; readonly platform: number | null }
}

/** Mean cost of one verification, pure JS vs platform, over `n` distinct honest signatures. */
async function timeVerifies(n: number): Promise<{ readonly js: number; readonly platform: number | null }> {
  const seed = new Uint8Array(32).fill(3)
  const pub = ed.getPublicKey(seed)
  const items = Array.from({ length: n }, (_, i) => { const m = Uint8Array.of(i & 0xff, i >> 8, 7); return { m, s: ed.sign(m, seed) } })
  const now = (): number => globalThis.performance.now()
  clearEd25519Memo()
  let t = now()
  for (const it of items) verifyEd25519Sync(pub, it.m, it.s)
  const js = (now() - t) / n
  if (!await hasPlatformEd25519()) return { js, platform: null }
  clearEd25519Memo()
  await verifyEd25519(pub, items[0]!.m, items[0]!.s) // key import + warm-up
  clearEd25519Memo()
  t = now()
  for (const it of items) await verifyEd25519(pub, it.m, it.s)
  return { js, platform: (now() - t) / n }
}

const bytes = (hex: string): Uint8Array => {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/u.test(hex)) return new Uint8Array(1)
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16)
  return out
}

export async function runEd25519Differential(vectors: readonly DifferentialVector[]): Promise<DifferentialResult> {
  const platform = await hasPlatformEd25519()
  const accepted: string[] = [], disagreements: string[] = []
  let prechecked = 0
  for (const v of vectors) {
    const [pub, msg, sig] = [bytes(v.pub), bytes(v.msg), bytes(v.sig)]
    clearEd25519Memo()
    const js = verifyEd25519Sync(pub, msg, sig)
    clearEd25519Memo()
    const rule = await verifyEd25519(pub, msg, sig)
    if (rule !== js) disagreements.push(`${v.name}:rule`)
    if (js) accepted.push(v.name)
    if (!ed25519Precheck(pub, sig)) continue
    prechecked++
    if (!platform) continue
    let raw: boolean
    try {
      const key = await globalThis.crypto.subtle.importKey('raw', Uint8Array.from(pub).buffer, { name: 'Ed25519' }, false, ['verify'])
      raw = await globalThis.crypto.subtle.verify({ name: 'Ed25519' }, key, Uint8Array.from(sig).buffer, Uint8Array.from(msg).buffer)
    } catch { raw = false }
    if (raw !== js) disagreements.push(`${v.name}:platform=${String(raw)}`)
  }
  return { platform, vectors: vectors.length, prechecked, accepted, disagreements, perVerifyMs: await timeVerifies(200) }
}
