import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import * as ed from '@noble/ed25519'
import { clearEd25519Memo, ed25519Precheck, hasPlatformEd25519, verifyEd25519, verifyEd25519Sync } from './primitives.js'
import { hexToBytes } from './bytes.js'

const fixtures = join(import.meta.dirname, '../../../test/fixtures/ed25519')

/** `expected` is Wycheproof's verdict; `acceptable` (small- or mixed-order keys) leaves it to the rule. */
interface Vector { readonly name: string; readonly pub: string; readonly msg: string; readonly sig: string; readonly expected?: boolean; readonly flags?: readonly string[] }

export function ed25519Vectors(): Vector[] {
  const out: Vector[] = []
  const wy = JSON.parse(readFileSync(join(fixtures, 'wycheproof-ed25519.json'), 'utf8')) as { testGroups: { publicKey: { pk: string }; tests: { tcId: number; msg: string; sig: string; result: string; flags: string[] }[] }[] }
  for (const g of wy.testGroups) {
    for (const t of g.tests) {
      out.push({ name: `wycheproof-${t.tcId}`, pub: g.publicKey.pk, msg: t.msg, sig: t.sig, flags: t.flags, ...(t.result === 'acceptable' ? {} : { expected: t.result === 'valid' }) })
    }
  }
  const tm = JSON.parse(readFileSync(join(fixtures, 'speccheck-cases.json'), 'utf8')) as { message: string; pub_key: string; signature: string }[]
  tm.forEach((c, i) => out.push({ name: `speccheck-${i}`, pub: c.pub_key, msg: c.message, sig: c.signature }))
  return out
}

/**
 * Verdicts of the rule on the "Taming the many EdDSAs" cases: 0-2 have a small-order A or R
 * (prechecks), 3 passes the cofactorless equation, 4-5 pass only the cofactored one, 6-7 have
 * S >= L, 8-11 non-canonical R or A (prechecks).
 */
const SPECCHECK = [false, false, false, true, false, false, false, false, false, false, false, false]

const bytes = (hex: string): Uint8Array => (hex.length % 2 === 0 && /^[0-9a-f]*$/u.test(hex) ? hexToBytes(hex) : new Uint8Array(1))

describe('Ed25519 rule: strict RFC 8032 cofactorless with deterministic prechecks', () => {
  const vectors = ed25519Vectors()

  it('matches every Wycheproof valid/invalid verdict and the cofactorless verdicts of the speccheck cases', () => {
    clearEd25519Memo()
    for (const v of vectors) {
      const got = verifyEd25519Sync(bytes(v.pub), bytes(v.msg), bytes(v.sig))
      // Wycheproof "acceptable": small-order keys are rejected by the prechecks; mixed-order keys
      // are decided by the cofactorless equation (the same on every backend, see the next test).
      const want = v.name.startsWith('speccheck-') ? SPECCHECK[Number(v.name.slice('speccheck-'.length))]
        : v.expected ?? (v.flags?.includes('SmallOrderPublicKey') === true ? false : got)
      expect([v.name, got]).toEqual([v.name, want])
    }
  })

  it('gives the platform verifier (node:crypto WebCrypto) the same verdict on every vector', async () => {
    expect(await hasPlatformEd25519()).toBe(true)
    const subtle = globalThis.crypto.subtle
    for (const v of vectors) {
      clearEd25519Memo()
      const js = verifyEd25519Sync(bytes(v.pub), bytes(v.msg), bytes(v.sig))
      clearEd25519Memo()
      const viaRule = await verifyEd25519(bytes(v.pub), bytes(v.msg), bytes(v.sig))
      expect([v.name, viaRule]).toEqual([v.name, js])
      // The raw platform answer agrees whenever the prechecks pass.
      if (ed25519Precheck(bytes(v.pub), bytes(v.sig))) {
        const key = await subtle.importKey('raw', bytes(v.pub) as Uint8Array<ArrayBuffer>, { name: 'Ed25519' }, false, ['verify']).catch(() => null)
        const raw = key === null ? false : await subtle.verify({ name: 'Ed25519' }, key, bytes(v.sig) as Uint8Array<ArrayBuffer>, bytes(v.msg) as Uint8Array<ArrayBuffer>).catch(() => false)
        expect([v.name, raw]).toEqual([v.name, js])
      }
    }
  })

  it('accepts only signatures the previous rule (noble zip215: false, cofactored) also accepts', () => {
    for (const v of vectors) {
      clearEd25519Memo()
      if (!verifyEd25519Sync(bytes(v.pub), bytes(v.msg), bytes(v.sig))) continue
      expect([v.name, ed.verify(bytes(v.sig), bytes(v.msg), bytes(v.pub), { zip215: false })]).toEqual([v.name, true])
    }
  })
})
