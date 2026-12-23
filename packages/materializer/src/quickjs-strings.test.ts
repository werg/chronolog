import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { canonicalEventPayload, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { CRYPTO_BUILTIN_ID, QuickJsSandbox } from './quickjs-sandbox.js'

/**
 * Strings cross the VM boundary unit for unit: U+0000, lone surrogates, astral characters and
 * U+FFFD itself read back exactly, so the `chronolog:crypto` builtins hash and encode the same
 * bytes as the host does for the same JSON value. In what a program returns, and in canonical JSON,
 * a lone surrogate is U+FFFD.
 */

/** Deterministic xorshift32. */
function rng(seed: number): () => number {
  let x = seed >>> 0 || 1
  return () => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x / 0x1_0000_0000 }
}

const SPECIAL = [0x0000, 0x0001, 0x001f, 0x0022, 0x005c, 0x007f, 0x00e9, 0x2028, 0xfffd, 0xfeff, 0xd800, 0xdbff, 0xdc00, 0xdfff]

function randomUnits(next: () => number): number[] {
  const units: number[] = []
  const length = Math.floor(next() * 12)
  for (let i = 0; i < length; i++) {
    const pick = next()
    if (pick < 0.35) units.push(SPECIAL[Math.floor(next() * SPECIAL.length)]!)
    else if (pick < 0.5) {
      const cp = 0x10000 + Math.floor(next() * 0xfffff)
      units.push(0xd800 + ((cp - 0x10000) >> 10), 0xdc00 + ((cp - 0x10000) & 0x3ff))
    } else if (pick < 0.65) units.push(Math.floor(next() * 0x10000))
    else units.push(0x20 + Math.floor(next() * 0x5f))
  }
  return units
}

function hostSha(s: string): string {
  try { return bytesToHex(sha256Sync(utf8(s))) } catch { return 'throws' }
}

const MODULE = `
import { canonicalJson, sha256 as sha } from 'chronolog:crypto';
// The host refuses to hash text with an unpaired surrogate (no UTF-8 form); so does the builtin.
const sha256 = (s) => { try { return sha(s); } catch (e) { return 'throws'; } };
export default {
  query(state) {
    const out = [];
    for (const units of state.units) {
      // Built in the VM from code units, then read by the builtins and exported.
      const s = String.fromCharCode(...units);
      out.push([s, canonicalJson(s), sha256(s), canonicalJson({ v: s, [s]: [s] })]);
    }
    // Received from the host: as values, and as keys looked up one by one in a lazy object view.
    const received = state.strings.map(s => [s, canonicalJson(s), sha256(s)]);
    const lookedUp = state.strings.map(s => state.byKey[s]);
    return { out, received, lookedUp };
  },
};`

describe('QuickJS string marshalling', () => {
  it('reads every string back exactly, but for U+FFFD where half of a character leaves the VM: builtins match the host encoding and hashes (property test)', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const hash = await cas.put(utf8(MODULE), [], 'public')
    const sandbox = new QuickJsSandbox()
    for (const seed of [1, 2, 3, 4, 5, 6, 7, 8]) {
      const next = rng(seed * 2_654_435_761)
      const units = Array.from({ length: 40 }, () => randomUnits(next))
      const strings = units.map(u => String.fromCharCode(...u))
      // Fixed corner cases besides the random ones.
      strings.push('', '\u0000', 'a\u0000b', '\ud800', '\udc00x', 'x\ud83d', '😀', '�', '�\u0000\ud800')
      const distinct = [...new Set(strings)]
      const byKey: Record<string, JsonValue> = {}
      for (const [i, s] of distinct.entries()) byKey[s] = i
      for (let i = 0; i < 80; i++) byKey[`pad-${i}`] = i // large enough to cross as a lazy view
      const res = await sandbox.invoke({
        imports: { 'test/strings': `cas:sha256-${hash}` }, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID }, moduleSpecifier: 'test/strings',
        exportName: 'default', logId: 'ab'.repeat(32), method: 'query', state: { units, strings, byKey }, payload: null, topics: {}, cas,
        casPartition: 'public', readOnly: true, executionState: null, publicOnly: false, maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 2_000_000,
      })
      if (!res.ok) throw new Error(`${res.code}: ${res.detail ?? ''}`)
      const { out, received, lookedUp } = res.value as { out: [string, string, string, string][]; received: [string, string, string][]; lookedUp: JsonValue[] }
      for (const [i, [s, canonical, digest, nested]] of out.entries()) {
        const text = String.fromCharCode(...units[i]!), host = text.toWellFormed()
        expect(s, `seed ${seed} #${i}`).toBe(host)
        expect(canonical).toBe(canonicalEventPayload(host))
        expect(digest).toBe(hostSha(text))
        expect(nested).toBe(canonicalEventPayload({ v: host, [host]: [host] }))
      }
      for (const [i, [s, canonical, digest]] of received.entries()) {
        expect(s).toBe(strings[i]!.toWellFormed())
        expect(canonical).toBe(canonicalEventPayload(strings[i]!.toWellFormed()))
        expect(digest).toBe(hostSha(strings[i]!))
      }
      expect(lookedUp).toEqual(strings.map(s => byKey[s]))
    }
    sandbox.dispose()
  })
})
