import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { encodeCanonicalJsonCbor, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, putPackageDag } from '@chronolog/records'
import { jsonDigest } from '../../materializer/src/json-tree.js'
import { keyedMapEntries, keyedMapGet } from '@chronolog/protocol'
import { runTlaCheck, runTlaTraceValidation, TraceRecorder } from './tla.js'
import { verifyReducerPackage, verifyReducerInvariants } from './reducer.js'

function hex32(tag: string): string {
  return bytesToHex(sha256Sync(utf8(tag)))
}

describe('Phase 0 — Stateful fast-check equivalence suites', () => {
  it('KeyedMap reads identically across flat and 256-bucket forms regardless of insertion order', () => {
    const pkArb = fc.integer({ min: 0, max: 63 }).map(i => hex32(`pk-${String(i)}`).repeat(61))
    const entriesArb = fc.uniqueArray(fc.tuple(pkArb, fc.integer({ min: 0, max: 1000 })), {
      selector: ([k]) => k,
      minLength: 0,
      maxLength: 20,
    })

    fc.assert(
      fc.property(entriesArb, pairs => {
        const flat: Record<string, number> = {}
        const bucketed: Record<string, Record<string, number>> = {}
        for (const [k, v] of pairs) {
          flat[k] = v
          const b = k.slice(0, 2)
          bucketed[b] ??= {}
          bucketed[b][k] = v
        }
        const reversedBucketed: Record<string, Record<string, number>> = {}
        for (const [k, v] of [...pairs].reverse()) {
          const b = k.slice(0, 2)
          reversedBucketed[b] ??= {}
          reversedBucketed[b][k] = v
        }

        expect(keyedMapEntries(flat)).toEqual(keyedMapEntries(bucketed))
        expect(keyedMapEntries(bucketed)).toEqual(keyedMapEntries(reversedBucketed))
        for (const [k, v] of pairs) {
          expect(keyedMapGet(flat, k)).toBe(v)
          expect(keyedMapGet(bucketed, k)).toBe(v)
          expect(keyedMapGet(reversedBucketed, k)).toBe(v)
        }
      }),
      { numRuns: 100, seed: 42 },
    )
  })

  it('jsonDigest computes identical Merkle hash and exact canonical CBOR size across shared vs fresh trees', () => {
    const jsonArb: fc.Arbitrary<JsonValue> = fc.letrec<{ tree: JsonValue }>(tie => ({
      tree: fc.oneof(
        { depthSize: 'small' },
        fc.constant(null),
        fc.boolean(),
        fc.integer({ min: -10_000, max: 10_000 }),
        fc.string({ maxLength: 20 }),
        fc.array(tie('tree'), { maxLength: 4 }),
        fc.dictionary(fc.stringMatching(/^[a-z][a-z0-9_]{0,6}$/u), tie('tree'), { maxKeys: 4 }),
      ),
    })).tree

    fc.assert(
      fc.property(jsonArb, jsonArb, (sharedSubtree, sibling) => {
        const sharedObj: JsonValue = { a: sharedSubtree, b: sharedSubtree, c: sibling }
        const freshObj = JSON.parse(JSON.stringify(sharedObj)) as JsonValue
        const dShared = jsonDigest(sharedObj)
        const dFresh = jsonDigest(freshObj)
        expect(dShared.hash).toBe(dFresh.hash)
        expect(dShared.bytes).toBe(dFresh.bytes)
        expect(dShared.bytes).toBe(encodeCanonicalJsonCbor(freshObj).byteLength)
      }),
      { numRuns: 100, seed: 1337 },
    )
  })

  it('verifyReducerInvariants catches invariant violations and verifies pure counter reducer', () => {
    const counter = {
      reduce(state: number, input: { readonly delta: number }) {
        const next = state + input.delta
        if (next < 0) return { ok: false as const, code: 'negative' }
        return { ok: true as const, state: next }
      },
    }
    verifyReducerInvariants(counter, {
      initialState: 10,
      inputArbitrary: fc.record({ delta: fc.integer({ min: -20, max: 20 }) }),
      invariants: {
        nonNegative: (_b, after) => after >= 0,
      },
      numRuns: 60,
      seed: 99,
    })
  })
})

describe('Phase 0 — SnapshotTrust.tla via tla-ts (model check + mutation + trace validation)', () => {
  it('exhaustively verifies SnapshotTrust.tla invariants', async () => {
    const root = resolve(import.meta.dirname, '../../..')
    const source = await readFile(resolve(root, 'specs/tla/SnapshotTrust.tla'), 'utf8')
    const config = await readFile(resolve(root, 'specs/tla/SnapshotTrust.cfg'), 'utf8')

    const res = await runTlaCheck({ source, config, maxStates: 50_000, maxDepth: 32 })
    expect(res.verdict).toBe('proved')
    expect(res.distinctStates).toBeGreaterThan(50)

    // A forged signed bundle must never promote itself into independently verified state.
    const mutated = source.replace("adoptedKind' = \"pending\"", "adoptedKind' = \"replayed\"")
    const mutRes = await runTlaCheck({ source: mutated, config, maxStates: 50_000, maxDepth: 32 })
    expect(mutRes.verdict).toBe('refuted')
    expect(mutRes.violationName).toBe('InvReplayRequiresOriginals')
    expect(mutRes.trace.length).toBeGreaterThan(0)
  })

  it('validates computation-only acceptance and rejects a signature-only trace', async () => {
    const miniSpec = `---- MODULE MiniVerification ----
EXTENDS Naturals
VARIABLE replayed, accepted
Init == replayed = FALSE /\\ accepted = FALSE
Replay == replayed' = TRUE /\\ UNCHANGED accepted
Accept == accepted' = replayed /\\ UNCHANGED replayed
ReceiveSignature == UNCHANGED <<replayed, accepted>>
Next == Replay \\/ Accept \\/ ReceiveSignature
====
`
    const rec = new TraceRecorder('MiniVerification/v1', { replayed: false, accepted: false })
    rec.record('Replay', {}, { replayed: true, accepted: false })
    rec.record('Accept', {}, { replayed: true, accepted: true })
    const options = { specModuleName: 'MiniVerification', specSource: miniSpec, stateVars: ['replayed', 'accepted'] }
    expect((await runTlaTraceValidation({ ...options, trace: rec.build() })).verdict).toBe('proved')
    const bad = new TraceRecorder('MiniVerification/v1', { replayed: false, accepted: false })
    bad.record('ReceiveSignature', {}, { replayed: false, accepted: true })
    expect((await runTlaTraceValidation({ ...options, trace: bad.build() })).verdict).toBe('refuted')
  })
})

describe('Phase 0.5 — chronolog-prop-qjs quickjs-inline determinism', () => {
  it('produces identical chronolog-verify-result/v1 hashes across repeated evaluations', async () => {
    const cas1 = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const cas2 = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const reducerSrc = `
export default {
  reduce(state, tx) {
    const cur = state && typeof state === 'object' && !Array.isArray(state) ? { ...state } : { items: [] };
    const p = tx.payload;
    if (!p || typeof p !== 'object' || Array.isArray(p)) return { ok: false, code: 'bad_payload' };
    if (p.action === 'set' && typeof p.key === 'string') {
      return { ok: true, state: { ...cur, [p.key]: Boolean(p.value) } };
    }
    return { ok: false, code: 'unknown_action' };
  },
  query(state) { return state || { items: [] }; }
};
`
    const pkg1 = await putPackageDag(cas1, {
      name: 'shopping-list',
      version: '1.0.0',
      runtime: 'esm-quickjs',
      files: { 'index.js': utf8(reducerSrc) },
      exports: { '.': 'index.js' },
      dependencies: {},
      builtins: [],
    })
    const pkg2 = await putPackageDag(cas2, {
      name: 'shopping-list',
      version: '1.0.0',
      runtime: 'esm-quickjs',
      files: { 'index.js': utf8(reducerSrc) },
      exports: { '.': 'index.js' },
      dependencies: {},
      builtins: [],
    })

    const r1 = await verifyReducerPackage({ cas: cas1, targetRef: pkg1.ref, seeds: [1, 2, 3], runsPerSeed: 8, maxSteps: 6 })
    const r2 = await verifyReducerPackage({ cas: cas2, targetRef: pkg2.ref, seeds: [1, 2, 3], runsPerSeed: 8, maxSteps: 6 })

    expect(r1.result.verdict).toBe('passed-bounded')
    expect(r1.drvRef).toBe(r2.drvRef)
    expect(r1.outputRef).toBe(r2.outputRef)
    expect(r1.result).toEqual(r2.result)
  })
})
