import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'

/**
 * Probe reducer that exercises every JavaScript observation a reducer can perform on a lazy
 * `vm-json-bridge` Proxy view: `Object.keys`, `in`, `hasOwnProperty`, `Array.isArray`, indexing,
 * `typeof`, `JSON.stringify`, and returning reused subtrees untouched.
 */
const BRIDGE_PROBE_REDUCER = `
function inspect(v, depth) {
  if (v === null) return { t: 'null' };
  if (Array.isArray(v)) {
    const sample = [];
    for (let i = 0; i < Math.min(v.length, 6); i++) {
      sample.push(depth > 0 ? inspect(v[i], depth - 1) : typeof v[i]);
    }
    return { t: 'array', len: v.length, has0: 0 in v, own0: Object.prototype.hasOwnProperty.call(v, '0'), sample };
  }
  if (typeof v === 'object') {
    const keys = Object.keys(v).sort();
    const checks = {};
    for (let i = 0; i < Math.min(keys.length, 8); i++) {
      const k = keys[i];
      checks[k] = {
        inOp: k in v,
        own: Object.prototype.hasOwnProperty.call(v, k),
        val: depth > 0 ? inspect(v[k], depth - 1) : typeof v[k],
      };
    }
    return { t: 'object', keyCount: keys.length, keys: keys.slice(0, 12), missingIn: '__missing__' in v, checks };
  }
  return { t: typeof v, v };
}

export default {
  reduce(state, tx) {
    // Trigger both lazy Proxy lookups and fill threshold (>4 lookups on large subtrees)
    const report = inspect(state, 3);
    const jsonRoundtrip = JSON.stringify(state);
    // Also return a reused subtree from state alongside the new report so bridge output serialization is exercised!
    const reused = state && typeof state === 'object' && !Array.isArray(state) ? (state.big ?? state.nested ?? null) : null;
    return {
      ok: true,
      state: {
        report,
        len: jsonRoundtrip.length,
        reused,
        echo: tx.payload,
      },
    };
  },
};
`

/** Pure JS reference implementation matching BRIDGE_PROBE_REDUCER on plain eagerly-cloned JSON. */
function referenceInspect(v: JsonValue, depth: number): JsonValue {
  if (v === null) return { t: 'null' }
  if (Array.isArray(v)) {
    const sample: JsonValue[] = []
    for (let i = 0; i < Math.min(v.length, 6); i++) {
      sample.push(depth > 0 ? referenceInspect(v[i], depth - 1) : typeof v[i])
    }
    return { t: 'array', len: v.length, has0: 0 in v, own0: Object.prototype.hasOwnProperty.call(v, '0'), sample }
  }
  if (typeof v === 'object' && !Array.isArray(v)) {
    const rec = v as Readonly<Record<string, JsonValue>>
    const keys = Object.keys(rec).sort()
    const checks: Record<string, JsonValue> = {}
    for (let i = 0; i < Math.min(keys.length, 8); i++) {
      const k = keys[i]!
      const child = rec[k]!
      checks[k] = {
        inOp: k in rec,
        own: Object.prototype.hasOwnProperty.call(rec, k),
        val: depth > 0 ? referenceInspect(child, depth - 1) : typeof child,
      }
    }
    return { t: 'object', keyCount: keys.length, keys: keys.slice(0, 12), missingIn: '__missing__' in rec, checks }
  }
  return { t: typeof v, v }
}

function referenceReduce(state: JsonValue, payload: JsonValue): JsonValue {
  const cloned = JSON.parse(JSON.stringify(state)) as JsonValue
  const report = referenceInspect(cloned, 3)
  const jsonRoundtrip = JSON.stringify(cloned)
  const reused = cloned !== null && typeof cloned === 'object' && !Array.isArray(cloned)
    ? ((cloned as Record<string, JsonValue>).big ?? (cloned as Record<string, JsonValue>).nested ?? null)
    : null
  return { report, len: jsonRoundtrip.length, reused, echo: payload }
}

describe('vm-json-bridge', () => {
  it('fast-check: vm-json-bridge lazy Proxy views are observationally indistinguishable from eagerly cloned JSON', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const modHash = await cas.put(utf8(BRIDGE_PROBE_REDUCER), [], 'public')
    const imports = { 'probe/bridge': `cas:sha256-${modHash}` }
    const sandbox = new QuickJsSandbox()

    // Generate states that deliberately cross VIEW_INLINE_NODES (64) & VIEW_INLINE_SIZE (4096)
    const leafArb: fc.Arbitrary<JsonValue> = fc.oneof(
      fc.constant(null),
      fc.boolean(),
      fc.integer({ min: -10_000, max: 10_000 }),
      fc.string({ maxLength: 24 }),
    )
    const largeStateArb: fc.Arbitrary<JsonValue> = fc.record({
      // 70+ entries forces lazy Proxy handle allocation (exceeds VIEW_INLINE_NODES = 64)
      big: fc.dictionary(
        fc.integer({ min: 0, max: 99 }).map(i => `k${String(i).padStart(2, '0')}`),
        fc.oneof(leafArb, fc.record({ a: leafArb, b: fc.array(leafArb, { maxLength: 5 }) })),
        { minKeys: 68, maxKeys: 80 },
      ),
      nested: fc.array(fc.record({ id: fc.integer({ min: 0, max: 50 }), tags: fc.array(fc.string({ maxLength: 10 }), { maxLength: 4 }) }), { maxLength: 12 }),
      flag: fc.boolean(),
    })

    try {
      await fc.assert(
        fc.asyncProperty(largeStateArb, leafArb, async (state, payload) => {
          const inv = await sandbox.invoke({
            imports,
            builtins: {},
            moduleSpecifier: 'probe/bridge',
            exportName: 'default',
            method: 'reduce',
            logId: '0'.repeat(64),
            state,
            payload,
            tx: {
              opId: '1'.repeat(64),
              author: '2'.repeat(3904),
              authorTimestampMs: 1_000,
              operationId: 'op-bridge',
              visibility: 'public',
            },
            executionState: null,
            publicOnly: true,
            topics: { probe: state },
            cas,
            casPartition: 'public',
            readOnly: false,
            maxMemoryBytes: 16 * 1024 * 1024,
            maxFuel: 1_000_000,
          })
          if (!inv.ok) throw new Error(`INV_FAILED:${inv.code}`)
          const res = inv.value as { ok: boolean; state: JsonValue }
          expect(res.ok).toBe(true)
          const expected = referenceReduce(state, payload)
          expect(canonicalJson(res.state)).toBe(canonicalJson(expected))
        }),
        { seed: 20261130, numRuns: 30 },
      )
    } finally {
      sandbox.dispose()
    }
  }, 30_000)
})
