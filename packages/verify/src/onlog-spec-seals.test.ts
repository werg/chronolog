import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, checkSealsMonotonicity, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox, reduceMonotonicSealsCore, STANDARD_MODULE_SOURCES } from '@chronolog/materializer'
import { packReducers } from '@chronolog/pack'

const SHOPPING_V1 = `
export default {
  reduce(state, tx) {
    const cur = state && typeof state === 'object' && !Array.isArray(state) ? { ...state } : { items: [] };
    const p = tx.payload;
    if (!p || typeof p !== 'object' || Array.isArray(p)) return { ok: false, code: 'bad_payload' };
    if (p.action === 'add' && typeof p.item === 'string' && p.item.length > 0) {
      return { ok: true, state: { items: cur.items.concat([p.item]).slice(-50) } };
    }
    return { ok: false, code: 'unknown_action' };
  },
  query(state) { return state || { items: [] }; }
};
`

const CRASHING_AGENT_REDUCER = `
export default {
  reduce(state, tx) {
    return { ok: true, state: tx.payload.deeply.nested.crash };
  }
};
`


describe('Tier 0 Pack DX and the monotonic seals core', () => {
  it('Tier 0 packReducers({ verify: true }) emits unsigned quickjs-inline derivations and rejects crashing agent reducers', async () => {
    const packed = await packReducers({
      entries: {
        'app/shopping': { source: SHOPPING_V1, name: 'shopping', version: '1.0.0' },
      },
      verify: { seeds: [1, 2], runsPerSeed: 6, maxSteps: 5 },
    })
    const entry = packed.entries['app/shopping']!
    expect(entry.verifyDrvRef).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
    expect(entry.verifyResultRef).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
    expect(entry.verifyResult?.verdict).toBe('passed-bounded')
    expect(packed.lockfile.packages['app/shopping']?.verifyDrvRef).toBe(entry.verifyDrvRef)

    await expect(packReducers({
      entries: {
        'app/broken': { source: CRASHING_AGENT_REDUCER, name: 'broken', version: '1.0.0' },
      },
      verify: { seeds: [1], runsPerSeed: 4, maxSteps: 3 },
    })).rejects.toThrow(/PACK_VERIFY_REFUTED:app\/broken/u)
  })

  it('fast-check: typed TS reduceMonotonicSealsCore matches QuickJS chronolog/seals 1-to-1 and preserves checkSealsMonotonicity', async () => {
    const casA = `cas:sha256-${'a'.repeat(64)}`
    const casB = `cas:sha256-${'b'.repeat(64)}`
    const casC = `cas:sha256-${'c'.repeat(64)}`
    const key1 = '1'.repeat(3904)
    const key2 = '2'.repeat(3904)

    const payloadArb: fc.Arbitrary<JsonValue> = fc.oneof(
      fc.record({ action: fc.constant('sealReducer'), topic: fc.constantFrom('orders', 'ledger', '') }),
      fc.record({
        action: fc.constant('sealPath'),
        topic: fc.constantFrom('orders', 'ledger'),
        path: fc.constantFrom('config', 'a.b', '*', '__proto__'),
        mode: fc.constantFrom('frozen', 'append-only', 'bogus'),
        allowMutableReducer: fc.boolean(),
      }),
      fc.record({
        action: fc.constant('sealSpec'),
        topic: fc.constantFrom('orders', 'ledger'),
        specId: fc.constantFrom('core', 'extra'),
        kind: fc.constantFrom('prop-suite', 'tla-check', 'tla-trace', 'lean-cert'),
        specRef: fc.constantFrom(casA, casB),
        engineRef: fc.constantFrom(casB, casC),
        obligations: fc.subarray(['determinism', 'json_safety', 'no_crash'], { minLength: 0 }),
        requireVerifiable: fc.boolean(),
        governance: fc.constantFrom('builders', 'sealed'),
        onRefuted: fc.constantFrom('advisory', 'freeze'),
        verifierKeys: fc.constantFrom<JsonValue>([key1], [key1, key2], []),
        threshold: fc.constantFrom(1, 2, 3),
        scope: fc.record({
          runsPerSeed: fc.constantFrom(5, 10, 20),
          seeds: fc.subarray([1, 2, 3], { minLength: 1 }),
        }),
      }),
    )

    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sealsHash = await cas.put(utf8(STANDARD_MODULE_SOURCES['chronolog/seals']!), [], 'public')
    const stubAdmHash = await cas.put(utf8(`export default { query(state, input) { return input && input.kind === 'can' && input.capability === 'administrator' ? Boolean(state && state.isAdmin) : false; } };`), [], 'public')
    const imports = {
      'chronolog/seals': `cas:sha256-${sealsHash}`,
      'test/adm': `cas:sha256-${stubAdmHash}`,
    }
    const topicBindings = {
      $admission: { module: 'test/adm' },
      $seals: { module: 'chronolog/seals', export: 'monotonicSeals' },
    }
    const sandbox = new QuickJsSandbox()
    try {
      await fc.assert(
        fc.asyncProperty(
          fc.array(fc.record({ isAdmin: fc.boolean(), faultedB: fc.boolean(), payload: payloadArb }), { minLength: 1, maxLength: 8 }),
          async steps => {
            let state: JsonValue = { reducers: {}, paths: {} }
            for (const step of steps) {
              const builders: JsonValue = step.faultedB
                ? { faults: { [casB]: { challenges: ['ch1'] } } }
                : { faults: {} }
              const tsRes = reduceMonotonicSealsCore(state, step.payload, { isAdmin: step.isAdmin, builders })
              const qjsInv = await sandbox.invoke({
                imports,
                builtins: {},
                topicBindings,
                moduleSpecifier: 'chronolog/seals',
                exportName: 'monotonicSeals',
                method: 'reduce',
                logId: '0'.repeat(64),
                state,
                payload: step.payload,
                tx: {
                  opId: '0'.repeat(64),
                  author: key1,
                  authorTimestampMs: 1000,
                  operationId: 'op-1',
                  visibility: 'public',
                },
                executionState: null,
                publicOnly: true,
                topics: {
                  $admission: { isAdmin: step.isAdmin },
                  $builders: builders,
                  $seals: state,
                },
                cas,
                casPartition: 'public',
                readOnly: false,
                maxMemoryBytes: 8 * 1024 * 1024,
                maxFuel: 200_000,
              })
              if (!qjsInv.ok) throw new Error(`QJS_INV_FAILED:${qjsInv.code}`)
              const qjsRes = qjsInv.value as { ok?: boolean; state?: JsonValue; code?: string }
              expect(qjsRes.ok).toBe(tsRes.ok)
              if (tsRes.ok) {
                expect(canonicalJson(qjsRes.state ?? null)).toBe(canonicalJson(tsRes.state))
                const mono = checkSealsMonotonicity(state, tsRes.state, builders)
                expect(mono.ok).toBe(true)
                state = tsRes.state
              } else {
                expect(qjsRes.code).toBe(tsRes.code)
              }
            }
          },
        ),
        { seed: 20261130, numRuns: 40 },
      )
    } finally {
      sandbox.dispose()
    }
  }, 30_000)
})
