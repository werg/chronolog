/**
 * Loading a heavy builtin is a host concern (`BuiltinRuntime`, docs/PERFORMANCE.md "Lazy builtins"):
 * whether SQLite-CAS was preloaded, prefetched before or during a replay, loaded lazily by the
 * first call that imports it, or loaded only after failed attempts, and whether the call runs
 * from a warm QuickJS image or on a fresh SQLite-CAS instance, every call answers the same value,
 * usage and SQLite root. A failed load never becomes a program outcome: the call is
 * interrupted (`UnsupportedReducerRuntimeError`) and runs again, unchanged, once it loads.
 */
import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { BuiltinRuntime, QuickJsSandbox, UnsupportedReducerRuntimeError, type BuiltinProvider, type ReducerInvocationInput, type ReducerInvocationResult } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver, SQLITE_CAS_BUILTIN_ID } from 'chronolog-db'

const SOURCE = `
  import { openDb } from 'chronolog:sqlite';
  export default { reduce(state, tx) {
    const op = tx.payload;
    if (op.kind === 'plain') return { ok: true, state: { ...state, plain: (state?.plain ?? 0) + 1 } };
    const db = openDb(state?.dbRoot ?? null);
    db.exec('CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v INTEGER NOT NULL)');
    if (op.kind === 'put') db.exec('INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v', [op.k, op.v]);
    if (op.kind === 'del') db.exec('DELETE FROM kv WHERE k = ?', [op.k]);
    if (op.kind === 'bad') return { ok: false, code: 'app:refused' };
    const sum = db.query('SELECT coalesce(sum(v), 0) AS s, count(*) AS n FROM kv').rows[0];
    return { ok: true, state: { ...state, dbRoot: db.commit(), sum } };
  } };
`

type Op = { kind: 'plain' } | { kind: 'put'; k: string; v: number } | { kind: 'del'; k: string } | { kind: 'bad' }
const op: fc.Arbitrary<Op> = fc.oneof(
  fc.constant({ kind: 'plain' as const }),
  fc.record({ kind: fc.constant('put' as const), k: fc.constantFrom('a', 'b', 'c'), v: fc.integer({ min: -5, max: 5 }) }),
  fc.record({ kind: fc.constant('del' as const), k: fc.constantFrom('a', 'b', 'c') }),
  fc.constant({ kind: 'bad' as const }),
)

/** How the builtin reaches a replica. */
type Schedule =
  | { readonly mode: 'lazy'; readonly failures: number }
  | { readonly mode: 'prefetch'; readonly atStep: number; readonly failures: number }
const schedule: fc.Arbitrary<Schedule> = fc.oneof(
  fc.record({ mode: fc.constant('lazy' as const), failures: fc.integer({ min: 0, max: 2 }) }),
  fc.record({ mode: fc.constant('prefetch' as const), atStep: fc.integer({ min: 0, max: 6 }), failures: fc.integer({ min: 0, max: 1 }) }),
)

describe('heavy builtins: loading never changes replay', () => {
  it('outcomes, usage and SQLite roots are identical however and whenever SQLite-CAS loads', async () => {
    const driver = await createSqliteCasDriver()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const hash = await cas.put(utf8(SOURCE), [], 'private')
    const input = (state: unknown, payload: Op, i: number): ReducerInvocationInput => ({
      imports: { 'app/m': `cas:sha256-${hash}` }, builtins: { 'chronolog:sqlite': SQLITE_CAS_BUILTIN_ID }, moduleSpecifier: 'app/m', exportName: 'default',
      logId: 'ab'.repeat(32), method: 'reduce', state: state as never, payload: payload, topics: {},
      tx: { opId: i.toString(16).padStart(64, '0'), author: 'd'.repeat(64), authorTimestampMs: i, operationId: `op${i}` },
      cas, casPartition: 'private', readOnly: false, executionState: null, publicOnly: false,
      maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 2_000_000, reportUsage: true,
    })
    /** Replay `ops`, retrying an interrupted call as a fold does on its next pass. */
    const replay = async (sandbox: QuickJsSandbox, ops: readonly Op[], beforeStep?: (i: number) => Promise<void>) => {
      const results: ReducerInvocationResult[] = []
      let state: unknown = null
      let interrupted = 0
      for (const [i, payload] of ops.entries()) {
        await beforeStep?.(i)
        for (let attempt = 0; ; attempt++) {
          try {
            const res = await sandbox.invoke(input(state, payload, i))
            results.push(res)
            if (res.ok && (res.value as { ok: boolean }).ok) state = (res.value as { state: unknown }).state
            break
          } catch (error) {
            expect(error).toBeInstanceOf(UnsupportedReducerRuntimeError)
            expect(attempt).toBeLessThan(4)
            interrupted++
          }
        }
      }
      return { results, state, interrupted }
    }

    // The reference runs cold (no images, no memo), on the shared driver or a fresh SQLite-CAS
    // instance; the lazy sandbox with or without warm images.
    const cache = fc.record({ images: fc.boolean(), freshDriver: fc.boolean() })
    await fc.assert(fc.asyncProperty(fc.array(op, { minLength: 1, maxLength: 8 }), schedule, cache, async (ops, how, caches) => {
      const reference = new QuickJsSandbox({ sqliteDriver: caches.freshDriver ? await createSqliteCasDriver() : driver, vmImages: false, nestedQueryMemo: false })
      let loads = 0
      let failures = how.failures
      const provider: BuiltinProvider<'chronolog:sqlite'> = {
        builtin: 'chronolog:sqlite', id: SQLITE_CAS_BUILTIN_ID, label: 'SQLite',
        async load() {
          loads++
          if (failures-- > 0) throw new Error('SQLITE_UNAVAILABLE')
          return driver
        },
      }
      const builtins = new BuiltinRuntime({ providers: [provider], schedule: work => work() })
      const lazy = new QuickJsSandbox({ builtins, vmImages: caches.images })
      try {
        const expected = await replay(reference, ops)
        const actual = await replay(lazy, ops, how.mode !== 'prefetch' ? undefined : async i => {
          if (i !== how.atStep) return
          builtins.prefetch(['chronolog:sqlite'], 'declared')
          await builtins.load('chronolog:sqlite', { reason: 'declared' }).catch(() => undefined)
        })
        // Same answers, same reported usage, same SQLite root: the load left no trace
        expect(actual.results).toEqual(expected.results)
        expect(actual.state).toEqual(expected.state)
        // Loaded once, plus once more after each failure (the module imports SQLite statically)
        expect(loads).toBeGreaterThanOrEqual(1)
        expect(loads).toBeLessThanOrEqual(how.failures + 1)
        expect(actual.interrupted).toBeLessThanOrEqual(how.failures)
      } finally { reference.dispose(); lazy.dispose() }
    }), { numRuns: 40 })
  }, 120_000)
})
