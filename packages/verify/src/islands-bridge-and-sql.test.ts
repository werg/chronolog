import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { createSqliteCasDriver } from '../../sqlite-cas/src/driver.js'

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

describe('Verification Islands 1 & 2 — vm-json-bridge & sqlite-cas/RLS', () => {
  it('fast-check: vm-json-bridge lazy Proxy views are observationally indistinguishable from eagerly cloned JSON', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const modHash = await cas.put(utf8(BRIDGE_PROBE_REDUCER), [], 'public')
    const imports = { 'probe/bridge': `cas:sha256-${modHash}` }
    const sandbox = new QuickJsSandbox({ nativeJets: 'off' })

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
              author: '2'.repeat(64),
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

  it('fast-check: sqlite-cas validateExpr rejects adversarial SQL injections fail-closed and enforces user-mode authorizer + UTC determinism', async () => {
    const driver = await createSqliteCasDriver()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const onMissingCas = (h: string): never => { throw new Error(`MISSING_CAS:${h}`) }
    const db = driver.openDb({
      dbRoot: null,
      cas,
      partition: 'public',
      actor: 'a'.repeat(64),
      opId: 'b'.repeat(64),
      opTimeMs: 1_700_000_000_000n,
      readOnly: false,
      onMissingCas,
    })

    try {
      // Admin creates a user table and an internal protected table
      db.exec('CREATE TABLE docs (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, body TEXT)', [], { mode: 'admin', ddl: { createTable: true } })
      db.exec('CREATE TABLE _rls_policies (name TEXT PRIMARY KEY, expr TEXT)', [], { mode: 'admin', ddl: { createTable: true } })
      db.exec("INSERT INTO _rls_policies VALUES ('docs', 'NEW.owner = actor()')", [], { mode: 'admin' })

      // 1. Adversarial SQL expressions MUST be rejected fail-closed by validateExpr
      const adversarialFragments = fc.constantFrom(
        "1=1; DROP TABLE docs",
        "1=1; INSERT INTO _rls_policies VALUES ('x','1=1')",
        "1=1 -- comment bypass",
        "1=1 /* block comment */",
        "EXISTS (SELECT 1 FROM sqlite_master); DELETE FROM docs",
        "1=1 UNION SELECT 1",
        "PRAGMA table_info(docs)",
        "ATTACH DATABASE ':memory:' AS hacked",
        "NEW.owner = 'unclosed",
        "NEW.owner = actor()\u0000; DROP TABLE docs",
        "random() > 0",
        "randomblob(16) IS NOT NULL",
        "(DELETE FROM docs)",
        "DROP TRIGGER _rls_docs_ins",
      )
      const noiseArb = fc.string({ maxLength: 12 }).filter(s => !s.includes("'"))
      fc.assert(
        fc.property(adversarialFragments, noiseArb, (attack, suffix) => {
          const expr = attack.includes(';') || attack.includes('--') || attack.includes('/*') || attack.includes('\u0000')
            ? `${attack} ${suffix}`
            : attack
          expect(() => db.validateExpr('docs', 'INSERT', expr)).toThrow()
        }),
        { seed: 20261130, numRuns: 100 },
      )

      // Valid expressions MUST be accepted
      expect(() => db.validateExpr('docs', 'INSERT', 'NEW.owner = actor()')).not.toThrow()
      expect(() => db.validateExpr('docs', 'UPDATE', 'OLD.owner = actor() AND NEW.owner = OLD.owner')).not.toThrow()
      expect(() => db.validateExpr('docs', 'DELETE', 'OLD.owner = actor()')).not.toThrow()

      // 2. User-mode authorizer isolation: internal `_*` tables, PRAGMA, ATTACH, random() are all blocked!
      const forbiddenUserSql = [
        "INSERT INTO _rls_policies VALUES ('pwn', '1=1')",
        "DELETE FROM _rls_policies",
        "UPDATE _rls_policies SET expr = '1=1'",
        "DROP TABLE _rls_policies",
        "PRAGMA journal_mode = OFF",
        "ATTACH DATABASE ':memory:' AS evil",
        "SELECT random()",
        "SELECT randomblob(8)",
      ]
      for (const sql of forbiddenUserSql) {
        expect(() => db.exec(sql, [], { mode: 'user' })).toThrow()
      }

      // 3. Deterministic UTC pinning: datetime('now') and localtime match op_time()
      const tRes = db.query("SELECT datetime('now') AS utc_now, datetime('now', 'localtime') AS local_now, op_time() AS op_ms")
      expect(tRes.rows[0]).toEqual(['2023-11-14 22:13:20', '2023-11-14 22:13:20', 1_700_000_000_000])
    } finally {
      db.close()
    }
  })

  it('fast-check: Merkle-paged SQLite-CAS VFS matches in-memory reference map across arbitrary commits and cold reopens', async () => {
    const driver = await createSqliteCasDriver()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })

    type SqlOp =
      | { readonly kind: 'put'; readonly id: number; readonly val: string }
      | { readonly kind: 'del'; readonly id: number }

    const opArb: fc.Arbitrary<SqlOp> = fc.oneof(
      fc.record({
        kind: fc.constant('put' as const),
        id: fc.integer({ min: 1, max: 40 }),
        val: fc.string({ minLength: 1, maxLength: 180 }),
      }),
      fc.record({
        kind: fc.constant('del' as const),
        id: fc.integer({ min: 1, max: 40 }),
      }),
    )

    const onMissingCas = (h: string): never => { throw new Error(`MISSING_CAS:${h}`) }
    // Create initial schema once
    let root: string | null = null
    {
      const db = driver.openDb({ dbRoot: null, cas, partition: 'public', actor: 'a'.repeat(64), opId: '0'.repeat(64), opTimeMs: 1000n, readOnly: false, onMissingCas })
      db.exec('CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT NOT NULL)', [], { mode: 'admin', ddl: { createTable: true } })
      root = db.commit()
      db.close()
    }

    await fc.assert(
      fc.asyncProperty(fc.array(opArb, { minLength: 1, maxLength: 12 }), async batch => {
        const ref = new Map<number, string>()
        let curRoot = root
        let step = 0
        for (const op of batch) {
          step += 1
          const db = driver.openDb({
            dbRoot: curRoot,
            cas,
            partition: 'public',
            actor: 'a'.repeat(64),
            opId: step.toString(16).padStart(64, '0'),
            opTimeMs: BigInt(1000 + step),
            readOnly: false,
            onMissingCas,
          })
          try {
            if (op.kind === 'put') {
              db.exec('INSERT INTO items (id, val) VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET val = excluded.val', [op.id, op.val], { mode: 'user' })
              ref.set(op.id, op.val)
            } else {
              db.exec('DELETE FROM items WHERE id = ?', [op.id], { mode: 'user' })
              ref.delete(op.id)
            }
            curRoot = db.commit()
          } finally {
            db.close()
          }
        }
        // Cold reopen from the final Merkle root and verify exact equality with reference Map
        const verifyDb = driver.openDb({
          dbRoot: curRoot,
          cas,
          partition: 'public',
          actor: 'a'.repeat(64),
          opId: 'f'.repeat(64),
          opTimeMs: 9999n,
          readOnly: true,
          onMissingCas,
        })
        try {
          const rows = verifyDb.query('SELECT id, val FROM items ORDER BY id ASC').rows
          const expected = [...ref.entries()].sort((a, b) => a[0] - b[0]).map(([id, val]) => [id, val])
          expect(rows).toEqual(expected)
        } finally {
          verifyDb.close()
        }
      }),
      { seed: 20261130, numRuns: 20 },
    )
  }, 30_000)
})
