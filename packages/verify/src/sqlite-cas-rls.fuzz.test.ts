import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import {
  generateSigningKeyPair,
  genesisLogId,
  operationIdDigest,
  type LogGenesis,
  type OperationCore,
  type TopicUpdate,
} from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  CAS_BUILTIN_ID,
  CRYPTO_BUILTIN_ID,
  QUICKJS_RUNTIME_ID,
  TopicKernel,
  seedStandardModules,
  type KernelOperationInput,
} from '@chronolog/materializer'
import { createSqliteCasDriver } from 'chronolog-db'

function makeOp(
  logId: Uint8Array,
  author: Uint8Array,
  operationId: string,
  authorTimestampMs: bigint,
  updates: readonly TopicUpdate[],
  nonceByte: number,
): KernelOperationInput {
  const core: OperationCore = {
    version: 1,
    logId,
    author,
    operationId,
    authorTimestampMs,
    nonce: new Uint8Array(16).fill(nonceByte & 0xff),
    visibility: 'public',
    updates,
  }
  return { opId: operationIdDigest(core), core }
}

const RLS_SQL_MODULE = `
import { openDb } from 'chronolog:sqlite';
import { applyRls, ensureTableOwners, getOwnedTables, recordTableOwners } from 'chronolog/rls';

export default {
  reduce(state, tx, ctx) {
    if (!ctx.can('writer')) return { ok: false, code: 'unauthorized' };
    const isAdmin = ctx.can('administrator');
    const db = openDb(state?.dbRoot ?? null);
    const p = tx.payload || {};

    if (p.action === 'init') {
      if (!isAdmin) return { ok: false, code: 'admin_required' };
      db.exec(\`
        CREATE TABLE notes (
          id TEXT PRIMARY KEY,
          owner TEXT NOT NULL,
          body TEXT NOT NULL,
          updated_at TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE notes_fts USING fts5(id, body);
        CREATE VIRTUAL TABLE notes_vec USING vec0(embedding float[2]);
      \`, [], { mode: 'admin' });
      applyRls(db, {
        notes: {
          insert: 'NEW.owner = actor()',
          update: 'OLD.owner = actor() AND NEW.owner = actor()',
          delete: 'OLD.owner = actor()',
        },
      });
      ensureTableOwners(db);
      return { ok: true, state: { dbRoot: db.commit() } };
    }

    if (p.action === 'upsert') {
      const existing = db.query('SELECT owner FROM notes WHERE id = ?', [p.id]);
      if (existing.rows.length === 0) {
        db.exec(
          "INSERT INTO notes (id, owner, body, updated_at) VALUES (?, ?, ?, datetime('now'))",
          [p.id, p.owner ?? tx.author, p.body],
          { mode: 'user' },
        );
      } else {
        db.exec(
          "UPDATE notes SET owner = ?, body = ?, updated_at = datetime('now') WHERE id = ?",
          [p.owner ?? tx.author, p.body, p.id],
          { mode: 'user' },
        );
      }
      // Keep FTS5 and vec0 synchronized in admin mode only after user RLS write succeeded.
      db.exec('DELETE FROM notes_fts WHERE id = ?', [p.id], { mode: 'admin' });
      db.exec('INSERT INTO notes_fts (id, body) VALUES (?, ?)', [p.id, p.body], { mode: 'admin' });
      if (typeof p.slot === 'number' && Array.isArray(p.vec)) {
        db.exec('DELETE FROM notes_vec WHERE rowid = ?', [p.slot], { mode: 'admin' });
        db.exec('INSERT INTO notes_vec (rowid, embedding) VALUES (?, ?)', [p.slot, JSON.stringify(p.vec)], { mode: 'admin' });
      }
      return { ok: true, state: { dbRoot: db.commit() } };
    }

    if (p.action === 'delete') {
      db.exec('DELETE FROM notes WHERE id = ?', [p.id], { mode: 'user' });
      db.exec('DELETE FROM notes_fts WHERE id = ?', [p.id], { mode: 'admin' });
      if (typeof p.slot === 'number') {
        db.exec('DELETE FROM notes_vec WHERE rowid = ?', [p.slot], { mode: 'admin' });
      }
      return { ok: true, state: { dbRoot: db.commit() } };
    }

    if (p.action === 'rawUserSql') {
      const owned = isAdmin ? [] : getOwnedTables(db, tx.author);
      const res = db.exec(p.sql, p.params || [], {
        mode: isAdmin ? 'admin' : 'user',
        ddl: { createTable: true, alterTable: owned, dropTable: owned, indexOn: owned },
      });
      if (!isAdmin && (res.createdTables.length > 0 || res.droppedTables.length > 0)) {
        recordTableOwners(db, res.createdTables, res.droppedTables, tx.author);
      }
      return { ok: true, state: { dbRoot: db.commit() } };
    }

    if (p.action === 'setRlsExpr') {
      if (!isAdmin) return { ok: false, code: 'admin_required' };
      applyRls(db, { notes: { insert: p.expr } });
      return { ok: true, state: { dbRoot: db.commit() } };
    }

    return { ok: false, code: 'unknown_action' };
  },
  query(state, input) {
    const db = openDb(state?.dbRoot ?? null);
    if (input.kind === 'rows') {
      return db.query('SELECT id, owner, body, updated_at FROM notes ORDER BY id');
    }
    if (input.kind === 'fts') {
      return db.query('SELECT id FROM notes_fts WHERE notes_fts MATCH ? ORDER BY id', [input.q]);
    }
    if (input.kind === 'vec') {
      return db.query(
        'SELECT rowid, distance FROM notes_vec WHERE embedding MATCH ? ORDER BY distance LIMIT 3',
        [JSON.stringify(input.q)],
      );
    }
    return null;
  },
};
`

type Step =
  | { readonly kind: 'upsert'; readonly who: 'alice' | 'bob'; readonly id: string; readonly slot: number; readonly token: string; readonly spoofOther: boolean; readonly vx: number; readonly vy: number }
  | { readonly kind: 'delete'; readonly who: 'alice' | 'bob'; readonly id: string; readonly slot: number }
  | { readonly kind: 'replaceBypass'; readonly who: 'alice' | 'bob'; readonly id: string }
  | { readonly kind: 'illegalSql'; readonly who: 'alice' | 'bob'; readonly sqlKind: 'dropTrigger' | 'pragma' | 'random' | 'dropNotes' }

describe('SQLite-CAS + FTS5 + sqlite-vec + chronolog/rls stateful fuzz suite', () => {
  it('converges identically across shuffled arrivals, rollbacks, aggressive CAS LRU eviction, GC, and suffix folding while enforcing RLS', async () => {
    const driver = await createSqliteCasDriver()
    const admin = await generateSigningKeyPair()
    const alice = await generateSigningKeyPair()
    const bob = await generateSigningKeyPair()
    const adminHex = bytesToHex(admin.publicKeyBytes)
    const aliceHex = bytesToHex(alice.publicKeyBytes)
    const bobHex = bytesToHex(bob.publicKeyBytes)
    const keysByWho = { alice: alice.publicKeyBytes, bob: bob.publicKeyBytes } as const
    const hexByWho = { alice: aliceHex, bob: bobHex } as const

    // Precompute module hash & genesis once across fast-check runs.
    const templateCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const stdImports = await seedStandardModules(templateCas)
    const modHash = await templateCas.put(utf8(RLS_SQL_MODULE), [], 'public')
    const genesis: LogGenesis = {
      version: 1,
      privateLog: false,
      salt: new Uint8Array(16).fill(7),
      initialTopics: {
        $reducers: {
          runtime: {
            js: QUICKJS_RUNTIME_ID,
            builtins: { 'chronolog:sqlite': driver.builtinId, 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID },
          },
          imports: { ...stdImports, '@app/rls-fuzz': `cas:sha256-${modHash}` },
          topics: {
            $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
            sql: { module: '@app/rls-fuzz' },
          },
        },
        $admission: {
          members: {
            [adminHex]: { publicKey: adminHex, reader: true, writer: true, administrator: true, publisher: true },
            [aliceHex]: { publicKey: aliceHex, reader: true, writer: true, administrator: false, publisher: false },
            [bobHex]: { publicKey: bobHex, reader: true, writer: true, administrator: false, publisher: false },
          },
        },
        sql: { dbRoot: null },
      },
      limits: { maxMemoryBytes: 64 * 1024 * 1024, maxTopicStateBytes: 512 * 1024, maxUpdatesPerOp: 16, maxFuel: 2_000_000 },
    }
    const logId = genesisLogId(genesis)

    const idArb = fc.constantFrom('n1', 'n2', 'n3', 'n4')
    const slotOf = (id: string): number => Number(id.slice(1))
    const tokenArb = fc.constantFrom('alpha', 'beta', 'gamma', 'delta')
    const whoArb = fc.constantFrom<'alice' | 'bob'>('alice', 'bob')
    const stepArb: fc.Arbitrary<Step> = fc.oneof(
      {
        weight: 6,
        arbitrary: fc.record({
          kind: fc.constant('upsert' as const),
          who: whoArb,
          id: idArb,
          token: tokenArb,
          spoofOther: fc.boolean(),
          vx: fc.integer({ min: -10, max: 10 }),
          vy: fc.integer({ min: -10, max: 10 }),
        }).map(r => ({ ...r, slot: slotOf(r.id) })),
      },
      {
        weight: 2,
        arbitrary: fc.record({
          kind: fc.constant('delete' as const),
          who: whoArb,
          id: idArb,
        }).map(r => ({ ...r, slot: slotOf(r.id) })),
      },
      {
        weight: 1,
        arbitrary: fc.record({
          kind: fc.constant('replaceBypass' as const),
          who: whoArb,
          id: idArb,
        }),
      },
      {
        weight: 1,
        arbitrary: fc.record({
          kind: fc.constant('illegalSql' as const),
          who: whoArb,
          sqlKind: fc.constantFrom<'dropTrigger' | 'pragma' | 'random' | 'dropNotes'>('dropTrigger', 'pragma', 'random', 'dropNotes'),
        }),
      },
    )

    const initOp = makeOp(logId, admin.publicKeyBytes, 'init', 100n, [{ topic: 'sql', input: { action: 'init' } }], 1)

    await fc.assert(
      fc.asyncProperty(
        fc.array(stepArb, { minLength: 8, maxLength: 18 }),
        fc.integer({ min: 1, max: 10_000 }),
        async (steps, shuffleSeed) => {
          const ops: KernelOperationInput[] = [initOp]
          // Reference ownership model: tracks who owns each row to assert RLS never leaks writes across owners.
          const expectedOwners = new Map<string, string>()
          for (let i = 0; i < steps.length; i++) {
            const s = steps[i]!
            const ts = BigInt(200 + i * 10)
            const whoKey = keysByWho[s.who]
            const whoHex = hexByWho[s.who]
            const otherHex = s.who === 'alice' ? bobHex : aliceHex
            if (s.kind === 'upsert') {
              const targetOwner = s.spoofOther ? otherHex : whoHex
              ops.push(makeOp(logId, whoKey, `op-${i}`, ts, [{
                topic: 'sql',
                input: { action: 'upsert', id: s.id, owner: targetOwner, body: `${s.token} item ${i}`, slot: s.slot, vec: [s.vx / 10, s.vy / 10] },
              }], i + 2))
              const cur = expectedOwners.get(s.id)
              if (!s.spoofOther && (cur === undefined || cur === whoHex)) expectedOwners.set(s.id, whoHex)
            } else if (s.kind === 'delete') {
              ops.push(makeOp(logId, whoKey, `op-${i}`, ts, [{
                topic: 'sql',
                input: { action: 'delete', id: s.id, slot: s.slot },
              }], i + 2))
              if (expectedOwners.get(s.id) === whoHex) expectedOwners.delete(s.id)
            } else if (s.kind === 'replaceBypass') {
              ops.push(makeOp(logId, whoKey, `op-${i}`, ts, [{
                topic: 'sql',
                input: {
                  action: 'rawUserSql',
                  sql: "INSERT OR REPLACE INTO notes (id, owner, body, updated_at) VALUES (?, ?, ?, datetime('now'))",
                  params: [s.id, whoHex, `replaced-by-${s.who}-${i}`],
                },
              }], i + 2))
              // INSERT OR REPLACE fires BEFORE DELETE (recursive_triggers = ON): allowed only on an
              // absent row or the caller's own row; NEVER allowed to replace another author's row.
              const cur = expectedOwners.get(s.id)
              if (cur === undefined || cur === whoHex) expectedOwners.set(s.id, whoHex)
            } else {
              const sql = s.sqlKind === 'dropTrigger'
                ? 'DROP TRIGGER _rls_notes_update'
                : s.sqlKind === 'pragma'
                  ? 'PRAGMA journal_mode = WAL'
                  : s.sqlKind === 'random'
                    ? 'SELECT random()'
                    : 'DROP TABLE notes'
              ops.push(makeOp(logId, whoKey, `op-${i}`, ts, [{
                topic: 'sql',
                input: { action: 'rawUserSql', sql },
              }], i + 2))
            }
          }

          // Deterministic Fisher-Yates shuffle of non-init ops (and also include initOp at a non-zero arrival index!).
          const shuffled = [...ops]
          let rng = shuffleSeed
          for (let i = shuffled.length - 1; i > 0; i--) {
            rng = (Math.imul(rng, 1664525) + 1013904223) >>> 0
            const j = rng % (i + 1)
            const tmp = shuffled[i]!
            shuffled[i] = shuffled[j]!
            shuffled[j] = tmp
          }

          // Replica A: canonical single-pass materialization.
          const casA = new ContentAddressedStore({ store: new MemoryBytesStore() })
          await seedStandardModules(casA)
          await casA.put(utf8(RLS_SQL_MODULE), [], 'public')
          const kernelA = new TopicKernel({ genesis, cas: casA, sqliteDriver: driver })

          // Replica B: aggressive CAS LRU eviction (maxCacheEntries: 8), shuffled incremental chunks, GC, and suffix folding!
          const casB = new ContentAddressedStore({ store: new MemoryBytesStore(), maxCacheEntries: 8 })
          await seedStandardModules(casB)
          await casB.put(utf8(RLS_SQL_MODULE), [], 'public')
          const kernelB = new TopicKernel({ genesis, cas: casB, sqliteDriver: driver, fold: { high: 6, keep: 2, checkpoint: 2 } })

          try {
            const resA = await kernelA.materialize(ops)
            expect(resA.pendingDependencies).toEqual([])

            const arrived: KernelOperationInput[] = []
            for (let i = 0; i < shuffled.length; i += 3) {
              arrived.push(...shuffled.slice(i, i + 3))
              await kernelB.materialize(arrived)
              if (i % 6 === 0) await casB.collectGarbage(kernelB.gcRoots())
            }
            // Final GC pass + verify cache restore parity on a fresh cold kernel C.
            await casB.collectGarbage(kernelB.gcRoots())
            expect(kernelB.revision().stateRoot).toBe(kernelA.revision().stateRoot)
            expect(kernelB.historyDigest).toBe(kernelA.historyDigest)

            // Every accepted/rejected outcome must match identically.
            expect(kernelB.outcomes.map(o => [o.opId, o.outcome, o.rejectionCode])).toEqual(
              kernelA.outcomes.map(o => [o.opId, o.outcome, o.rejectionCode]),
            )

            // Assert RLS ownership invariant against reference model: no author may ever overwrite
            // or hijack another author's row via UPDATE, DELETE, or INSERT OR REPLACE.
            const rowsA = await kernelA.query('sql', { kind: 'rows' }) as { rows: [string, string, string, string][] }
            const rowsB = await kernelB.query('sql', { kind: 'rows' }) as { rows: [string, string, string, string][] }
            expect(rowsB).toEqual(rowsA)
            const actualOwners = new Map(rowsA.rows.map(r => [r[0], r[1]]))
            expect(actualOwners).toEqual(expectedOwners)

            // FTS5 and sqlite-vec queries must match identically across A and B (including under LRU eviction).
            const ftsA = await kernelA.query('sql', { kind: 'fts', q: 'alpha' })
            const ftsB = await kernelB.query('sql', { kind: 'fts', q: 'alpha' })
            expect(ftsB).toEqual(ftsA)
            const vecA = await kernelA.query('sql', { kind: 'vec', q: [0.5, -0.5] })
            const vecB = await kernelB.query('sql', { kind: 'vec', q: [0.5, -0.5] })
            expect(vecB).toEqual(vecA)

            // Cold cache restore verification on fresh kernel C using B's GC'd CAS.
            const cacheB = kernelB.exportMaterializedCache()
            const kernelC = new TopicKernel({ genesis, cas: casB, sqliteDriver: driver })
            try {
              expect(await kernelC.restoreMaterializedCache(cacheB, ops)).toBe(true)
              expect(kernelC.revision().stateRoot).toBe(kernelA.revision().stateRoot)
              expect(await kernelC.query('sql', { kind: 'rows' })).toEqual(rowsA)
            } finally {
              kernelC.dispose()
            }
          } finally {
            kernelA.dispose()
            kernelB.dispose()
          }
        },
      ),
      { numRuns: 10, seed: 20261206 },
    )
  }, 60_000)

  it('rejects arbitrary SQL injection and non-deterministic expressions in applyRls / validateExpr without mutating state', async () => {
    const driver = await createSqliteCasDriver()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const stdImports = await seedStandardModules(cas)
    const modHash = await cas.put(utf8(RLS_SQL_MODULE), [], 'public')
    const admin = await generateSigningKeyPair()
    const adminHex = bytesToHex(admin.publicKeyBytes)
    const genesis: LogGenesis = {
      version: 1,
      privateLog: false,
      salt: new Uint8Array(16).fill(7),
      initialTopics: {
        $reducers: {
          runtime: {
            js: QUICKJS_RUNTIME_ID,
            builtins: { 'chronolog:sqlite': driver.builtinId, 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID },
          },
          imports: { ...stdImports, '@app/rls-fuzz': `cas:sha256-${modHash}` },
          topics: {
            $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
            sql: { module: '@app/rls-fuzz' },
          },
        },
        $admission: {
          members: { [adminHex]: { publicKey: adminHex, reader: true, writer: true, administrator: true, publisher: true } },
        },
        sql: { dbRoot: null },
      },
      limits: { maxMemoryBytes: 64 * 1024 * 1024, maxTopicStateBytes: 512 * 1024, maxUpdatesPerOp: 16, maxFuel: 2_000_000 },
    }
    const logId = genesisLogId(genesis)
    const kernel = new TopicKernel({ genesis, cas, sqliteDriver: driver })
    try {
      const init = makeOp(logId, admin.publicKeyBytes, 'init', 100n, [{ topic: 'sql', input: { action: 'init' } }], 1)
      await kernel.materialize([init])
      const baseSql = kernel.topic('sql')

      const maliciousExprs = [
        '1); DROP TABLE notes; --',
        '1 = 1); DELETE FROM notes; SELECT (1',
        "NEW.owner = actor() AND random() > 0",
        "1 = 1; ATTACH DATABASE ':memory:' AS evil",
        '   ',
        'SELECT * FROM notes; DROP TABLE notes',
        'NEW.owner = actor() END; CREATE TRIGGER pwn AFTER INSERT ON notes BEGIN SELECT 1; END; --',
      ]
      const ops: KernelOperationInput[] = [init]
      for (let i = 0; i < maliciousExprs.length; i++) {
        ops.push(makeOp(logId, admin.publicKeyBytes, `inj-${i}`, BigInt(200 + i), [{
          topic: 'sql',
          input: { action: 'setRlsExpr', expr: maliciousExprs[i]! },
        }], i + 2))
      }
      await kernel.materialize(ops)
      expect(kernel.topic('sql')).toEqual(baseSql)
      const outcomes = kernel.outcomes.slice(1)
      expect(outcomes.every(o => o.outcome === 'rejected')).toBe(true)
    } finally {
      kernel.dispose()
    }
  }, 30_000)
})
