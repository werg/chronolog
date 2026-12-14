import { afterEach, describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from '@chronolog/peer-session'
import { createSqliteCasDriver } from 'chronolog-db'

type Identity = ReturnType<typeof createLogIdentity>
type SqliteDriver = Awaited<ReturnType<typeof createSqliteCasDriver>>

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

const sandboxes: QuickJsSandbox[] = []
const track = (sandbox: QuickJsSandbox): QuickJsSandbox => { sandboxes.push(sandbox); return sandbox }
afterEach(() => { for (const sandbox of sandboxes.splice(0)) sandbox.dispose() })

/** A page log whose `sql` topic runs `RLS_SQL_MODULE`: the owner administers it, `writers` write. */
async function rlsLog(driver: SqliteDriver, writers: readonly Identity[]) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['sql'] }] })
  for (const w of writers) await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: w.publicKeyHex, role: 'writer' })
  const open = async (identity: Identity, cas = new ContentAddressedStore({ store: new MemoryBytesStore() })) => {
    const session = await LogSession.open({ logId: genesis.logId, identity, host, domains: genesis.domains, modules: { cas, sandbox: track(new QuickJsSandbox({ sqliteDriver: driver })) } })
    await session.bootFromHost()
    return session
  }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const admin = await open(owner, cas)
  const imports = await seedStandardModules(cas)
  const module = `cas:sha256-${await cas.put(utf8(RLS_SQL_MODULE), [], 'public')}`
  expect((await admin.bindTopic({ domain: 'app', topic: 'sql', module, imports, initialState: { dbRoot: null } })).ok).toBe(true)
  await admin.syncWithHost()
  return { admin, open }
}

/** Every write's first part, as `[factId, status, reason]`, in the fold's authored order. */
const outcomesOf = (s: LogSession) => s.getEngine('app').listOutcomes().map(o => [o.factId, o.status, o.reason ?? null])

describe('SQLite-CAS + FTS5 + sqlite-vec + chronolog/rls stateful fuzz suite on the page log', () => {
  it('converges identically across shuffled submissions, incremental refolds and CAS LRU eviction while enforcing RLS', async () => {
    const driver = await createSqliteCasDriver()
    const alice = createLogIdentity(), bob = createLogIdentity()
    const hexByWho = { alice: alice.publicKeyHex, bob: bob.publicKeyHex } as const
    const aliceHex = hexByWho.alice, bobHex = hexByWho.bob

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

    await fc.assert(
      fc.asyncProperty(
        fc.array(stepArb, { minLength: 8, maxLength: 14 }),
        fc.integer({ min: 1, max: 10_000 }),
        async (steps, shuffleSeed) => {
          const { admin, open } = await rlsLog(driver, [alice, bob])
          const authors = { alice: await open(alice), bob: await open(bob) } as const
          // Replica B: a CAS that keeps 8 nodes in memory, refolding as writes arrive out of authored order
          const replica = await open(createLogIdentity(), new ContentAddressedStore({ store: new MemoryBytesStore(), maxCacheEntries: 8 }))
          const t0 = Date.now() + 1
          expect((await admin.authorCommand({ domain: 'app', topic: 'sql', command: 'run', input: { action: 'init' }, authorTimeMs: t0 })).provisionalOutcome?.status).toBe('accepted')
          await admin.syncWithHost()

          // Reference ownership model: who owns each row, so RLS never leaks writes across owners
          const expectedOwners = new Map<string, string>()
          const writes: { readonly who: 'alice' | 'bob'; readonly input: unknown; readonly authorTimeMs: number }[] = []
          for (let i = 0; i < steps.length; i++) {
            const s = steps[i]!
            const whoHex = hexByWho[s.who]
            const otherHex = s.who === 'alice' ? bobHex : aliceHex
            const authorTimeMs = t0 + 10 + i * 10
            if (s.kind === 'upsert') {
              const targetOwner = s.spoofOther ? otherHex : whoHex
              writes.push({ who: s.who, authorTimeMs, input: { action: 'upsert', id: s.id, owner: targetOwner, body: `${s.token} item ${i}`, slot: s.slot, vec: [s.vx / 10, s.vy / 10] } })
              const cur = expectedOwners.get(s.id)
              if (!s.spoofOther && (cur === undefined || cur === whoHex)) expectedOwners.set(s.id, whoHex)
            } else if (s.kind === 'delete') {
              writes.push({ who: s.who, authorTimeMs, input: { action: 'delete', id: s.id, slot: s.slot } })
              if (expectedOwners.get(s.id) === whoHex) expectedOwners.delete(s.id)
            } else if (s.kind === 'replaceBypass') {
              writes.push({ who: s.who, authorTimeMs, input: {
                action: 'rawUserSql',
                sql: "INSERT OR REPLACE INTO notes (id, owner, body, updated_at) VALUES (?, ?, ?, datetime('now'))",
                params: [s.id, whoHex, `replaced-by-${s.who}-${i}`],
              } })
              // INSERT OR REPLACE fires BEFORE DELETE (recursive_triggers = ON): allowed only on an
              // absent row or the caller's own row; never on another author's row
              const cur = expectedOwners.get(s.id)
              if (cur === undefined || cur === whoHex) expectedOwners.set(s.id, whoHex)
            } else {
              const sql = s.sqlKind === 'dropTrigger' ? 'DROP TRIGGER _rls_notes_update'
                : s.sqlKind === 'pragma' ? 'PRAGMA journal_mode = WAL'
                  : s.sqlKind === 'random' ? 'SELECT random()' : 'DROP TABLE notes'
              writes.push({ who: s.who, authorTimeMs, input: { action: 'rawUserSql', sql } })
            }
          }

          // Submit in a deterministic Fisher-Yates order: the fold sorts by authored time, not arrival
          const shuffled = [...writes]
          let rng = shuffleSeed
          for (let i = shuffled.length - 1; i > 0; i--) {
            rng = (Math.imul(rng, 1664525) + 1013904223) >>> 0
            const j = rng % (i + 1)
            const tmp = shuffled[i]!
            shuffled[i] = shuffled[j]!
            shuffled[j] = tmp
          }
          for (let i = 0; i < shuffled.length; i++) {
            const w = shuffled[i]!
            const author = authors[w.who]
            await author.syncWithHost()
            await author.authorCommand({ domain: 'app', topic: 'sql', command: 'run', input: w.input, authorTimeMs: w.authorTimeMs })
            await author.syncWithHost()
            if (i % 3 === 2) await replica.syncWithHost()
          }
          // Replica A folds every write in one pass; replica B folded them as they arrived
          await admin.syncWithHost()
          await replica.syncWithHost()
          const a = admin.getEngine('app'), b = replica.getEngine('app')
          expect(b.computeStateRoot()).toBe(a.computeStateRoot())
          expect(outcomesOf(replica)).toEqual(outcomesOf(admin))
          expect(a.listOutcomes()).toHaveLength(writes.length + 1)

          const rowsA = await admin.query('app', 'sql', { kind: 'rows' }) as { rows: [string, string, string, string][] }
          expect(await replica.query('app', 'sql', { kind: 'rows' })).toEqual(rowsA)
          expect(new Map(rowsA.rows.map(r => [r[0], r[1]]))).toEqual(expectedOwners)
          // FTS5 and sqlite-vec answer identically, including under LRU eviction
          expect(await replica.query('app', 'sql', { kind: 'fts', q: 'alpha' })).toEqual(await admin.query('app', 'sql', { kind: 'fts', q: 'alpha' }))
          expect(await replica.query('app', 'sql', { kind: 'vec', q: [0.5, -0.5] })).toEqual(await admin.query('app', 'sql', { kind: 'vec', q: [0.5, -0.5] }))
          for (const sandbox of sandboxes.splice(0)) sandbox.dispose()
        },
      ),
      { numRuns: 6, seed: 20261206 },
    )
  }, 300_000)

  it('rejects arbitrary SQL injection and non-deterministic expressions in applyRls / validateExpr without mutating state', async () => {
    const driver = await createSqliteCasDriver()
    const { admin } = await rlsLog(driver, [])
    let at = Date.now() + 1
    expect((await admin.authorCommand({ domain: 'app', topic: 'sql', command: 'run', input: { action: 'init' }, authorTimeMs: at++ })).provisionalOutcome?.status).toBe('accepted')
    const engine = admin.getEngine('app')
    const baseSql = engine.getTopicState('sql')
    const maliciousExprs = [
      '1); DROP TABLE notes; --',
      '1 = 1); DELETE FROM notes; SELECT (1',
      "NEW.owner = actor() AND random() > 0",
      "1 = 1; ATTACH DATABASE ':memory:' AS evil",
      '   ',
      'SELECT * FROM notes; DROP TABLE notes',
      'NEW.owner = actor() END; CREATE TRIGGER pwn AFTER INSERT ON notes BEGIN SELECT 1; END; --',
    ]
    for (const expr of maliciousExprs) {
      const res = await admin.authorCommand({ domain: 'app', topic: 'sql', command: 'run', input: { action: 'setRlsExpr', expr }, authorTimeMs: at++ })
      expect(engine.getOutcome(res.factId, 0)?.status).toBe('rejected')
    }
    expect(engine.getTopicState('sql')).toEqual(baseSql)
    // The nearest accepted policy: a clean deterministic expression installs
    const clean = await admin.authorCommand({ domain: 'app', topic: 'sql', command: 'run', input: { action: 'setRlsExpr', expr: 'NEW.owner = actor()' }, authorTimeMs: at })
    expect(engine.getOutcome(clean.factId, 0)?.status).toBe('accepted')
  }, 60_000)
})
