import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from '@chronolog/peer-session'
import { createSqliteCasDriver } from './driver.js'

type Identity = ReturnType<typeof createLogIdentity>
type SqliteDriver = Awaited<ReturnType<typeof createSqliteCasDriver>>

const sandboxes: QuickJsSandbox[] = []
const track = (sandbox: QuickJsSandbox): QuickJsSandbox => { sandboxes.push(sandbox); return sandbox }
afterEach(() => { for (const sandbox of sandboxes.splice(0)) sandbox.dispose() })

/** A page log whose `app` domain runs `topics`; the owner administers it, `writers` are admitted as writers. */
async function pageLog(driver: SqliteDriver, topics: Readonly<Record<string, string>>, writers: readonly Identity[] = []) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, {
    creator: owner,
    domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: Object.keys(topics) }],
  })
  for (const w of writers) await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: w.publicKeyHex, role: 'writer' })
  const open = async (identity: Identity, sqliteDriver: SqliteDriver = driver, cas = new ContentAddressedStore({ store: new MemoryBytesStore() })) => {
    const session = await LogSession.open({
      logId: genesis.logId, identity, host, domains: genesis.domains,
      modules: { cas, sandbox: track(new QuickJsSandbox({ sqliteDriver })) },
    })
    await session.bootFromHost()
    return session
  }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const session = await open(owner, driver, cas)
  const imports = await seedStandardModules(cas)
  for (const [topic, source] of Object.entries(topics)) {
    const module = `cas:sha256-${await cas.put(utf8(source), [], 'public')}`
    expect((await session.bindTopic({ domain: 'app', topic, module, imports, initialState: null })).ok).toBe(true)
  }
  await session.syncWithHost()
  return { owner, session, open }
}

/** The fold's outcome of every part of a write, as `[status, reason]`. */
function statusOf(session: LogSession, factId: string, part = 0): readonly [string | undefined, string | null] {
  const rec = session.getEngine('app').getOutcome(factId, part)
  return [rec?.status, rec?.reason ?? null]
}

const utcSeconds = (ms: number) => new Date(ms).toISOString().slice(0, 19).replace('T', ' ')

const DB_PROGRAM = `
      import { openDb } from 'chronolog:sqlite';
      export default {
        reduce(state, tx) {
          const db = openDb(state?.dbRoot ?? null);
          if (tx.payload.action === 'init') {
            db.exec(\`
              CREATE TABLE items (id TEXT PRIMARY KEY, body TEXT NOT NULL, author TEXT NOT NULL, created_at TEXT NOT NULL, local_at TEXT NOT NULL, op TEXT NOT NULL);
              CREATE VIRTUAL TABLE items_fts USING fts5(id, body);
              CREATE VIRTUAL TABLE items_vec USING vec0(embedding float[2]);
            \`);
            return { ok: true, state: { dbRoot: db.commit() } };
          }
          if (tx.payload.action === 'add') {
            db.exec(
              "INSERT INTO items (id, body, author, created_at, local_at, op) VALUES (?, ?, actor(), datetime('now'), datetime('now', 'localtime'), op_id())",
              [tx.payload.id, tx.payload.body],
            );
            db.exec('INSERT INTO items_fts (id, body) VALUES (?, ?)', [tx.payload.id, tx.payload.body]);
            if (tx.payload.vec) {
              db.exec('INSERT INTO items_vec (rowid, embedding) VALUES (?, ?)', [tx.payload.rowid, JSON.stringify(tx.payload.vec)]);
            }
            return { ok: true, state: { dbRoot: db.commit() } };
          }
          if (tx.payload.action === 'tryRandom') {
            db.exec('SELECT random()');
            return { ok: true, state: { dbRoot: db.commit() } };
          }
          if (tx.payload.action === 'checkChanges') {
            const res = db.query('SELECT changes(), last_insert_rowid()');
            return { ok: true, state: { dbRoot: state.dbRoot, check: res.rows[0] } };
          }
          return { ok: false, code: 'unknown' };
        },
        query(state, input) {
          const db = openDb(state?.dbRoot ?? null);
          if (input.kind === 'all') return db.query('SELECT id, body, author, created_at, local_at FROM items ORDER BY id');
          if (input.kind === 'fts') return db.query('SELECT id FROM items_fts WHERE items_fts MATCH ?', [input.q]);
          if (input.kind === 'vec') return db.query('SELECT rowid, distance FROM items_vec WHERE embedding MATCH ? ORDER BY distance LIMIT 2', [JSON.stringify(input.q)]);
          return null;
        },
      };
    `

const RLS_PROGRAM = `
      import { openDb } from 'chronolog:sqlite';
      import { applyRls, ensureTableOwners, getOwnedTables, recordTableOwners } from 'chronolog/rls';

      export default {
        reduce(state, tx, ctx) {
          if (!ctx.can('writer')) return { ok: false, code: 'unauthorized' };
          const isAdmin = ctx.can('administrator');
          const db = openDb(state?.dbRoot ?? null);

          if (tx.payload.action === 'adminMigrate') {
            if (!isAdmin) return { ok: false, code: 'admin_required' };
            db.exec(tx.payload.sql, tx.payload.params || [], { mode: 'admin' });
            if (tx.payload.rls) applyRls(db, tx.payload.rls);
            return { ok: true, state: { dbRoot: db.commit() } };
          }

          if (tx.payload.action === 'userSql') {
            const owned = isAdmin ? [] : getOwnedTables(db, tx.author);
            const res = db.exec(tx.payload.sql, tx.payload.params || [], {
              mode: isAdmin ? 'admin' : 'user',
              ddl: { createTable: true, alterTable: owned, dropTable: owned, indexOn: owned },
            });
            if (!isAdmin && (res.createdTables.length > 0 || res.droppedTables.length > 0)) {
              recordTableOwners(db, res.createdTables, res.droppedTables, tx.author);
              // Default owner-only RLS on newly created user tables
              const defaults = {};
              for (const t of res.createdTables) {
                const expr = "actor() = '" + tx.author + "'";
                defaults[t] = { insert: expr, update: expr, delete: expr };
              }
              if (res.createdTables.length > 0) applyRls(db, defaults);
            }
            return { ok: true, state: { dbRoot: db.commit() } };
          }

          if (tx.payload.action === 'setPolicy') {
            ensureTableOwners(db);
            const owned = getOwnedTables(db, tx.author);
            if (!isAdmin && !owned.includes(tx.payload.table)) return { ok: false, code: 'table_owner_required' };
            applyRls(db, { [tx.payload.table]: tx.payload.policy });
            return { ok: true, state: { dbRoot: db.commit() } };
          }

          return { ok: false, code: 'unknown_action' };
        },
        query(state, input) {
          const db = openDb(state?.dbRoot ?? null);
          return db.query(input.sql, input.params || []);
        },
      };
    `

const ATOMIC_PROGRAM = `
      import { openDb } from 'chronolog:sqlite';
      const spin = () => { let x = 0; while (true) x++; };
      export default {
        reduce(state, tx) {
          const db = openDb(state?.dbRoot ?? null);
          if (tx.payload.action === 'init') db.exec('CREATE TABLE t(v TEXT)');
          db.exec('INSERT INTO t(v) VALUES (?)', [tx.payload.v]);
          const next = { dbRoot: db.commit(), n: (state?.n ?? 0) + 1 };
          if (tx.payload.spin) {
            try { spin(); } catch { return { ok: true, state: next, events: [{ topic: 'db.caught', payload: null }] }; }
            finally { db.exec("INSERT INTO t(v) VALUES ('finally')"); }
          }
          if (tx.payload.refuse) return { ok: false, code: 'refused_after_write' };
          return { ok: true, state: next, events: [{ topic: 'db.wrote', payload: tx.payload.v }] };
        },
        query(state) { return state === null ? [] : openDb(state.dbRoot).query('SELECT v FROM t ORDER BY rowid').rows.map(r => r[0]); },
      };
    `

describe('sqlite-cas.wasm + RLS', () => {
  it('runs deterministic SQL + sqlite-vec + fts5, refolds a late authored write and reaches the same dbRoot cold', async () => {
    const driver = await createSqliteCasDriver()
    const late = createLogIdentity()
    const { owner, session, open } = await pageLog(driver, { db: DB_PROGRAM }, [late])
    const write = async (s: LogSession, input: unknown, authorTimeMs: number) => {
      const res = await s.authorCommand({ domain: 'app', topic: 'db', command: 'run', input, authorTimeMs })
      await s.syncWithHost()
      return res
    }
    // Dated after the bindings (authored order)
    const t0 = Date.now() + 1
    expect((await write(session, { action: 'init' }, t0)).provisionalOutcome?.status).toBe('accepted')
    for (let i = 1; i <= 10; i++) {
      const res = await write(session, { action: 'add', id: `item-${String(i).padStart(2, '0')}`, body: `hello world ${i}`, rowid: i, vec: [i * 0.1, 1.0 - i * 0.1] }, t0 + i * 100)
      expect(res.provisionalOutcome?.status).toBe('accepted')
    }
    const all = await session.query('app', 'db', { kind: 'all' }) as { rows: unknown[][] }
    expect(all.rows.length).toBe(10)
    // datetime('now') and datetime('now', 'localtime') are the write's signed author time, in UTC
    expect(all.rows[0]![3]).toBe(utcSeconds(t0 + 100))
    expect(all.rows[0]![4]).toBe(utcSeconds(t0 + 100))
    expect(all.rows[0]![2]).toBe(owner.publicKeyHex)
    expect(await session.query('app', 'db', { kind: 'fts', q: 'world' })).toMatchObject({ columns: ['id'] })
    expect((await session.query('app', 'db', { kind: 'vec', q: [0.1, 0.9] }) as { rows: unknown[][] }).rows[0]![0]).toBe(1)

    // random() is refused deterministically; changes() and last_insert_rowid() start at [0, 0] on a fresh openDb()
    const rand = await write(session, { action: 'tryRandom' }, t0 + 1_100)
    expect(rand.provisionalOutcome?.status).toBe('rejected')
    expect(statusOf(session, rand.factId)[0]).toBe('rejected')
    await write(session, { action: 'checkChanges' }, t0 + 1_200)
    expect((session.getEngine('app').getTopicState('db') as { check: number[] }).check).toEqual([0, 0])

    // Another author's write dated before ten of them: the owner refolds it into authored order
    const writer = await open(late)
    await writer.syncWithHost()
    await write(writer, { action: 'add', id: 'item-00-late', body: 'arrived late', rowid: 99, vec: [0.5, 0.5] }, t0 + 50)
    await session.syncWithHost()
    const ids = (await session.query('app', 'db', { kind: 'all' }) as { rows: unknown[][] }).rows.map(r => r[0])
    expect(ids).toEqual(['item-00-late', ...Array.from({ length: 10 }, (_, i) => `item-${String(i + 1).padStart(2, '0')}`)])
    const warm = session.getEngine('app')
    const warmRoot = (warm.getTopicState('db') as { dbRoot: string }).dbRoot

    // A cold replica (fresh CAS, static WebAssembly.Module) folds the same facts to the same dbRoot and state root
    const wasmBytes = readFileSync(resolve(import.meta.dirname, '../wasm/sqlite-cas.wasm'))
    const cold = await open(createLogIdentity(), await createSqliteCasDriver({ wasmModule: new WebAssembly.Module(wasmBytes) }))
    await cold.syncWithHost()
    expect((cold.getEngine('app').getTopicState('db') as { dbRoot: string }).dbRoot).toBe(warmRoot)
    expect(cold.getEngine('app').computeStateRoot()).toBe(warm.computeStateRoot())
    expect((await cold.query('app', 'db', { kind: 'all' }) as { rows: unknown[][] }).rows.length).toBe(11)
  }, 120_000)

  it('enforces Postgres-style chronolog/rls write guards, blocks INSERT OR REPLACE bypass & SQL injection, and supports non-admin table creation', async () => {
    const driver = await createSqliteCasDriver()
    const alice = createLogIdentity(), bob = createLogIdentity()
    const { session, open } = await pageLog(driver, { sql: RLS_PROGRAM }, [alice, bob])
    const sessions = new Map<Identity, LogSession>([[alice, await open(alice)], [bob, await open(bob)]])
    const aliceHex = alice.publicKeyHex, bobHex = bob.publicKeyHex
    let at = Date.now() + 1
    const run = async (who: Identity | 'admin', input: unknown) => {
      const s = who === 'admin' ? session : sessions.get(who)!
      await s.syncWithHost()
      const res = await s.authorCommand({ domain: 'app', topic: 'sql', command: 'run', input, authorTimeMs: at++ })
      await s.syncWithHost()
      await session.syncWithHost()
      return statusOf(session, res.factId)[0]
    }
    // 1. The admin creates the tasks table with Postgres-style write RLS
    expect(await run('admin', {
      action: 'adminMigrate',
      sql: 'CREATE TABLE tasks (id TEXT PRIMARY KEY, owner TEXT NOT NULL, title TEXT NOT NULL)',
      rls: { tasks: { insert: 'NEW.owner = actor()', update: 'OLD.owner = actor() AND NEW.owner = actor()', delete: 'OLD.owner = actor()' } },
    })).toBe('accepted')
    // 2. Alice inserts her own task
    expect(await run(alice, { action: 'userSql', sql: "INSERT INTO tasks VALUES ('t1', actor(), 'Alice task')" })).toBe('accepted')
    // 3. Bob cannot overwrite Alice's task with UPDATE
    expect(await run(bob, { action: 'userSql', sql: "UPDATE tasks SET title = 'hacked' WHERE id = 't1'" })).toBe('rejected')
    // 4. Nor with INSERT OR REPLACE (recursive_triggers = ON runs the DELETE guard)
    expect(await run(bob, { action: 'userSql', sql: "INSERT OR REPLACE INTO tasks VALUES ('t1', actor(), 'replaced!')" })).toBe('rejected')
    // 5. Nor drop the RLS trigger (mode: 'user')
    expect(await run(bob, { action: 'userSql', sql: 'DROP TRIGGER _rls_tasks_update' })).toBe('rejected')
    // 6. Non-admin Alice creates her own table, an index and a row in one write
    expect(await run(alice, { action: 'userSql', sql: `
      CREATE TABLE alice_notes (id TEXT PRIMARY KEY, body TEXT, shared_with TEXT);
      CREATE INDEX idx_alice_notes ON alice_notes(shared_with);
      INSERT INTO alice_notes VALUES ('n1', 'draft', '${bobHex}');
    ` })).toBe('accepted')
    // 7. Bob cannot edit it before Alice shares it (default owner-only RLS)
    expect(await run(bob, { action: 'userSql', sql: "UPDATE alice_notes SET body = 'nope' WHERE id = 'n1'" })).toBe('rejected')
    // 8. SQL injection inside a policy expression is refused (read-only validation)
    expect(await run(alice, { action: 'setPolicy', table: 'alice_notes', policy: { update: "1=1) THEN RAISE(ABORT, 'x') END; DROP TABLE tasks; --" } })).toBe('rejected')
    // 9. Alice installs a custom policy that lets Bob update shared rows
    expect(await run(alice, { action: 'setPolicy', table: 'alice_notes', policy: {
      insert: `actor() = '${aliceHex}'`, update: `actor() = '${aliceHex}' OR OLD.shared_with = actor()`, delete: `actor() = '${aliceHex}'`,
    } })).toBe('accepted')
    // 10. Now Bob can update the shared note
    expect(await run(bob, { action: 'userSql', sql: "UPDATE alice_notes SET body = 'collab edit!' WHERE id = 'n1'" })).toBe('accepted')
    // 11. But still cannot drop Alice's table
    expect(await run(bob, { action: 'userSql', sql: 'DROP TABLE alice_notes' })).toBe('rejected')

    expect((await session.query('app', 'sql', { sql: 'SELECT id, title FROM tasks' }) as { rows: unknown[][] }).rows).toEqual([['t1', 'Alice task']])
    expect((await session.query('app', 'sql', { sql: 'SELECT id, body FROM alice_notes' }) as { rows: unknown[][] }).rows).toEqual([['n1', 'collab edit!']])
  }, 120_000)

  it('meters SQLite VM steps with the invocation fuel budget (runaway CTEs end as vm:fuel_exhausted)', async () => {
    const driver = await createSqliteCasDriver()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const hash = await cas.put(utf8(`
      import { openDb } from 'chronolog:sqlite';
      export default {
        reduce(_s, tx) {
          const db = openDb(null);
          let out;
          try {
            db.exec('CREATE TABLE t(n INTEGER)');
            db.exec('INSERT INTO t SELECT count(*) FROM (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < ?) SELECT x FROM c)', [tx.payload.n]);
            out = db.query('SELECT n FROM t').rows[0][0];
          } catch (e) { out = 'caught'; }
          return { ok: true, state: out };
        },
      };
    `), [], 'private')
    const run = async (sandbox: QuickJsSandbox, n: number, maxFuel: number) => sandbox.invoke({
      imports: { 'app/sql': `cas:sha256-${hash}` },
      builtins: { 'chronolog:sqlite': driver.builtinId },
      moduleSpecifier: 'app/sql',
      logId: 'ab'.repeat(32),
      exportName: 'default',
      method: 'reduce',
      state: null,
      payload: { n },
      tx: { opId: '0'.repeat(64), author: '1'.repeat(3904), authorTimestampMs: 1, operationId: 'sql' },
      topics: {},
      cas,
      casPartition: 'private',
      readOnly: false,
      executionState: null, publicOnly: false, maxMemoryBytes: 32 * 1024 * 1024,
      maxFuel,
    })
    const a = new QuickJsSandbox({ sqliteDriver: driver })
    expect(await run(a, 100, 1_000)).toEqual({ ok: true, value: { ok: true, state: 100 } })
    // Catching the aborted statement cannot buy more fuel.
    expect(await run(a, 50_000_000, 1_000)).toEqual({ ok: false, code: 'vm:fuel_exhausted' })
    // The exhaustion threshold is a pure function of the SQL and budget.
    const threshold = async (sandbox: QuickJsSandbox): Promise<number> => {
      let lo = 1
      let hi = 1_000
      while (lo < hi) {
        const mid = Math.floor((lo + hi) / 2)
        if ((await run(sandbox, 20_000, mid)).ok) hi = mid
        else lo = mid + 1
      }
      return lo
    }
    const t1 = await threshold(a)
    expect(t1).toBeGreaterThan(20)
    expect(await threshold(new QuickJsSandbox({ sqliteDriver: driver }))).toBe(t1)
  })

  it('keeps a write atomic: one whose part exhausts its fuel or refuses leaves no state or SQL writes in any part', async () => {
    const driver = await createSqliteCasDriver()
    const { session } = await pageLog(driver, { db: ATOMIC_PROGRAM, other: ATOMIC_PROGRAM })
    let at = Date.now() + 1
    const write = (input: unknown, more: { topic: string; input: unknown }[] = [], gasLimit?: number) => session.authorCommand({
      domain: 'app', topic: 'db', command: 'run', input, authorTimeMs: at++,
      ...(gasLimit === undefined ? {} : { gasLimit }),
      more: more.map(m => ({ ...m, command: 'run' })),
    })
    const init = await write({ action: 'init', v: 'a' }, [{ topic: 'other', input: { action: 'init', v: 'x' } }])
    // One part that wrote SQL and committed, then exhausted its fuel inside try/catch/finally
    const spinOne = await write({ v: 'lost', spin: true }, [], 4_000)
    // A part that exhausts its fuel, then one that would succeed: neither commits
    const spinFirst = await write({ v: 'lost-first', spin: true }, [{ topic: 'other', input: { v: 'lost-y' } }], 4_000)
    // A first part that succeeded (SQL write) and a second that wrote SQL, then refused: the whole write rolls back
    const refuseSecond = await write({ v: 'lost-too' }, [{ topic: 'other', input: { v: 'lost-z', refuse: true } }])
    const after = await write({ v: 'b' })
    expect([statusOf(session, init.factId, 0)[0], statusOf(session, init.factId, 1)[0]]).toEqual(['accepted', 'accepted'])
    expect(statusOf(session, spinOne.factId)[0]).toBe('fuel_exhausted')
    expect(statusOf(session, spinFirst.factId, 0)[0]).toBe('fuel_exhausted')
    expect(statusOf(session, spinFirst.factId, 1)[0]).toBe('rejected')
    expect(statusOf(session, refuseSecond.factId, 0)[0]).toBe('rejected')
    expect(statusOf(session, refuseSecond.factId, 1)).toEqual(['rejected', expect.stringContaining('refused_after_write')])
    expect(statusOf(session, after.factId)[0]).toBe('accepted')
    expect(await session.query('app', 'db', {})).toEqual(['a', 'b'])
    expect(await session.query('app', 'other', {})).toEqual(['x'])
    const engine = session.getEngine('app')
    expect((engine.getTopicState('db') as { n: number }).n).toBe(2)
    expect((engine.getTopicState('other') as { n: number }).n).toBe(1)
    expect(session.topicLastOp('db')).toBe(after.factId)
    expect(session.topicLastOp('other')).toBe(init.factId)
  }, 120_000)
})

describe('sqlite-cas glue environment', () => {
  // workerd with nodejs_compat reports process.versions.node but has no import.meta.url in a
  // bundled Worker: a glue with a Node branch called createRequire(undefined) there and threw.
  it('is built for web and worker only: no Node branch, no node:module import', () => {
    const glue = readFileSync(resolve(import.meta.dirname, '../wasm/sqlite-cas.mjs'), 'utf8')
    expect(glue).not.toMatch(/createRequire|\["mod","ule"\]|import\("module"\)|require\("fs"\)/)
    expect(glue).toMatch(/Module\["instantiateWasm"\]/)
  })
})
