import type { ReducerSandbox } from '../../materializer/src/reducer-host.js'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { seedStandardModules } from '@chronolog/materializer'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity, stateRootOf } from '@chronolog/peer-session'
import { createSqliteCasDriver } from './driver.js'
import type { SqliteIntrospectionHooks } from '../../materializer/src/sqlite-driver.js'
import { createInProcessSandbox } from '@chronolog/materializer'

type Identity = ReturnType<typeof createLogIdentity>
type SqliteDriver = Awaited<ReturnType<typeof createSqliteCasDriver>>

const sandboxes: ReducerSandbox[] = []
const track = (sandbox: ReducerSandbox): ReducerSandbox => { sandboxes.push(sandbox); return sandbox }
afterEach(() => { for (const sandbox of sandboxes.splice(0)) sandbox.dispose() })

/** A page log whose `app` domain runs `topics`; the owner administers it, `writers` are admitted as writers. */
async function pageLog(driver: SqliteDriver, topics: Readonly<Record<string, string>>, writers: readonly Identity[] = []) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, {
    creator: owner,
  })
  for (const w of writers) await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: w.publicKeyHex, role: 'writer' })
  const open = async (identity: Identity, sqliteDriver: SqliteDriver = driver, cas = new ContentAddressedStore({ store: new MemoryBytesStore() })) => {
    const session = await LogSession.open({
      logId: genesis.logId, identity, host, genesis,
      modules: { cas, sandbox: track(createInProcessSandbox({ sqliteDriver })) },
    })
    await session.bootFromHost()
    return session
  }
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const session = await open(owner, driver, cas)
  const imports = await seedStandardModules(cas)
  for (const [topic, source] of Object.entries(topics)) {
    const module = `cas:sha256-${await cas.put(utf8(source), [], 'public')}`
    expect((await session.bindTopic({ topic, module, imports, initialState: null })).ok).toBe(true)
  }
  await session.syncWithHost()
  return { owner, session, open }
}

/** The fold's outcome of every part of a write, as `[status, reason]`. */
function statusOf(session: LogSession, factId: string, part = 0): readonly [string | undefined, string | null] {
  const rec = session.getEngine().getOutcome(factId, part)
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
          ctx.need('write');
          const binds = ctx.can('bind');
          const db = openDb(state?.dbRoot ?? null);

          if (tx.payload.action === 'adminMigrate') {
            ctx.need('bind');
            db.exec(tx.payload.sql, tx.payload.params || [], { mode: 'admin' });
            if (tx.payload.rls) applyRls(db, tx.payload.rls);
            return { ok: true, state: { dbRoot: db.commit() } };
          }

          if (tx.payload.action === 'userSql') {
            const owned = binds ? [] : getOwnedTables(db, tx.author);
            const res = db.exec(tx.payload.sql, tx.payload.params || [], {
              mode: binds ? 'admin' : 'user',
              ddl: { createTable: true, alterTable: owned, dropTable: owned, indexOn: owned },
            });
            if (!binds && (res.createdTables.length > 0 || res.droppedTables.length > 0)) {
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
            if (!binds && !owned.includes(tx.payload.table)) return { ok: false, code: 'table_owner_required' };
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

describe('rights and circles asked from SQL', () => {
  it('hands the hooks the word or circle, who and the place, with the actor where nobody is named', async () => {
    const driver = await createSqliteCasDriver()
    const actor = 'b'.repeat(64), other = 'c'.repeat(64)
    const asked: unknown[][] = []
    const db = driver.openDb({
      dbRoot: null, cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), partition: 'private',
      actor, opId: 'a'.repeat(64), opTimeMs: 1n, readOnly: true,
      onMissingCas: hash => { throw new Error(hash) },
      introspection: {
        can: (word, who, at) => { asked.push(['can', word, who, at]); return who === actor },
        inCircle: (circle, who) => { asked.push(['inCircle', circle, who]); return who === other },
        viaHead: (word, who, at) => { asked.push(['viaHead', word, who, at]); return who === actor ? `pid:${other}` : null },
      },
    })
    const ask = (call: string): readonly [unknown, unknown[][]] => {
      const answer = db.query(`SELECT ${call}`).rows[0]![0]
      return [answer, asked.splice(0)]
    }
    expect(ask("chronolog_can('bind')")).toEqual([1, [['can', 'bind', actor, undefined]]])
    expect(ask(`chronolog_can('bind', '${other}')`)).toEqual([0, [['can', 'bind', other, undefined]]])
    expect(ask("chronolog_can('bind', NULL, 'crm')")).toEqual([1, [['can', 'bind', actor, 'crm']]])
    expect(ask(`chronolog_can('bind', '${other}', '/')`)).toEqual([0, [['can', 'bind', other, '/']]])
    expect(ask("chronolog_can('bind', NULL, NULL)")).toEqual([1, [['can', 'bind', actor, undefined]]])
    expect(ask("chronolog_in_circle('finance')")).toEqual([0, [['inCircle', 'finance', actor]]])
    expect(ask("chronolog_in_circle('finance', NULL)")).toEqual([0, [['inCircle', 'finance', actor]]])
    expect(ask(`chronolog_in_circle('finance', '${other}')`)).toEqual([1, [['inCircle', 'finance', other]]])
    expect(ask("chronolog_via_head('write')")).toEqual([`pid:${other}`, [['viaHead', 'write', actor, undefined]]])
    expect(ask("chronolog_via_head('write', NULL, 'crm')")).toEqual([`pid:${other}`, [['viaHead', 'write', actor, 'crm']]])
    expect(ask(`chronolog_via_head('write', '${other}', NULL)`)).toEqual([null, [['viaHead', 'write', other, undefined]]])
    for (const call of ['chronolog_via_head(NULL)', "chronolog_via_head('write', 7)", "chronolog_via_head('write', NULL, 7)"]) expect(ask(call)).toEqual([null, []])
    // What is no text names no word, nobody and no place: no, and nothing is asked about the actor or this topic
    for (const call of ['chronolog_can(NULL)', "chronolog_can('bind', 7)", "chronolog_can('bind', NULL, 7)", 'chronolog_in_circle(NULL)', "chronolog_in_circle('finance', 7)"]) {
      expect(ask(call)).toEqual([0, []])
    }
    db.close()
  })

  it('raises what a hook throws after the statement, and answers no without a hook', async () => {
    const driver = await createSqliteCasDriver()
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const open = (introspection: SqliteIntrospectionHooks) => driver.openDb({
      dbRoot: null, cas, partition: 'private', actor: 'b'.repeat(64), opId: 'a'.repeat(64), opTimeMs: 1n, readOnly: true,
      onMissingCas: hash => { throw new Error(hash) }, introspection,
    })
    const refuse = () => { throw new Error('capability:unknown') }
    const throwing = open({ can: refuse, inCircle: refuse })
    expect(() => throwing.query("SELECT chronolog_can('nobody')")).toThrow('capability:unknown')
    expect(() => throwing.query("SELECT chronolog_in_circle('nobody')")).toThrow('capability:unknown')
    throwing.close()
    const silent = open({})
    expect(silent.query("SELECT chronolog_can('bind'), chronolog_in_circle('finance')").rows).toEqual([[0, 0]])
    silent.close()
  })
})

describe('sqlite-cas.wasm + RLS', () => {
  it('runs deterministic SQL + sqlite-vec + fts5, refolds a late authored write and reaches the same dbRoot cold', async () => {
    const driver = await createSqliteCasDriver()
    const late = createLogIdentity()
    const { owner, session, open } = await pageLog(driver, { db: DB_PROGRAM }, [late])
    const write = async (s: LogSession, input: unknown, authorTimeMs: number) => {
      const res = await s.authorCommand({ topic: 'db', command: 'run', input, authorTimeMs })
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
    const all = await session.query('db', { kind: 'all' }) as { rows: unknown[][] }
    expect(all.rows.length).toBe(10)
    // datetime('now') and datetime('now', 'localtime') are the write's signed author time, in UTC
    expect(all.rows[0]![3]).toBe(utcSeconds(t0 + 100))
    expect(all.rows[0]![4]).toBe(utcSeconds(t0 + 100))
    expect(all.rows[0]![2]).toBe(owner.id)
    expect(await session.query('db', { kind: 'fts', q: 'world' })).toMatchObject({ columns: ['id'] })
    expect((await session.query('db', { kind: 'vec', q: [0.1, 0.9] }) as { rows: unknown[][] }).rows[0]![0]).toBe(1)

    // random() is refused deterministically; changes() and last_insert_rowid() start at [0, 0] on a fresh openDb()
    const rand = await write(session, { action: 'tryRandom' }, t0 + 1_100)
    expect(rand.provisionalOutcome?.status).toBe('rejected')
    expect(statusOf(session, rand.factId)[0]).toBe('rejected')
    await write(session, { action: 'checkChanges' }, t0 + 1_200)
    expect((session.getEngine().getTopicState('db') as { check: number[] }).check).toEqual([0, 0])

    // Another author's write dated before ten of them: the owner refolds it into authored order
    const writer = await open(late)
    await writer.syncWithHost()
    await write(writer, { action: 'add', id: 'item-00-late', body: 'arrived late', rowid: 99, vec: [0.5, 0.5] }, t0 + 50)
    await session.syncWithHost()
    const ids = (await session.query('db', { kind: 'all' }) as { rows: unknown[][] }).rows.map(r => r[0])
    expect(ids).toEqual(['item-00-late', ...Array.from({ length: 10 }, (_, i) => `item-${String(i + 1).padStart(2, '0')}`)])
    const warm = session.getEngine()
    const warmRoot = (warm.getTopicState('db') as { dbRoot: string }).dbRoot

    // A cold replica (fresh CAS, static WebAssembly.Module) folds the same facts to the same dbRoot and state root
    const wasmBytes = readFileSync(resolve(import.meta.dirname, '../wasm/sqlite-cas.wasm'))
    const cold = await open(createLogIdentity(), await createSqliteCasDriver({ wasmModule: new WebAssembly.Module(wasmBytes) }))
    await cold.syncWithHost()
    expect((cold.getEngine().getTopicState('db') as { dbRoot: string }).dbRoot).toBe(warmRoot)
    expect(stateRootOf(cold.getEngine())).toBe(stateRootOf(warm))
    expect((await cold.query('db', { kind: 'all' }) as { rows: unknown[][] }).rows.length).toBe(11)
  }, 120_000)

  it('enforces Postgres-style chronolog/rls write guards, blocks INSERT OR REPLACE bypass & SQL injection, and supports non-admin table creation', async () => {
    const driver = await createSqliteCasDriver()
    const alice = createLogIdentity(), bob = createLogIdentity()
    const { session, open } = await pageLog(driver, { sql: RLS_PROGRAM }, [alice, bob])
    const sessions = new Map<Identity, LogSession>([[alice, await open(alice)], [bob, await open(bob)]])
    const aliceHex = alice.id, bobHex = bob.id
    let at = Date.now() + 1
    const run = async (who: Identity | 'admin', input: unknown) => {
      const s = who === 'admin' ? session : sessions.get(who)!
      await s.syncWithHost()
      const res = await s.authorCommand({ topic: 'sql', command: 'run', input, authorTimeMs: at++ })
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
    // The tables behind the policies are not a user's to write
    expect(await run(bob, { action: 'userSql', sql: 'UPDATE _rls_table_owners SET owner = actor()' })).toBe('rejected')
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

    expect((await session.query('sql', { sql: 'SELECT id, title FROM tasks' }) as { rows: unknown[][] }).rows).toEqual([['t1', 'Alice task']])
    expect((await session.query('sql', { sql: 'SELECT id, body FROM alice_notes' }) as { rows: unknown[][] }).rows).toEqual([['n1', 'collab edit!']])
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
    const run = async (sandbox: ReducerSandbox, n: number, maxFuel: number) => sandbox.invoke({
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
      maxMemoryBytes: 32 * 1024 * 1024,
      maxFuel,
    })
    const a = createInProcessSandbox({ sqliteDriver: driver })
    expect(await run(a, 100, 1_000)).toEqual({ ok: true, value: { ok: true, state: 100 } })
    // Catching the aborted statement cannot buy more fuel.
    expect(await run(a, 50_000_000, 1_000)).toEqual({ ok: false, code: 'vm:fuel_exhausted' })
    // The exhaustion threshold is a pure function of the SQL and budget.
    const threshold = async (sandbox: ReducerSandbox): Promise<number> => {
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
    expect(await threshold(createInProcessSandbox({ sqliteDriver: driver }))).toBe(t1)
  })

  it('keeps a write atomic: one whose part exhausts its fuel or refuses leaves no state or SQL writes in any part', async () => {
    const driver = await createSqliteCasDriver()
    const { session } = await pageLog(driver, { db: ATOMIC_PROGRAM, other: ATOMIC_PROGRAM })
    let at = Date.now() + 1
    const write = (input: unknown, more: { topic: string; input: unknown }[] = [], fuel?: number) => session.authorCommand({
      topic: 'db', command: 'run', input, authorTimeMs: at++,
      ...(fuel === undefined ? {} : { fuel }),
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
    expect(await session.query('db', {})).toEqual(['a', 'b'])
    expect(await session.query('other', {})).toEqual(['x'])
    const engine = session.getEngine()
    expect((engine.getTopicState('db') as { n: number }).n).toBe(2)
    expect((engine.getTopicState('other') as { n: number }).n).toBe(1)
    expect(session.topicLastOp('db')).toBe(after.factId)
    expect(session.topicLastOp('other')).toBe(init.factId)
  }, 120_000)
})
