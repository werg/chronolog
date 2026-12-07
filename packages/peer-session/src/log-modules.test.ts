import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver } from 'chronolog-db'
import { describe, expect, it } from 'vitest'
import {
  LogService,
  LogSession,
  admitPrincipal,
  createLog,
  createLogIdentity,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
} from './log-session.js'

async function device(host: LogService, genesis: DomainLogGenesis, who: LogPrincipalIdentity, store = new MemoryBytesStore()) {
  const cas = new ContentAddressedStore({ store })
  const sandbox = new QuickJsSandbox({ sqliteDriver: await createSqliteCasDriver() })
  const session = new LogSession({
    logId: genesis.logId,
    identity: who,
    host,
    domains: genesis.domains,
    modules: { cas, sandbox },
  })
  return { session, cas, sandbox, store }
}

const sql = (statements: unknown[]) => ({ command: 'exec', arguments: { statements } })

async function count(session: LogSession): Promise<number> {
  const res = (await session.query('tasks', 'tasks', { query: 'sql', arguments: { sql: 'SELECT COUNT(*) AS n FROM tasks', format: 'objects' } })) as {
    rows: { n: number }[]
  }
  return res.rows[0]!.n
}

describe('topics bound on-log to pinned modules', () => {
  it('runs a SQL reducer bound on-log: peers converge, a reload rebuilds it, seals and roles hold', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'tasks', label: 'public', isDefaultDomain: true, topics: ['tasks'], order: 'arrival' }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })

    const a = await device(host, genesis, owner)
    await a.session.bootFromHost()
    const imports = await seedStandardModules(a.cas)
    const bound = await a.session.bindTopic({ domain: 'tasks', topic: 'tasks', module: imports['chronolog/sql']!, imports })
    expect(bound.ok).toBe(true)

    const migrate = await a.session.authorCommand({
      domain: 'tasks', topic: 'tasks', command: 'migrate',
      input: { command: 'migrate', arguments: { statements: ['CREATE TABLE tasks (id TEXT PRIMARY KEY, title TEXT NOT NULL)'] } },
    })
    expect(migrate.provisionalOutcome?.status).toBe('accepted')
    for (let i = 0; i < 5; i++) {
      const res = await a.session.authorCommand({
        domain: 'tasks', topic: 'tasks', command: 'exec',
        input: sql([{ sql: 'INSERT INTO tasks(id, title) VALUES (?, ?)', params: [`t${i}`, `Task ${i}`] }]),
      })
      expect(res.provisionalOutcome?.status).toBe('accepted')
    }
    expect(await count(a.session)).toBe(5)
    expect((await a.session.syncWithHost()).pushedCount).toBe(6)

    // Another device with an empty store gets the module from the host and folds the same table
    const b = await device(host, genesis, writer)
    await b.session.bootFromHost()
    await b.session.syncWithHost()
    expect(await count(b.session)).toBe(5)
    const fromB = await b.session.authorCommand({
      domain: 'tasks', topic: 'tasks', command: 'exec',
      input: sql([{ sql: 'INSERT INTO tasks(id, title) VALUES (?, ?)', params: ['b1', 'From B'] }]),
    })
    expect(fromB.provisionalOutcome?.status).toBe('accepted')
    await b.session.syncWithHost()
    await a.session.syncWithHost()
    expect(await count(a.session)).toBe(6)
    expect(a.session.getEngine('tasks').computeStateRoot()).toBe(b.session.getEngine('tasks').computeStateRoot())

    // A reload: a new session over the same content store, and one over an empty store
    for (const store of [a.store, new MemoryBytesStore()]) {
      const reloaded = await device(host, genesis, owner, store)
      await reloaded.session.bootFromHost()
      await reloaded.session.syncWithHost()
      expect(await count(reloaded.session)).toBe(6)
      expect(reloaded.session.getEngine('tasks').computeStateRoot()).toBe(a.session.getEngine('tasks').computeStateRoot())
    }

    // A writer cannot rebind; the owner seals the binding and then cannot either
    const byWriter = await b.session.bindTopic({ domain: 'tasks', topic: 'tasks', module: imports['chronolog/sql']!, imports })
    expect(byWriter).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    expect((await a.session.submitAuthority([{ relation: 'seal', action: 'bind', resource: 'tasks' }])).ok).toBe(true)
    const afterSeal = await a.session.bindTopic({ domain: 'tasks', topic: 'tasks', module: imports['chronolog/sql']!, imports })
    expect(afterSeal).toMatchObject({ ok: false, code: 'AUTHORITY_SEALED' })
  }, 120_000)

  it('answers ctx.can from the log authority, and a reducer rejection rejects the command on every peer', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const reader = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'board', label: 'public', isDefaultDomain: true, topics: ['board'], order: 'arrival' }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: reader.publicKeyHex, role: 'reader' })
    const a = await device(host, genesis, owner)
    await a.session.bootFromHost()
    const source = `export default {
      reduce(state, tx, ctx) {
        if (!ctx.can('administrator', tx.author)) return { ok: false, code: 'board:admin_only' };
        const s = Array.isArray(state) ? state : [];
        return { ok: true, state: [...s, { by: tx.author.slice(0, 8), text: String(tx.payload.text), writer: ctx.can('writer', tx.author) }] };
      },
      query(state, input, ctx) { return { size: Array.isArray(state) ? state.length : 0, readerIsMember: ctx.can('member', input.who) }; },
    };`
    const module = `cas:sha256-${await a.cas.put(utf8(source), [], 'public')}`
    expect((await a.session.bindTopic({ domain: 'board', topic: 'board', module, initialState: [] })).ok).toBe(true)
    const posted = await a.session.authorCommand({ domain: 'board', topic: 'board', command: 'post', input: { text: 'hello' } })
    expect(posted.provisionalOutcome?.status).toBe('accepted')
    await a.session.syncWithHost()
    expect(a.session.getEngine('board').getTopicState('board')).toEqual([{ by: owner.publicKeyHex.slice(0, 8), text: 'hello', writer: true }])
    expect(await a.session.query('board', 'board', { who: reader.publicKeyHex })).toEqual({ size: 1, readerIsMember: true })

    // A reader's fact settles (it may submit? the service checks write), but the program refuses it
    const r = await device(host, genesis, reader)
    await r.session.bootFromHost()
    await r.session.syncWithHost()
    const refused = await r.session.authorCommand({ domain: 'board', topic: 'board', command: 'post', input: { text: 'nope' } })
    expect(refused.provisionalOutcome).toMatchObject({ status: 'rejected', reason: 'board:admin_only' })
    expect(r.session.getEngine('board').getTopicState('board')).toHaveLength(1)
  }, 120_000)
})
