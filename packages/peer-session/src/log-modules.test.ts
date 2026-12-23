import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver } from 'chronolog-db'
import { describe, expect, it } from 'vitest'
import { stateRootOf } from './domain-tree.js'
import { deviceSubjectOf } from './datalog-authority.js'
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
  const session = await LogSession.open({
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
      domains: [{ domain: 'tasks', isDefaultDomain: true, topics: ['tasks'] }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.id, role: 'writer' })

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
    expect(stateRootOf(a.session.getEngine('tasks'))).toBe(stateRootOf(b.session.getEngine('tasks')))

    // A reload: a new session over the same content store, and one over an empty store
    for (const store of [a.store, new MemoryBytesStore()]) {
      const reloaded = await device(host, genesis, owner, store)
      await reloaded.session.bootFromHost()
      await reloaded.session.syncWithHost()
      expect(await count(reloaded.session)).toBe(6)
      expect(stateRootOf(reloaded.session.getEngine('tasks'))).toBe(stateRootOf(a.session.getEngine('tasks')))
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
      domains: [{ domain: 'board', isDefaultDomain: true, topics: ['board'] }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: reader.id, role: 'writer' })
    const a = await device(host, genesis, owner)
    await a.session.bootFromHost()
    const source = `export default {
      reduce(state, tx, ctx) {
        if (!ctx.can('administrator', tx.author)) return { ok: false, code: 'board:admin_only' };
        const s = Array.isArray(state) ? state : [];
        return { ok: true, state: [...s, { by: tx.author.slice(0, 8), text: String(tx.payload.text), writer: ctx.can('writer', tx.author) }] };
      },
      query(state, input, ctx) {
        if (input.ask !== undefined) return ctx.can(input.ask, input.who);
        return { size: Array.isArray(state) ? state.length : 0, readerIsMember: ctx.can('member', input.who), publisher: ctx.can('publisher', input.who) };
      },
    };`
    const module = `cas:sha256-${await a.cas.put(utf8(source), [], 'public')}`
    expect((await a.session.bindTopic({ domain: 'board', topic: 'board', module, initialState: [] })).ok).toBe(true)
    const posted = await a.session.authorCommand({ domain: 'board', topic: 'board', command: 'post', input: { text: 'hello' } })
    expect(posted.provisionalOutcome?.status).toBe('accepted')
    await a.session.syncWithHost()
    expect(a.session.getEngine('board').getTopicState('board')).toEqual([{ by: owner.id.slice(0, 8), text: 'hello', writer: true }])
    expect(await a.session.query('board', 'board', { who: reader.id })).toEqual({ size: 1, readerIsMember: true, publisher: false })
    // Whoever may bind publishes releases: a publisher
    expect(await a.session.query('board', 'board', { who: owner.id })).toMatchObject({ publisher: true })
    // One grammar: a name outside it (an authority action, a v2 scope or guardian, a typo) is a
    // program error, never a silent no
    expect(await a.session.query('board', 'board', { who: owner.id, ask: 'administrator' })).toBe(true)
    for (const ask of ['admin', 'adminstrator']) {
      await expect(a.session.query('board', 'board', { who: owner.id, ask })).rejects.toThrow(/capability:unknown/u)
    }

    // A writer who is no administrator: the log lets it write, the program refuses it (a principal
    // the log does not let write never reaches the program: the fold rejects it as UNAUTHORIZED_WRITE)
    const r = await device(host, genesis, reader)
    await r.session.bootFromHost()
    await r.session.syncWithHost()
    const refused = await r.session.authorCommand({ domain: 'board', topic: 'board', command: 'post', input: { text: 'nope' } })
    expect(refused.provisionalOutcome).toMatchObject({ status: 'rejected', reason: 'board:admin_only' })
    expect(r.session.getEngine('board').getTopicState('board')).toHaveLength(1)
  }, 120_000)

  it('answers ctx.can for a capability the log declares, from the write that follows the grant to the one after its loss', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity(), arbiter = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'deals', isDefaultDomain: true, topics: ['deals'] }] })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: arbiter.id, role: 'writer' })
    const a = await device(host, genesis, owner)
    await a.session.bootFromHost()
    const source = `export default {
      reduce(state, tx, ctx) { return { ok: true, state: [...state, ctx.can('escrow.arbiter', tx.payload.who)] } },
      query(state, input, ctx) { return input.ask ? ctx.can(input.ask, input.who) : state },
    };`
    const module = `cas:sha256-${await a.cas.put(utf8(source), [], 'public')}`
    expect((await a.session.bindTopic({ domain: 'deals', topic: 'deals', module, initialState: [] })).ok).toBe(true)
    const act = async (...assertions: Parameters<typeof a.session.submitAuthority>[0]) => { expect(await a.session.submitAuthority(assertions)).toEqual(expect.objectContaining({ ok: true })) }
    const judge = (who: string = arbiter.id) => a.session.authorCommand({ domain: 'deals', topic: 'deals', command: 'judge', input: { who } })
    const ask = (name: string) => a.session.query('deals', 'deals', { ask: name, who: arbiter.id })

    // Not declared yet: a program error
    expect((await judge()).provisionalOutcome).toMatchObject({ status: 'rejected', reason: expect.stringContaining('capability:unknown') as string })
    await expect(ask('escrow.arbiter')).rejects.toThrow(/capability:unknown/u)

    // Whoever is to give a capability holds it, so the declaration puts it in the owner's role too
    await act({ relation: 'role', name: 'arbiter', label: 'Arbiter', caps: ['read'] })
    await act({ relation: 'capability', name: 'escrow.arbiter', label: 'Settle disputes', defaultRoles: ['arbiter', 'owner'] })
    expect(await ask('escrow.arbiter')).toBe(false)
    await expect(ask('escrow.arbitre')).rejects.toThrow(/capability:unknown.*escrow\.arbiter/u)
    await judge()
    await judge(owner.id)
    await act({ relation: 'grant', subject: deviceSubjectOf(arbiter.publicKeyHex), role: 'arbiter', target: 'page' })
    expect(await ask('escrow.arbiter')).toBe(true)
    await judge()
    await act({ relation: 'revoke_grant', subject: deviceSubjectOf(arbiter.publicKeyHex), role: 'arbiter', target: 'page' })
    await judge()
    await a.session.syncWithHost()
    expect(a.session.getEngine('deals').getTopicState('deals')).toEqual([false, true, true, false])

    // A replica that folds it all at once agrees
    const r = await device(host, genesis, arbiter)
    await r.session.bootFromHost()
    await r.session.syncWithHost()
    expect(await r.session.query('deals', 'deals', {})).toEqual([false, true, true, false])
    expect(stateRootOf(r.session.getEngine('deals'))).toBe(stateRootOf(a.session.getEngine('deals')))
  }, 120_000)

  it('gives a program its binding config as a deep-frozen ctx.config that every replica folds alike', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'board', isDefaultDomain: true, topics: ['board'] }],
    })
    const a = await device(host, genesis, owner)
    await a.session.bootFromHost()
    const source = `export default {
      reduce(state, tx, ctx) {
        const s = Array.isArray(state) ? state : [];
        if (s.length >= ctx.config.limits.maxItems) return { ok: false, code: 'board:full' };
        let frozen = false;
        try { ctx.config.limits.maxItems = 1e9 } catch { frozen = true }
        return { ok: true, state: [...s, { text: String(tx.payload.text), label: ctx.config.label, frozen: frozen && Object.isFrozen(ctx.config.limits) }] };
      },
      query(state, input, ctx) { return ctx.config; },
    };`
    const module = `cas:sha256-${await a.cas.put(utf8(source), [], 'public')}`
    const config = { label: 'small', limits: { maxItems: 2 } }
    expect((await a.session.bindTopic({ domain: 'board', topic: 'board', module, initialState: [], config })).ok).toBe(true)
    // Not JSON: refused before signing
    await expect(a.session.bindTopic({ domain: 'board', topic: 'board', module, config: { at: new Date(0) } })).rejects.toThrow('BIND_CONFIG_INVALID')
    expect(await a.session.query('board', 'board', null)).toEqual(config)
    for (const text of ['one', 'two', 'three']) await a.session.authorCommand({ domain: 'board', topic: 'board', command: 'post', input: { text } })
    expect(a.session.getEngine('board').getTopicState('board')).toEqual([
      { text: 'one', label: 'small', frozen: true },
      { text: 'two', label: 'small', frozen: true },
    ])
    await a.session.syncWithHost()

    // The config is part of the program: the same module under another config is another program
    const first = a.session.programOf('board', 'board')!
    expect(first.binding.config).toEqual(config)
    expect((await a.session.bindTopic({ domain: 'board', topic: 'board', module, initialState: [], config: { label: 'big', limits: { maxItems: 3 } } })).ok).toBe(true)
    const second = a.session.programOf('board', 'board')!
    expect(second.hash).not.toBe(first.hash)
    await a.session.authorCommand({ domain: 'board', topic: 'board', command: 'post', input: { text: 'four' } })
    await a.session.syncWithHost()
    expect(a.session.getEngine('board').getTopicState('board')).toHaveLength(3)

    // A replica with an empty store folds the same bindings and state
    const b = await device(host, genesis, owner)
    await b.session.bootFromHost()
    await b.session.syncWithHost()
    expect(b.session.programOf('board', 'board')!.hash).toBe(second.hash)
    expect(b.session.getEngine('board').getTopicState('board')).toEqual(a.session.getEngine('board').getTopicState('board'))
    expect(stateRootOf(b.session.getEngine('board'))).toBe(stateRootOf(a.session.getEngine('board')))
  }, 120_000)

  it('gives each part of a multi-part write its own tx.updateIndex and the whole tx.updates', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed', 'other'] }],
    })
    const a = await device(host, genesis, owner)
    await a.session.bootFromHost()
    // An event id per update: a second update of the topic in one write is a second event, not a duplicate
    const source = `export default {
      reduce(state, tx, ctx) {
        const s = Array.isArray(state) ? state : [];
        const eventId = tx.opId + ':' + tx.updateIndex;
        if (s.some(e => e.eventId === eventId)) return { ok: false, code: 'feed:duplicate_event' };
        return { ok: true, state: [...s, { eventId, index: tx.updateIndex, of: tx.updates.map(u => u.topic), text: tx.payload.text, effect: ctx.effectId('event:' + tx.updateIndex) }] };
      },
    };`
    const module = `cas:sha256-${await a.cas.put(utf8(source), [], 'public')}`
    for (const topic of ['feed', 'other']) expect((await a.session.bindTopic({ domain: 'feed', topic, module, initialState: [] })).ok).toBe(true)
    const res = await a.session.authorCommand({
      domain: 'feed', topic: 'feed', command: 'post', input: { text: 'first' },
      more: [{ topic: 'other', command: 'post', input: { text: 'aside' } }, { topic: 'feed', command: 'post', input: { text: 'second' } }],
    })
    expect(res.provisionalOutcome?.status).toBe('accepted')
    await a.session.syncWithHost()
    const feed = a.session.getEngine('feed').getTopicState('feed') as { index: number; of: string[]; text: string; effect: string }[]
    expect(feed.map(e => [e.index, e.text])).toEqual([[0, 'first'], [2, 'second']])
    expect(feed[0]!.of).toEqual(['feed', 'other', 'feed'])
    expect(feed[0]!.effect).not.toBe(feed[1]!.effect)
    expect((a.session.getEngine('feed').getTopicState('other') as { index: number }[]).map(e => e.index)).toEqual([1])
  }, 120_000)
})
