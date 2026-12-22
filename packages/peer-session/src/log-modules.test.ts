import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver } from 'chronolog-db'
import { describe, expect, it } from 'vitest'
import { deviceSubjectOf } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import {
  LogService,
  LogSession,
  admitPrincipal,
  createLog,
  createLogIdentity,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
} from './log-session.js'

async function device(host: LogService, genesis: DomainLogGenesis, who: LogPrincipalIdentity, store = new MemoryBytesStore(), local?: MemoryBytesStore) {
  const cas = new ContentAddressedStore({ store })
  const sandbox = new QuickJsSandbox({ sqliteDriver: await createSqliteCasDriver() })
  const session = await LogSession.open({
    logId: genesis.logId,
    identity: who,
    host,
    domains: genesis.domains,
    modules: { cas, sandbox },
    ...(local !== undefined ? { store: local } : {}),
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
      domains: [{ domain: 'board', isDefaultDomain: true, topics: ['board'] }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: reader.publicKeyHex, role: 'writer' })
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
    expect(a.session.getEngine('board').getTopicState('board')).toEqual([{ by: owner.publicKeyHex.slice(0, 8), text: 'hello', writer: true }])
    expect(await a.session.query('board', 'board', { who: reader.publicKeyHex })).toEqual({ size: 1, readerIsMember: true, publisher: false })
    // Whoever may bind publishes releases: a publisher
    expect(await a.session.query('board', 'board', { who: owner.publicKeyHex })).toMatchObject({ publisher: true })
    // One grammar: a name outside it (an authority action, a v2 scope or guardian, a typo) is a
    // program error, never a silent no
    expect(await a.session.query('board', 'board', { who: owner.publicKeyHex, ask: 'administrator' })).toBe(true)
    for (const ask of ['admin', 'write', 'bind', 'guardian', 'scope:drafts', 'adminstrator']) {
      await expect(a.session.query('board', 'board', { who: owner.publicKeyHex, ask })).rejects.toThrow(/capability:unknown/u)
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
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: arbiter.publicKeyHex, role: 'writer' })
    const a = await device(host, genesis, owner)
    await a.session.bootFromHost()
    const source = `export default {
      reduce(state, tx, ctx) { return { ok: true, state: [...state, ctx.can('escrow.arbiter', tx.payload.who)] } },
      query(state, input, ctx) { return input.ask ? ctx.can(input.ask, input.who) : state },
    };`
    const module = `cas:sha256-${await a.cas.put(utf8(source), [], 'public')}`
    expect((await a.session.bindTopic({ domain: 'deals', topic: 'deals', module, initialState: [] })).ok).toBe(true)
    const act = async (...assertions: Parameters<typeof a.session.submitAuthority>[0]) => { expect(await a.session.submitAuthority(assertions)).toEqual(expect.objectContaining({ ok: true })) }
    const judge = (who = arbiter.publicKeyHex) => a.session.authorCommand({ domain: 'deals', topic: 'deals', command: 'judge', input: { who } })
    const ask = (name: string) => a.session.query('deals', 'deals', { ask: name, who: arbiter.publicKeyHex })

    // Not declared yet: a program error
    expect((await judge()).provisionalOutcome).toMatchObject({ status: 'rejected', reason: expect.stringContaining('capability:unknown') as string })
    await expect(ask('escrow.arbiter')).rejects.toThrow(/capability:unknown/u)

    // Whoever is to give a capability holds it, so the declaration puts it in the owner's role too
    await act({ relation: 'role', name: 'arbiter', label: 'Arbiter', caps: ['read'] })
    await act({ relation: 'capability', name: 'escrow.arbiter', label: 'Settle disputes', defaultRoles: ['arbiter', 'owner'] })
    expect(await ask('escrow.arbiter')).toBe(false)
    await expect(ask('escrow.arbitre')).rejects.toThrow(/capability:unknown.*escrow\.arbiter/u)
    await judge()
    await judge(owner.publicKeyHex)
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
    expect(r.session.getEngine('deals').computeStateRoot()).toBe(a.session.getEngine('deals').computeStateRoot())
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
    await expect(a.session.bindTopic({ domain: 'board', topic: 'board', module, config: { n: Number.NaN } })).rejects.toThrow('BIND_CONFIG_INVALID')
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
    expect(b.session.getEngine('board').computeStateRoot()).toBe(a.session.getEngine('board').computeStateRoot())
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

  it('runs SQL chronolog_topic_query(topic, input) through the topic program in a read as in a write', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      // The service anchors alone with a short window: the final read below comes within the test
      finality: notaryPolicy(host.info().anchorKeyHex, { slackMs: 300, intervalMs: 0 }),
      creator: owner,
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter', 'probe'] }],
    })
    const a = await device(host, genesis, owner)
    await a.session.bootFromHost()
    const counter = `export default {
      reduce(state, tx) { return { ok: true, state: { n: (state?.n ?? 0) + 1 } }; },
      query(state, input) { return { echo: input, n: state?.n ?? 0 }; },
    };`
    // One SQL read in both methods: the write stores its answer, the read answers it again
    const probe = `import { openDb } from 'chronolog:sqlite';
    const ask = (input) => {
      const row = openDb(null).query("SELECT chronolog_topic_query('counter', ?), chronolog_can('writer', ?)", [JSON.stringify(input), input.who]).rows[0];
      return { answer: row[0] === null ? null : JSON.parse(row[0]), can: row[1] };
    };
    export default {
      reduce(state, tx) { return { ok: true, state: ask(tx.payload) }; },
      query(state, input) { return { stored: state, now: ask(input) }; },
    };`
    for (const [topic, source] of [['counter', counter], ['probe', probe]] as const) {
      const module = `cas:sha256-${await a.cas.put(utf8(source), [], 'public')}`
      expect((await a.session.bindTopic({ domain: 'app', topic, module, initialState: null })).ok).toBe(true)
    }
    await a.session.authorCommand({ domain: 'app', topic: 'counter', command: 'tick', input: null })
    const input = { who: owner.publicKeyHex, page: 3, filter: ['open'] }
    expect((await a.session.authorCommand({ domain: 'app', topic: 'probe', command: 'ask', input })).provisionalOutcome?.status).toBe('accepted')
    const expected = { answer: { echo: input, n: 1 }, can: 1 }
    expect(a.session.getEngine('app').getTopicState('probe')).toEqual(expected)
    expect(await a.session.query('app', 'probe', input)).toEqual({ stored: expected, now: expected })
    expect(await a.session.queryAtSnapshot(a.session.captureSnapshot(), 'app', 'probe', input)).toEqual({ stored: expected, now: expected })
    await expect.poll(async () => { await a.session.syncWithHost(); return a.session.unfinalFacts('app') }, { timeout: 10_000, interval: 100 }).toBe(0)
    expect(await a.session.queryFinal('app', 'probe', input)).toMatchObject({ kind: 'final', value: { stored: expected, now: expected } })
  }, 120_000)

  it('gives programs the fold\'s topic and author last writes (before the write in a write); fact outcomes fail loudly', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const stranger = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter', 'probe'] }],
    })
    const a = await device(host, genesis, owner)
    await a.session.bootFromHost()
    const counter = 'export default { reduce(state) { return { ok: true, state: { n: (state?.n ?? 0) + 1 } }; } };'
    const probe = `import { openDb } from 'chronolog:sqlite';
    const heads = (who, ctx) => {
      const r = openDb(null).query("SELECT chronolog_topic_last_op('counter'), chronolog_topic_last_op('probe'), chronolog_author_last_op(?)", [who]).rows[0];
      return { sql: { counter: r[0], probe: r[1], author: r[2] },
        vm: { counter: ctx.topicLastOpId('counter'), probe: ctx.topicLastOpId('probe'), author: ctx.authorLastOpId(who), time: ctx.authorLastOpTime(who) } };
    };
    const outcome = (input, ctx) => input.sql ? openDb(null).query('SELECT chronolog_op(?)', [input.id]).rows : ctx.opOutcome(input.id);
    export default {
      reduce(state, tx, ctx) { return { ok: true, state: tx.payload.id !== undefined ? outcome(tx.payload, ctx) : heads(tx.payload.who, ctx) }; },
      query(state, input, ctx) { return input.id !== undefined ? outcome(input, ctx) : heads(input.who, ctx); },
    };`
    for (const [topic, source] of [['counter', counter], ['probe', probe]] as const) {
      const module = `cas:sha256-${await a.cas.put(utf8(source), [], 'public')}`
      expect((await a.session.bindTopic({ domain: 'app', topic, module, initialState: null })).ok).toBe(true)
    }
    // Explicit author times after the bindings: every replica folds a write where it was authored,
    // and one dated before its topic's binding would find no program there
    const t0 = Date.now()
    const at = (ms: number) => ({ authorTimeMs: t0 + ms })
    const tick = await a.session.authorCommand({ domain: 'app', topic: 'counter', command: 'tick', input: null, ...at(1) })
    const asked = await a.session.authorCommand({ domain: 'app', topic: 'probe', command: 'ask', input: { who: owner.publicKeyHex }, ...at(2) })
    expect(asked.provisionalOutcome?.status).toBe('accepted')
    // In the write: the state before it (the author's last write is the tick, the probe has none)
    const before = { counter: tick.factId, probe: null, author: tick.factId }
    expect(a.session.getEngine('app').getTopicState('probe')).toEqual({ sql: before, vm: { ...before, time: t0 + 1 } })
    // In a read: the state after it, as topicLastOpId reports it
    expect(a.session.topicLastOp('probe')).toBe(asked.factId)
    const after = { counter: tick.factId, probe: asked.factId, author: asked.factId }
    expect(await a.session.query('app', 'probe', { who: owner.publicKeyHex })).toEqual({ sql: after, vm: { ...after, time: t0 + 2 } })
    const never = { counter: tick.factId, probe: asked.factId, author: null }
    expect(await a.session.query('app', 'probe', { who: stranger.publicKeyHex })).toEqual({ sql: never, vm: { ...never, time: null } })

    // A fact's outcome is not state on a page log: an error, never a null
    for (const sql of [false, true]) {
      const refused = await a.session.authorCommand({ domain: 'app', topic: 'probe', command: 'ask', input: { id: tick.factId, sql } })
      expect(refused.provisionalOutcome).toMatchObject({ status: 'rejected' })
      expect(refused.provisionalOutcome?.reason).toMatch(/op_outcome:unavailable/u)
      await expect(a.session.query('app', 'probe', { id: tick.factId, sql })).rejects.toThrow(/op_outcome:unavailable/u)
    }
  }, 120_000)

  it('keeps offline writes across a reload and delivers them when back online', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'tasks', isDefaultDomain: true, topics: ['tasks'] }],
    })
    const disk = new MemoryBytesStore()
    const local = new MemoryBytesStore()
    const first = await device(host, genesis, owner, disk, local)
    await first.session.bootFromHost()
    const imports = await seedStandardModules(first.cas)
    expect((await first.session.bindTopic({ domain: 'tasks', topic: 'tasks', module: imports['chronolog/sql']!, imports })).ok).toBe(true)
    await first.session.authorCommand({
      domain: 'tasks', topic: 'tasks', command: 'migrate',
      input: { command: 'migrate', arguments: { statements: ['CREATE TABLE tasks (id TEXT PRIMARY KEY, title TEXT NOT NULL)'] } },
    })
    await first.session.syncWithHost()

    // Offline: three writes, then the tab closes
    first.session.setOnline(false)
    for (let i = 0; i < 3; i++) {
      await first.session.authorCommand({
        domain: 'tasks', topic: 'tasks', command: 'exec',
        input: sql([{ sql: 'INSERT INTO tasks(id, title) VALUES (?, ?)', params: [`o${i}`, `Offline ${i}`] }]),
      })
    }
    expect(await count(first.session)).toBe(3)

    // Reopened offline from the device store alone: the writes are there and still queued
    const reopened = await device(host, genesis, owner, disk, local)
    reopened.session.setOnline(false)
    expect(await count(reopened.session)).toBe(3)
    expect((await reopened.session.syncWithHost()).pushedCount).toBe(0)

    // Back online: they are delivered once, and another device sees them
    reopened.session.setOnline(true)
    expect((await reopened.session.syncWithHost()).pushedCount).toBe(3)
    expect((await reopened.session.syncWithHost()).pushedCount).toBe(0)
    const other = await device(host, genesis, owner)
    await other.session.bootFromHost()
    await other.session.syncWithHost()
    expect(await count(other.session)).toBe(3)

    // And a third open finds nothing left to send, with the same settled state
    const again = await device(host, genesis, owner, disk, local)
    expect((await again.session.syncWithHost()).pushedCount).toBe(0)
    expect(again.session.getEngine('tasks').computeStateRoot()).toBe(other.session.getEngine('tasks').computeStateRoot())
  }, 120_000)
})
