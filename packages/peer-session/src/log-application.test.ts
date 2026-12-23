import * as effectIdentity from './log-effects.js'
import { bytesToHex } from '@chronolog/canonical'
import { seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import { CHECKPOINT_TAIL_BOUND, isQuorumRequired, LogApplicationSession, type QuorumRequiredError } from './log-application.js'
import { SIGNED_IN } from '@chronolog/authority'
import { AUTHORITY_DOMAIN, admitAs, createAuthorityFact, deviceSubjectOf, signHostRequest, type DelegationGrant } from './datalog-authority.js'
import { epochKeyCommitment } from '@chronolog/crypto'
import { LOG_SERVICE_METHODS, LogService, LogSession, admitPrincipal, createLog, createLogIdentity, type LogServiceApi, type RelayedSignal } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'
import { signLogSignalFrame } from './log-signal-frame.js'

/**
 * Every session a test opens is closed after it, also when an assertion stopped the test before its
 * own closes: a session left open would keep its timers and signal stream into later tests.
 */
const openedSessions = new Set<LogApplicationSession>()
beforeAll(() => {
  const open = LogApplicationSession.open.bind(LogApplicationSession)
  vi.spyOn(LogApplicationSession, 'open').mockImplementation(async options => {
    const session = await open(options)
    openedSessions.add(session)
    return session
  })
})
afterEach(async () => {
  vi.useRealTimers()
  const sessions = [...openedSessions]
  openedSessions.clear()
  // Isolation only: a test that checks its closes awaits them itself
  await Promise.allSettled(sessions.map(s => s.close()))
})

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: 1_000, intervalMs: 0 })

/** Learn what the others published (wrap keys, joins), let the authority settle, then deliver. */
async function keysOut(app: LogApplicationSession): Promise<void> {
  await app.sync()
  await app.whenFinal(AUTHORITY_DOMAIN)
  await app.sync()
}

const rowsOf = async (app: LogApplicationSession) =>
  (await app.query<{ rows: { id: string }[] }>('tasks', { query: 'sql', arguments: { sql: 'SELECT id FROM tasks ORDER BY id', format: 'objects' } })).rows.map(r => r.id)

describe('the application session over a log service', () => {
  it.each(['public', 'private', 'legacy'])('uses complete boot pages once and still polls every domain on explicit sync (%s)', async variant => {
    const sealed = variant !== 'public'
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const identity = createLogIdentity()
    const { generateEpochKey, groupEpoch } = await import('./log-session.js')
    const group = 'ab'.repeat(32), secret = generateEpochKey()
    const genesis = await createLog(host, { creator: identity, ...(sealed ? { initialGroups: [groupEpoch(group, secret)] } : {}), domains: [
      { domain: 'tasks', isDefaultDomain: true, topics: ['tasks'] },
      { domain: 'os', topics: ['vfs'], ...(sealed ? { privacy: { content: { group } } } : {}) },
    ] })
    // Count only client requests. The service also calls its own pullAfter
    // to return the authority page with the owner's wrap key submission.
    const pulls = vi.fn(host.pullAfter.bind(host))
    const link = new Proxy(host, { get(target, key) {
      if (key === 'boot' && variant === 'legacy') return async (request: Parameters<typeof host.boot>[0]) => {
        const response = await host.boot(request)
        const { completePages, bootPages: _bootPages, ...legacy } = response
        expect(completePages).toBeDefined()
        return legacy
      }
      if (key === 'pullAfter') return pulls
      const value = Reflect.get(target, key, target) as unknown
      return typeof value === 'function' ? value.bind(target) : value
    } })
    const app = await LogApplicationSession.open({ host: link, genesis, identity, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    if (sealed) app.session.setGroupKey(group, 1, secret)
    await app.caughtUp()
    const domains = [AUTHORITY_DOMAIN, 'os', 'tasks'].sort()
    expect(pulls.mock.calls.map(call => call[1]).sort()).toEqual(variant === 'legacy' ? domains : [])
    pulls.mockClear()
    await app.sync()
    expect(pulls.mock.calls.map(call => call[1]).sort()).toEqual(domains)
    await app.close()
  })

  it('writes locally first, settles in the background, notifies changes, and reopens from the device', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const peer = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'tasks', isDefaultDomain: true, topics: ['tasks'] }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: peer.publicKeyHex, role: 'writer' })

    // The app's program, bound on-log once by the owner
    const setupStore = new MemoryBytesStore()
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
      modules: { cas: new ContentAddressedStore({ store: setupStore }), sandbox: new (await import('@chronolog/materializer')).QuickJsSandbox() } })
    await setup.bootFromHost()
    const imports = await seedStandardModules(new ContentAddressedStore({ store: setupStore }))
    expect((await setup.bindTopic({ domain: 'tasks', topic: 'tasks', module: imports['chronolog/sql']!, imports })).ok).toBe(true)

    const deviceA = new MemoryBytesStore()
    const a = await LogApplicationSession.open({ genesis, identity: owner, host, store: deviceA, syncIntervalMs: 0 })
    const b = await LogApplicationSession.open({ genesis, identity: peer, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await a.sync()
    await b.sync()
    expect(a.isAdministrator()).toBe(true)
    expect(b.isWriter()).toBe(true)
    expect(b.isAdministrator()).toBe(false)

    const changed: string[][] = []
    b.onChange(change => { changed.push([...change.changedTopics]) })

    const migrate = await a.write('tasks', 'migrate', { command: 'migrate', arguments: { statements: ['CREATE TABLE tasks (id TEXT PRIMARY KEY)'] } })
    expect(await migrate.materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    // A dependent insert cannot rely on its enqueue order inside an equal-ms receipt batch.
    expect((await migrate.finalized()).outcome).toBe('accepted')
    const insert = await a.submit({ updates: [{ topic: 'tasks', command: 'exec', input: { command: 'exec', arguments: { statements: [{ sql: 'INSERT INTO tasks(id) VALUES (?)', params: ['a1'] }] } } }] })
    expect(await rowsOf(a)).toEqual(['a1'])
    const stop = new AbortController()
    const facts = a.operations.subscribe({operationId:insert.operationId,signal:stop.signal})[Symbol.asyncIterator]()
    expect((await facts.next()).value).toMatchObject({finalized:false, opId:insert.id})
    expect(await insert.finalized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    // Opt-in final reads on the app itself
    expect(a.factStatus(insert.id)).toBe('final')
    expect(a.factStatus('f'.repeat(64))).toBe('unknown')
    const finalRows = await a.queryFinal('tasks', { query: 'sql', arguments: { sql: 'SELECT id FROM tasks ORDER BY id', format: 'objects' } })
    expect(finalRows).toMatchObject({ kind: 'final', value: { rows: [{ id: 'a1' }] } })
    expect(await a.queryFinal('no-such-topic')).toEqual({ kind: 'pending', reason: 'topic-not-bound' })
    // The consumer was paused across settlement. No more writes or syncs are needed.
    const final = facts.next()
    const timer = setTimeout(() => stop.abort(), 200)
    try { expect((await final).value).toMatchObject({finalized:true, opId:insert.id}) }
    finally { clearTimeout(timer); stop.abort() }
    expect(a.status.pendingOperations).toBe(0)

    await b.sync()
    expect(await rowsOf(b)).toEqual(['a1'])
    expect(changed.some(t => t.includes('tasks'))).toBe(true)

    // A duplicate primary key: refused locally and when settled, on both devices
    const dup = await b.write('tasks', 'exec', { command: 'exec', arguments: { statements: [{ sql: 'INSERT INTO tasks(id) VALUES (?)', params: ['a1'] }] } })
    expect((await dup.materialized()).outcome).toBe('rejected')
    expect((await dup.finalized()).outcome).toBe('rejected')

    // SQL reads the log's authority: chronolog_can() as ctx.can (an admin's row, not a writer's)
    const guarded = (id: string) => ({ command: 'exec', arguments: { statements: [{ sql: "INSERT INTO tasks(id) SELECT ? WHERE chronolog_can('administrator')", params: [id] }] } })
    expect((await (await a.write('tasks', 'exec', guarded('admin-row'))).finalized()).outcome).toBe('accepted')
    expect((await (await b.write('tasks', 'exec', guarded('writer-row'))).finalized()).outcome).toBe('accepted')
    await b.sync()
    expect(await rowsOf(b)).toEqual(['a1', 'admin-row'])
    await a.write('tasks', 'exec', { command: 'exec', arguments: { statements: [{ sql: "DELETE FROM tasks WHERE id = 'admin-row'", params: [] }] } })

    // A write is found by its fact id too (what a program sees as tx.opId)
    const named = await a.write('tasks', 'exec', { command: 'exec', arguments: { statements: [{ sql: 'INSERT INTO tasks(id) VALUES (?)', params: ['a2'] }] } }, { operationId: 'named-write' })
    const factId = (await named.inspect()).opId
    // Submitted twice at once (a double click, two handlers): one write
    const twice = { command: 'exec', arguments: { statements: [{ sql: 'INSERT INTO tasks(id) VALUES (?)', params: ['once'] }] } }
    const [p1, p2] = await Promise.all([a.write('tasks', 'exec', twice, { operationId: 'clicked' }), a.write('tasks', 'exec', twice, { operationId: 'clicked' })])
    expect((await p1.inspect()).opId).toBe((await p2.inspect()).opId)
    await a.sync()
    expect((await rowsOf(a)).filter(id => id === 'once')).toHaveLength(1)
    await a.write('tasks', 'exec', { command: 'exec', arguments: { statements: [{ sql: "DELETE FROM tasks WHERE id = 'once'", params: [] }] } })
    expect((await (await a.operations.get(factId))!.inspect()).opId).toBe(factId)
    const insertFact = (await insert.inspect()).opId
    // ... and by the id the program itself saw (op_id(), tx.opId: the intent id)
    await a.write('tasks', 'exec', { command: 'exec', arguments: { statements: [{ sql: 'INSERT INTO tasks(id) SELECT op_id()', params: [] }] } })
    const seen = (await rowsOf(a)).find(id => /^[0-9a-f]{64}$/u.test(id))!
    expect(seen).toBeDefined()
    expect(await a.operations.get(seen)).not.toBeNull()
    await a.write('tasks', 'exec', { command: 'exec', arguments: { statements: [{ sql: 'DELETE FROM tasks WHERE id = ?', params: [seen] }] } })

    // Reopened from the device store, offline: the table is there before any sync, and writes
    // are found by operation id and by fact id, including one made without an operation id
    await a.close()
    const reopened = await LogApplicationSession.open({ genesis, identity: owner, host, store: deviceA, syncIntervalMs: 0 })
    reopened.setOnline(false)
    expect(await rowsOf(reopened)).toEqual(['a1', 'a2'])
    expect((await (await reopened.operations.get('named-write'))!.inspect()).opId).toBe(factId)
    expect((await (await reopened.operations.get(factId))!.inspect()).opId).toBe(factId)
    expect((await (await reopened.operations.get(insertFact))!.inspect()).opId).toBe(insertFact)
    await reopened.close()
    await b.close()
  }, 120_000)

  it('keeps every one of several concurrent writes (each folds from the state the previous one left)', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
    })
    const setupStore = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store: setupStore })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
      modules: { cas, sandbox: new (await import('@chronolog/materializer')).QuickJsSandbox() } })
    await setup.bootFromHost()
    const program = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(program), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    const writes = await Promise.all(['one', 'two', 'three', 'four'].map(text => app.write('notes', 'add', text)))
    for (const w of writes) expect((await w.materialized()).outcome).toBe('accepted')
    expect([...(await app.query<string[]>('notes', null))].sort()).toEqual(['four', 'one', 'three', 'two'])
    await app.sync()
    expect([...(await app.query<string[]>('notes', null))].sort()).toEqual(['four', 'one', 'three', 'two'])
    await app.close()
  }, 60_000)

  it('writes at the author time asked for, and history lists provisional commands before they are final', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
      modules: { cas, sandbox: new (await import('@chronolog/materializer')).QuickJsSandbox() } })
    await setup.bootFromHost()
    const program = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(program), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    await (await app.write('notes', 'add', 'settled')).finalized()
    app.setOnline(false)
    // Written second, authored first: folded (and listed) at the time asked for
    const at = Date.now() + 200
    const second = await app.write('notes', 'add', 'second', { authorTimeMs: at + 50 })
    const first = await app.write('notes', 'add', 'first', { authorTimeMs: at })
    expect(await app.query('notes', null)).toEqual(['settled', 'first', 'second'])
    const shown = app.history()
    expect(shown.commands.map(c => [c.parts[0]!.input, c.authorTimeMs, c.final, c.parts[0]!.outcome])).toEqual([
      ['settled', expect.any(Number), true, 'accepted'], ['first', at, false, 'accepted'], ['second', at + 50, false, 'accepted'],
    ])
    expect(app.history({ final: true }).commands.map(c => c.parts[0]!.input)).toEqual(['settled'])
    // Paged: the provisional commands follow the final ones
    const page = app.history({ limit: 2 })
    expect(page.commands.map(c => c.parts[0]!.input)).toEqual(['settled', 'first'])
    expect(app.history({ cursor: page.next }).commands.map(c => c.parts[0]!.input)).toEqual(['second'])
    app.setOnline(true)
    await app.sync()
    expect((await first.finalized()).outcome).toBe('accepted')
    expect((await second.finalized()).outcome).toBe('accepted')
    expect(app.history().commands.map(c => [c.parts[0]!.input, c.final])).toEqual([['settled', true], ['first', true], ['second', true]])
    // A time behind a window the signer closed: refused as late (the time was signed as asked).
    // After the topic's binding (before it, the write is refused at submit: AUTHOR_TIME_BEFORE_BINDING)
    const old = await app.write('notes', 'add', 'old', { authorTimeMs: app.history().commands[0]!.authorTimeMs! + 1 })
    await app.sync()
    expect(await old.finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'late' })
    expect(app.history().commands.map(c => c.parts[0]!.input)).toEqual(['settled', 'first', 'second'])
    await app.close()
  }, 60_000)

  it('finalizes a write the service refused for good as rejected, with the service\'s code, instead of waiting forever', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
      modules: { cas, sandbox: new (await import('@chronolog/materializer')).QuickJsSandbox() } })
    await setup.bootFromHost()
    const program = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(program), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    // It names content nobody holds: the service refuses it (CONTENT_UNAVAILABLE), for good
    const write = await app.write('notes', 'add', { ref: `cas:sha256-${'e'.repeat(64)}` })
    await app.sync()
    const done = await write.finalized()
    expect(done.outcome).toBe('rejected')
    expect(done.rejectionCode).toBe('CONTENT_UNAVAILABLE')
    // Its local outcome is the refusal too: it left this device's fold
    expect(await write.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'CONTENT_UNAVAILABLE' })
    await app.close()
  }, 60_000)

  it('materialized() answers with the local fold once it holds the write, and never waits for finality', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
      modules: { cas, sandbox: new (await import('@chronolog/materializer')).QuickJsSandbox() } })
    await setup.bootFromHost()
    const program = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(program), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    // Offline: nothing this device writes can turn final
    app.setOnline(false)
    // The live fold does not hold the write yet when materialized() is asked (as while a rebuild
    // replaces the engine): its outcomes read as absent until the next change
    let hidden = true
    const engineOf = app.session.getEngine.bind(app.session)
    app.session.getEngine = (domain: string) => {
      const engine = engineOf(domain)
      return !hidden ? engine : new Proxy(engine, { get: (target, key) => key === 'getOutcome' ? () => undefined
        : typeof Reflect.get(target, key) === 'function' ? (...args: unknown[]) => (Reflect.get(target, key) as (...a: unknown[]) => unknown).apply(target, args) : Reflect.get(target, key) })
    }
    const write = await app.write('notes', 'add', 'first')
    const answer = write.materialized()
    hidden = false
    await app.write('notes', 'add', 'second') // a change: the fold now holds both
    const pending = Symbol('pending')
    expect(await Promise.race([answer, new Promise(resolve => setTimeout(() => resolve(pending), 2_000))]))
      .toMatchObject({ outcome: 'accepted', rejectionCode: null })
    expect((await write.inspect()).finalized).toBe(false)
    expect(app.session.factStatus('notes', write.id)).not.toBe('final')
    await app.close()
  }, 60_000)

  it('tells programs which writers are agents (ctx.can(\'agent\')): an agent account\'s devices, not people', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const agent = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner, creatorAccountId: 'user:owner',
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: agent.publicKeyHex, role: 'writer', accountId: 'agent:helper' })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
      modules: { cas, sandbox: new (await import('@chronolog/materializer')).QuickJsSandbox() } })
    await setup.bootFromHost()
    const program = 'export default { reduce(state, tx, ctx) { if (tx.payload === "decide" && ctx.can("agent", tx.author)) return { ok: false, code: "agent_cannot_decide" }; return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(program), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const person = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const bot = await LogApplicationSession.open({ genesis, identity: agent, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await person.sync()
    await bot.sync()
    expect((await (await bot.write('notes', 'add', 'decide')).finalized())).toMatchObject({ outcome: 'rejected', rejectionCode: 'agent_cannot_decide' })
    expect((await (await bot.write('notes', 'add', 'report')).finalized()).outcome).toBe('accepted')
    expect((await (await person.write('notes', 'add', 'decide')).finalized()).outcome).toBe('accepted')
    await person.close()
    await bot.close()
  }, 60_000)

  it('names a write\'s effects by the write itself (ctx.effectId), the same when the write is folded again', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
      modules: { cas, sandbox: new (await import('@chronolog/materializer')).QuickJsSandbox() } })
    await setup.bootFromHost()
    const program = 'export default { reduce(state, tx, ctx) { return { ok: true, state: [...(state ?? []), ctx.effectId("notify", 0)] } }, query(state) { return state ?? [] } }'
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(program), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const store = new MemoryBytesStore()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0 })
    await app.sync()
    const first = await app.write('notes', 'add', 'a', { operationId: 'add-a' })
    const second = await app.write('notes', 'add', 'b', { operationId: 'add-b' })
    expect(await first.materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    expect((await second.finalized()).outcome).toBe('accepted')
    const ids = await app.query<string[]>('notes', null)
    expect(ids).toHaveLength(2)
    expect(ids[0]).toMatch(/^[0-9a-f]{64}$/u)
    expect(ids[0]).not.toBe(ids[1])
    // Whoever knows the request names the same effects without a session (`@chronolog/peer-session/effects`)
    const named = (commandId: string) => effectIdentity.applicationEffectId({ logId: genesis.logId, topic: 'application', partition: 'public', author: owner.publicKeyHex, commandId }, 'notify')
    expect([named('add-a'), named('add-b')]).toEqual(ids)
    await app.close()
    // Folded again on another device: the same effect ids
    const other = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await other.sync()
    expect(await other.query<string[]>('notes', null)).toEqual(ids)
    await other.close()
  }, 60_000)
})

describe('final outcomes', () => {
  it('a change that shows a write comes after the write is inspectable by its operation id, online and offline, and a write the store refused leaves no operation', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
      modules: { cas, sandbox: new (await import('@chronolog/materializer')).QuickJsSandbox() } })
    await setup.bootFromHost()
    const program = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(program), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    // A device store that can fail its writes (a full disk)
    let failing = false
    class FlakyStore extends MemoryBytesStore {
      override putMany(...args: Parameters<MemoryBytesStore['putMany']>) { return failing ? Promise.reject(new Error('DISK_FULL')) : super.putMany(...args) }
      override put(key: string, bytes: Uint8Array) { return failing ? Promise.reject(new Error('DISK_FULL')) : super.put(key, bytes) }
      override conditionalBatch(...args: Parameters<MemoryBytesStore['conditionalBatch']>) { return failing ? Promise.reject(new Error('DISK_FULL')) : super.conditionalBatch(...args) }
    }
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new FlakyStore(), syncIntervalMs: 0 })
    await app.sync()
    for (const online of [true, false]) {
      app.setOnline(online)
      const operationId = `shown-${online ? 'online' : 'offline'}`
      // What a page does when a change shows the note: read the write's signed fact id at once
      const seen: Promise<string>[] = []
      const stop = app.onChange(() => { seen.push(app.operations.get(operationId).then(op => op === null ? 'none' : op.inspect().then(i => i.opId))) })
      const op = await app.submit({ operationId, updates: [{ topic: 'notes', command: 'add', input: operationId }] })
      stop()
      const { opId } = await op.inspect()
      expect(opId).toMatch(/^[0-9a-f]{64}$/)
      expect(seen.length).toBeGreaterThan(0)
      expect(await Promise.all(seen)).toEqual(seen.map(() => opId))
    }
    // A write the device could not store is undone: no operation is left under its id
    failing = true
    await expect(app.submit({ operationId: 'never-stored', updates: [{ topic: 'notes', command: 'add', input: 'lost' }] })).rejects.toThrow('DISK_FULL')
    failing = false
    expect(await app.operations.get('never-stored')).toBeNull()
    expect(await app.query('notes', null)).toEqual(['shown-online', 'shown-offline'])
  })

  it('a device that wrote offline, reloaded, came back online and admitted another settles every write under its operation id: none stays unfinal (the first app\'s flow)', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
      modules: { cas, sandbox: new (await import('@chronolog/materializer')).QuickJsSandbox() } })
    await setup.bootFromHost()
    const program = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(program), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const boundAt = Date.now()
    const store = new MemoryBytesStore()
    const put = (app: LogApplicationSession, text: string, operationId: string) => app.submit({ operationId, updates: [{ topic: 'notes', command: 'add', input: text }] })
    let app = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0 })
    await app.sync()
    const original = await put(app, 'online', 'original-op')
    expect((await original.materialized()).outcome).toBe('accepted')
    // Dated where the app asked, before the original (as the first app's late earlier note)
    const earlier = await app.submit({ operationId: 'earlier-op', authorTimeMs: Math.max(boundAt + 1, Date.now() - 300), updates: [{ topic: 'notes', command: 'add', input: 'earlier' }] })
    expect((await earlier.materialized()).outcome).toBe('accepted')
    await app.sync()
    // Offline: a write, then a reload, longer than the window
    app.setOnline(false)
    expect((await (await put(app, 'offline', 'offline-op')).materialized()).outcome).toBe('accepted')
    await new Promise(resolve => setTimeout(resolve, 1_300))
    await setup.publishAnchors()
    await app.close()
    app = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0 })
    app.setOnline(false)
    await new Promise(resolve => setTimeout(resolve, 1_300))
    app.setOnline(true)
    await app.sync()
    // A late offline fact can be reissued on a timer in the next open
    // window. Establish the order asserted below before the peer writes.
    const late = (await app.operations.get('offline-op'))!
    expect(await Promise.race([late.finalized(), new Promise(resolve => setTimeout(() => resolve('timed out'), 20_000))])).toMatchObject({ outcome: 'accepted' })
    expect((await late.inspect()).finalized).toBe(true)
    expect((await (await app.operations.get('earlier-op'))!.finalized()).outcome).toBe('accepted')
    // Back online, the device admits another, which writes, edits and deletes
    const peer = createLogIdentity()
    await app.admitMember({ principalHex: peer.publicKeyHex, role: 'writer' })
    await app.sync()
    const other = await LogApplicationSession.open({ genesis, identity: peer, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await other.sync()
    expect((await (await put(other, 'peer', 'peer-op')).materialized()).outcome).toBe('accepted')
    await other.sync()
    await app.sync()
    // The earlier write settles as it was; the late one answers under its operation id
    const again = await app.operations.get('original-op')
    const settled = await Promise.race([again!.finalized(), new Promise(resolve => setTimeout(() => resolve('timed out'), 20_000))])
    expect(settled).toMatchObject({ outcome: 'accepted' })
    expect((await again!.inspect()).finalized).toBe(true)
    const expected = ['earlier', 'online', 'offline', 'peer']
    expect(await app.query('notes', null)).toEqual(expected)
    await other.caughtUp()
    expect(await other.query('notes', null)).toEqual(expected)
    await other.close()
    await app.close()
  }, 90_000)

  it('a write dated before its topic\'s binding is refused by every fold alike (TOPIC_UNBOUND_AT_TIME) and stops no finality; an explicit time before the binding is refused at submit', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
      modules: { cas, sandbox: new (await import('@chronolog/materializer')).QuickJsSandbox() } })
    await setup.bootFromHost()
    const program = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(program), [], 'public')}`
    const store = new MemoryBytesStore()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0 })
    await app.sync()
    // Written before anything binds the topic, then the topic is bound
    const early = await app.submit({ operationId: 'early-op', updates: [{ topic: 'notes', command: 'add', input: 'early' }] })
    const beforeBinding = Date.now()
    await new Promise(resolve => setTimeout(resolve, 20))
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    await app.sync()
    const bound = await app.submit({ operationId: 'bound-op', updates: [{ topic: 'notes', command: 'add', input: 'bound' }] })
    expect(app.session.interruptedFolds.size).toBe(0)
    const timed = <T,>(p: Promise<T>) => Promise.race([p, new Promise<string>(resolve => setTimeout(() => resolve('timed out'), 20_000))])
    expect(await timed(bound.materialized())).toMatchObject({ outcome: 'accepted' })
    await app.sync()
    // Refused, not a fault of this device: the settled fold goes past it and the later write is final
    expect(await timed(early.finalized())).toMatchObject({ outcome: 'rejected', rejectionCode: 'TOPIC_UNBOUND_AT_TIME:notes' })
    expect(await timed(bound.finalized())).toMatchObject({ outcome: 'accepted' })
    expect(app.session.interruptedFolds.size).toBe(0)
    expect(await app.query('notes', null)).toEqual(['bound'])
    // Another device folds it the same
    const other = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await other.sync()
    expect(await other.query('notes', null)).toEqual(['bound'])
    expect(other.session.interruptedFolds.size).toBe(0)
    await other.close()
    // A time the app chose before the binding: every replica would refuse it, so the app hears it now
    await expect(app.submit({ operationId: 'backdated-op', authorTimeMs: beforeBinding, updates: [{ topic: 'notes', command: 'add', input: 'backdated' }] })).rejects.toThrow(/AUTHOR_TIME_BEFORE_BINDING/u)
    await app.close()
  }, 90_000)

  it('a write dated between a rebind\'s programs runs the program in force at its time, alike in the live and settled folds and on another device', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains,
      modules: { cas, sandbox: new (await import('@chronolog/materializer')).QuickJsSandbox() } })
    await setup.bootFromHost()
    const moduleOf = async (tag: string) => `cas:sha256-${await cas.put(new TextEncoder().encode(`export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), '${tag}:' + tx.payload] } }, query(state) { return state ?? [] } }`), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module: await moduleOf('A'), initialState: [] })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    const before = await app.write('notes', 'add', 'before')
    expect((await before.materialized()).outcome).toBe('accepted')
    expect(app.history().commands).toHaveLength(1)
    const between = Math.max(Date.now(), app.history().commands[0]!.authorTimeMs!) + 1
    await new Promise(resolve => setTimeout(resolve, 30))
    expect((await setup.rebindTopic({ topic: 'notes', module: await moduleOf('B') })).ok).toBe(true)
    await app.sync()
    const after = await app.write('notes', 'add', 'after')
    await after.materialized()
    // Written after the rebind arrived, dated before it: program A, in the live fold now
    const late = await app.write('notes', 'add', 'between', { authorTimeMs: between })
    expect((await late.materialized()).outcome).toBe('accepted')
    const live = await app.query<string[]>('notes', null)
    expect(live).toEqual(['A:before', 'A:between', 'B:after'])
    // The settled fold gives the same outcome and state
    expect((await late.finalized()).outcome).toBe('accepted')
    expect((await after.finalized()).outcome).toBe('accepted')
    await app.sync()
    expect(await app.queryFinal('notes', null)).toMatchObject({ kind: 'final', value: live })
    // And so does another device folding the log from the start
    const other = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await other.sync()
    expect(await other.query<string[]>('notes', null)).toEqual(live)
    await other.close()
    await app.close()
  }, 90_000)

  it('a submitted write is not final until the signers\' decision is pulled, and an offline write authored before a closed window is refused as late, then written again', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const peer = createLogIdentity()
    const genesis = await createLog(service, { finality: quickFinality(service),
      creator: owner,
      domains: [{ domain: 'claims', isDefaultDomain: true, topics: ['claim'] }],
    })
    await admitPrincipal(service, genesis.logId, { admitter: owner, principalHex: peer.publicKeyHex, role: 'writer' })
    const setupStore = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store: setupStore })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains,
      modules: { cas, sandbox: new (await import('@chronolog/materializer')).QuickJsSandbox() } })
    await setup.bootFromHost()
    // First claim wins: a later one is rejected, so the outcome depends on the final order
    const program = 'export default { reduce(state, tx) { return state ? { ok: false, code: "taken" } : { ok: true, state: tx.payload } }, query(state) { return state ?? null } }'
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(program), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'claims', topic: 'claim', module, initialState: null })).ok).toBe(true)

    // The peer's link drops `pullAfter` on demand: its submit still goes through
    let dropPulls = false
    const link: Record<string, unknown> = {}
    for (const method of LOG_SERVICE_METHODS) {
      const fn = (service as unknown as Record<string, (...args: unknown[]) => unknown>)[method]
      if (typeof fn !== 'function') continue
      link[method] = async (...args: unknown[]) => {
        if (method === 'pullAfter' && dropPulls) throw new Error('LINK_DOWN')
        return fn.apply(service, args)
      }
    }
    const ownerApp = await LogApplicationSession.open({ genesis, identity: owner, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const peerApp = await LogApplicationSession.open({ genesis, identity: peer, host: link as unknown as LogServiceApi, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await ownerApp.sync()
    await peerApp.sync()

    peerApp.setOnline(false)
    const late = await peerApp.write('claim', 'claim', 'peer')
    expect((await late.materialized()).outcome).toBe('accepted') // provisional: it has not seen the owner's claim
    const first = await ownerApp.write('claim', 'claim', 'owner')
    expect((await first.finalized()).outcome).toBe('accepted')

    dropPulls = true
    peerApp.setOnline(true)
    await peerApp.sync() // submits, then the pull fails
    expect(peerApp.session.factStatus('claims', late.id)).not.toBe('final')
    expect((await late.inspect()).finalized).toBe(false)
    const outcome = late.finalized().then(m => m.outcome) // awaited while the link is down
    const pending = Symbol('pending')
    expect(await Promise.race([outcome, new Promise(resolve => setTimeout(() => resolve(pending), 300))])).toBe(pending)

    // The link heals and nobody calls anything: the outcome lands by itself (the session keeps
    // retrying while someone awaits a final outcome, even with no sync timer). The peer's claim is
    // authored first, but the service listed it only after its window closed: refused as late, and
    // dated by the peer's clock, so written again in the open window, after the owner's claim. The
    // app hears the program's answer to it, never a write that vanished
    dropPulls = false
    expect(await outcome).toBe('rejected')
    expect(await late.finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'taken' })
    expect(await late.inspect()).toMatchObject({ finalized: true, status: 'final', revisions: [{ factId: late.id, code: 'late' }] })
    expect(peerApp.session.refusalOf(late.id)?.code).toBe('late')
    expect(await peerApp.query('claim', null)).toBe('owner')
    await peerApp.close()
    await ownerApp.close()
  }, 60_000)
})

describe('background sync scheduling', () => {
  it('backs off idle polls and respects Retry-After even when visibility kicks a sync', async () => {
    // A connection without signals (no stream of change notices): the session syncs on its timer
    const service = new LogService(), owner = createLogIdentity()
    const host = Object.fromEntries(LOG_SERVICE_METHODS.map(m => [m, (...args: unknown[]) => (service[m] as (...a: unknown[]) => unknown)(...args)])) as unknown as LogServiceApi
    // No signers: nothing here waits on finality, and the device signs nothing between polls
    const genesis = await createLog(host, { finality: 'none', creator: owner })
    const doc = Object.assign(new EventTarget(), { visibilityState: 'visible' })
    vi.stubGlobal('document', doc)
    vi.useFakeTimers()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 1_000 })
    try {
      await app.sync()
      // The first timer sync rebuilds the domain once (a change, which restarts the backoff)
      await vi.advanceTimersByTimeAsync(1_000)
      const sync = vi.spyOn(app.session, 'syncWithHost')
      await vi.advanceTimersByTimeAsync(1_000)
      expect(sync).toHaveBeenCalledTimes(1)
      await vi.advanceTimersByTimeAsync(1_999)
      expect(sync).toHaveBeenCalledTimes(1)
      await vi.advanceTimersByTimeAsync(1)
      expect(sync).toHaveBeenCalledTimes(2)
      doc.visibilityState = 'hidden'
      doc.dispatchEvent(new Event('visibilitychange'))
      await vi.advanceTimersByTimeAsync(299_999)
      expect(sync).toHaveBeenCalledTimes(2)
      sync.mockRejectedValueOnce(Object.assign(new Error('busy'), { retryAfterMs: 20_000 }))
      await vi.advanceTimersByTimeAsync(1)
      expect(sync).toHaveBeenCalledTimes(3)
      doc.visibilityState = 'visible'
      doc.dispatchEvent(new Event('visibilitychange'))
      await vi.advanceTimersByTimeAsync(19_999)
      expect(sync).toHaveBeenCalledTimes(3)
      await vi.advanceTimersByTimeAsync(1)
      expect(sync).toHaveBeenCalledTimes(4)
      await vi.advanceTimersByTimeAsync(1_000)
      expect(sync).toHaveBeenCalledTimes(5)
    } finally { await app.close(); vi.useRealTimers(); vi.unstubAllGlobals() }
  })

  it('waits out a signal rate limit before either opening the stream again or syncing', async () => {
    const host = new LogService(), owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await app.sync()
    vi.useFakeTimers()
    const times: number[] = []
    vi.spyOn(app.session, 'watchSignals').mockImplementation(async () => {
      times.push(Date.now())
      throw Object.assign(new Error('rate limited'), { status: 429, retryAfterMs: 20_000 })
    })
    const sync = vi.spyOn(app.session, 'syncWithHost')
    const stream = app.signals.subscribe()[Symbol.asyncIterator]()
    const next = stream.next()
    try {
      await vi.waitFor(() => expect(times).toHaveLength(1))
      const retry = app.sync()
      await vi.advanceTimersByTimeAsync(times[0]! + 19_999 - Date.now())
      expect(times).toHaveLength(1)
      expect(sync).not.toHaveBeenCalled()
      await vi.advanceTimersByTimeAsync(1)
      expect(times[1]! - times[0]!).toBe(20_000)
      // A simultaneous second 429 may extend the sync deadline once more.
      await app.close()
      await retry
    } finally { await app.close(); await next; await stream.return?.(); vi.useRealTimers() }
  })

  it('a retry under an operation id whose write was stored without its record is that write, not a second', async () => {
    const host = new LogService(), owner = createLogIdentity()
    const genesis = await createLog(host, { finality: 'none', creator: owner })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    try {
      await app.sync()
      const module = `cas:sha256-${await app.cas.put(new TextEncoder().encode('export default { reduce(s) { return { ok: true, state: s + 1 } }, query(s) { return s } }'), [], 'public')}`
      expect((await app.session.bindTopic({ domain: 'public', topic: 'app', module, initialState: 0 })).ok).toBe(true)
      // The page closed after the write was stored, before its operation record was written
      const stored = await app.session.authorCommand({ domain: 'public', topic: 'app', command: 'apply', input: {}, commandId: 'op-lost-1' })
      expect(await app.operations.get('op-lost-1')).toBeNull()
      const retried = await app.submit({ operationId: 'op-lost-1', updates: [{ topic: 'app', input: {} }] })
      expect(retried.id).toBe(stored.factId)
      expect((await retried.materialized()).outcome).toBe('accepted')
      expect(await app.query('app', null)).toBe(1)
      expect((await app.operations.get('op-lost-1'))?.id).toBe(stored.factId)
      // Nearest other: a new operation id is a new write
      await (await app.submit({ operationId: 'op-new-1', updates: [{ topic: 'app', input: {} }] })).materialized()
      expect(await app.query('app', null)).toBe(2)
    } finally { await app.close() }
  })

  it('gates automatic checkpoints by elapsed time as well as facts final', async () => {
    // The owner's device anchors alone on its own (injected) clock: its writes are final once it passes their window
    const SLACK = 1_000
    const host = new LogService(), owner = createLogIdentity()
    const genesis = await createLog(host, { finality: { signers: { roles: ['owner'] }, slackMs: SLACK, intervalMs: 0 }, creator: owner })
    let now = Date.now()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      now: () => now, checkpoints: { publishEvery: 1, minIntervalMs: 30_000 } })
    try {
      await app.sync()
      const module = `cas:sha256-${await app.cas.put(new TextEncoder().encode('export default { reduce(s) { return { ok: true, state: s + 1 } } }'), [], 'public')}`
      expect((await app.session.bindTopic({ domain: 'public', topic: 'app', module, initialState: 0 })).ok).toBe(true)
      await app.write('app', 'inc', {})
      await app.sync()
      expect(await host.getLatestCheckpoint(genesis.logId, 'public')).toBeNull() // not final yet
      now += SLACK + 10 // past the write's window (its author time is clamped above the device's latest statement)
      await app.sync()
      await app.sync()
      const first = await host.getLatestCheckpoint(genesis.logId, 'public')
      expect(first).not.toBeNull()
      // The authority's too (the binding is final by now), so a cold reader need not read it all
      expect(await host.getLatestCheckpoint(genesis.logId, AUTHORITY_DOMAIN)).not.toBeNull()
      const second = await app.write('app', 'inc', {})
      await app.sync() // the device lists it while its window is open
      now += 29_999
      await app.sync()
      await app.sync()
      expect(app.session.factStatus('public', second.id)).toBe('final')
      expect((await host.getLatestCheckpoint(genesis.logId, 'public'))?.throughMs).toBe(first!.throughMs)
      now++
      await app.sync()
      expect((await host.getLatestCheckpoint(genesis.logId, 'public'))!.throughMs).toBeGreaterThan(first!.throughMs)
    } finally { await app.close() }
  })

  it('publishes before the interval once the tail reaches CHECKPOINT_TAIL_BOUND times publishEvery facts', async () => {
    const SLACK = 1_000
    const host = new LogService(), owner = createLogIdentity()
    const genesis = await createLog(host, { finality: { signers: { roles: ['owner'] }, slackMs: SLACK, intervalMs: 0 }, creator: owner })
    let now = Date.now()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
      now: () => now, checkpoints: { publishEvery: 2, minIntervalMs: 3_600_000 } })
    const settle = async () => { await app.sync(); now += SLACK + 10; await app.sync(); await app.sync() }
    try {
      await app.sync()
      const module = `cas:sha256-${await app.cas.put(new TextEncoder().encode('export default { reduce(s) { return { ok: true, state: s + 1 } } }'), [], 'public')}`
      expect((await app.session.bindTopic({ domain: 'public', topic: 'app', module, initialState: 0 })).ok).toBe(true)
      for (let i = 0; i < 2; i++) await app.write('app', 'inc', {})
      await settle()
      const first = await host.getLatestCheckpoint(genesis.logId, 'public')
      expect(first).not.toBeNull()
      // One fact short of the bound (2 x 8 = 16): the hour's interval holds
      for (let i = 0; i < CHECKPOINT_TAIL_BOUND * 2 - 1; i++) await app.write('app', 'inc', {})
      await settle()
      expect((await host.getLatestCheckpoint(genesis.logId, 'public'))?.throughMs).toBe(first!.throughMs)
      // The bound reached, well inside the hour: published, and a reader of it folds no more than the bound
      await app.write('app', 'inc', {})
      await settle()
      const second = await host.getLatestCheckpoint(genesis.logId, 'public')
      expect(second!.throughMs).toBeGreaterThan(first!.throughMs)
    } finally { await app.close() }
  })
})

async function pushedNotesLog() {
  const { QuickJsSandbox } = await import('@chronolog/materializer')
  const { utf8 } = await import('@chronolog/canonical')
  const slackMs = 1_500
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const listeners = new Set<{ readonly signerId: string; readonly ring: string; readonly onSignals: (batch: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void }>()
  service.signalListener = (_logId, signal) => {
    for (const l of listeners) if (signal.from !== l.signerId && (signal.to === null || signal.to === l.signerId)) l.onSignals({ ring: l.ring, cursor: signal.seq, signals: [signal] })
  }
  // A host that pushes notices as a page host does: the session keeps no polling timer while its stream is open
  const host = new Proxy(service, {
    get(target, key) {
      if (key === 'watchSignals') {
        return async (request: Parameters<LogService['authorizeSignalWatch']>[0], onSignals: (batch: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void, signal: AbortSignal) => {
          const answer = await service.authorizeSignalWatch(request)
          const l = { signerId: answer.signerId, ring: answer.ring, onSignals }
          listeners.add(l)
          onSignals({ ring: answer.ring, cursor: answer.cursor, signals: answer.signals })
          await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }))
          listeners.delete(l)
        }
      }
      const value = Reflect.get(target, key, target) as unknown
      return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
    },
  }) as unknown as LogServiceApi
  const owner = createLogIdentity()
  const genesis = await createLog(service, { finality: notaryPolicy(service.info().anchorKeyHex, { slackMs, intervalMs: 0 }), creator: owner, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }] })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
  return { owner, service, genesis, host, listeners, slackMs }
}

describe('an idle owner device publishes the checkpoint it owes once its facts turn final', () => {
  // The service's closing statement comes with a notice of its own: the owner syncs on it and
  // publishes, with no write, no timer and nobody awaiting finality (Tendriller pages rely on it)
  it('syncs on the notice of the closing statement and publishes', async () => {
    const { owner, service, genesis, host, listeners, slackMs } = await pushedNotesLog()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 60_000, checkpoints: { publishEvery: 4 } })
    try {
      await app.sync()
      await expect.poll(() => listeners.size).toBe(1)
      for (let i = 0; i < 4; i++) expect((await (await app.write('notes', 'add', { i })).materialized()).outcome).toBe('accepted')
      await app.sync()
      // Nothing is final yet, so nothing is published, and nobody awaits finality or writes again
      expect(await service.getLatestCheckpoint(genesis.logId, 'notes')).toBeNull()
      await expect.poll(async () => (await service.getLatestCheckpoint(genesis.logId, 'notes'))?.throughMs ?? null, { timeout: 4 * slackMs + 6_000, interval: 250 }).not.toBeNull()
    } finally { await app.close() }
  }, 30_000)

  it('publishes what the interval held back once it ends, with no write or notice then', async () => {
    const { owner, service, genesis, host, listeners, slackMs } = await pushedNotesLog()
    const minIntervalMs = 6_000, publishedAt: number[] = []
    const publish = service.publishCheckpoint.bind(service)
    vi.spyOn(service, 'publishCheckpoint').mockImplementation(async (logId, claim, ...rest) => {
      const answer = await publish(logId, claim, ...rest)
      if (claim.domain === 'notes') publishedAt.push(Date.now())
      return answer
    })
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 60_000, checkpoints: { publishEvery: 2, minIntervalMs } })
    try {
      await app.sync()
      await expect.poll(() => listeners.size).toBe(1)
      for (let i = 0; i < 2; i++) await (await app.write('notes', 'add', { i })).materialized()
      await expect.poll(() => publishedAt.length, { timeout: 4 * slackMs + 6_000, interval: 50 }).toBe(1)
      // One write or both: the authority's checkpoint asks for this one as soon as anything is final
      const covered = app.checkpointedCount('notes')
      // Two more turn final inside the interval: held back, and nothing comes after them
      for (let i = 2; i < 4; i++) await (await app.write('notes', 'add', { i })).materialized()
      await expect.poll(() => app.session.finality('notes').finalCount, { timeout: 4 * slackMs + 6_000, interval: 50 }).toBe(4)
      await expect.poll(() => publishedAt.length, { timeout: minIntervalMs + 10_000, interval: 50 }).toBe(2)
      expect(publishedAt[1]! - publishedAt[0]!).toBeGreaterThanOrEqual(minIntervalMs - 100)
      expect(app.checkpointedCount('notes') - covered).toBeGreaterThanOrEqual(2)
    } finally { await app.close() }
  }, 40_000)
})

describe('notices of new facts pushed by the service', () => {
  it.each([500, 1_500])('syncs on the service\'s notice instead of a timer while its pushed stream is open (slack %i ms)', async slackMs => {
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { utf8 } = await import('@chronolog/canonical')
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    // A host that pushes as a page host does: each listener's stream hears what signalListener reports
    const listeners = new Set<{ readonly signerId: string; readonly ring: string; readonly onSignals: (batch: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void }>()
    service.signalListener = (_logId, signal) => {
      for (const l of listeners) if (signal.from !== l.signerId && (signal.to === null || signal.to === l.signerId)) l.onSignals({ ring: l.ring, cursor: signal.seq, signals: [signal] })
    }
    let pulls = 0
    const host = new Proxy(service, {
      get(target, key) {
        if (key === 'watchSignals') {
          return async (request: Parameters<LogService['authorizeSignalWatch']>[0], onSignals: (batch: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void, signal: AbortSignal) => {
            const answer = await service.authorizeSignalWatch(request)
            const l = { signerId: answer.signerId, ring: answer.ring, onSignals }
            listeners.add(l)
            onSignals({ ring: answer.ring, cursor: answer.cursor, signals: answer.signals })
            await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }))
            listeners.delete(l)
          }
        }
        if (key === 'pullAfter') pulls += 1
        const value = Reflect.get(target, key, target) as unknown
        return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
      },
    }) as unknown as LogServiceApi
    const owner = createLogIdentity()
    const bob = createLogIdentity()
    const genesis = await createLog(service, { finality: notaryPolicy(service.info().anchorKeyHex, { slackMs, intervalMs: 0 }), creator: owner, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    // A timer far too slow to explain what follows
    const open = (identity: typeof owner) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 60_000 })
    const a = await open(owner)
    await a.sync()
    if (slackMs > 500) {
      // Finality comes with the service's closing statement once the window passes, which no notice
      // announces: the session waits on its own timer while someone awaits it, then goes quiet
      try {
        await expect.poll(() => listeners.size).toBe(1)
        const op = await a.write('notes', 'add', { text: 'only write' })
        expect((await op.materialized()).outcome).toBe('accepted')
        expect(a.session.factStatus('notes', op.id)).not.toBe('final')
        expect((await op.finalized({ signal: AbortSignal.timeout(slackMs + 3500) })).outcome).toBe('accepted')
        const before = pulls
        await new Promise(resolve => setTimeout(resolve, 750))
        expect(pulls).toBe(before)
      } finally { await a.close() }
      return
    }
    await a.admitMember({ principalHex: bob.publicKeyHex, role: 'writer' })
    const b = await open(bob)
    await b.sync()
    await expect.poll(() => listeners.size, { timeout: 5_000 }).toBe(2)
    // B holds the write and, on the notice of the service's closing statement, its finality
    const finalAtB = async (op: { readonly id: string }, n: number) => {
      await expect.poll(() => (b.topic('notes') as unknown[]).length, { timeout: 5_000 }).toBe(n)
      await expect.poll(() => b.session.factStatus('notes', op.id), { timeout: 5_000 }).toBe('final')
    }
    const pushed = await a.write('notes', 'add', { text: 'pushed' })
    await pushed.finalized()
    await finalAtB(pushed, 1)
    // Quiet while nothing changes: no timer pulls
    const before = pulls
    await new Promise(resolve => setTimeout(resolve, 300))
    expect(pulls).toBe(before)
    const again = await a.write('notes', 'add', { text: 'again' })
    await again.finalized()
    await finalAtB(again, 2)
    await a.close()
    await b.close()
    expect(listeners.size).toBe(0)
  })
})

describe('a new member\'s key on pushed notices alone', () => {
  it('a member admitted while both run gets its group key and reads without a timer', async () => {
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { utf8 } = await import('@chronolog/canonical')
    const { generateEpochKey, groupEpoch } = await import('./log-session.js')
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const listeners = new Set<{ readonly signerId: string; readonly ring: string; readonly onSignals: (batch: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void }>()
    service.signalListener = (_logId, signal) => {
      for (const l of listeners) if (signal.from !== l.signerId && (signal.to === null || signal.to === l.signerId)) l.onSignals({ ring: l.ring, cursor: signal.seq, signals: [signal] })
    }
    const host = new Proxy(service, {
      get(target, key) {
        if (key === 'watchSignals') {
          return async (request: Parameters<LogService['authorizeSignalWatch']>[0], onSignals: (batch: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void, signal: AbortSignal) => {
            const answer = await service.authorizeSignalWatch(request)
            const l = { signerId: answer.signerId, ring: answer.ring, onSignals }
            listeners.add(l)
            onSignals({ ring: answer.ring, cursor: answer.cursor, signals: answer.signals })
            await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }))
            listeners.delete(l)
          }
        }
        const value = Reflect.get(target, key, target) as unknown
        return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
      },
    }) as unknown as LogServiceApi
    const owner = createLogIdentity()
    const bob = createLogIdentity()
    const group = 'b'.repeat(64)
    const key = generateEpochKey()
    const genesis = await createLog(service, { finality: quickFinality(service),
      creator: owner,
      domains: [{ domain: 'notes', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(group, key)],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    // A timer far too slow to explain what follows
    const open = (identity: typeof owner) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 60_000 })
    const a = await open(owner)
    a.session.setGroupKey(group, 1, key)
    await a.sync()
    await expect.poll(() => listeners.size, { timeout: 5_000 }).toBe(1)
    await (await a.write('notes', 'add', { text: 'before bob' })).finalized()
    await a.admitMember({ principalHex: bob.publicKeyHex, role: 'writer' })
    const b = await open(bob)
    // Bob's wrap key reaches the owner by notice; the owner's sealed key reaches Bob by notice
    await expect.poll(() => (b.topic('notes') as unknown[]).length, { timeout: 10_000 }).toBe(1)
    await (await b.write('notes', 'add', { text: 'from bob' })).finalized()
    await expect.poll(() => (a.topic('notes') as unknown[]).length, { timeout: 5_000 }).toBe(2)
    await a.close()
    await b.close()
  }, 60_000)
})

describe('a waiting session keeps its timer while pushed', () => {
  it('a write waiting for a key settles on the timer when the key\'s notice is lost, then the session goes quiet', async () => {
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { utf8 } = await import('@chronolog/canonical')
    const { generateEpochKey, groupEpoch } = await import('./log-session.js')
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const listeners = new Set<{ readonly signerId: string; readonly ring: string; readonly onSignals: (batch: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void }>()
    // Every notice of new facts is lost: only timers can sync
    service.signalListener = () => {}
    const pulls = new Map<string, number>()
    const hostFor = (who: string) => new Proxy(service, {
      get(target, key) {
        if (key === 'watchSignals') {
          return async (request: Parameters<LogService['authorizeSignalWatch']>[0], onSignals: (batch: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void, signal: AbortSignal) => {
            const answer = await service.authorizeSignalWatch(request)
            const l = { signerId: answer.signerId, ring: answer.ring, onSignals }
            listeners.add(l)
            onSignals({ ring: answer.ring, cursor: answer.cursor, signals: answer.signals })
            await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }))
            listeners.delete(l)
          }
        }
        if (key === 'pullAfter') pulls.set(who, (pulls.get(who) ?? 0) + 1)
        const value = Reflect.get(target, key, target) as unknown
        return typeof value === 'function' ? (value as (...args: unknown[]) => unknown).bind(target) : value
      },
    }) as unknown as LogServiceApi
    const owner = createLogIdentity()
    const bob = createLogIdentity()
    const group = 'c'.repeat(64)
    const key = generateEpochKey()
    const genesis = await createLog(service, { finality: quickFinality(service),
      creator: owner,
      domains: [{ domain: 'notes', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(group, key)],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const a = await LogApplicationSession.open({ genesis, identity: owner, host: hostFor('a'), store: new MemoryBytesStore(), syncIntervalMs: 60_000 })
    a.session.setGroupKey(group, 1, key)
    await a.sync()
    await a.admitMember({ principalHex: bob.publicKeyHex, role: 'writer' })
    const b = await LogApplicationSession.open({ genesis, identity: bob, host: hostFor('b'), store: new MemoryBytesStore(), syncIntervalMs: 100 })
    await b.sync() // publishes Bob's wrap key
    await expect.poll(() => listeners.size, { timeout: 5_000 }).toBe(2)
    // Bob writes before he holds the key: it waits in his outbox
    await b.write('notes', 'add', { text: 'from bob' })
    await expect.poll(() => b.status.syncError ?? '', { timeout: 5_000 }).toMatch(/MISSING_GROUP_KEY/)
    // The owner seals Bob his key once his admission and wrap key are final; its notice is lost, so only Bob's timer can find it
    await keysOut(a)
    await expect.poll(async () => { await a.sync(); return (a.topic('notes') as unknown[]).length }, { timeout: 10_000 }).toBe(1)
    await expect.poll(() => b.status.syncError).toBeNull()
    expect(b.status.pendingOperations).toBe(0)
    // Nothing waits any more: the pushed session stops polling
    await new Promise(resolve => setTimeout(resolve, 300))
    const settledPulls = pulls.get('b') ?? 0
    await new Promise(resolve => setTimeout(resolve, 600))
    expect(pulls.get('b') ?? 0).toBe(settledPulls)
    await a.close()
    await b.close()
  }, 60_000)
})

it('delivers an epoch key as soon as the admission and wrap key are seen, before they are final', async context => {
  const {generateEpochKey,groupEpoch} = await import('./log-session.js')
  let ms = Date.now()
  const now = () => ms, owner = createLogIdentity(), member = createLogIdentity()
  const host = new LogService({now}), group = 'ab'.repeat(32), key = generateEpochKey()
  const genesis = await createLog(host,{creator:owner,initialGroups:[groupEpoch(group,key)],finality:{signers:{roles:['owner']},slackMs:50,intervalMs:0},
    domains:[{domain:'app',privacy: { content: { group } },topics:['app'],isDefaultDomain:true}]})
  const app = await LogApplicationSession.open({genesis,identity:owner,host,store:new MemoryBytesStore(),now,syncIntervalMs:0})
  context.onTestFinished(() => app.close())
  app.session.setGroupKey(group,1,key)
  await app.sync()
  ms += 51
  await app.admitMember({principalHex:member.publicKeyHex,role:'reader',wrapKeyHex:bytesToHex(member.wrapPublicKey)})
  expect(app.session.finality(AUTHORITY_DOMAIN).finalThroughMs ?? 0).toBeLessThan(app.session.authority!.latest().timeMs)
  expect(await host.fetchLockbox(genesis.logId,group,1,member.publicKeyHex)).not.toBeNull()
})

describe('keys of earlier epochs', () => {
  it('a member admitted after a key rotation gets every epoch and reads the whole log', async () => {
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { utf8 } = await import('@chronolog/canonical')
    const { generateEpochKey, groupEpoch } = await import('./log-session.js')
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity(), carol = createLogIdentity(), dave = createLogIdentity()
    const group = 'd'.repeat(64)
    const key = generateEpochKey()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, domains: [{ domain: 'notes', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }], initialGroups: [groupEpoch(group, key)] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const open = (identity: typeof owner) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const a = await open(owner)
    a.session.setGroupKey(group, 1, key)
    await a.sync()
    await (await a.write('notes', 'add', { text: 'epoch one' })).finalized()
    await a.admitMember({ principalHex: carol.publicKeyHex, role: 'reader' })
    const c = await open(carol)
    await c.sync(); await a.sync(); await c.sync()
    // Removing Carol rotates the key: later notes are under epoch 2
    await a.removeMember(carol.publicKeyHex)
    await (await a.write('notes', 'add', { text: 'epoch two' })).finalized()
    await a.admitMember({ principalHex: dave.publicKeyHex, role: 'reader' })
    const d = await open(dave)
    await d.sync() // publishes Dave's wrap key; he holds no key yet and says so
    expect(d.topic('notes') ?? []).toEqual([])
    expect(d.status.awaitingKeys).toBe(true)
    await keysOut(a) // seals epochs 1 and 2 to Dave once his admission and wrap key are final
    await d.sync()
    expect(d.topic('notes')).toEqual([{ text: 'epoch one' }, { text: 'epoch two' }])
    expect(d.status.awaitingKeys).toBe(false)
    for (const s of [a, c, d]) await s.close()
  }, 60_000)
})

describe('a key epoch this device starts', () => {
  /**
   * A page with a private domain whose group's epoch 1 the owner and an admin hold, and a reader,
   * Carol, whose removal rotates the group. No device holds a lockbox of its own: each is given
   * epoch 1's key, as its creator would hold it.
   */
  async function rotationPage() {
    const { generateEpochKey, groupEpoch } = await import('./log-session.js')
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity(), admin = createLogIdentity(), carol = createLogIdentity()
    const group = '7'.repeat(64)
    const key = generateEpochKey()
    const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'notes', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }], initialGroups: [groupEpoch(group, key)] })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: admin.publicKeyHex, role: 'admin' })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: carol.publicKeyHex, role: 'reader' })
    const open = async (identity: ReturnType<typeof createLogIdentity>, options: { readonly host?: LogServiceApi; readonly store?: MemoryBytesStore } = {}) => {
      const app = await LogApplicationSession.open({ genesis, identity, host: options.host ?? host, store: options.store ?? new MemoryBytesStore(), syncIntervalMs: 0 })
      app.session.setGroupKey(group, 1, key)
      await app.sync()
      return app
    }
    /** The commitment `app`'s fold names for the group's epoch `epoch`, and the commitment of the key it holds for it. */
    const onLog = (app: LogApplicationSession, epoch: number) => app.session.authority!.latest().registers.groups.get(group)?.commitments.get(epoch) ?? null
    const held = (app: LogApplicationSession, epoch: number) => {
      const k = app.session.getGroupKey(group, epoch)
      return k === null ? null : epochKeyCommitment(k.key)
    }
    /** A competing authority fact `author` signed at `authorTimeMs` that reaches `app` from a peer, not from the service. */
    const fromPeer = async (app: LogApplicationSession, author: ReturnType<typeof createLogIdentity>, authorTimeMs: number, assertions: Parameters<typeof createAuthorityFact>[0]['assertions']) => {
      const fact = createAuthorityFact({ logId: genesis.logId, author, authorTimeMs, assertions })
      expect(await app.session.ingestPeerFacts(AUTHORITY_DOMAIN, [fact])).toMatchObject({ rejected: 0 })
    }
    return { host, genesis, owner, admin, carol, group, open, onLog, held, fromPeer }
  }

  it('an observer subscribed during a rotation this device starts never sees it wait for the new key, and a reopen holds it', async () => {
    const { host, genesis, owner, carol, group, open, onLog, held } = await rotationPage()
    const store = new MemoryBytesStore()
    const a = await open(owner, { store })
    expect(a.status.awaitingKeys).toBe(false)
    const seen: string[] = []
    const look = (where: string, status = a.status) => { if (status.awaitingKeys) seen.push(`${where}: ${JSON.stringify(status.missingKeys)}`) }
    a.onStatus(status => look('status', status))
    a.onChange(() => look('change'))
    a.session.onChange(() => look('session change'))
    await a.removeMember(carol.publicKeyHex)
    expect(a.session.authority!.latest().registers.groups.get(group)!.currentEpoch).toBe(2)
    expect(seen).toEqual([])
    expect(held(a, 2)).toBe(onLog(a, 2))
    expect(a.status.missingKeys).toEqual([])
    // The key was kept with the epoch: a reopen holds it without any lockbox
    await a.close()
    const again = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0 })
    await again.sync()
    expect(held(again, 2)).toBe(onLog(again, 2))
    expect(again.status.awaitingKeys).toBe(false)
  }, 60_000)

  it('a rotation the log refuses leaves no key for its epoch: refused by the service, or refused in the fold after it', async () => {
    const { owner, admin, carol, open, onLog, held } = await rotationPage()
    // Refused by the service: the admin started epoch 2 first, so the owner's stale epoch 2 is refused
    const a = await open(owner)
    const b = await open(admin)
    await b.removeMember(carol.publicKeyHex)
    await expect(a.removeMember(carol.publicKeyHex)).rejects.toThrow(/AUTHORITY_/u)
    expect(held(a, 2)).toBeNull()
    // It then takes the admin's epoch 2 and its key (sealed to it), never its own key of it
    await a.sync()
    expect(onLog(a, 2)).toBe(held(b, 2))
    expect(held(a, 2)).toBe(onLog(a, 2))
    expect(a.status.awaitingKeys).toBe(false)

    // Refused in the fold after the service took it: the owner, offline, had removed the admin's role
    // before the admin's rotation; that fact reaches the admin from a peer, and its epoch is gone
    const p = await rotationPage()
    const b2 = await p.open(p.admin)
    await new Promise(resolve => setTimeout(resolve, 5))
    await b2.removeMember(p.carol.publicKeyHex)
    expect(p.held(b2, 2)).toBe(p.onLog(b2, 2))
    const rotatedAt = b2.session.authority!.latest().timeMs
    const grant = admitAs(p.admin.publicKeyHex, 'admin').find(x => x.relation === 'grant')!
    await p.fromPeer(b2, p.owner, rotatedAt - 1, [{ relation: 'revoke_grant', subject: grant.subject, role: grant.role, target: grant.target }])
    expect(p.onLog(b2, 2)).toBeNull()
    expect(p.held(b2, 2)).toBeNull()
    // Its writes go out under no epoch the log does not name
    expect(b2.session.getGroupKey(p.group)?.epoch).toBe(1)
  }, 60_000)

  it('a concurrent rotation by another device whose epoch comes first leaves its key, not this device\'s', async () => {
    const { sealGroupLockbox, generateEpochKey, groupEpoch } = await import('./log-session.js')
    const p = await rotationPage()
    // The winner's lockbox for the owner reaches it when it asks (as the winner would deliver it)
    let delivered: Awaited<ReturnType<typeof sealGroupLockbox>> | null = null
    const ownerHost = new Proxy(p.host, {
      get(target, key) {
        const value = Reflect.get(target, key, target) as unknown
        if (typeof value !== 'function') return value
        const fn = (value as (...args: unknown[]) => unknown).bind(target)
        if (key === 'fetchLockbox') return async (...args: unknown[]) => delivered !== null && args[1] === p.group && args[2] === 2 && args[3] === p.owner.publicKeyHex ? delivered : fn(...args)
        return fn
      },
    }) as unknown as LogServiceApi
    const store = new MemoryBytesStore()
    const a = await p.open(p.owner, { host: ownerHost, store })
    await new Promise(resolve => setTimeout(resolve, 5))
    await a.removeMember(p.carol.publicKeyHex)
    const mine = p.held(a, 2)
    expect(mine).toBe(p.onLog(a, 2))
    // The admin, offline, removed Carol and started its own epoch 2 just before; that fact reaches the owner from a peer
    const theirs = generateEpochKey()
    await p.fromPeer(a, p.admin, a.session.authority!.latest().timeMs - 1, [
      { relation: 'revoke_device', principalHex: p.carol.publicKeyHex },
      { relation: 'group_epoch', ...groupEpoch(p.group, theirs, 2) },
    ])
    expect(p.onLog(a, 2)).toBe(epochKeyCommitment(theirs))
    expect(p.onLog(a, 2)).not.toBe(mine)
    // Its own key of epoch 2 is no epoch's: dropped, and the owner says it waits for the winner's
    expect(p.held(a, 2)).toBeNull()
    expect(a.status.missingKeys).toContainEqual({ group: p.group, epoch: 2 })
    delivered = await sealGroupLockbox({ logId: a.logId, group: p.group, epoch: 2, epochKey: theirs, recipientPublicKeyHex: p.owner.publicKeyHex, recipientWrapPublicKey: p.owner.wrapPublicKey })
    expect(await a.session.fetchGroupKeys()).toBe(1)
    expect(p.held(a, 2)).toBe(epochKeyCommitment(theirs))
    expect(a.status.missingKeys).toEqual([])
    // And a reopen holds the winner's key, not the dropped one
    await a.close()
    const again = await LogApplicationSession.open({ genesis: p.genesis, identity: p.owner, host: ownerHost, store, syncIntervalMs: 0 })
    expect(p.held(again, 2)).toBe(epochKeyCommitment(theirs))
  }, 60_000)

  it('a key this device started for an epoch another device took first is gone after a reopen, and the winner\'s key replaces it', async () => {
    const { sealGroupLockbox, generateEpochKey, groupEpoch } = await import('./log-session.js')
    const p = await rotationPage()
    let delivered: Awaited<ReturnType<typeof sealGroupLockbox>> | null = null
    const ownerHost = new Proxy(p.host, {
      get(target, key) {
        const value = Reflect.get(target, key, target) as unknown
        if (typeof value !== 'function') return value
        const fn = (value as (...args: unknown[]) => unknown).bind(target)
        if (key === 'fetchLockbox') return async (...args: unknown[]) => delivered !== null && args[1] === p.group && args[2] === 2 && args[3] === p.owner.publicKeyHex ? delivered : fn(...args)
        return fn
      },
    }) as unknown as LogServiceApi
    const store = new MemoryBytesStore()
    const a = await p.open(p.owner, { host: ownerHost, store })
    await new Promise(resolve => setTimeout(resolve, 5))
    await a.removeMember(p.carol.publicKeyHex)
    const mine = p.held(a, 2)
    expect(mine).toBe(p.onLog(a, 2))
    const rotatedAt = a.session.authority!.latest().timeMs
    await a.close()
    // Reopened, it holds its own key of epoch 2 from the store
    const again = await LogApplicationSession.open({ genesis: p.genesis, identity: p.owner, host: ownerHost, store, syncIntervalMs: 0 })
    await again.sync()
    expect(p.held(again, 2)).toBe(mine)
    // Only now the admin's earlier epoch 2 reaches it from a peer: the stored key is no epoch's
    const theirs = generateEpochKey()
    await p.fromPeer(again, p.admin, rotatedAt - 1, [
      { relation: 'revoke_device', principalHex: p.carol.publicKeyHex },
      { relation: 'group_epoch', ...groupEpoch(p.group, theirs, 2) },
    ])
    expect(p.onLog(again, 2)).toBe(epochKeyCommitment(theirs))
    expect(p.held(again, 2)).toBeNull()
    expect(again.status.awaitingKeys).toBe(true)
    expect(again.status.missingKeys).toContainEqual({ group: p.group, epoch: 2 })
    delivered = await sealGroupLockbox({ logId: again.logId, group: p.group, epoch: 2, epochKey: theirs, recipientPublicKeyHex: p.owner.publicKeyHex, recipientWrapPublicKey: p.owner.wrapPublicKey })
    expect(await again.session.fetchGroupKeys()).toBe(1)
    expect(p.held(again, 2)).toBe(epochKeyCommitment(theirs))
    expect(again.status.awaitingKeys).toBe(false)
    // The dropped key stays gone from the store: the next reopen holds the winner's
    await again.close()
    const third = await LogApplicationSession.open({ genesis: p.genesis, identity: p.owner, host: ownerHost, store, syncIntervalMs: 0 })
    expect(p.held(third, 2)).toBe(epochKeyCommitment(theirs))
    expect(third.status.awaitingKeys).toBe(false)
  }, 60_000)
})

describe('missing keys', () => {
  it('names the keys a device lacks: the current epoch of a group it is entitled to, and the epoch its own queued writes wait for', async () => {
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { utf8 } = await import('@chronolog/canonical')
    const { generateEpochKey, groupEpoch } = await import('./log-session.js')
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    // Bob's lockboxes of epoch 2 do not reach him while `withhold` (sealed, not yet delivered)
    let withhold = false
    const bobHost = new Proxy(host, {
      get(target, key) {
        const value = Reflect.get(target, key, target) as unknown
        if (typeof value !== 'function') return value
        const fn = (value as (...args: unknown[]) => unknown).bind(target)
        if (key === 'fetchLockbox') return async (...args: unknown[]) => withhold && args[2] === 2 ? null : fn(...args)
        if (key === 'listLockboxes') return async (...args: unknown[]) => (await fn(...args) as { epoch: number }[]).filter(lb => !withhold || lb.epoch !== 2)
        if (key === 'boot') {
          return async (...args: unknown[]) => {
            const res = await fn(...args) as { lockboxes: readonly { epoch: number }[] }
            return withhold ? { ...res, lockboxes: res.lockboxes.filter(lb => lb.epoch !== 2) } : res
          }
        }
        return fn
      },
    }) as unknown as LogServiceApi
    const owner = createLogIdentity(), bob = createLogIdentity(), carol = createLogIdentity()
    const group = 'e'.repeat(64)
    const key = generateEpochKey()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, domains: [{ domain: 'notes', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }], initialGroups: [groupEpoch(group, key)] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const open = (identity: typeof owner, via: LogServiceApi = host) => LogApplicationSession.open({ genesis, identity, host: via, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const a = await open(owner)
    a.session.setGroupKey(group, 1, key)
    await a.sync()
    expect(a.status).toMatchObject({ missingKeys: [], awaitingKeys: false })
    await a.admitMember({ principalHex: bob.publicKeyHex, role: 'writer' })
    await a.admitMember({ principalHex: carol.publicKeyHex, role: 'reader' })
    const b = await open(bob, bobHost)
    await b.sync() // publishes Bob's wrap key
    expect(b.holdsGroup(group)).toBe(true)
    expect(b.status.missingKeys).toEqual([{ group, epoch: 1 }])
    await keysOut(a)
    await b.sync()
    expect(b.status).toMatchObject({ missingKeys: [], awaitingKeys: false })

    // Removing Carol starts epoch 2, sealed to Bob; its lockbox has not reached him yet
    withhold = true
    await a.removeMember(carol.publicKeyHex)
    await b.sync()
    expect(b.session.authority!.latest().registers.groups.get(group)!.currentEpoch).toBe(2)
    expect(b.session.getGroupKey(group, 2)).toBeNull()
    // No fact stopped his reading (nothing is written under epoch 2), yet he is entitled to it and lacks it
    expect(b.session.awaitingKeys.size).toBe(0)
    expect(b.status.missingKeys).toEqual([{ group, epoch: 2 }])
    expect(b.status.awaitingKeys).toBe(true)
    // His write is queued until he holds that key: the service wants epoch 2, named once
    await b.write('notes', 'add', { text: 'from bob' })
    await b.sync()
    expect(b.status.syncError ?? '').toMatch(/AWAITING_GROUP_KEY/)
    expect(b.status.pendingOperations).toBe(1)
    expect(b.session.writesAwaitingKeys).toEqual([{ group, epoch: 2 }])
    expect(b.status.missingKeys).toEqual([{ group, epoch: 2 }])

    // The lockbox reaches him: nothing is missing and the write goes out
    withhold = false
    await expect.poll(async () => { await b.sync(); return b.status.pendingOperations }, { timeout: 10_000 }).toBe(0)
    expect(b.session.writesAwaitingKeys).toEqual([])
    expect(b.status).toMatchObject({ missingKeys: [], awaitingKeys: false, syncError: null })
    await expect.poll(async () => { await a.sync(); return a.topic('notes') }, { timeout: 10_000 }).toEqual([{ text: 'from bob' }])
    for (const s of [a, b]) await s.close()
  }, 60_000)
})

describe('keyrings', () => {
  it('a keyring enrolled by an admin opens every epoch for a later device with no member online', async () => {
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { utf8 } = await import('@chronolog/canonical')
    const { generateEpochKey, groupEpoch } = await import('./log-session.js')
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity(), carol = createLogIdentity(), dave = createLogIdentity()
    const keyringSeeds = { signingSeed: new Uint8Array(32).fill(7), wrapSeed: new Uint8Array(64).fill(9) }
    const group = 'd'.repeat(64)
    const key = generateEpochKey()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, domains: [{ domain: 'notes', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }], initialGroups: [groupEpoch(group, key)] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const open = (identity: typeof owner) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const a = await open(owner)
    a.session.setGroupKey(group, 1, key)
    await a.sync()
    await (await a.write('notes', 'add', { text: 'epoch one' })).finalized()
    const enrolled = createLogIdentity(keyringSeeds)
    await a.enrollKeyring(enrolled, { scope: 'recovery' })
    // A keyring is its own key under its scope, signed in as no account: it holds only its role
    // (reader), never what the page gives `@signed-in`
    expect(a.members().find(m => m.principalHex === enrolled.publicKeyHex)).toMatchObject({ role: 'reader', keyringScope: 'recovery', wrapKey: true })
    expect(a.members().find(m => m.principalHex === enrolled.publicKeyHex)?.accountId).toBeUndefined()
    expect(a.keyrings({ scope: 'recovery' }).map(m => m.principalHex)).toEqual([enrolled.publicKeyHex])
    expect(a.keyrings({ scope: 'account' })).toEqual([])
    // A rotation seals the next epoch to the keyring like to any member
    await a.admitMember({ principalHex: carol.publicKeyHex, role: 'reader' })
    await a.removeMember(carol.publicKeyHex)
    await (await a.write('notes', 'add', { text: 'epoch two' })).finalized()
    await a.admitMember({ principalHex: dave.publicKeyHex, role: 'reader' })
    await a.close() // nobody online who holds a key
    const d = await open(dave)
    await d.sync()
    expect(d.status.awaitingKeys).toBe(true)
    // The same secret derives the same keyring on Dave's device
    expect(await d.unlockWith(createLogIdentity(keyringSeeds))).toBe(2)
    expect(d.topic('notes')).toEqual([{ text: 'epoch one' }, { text: 'epoch two' }])
    expect(d.status.awaitingKeys).toBe(false)
    // A wrong secret opens nothing
    expect(await d.unlockWith(createLogIdentity())).toBe(0)
    await d.close()
  }, 60_000)
  // Home recovery as Tendriller runs it (session/log-home.mjs): on an open Home the owner's new device
  // joins on its sign-in and takes the keys sealed to the code's keyring; on an approval-required Home
  // (every device waits, the owner's too) the keyring, an owner there, approves the device first. The
  // keyring signs nothing but that approval, through its own owner grant (a keyring holds nothing
  // through an account or @signed-in).
  for (const mode of ['open', 'approval'] as const) {
    it(`brings a new device of the owner into a Home ${mode === 'open' ? 'open to its account' : 'requiring approval'} with a recovery code, and the device writes`, async () => {
      const { QuickJsSandbox } = await import('@chronolog/materializer')
      const { utf8, hexToBytes } = await import('@chronolog/canonical')
      const { generateEpochKey, groupEpoch, deriveLogPrincipal } = await import('./log-session.js')
      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      const owner = createLogIdentity()
      const group = 'f'.repeat(64)
      const key = generateEpochKey()
      const genesis = await createLog(host, {
        finality: quickFinality(host), creator: owner, creatorAccountId: 'acct:owner', trustedIssuers: [host.identity.publicKeyHex],
        domains: [{ domain: 'notes', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }], initialGroups: [groupEpoch(group, key)],
      })
      const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
      const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
      await setup.bootFromHost()
      const module = `cas:sha256-${await cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
      expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
      const recovery = () => deriveLogPrincipal(new Uint8Array(32).fill(mode === 'open' ? 4 : 5), 'tendriller/keyring/v1', { salt: hexToBytes(genesis.logId) })
      const k = recovery()
      const open = (identity: ReturnType<typeof createLogIdentity>) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      const a = await open(owner)
      a.session.setGroupKey(group, 1, key)
      await a.sync()
      // As session/log-home.mjs enrolls it: an owner on an approval-required Home
      await a.enrollKeyring(k, { scope: 'recovery', ...(mode === 'approval' ? { role: 'owner' } : {}) })
      expect(a.keyrings({ scope: 'recovery' })).toMatchObject([{ principalHex: k.publicKeyHex, role: mode === 'approval' ? 'owner' : 'reader' }])
      if (mode === 'approval') {
        await a.setAdmissionMode('approval')
        await a.setApprovalScope('every')
      }
      await (await a.write('notes', 'add', { text: 'before' })).finalized()
      await a.close() // the owner lost every device

      const laptop = createLogIdentity()
      const n = await open(laptop)
      await n.join({ accountId: 'acct:owner', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: laptop.publicKeyHex, accountId: 'acct:owner', issuedAtMs: Date.now() }) })
      if (mode === 'approval') {
        // It waits; the code's keyring approves it, signing as itself
        expect(n.isMember()).toBe(false)
        const res = await n.session.submitAuthorityAs(recovery(), [{ relation: 'approve_join', principalHex: laptop.publicKeyHex }])
        expect(res.ok).toBe(true)
        await n.sync()
      }
      expect(n.isMember()).toBe(true)
      expect(n.isWriter()).toBe(true)
      expect(await n.unlockWith(recovery())).toBeGreaterThanOrEqual(1)
      expect(n.topic('notes')).toEqual([{ text: 'before' }])
      await (await n.write('notes', 'add', { text: 'from the new laptop' })).finalized()
      expect(n.topic('notes')).toEqual([{ text: 'before' }, { text: 'from the new laptop' }])
      await n.close()
    }, 60_000)
  }

})

describe('enrolling a keyring again', () => {
  /** A private log with one epoch, an owner device, and a host whose lockbox uploads can fail. */
  async function keyringLog() {
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { utf8 } = await import('@chronolog/canonical')
    const { generateEpochKey, groupEpoch } = await import('./log-session.js')
    const hostStore = new MemoryBytesStore()
    const host = new LogService({ identity: createLogIdentity(), store: hostStore })
    const owner = createLogIdentity()
    const group = 'c'.repeat(64)
    const key = generateEpochKey()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, domains: [{ domain: 'notes', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }], initialGroups: [groupEpoch(group, key)] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const faults = { failLockboxes: false, lockboxUploads: 0, authorityFacts: 0 }
    const wrapped = new Proxy(host, {
      get(target, prop, receiver) {
        const value = Reflect.get(target, prop, receiver)
        if (prop === 'storeLockboxes') {
          return async (...args: Parameters<LogService['storeLockboxes']>) => {
            faults.lockboxUploads += 1
            if (faults.failLockboxes) throw new Error('NETWORK_DOWN')
            return target.storeLockboxes(...args)
          }
        }
        if (prop === 'submitAuthorityFact') {
          return async (...args: Parameters<LogService['submitAuthorityFact']>) => { faults.authorityFacts += 1; return target.submitAuthorityFact(...args) }
        }
        return typeof value === 'function' ? value.bind(target) : value
      },
    }) as LogServiceApi
    const a = await LogApplicationSession.open({ genesis, identity: owner, host: wrapped, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    a.session.setGroupKey(group, 1, key)
    await a.sync()
    /** The keyring's lockbox of epoch 1, as the host keeps it. */
    const lockboxOf = (principalHex: string) => host.fetchLockbox(genesis.logId, group, 1, principalHex)
    /** The host loses every lockbox it holds for `principalHex`. */
    const loseLockboxes = async (principalHex: string) => {
      for (const { key: k } of await hostStore.entries()) if (/\/lbr?\//u.test(k) && k.includes(principalHex)) await hostStore.delete(k)
    }
    return { a, host, genesis, group, key, faults, lockboxOf, loseLockboxes }
  }
  const seeds = (n: number) => ({ signingSeed: new Uint8Array(32).fill(n), wrapSeed: new Uint8Array(64).fill(n + 1) })

  it('repairs an enrollment interrupted before its lockboxes were stored', async () => {
    const { a, faults, lockboxOf, key } = await keyringLog()
    const keyring = createLogIdentity(seeds(3))
    faults.failLockboxes = true
    await expect(a.enrollKeyring(keyring, { scope: 'recovery' })).rejects.toMatchObject({ code: 'MEMBER_KEYS_NOT_STORED', message: expect.stringMatching(/NETWORK_DOWN/u) })
    // The log names the keyring, with its wrap key; the host holds no lockbox for it
    expect(a.members().find(m => m.principalHex === keyring.publicKeyHex)).toMatchObject({ role: 'reader', wrapKey: true })
    expect(await lockboxOf(keyring.publicKeyHex)).toBeNull()
    faults.failLockboxes = false
    expect(await a.enrollKeyring(createLogIdentity(seeds(3)), { scope: 'recovery' })).toEqual({ created: false, repaired: true, accountId: null })
    const { openGroupLockbox } = await import('./log-session.js')
    const lb = await lockboxOf(keyring.publicKeyHex)
    expect(lb).not.toBeNull()
    expect((await openGroupLockbox({ logId: a.logId, lockbox: lb!, identity: keyring })).epochKey).toEqual(key)
    await a.close()
  }, 60_000)

  it('repairs a keyring whose wrap key never reached the log', async () => {
    const { a, lockboxOf } = await keyringLog()
    const keyring = createLogIdentity(seeds(5))
    // Admitted, then the tab closed before the wrap key was published
    await a.admitMember({ principalHex: keyring.publicKeyHex, role: 'reader', keyringScope: 'recovery' })
    expect(a.members().find(m => m.principalHex === keyring.publicKeyHex)?.wrapKey).toBe(false)
    expect(await a.enrollKeyring(keyring, { scope: 'recovery' })).toEqual({ created: false, repaired: true, accountId: null })
    expect(a.session.authority!.latest().registers.wrapKeys.get(keyring.publicKeyHex)).toBe(bytesToHex(keyring.wrapPublicKey))
    expect(await lockboxOf(keyring.publicKeyHex)).not.toBeNull()
    await a.close()
  }, 60_000)

  it('stores again a lockbox the host lost after this device delivered it', async () => {
    const { a, lockboxOf, loseLockboxes } = await keyringLog()
    const keyring = createLogIdentity(seeds(7))
    expect(await a.enrollKeyring(keyring, { scope: 'recovery' })).toEqual({ created: true, repaired: false, accountId: null })
    await loseLockboxes(keyring.publicKeyHex)
    expect(await lockboxOf(keyring.publicKeyHex)).toBeNull()
    // This device delivered it before, in this session: it asks the host again rather than trusting that
    expect(await a.enrollKeyring(keyring, { scope: 'recovery' })).toEqual({ created: false, repaired: true, accountId: null })
    expect(await lockboxOf(keyring.publicKeyHex)).not.toBeNull()
    await a.close()
  }, 60_000)

  it('changes nothing when the enrollment is complete', async () => {
    const { a, faults, lockboxOf } = await keyringLog()
    const keyring = createLogIdentity(seeds(9))
    expect(await a.enrollKeyring(keyring, { scope: 'recovery' })).toEqual({ created: true, repaired: false, accountId: null })
    const box = await lockboxOf(keyring.publicKeyHex)
    const before = { ...faults }
    expect(await a.enrollKeyring(keyring, { scope: 'recovery' })).toEqual({ created: false, repaired: false, accountId: null })
    expect(faults).toEqual(before) // no fact, no upload
    expect(await lockboxOf(keyring.publicKeyHex)).toEqual(box)
    await a.close()
  }, 60_000)

  it('refuses, and keeps, a slot holding something else', async () => {
    const { a, lockboxOf, group, key } = await keyringLog()
    const { sealGroupLockbox } = await import('./log-session.js')
    const other = createLogIdentity()

    // A wrap key the log holds for the keyring that is not the keyring's
    const k1 = createLogIdentity(seeds(11))
    await a.admitMember({ principalHex: k1.publicKeyHex, role: 'reader', keyringScope: 'recovery', wrapKeyHex: bytesToHex(other.wrapPublicKey) })
    await expect(a.enrollKeyring(k1, { scope: 'recovery' })).rejects.toMatchObject({ code: 'KEYRING_WRAP_KEY_CONFLICT' })
    expect(a.session.authority!.latest().registers.wrapKeys.get(k1.publicKeyHex)).toBe(bytesToHex(other.wrapPublicKey))

    // A lockbox the host holds for the keyring that the keyring cannot open
    const k2 = createLogIdentity(seeds(13))
    await a.admitMember({ principalHex: k2.publicKeyHex, role: 'reader', keyringScope: 'recovery' })
    const foreign = await sealGroupLockbox({ logId: a.logId, group, epoch: 1, epochKey: key, recipientPublicKeyHex: k2.publicKeyHex, recipientWrapPublicKey: other.wrapPublicKey })
    await a.session.storeLockboxes([foreign])
    await expect(a.enrollKeyring(k2, { scope: 'recovery' })).rejects.toMatchObject({ code: 'KEYRING_LOCKBOX_CONFLICT' })
    expect(await lockboxOf(k2.publicKeyHex)).toEqual(foreign)

    // A keyring may be enrolled with another role, an owner's included (the owner enrolls it)
    const k4 = createLogIdentity(seeds(16))
    expect((await a.enrollKeyring(k4, { scope: 'recovery', role: 'owner' })).created).toBe(true)
    expect(a.members().find(m => m.principalHex === k4.publicKeyHex)).toMatchObject({ role: 'owner', keyringScope: 'recovery' })
    // Its scope is write-once: enrolling it for another is refused, and so is a plain member's key
    await expect(a.enrollKeyring(k4, { scope: 'account' })).rejects.toMatchObject({ code: 'KEYRING_SCOPE_CONFLICT' })
    const k5 = createLogIdentity(seeds(17))
    await a.admitMember({ principalHex: k5.publicKeyHex, role: 'reader' })
    await expect(a.enrollKeyring(k5, { scope: 'recovery' })).rejects.toMatchObject({ code: 'KEYRING_SCOPE_CONFLICT' })
    await expect(a.enrollKeyring(k5, { scope: 'Not A Scope' })).rejects.toMatchObject({ code: 'KEYRING_SCOPE_INVALID' })
    // The account form keyrings once had is refused, by the call and by the log
    const k6 = createLogIdentity(seeds(19))
    await expect(a.enrollKeyring(k6, 'keyring:recovery' as never)).rejects.toMatchObject({ code: 'KEYRING_SCOPE_REQUIRED' })
    await expect(a.admitMember({ principalHex: k6.publicKeyHex, role: 'reader', accountId: 'keyring:recovery' })).rejects.toMatchObject({ code: 'AUTHORITY_KEYRING_ACCOUNT' })
    expect(a.members().some(m => m.principalHex === k6.publicKeyHex)).toBe(false)
    // A key that is a member signed in as an account is a device of that account, not a keyring
    const k3 = createLogIdentity(seeds(15))
    await a.admitMember({ principalHex: k3.publicKeyHex, role: 'reader', accountId: 'acct:someone' })
    await expect(a.enrollKeyring(k3, { scope: 'recovery' })).rejects.toMatchObject({ code: 'KEYRING_ACCOUNT_CONFLICT' })
    // Removing a keyring takes it off the list
    const before = a.keyrings({ scope: 'recovery' }).length
    await a.removeMember(k4.publicKeyHex)
    expect(a.keyrings({ scope: 'recovery' }).length).toBe(before - 1)
    expect(a.keyrings().some(m => m.principalHex === k4.publicKeyHex)).toBe(false)
    await a.close()
  }, 60_000)
})

describe('guardian recovery', () => {
  it('recovers the account\'s grants and every key onto a fresh device from threshold guardians, with no member online', async () => {
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { utf8 } = await import('@chronolog/canonical')
    const { generateEpochKey, groupEpoch } = await import('./log-session.js')
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity(), carol = createLogIdentity(), stranger = createLogIdentity()
    const guardians = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const group = 'e'.repeat(64)
    const key = generateEpochKey()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, creatorAccountId: 'acct:owner', domains: [{ domain: 'notes', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }], initialGroups: [groupEpoch(group, key)] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const open = (identity: typeof owner) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const specs = guardians.map((g, i) => ({ publicKeyHex: g.publicKeyHex, wrapPublicKey: g.wrapPublicKey, label: `guardian ${i}` }))
    const a = await open(owner)
    a.session.setGroupKey(group, 1, key)
    await a.sync()
    await (await a.write('notes', 'add', { text: 'epoch one' })).finalized()

    // Guardians with a day's delay: a request is refused an answer until it passes
    expect(await a.setGuardians({ guardians: specs, threshold: 2 })).toBe(null)
    const first = a.guardians!
    expect(first).toMatchObject({ threshold: 2, delayMs: 24 * 60 * 60 * 1000, accountId: 'acct:owner' })
    expect(a.members().find(m => m.principalHex === first.keyringHex)).toMatchObject({ role: 'reader', wrapKey: true })
    const device = createLogIdentity()
    const d = await open(device)
    // The guardians recover the owner's account: only a device signed in as it asks
    const signIn = (who: typeof owner, accountId: string) => host.issueJoinAttestation(genesis.logId, { deviceHex: who.publicKeyHex, accountId, issuedAtMs: Date.now() })
    await expect(d.requestRecovery()).rejects.toThrow('AUTHORITY_RECOVERY_ACCOUNT')
    await expect(d.requestRecovery({ attestation: signIn(device, 'acct:eve') })).rejects.toThrow('AUTHORITY_RECOVERY_ACCOUNT')
    const { matchCode } = await d.requestRecovery({ label: 'new laptop', attestation: signIn(device, 'acct:owner') })
    const g0 = await open(guardians[0]!)
    expect(g0.recoveryMatchCode(device.publicKeyHex)).toBe(matchCode)
    await expect(g0.approveRecovery(device.publicKeyHex, guardians[0]!)).rejects.toThrow('AUTHORITY_RECOVERY_DELAY')
    // A live device of the account sees the request and cancels it
    await a.sync()
    expect(a.recoveryRequests()).toMatchObject([{ principalHex: device.publicKeyHex, label: 'new laptop', shares: 0, threshold: 2, matchCode }])
    await a.cancelRecovery(device.publicKeyHex)
    expect(a.recoveryRequests()).toEqual([])

    // Replacing the guardians retires the old keyring (its key group rotates) and keeps the new one current
    expect(await a.setGuardians({ guardians: specs, threshold: 2, delayMs: 0 })).toBe(null)
    expect(a.guardians!.keyringHex).not.toBe(first.keyringHex)
    expect(a.members().some(m => m.principalHex === first.keyringHex)).toBe(false)
    await (await a.write('notes', 'add', { text: 'epoch two' })).finalized()
    await a.admitMember({ principalHex: carol.publicKeyHex, role: 'reader' })
    await a.removeMember(carol.publicKeyHex)
    await (await a.write('notes', 'add', { text: 'epoch three' })).finalized()
    await a.close() // nobody online who holds a key

    await d.requestRecovery({ attestation: signIn(device, 'acct:owner') })
    await g0.approveRecovery(device.publicKeyHex, guardians[0]!)
    await expect(g0.approveRecovery(device.publicKeyHex, stranger)).rejects.toThrow('AUTHORITY_RECOVERY_NOT_GUARDIAN')
    // One share is below the threshold
    await expect(d.completeRecovery()).rejects.toThrow('RECOVERY_SHARES_BELOW_THRESHOLD')
    const g2 = await open(guardians[2]!)
    await g2.approveRecovery(device.publicKeyHex, guardians[2]!)
    // It joins the account, so it holds the account's grants: the owner's
    expect(await d.completeRecovery()).toEqual({ role: 'owner', keys: 3 })
    expect(d.topic('notes')).toEqual([{ text: 'epoch one' }, { text: 'epoch two' }, { text: 'epoch three' }])
    expect(d.can('admit')).toBe(true)
    expect(d.recoveryRequests()).toEqual([])
    expect(d.status.awaitingKeys).toBe(false)
    // Guardians never became members, and the recovered device writes
    expect(g2.isMember(guardians[2]!.publicKeyHex)).toBe(false)
    expect((await (await d.write('notes', 'add', { text: 'recovered' })).finalized()).outcome).toBe('accepted')
    for (const s of [d, g0, g2]) await s.close()
  }, 120_000)
})

describe('members and keys over a log service', () => {
  it('seals keys to a member as soon as its admission is seen, and rotates the group when the log refuses the admission as late', async () => {
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { utf8 } = await import('@chronolog/canonical')
    const { generateEpochKey, groupEpoch } = await import('./log-session.js')
    const clock = { t: 1_000_000 }
    const now = () => clock.t
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoAnchor: false })
    // The owner's link can hide statements for a while (they reach it later): it sees an
    // admission before the signer's verdict on it
    let hideStatements = false
    const link: Record<string, unknown> = {}
    for (const method of LOG_SERVICE_METHODS) {
      const fn = (service as unknown as Record<string, (...args: unknown[]) => unknown>)[method]
      if (typeof fn !== 'function') continue
      link[method] = async (...args: unknown[]) => {
        const answer = await fn.apply(service, args) as Record<string, unknown>
        if (!hideStatements) return answer
        const after = (args[3] as { anchorsAfter?: string } | undefined)?.anchorsAfter ?? ''
        if (method === 'pullAfter') return { ...answer, anchors: [], nextAnchors: after }
        if (method === 'submitAuthorityFact' && answer.authorityPage) {
          const cursor = (args[2] as { catchUp?: { anchors: string } } | undefined)?.catchUp?.anchors ?? ''
          return { ...answer, authorityPage: { ...answer.authorityPage, anchors: [], nextAnchors: cursor } }
        }
        if (method === 'anchorsAfter') return { anchors: [], next: args[2], more: false }
        return answer
      }
    }
    const host = link as unknown as LogServiceApi
    const owner = createLogIdentity()
    const bob = createLogIdentity()
    const carol = createLogIdentity()
    const group = 'a'.repeat(64)
    const key = generateEpochKey()
    const genesis = await createLog(service, { finality: notaryPolicy(service.info().anchorKeyHex, { slackMs: 1_000, intervalMs: 0 }),
      creator: owner,
      domains: [{ domain: 'notes', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(group, key)],
    })
    const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, now, domains: genesis.domains, modules: { cas: setupCas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const source = `export default { reduce(state, tx) { return { ok: true, state: [...(Array.isArray(state) ? state : []), tx.payload] }; } };`
    const module = `cas:sha256-${await setupCas.put(utf8(source), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const open = (identity: typeof owner) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), now, syncIntervalMs: 0 })
    const a = await open(owner)
    a.session.setGroupKey(group, 1, key)
    await a.sync()
    const lockboxes = async (epoch: number) => {
      const held = await a.session.lockboxPresence([bob, carol].map(m => ({ group, epoch, recipientHex: m.publicKeyHex })))
      return [bob, carol].filter(m => held.has(`${group}@${epoch}:${m.publicKeyHex}`)).map(m => m === bob ? 'bob' : 'carol')
    }

    // Bob is admitted and keyed at once: nothing is final yet, and nobody waits for it
    clock.t += 10
    await a.admitMember({ principalHex: bob.publicKeyHex, role: 'writer', wrapKeyHex: bytesToHex(bob.wrapPublicKey) })
    expect(a.session.finality(AUTHORITY_DOMAIN).finalThroughMs ?? 0).toBeLessThan(clock.t - 10)
    expect(await lockboxes(1)).toEqual(['bob'])
    const b = await open(bob)
    await b.sync()
    expect(b.holdsGroup(group)).toBe(true)

    // The signer closes a window (a statement past it) before Carol's admission, authored inside
    // that window, reaches it: it never lists the admission, which every replica refuses as late
    clock.t += 10
    const windowAt = clock.t
    await service.anchor(genesis.logId)
    clock.t += 1_500
    await service.anchor(genesis.logId)
    hideStatements = true
    expect((await a.session.submitAuthority([
      ...admitAs(carol.publicKeyHex, 'reader'),
      { relation: 'member_wrap_key', principalHex: carol.publicKeyHex, wrapKeyHex: bytesToHex(carol.wrapPublicKey) },
    ], { authorTimeMs: windowAt + 1 })).ok).toBe(true)
    await a.sync()
    // Seen and valid here: Carol is keyed straight away
    expect(a.members().some(m => m.principalHex === carol.publicKeyHex)).toBe(true)
    expect(await lockboxes(1)).toEqual(['bob', 'carol'])

    // The verdict arrives: the owner's device rotates the group past the epoch Carol holds
    hideStatements = false
    await a.sync()
    expect(a.members().some(m => m.principalHex === carol.publicKeyHex)).toBe(false)
    expect(a.session.authority!.latest().registers.groups.get(group)!.currentEpoch).toBe(2)
    expect(await lockboxes(2)).toEqual(['bob'])
    // Once is enough: the next pass rotates nothing more
    await a.sync()
    expect(a.session.authority!.latest().registers.groups.get(group)!.currentEpoch).toBe(2)
    await b.close()
    await a.close()
  }, 60_000)

  it('admits, delivers keys to new members, and locks a removed member out of later writes', async () => {
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { utf8 } = await import('@chronolog/canonical')
    const { generateEpochKey, groupEpoch } = await import('./log-session.js')
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const bob = createLogIdentity()
    const carol = createLogIdentity()
    const group = 'a'.repeat(64)
    const key = generateEpochKey()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'notes', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(group, key)],
    })
    const setupStore = new MemoryBytesStore()
    const setupCas = new ContentAddressedStore({ store: setupStore })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas: setupCas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const source = `export default { reduce(state, tx) { return { ok: true, state: [...(Array.isArray(state) ? state : []), tx.payload] }; } };`
    const module = `cas:sha256-${await setupCas.put(utf8(source), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)

    const open = (identity: typeof owner) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const a = await open(owner)
    a.session.setGroupKey(group, 1, key)
    await a.sync()
    await a.admitMember({ principalHex: bob.publicKeyHex, role: 'writer' })
    await a.admitMember({ principalHex: carol.publicKeyHex, role: 'reader' })
    const b = await open(bob)
    const c = await open(carol)
    await b.sync() // publishes Bob's wrap key
    await c.sync()
    await keysOut(a) // seals the group key to both once their admissions and wrap keys are final
    await b.sync()
    await c.sync()
    expect(a.members().map(m => m.principalHex).sort()).toEqual([owner.publicKeyHex, bob.publicKeyHex, carol.publicKeyHex].sort())

    // Content: a private blob from Bob (sealed under the group key) and a public one from the owner
    const secret = new TextEncoder().encode('for members only')
    const privateRef = await b.content.put(secret)
    expect(b.content.unpublished).toBe(0)
    const publicRef = await a.content.put(new TextEncoder().encode('for everyone'), { visibility: 'public' })
    expect(await a.content.get(privateRef)).toEqual(secret)
    expect(new TextDecoder().decode((await c.content.get(publicRef))!)).toBe('for everyone')

    await (await b.write('notes', 'add', { text: 'from bob' })).finalized()
    await a.sync()
    await c.sync()
    expect(a.topic('notes')).toEqual([{ text: 'from bob' }])
    expect(c.topic('notes')).toEqual([{ text: 'from bob' }])

    // Carol leaves: a new epoch for Bob and the owner only
    await a.removeMember(carol.publicKeyHex)
    await b.sync()
    expect((await (await b.write('notes', 'add', { text: 'after carol' })).finalized()).outcome).toBe('accepted')
    await a.sync()
    await c.sync()
    expect(a.topic('notes')).toEqual([{ text: 'from bob' }, { text: 'after carol' }])
    expect(c.topic('notes')).toEqual([{ text: 'from bob' }])
    expect(c.isMember()).toBe(false)
    for (const s of [a, b, c]) await s.close()
  }, 120_000)
})

describe('joining a log', () => {
  it('admits with an invitation bound to an account only the device signed in as that account', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
      trustedIssuers: [host.identity.publicKeyHex],
      // Signed-in accounts read; an invitation gives more
      grants: [{ subject: SIGNED_IN, role: 'reader', target: 'page' }],
    })
    const open = (identity: ReturnType<typeof createLogIdentity>) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const attested = (id: ReturnType<typeof createLogIdentity>, accountId: string) =>
      ({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: id.publicKeyHex, accountId, issuedAtMs: Date.now() }) })
    const a = await open(owner)
    await a.sync()
    const invite = await a.createInvite({ role: 'writer', maxUses: 3, accountId: 'mail:ada@example.org' })
    // The log names no account: only its digest
    expect(JSON.stringify(a.invites())).not.toContain('ada@example.org')
    const [stranger, other, ada] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    // A forwarded link alone, or signed in as someone else, is no use
    await expect((await open(stranger)).join({ inviteToken: invite.token })).rejects.toThrow('AUTHORITY_INVITE_ACCOUNT')
    await expect((await open(other)).join({ inviteToken: invite.token, ...attested(other, 'mail:eve@example.org') })).rejects.toThrow('AUTHORITY_INVITE_ACCOUNT')
    // The invited account gets the invite's role, not the log's default
    const b = await open(ada)
    await b.join({ inviteToken: invite.token, ...attested(ada, 'mail:ada@example.org') })
    expect(b.isWriter()).toBe(true)
    await a.sync()
    expect(a.invites()).toMatchObject([{ inviteId: invite.inviteId, uses: 1 }])
    expect(a.members().find(m => m.principalHex === ada.publicKeyHex)).toMatchObject({ accountId: 'mail:ada@example.org', role: 'writer' })
    for (const s of [a, b]) await s.close()
  }, 120_000)

  it('keeps an invitation as a join request while the log requires approval: a forwarded link lets no one in unseen', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
      trustedIssuers: [host.identity.publicKeyHex],
    })
    const open = (identity: ReturnType<typeof createLogIdentity>) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const a = await open(owner)
    await a.sync()
    await a.setAdmissionMode('approval')
    const invite = await a.createInvite({ role: 'reader', maxUses: 2 })
    const [x, y] = [createLogIdentity(), createLogIdentity()]
    const bx = await open(x)
    await bx.join({ inviteToken: invite.token })
    expect(bx.isReader()).toBe(false)
    await a.sync()
    // The inviter sees who holds its invite, with the invite's role, and lets them in
    expect(a.joinRequests()).toMatchObject([{ principalHex: x.publicKeyHex, inviteId: invite.inviteId, role: 'reader' }])
    await a.approveJoin(x.publicKeyHex)
    await bx.sync()
    expect(bx.isReader()).toBe(true)
    expect(bx.isWriter()).toBe(false)
    // Asking again spends nothing; once approval is off, a waiting holder's retry lets it in
    const by = await open(y)
    await by.join({ inviteToken: invite.token })
    await by.join({ inviteToken: invite.token })
    await a.setAdmissionMode('attested')
    await by.join({ inviteToken: invite.token })
    expect(by.isReader()).toBe(true)
    await a.sync()
    expect(a.invites()).toMatchObject([{ inviteId: invite.inviteId, uses: 2 }])
    for (const s of [a, bx, by]) await s.close()
  }, 120_000)

  it('joins with an invitation (uses, expiry, withdrawal) and with the host sign-in attestation', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
      trustedIssuers: [host.identity.publicKeyHex],
    })
    const open = (identity: ReturnType<typeof createLogIdentity>) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const a = await open(owner)
    await a.sync()
    const invite = await a.createInvite({ role: 'reader', maxUses: 1 })
    expect(a.invites()).toMatchObject([{ inviteId: invite.inviteId, role: 'reader', uses: 0, maxUses: 1 }])

    const [x, y, z] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const bx = await open(x)
    await bx.join({ inviteToken: invite.token })
    expect(bx.isReader()).toBe(true)
    expect(bx.isWriter()).toBe(false)
    // Joining again with it (a retry whose first answer was lost) is fine, and spends nothing
    await bx.join({ inviteToken: invite.token })
    await a.sync()
    expect(a.invites()).toMatchObject([{ inviteId: invite.inviteId, uses: 1 }])
    // Its one use is spent
    const by = await open(y)
    await expect(by.join({ inviteToken: invite.token })).rejects.toThrow('AUTHORITY_INVITE_EXHAUSTED')
    // A withdrawn invite admits nobody
    const second = await a.createInvite({ role: 'writer', maxUses: 5 })
    await a.revokeInvite(second.inviteId)
    await expect(by.join({ inviteToken: second.token })).rejects.toThrow('AUTHORITY_INVITE_INVALID')
    // A forged token (another key) is no invite
    await expect(by.join({ inviteToken: 'ab'.repeat(32) })).rejects.toThrow('AUTHORITY_INVITE_INVALID')
    // An expired one is refused at the authority clock
    const old = await a.createInvite({ role: 'writer', expiresAtMs: Date.now() - 1 })
    await expect(by.join({ inviteToken: old.token })).rejects.toThrow('AUTHORITY_INVITE_EXPIRED')

    // The host's sign-in attestation admits with what the page grants signed-in accounts (writer)
    const bz = await open(z)
    await bz.join({ accountId: 'acct:z', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: z.publicKeyHex, accountId: 'acct:z', issuedAtMs: Date.now() }) })
    expect(bz.isWriter()).toBe(true)
    await a.sync()
    expect(a.members().find(m => m.principalHex === z.publicKeyHex)).toMatchObject({ accountId: 'acct:z', role: 'writer' })
    for (const s of [a, bx, by, bz]) await s.close()
  }, 120_000)
})

describe('approval mode and the owner account', () => {
  it('binds a device to an account that carries grants only as verified, or by the owner', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner, creatorAccountId: 'acct:owner',
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
      trustedIssuers: [host.identity.publicKeyHex],
    })
    const open = (identity: ReturnType<typeof createLogIdentity>) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const a = await open(owner)
    await a.sync()
    const admin = createLogIdentity()
    await a.admitMember({ principalHex: admin.publicKeyHex, role: 'admin' })
    const b = await open(admin)
    await b.sync()
    expect(b.can('admit')).toBe(true)
    // An admin may not make a device of its own the owner's (owner groups and grants follow the account)
    const sock = createLogIdentity()
    await expect(b.admitMember({ principalHex: sock.publicKeyHex, role: 'writer', accountId: 'acct:owner' })).rejects.toThrow('AUTHORITY_UNAUTHORIZED')
    // A fresh account (an invite keyring's) carries nothing: any admitter binds it
    await b.admitMember({ principalHex: sock.publicKeyHex, role: 'reader', accountId: 'invite-keyring:x' })
    // The owner may bind what it likes
    const laptop = createLogIdentity()
    await a.sync()
    await a.admitMember({ principalHex: laptop.publicKeyHex, role: 'writer', accountId: 'acct:owner' })
    for (const s of [a, b]) await s.close()
  }, 120_000)

  it('turns signed-in devices into requests an admitter approves or declines, and lowers the owner account devices grant', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner, creatorAccountId: 'acct:owner',
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
      trustedIssuers: [host.identity.publicKeyHex],
    })
    const open = (identity: ReturnType<typeof createLogIdentity>) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const attested = (id: ReturnType<typeof createLogIdentity>, accountId: string) =>
      ({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: id.publicKeyHex, accountId, issuedAtMs: Date.now() }) })
    const a = await open(owner)
    await a.sync()
    expect(a.admissionMode).toBe('attested')
    await a.setAdmissionMode('approval')
    expect(a.admissionMode).toBe('approval')

    // A signed-in guest is not admitted; it waits as a request
    const [g, h, phone] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const bg = await open(g)
    await bg.join(attested(g, 'acct:guest'))
    expect(bg.isMember()).toBe(false)
    const bh = await open(h)
    await bh.join(attested(h, 'acct:other'))
    await a.sync()
    // No role of their own to grant: approved, they hold what their account and the page give signed-in accounts
    expect(a.joinRequests().map(r => [r.principalHex, r.accountId, r.role])).toEqual([[g.publicKeyHex, 'acct:guest', null], [h.publicKeyHex, 'acct:other', null]])
    await a.approveJoin(g.publicKeyHex)
    await a.declineJoin(h.publicKeyHex)
    expect(a.joinRequests()).toEqual([])
    await bg.sync()
    expect(bg.isWriter()).toBe(true)
    expect(a.members().find(m => m.principalHex === g.publicKeyHex)).toMatchObject({ accountId: 'acct:guest', role: 'writer' })
    await bh.sync()
    expect(bh.isMember()).toBe(false)

    // An account the log names joins on its attestation alone: an owner who lost every device
    // signs in on a new one and is back, with no admitter left to approve it
    const laptop = createLogIdentity()
    const bl = await open(laptop)
    await bl.join(attested(laptop, 'acct:owner'))
    expect(bl.isAdministrator()).toBe(true)
    await a.sync()
    expect(a.joinRequests()).toEqual([])
    await bl.close()

    // A log whose admission trusts no host holds every account back: the owner's new device waits
    // too, and only a person's device widens the scope again
    expect(a.approvalScope).toBe('unnamed')
    await a.setApprovalScope('every')
    const tablet = createLogIdentity()
    const bt = await open(tablet)
    await bt.join(attested(tablet, 'acct:owner'))
    expect(bt.isMember()).toBe(false)
    await a.sync()
    expect(a.joinRequests().map(r => r.principalHex)).toEqual([tablet.publicKeyHex])
    await a.approveJoin(tablet.publicKeyHex)
    await bt.sync()
    expect(bt.isMember()).toBe(true)
    await a.setApprovalScope('unnamed')
    expect(a.approvalScope).toBe('unnamed')
    await bt.close()

    // Approval off: signed-in devices join on their attestation again, holding what their account
    // holds. The creator lowers its account to writer, keeping owner on this device's own key first
    // (the page stays governed)
    await a.setAdmissionMode('attested')
    await a.grant({ subject: owner.publicKeyHex, role: 'owner' })
    await a.grant({ subject: 'acct:acct:owner', role: 'writer' })
    await a.revokeGrant({ subject: 'acct:acct:owner', role: 'owner' })
    const bp = await open(phone)
    await bp.join(attested(phone, 'acct:owner'))
    expect(bp.isWriter()).toBe(true)
    expect(bp.isAdministrator()).toBe(false)
    expect(bp.members().find(m => m.principalHex === phone.publicKeyHex)?.role).toBe('writer')
    // The creator keeps its role
    expect(a.isAdministrator()).toBe(true)
    // Granting the account owner again applies to its signed-in devices
    await a.grant({ subject: 'acct:acct:owner', role: 'owner' })
    await bp.sync()
    expect(bp.isAdministrator()).toBe(true)
    // A writer can change neither
    await expect(bg.setAdmissionMode('attested')).rejects.toThrow('AUTHORITY_UNAUTHORIZED')
    await expect(bg.grant({ subject: 'acct:acct:owner', role: 'owner' })).rejects.toThrow('AUTHORITY_UNAUTHORIZED')
    for (const s of [a, bg, bh, bp]) await s.close()
  }, 120_000)

  it('lets an agent require approval but not lift it', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner, creatorAccountId: 'acct:owner',
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
      trustedIssuers: [host.identity.publicKeyHex],
    })
    const open = (identity: ReturnType<typeof createLogIdentity>) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const a = await open(owner)
    await a.sync()
    await a.grant({ subject: 'acct:agent:helper', role: 'admin' })
    const agent = createLogIdentity()
    const b = await open(agent)
    await b.join({ accountId: 'agent:helper', attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: agent.publicKeyHex, accountId: 'agent:helper', issuedAtMs: Date.now() }) })
    expect(b.can('admit')).toBe(true)
    await b.setAdmissionMode('approval')
    await expect(b.setAdmissionMode('attested')).rejects.toThrow('AUTHORITY_UNAUTHORIZED')
    // An admin does not govern: the default role is the owner's to set
    await expect(b.setDefaultRole('writer')).rejects.toThrow('AUTHORITY_UNAUTHORIZED')
    await a.sync()
    await a.setAdmissionMode('attested')
    expect(a.admissionMode).toBe('attested')
    for (const s of [a, b]) await s.close()
  }, 120_000)

  it('governs by quorum once its administrators turn it on: a direct change becomes a proposal', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner, creatorAccountId: 'acct:owner',
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
      trustedIssuers: [host.identity.publicKeyHex],
    })
    const open = (identity: ReturnType<typeof createLogIdentity>) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const a = await open(owner)
    await a.sync()
    const second = createLogIdentity()
    await a.admitMember({ principalHex: second.publicKeyHex, role: 'admin', accountId: 'acct:b' })
    expect(a.quorum).toBe(null)
    // Governing needs a proposal two accounts that hold admit endorse
    const quorum = { gated: ['govern'], threshold: 2, approvers: 'holders:admit' }
    expect(await a.setQuorum(quorum)).toBe(null)
    expect(a.quorum).toEqual(quorum)
    expect(a.quorumApprovers()).toEqual(['account:acct:b', 'account:acct:owner'])

    const err = await a.setDefaultRole('reader').then(() => null, (e: unknown) => e)
    expect(isQuorumRequired(err)).toBe(true)
    const proposed = await a.propose((err as QuorumRequiredError).assertions)
    expect(proposed.applied).toBe(false)
    expect(a.defaultRole).toBe(null)

    const b = await open(second)
    await b.sync()
    expect(b.proposals()).toMatchObject([{ proposalId: proposed.proposalId, endorsements: 1, proposer: owner.publicKeyHex }])
    expect(await b.endorse(proposed.proposalId)).toEqual({ proposalId: proposed.proposalId, applied: true })
    await a.sync()
    expect(a.defaultRole).toBe('reader')
    expect(a.proposals()).toEqual([])

    // Withdrawn proposals go; lifting the quorum is a proposal too
    const withdrawn = await b.propose([{ relation: 'default_role', role: 'writer' }])
    await b.withdrawProposal(withdrawn.proposalId)
    expect(b.proposals()).toEqual([])
    const lift = await a.setQuorum(null)
    expect(lift?.applied).toBe(false)
    await b.sync()
    expect((await b.endorse(lift!.proposalId)).applied).toBe(true)
    await a.sync()
    expect(a.quorum).toBe(null)
    await a.setDefaultRole(null)
    for (const s of [a, b]) await s.close()
  }, 120_000)
})

describe('delegation from a Home log', () => {
  it('gives the devices a Home lists roles on a page log, and takes them back when it drops them', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const person = createLogIdentity()
    const domains = [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }]
    const homeGenesis = await createLog(host, { finality: quickFinality(host), creator: person, creatorAccountId: 'acct:ada', domains })
    const pageGenesis = await createLog(host, { finality: quickFinality(host), creator: person, creatorAccountId: 'acct:ada', domains })
    const open = (genesis: typeof homeGenesis, identity: ReturnType<typeof createLogIdentity>) =>
      LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const home = await open(homeGenesis, person)
    const page = await open(pageGenesis, person)
    await home.sync()
    await page.sync()

    const agent = createLogIdentity()
    await home.publishDelegationView([{ deviceHex: agent.publicKeyHex, role: 'writer' }, { accountId: 'acct:ada', role: 'admin' }])
    expect(await page.importView({ alias: 'home', sourceHost: host, sourceLogId: homeGenesis.logId, viewName: 'delegation' })).toMatchObject({ grants: 2 })
    await page.setDelegation('home', 'admin')
    // Each source role maps to itself on the page, up to admin (owner is beyond it)
    expect(page.delegations()).toMatchObject([{
      alias: 'home', max: 'admin', map: { admin: 'admin', courier: 'courier', reader: 'reader', writer: 'writer' },
      sourceLogId: homeGenesis.logId, viewName: 'delegation',
    }])

    // The agent is a member on its listed key alone: no join, no approval
    const onPage = await open(pageGenesis, agent)
    await onPage.sync()
    expect(onPage.isWriter()).toBe(true)
    expect(onPage.isAdministrator()).toBe(false)
    expect(page.members().find(m => m.principalHex === agent.publicKeyHex)).toMatchObject({ role: 'writer' })

    // The Home drops the agent; following the delegation (any member may) takes its role away
    await home.publishDelegationView([{ accountId: 'acct:ada', role: 'admin' }])
    expect(await onPage.followDelegation('home', host)).toMatchObject({ grants: 1 })
    await onPage.sync()
    expect(onPage.isReader()).toBe(false)
    await page.sync()
    expect(page.members().some(m => m.principalHex === agent.publicKeyHex)).toBe(false)

    // Push delivery drives it too: a subscribed page relays each new cut with its grants
    await page.session.subscribeToForeignExport({ sourceHost: host, sourceLogId: homeGenesis.logId, sourceDomain: 'notes', viewName: 'delegation', localAlias: 'home' })
    await home.publishDelegationView([{ deviceHex: agent.publicKeyHex, role: 'reader' }, { accountId: 'acct:ada', role: 'admin' }])
    const pushed = await page.session.processForeignExportPush('home', new TextEncoder().encode(agent.publicKeyHex))
    expect(pushed.keyIncluded).toBe(true)
    await onPage.sync()
    expect(onPage.isReader()).toBe(true)
    expect(onPage.isWriter()).toBe(false)
    for (const s of [home, page, onPage]) await s.close()
  }, 120_000)
  it('close ends the log session and its foreign subscription at the service; a reopen on the same store holds the same state and writes again', async () => {
    const serviceStore = new MemoryBytesStore()
    const host = new LogService({ identity: createLogIdentity(), store: serviceStore })
    const person = createLogIdentity()
    const domains = [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }]
    const homeGenesis = await createLog(host, { finality: quickFinality(host), creator: person, creatorAccountId: 'acct:ada', domains })
    const pageGenesis = await createLog(host, { finality: quickFinality(host), creator: person, creatorAccountId: 'acct:ada', domains })
    const pageStore = new MemoryBytesStore()
    const open = (genesis: typeof homeGenesis, store = new MemoryBytesStore()) =>
      LogApplicationSession.open({ genesis, identity: person, host, store, syncIntervalMs: 0 })
    const home = await open(homeGenesis)
    const page = await open(pageGenesis, pageStore)
    await home.sync()
    await page.sync()
    await home.publishDelegationView([{ accountId: 'acct:ada', role: 'admin' }])
    expect(await page.importView({ alias: 'home', sourceHost: host, sourceLogId: homeGenesis.logId, viewName: 'delegation' })).toMatchObject({ grants: 1 })
    await page.setDelegation('home', 'admin')

    // What the service holds and sends for the Home log's export
    const held = async () => {
      let n = 0
      for await (const _ of serviceStore.iteratePrefix(`log/${homeGenesis.logId}/sub/`)) n++
      return n
    }
    const signed = <B>(signer: typeof person, action: 'unsubscribe' | 'deliver_notices', body: B) =>
      signHostRequest({ action, logId: homeGenesis.logId, body, issuedAtMs: Date.now(), signer })
    const exportNotices = async () => (await host.deliverNotices(signed(person, 'deliver_notices', { consume: true }))).filter(n => n.group === 'export:delegation').length
    const before = await held()
    const sub = await page.session.subscribeToForeignExport({ sourceHost: host, sourceLogId: homeGenesis.logId, sourceDomain: 'notes', viewName: 'delegation', localAlias: 'home' })
    expect(await held()).toBe(before + 1)
    await home.publishDelegationView([{ accountId: 'acct:ada', role: 'admin' }, { accountId: 'acct:bob', role: 'reader' }])
    expect(await exportNotices()).toBe(1)
    // Only its subscriber ends a subscription; an alias or id with none is no change
    await expect(host.unregisterSubscription(signed(createLogIdentity(), 'unsubscribe', { subscriptionId: sub.subscriptionId }))).rejects.toThrow('SUBSCRIPTION_NOT_YOURS')
    expect(await page.session.unsubscribeForeignExport('nobody')).toBe(false)
    expect(await held()).toBe(before + 1)

    const state = page.delegations()
    await page.close()
    // The service no longer holds the subscription
    expect(await held()).toBe(before)
    expect(page.session.closed).toBe(true)
    expect(() => page.session.getEngine('notes')).toThrow('SESSION_CLOSED')
    await expect(page.session.authorCommand({ domain: 'notes', topic: 'notes', command: 'add', input: 1 })).rejects.toThrow('SESSION_CLOSED')
    await expect(page.session.unsubscribeForeignExport('home')).rejects.toThrow('SESSION_CLOSED')
    // Nor queues for it, and a retried end is no change
    await home.publishDelegationView([{ accountId: 'acct:ada', role: 'admin' }])
    expect(await exportNotices()).toBe(0)
    expect(await host.unregisterSubscription(signed(person, 'unsubscribe', { subscriptionId: sub.subscriptionId }))).toEqual({ removed: false })

    const reopened = await open(pageGenesis, pageStore)
    expect(reopened.delegations()).toEqual(state)
    await reopened.setDelegation('home', 'writer')
    expect(reopened.delegations()).toMatchObject([{ alias: 'home', max: 'writer' }])
    for (const s of [home, reopened]) await s.close()
  }, 120_000)
  it('follows a roster of thousands: read in pages, imported in parts, then only what changed', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const person = createLogIdentity()
    const domains = [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }]
    const homeGenesis = await createLog(host, { finality: quickFinality(host), creator: person, creatorAccountId: 'acct:ada', domains })
    const pageGenesis = await createLog(host, { finality: quickFinality(host), creator: person, creatorAccountId: 'acct:ada', domains })
    const open = (genesis: typeof homeGenesis) =>
      LogApplicationSession.open({ genesis, identity: person, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const home = await open(homeGenesis)
    const page = await open(pageGenesis)
    await home.sync()
    await page.sync()

    // More accounts than one page of the view holds (MAX_EXPORTED_VIEW_READ), and device keys past one import fact
    const roster: DelegationGrant[] = Array.from({ length: 5_000 }, (_, i) => ({ accountId: `acct:member-${i}`, role: i % 10 === 0 ? 'admin' : 'writer' }))
    const devices = Array.from({ length: 300 }, () => createLogIdentity())
    await home.publishDelegationView([...roster, ...devices.map(d => ({ deviceHex: d.publicKeyHex, role: 'reader' as const }))])
    const reads = vi.spyOn(host, 'readExportedView')
    const submit = vi.spyOn(host, 'submitAuthorityFact')
    const imports = () => submit.mock.calls.filter(([, fact]) => fact.parts.some(part => part.kind === 'assertion' && part.relation === 'import')).length
    expect(await page.importView({ alias: 'home', sourceHost: host, sourceLogId: homeGenesis.logId, viewName: 'delegation' })).toMatchObject({ grants: 5_300 })
    expect(reads.mock.calls.length).toBeGreaterThan(1)
    expect(imports()).toBeGreaterThan(1)
    await page.setDelegation('home', 'admin')
    expect(page.delegations()[0]!.grants).toHaveLength(5_300)

    // A roster change publishes and imports only what changed
    submit.mockClear()
    await home.publishDelegationView({ set: [{ accountId: 'acct:member-1', role: 'reader' }, { accountId: 'acct:newcomer', role: 'writer' }], removed: ['account:acct:member-2'] })
    reads.mockClear()
    expect(await page.followDelegation('home', host)).toMatchObject({ grants: 5_300 })
    expect(imports()).toBe(1)
    const entries = await Promise.all(reads.mock.results.map(r => r.value as ReturnType<LogService['readExportedView']>))
    expect(entries.flatMap(e => e.entries)).toHaveLength(3)
    const grants = new Map<string, DelegationGrant['role']>(page.delegations()[0]!.grants.map(g => [g.accountId ?? g.deviceHex, g.role]))
    expect(grants.get('acct:member-1')).toBe('reader')
    expect(grants.get('acct:newcomer')).toBe('writer')
    expect(grants.has('acct:member-2')).toBe(false)
    submit.mockRestore()
    reads.mockRestore()
    for (const s of [home, page]) await s.close()
  }, 300_000)
  it('with no grant to signed-in accounts, a Home drop takes a signed-in account\'s role away entirely', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const person = createLogIdentity()
    const domains = [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }]
    const homeGenesis = await createLog(host, { finality: quickFinality(host), creator: person, creatorAccountId: 'acct:ada', domains })
    const pageGenesis = await createLog(host, { finality: quickFinality(host),
      creator: person, creatorAccountId: 'acct:ada', domains, trustedIssuers: [host.identity.publicKeyHex],
    })
    const open = (genesis: typeof homeGenesis, identity: ReturnType<typeof createLogIdentity>) =>
      LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const attested = (id: ReturnType<typeof createLogIdentity>, accountId: string) =>
      ({ accountId, attestation: host.issueJoinAttestation(pageGenesis.logId, { deviceHex: id.publicKeyHex, accountId, issuedAtMs: Date.now() }) })
    const home = await open(homeGenesis, person)
    const page = await open(pageGenesis, person)
    await home.sync()
    await page.sync()
    expect(page.grants()).toContainEqual({ subject: SIGNED_IN, role: 'writer', target: 'page' })
    await page.revokeGrant({ subject: SIGNED_IN, role: 'writer' })
    expect(page.grants().some(g => g.subject === SIGNED_IN)).toBe(false)

    await home.publishDelegationView([{ accountId: 'acct:bob', role: 'writer' }])
    await page.importView({ alias: 'home', sourceHost: host, sourceLogId: homeGenesis.logId, viewName: 'delegation' })
    await page.setDelegation('home', 'writer')
    const [bob, eve] = [createLogIdentity(), createLogIdentity()]
    const onBob = await open(pageGenesis, bob)
    await onBob.join(attested(bob, 'acct:bob'))
    expect(onBob.isWriter()).toBe(true)
    // An account nothing names waits; approved to inherit, it holds what its sources give (none yet)
    const onEve = await open(pageGenesis, eve)
    await onEve.join(attested(eve, 'acct:eve'))
    expect(onEve.isMember()).toBe(false)
    await page.sync()
    expect(page.joinRequests().map(r => [r.accountId, r.role])).toEqual([['acct:eve', null]])
    await page.approveJoin(eve.publicKeyHex)
    expect(page.joinRequests()).toEqual([])
    await home.publishDelegationView([{ accountId: 'acct:eve', role: 'writer' }])
    await page.followDelegation('home', host)
    await onEve.sync()
    expect(onEve.isWriter()).toBe(true)
    // The Home no longer lists bob: no grant is left behind
    await onBob.sync()
    expect(onBob.isReader()).toBe(false)
    expect(page.members().some(m => m.principalHex === bob.publicKeyHex)).toBe(false)
    for (const s of [home, page, onBob, onEve]) await s.close()
  }, 120_000)
})

describe('a session served over a message port', () => {
  it('reads, writes, waits for settlement and follows changes from the other side', async () => {
    const { serveLogApplication, connectLogApplication } = await import('./log-owner.js')
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { utf8 } = await import('@chronolog/canonical')
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }] })
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(utf8(`export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } }, query(s, i) { return (s ?? []).length + i.plus } }`), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)

    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0 })
    await app.sync()
    // A live view over the session itself: typed by its read view, revision and status
    const { createLiveView: liveOf } = await import('./live-view.js')
    const direct = liveOf(app, async v => ({ notes: v.topic<unknown[]>('notes')?.length ?? 0, plus: await v.query<number>('notes', { plus: 10 }) }), { watchTopics: ['notes'] })
    const first = await direct.ready()
    expect(first.value).toEqual({ notes: 0, plus: 10 })
    expect(first.revision.evidence).toMatch(/^[0-9a-f]{32}$/u)
    expect(direct.status?.phase ?? 'ready').toBe('ready')
    direct.close()
    const { port1, port2 } = new MessageChannel()
    let pushed: ((message: unknown) => void) | null = null
    const stop = serveLogApplication(app, port1, {
      extensions: { methods: { 'echo.double': (n: number) => n * 2 }, subscribe: emit => { pushed = emit; return () => { pushed = null } } },
    })
    const remote = await connectLogApplication(port2)
    expect(remote.topic('notes')).toEqual([])
    expect(remote.isAdministrator()).toBe(true)
    const changed = new Promise<readonly string[]>(resolve => { const off = remote.onChange(c => { off(); resolve(c.changedTopics) }) })
    const op = await remote.write('notes', 'add', { text: 'over the port' }, { operationId: 'port-1' })
    expect(await op.materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
    expect(await changed).toContain('notes')
    expect(remote.topic('notes')).toEqual([{ text: 'over the port' }])
    expect((await op.finalized()).outcome).toBe('accepted')
    expect(await remote.query('notes', { plus: 10 })).toBe(11)
    // Application-defined owner methods and pushed messages
    expect(await remote.extensions.call('echo.double', [21])).toBe(42)
    const got = new Promise(resolve => { remote.extensions.subscribe(resolve) })
    pushed!({ topic: 'hello' })
    expect(await got).toEqual({ topic: 'hello' })
    await expect(remote.extensions.call('missing')).rejects.toMatchObject({ code: 'LOG_OWNER_METHOD_REFUSED' })
    // Signals go through the owner's session
    expect((await remote.signals.send('ping', { over: 'the port' })).seq).toBeGreaterThan(0)
    // Joins and presence go through the owner's session too; a detached attachment's joins end
    expect(remote.signals.delivery).toBe('relay')
    expect(remote.peers.enabled).toBe(false)
    const leaveRoom = await remote.signals.join('room')
    expect(app.signals.joined()).toContain('room')
    const ownerHeardPresence = new Promise<void>(resolve => {
      const stop = app.presence.onChange(() => { if (app.presence.state) { stop(); resolve() } })
    })
    await remote.presence.set({ name: 'port' })
    await ownerHeardPresence
    expect(app.presence.state).toEqual({ name: 'port' })
    expect(remote.presence.state).toEqual({ name: 'port' })
    expect(remote.presence.list()).toEqual(app.presence.list())
    expect(remote.presence.members()).toEqual(app.presence.members())
    leaveRoom()
    await vi.waitFor(() => expect(app.signals.joined()).not.toContain('room'))
    // Content calls take an AbortSignal (honored on this side; it cannot cross the port)
    const bytes = new TextEncoder().encode('a photo')
    const photo = await remote.content.put(bytes, { mediaType: 'image/png', visibility: 'public', signal: new AbortController().signal })
    expect(await remote.content.get(photo, { signal: new AbortController().signal })).toEqual(bytes)
    await expect(remote.content.put(bytes, { visibility: 'public', signal: AbortSignal.abort(new Error('stopped')) })).rejects.toThrow('stopped')
    // The same operation id is the same write; its inspection says it settled
    expect((await remote.write('notes', 'add', { text: 'again?' }, { operationId: 'port-1' })).id).toBe(op.id)
    expect(remote.topic('notes')).toHaveLength(1)
    expect(await (await remote.operations.get('port-1'))!.inspect()).toMatchObject({ operationId: 'port-1', finalized: true, materialized: { outcome: 'accepted' } })
    // Read views and live views work on the client as on the session
    const view = await remote.readView()
    expect(view.topic('notes')).toEqual([{ text: 'over the port' }])
    expect(await view.query('notes', { plus: 1 })).toBe(2)
    view.release()
    const { createLiveView } = await import('./live-view.js')
    const live = createLiveView(remote, v => v.topic<unknown[]>('notes')?.length ?? 0)
    expect((await live.ready()).value).toBe(1)
    const next = new Promise<number>(resolve => { live.subscribe(snap => { if (snap.value === 2) resolve(snap.value) }) })
    await remote.write('notes', 'add', { text: 'second' })
    expect(await next).toBe(2)
    live.close()
    // A definition binds over the client: routed commands and queries
    const { bindApplicationSession } = await import('./application-binding.js')
    const { defineApplication, defineCommand } = await import('./definition.js')
    const bound = bindApplicationSession(remote, defineApplication({
      id: 'notes', version: '1', queries: {},
      commands: { add: defineCommand({ description: 'Add a note', input: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] }, topic: 'notes', command: 'add' }) },
    }))
    const viaRoute = await bound.command('add', { text: 'routed' }, { operationId: 'routed-1' })
    expect((await viaRoute.finalized()).outcome).toBe('accepted')
    await remote.sync()
    expect(remote.topic<unknown[]>('notes')?.at(-1)).toEqual({ command: 'add', arguments: { text: 'routed' } })
    const ref = await remote.content.put(new TextEncoder().encode('bytes'), { visibility: 'public' })
    expect(new TextDecoder().decode((await remote.content.get(ref))!)).toBe('bytes')
    expect((await remote.members()).map(m => m.principalHex)).toEqual([owner.publicKeyHex])
    // The settled history reads over the port too
    const page = await remote.history({ topics: ['notes'], limit: 2 })
    expect(page.commands.map(c => c.parts[0]!.command)).toEqual(['add', 'add'])
    expect(page.more).toBe(true)
    expect((await remote.history({ cursor: page.next })).commands.length).toBeGreaterThan(0)
    // A simulation folds into a fork: the live state and the log do not change
    const before = remote.topic<unknown[]>('notes')!.length
    const sim = await remote.simulate({ operationId: 'owner-preview', authorTimeMs: Date.now(), updates: [{ topic: 'notes', command: 'add', input: { text: 'what if' } }] })
    expect(sim.outcomes).toMatchObject([{ topic: 'notes', command: 'add', outcome: 'accepted', reason: null }])
    expect((sim.states.notes as unknown[]).at(-1)).toEqual({ text: 'what if' })
    await remote.sync()
    expect(remote.topic<unknown[]>('notes')).toHaveLength(before)
    remote.close()
    stop()
    port1.close()
    port2.close()
    await app.close()
  }, 120_000)
})

describe('two sessions over one device store (a profile in two tabs)', () => {
  it('sees a sibling’s offline writes from the store, and each sends only its own', async () => {
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { utf8 } = await import('@chronolog/canonical')
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['notes'] }] })
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(utf8(`export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload.text].sort() } } }`), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const a = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0 })
    await a.sync()
    const b = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0 })
    await b.sync()
    a.setOnline(false)
    b.setOnline(false)
    await a.write('notes', 'add', { text: 'from a' })
    await b.write('notes', 'add', { text: 'from b' })
    const sources: string[] = []
    b.onChange(change => { sources.push(change.source) })
    await b.syncFromStore()
    expect(b.topic('notes')).toEqual(['from a', 'from b'])
    expect(sources).toContain('store')
    a.setOnline(true)
    b.setOnline(true)
    await a.sync()
    await b.sync()
    await a.sync()
    expect(a.topic('notes')).toEqual(['from a', 'from b'])
    expect(a.status.pendingOperations).toBe(0)
    expect(b.status.pendingOperations).toBe(0)
    await a.close()
    await b.close()
  }, 120_000)
})

describe('unsent writes of a closed tab', () => {
  /** A host that counts the entries it was sent, and tabs over one device store. */
  async function profile(privacy?: { readonly group: string; readonly key: Uint8Array }) {
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { utf8 } = await import('@chronolog/canonical')
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const sent: string[] = []
    let lost = false
    const host = new Proxy(service, { get(target, key) {
      const value: unknown = Reflect.get(target, key, target)
      if (key !== 'submitEntries') return typeof value === 'function' ? value.bind(target) as unknown : value
      return async (...args: Parameters<LogService['submitEntries']>) => {
        const results = await target.submitEntries(...args)
        for (const r of results) if (r.ok) sent.push(r.entry.factId)
        if (lost) throw new Error('the answer was lost')
        return results
      }
    } })
    const owner = createLogIdentity()
    const genesis = await createLog(service, { finality: quickFinality(service), creator: owner,
      domains: [{ domain: 'notes', ...(privacy ? { privacy: { content: { group: privacy.group } } } : {}), isDefaultDomain: true, topics: ['notes'] }] })
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    if (privacy) setup.setGroupKey(privacy.group, 1, privacy.key)
    const module = `cas:sha256-${await cas.put(utf8(`export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload.text].sort() } } }`), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const open = async (over = store) => {
      const tab = await LogApplicationSession.open({ genesis, identity: owner, host, store: over, syncIntervalMs: 0 })
      if (privacy) tab.session.setGroupKey(privacy.group, 1, privacy.key)
      await tab.sync()
      return tab
    }
    return { open, sent, loseAnswers: (on: boolean) => { lost = on } }
  }
  const settled = (tab: LogApplicationSession, unsent = 0) => vi.waitFor(() => { expect(tab.status.pendingOperations).toBe(unsent) }, { timeout: 5_000 })

  it('one of the other tabs sends them, and none while their tab is open', async () => {
    const { open, sent } = await profile()
    const a = await open(), b = await open(), c = await open()
    a.setOnline(false)
    await a.write('notes', 'add', { text: 'from a' })
    await b.syncFromStore()
    await c.syncFromStore()
    await b.sync()
    expect(b.topic('notes')).toEqual(['from a'])
    const before = sent.length
    expect(b.status.pendingOperations).toBe(0)
    await a.close()
    await vi.waitFor(() => { expect(sent).toHaveLength(before + 1) }, { timeout: 5_000 })
    await settled(b)
    await settled(c)
    const elsewhere = await open(new MemoryBytesStore())
    expect(elsewhere.topic('notes')).toEqual(['from a'])
    expect(sent).toHaveLength(before + 1)
    for (const tab of [b, c, elsewhere]) await tab.close()
  }, 120_000)

  it('an offline tab keeps them queued, and passes them on when it closes too', async () => {
    const { open, sent } = await profile()
    const a = await open(), b = await open(), c = await open()
    for (const tab of [a, b, c]) tab.setOnline(false)
    await a.write('notes', 'add', { text: 'from a' })
    await b.syncFromStore()
    await a.close()
    await settled(b, 1)
    await c.syncFromStore()
    await b.close()
    await settled(c, 1)
    const before = sent.length
    c.setOnline(true)
    await c.sync()
    await settled(c)
    expect(sent).toHaveLength(before + 1)
    await c.close()
  }, 120_000)

  it('a write its tab got out at the last moment is on the log once', async () => {
    const { generateEpochKey } = await import('./log-session.js')
    for (const privacy of [undefined, { group: 'c'.repeat(64), key: generateEpochKey() }]) {
      const { open, sent, loseAnswers } = await profile(privacy)
      const a = await open(), b = await open()
      a.setOnline(false)
      await a.write('notes', 'add', { text: 'from a' })
      await b.syncFromStore()
      const before = sent.length
      loseAnswers(true)
      a.setOnline(true)
      await a.sync().catch(() => {})
      a.setOnline(false)
      loseAnswers(false)
      expect(sent.length).toBeGreaterThan(before)
      await a.close()
      await settled(b)
      await b.sync()
      expect(new Set(sent.slice(before)).size).toBe(1)
      expect(b.topic('notes')).toEqual(['from a'])
      await b.close()
    }
  }, 120_000)

  it('the last tab closed, the page sends them when it opens again', async () => {
    const { open, sent } = await profile()
    const a = await open()
    a.setOnline(false)
    await a.write('notes', 'add', { text: 'from a' })
    await a.close()
    const before = sent.length
    const again = await open()
    await settled(again)
    expect(sent).toHaveLength(before + 1)
    expect(again.topic('notes')).toEqual(['from a'])
    await again.close()
  }, 120_000)
})

describe('a member who gets the key after writes were made', () => {
  it('reads encrypted writes made before its key arrived', async () => {
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { utf8 } = await import('@chronolog/canonical')
    const { generateEpochKey, groupEpoch } = await import('./log-session.js')
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const late = createLogIdentity()
    const group = 'c'.repeat(64)
    const key = generateEpochKey()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, domains: [{ domain: 'notes', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }], initialGroups: [groupEpoch(group, key)] })
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(utf8(`export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload.text] } } }`), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
    const a = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0 })
    a.session.setGroupKey(group, 1, key)
    await a.sync()
    for (const text of ['one', 'two', 'three']) await (await a.write('notes', 'add', { text })).finalized()
    await a.admitMember({ principalHex: late.publicKeyHex, role: 'reader' })
    // It syncs before anyone sealed it the key: it sees nothing yet, and keeps its place
    const b = await LogApplicationSession.open({ genesis, identity: late, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await b.sync()
    expect(b.topic('notes')).toEqual([])
    await keysOut(a) // seals the key to its published wrap key once final
    await b.sync()
    expect(b.topic('notes')).toEqual(['one', 'two', 'three'])
    await a.close()
    await b.close()
  }, 120_000)
})

describe('live signals over the log service', () => {
  it('relays sealed signals between members, addressed or to everyone, and refuses outsiders', async () => {
    const { generateEpochKey, groupEpoch } = await import('./log-session.js')
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const bob = createLogIdentity()
    const carol = createLogIdentity()
    const outsider = createLogIdentity()
    const group = 'c'.repeat(64)
    const key = generateEpochKey()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'notes', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes'] }],
      initialGroups: [groupEpoch(group, key)],
    })
    const open = (identity: typeof owner) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const a = await open(owner)
    a.session.setGroupKey(group, 1, key)
    await a.sync()
    await a.admitMember({ principalHex: bob.publicKeyHex, role: 'writer' })
    await a.admitMember({ principalHex: carol.publicKeyHex, role: 'reader' })
    const b = await open(bob)
    const c = await open(carol)
    // Members publish their wrap keys, the owner delivers the page key once they are final, members fetch it
    await b.sync()
    await c.sync()
    await keysOut(a)
    await b.sync()
    await c.sync()

    const stop = new AbortController()
    const received = (app: LogApplicationSession, n: number) => {
      const got: { topic: string; payload: unknown; authorId: string }[] = []
      return new Promise<typeof got>(resolve => {
        void (async () => {
          for await (const s of app.signals.subscribe({ topics: ['ping', 'direct'], signal: stop.signal })) {
            got.push({ topic: s.topic, payload: s.payload, authorId: s.authorId })
            if (got.length === n) resolve(got)
          }
        })()
      })
    }
    const atB = received(b, 2)
    const atC = received(c, 1)
    await new Promise(resolve => setTimeout(resolve, 50))
    await a.signals.send('ping', { hello: 'everyone' })
    await a.signals.send('direct', { only: 'bob' }, { to: bob.publicKeyHex })
    await a.signals.send('other', { ignored: true })
    expect(await atB).toEqual([
      { topic: 'ping', payload: { hello: 'everyone' }, authorId: owner.publicKeyHex },
      { topic: 'direct', payload: { only: 'bob' }, authorId: owner.publicKeyHex },
    ])
    expect(await atC).toEqual([{ topic: 'ping', payload: { hello: 'everyone' }, authorId: owner.publicKeyHex }])

    // The relay holds only ciphertext on a private log: a new stream of b's is answered with what it holds
    const relayed: RelayedSignal[] = []
    const held = new AbortController()
    void b.session.watchSignals({}, batch => { relayed.push(...batch.signals); held.abort() }, held.signal)
    await vi.waitFor(() => expect(held.signal.aborted).toBe(true))
    expect(relayed.length).toBeGreaterThanOrEqual(3)
    for (const s of relayed) expect(JSON.stringify(s.payload)).not.toContain('everyone')

    // Someone who is not a reader cannot send or listen
    const o = await open(outsider)
    const issuedAtMs = Date.now()
    const forged = signLogSignalFrame(outsider.signingSeed, {
      logId: genesis.logId, author: outsider.publicKeyHex, session: 'ab'.repeat(16), seq: 1, issuedAtMs, expiresAtMs: issuedAtMs + 30_000,
      topic: 'ping', to: null, body: { kind: 'clear', text: '"x"' },
    }).bytes
    await expect(o.session.relaySignalFrame(forged)).rejects.toThrow(/SIGNAL_UNAUTHORIZED/u)
    await expect(o.session.watchSignals({}, () => {}, new AbortController().signal)).rejects.toThrow(/SIGNAL_UNAUTHORIZED/u)
    stop.abort()
    for (const s of [a, b, c, o]) await s.close()
  }, 60_000)
})

describe('live signals pushed by the host', () => {
  it('receives over a pushed stream, and still reads only its own', async () => {
    const { LOG_SERVICE_METHODS } = await import('./log-session.js')
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const watchers = new Set<{ logId: string; signerId: string; push: (signals: readonly RelayedSignal[]) => void }>()
    service.signalListener = (logId, signal) => {
      for (const w of watchers) if (w.logId === logId && signal.from !== w.signerId && (signal.to === null || signal.to === w.signerId)) w.push([signal])
    }
    const host = {
      ...Object.fromEntries(LOG_SERVICE_METHODS.map(m => [m, (...args: unknown[]) => (service[m] as (...a: unknown[]) => unknown)(...args)])),
      relaySignalFrame: (logId: string, frame: Uint8Array, to: string | null = null) => service.relaySignalFrame(logId, frame, to),
      watchSignals: async (request: Parameters<LogService['authorizeSignalWatch']>[0], onSignals: (b: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void, signal: AbortSignal) => {
        const first = await service.authorizeSignalWatch(request)
        onSignals(first)
        let cursor = first.cursor
        const w = { logId: request.logId, signerId: first.signerId, push: (signals: readonly RelayedSignal[]) => { cursor = Math.max(cursor, ...signals.map(s => s.seq)); onSignals({ ring: first.ring, cursor, signals }) } }
        watchers.add(w)
        await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }))
        watchers.delete(w)
      },
    } as unknown as LogServiceApi
    const owner = createLogIdentity()
    const bob = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(service), creator: owner, domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: bob.publicKeyHex, role: 'reader' })
    const open = (identity: typeof owner) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const a = await open(owner)
    const b = await open(bob)
    const stop = new AbortController()
    const got = new Promise<unknown[]>(resolve => {
      const seen: unknown[] = []
      void (async () => {
        for await (const s of b.signals.subscribe({ signal: stop.signal })) {
          seen.push(s.payload)
          if (seen.length === 2) resolve(seen)
        }
      })()
    })
    await new Promise(resolve => setTimeout(resolve, 50))
    await a.signals.send('feed', 'first')
    await a.signals.send('feed', 'second')
    expect(await got).toEqual(['first', 'second'])
    stop.abort()
    await a.close()
    await b.close()
    expect(watchers.size).toBe(0)
  }, 60_000)
})

describe('history on the log', () => {
  it('reads settled commands in order, decrypted for a member, with outcomes, by topic and page by page', async () => {
    const { generateEpochKey, groupEpoch } = await import('./log-session.js')
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { utf8 } = await import('@chronolog/canonical')
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const reader = createLogIdentity()
    const group = 'b'.repeat(64)
    const key = generateEpochKey()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'app', privacy: { content: { group } }, isDefaultDomain: true, topics: ['notes', 'tags'] }],
      initialGroups: [groupEpoch(group, key)],
    })
    const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas: setupCas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const source = `export default { reduce(state, tx) {
      if (tx.payload?.text === 'refused') return { ok: false, code: 'refused' };
      return { ok: true, state: [...(Array.isArray(state) ? state : []), tx.payload] };
    } };`
    const module = `cas:sha256-${await setupCas.put(utf8(source), [], 'public')}`
    for (const topic of ['notes', 'tags']) expect((await setup.bindTopic({ domain: 'app', topic, module, initialState: [] })).ok).toBe(true)

    const a = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    a.session.setGroupKey(group, 1, key)
    await a.sync()
    await a.admitMember({ principalHex: reader.publicKeyHex, role: 'reader' })
    const r = await LogApplicationSession.open({ genesis, identity: reader, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await r.sync()
    await a.sync()
    await (await a.write('notes', 'add', { text: 'first' })).finalized()
    await (await a.write('tags', 'add', { text: 'a tag' })).finalized()
    await (await a.write('notes', 'add', { text: 'refused' })).finalized()
    await (await a.write('notes', 'add', { text: 'third' })).finalized()
    await r.sync()

    const all = r.history()
    expect(all.commands.map(c => c.parts.map(p => [p.topic, p.command, (p.input as { text: string }).text, p.outcome]))).toEqual([
      [['notes', 'add', 'first', 'accepted']],
      [['tags', 'add', 'a tag', 'accepted']],
      [['notes', 'add', 'refused', 'rejected']],
      [['notes', 'add', 'third', 'accepted']],
    ])
    expect(all.commands.every(c => c.authorHex === owner.publicKeyHex && c.domain === 'app')).toBe(true)
    expect(all.more).toBe(false)
    // Nothing after the end; a later write is the next page
    expect(r.history({ cursor: all.next }).commands).toEqual([])
    await (await a.write('notes', 'add', { text: 'fourth' })).finalized()
    await r.sync()
    expect(r.history({ cursor: all.next }).commands.map(c => (c.parts[0]!.input as { text: string }).text)).toEqual(['fourth'])
    // By topic, two at a time
    const first = r.history({ topics: ['notes'], limit: 2 })
    expect(first.commands.map(c => (c.parts[0]!.input as { text: string }).text)).toEqual(['first', 'refused'])
    expect(first.more).toBe(true)
    const second = r.history({ topics: ['notes'], limit: 2, cursor: first.next })
    expect(second.commands.map(c => (c.parts[0]!.input as { text: string }).text)).toEqual(['third', 'fourth'])
    // Commands the filter skipped move the cursor on: the next page never scans them again
    const none = r.history({ topics: ['absent'] })
    expect(none).toMatchObject({ commands: [], more: false })
    expect(r.history({ cursor: none.next }).commands).toEqual([])
    expect(() => r.history({ cursor: 'not a cursor' })).toThrow(/HISTORY_CURSOR_INVALID/u)
    await a.close()
    await r.close()
  })
})

describe('releases and routes on the log', () => {
  it('publishes a branch release (bind), routes participants (govern), refuses writers, and tells the service', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const writer = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator: owner,
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    const changes: { branch: string; treeRoot: string | null }[] = []
    host.authorityListener = (logId, change) => {
      expect(logId).toBe(genesis.logId)
      for (const [branch, r] of change.after.releases) if (change.before.releases.get(branch) !== r) changes.push({ branch, treeRoot: r.treeRoot })
      for (const branch of change.before.releases.keys()) if (!change.after.releases.has(branch)) changes.push({ branch, treeRoot: null })
    }
    const a = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const w = await LogApplicationSession.open({ genesis, identity: writer, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await a.sync()
    await w.sync()
    const release = {
      treeRoot: `cas:sha256-${'1'.repeat(64)}`,
      entry: 'index.html',
      files: { 'index.html': { hash: '2'.repeat(64), size: 12, type: 'text/html; charset=utf-8' }, 'app.js': { hash: '3'.repeat(64), size: 40, type: 'text/javascript' } },
    }
    await a.publishRelease(release)
    expect(a.releases().main).toMatchObject({ treeRoot: release.treeRoot, entry: 'index.html', author: owner.publicKeyHex })
    expect(changes).toEqual([{ branch: 'main', treeRoot: release.treeRoot }])
    expect((await host.authorityRegisters(genesis.logId)).releases.get('main')?.files['app.js']?.size).toBe(40)
    // A writer does not deploy code, and a release must name its entry among its files
    await expect(w.publishRelease({ ...release, branch: 'mine' })).rejects.toThrow(/bind/u)
    await expect(a.publishRelease({ ...release, entry: 'missing.html' })).rejects.toThrow()
    await a.setRoute(`pk:${writer.publicKeyHex}`, 'beta')
    await a.setRoute('default', 'main')
    await w.sync()
    expect(w.routes()).toEqual({ [`pk:${writer.publicKeyHex}`]: 'beta', default: 'main' })
    await expect(w.setRoute('default', 'beta')).rejects.toThrow(/govern/u)
    // Who reads a branch: canonical (sorted, deduplicated), bind on the branch only, removable
    await a.setBranchPolicy('beta', { read: { mode: 'restricted', links: ['invite:b', 'invite:a', 'invite:a'], hidden: true } })
    await w.sync()
    expect(w.branchPolicies()).toEqual({ beta: { read: { mode: 'restricted', links: ['invite:a', 'invite:b'], hidden: true } } })
    expect((await host.authorityRegisters(genesis.logId)).branchPolicies?.get('beta')?.read.hidden).toBe(true)
    await expect(w.setBranchPolicy('beta', null)).rejects.toThrow(/bind on branch:beta/u)
    await expect(a.setBranchPolicy('beta', { read: { mode: 'secret' } } as never)).rejects.toThrow()
    await expect(a.setBranchPolicy('mine', { kind: 'personal', read: { mode: 'restricted' } })).rejects.toThrow()
    await a.setBranchPolicy('beta', null)
    expect(a.branchPolicies()).toEqual({})
    await a.unpublishRelease('main')
    expect(a.releases()).toEqual({})
    expect(changes.at(-1)).toEqual({ branch: 'main', treeRoot: null })
    await a.close()
    await w.close()
  }, 60_000)
})

describe('who holds a key group: an inheritance cut on keys:<g> and read grants there', () => {
  const setupLog = async (creator: ReturnType<typeof createLogIdentity>, creatorAccountId: string, opts: { keyPersonal: boolean; handOverTo?: string }) => {
    const { QuickJsSandbox } = await import('@chronolog/materializer')
    const { utf8 } = await import('@chronolog/canonical')
    const { generateEpochKey, groupEpoch } = await import('./log-session.js')
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const shared = 'a'.repeat(64), personal = 'b'.repeat(64)
    const sharedKey = generateEpochKey(), personalKey = generateEpochKey()
    const genesis = await createLog(host, { finality: quickFinality(host),
      creator, creatorAccountId,
      domains: [
        { domain: 'shared', privacy: { content: { group: shared } }, isDefaultDomain: true, topics: ['notes'] },
        { domain: 'personal', privacy: { content: { group: personal } }, isDefaultDomain: false, topics: ['diary'] },
      ],
      trustedIssuers: [host.identity.publicKeyHex],
      // The owner's own: the cut keeps page readers out of it, so only the page's governors (owners) hold it
      initialAuthority: [
        { relation: 'target_policy', target: `keys:${personal}`, inherit: false },
        // A creator making the page for someone else hands it over at genesis and stays an admin
        ...(opts.handOverTo === undefined ? [] : [
          { relation: 'grant' as const, subject: `acct:${opts.handOverTo}`, role: 'owner', target: 'page' },
          { relation: 'grant' as const, subject: `acct:${creatorAccountId}`, role: 'admin', target: 'page' },
          { relation: 'revoke_grant' as const, subject: `acct:${creatorAccountId}`, role: 'owner', target: 'page' },
        ]),
      ],
      initialGroups: [groupEpoch(shared, sharedKey), ...(opts.keyPersonal ? [groupEpoch(personal, personalKey)] : [])],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: creator, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    setup.setGroupKey(shared, 1, sharedKey)
    if (opts.keyPersonal) setup.setGroupKey(personal, 1, personalKey)
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
    for (const [domain, topic] of [['shared', 'notes'], ['personal', 'diary']] as const) {
      expect((await setup.bindTopic({ domain, topic, module, initialState: [] })).ok).toBe(true)
    }
    const open = (identity: ReturnType<typeof createLogIdentity>) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const attested = (id: ReturnType<typeof createLogIdentity>, accountId: string) =>
      ({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: id.publicKeyHex, accountId, issuedAtMs: Date.now() }) })
    return { host, genesis, shared, personal, sharedKey, personalKey, open, attested }
  }

  it('keys a group to the accounts granted it; removing one of their devices rotates it at once, since whoever may remove a holder holds it too', async () => {
    const owner = createLogIdentity()
    const { personal, personalKey, sharedKey, shared, open, attested } = await setupLog(owner, 'acct:owner', { keyPersonal: true })
    const a = await open(owner)
    a.session.setGroupKey(shared, 1, sharedKey)
    a.session.setGroupKey(personal, 1, personalKey)
    await a.sync()
    const [w1, w2, admin] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const b1 = await open(w1), b2 = await open(w2)
    await b1.join(attested(w1, 'acct:w1'))
    await b2.join(attested(w2, 'acct:w2'))
    // An admin admits devices, but does not govern: it holds no key of the cut group
    await a.admitMember({ principalHex: admin.publicKeyHex, role: 'admin', wrapKeyHex: bytesToHex(admin.wrapPublicKey) })
    // The two writers hold the personal group too (writer there: they may rekey it), besides the owner
    await keysOut(a) // the joins are final before the group's keys are sealed to them
    for (const w of ['acct:acct:w1', 'acct:acct:w2']) await a.grant({ subject: w, role: 'writer', target: `keys:${personal}` })
    await keysOut(a) // and the grants are final before the keys go to their new holders
    for (const s of [b1, b2, a]) await s.sync()
    const epoch = () => a.session.authority!.latest().registers.groups.get(personal)!.currentEpoch
    const keyed = epoch()
    expect(b2.session.getGroupKey(personal, keyed)).not.toBeNull()
    expect([a.holdsGroup(personal, admin.publicKeyHex), a.holdsGroup(personal, w1.publicKeyHex)]).toEqual([false, true])
    // The admin may not remove a holder of the group: removing a key needs everything it holds
    const ad = await open(admin)
    await ad.sync()
    await expect(ad.removeMember(w2.publicKeyHex)).rejects.toThrow(/AUTHORITY_UNAUTHORIZED: removing this key needs \w+ on keys:/u)
    // The owner may, and holds the group: it rotates it with the removal, never leaving it stale
    await a.removeMember(w2.publicKeyHex)
    expect(epoch()).toBe(keyed + 1)
    expect(a.session.authority!.latest().registers.staleGroups.has(personal)).toBe(false)
    // The remaining writer gets the new epoch and writes there with no further rotation; w2 reads nothing new
    await keysOut(a)
    await b1.sync()
    expect(b1.session.getGroupKey(personal, keyed + 1)).not.toBeNull()
    await (await b1.write('diary', 'add', { text: 'after w2' })).finalized()
    await a.sync()
    expect(epoch()).toBe(keyed + 1)
    await b2.sync()
    expect(b2.session.getGroupKey(personal, keyed + 1)).toBeNull()
    for (const s of [a, b1, b2, ad]) await s.close()
  }, 120_000)

  it('keys a group to the one device a grant names by its key, whatever account it signs in as', async () => {
    const owner = createLogIdentity()
    const { personal, personalKey, sharedKey, shared, open, attested } = await setupLog(owner, 'acct:owner', { keyPersonal: true })
    const a = await open(owner)
    a.session.setGroupKey(shared, 1, sharedKey)
    a.session.setGroupKey(personal, 1, personalKey)
    await a.sync()
    const [w1, w2] = [createLogIdentity(), createLogIdentity()]
    const b1 = await open(w1), b2 = await open(w2)
    await b1.join(attested(w1, 'acct:w'))
    await b2.join(attested(w2, 'acct:w'))
    // A subject that names no key is refused
    await expect(a.grant({ subject: 'pid:12', role: 'reader', target: `keys:${personal}` })).rejects.toThrow(/AUTHORITY_MALFORMED/u)
    await keysOut(a) // the joins are final before the group's keys are sealed to them
    await a.grant({ subject: w1.publicKeyHex, role: 'reader', target: `keys:${personal}` })
    await keysOut(a) // and the grant is final before the keys go to its new holder
    for (const s of [b1, b2, a]) await s.sync()
    expect(a.grants().filter(g => g.target === `keys:${personal}`)).toEqual([{ subject: deviceSubjectOf(w1.publicKeyHex), role: 'reader', target: `keys:${personal}` }])
    // The owner governs, so it holds the group too
    expect([a.holdsGroup(personal, w1.publicKeyHex), a.holdsGroup(personal, w2.publicKeyHex), a.holdsGroup(personal)]).toEqual([true, false, true])
    const epoch = a.session.authority!.latest().registers.groups.get(personal)!.currentEpoch
    expect(b1.session.getGroupKey(personal, epoch)).not.toBeNull()
    // The other device of the same account holds nothing of it
    expect(b2.session.getGroupKey(personal, epoch)).toBeNull()
    for (const s of [a, b1, b2]) await s.close()
  }, 120_000)

  it('delivers a group only to the members its grants admit; others read the rest and are refused its writes', async () => {
    const owner = createLogIdentity()
    const { genesis, shared, personal, sharedKey, personalKey, open, attested } = await setupLog(owner, 'acct:owner', { keyPersonal: true })
    const a = await open(owner)
    a.session.setGroupKey(shared, 1, sharedKey)
    a.session.setGroupKey(personal, 1, personalKey)
    await a.sync()
    await (await a.write('diary', 'add', { text: 'mine' })).finalized()
    await (await a.write('notes', 'add', { text: 'ours' })).finalized()
    expect(a.grants().filter(g => g.target === `keys:${personal}`)).toEqual([])
    expect(a.holdsGroup(personal)).toBe(true)

    // An agent (an admin) and a guest account: the shared group, not the personal one
    const agent = createLogIdentity(), guest = createLogIdentity(), phone = createLogIdentity()
    await a.admitMember({ principalHex: agent.publicKeyHex, role: 'admin', accountId: 'agent:helper' })
    const ag = await open(agent)
    await ag.sync()
    const gu = await open(guest)
    await gu.join(attested(guest, 'acct:guest'))
    // The owner's phone signs in for the owner account
    const ph = await open(phone)
    await ph.join(attested(phone, 'acct:owner'))
    await keysOut(a)
    for (const s of [ag, gu, ph]) await s.sync()
    expect(ag.topic('notes')).toEqual([{ text: 'ours' }])
    expect(gu.topic('notes')).toEqual([{ text: 'ours' }])
    expect(ph.topic('diary')).toEqual([{ text: 'mine' }])
    expect(ag.topic('diary')).toEqual([])
    expect(ag.session.getGroupKey(personal, 1)).toBeNull()
    expect(gu.session.getGroupKey(personal, 1)).toBeNull()
    // Not entitled is not waiting: the agent and the guest are not stuck on the personal group
    expect(ag.status.awaitingKeys).toBe(false)
    expect(gu.status.awaitingKeys).toBe(false)
    expect(ag.status.missingKeys).toEqual([])
    expect(gu.status.missingKeys).toEqual([])
    await expect(gu.write('diary', 'add', { text: 'intrude' })).rejects.toMatchObject({ code: 'GROUP_NOT_HELD' })
    // An agent (an admin, not governing) may not key the personal group
    const rotated = await ag.session.submitAuthority([{ relation: 'group_epoch', ...(await import('./log-session.js')).groupEpoch(personal, new Uint8Array(32), 2) }])
    expect(rotated).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })

    // Removing the phone rotates the personal group (the owner holds it) and the shared one
    await a.removeMember(phone.publicKeyHex)
    const at = a.session.authority!.latest().registers
    expect(at.groups.get(personal)!.currentEpoch).toBe(2)
    expect(at.groups.get(shared)!.currentEpoch).toBe(2)
    expect(at.staleGroups.size).toBe(0)

    // A grant lets the guest's account in: it gets every epoch of the personal group
    await a.grant({ subject: 'acct:acct:guest', role: 'reader', target: `keys:${personal}` })
    await keysOut(a) // once the grant is final
    await gu.sync()
    expect(gu.topic('diary')).toEqual([{ text: 'mine' }])
    // Revoked again: the group rotates (granting did not), and the guest's later diary is closed to it
    await a.revokeGrant({ subject: 'acct:acct:guest', role: 'reader', target: `keys:${personal}` })
    expect(a.session.authority!.latest().registers.groups.get(personal)!.currentEpoch).toBe(3)
    await (await a.write('diary', 'add', { text: 'after' })).finalized()
    await gu.sync()
    expect(gu.session.getGroupKey(personal, 3)).toBeNull()
    expect(gu.status.awaitingKeys).toBe(false)
    expect(gu.topic('diary')).toEqual([{ text: 'mine' }])
    for (const s of [a, ag, gu, ph]) await s.close()
    void genesis
  }, 60_000)

  it('an agent that creates the log for a person leaves the owner-only group unkeyed; the owner device keys it on its first sync', async () => {
    const agent = createLogIdentity()
    const { personal, shared, sharedKey, open, attested } = await setupLog(agent, 'agent:maker', { keyPersonal: false, handOverTo: 'acct:owner' })
    const ag = await open(agent)
    ag.session.setGroupKey(shared, 1, sharedKey)
    await ag.sync()
    expect(ag.session.authority!.latest().registers.groups.has(personal)).toBe(false)
    await ag.submit({ updates: [{ topic: 'notes', command: 'add', input: { text: 'from the agent' } }] })
    await expect(ag.write('diary', 'add', { text: 'no' })).rejects.toMatchObject({ code: 'GROUP_NOT_HELD' })
    // The agent handed the page to the owner account at genesis: an admin, it does not govern
    expect(ag.isAdministrator()).toBe(false)
    expect(ag.can('admit')).toBe(true)
    // The owner account's device signs in
    const ownerDevice = createLogIdentity()
    const o = await open(ownerDevice)
    await o.join(attested(ownerDevice, 'acct:owner'))
    await ag.sync() // delivers the shared group
    await o.sync() // starts the personal group's first epoch
    expect(o.session.authority!.latest().registers.groups.get(personal)?.currentEpoch).toBe(1)
    expect(o.holdsGroup(personal)).toBe(true)
    await (await o.write('diary', 'add', { text: 'owner only' })).finalized()
    expect(o.topic('diary')).toEqual([{ text: 'owner only' }])
    await ag.sync()
    expect(ag.session.getGroupKey(personal, 1)).toBeNull()
    expect(ag.topic('diary')).toEqual([])
    expect(ag.status.awaitingKeys).toBe(false)
    await o.close()
    await ag.close()
  }, 60_000)
})
