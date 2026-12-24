import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { commandIdOf } from '@chronolog/kernel'
import { expect, it, type TestContext } from 'vitest'
import { LogApplicationSession, LogService, admitPrincipal, createLog, createLogIdentity, seedStandardModules } from './log-service.js'

/** Counts what it is told, and says by which id it knew each command. */
const COUNTER = `export default {
  reduce(state, tx) { return { ok: true, state: [...(state ?? []), { opId: tx.opId, operationId: tx.operationId, factId: tx.factId, from: tx.from ?? null }] }; },
  query(state) { return state ?? []; },
};`
const TOPICS = { list: ['crdt', 'orderedListComponent'], set: ['crdt', 'orSetComponent'], text: ['text', 'collaborativeTextComponent'], items: ['workflow', 'stateMachineComponent'], books: ['accounts', 'doubleEntryAccountsComponent'] } as const

async function opened(context: TestContext) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), ada = createLogIdentity(), ben = createLogIdentity()
  const genesis = await createLog(host, { creator: ada, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter', ...Object.keys(TOPICS)] }] })
  await admitPrincipal(host, genesis.logId, { admitter: ada, principalHex: ben.id, role: 'admin' })
  const open = async (identity: typeof ada) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const a = await open(ada), imports = await seedStandardModules(a.cas)
  expect((await a.session.bindTopic({ domain: 'app', topic: 'counter', module: `cas:sha256-${await a.cas.put(utf8(COUNTER), [], 'public')}`, imports: {} })).ok).toBe(true)
  for (const [topic, [name, exportName]] of Object.entries(TOPICS)) {
    expect((await a.session.bindTopic({ domain: 'app', topic, module: imports[`chronolog/${name}`]!, exportName, imports })).ok).toBe(true)
  }
  await a.sync()
  return { a, b: await open(ben) }
}
interface Seen { readonly opId: string; readonly operationId: string; readonly factId: string }

it('two people with one name for their requests, and one person with two writes under one, never get the same id for what they make', async context => {
  const { a, b } = await opened(context)
  // A session gives back the write it has under a name, so these come from below it, as another device of theirs or a client of its own sends them
  const write = async (app: LogApplicationSession, [first, ...more]: { topic: string; command: string; input: unknown }[]) => {
    const { entry, provisionalOutcome } = await app.session.authorCommand({ domain: 'app', ...first!, more, request: { id: 'same' } })
    expect(provisionalOutcome).toMatchObject({ status: 'accepted' })
    for (const each of [a, b, a]) await each.sync()
    return entry
  }
  await write(a, [{ topic: 'books', command: 'createAccount', input: { action: 'createAccount', id: 'house', allowNegative: true } }, { topic: 'books', command: 'createAccount', input: { action: 'createAccount', id: 'till' } }])
  // Each line is one thing made without a name of its own; the last write makes two of each
  const make = (n: string) => ([
    { topic: 'list', input: { action: 'insert', value: n } }, { topic: 'set', input: { action: 'add', value: 'x' } }, { topic: 'text', input: { action: 'insert', text: n } },
    { topic: 'items', input: { action: 'create', title: n } }, { topic: 'books', input: { action: 'grantAllowance', fromAccount: 'house', grantee: n, amount: 1 } },
    { topic: 'books', input: { action: 'hold', from: 'house', to: 'till', amount: 1 } },
  ] as const).map(u => ({ ...u, command: u.input.action }))
  const ops = [await write(a, make('one')), await write(b, make('one')), await write(b, make('two')), await write(a, [...make('three'), ...make('three')])]
  for (const app of [a, b]) {
    const state = (topic: string) => app.session.getEngine('app').getTopicState(topic) as Record<string, Record<string, unknown>>
    expect(Object.keys((state('list'))['nodes']!)).toHaveLength(5)
    expect((state('set'))['tags']!['x']).toHaveLength(5)
    expect(Object.keys((state('text'))['nodes']!)).toHaveLength(3 + 3 + 3 + 5 + 5)
    expect(Object.keys((state('items'))['items']!)).toHaveLength(5)
    expect(Object.keys((state('books'))['allowances']!)).toHaveLength(5)
    expect(Object.keys((state('books'))['holds']!)).toHaveLength(5)
  }
  // The app knows them by the same names
  const made = Object.keys(((a.session.getEngine('app').getTopicState('list') as { nodes: object }).nodes))
  expect(new Set(made)).toEqual(new Set([...ops.map(entry => commandIdOf(entry, 0)), commandIdOf(ops[3]!, 6)]))
})

it('a write asked for twice counts twice, its preview has its ids, and the app finds it by them', async context => {
  const { a } = await opened(context)
  const updates = [{ topic: 'counter', input: 1 }, { topic: 'counter', input: 1 }], submission = { operationId: 'plus', updates, content: [] }
  const preview = (await a.simulate(submission)).states['counter'] as Seen[]
  const op = await a.submit(submission)
  // This session would give back the write it has, so the second comes from below it, as from another device
  await a.session.authorCommand({ domain: 'app', topic: 'counter', command: 'update', input: 1, more: [{ topic: 'counter', command: 'update', input: 1 }], request: { id: 'plus' } })
  await a.sync()
  const seen = await a.query<Seen[]>('counter', null)
  expect(seen).toHaveLength(4)
  expect(seen.map(s => s.opId)).toEqual([...op.commandIds, ...op.commandIds])
  expect(preview.map(s => s.opId)).toEqual(op.commandIds)
  expect(new Set(op.commandIds).size).toBe(2)
  expect(seen.map(s => s.operationId)).toEqual(['plus', 'plus', 'plus', 'plus'])
  // Which write it was says the entry's id
  expect(new Set(seen.map(s => s.factId)).size).toBe(2)
  const alone = await a.submit({ updates: [{ topic: 'counter', input: 2 }] })
  for (const id of alone.commandIds) expect((await a.operations.get(id))?.id).toBe(alone.id)
})

/** Sends what it is told to, and keeps it with the id it had, as programs that staged for others used to. */
const SENDER = `export default {
  reduce(state, tx) {
    const { send = [] } = tx.payload;
    if (send.length === 0) return { ok: true, state: { ...state, harmless: (state?.harmless ?? 0) + 1 } };
    const by = Object.fromEntries(send.map(a => [a.topic, a.commands]));
    return { ok: true, state: { ...state, staged: { opId: tx.opId, topics: by }, driveOutput: { opId: tx.opId, commands: by.drive } }, applies: send };
  },
  query(state) { return state; },
};`

it('what a write sent to other topics is applied with it and never again: not by somebody else under its name, nor by its author, nor behind something harmless', async context => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), ada = createLogIdentity(), ben = createLogIdentity()
  const genesis = await createLog(host, { creator: ada, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['sender', 'other', 'drive', 'db', 'repo', 'packages'] }] })
  await admitPrincipal(host, genesis.logId, { admitter: ada, principalHex: ben.id, role: 'admin' })
  const open = async (identity: typeof ada) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const a = await open(ada), imports = await seedStandardModules(a.cas), sender = `cas:sha256-${await a.cas.put(utf8(SENDER), [], 'public')}`
  for (const topic of ['sender', 'other']) expect((await a.session.bindTopic({ domain: 'app', topic, module: sender, imports: {} })).ok).toBe(true)
  const config = { takesFrom: ['sender'] }
  expect((await a.session.bindTopic({ domain: 'app', topic: 'drive', module: imports['chronolog/vfs']!, imports, config })).ok).toBe(true)
  expect((await a.session.bindTopic({ domain: 'app', topic: 'db', module: imports['chronolog/sql']!, imports, config })).ok).toBe(true)
  expect((await a.session.bindTopic({ domain: 'app', topic: 'repo', module: imports['chronolog/source']!, exportName: 'sourceRepo', imports, config })).ok).toBe(true)
  expect((await a.session.bindTopic({ domain: 'app', topic: 'packages', module: imports['chronolog/registry']!, exportName: 'packageRegistry', imports, config: { ...config, releaseTopic: 'sender' } })).ok).toBe(true)
  await a.sync()
  const b = await open(ben)
  const migrated = await a.submit({ updates: [{ topic: 'db', input: { command: 'migrate', arguments: { statements: ['CREATE TABLE t (v INTEGER)'] } } }] })
  expect(await migrated.materialized()).toMatchObject({ outcome: 'accepted' })
  const made = await a.cas.put(utf8('export default {}'), [], 'public'), pkgRef = `cas:sha256-${made}`
  await a.session.publishContent([made])
  const sent: Record<string, { command: string; arguments: Record<string, unknown> }[]> = {
    drive: [{ command: 'writeFile', arguments: { path: '/from-sender', text: 'x' } }], db: [{ command: 'exec', arguments: { statements: ['INSERT INTO t VALUES (1)'] } }],
    repo: [{ command: 'setDefaultBranch', arguments: { branch: 'trunk' } }], packages: [{ command: 'publish', arguments: { name: 'std/x', version: '1.0.0', pkgRef } }],
  }
  const targets = Object.keys(sent), all = targets.map(topic => ({ topic, commands: sent[topic]! }))
  interface Part { readonly topic: string; readonly command: string; readonly input: unknown }
  const write = async (app: LogApplicationSession, [first, ...more]: Part[], id: string) => {
    const { provisionalOutcome } = await app.session.authorCommand({ domain: 'app', ...first!, more, request: { id } }), engine = app.session.getEngine('app')
    await app.sync()
    const parts = [first!, ...more].map((_, i) => engine.getOutcome(provisionalOutcome!.factId, i)?.reason)
    return { status: provisionalOutcome!.status, reason: parts.find(r => r !== undefined && r !== 'ATOMIC_FACT_ROLLED_BACK') }
  }
  const send = (topic: string, what: unknown): Part => ({ topic, command: 'send', input: { send: what } })
  expect(await write(a, [send('sender', all)], 'once')).toEqual({ status: 'accepted', reason: undefined })
  await b.sync()
  const state = async (app: LogApplicationSession) => {
    const view = await app.readView()
    try { return JSON.stringify(targets.map(topic => view.topic(topic) ?? null)) } finally { view.release() }
  }
  const after = await state(a)
  expect(await a.query('packages', { query: 'resolve', arguments: { name: 'std/x', version: '1.0.0' } })).toMatchObject({ pkgRef })
  expect(await a.query('drive', { query: 'stat', arguments: { path: '/from-sender' } })).toMatchObject({ size: 1 })
  expect(await state(b)).toBe(after)
  // Where a program sends commands of its own, no other topic's program may, unless the target's binding names it
  for (const app of [a, b]) for (const topic of targets) {
    expect(await write(app, [send('other', [{ topic, commands: sent[topic] }])], 'once')).toMatchObject({ status: 'rejected', reason: `APPLY_NOT_TAKEN:${topic}: from other` })
    for (const input of [{ topic: 'sender' }, { topic: 'sender', commands: sent[topic] }, { command: 'applyFrom', arguments: { topic: 'sender', commands: sent[topic] } }, { action: 'applyFrom', topic: 'sender', commands: sent[topic] }]) {
      const again: Part = { topic, command: 'command' in input || 'action' in input ? 'write' : 'applyFrom', input }
      for (const parts of [[again], [send('sender', []), again], [again, send('sender', [])]]) {
        expect(await write(app, parts, 'once'), JSON.stringify(parts)).toMatchObject({ status: 'rejected', reason: `APPLY_ONLY_BY_FOLD:${topic}` })
      }
    }
  }
  for (const app of [a, b, a]) await app.sync()
  for (const app of [a, b]) expect(await state(app)).toBe(after)
  // Something harmless of its own sends nothing on, though the old commands and their id still stand in its state
  expect(await write(b, [send('sender', [])], 'once')).toMatchObject({ status: 'accepted' })
  expect(await state(b)).toBe(after)
}, 60_000)
