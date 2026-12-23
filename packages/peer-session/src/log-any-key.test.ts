// Data may have any key, `constructor` and `__proto__` too: a file or a person can be called that. A
// write that has one reaches the service and every device, and a checkpoint keeps it in the state.
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { expect, it, onTestFinished } from 'vitest'
import { stateRootOf } from './domain-tree.js'
import { LogApplicationSession, LogService, LogSession, createLog, createLogIdentity, notaryPolicy } from './index.js'
import { connectLogApplication, serveLogApplication } from './log-owner.js'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import { diffTableRows } from './sql-diff.js'

/** Keeps the write's input: in a list, and under its own keys in a map it copies as a careful program does. */
const PROGRAM = `export default {
  reduce(state, tx) {
    const role = tx.payload.role ?? null, inherited = [];
    for (const k in tx.payload) if (!Object.keys(tx.payload).includes(k)) inherited.push(k);
    return { ok: true, state: { list: [...(state?.list ?? []), tx.payload], byKey: { ...(state?.byKey ?? {}), ...tx.payload } },
      result: { input: tx.payload, role, inherited, plain: Object.keys(Object.prototype).length === 0 && ({}).role === undefined } };
  },
  query(state, input) { return input === null ? JSON.stringify(state) : { state, input, role: input.role ?? null, stateRole: state.byKey.role ?? null }; },
}`
const KEYS = ['constructor', '__proto__', 'prototype', 'toString', '$b', '$o', '']
const PROTO = JSON.parse('{"__proto__":{"role":"owner"},"a":{"__proto__":{"role":"owner"}}}') as Record<string, unknown>

/** No object in `value` shows a field it does not hold itself, and nothing was added to every object. */
function nothingInherited(value: unknown): void {
  expect(Object.keys(Object.prototype)).toEqual([])
  expect(({} as { role?: unknown }).role).toBeUndefined()
  if (value === null || typeof value !== 'object') return
  if (!Array.isArray(value) && !(value instanceof Map) && !(value instanceof Set) && !(value instanceof Uint8Array)) expect([Object.prototype, null]).toContain(Object.getPrototypeOf(value))
  for (const v of value instanceof Map ? value.values() : Object.values(value)) nothingInherited(v)
}

it('the wire keeps every key', () => {
  for (const key of KEYS) for (const text of [`{"${key}":1}`, `{"a":{"${key}":{"b":[{"${key}":"x"}]}},"${key}":null}`]) {
    const value = JSON.parse(text) as unknown, back = decodeLogWire(encodeLogWire(value))
    expect(JSON.stringify(back)).toBe(text)
    nothingInherited(back)
  }
})

it('rows with a column of any name are compared by their own values', () => {
  const row = (text: string) => JSON.parse(text) as Record<string, never>
  const table = (rows: string[]) => ({ columns: ['__proto__', 'v'], pkColumns: ['__proto__'], rows: rows.map(row) })
  const diff = diffTableRows('t', table(['{"__proto__":"a","v":1}', '{"__proto__":"b","v":1}']), table(['{"__proto__":"a","v":2}']))
  nothingInherited(diff)
  expect(JSON.stringify(diff!.updated.map(u => u.key))).toBe('[{"__proto__":"a"}]')
  expect(JSON.stringify(diff!.deleted)).toBe('[{"__proto__":"b","v":1}]')
})

async function page() {
  const service = createLogIdentity(), owner = createLogIdentity(), clock = { t: Date.now() }, now = () => clock.t
  const host = new LogService({ identity: service, store: new MemoryBytesStore(), now, autoAnchor: false })
  const genesis = await createLog(host, { creator: owner, finality: notaryPolicy(service.publicKeyHex, { slackMs: 1_000, intervalMs: 0 }), domains: [{ domain: 'app', isDefaultDomain: true, topics: ['t', 'db', 'constructor'] }] })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const imports = await seedStandardModules(cas), root = await cas.put(new TextEncoder().encode(PROGRAM), [], 'public')
  await setup.publishContent([root])
  for (const topic of ['t', 'constructor']) expect((await setup.bindTopic({ domain: 'app', topic, module: `cas:sha256-${root}`, initialState: null })).ok).toBe(true)
  expect((await setup.bindTopic({ domain: 'app', topic: 'db', module: imports['chronolog/sql']!, imports })).ok).toBe(true)
  await setup.close()
  const open = async (store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    onTestFinished(() => app.close())
    await app.caughtUp()
    return app
  }
  const settle = async (app: LogApplicationSession) => {
    await app.sync()
    for (let i = 0; i < 2; i++) { await host.anchor(); clock.t += 2_000; await host.anchor(); await app.caughtUp() }
  }
  return { open, settle, clock }
}

/** Reads `app`, a new device before the checkpoint, one that starts from it, and that one reopened: all the same. */
async function sameEverywhere(app: LogApplicationSession, open: Awaited<ReturnType<typeof page>>['open'], read: (device: LogApplicationSession) => Promise<unknown>): Promise<void> {
  const whole = async (device: LogApplicationSession) => {
    const said = [await read(device), await device.results('t'), await device.results('db'), device.topic('t')]
    nothingInherited(said)
    return JSON.stringify([said, stateRootOf(device.session.getEngine('app'))])
  }
  const said = await whole(app)
  expect(await whole(await open())).toBe(said)
  expect(await app.publishCheckpoint('app')).toHaveLength(1)
  const store = new MemoryBytesStore(), fresh = await open(store)
  expect(fresh.session.checkpointBaseOf('app')).toBeDefined()
  expect(await whole(fresh)).toBe(said)
  await fresh.close()
  expect(await whole(await open(store))).toBe(said)
}

it('a write with any key is held by the service, and new devices show it, from the genesis and from a checkpoint', async () => {
  const { open, settle, clock } = await page(), app = await open()
  const inputs = [...KEYS.map(key => JSON.parse(`{"${key}":{"${key}":1},"name":"x"}`) as object), PROTO]
  for (const input of inputs) { clock.t += 5; await app.write('t', 'put', input) }
  await settle(app)
  expect(app.status.syncError ?? null).toBeNull()
  expect(app.session.finality('app').finalCount).toBe(inputs.length)
  const shown = JSON.parse(await app.query('t', null)) as { list: object[] }
  expect(shown.list.map(v => canonicalJson(v as JsonValue))).toEqual(inputs.map(v => canonicalJson(v as JsonValue)))
  const results = (await app.results('t')).map(r => r.result as { role: unknown; inherited: unknown; plain: unknown })
  expect(results.map(r => [r.role, r.inherited, r.plain])).toEqual(inputs.map(() => [null, [], true]))
  const asked = await app.query<{ role: unknown; stateRole: unknown; input: unknown }>('t', PROTO)
  expect([asked.role, asked.stateRole, JSON.stringify(asked.input)]).toEqual([null, null, JSON.stringify(PROTO)])
  await sameEverywhere(app, open, async device => [await device.query('t', null), await device.query('t', PROTO)])
}, 120_000)

it('SQL takes JSON with any key, and columns of any name', async () => {
  const { open, settle, clock } = await page(), app = await open()
  await app.write('db', 'migrate', { command: 'migrate', arguments: { statements: ['CREATE TABLE t ("__proto__" TEXT PRIMARY KEY, "constructor" TEXT, j TEXT)'] } })
  clock.t += 5
  await app.write('db', 'exec', { command: 'exec', arguments: { statements: [{ sql: 'INSERT INTO t VALUES (?, ?, ?)', params: ['p', 'c', JSON.stringify(PROTO)] }] } })
  await settle(app)
  expect(app.session.finality('app').finalCount).toBe(2)
  const read = (device: LogApplicationSession) => device.query<{ columns: string[]; rows: unknown[][] }>('db', { query: 'sql', arguments: { sql: `SELECT "__proto__", "constructor", j, json_extract(j, '$.a') AS a, json_extract(j, '$.role') AS role FROM t` } })
  const { columns, rows } = await read(app)
  expect(columns).toEqual(['__proto__', 'constructor', 'j', 'a', 'role'])
  expect(rows).toEqual([['p', 'c', JSON.stringify(PROTO), JSON.stringify(PROTO.a), null]])
  await sameEverywhere(app, open, read)
}, 120_000)

it('a tab and a simulation take a topic of any name, and nobody has rights by an inherited name', async () => {
  const { open } = await page(), app = await open()
  await app.write('constructor', 'put', { a: 1 })
  const simulated = await app.simulate({ updates: [{ topic: 'constructor', command: 'put', input: { b: 2 } }] })
  expect(Object.keys(simulated.states)).toEqual(['constructor'])
  expect(simulated.states['constructor']).toMatchObject({ list: [{ a: 1 }, { b: 2 }] })

  const { port1, port2 } = new MessageChannel(), stop = serveLogApplication(app, port1)
  const tab = await connectLogApplication(port2)
  onTestFinished(() => { tab.close(); stop(); port1.close(); port2.close() })
  const view = await tab.readView(), own = await app.readView()
  onTestFinished(() => { view.release(); own.release() })
  for (const read of [tab, view]) {
    expect(read.topic('constructor')).toEqual(app.topic('constructor'))
    expect(read.topicLastOpId('constructor')).toBe(app.topicLastOpId('constructor'))
    expect(read.topic('toString')).toBeUndefined()
  }
  expect([tab.isMember(), tab.can('write'), view.can('write')]).toEqual([true, true, true])
  for (const key of KEYS) expect([key, app.isMember(key), tab.isMember(key), ...[app, own, tab, view].map(read => read.can('read', key))]).toEqual([key, ...Array<boolean>(6).fill(false)])
}, 120_000)
