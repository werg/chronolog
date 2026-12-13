import { describe, expect, it } from 'vitest'
import { BuiltinRuntime, QuickJsSandbox, seedStandardModules, type BuiltinProvider } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver } from 'chronolog-db'
import { SQLITE_PROVIDER_ID } from './builtin-providers.js'
import { LogApplicationSession } from './log-application.js'
import { LogService, LogSession, createLog, createLogIdentity } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 })

function countingSqlite(): { provider: BuiltinProvider<'chronolog:sqlite'>; loads: () => number } {
  let loads = 0
  return {
    loads: () => loads,
    provider: { builtin: 'chronolog:sqlite', id: SQLITE_PROVIDER_ID, label: 'SQLite', async load() { loads++; return createSqliteCasDriver() } },
  }
}

/** A public page log with one topic bound to a standard module. */
async function page(module: 'chronolog/sql' | 'chronolog/crdt', service?: ConstructorParameters<typeof LogService>[0]) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), ...service })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { settlement: quickFinality(host), creator: owner, domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['t'] }] })
  const store = new MemoryBytesStore()
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas: new ContentAddressedStore({ store }), sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const imports = await seedStandardModules(new ContentAddressedStore({ store }))
  expect((await setup.bindTopic({ domain: 'app', topic: 't', module: imports[module]!, ...(module === 'chronolog/crdt' ? { exportName: 'pnCounter' } : {}), imports })).ok).toBe(true)
  const open = async (builtins: BuiltinRuntime, options: { prefetch?: readonly string[] | false } = {}) => {
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, builtins, ...options })
    await app.sync()
    return app
  }
  return { open }
}

describe('heavy builtins of a page log', () => {
  it('a page whose programs use no SQL never loads SQLite', async () => {
    const { open } = await page('chronolog/crdt')
    const sqlite = countingSqlite()
    const builtins = new BuiltinRuntime({ providers: [sqlite.provider], schedule: work => work() })
    const app = await open(builtins)
    try {
      expect(app.builtins).toBe(builtins)
      const write = await app.write('t', 'increment', { command: 'increment', arguments: { amount: 2 } })
      expect(await write.finalized()).toMatchObject({ outcome: 'accepted' })
      expect(sqlite.loads()).toBe(0)
      expect(builtins.progress('chronolog:sqlite').phase).toBe('idle')
    } finally { await app.close() }
  }, 60_000)

  it('a SQL page loads SQLite once, when its fold needs it, with prefetching off, and every device folds the same state', async () => {
    const { open } = await page('chronolog/sql')
    const sqlite = countingSqlite()
    const builtins = new BuiltinRuntime({ providers: [sqlite.provider], prefetch: false })
    const a = await open(builtins)
    try {
      const migrate = await a.write('t', 'migrate', { command: 'migrate', arguments: { statements: ['CREATE TABLE s (v INTEGER)'] } })
      expect(await migrate.finalized()).toMatchObject({ outcome: 'accepted' })
      expect(sqlite.loads()).toBe(1)
      expect(builtins.state()).toEqual([expect.objectContaining({ key: 'chronolog:sqlite', reason: 'required', phase: 'ready' })])
      const other = countingSqlite()
      const b = await open(new BuiltinRuntime({ providers: [other.provider], schedule: work => work() }))
      try {
        expect(other.loads()).toBe(1)
        expect(b.revision.stateRoot).toBe(a.revision.stateRoot)
      } finally { await b.close() }
    } finally { await a.close() }
  }, 60_000)

  it('the service\'s boot answer and the page\'s option start loading code a page will use', async () => {
    const { open } = await page('chronolog/crdt', { prefetch: () => ['chronolog:sqlite'] })
    const served = countingSqlite()
    const builtins = new BuiltinRuntime({ providers: [served.provider], schedule: work => work() })
    const app = await open(builtins)
    try {
      // Started by the boot answer (no program here imports it)
      expect(served.loads()).toBe(1)
      expect(builtins.state()[0]).toMatchObject({ reason: 'explicit' })
      await builtins.load('chronolog:sqlite')
      expect(served.loads()).toBe(1)
    } finally { await app.close() }
    const quiet = countingSqlite()
    const off = await open(new BuiltinRuntime({ providers: [quiet.provider], schedule: work => work() }), { prefetch: false })
    try {
      expect(quiet.loads()).toBe(0)
    } finally { await off.close() }
  }, 60_000)
})
