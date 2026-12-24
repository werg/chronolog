import { describe, expect, it } from 'vitest'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, putPackageDag } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { LogService, LogSession, createLog, createLogIdentity } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly voterKeyHex: string } }) => notaryPolicy(service.info().voterKeyHex, { slackMs: SLACK_MS, intervalMs: 0 })

/** A topic that sends commands to others with its own (as a machine command does). */
const STAGER = `export default {
  reduce(state, tx) { return { ok: true, state: {}, applies: Object.entries(tx.payload.arguments.topics).map(([topic, commands]) => ({ topic, commands })) }; },
  query(state) { return state; },
};`

describe('chronolog/sql takes what another topic sends', () => {
  it("applies it with that write, all or none, as the author's, and nothing of it later", async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { finality: quickFinality(host), creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['db', 'stage'] }] })
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const imports = await seedStandardModules(cas)
    const stager = await putPackageDag(cas, { name: 'test/stager', version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': STAGER }, exports: { '.': 'index.mjs' }, builtins: [] }, 'public')
    expect((await setup.bindTopic({ domain: 'app', topic: 'db', module: imports['chronolog/sql']!, imports, config: { takesFrom: ['stage'] } })).ok).toBe(true)
    expect((await setup.bindTopic({ domain: 'app', topic: 'stage', module: stager.ref, imports })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0 })
    try {
      const migrate = await app.write('db', 'migrate', { command: 'migrate', arguments: { statements: ['CREATE TABLE t (v INTEGER)'] } })
      expect(await migrate.finalized()).toMatchObject({ outcome: 'accepted' })
      const both = (topics: unknown) => app.submit({ updates: [{ topic: 'stage', input: { command: 'stage', arguments: { topics } } }] })
      const ok = await both({ db: [{ command: 'exec', arguments: { statements: [{ sql: 'INSERT INTO t VALUES (?)', params: [1] }, { sql: 'INSERT INTO t VALUES (?)', params: [2] }] } }] })
      await app.sync()
      expect(await ok.finalized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
      const rows = async () => (await app.query<{ rows: unknown[][] }>('db', { query: 'sql', arguments: { sql: 'SELECT v FROM t ORDER BY v' } })).rows
      expect(await rows()).toEqual([[1], [2]])
      // A failing write rejects the whole operation: the stage too
      const bad = await both({ db: [{ command: 'exec', arguments: { statements: ['INSERT INTO t VALUES (3)', 'INSERT INTO nope VALUES (4)'] } }] })
      await app.sync()
      expect(await bad.finalized()).toMatchObject({ outcome: 'rejected' })
      expect(await rows()).toEqual([[1], [2]])
      // Nothing for db: nothing happens there
      const none = await both({})
      await app.sync()
      expect(await none.finalized()).toMatchObject({ outcome: 'accepted' })
      // Nobody asks for it by themselves, whichever way they name the command, nor behind something harmless
      const commands = [{ command: 'exec', arguments: { statements: ['INSERT INTO t VALUES (9)'] } }]
      const asks = [{ topic: 'db', command: 'applyFrom', input: { commands } }, { topic: 'db', input: { command: 'applyFrom', arguments: { commands } } }, { topic: 'db', command: 'exec', input: { action: 'applyFrom', commands } }]
      for (const ask of asks) {
        for (const updates of [[ask], [{ topic: 'stage', input: { command: 'stage', arguments: { topics: {} } } }, ask]]) {
          const op = await app.submit({ updates })
          await app.sync()
          expect(await op.finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'APPLY_ONLY_BY_FOLD:db' })
        }
      }
      expect(await rows()).toEqual([[1], [2]])
    } finally { await app.close() }
  }, 120_000)
})
