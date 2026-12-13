import { describe, expect, it } from 'vitest'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore, putPackageDag } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { LogService, LogSession, createLog, createLogIdentity } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 })

/** A topic that stages writes for others in the same operation (as a machine command does). */
const STAGER = `export default {
  reduce(state, tx) { return { ok: true, state: { staged: { opId: tx.opId, topics: tx.payload.arguments.topics } } }; },
  query(state) { return state; },
};`

describe('chronolog/sql applyFrom', () => {
  it("applies the writes another topic staged for this operation, all or none, as the author's", async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { settlement: quickFinality(host), creator: owner, domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['db', 'stage'] }] })
    const store = new MemoryBytesStore()
    const cas = new ContentAddressedStore({ store })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
    await setup.bootFromHost()
    const imports = await seedStandardModules(cas)
    const stager = await putPackageDag(cas, { name: 'test/stager', version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': STAGER }, exports: { '.': 'index.mjs' }, builtins: [] }, 'public')
    expect((await setup.bindTopic({ domain: 'app', topic: 'db', module: imports['chronolog/sql']!, imports })).ok).toBe(true)
    expect((await setup.bindTopic({ domain: 'app', topic: 'stage', module: stager.ref, imports })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store, syncIntervalMs: 0 })
    try {
      const migrate = await app.write('db', 'migrate', { command: 'migrate', arguments: { statements: ['CREATE TABLE t (v INTEGER)'] } })
      expect(await migrate.finalized()).toMatchObject({ outcome: 'accepted' })
      const both = (topics: unknown) => app.submit({ updates: [
        { topic: 'stage', input: { command: 'stage', arguments: { topics } } },
        { topic: 'db', input: { command: 'applyFrom', arguments: { topic: 'stage' } } },
      ] })
      const ok = await both({ db: [{ command: 'exec', arguments: { statements: [{ sql: 'INSERT INTO t VALUES (?)', params: [1] }, { sql: 'INSERT INTO t VALUES (?)', params: [2] }] } }] })
      await app.sync()
      expect(await ok.finalized()).toMatchObject({ outcome: 'accepted' })
      const rows = async () => (await app.query<{ rows: unknown[][] }>('db', { query: 'sql', arguments: { sql: 'SELECT v FROM t ORDER BY v' } })).rows
      expect(await rows()).toEqual([[1], [2]])
      // A failing staged write rejects the whole operation: the stage too
      const bad = await both({ db: [{ command: 'exec', arguments: { statements: ['INSERT INTO t VALUES (3)', 'INSERT INTO nope VALUES (4)'] } }] })
      await app.sync()
      expect(await bad.finalized()).toMatchObject({ outcome: 'rejected' })
      expect(await rows()).toEqual([[1], [2]])
      // Nothing staged for db: nothing to apply, a no-op
      const none = await both({})
      await app.sync()
      expect(await none.finalized()).toMatchObject({ outcome: 'accepted' })
      // Alone it applies nothing: what is staged belongs to another operation
      const alone = await app.write('db', 'applyFrom', { command: 'applyFrom', arguments: { topic: 'stage' } })
      await app.sync()
      expect(await alone.finalized()).toMatchObject({ outcome: 'rejected' })
      expect(await rows()).toEqual([[1], [2]])
    } finally { await app.close() }
  }, 120_000)
})
