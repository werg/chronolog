import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { IncrementalDatalogViews, vString, type RelationDelta } from '@chronolog/datalog'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'

const READER_MODULE = `
export default {
  reduce(state, tx, ctx) {
    const cur = state && typeof state === 'object' ? state : { resolved: [] };
    const path = String(tx.payload?.path ?? '');
    const lookedUp = ctx.importLocalView('vfs', 'dentry', path);
    return {
      ok: true,
      state: {
        resolved: [...cur.resolved, { path, entry: lookedUp ?? null, opId: tx.opId }],
      },
    };
  },
  query(state) {
    return state ?? { resolved: [] };
  },
};
`

const VFS_DATALOG = `
relation dentry(Path, Ino, Hash) base proof_key(order-keyed: Path);
`

describe('Phase 4B: IncrementalDatalogViews wired into LogApplicationSession + QuickJsSandbox importLocalView', () => {
  it('fires subscribeView deltas for registered views, and refuses durable reducers reading them', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity({ accountId: 'alice' })
    const genesis = await createLog(host, {
      creator: owner,
      domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['reader'], order: 'arrival' }],
    })

    const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sandbox = new QuickJsSandbox()
    const modHash = await setupCas.put(utf8(READER_MODULE), [], 'public')
    const modRef = `cas:sha256-${modHash}`
    const setup = new LogSession({
      logId: genesis.logId,
      identity: owner,
      host,
      domains: genesis.domains,
      modules: { cas: setupCas, sandbox },
    })
    await setup.bootFromHost()
    expect((await setup.bindTopic({
      domain: 'app',
      topic: 'reader',
      module: modRef,
      imports: { 'app/reader': modRef },
      initialState: { resolved: [] },
    })).ok).toBe(true)

    const app = await LogApplicationSession.open({
      genesis,
      identity: owner,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
    })
    await app.sync()

    const views = new IncrementalDatalogViews(VFS_DATALOG, { cas: app.cas })
    app.registerViewEngine('vfs', views)
    const deltas: RelationDelta[] = []
    const unsub = app.subscribeView('vfs', 'dentry', d => deltas.push(d))

    await views.applyDelta({
      inserts: {
        dentry: [[vString('/etc/motd'), vString('ino-7'), vString('sha256-abc')]],
      },
    })
    expect(deltas).toHaveLength(1)
    expect(deltas[0]!.added).toHaveLength(1)

    // What this device registered is local: a durable reducer reading it would make each replica
    // fold its own state, so it is refused
    expect(views.lookupJson('dentry', '/etc/motd')).toEqual([['/etc/motd', 'ino-7', 'sha256-abc']])
    const result = await app.submit({ updates: [{ topic: 'reader', input: { path: '/etc/motd' } }] })
    expect((await result.materialized()).rejectionCode).toContain('LOCAL_VIEW_IN_DURABLE_REDUCE')
    expect((app.topic('reader') as { resolved: readonly unknown[] }).resolved).toHaveLength(0)

    unsub()
    await app.close()
    sandbox.dispose()
  })
})
