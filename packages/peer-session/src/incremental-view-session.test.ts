import { describe, expect, it } from 'vitest'
import { IncrementalDatalogViews, vString, type RelationDelta } from '@chronolog/datalog'
import { MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService } from './log-session.js'

const VFS_DATALOG = `
relation dentry(Path, Ino, Hash) base proof_key(order-keyed: Path);
`

describe('views a device registers on its session', () => {
  it('tell their subscribers what changed', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner, creatorAccountId: 'alice',
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }],
    })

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

    expect(views.lookupJson('dentry', '/etc/motd')).toEqual([['/etc/motd', 'ino-7', 'sha256-abc']])

    unsub()
    await app.close()
  })
})
