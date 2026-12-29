// What runs processes is about 0.8 MB of code. A page that shows a topic whose binding may derive must not wait for it.
import { MemoryBytesStore, casRef, putBlobDag, putPackageDag } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { notaryPolicy } from './log-anchors.js'
import { LogService } from './log-service-runtime.js'
import { createLog, createLogIdentity } from './log-session.js'

const loaded = vi.hoisted(() => ({ times: 0 }))
vi.mock('@chronolog/materializer/derivation-table', async original => { loaded.times++; return original() })

const REDUCER = `export default {
  reduce(state, tx) { return { ok: true, state: (state ?? 0) + tx.payload.add } },
  query(state) { return state },
}`

describe('a binding that may derive', () => {
  it('loads what runs processes with its first run, not when the log opens', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const identity = createLogIdentity()
    const genesis = await createLog(host, { finality: notaryPolicy(host.info().voterId, { quietMs: 2_500, intervalMs: 0 }), creator: identity, creatorAccountId: 'owner' })
    const open = async (): Promise<LogApplicationSession> => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false })
      context.onTestFinished(() => app.close())
      await app.sync()
      return app
    }
    const app = await open()
    const module = await putPackageDag(app.cas, {
      name: 'test/may-derive', version: '1.0.0', runtime: 'esm-quickjs', files: { 'index.mjs': REDUCER }, exports: { '.': 'index.mjs' },
    }, 'public')
    // Nothing here runs it, so any content serves
    const descriptor = await putBlobDag(app.cas, new TextEncoder().encode('{}'), 'public')
    expect((await app.session.bindTopic({ topic: 'process', module: module.ref, imports: {}, config: { derive: { descriptors: [casRef(descriptor.hash)] } } })).ok).toBe(true)
    await app.sync()

    const other = await open()
    expect(other.session.domains.map(({ domain }) => domain)).toContain('/')
    expect(loaded.times).toBe(0)

    await other.submit({ updates: [{ topic: 'process', command: 'add', input: { add: 2 } }] })
    expect(loaded.times).toBe(1)
    expect(await other.session.query('process', {})).toBe(2)
  })
})
