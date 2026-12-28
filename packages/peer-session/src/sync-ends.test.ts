import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'

const pause = (ms: number) => new Promise<void>(resolve => { setTimeout(resolve, ms) })
const notes = `export default {
  reduce(state, tx) { return { ok: true, state: { list: [...state.list, tx.payload.arguments.n] } }; },
  query(state) { return state.list; },
};`

describe('sync', () => {
  it('ends with what was written before it, however much is written meanwhile', async () => {
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), identity = createLogIdentity()
    const genesis = await createLog(service, { creator: identity })
    // The service takes entries more slowly than they are written
    const slow = new Proxy(service, { get: (target, name) => {
      const value: unknown = Reflect.get(target, name)
      if (typeof value !== 'function') return value
      const call = (...args: unknown[]): unknown => Reflect.apply(value, target, args)
      return name === 'submitEntries' ? async (...args: unknown[]) => { await pause(20); return call(...args) } : call
    } })
    const open = (host: LogService) => LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    const app = await open(slow), other = await open(service)
    let writing = true
    try {
      await app.sync()
      const module = 'cas:sha256-' + await app.cas.put(utf8(notes), [], 'public')
      await app.bindTopic({ topic: 'notes', module, initialState: { list: [] } })
      const write = (n: number) => app.submit({ updates: [{ topic: 'notes', command: 'add', input: { command: 'add', arguments: { n } } }] })
      const all = (async () => {
        let n = 0
        for (; writing && n < 300; n++) { await write(n); void app.sync(); await pause(5) }
        return n
      })()
      await pause(100)
      await write(-1)
      await app.sync()
      writing = false
      expect(await all).toBeLessThan(100)
      await other.sync()
      expect(await other.query<number[]>('notes', { query: 'list', arguments: {} })).toContain(-1)
    } finally { writing = false; await app.close(); await other.close() }
  })
})
