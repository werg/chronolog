import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it } from 'vitest'
import { createSourceReducerHost } from './test-reducer-host.js'
// Calls before the workers start run in process: the in-process sandbox registers with the materializer
import '@chronolog/materializer'

it('serves the same query before and after the deferred reducer workers start', async () => {
  const host = createSourceReducerHost({ deferStart: true })
  const sandbox = host.sandbox({})
  try {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ref = 'cas:sha256-' + await cas.put(utf8('export default { query(state) { return state.count } }'), [], 'public')
    const query = () => sandbox.invoke({
      imports: { 'app/counter': ref }, builtins: {}, moduleSpecifier: 'app/counter', exportName: 'default',
      method: 'query', logId: 'aa'.repeat(32), state: { count: 3 }, payload: null, topics: {},
      cas, casPartition: 'public', readOnly: true, publicOnly: true, executionState: null,
      maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 500_000,
    })
    expect(await query()).toMatchObject({ ok: true, value: 3 })
    expect(host.started).toBe(false)
    expect(host.workersReady).toBe(false)
    host.start()
    expect(host.started).toBe(true)
    for (let i = 0; i < 2_000 && !host.workersReady; i++) await new Promise(resolve => setTimeout(resolve, 10))
    expect(host.workersReady).toBe(true)
    expect(await query()).toMatchObject({ ok: true, value: 3 })
    expect(host.degraded).toBe(false)
  } finally { sandbox.dispose(); await host.close() }
}, 30_000)
