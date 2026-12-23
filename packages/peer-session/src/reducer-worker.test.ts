import { utf8 } from '@chronolog/canonical'
import { topicView } from '@chronolog/kernel'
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

it('sends a worker the topics a call reads, however many there are', async () => {
  const host = createSourceReducerHost()
  const sandbox = host.sandbox({})
  try {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ref = 'cas:sha256-' + await cas.put(utf8(`export default { query(state, input, ctx) {
      return [state.n, ...input.map(name => ctx.topic(name)?.n ?? null)]
    } }`), [], 'public')
    /** The topics whose state was taken for a call that reads `names`, and its answer. */
    const call = async (count: number, names: readonly string[], shift = 0) => {
      const values = new Map(Array.from({ length: count }, (_, i) => [`t${i}`, { n: i + shift }])), taken = new Set<string>(), noted = new Set<string>()
      const topics = topicView({
        size: values.size, has: name => values.has(name), names: () => values.keys(),
        raw: name => { taken.add(name); return values.get(name) }, note: name => { noted.add(name) },
      }, value => structuredClone(value))
      const reply = await sandbox.invoke({
        imports: { 'app/reads': ref }, builtins: {}, moduleSpecifier: 'app/reads', exportName: 'default',
        method: 'query', logId: 'aa'.repeat(32), state: { n: -1 }, payload: names, topics: topics as never,
        cas, casPartition: 'public', readOnly: true, publicOnly: false, executionState: null,
        maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 500_000,
      })
      return { value: reply.ok ? reply.value : reply, taken: [...taken].sort(), noted: [...noted].sort() }
    }
    expect(await call(10_000, ['t7', 't9000', 'none'])).toEqual({ value: [-1, 7, 9000, null], taken: ['none', 't7', 't9000'], noted: ['none', 't7', 't9000'] })
    // What it read is sent along with the next call, as it is by then; what that one reads is asked for
    expect(await call(10_000, ['t7', 't8'], 1)).toEqual({ value: [-1, 8, 9], taken: ['none', 't7', 't8', 't9000'], noted: ['t7', 't8'] })
    expect(await call(3, ['t2', 't7'])).toMatchObject({ value: [-1, 2, null], noted: ['t2', 't7'] })
    expect(host.degraded).toBe(false)
  } finally { sandbox.dispose(); await host.close() }
}, 60_000)
