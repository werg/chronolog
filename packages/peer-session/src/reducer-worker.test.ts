import { utf8 } from '@chronolog/canonical'
import { topicView } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it } from 'vitest'
import { createSourceReducerHost } from './test-reducer-host.js'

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
        cas, casPartition: 'public', readOnly: true,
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

it('runs a query in a worker though the log has other domains, and in process only one that asks for them', async () => {
  const host = createSourceReducerHost({ maxWorkers: 1 }), sandbox = host.sandbox({})
  try {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const ref = 'cas:sha256-' + await cas.put(utf8(`export default { query(state, input, ctx) {
      if (input === 'plain') return [state.n, typeof ctx.domain]
      try { return ctx.domain(input).topic('items') } catch (error) { return String(error.message) }
    } }`), [], 'public')
    const ask = async (payload: string, reads?: (hash: string) => void) => {
      const reply = await sandbox.invoke({
        imports: { 'app/reads': ref }, builtins: {}, moduleSpecifier: 'app/reads', exportName: 'default',
        method: 'query', logId: 'aa'.repeat(32), state: { n: 1 }, payload, topics: {}, domainLabel: 'public',
        domains: {
          catalog: { label: 'public', casPartition: 'public', topics: { items: { tea: 5 } } },
          vault: { label: 'secret', casPartition: 'private', forbidden: true, topics: {} },
        },
        cas, casPartition: 'public', readOnly: true, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 500_000, ...(reads === undefined ? {} : { onCasRead: reads }),
      })
      return reply.ok ? reply.value : reply
    }
    await expect.poll(() => host.workersReady, { timeout: 30_000 }).toBe(true)
    const calls = () => { const { workerCalls, inProcessCalls } = host.poolStats(); return [workerCalls, inProcessCalls] }
    expect([await ask('plain'), calls()]).toEqual([[1, 'function'], [1, 0]])
    // The program catches what it is told, and still gets the domain
    expect([await ask('catalog'), calls()]).toEqual([{ tea: 5 }, [2, 1]])
    expect([await ask('vault'), await ask('nowhere')]).toEqual(['DOMAIN_READ_FORBIDDEN:vault', 'UNKNOWN_DOMAIN:nowhere'])
    expect([await ask('plain'), calls()]).toEqual([[1, 'function'], [5, 3]])
  } finally { sandbox.dispose(); await host.close() }
}, 60_000)
