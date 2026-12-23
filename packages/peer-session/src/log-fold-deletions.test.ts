import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { LogService, LogSession, createLog, createLogIdentity } from './log-session.js'

const COUNTER = `
export default {
  reduce(state, tx) { return { ok: true, state: { n: (state?.n ?? 0) + (tx.payload?.delta ?? 1) } } },
  query(state) { return state },
}
`

// Another tab deletes in the same store. A session learns of it once as it starts to fold, not with
// each reducer call: a read waits behind the store's writes.
it('a fold looks once at what was deleted, before its first reducer call', async context => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }] })
  const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas: setupCas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const module = await setupCas.put(new TextEncoder().encode(COUNTER), [], 'public')
  await setup.publishContent([module])
  expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module: `cas:sha256-${module}`, initialState: { n: 0 } })).ok).toBe(true)
  await setup.close()

  const open = async (store: MemoryBytesStore, cas: ContentAddressedStore) => {
    const session = await LogApplicationSession.open({ genesis, identity: owner, host, store, cas, syncIntervalMs: 0, prefetch: false, checkpoints: { publishEvery: 0 } })
    context.onTestFinished(() => session.close())
    await session.caughtUp()
    return session
  }
  const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
  const reader = await open(store, cas)
  const writerStore = new MemoryBytesStore()
  const writer = await open(writerStore, new ContentAddressedStore({ store: writerStore }))
  for (let i = 0; i < 10; i++) expect((await (await writer.write('counter', 'add', { delta: 1 })).materialized()).outcome).toBe('accepted')
  await writer.sync()

  const gone = await cas.put(new TextEncoder().encode('gone'), [], 'public')
  await new ContentAddressedStore({ store }).deleteNodes([gone], 'public')
  const before = cas.readCacheIdentity
  const looks = vi.spyOn(cas, 'observeSweeps')
  const invoke = Reflect.get(QuickJsSandbox.prototype, 'invoke'), knew: boolean[] = []
  vi.spyOn(QuickJsSandbox.prototype, 'invoke').mockImplementation(function (this: QuickJsSandbox, input) {
    if (input.cas === cas && input.method === 'reduce') knew.push(cas.readCacheIdentity !== before)
    return invoke.call(this, input)
  })
  context.onTestFinished(() => { vi.restoreAllMocks() })
  await reader.sync()
  await reader.caughtUp()
  expect(await reader.query('counter', null)).toEqual({ n: 10 })
  expect(knew.length).toBeGreaterThanOrEqual(10)
  expect(knew).not.toContain(false)
  expect(looks.mock.calls.length).toBeLessThan(10)
}, 60_000)
