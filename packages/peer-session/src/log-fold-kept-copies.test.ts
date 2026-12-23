import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { DomainFoldEngine } from '@chronolog/kernel'
import { describe, expect, it, vi } from 'vitest'
import { stateRootOf } from './domain-tree.js'
import { LogApplicationSession } from './log-application.js'
import { LogService, LogSession, createLog, createLogIdentity } from './log-session.js'

const COUNTER = `
export default {
  reduce(state, tx) {
    const cur = state && typeof state === 'object' ? state : { n: 0 }
    return { ok: true, state: { n: cur.n + (tx.payload?.delta ?? 1) } }
  },
  query(state) { return state },
}
`

// A rebuild keeps copies of its live engine every LIVE_KEEP_EVERY (8) facts and the last
// LIVE_KEPT_COPIES (8) of them, plus one every LIVE_SPARSE_EVERY (128) facts over the last
// LIVE_SPARSE_SPAN (512): at most 4 more. A copy costs O(facts folded) (the engine's outcomes), so
// a refold from the start over N facts must not copy N / 8 times only to keep 12 (quadratic time,
// and every copy held until the rebuild ends).
describe('kept live-fold copies on a refold from the start', () => {
  it('copies the live engine only where a copy is kept, and folds to the writer\'s state', async context => {
    const t = { now: 1_700_000_000_000 }
    const now = () => t.now
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
    const owner = createLogIdentity()
    const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }] })
    const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas: setupCas, sandbox: new QuickJsSandbox() }, now })
    await setup.bootFromHost()
    const ref = `cas:sha256-${await setupCas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
    await setup.publishContent([ref.slice('cas:sha256-'.length)])
    expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module: ref, initialState: { n: 0 } })).ok).toBe(true)
    await setup.close()

    const writer = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false, checkpoints: { publishEvery: 0 }, now })
    context.onTestFinished(() => writer.close())
    await writer.caughtUp()
    const N = 320
    for (let i = 0; i < N; i++) {
      t.now += 5
      expect((await (await writer.write('counter', 'add', { delta: 1 })).materialized()).outcome).toBe('accepted')
    }
    await writer.sync()
    const expectedRoot = stateRootOf(writer.session.getEngine('app'))

    // A replica that starts from nothing (no checkpoint, no kept fold) folds all N facts from the start
    const clone = vi.spyOn(DomainFoldEngine.prototype, 'clone')
    context.onTestFinished(() => clone.mockRestore())
    const reader = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false, checkpoints: { trust: 'none', publishEvery: 0 }, now })
    context.onTestFinished(() => reader.close())
    await reader.caughtUp()
    expect(await reader.query('counter', null)).toEqual({ n: N })
    expect(stateRootOf(reader.session.getEngine('app'))).toBe(expectedRoot)
    // The 8 dense copies, the sparse ones (here 2: at 128 and 256, which no dense copy covers) and a
    // copy per rebuild to start the live fold from: 24 before the sparse copies, so 28 bounds it by
    // construction (at most 4 sparse). Copying every 8 facts would be N / 8 = 40 copies and more
    expect(clone.mock.calls.length).toBeLessThanOrEqual(28)
    expect(clone.mock.calls.length).toBeGreaterThan(0)
  }, 60_000)
})
