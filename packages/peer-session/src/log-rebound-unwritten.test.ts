import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it } from 'vitest'
import { stateRootOf } from './domain-tree.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { createLog, createLogIdentity, LogSession } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { createInProcessSandbox } from '@chronolog/materializer'
const src = (by: number) => utf8(`export default { reduce(state, tx) { return { ok: true, state: { n: (state?.n ?? 0) + ${by} } } }, query(s) { return s } }`)
it('a topic rebound before its first write is the same on a device that saw both and on one that comes later', async () => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner })
  const open = async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const s = await LogSession.open({ logId: genesis.logId, identity: owner, orderingKey: orderingKeyOf(owner), host, genesis, modules: { cas, sandbox: createInProcessSandbox() } })
    await s.bootFromHost(); await s.syncWithHost(); return { s, cas }
  }
  const a = await open(), put = async (n: number) => `cas:sha256-${await a.cas.put(src(n), [], 'public')}`
  expect(await a.s.bindTopic({ topic: 't', module: await put(1), initialState: { n: 1 } })).toMatchObject({ ok: true })
  expect(await a.s.rebindTopic({ topic: 't', module: await put(2), initialState: { n: 0 } })).toMatchObject({ ok: true })
  await a.s.syncWithHost()
  const b = await open()
  expect([a, b].map(x => x.s.getEngine().getTopicState('t'))).toEqual([{ n: 1 }, { n: 1 }])
  expect(stateRootOf(a.s.getEngine())).toBe(stateRootOf(b.s.getEngine()))
}, 60_000)
