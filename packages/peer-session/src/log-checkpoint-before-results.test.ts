import { MemoryBytesStore, ContentAddressedStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { expect, it, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { LOG_CHECKPOINT_FORMAT, readsCheckpointFormat } from './log-session-checkpoint-format.js'
import { LogService, LogSession, createLog, createLogIdentity } from './log-session.js'

// This device writes what 0.2.11 wrote: the format before results, whose topics keep none.
vi.mock('./log-session-checkpoint-format.js', async original => ({
  ...await original<object>(), LOG_CHECKPOINT_FORMAT: 'chronolog-checkpoint/v3',
}))

const COUNTER = `export default {
  reduce(state) { return { ok: true, state: { n: ((state && state.n) || 0) + 1 } } },
  query(state) { return state }
}`

it('a reader starts from a checkpoint written before results, the only way in where its history was pruned', async () => {
  expect(LOG_CHECKPOINT_FORMAT).toBe('chronolog-checkpoint/v3')
  expect(readsCheckpointFormat('chronolog-checkpoint/v2')).toBe(false)
  const clock = { ms: Date.now() }, now = () => clock.ms
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now })
  const identity = createLogIdentity()
  const genesis = await createLog(service, {
    creator: identity, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['count'] }],
    finality: { signers: { roles: ['owner', 'admin'] }, slackMs: 1_000, intervalMs: 0 },
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'app', topic: 'count', module, initialState: { n: 0 } })).ok).toBe(true)
  const open = async (who = createLogIdentity(), store = new MemoryBytesStore()) =>
    LogApplicationSession.open({ genesis, identity: who, host: service, store, syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
  const owner = await open(identity)
  await owner.sync()
  for (let i = 0; i < 5; i++) await owner.write('count', 'add', { i })
  clock.ms += 3_000
  await owner.sync()
  await owner.sync()
  expect(await owner.publishCheckpoint()).toHaveLength(2)

  const store = new MemoryBytesStore(), who = createLogIdentity()
  let reader = await open(who, store)
  await reader.caughtUp()
  expect([...reader.checkpointNotes]).toEqual([])
  expect(reader.session.checkpointBaseOf('app')?.entryCount).toBe(5)
  expect(await reader.query('count', null)).toEqual({ n: 5 })
  // Its own stored base is of that format too, and read again
  await reader.close()
  reader = await open(who, store)
  expect(reader.session.checkpointBaseOf('app')?.entryCount).toBe(5)
  expect(await reader.query('count', null)).toEqual({ n: 5 })
  await Promise.all([reader.close(), owner.close(), setup.close()])
})
