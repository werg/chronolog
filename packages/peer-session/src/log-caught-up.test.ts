/**
 * What a device shows once `caughtUp()` or `sync()` returned: everything it held by then, whoever
 * brought it. A link gives it facts while the service is asked, and folding them takes its time.
 */
import { give, held } from './entries.fixture.js'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { describe, expect, it, onTestFinished, vi } from 'vitest'
import { LogApplicationSession, LogService, LogSession, createLog, createLogIdentity, notaryPolicy, type AuthoredEntry } from './index.js'

const PROGRAM = 'export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } }, query(s) { return s ?? [] } }'

/** A reader whose reductions wait for `step`, and a writer whose `facts` only a link brings it. */
async function page(writes: number, options: { readonly step: () => Promise<void> | void; readonly known?: boolean }) {
  const service = createLogIdentity(), owner = createLogIdentity(), clock = { t: 1_000_000 }, now = () => clock.t
  const host = new LogService({ identity: service, store: new MemoryBytesStore(), now, autoAnchor: false })
  const genesis = await createLog(host, { creator: owner, createdAtMs: clock.t, finality: notaryPolicy(service.publicKeyHex), domains: [{ domain: 'app', isDefaultDomain: true, topics: ['t'] }] })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const root = await cas.put(new TextEncoder().encode(PROGRAM), [], 'public')
  await setup.publishContent([root])
  await setup.bindTopic({ domain: 'app', topic: 't', module: `cas:sha256-${root}`, initialState: [] })
  await setup.close()
  const quick = new QuickJsSandbox(), holding = { on: false }
  const sandbox = new Proxy(quick, { get(_, key) {
    if (key === 'invoke') return async (...args: Parameters<QuickJsSandbox['invoke']>) => {
      if (holding.on && args[0].method === 'reduce') await options.step()
      return quick.invoke(...args)
    }
    const value = Reflect.get(quick, key) as unknown
    return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(quick) : value
  } })
  const open = async (own?: QuickJsSandbox) => {
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 }, ...(own !== undefined ? { sandbox: own } : {}) })
    onTestFinished(() => app.close())
    await app.caughtUp()
    return app
  }
  const reader = await open(sandbox), writer = await open()
  if (options.known !== true) writer.setOnline(false)
  const facts: AuthoredEntry[] = [], ids: string[] = []
  for (let i = 0; i < writes; i++) {
    clock.t += 5
    const { id } = await writer.write('t', 'add', i)
    ids.push(id)
    facts.push(held(writer.session, 'app', id)!)
  }
  if (options.known === true) await writer.sync()
  holding.on = true
  return { reader, facts, ids, shown: () => reader.query<number[]>('t', null) }
}
const gate = () => { let go!: () => void; const open = new Promise<void>(resolve => { go = resolve }); return { open, go } }

describe('what a link brought is shown', () => {
  it.each((['caughtUp', 'sync'] as const).flatMap(call => [[call, 'before the sync', true], [call, 'before the sync, and only by the link', false], [call, 'once the sync has pulled', false]] as const))('once %s returned, though its fold takes longer than the sync: brought %s', async (call, when, known) => {
    const fold = gate()
    let folding = false
    const p = await page(2, { known, step: () => { folding = true; return fold.open } }), { session } = p.reader
    const deliver = async () => {
      void give(session, 'app', p.facts)
      await vi.waitFor(() => { expect(folding).toBe(true) })
    }
    if (when === 'once the sync has pulled') {
      const sync = session.syncWithHost.bind(session)
      session.syncWithHost = async (...args) => { const res = await sync(...args); await deliver(); return res }
    } else await deliver()
    let returned = false
    const caught = p.reader[call]().then(() => { returned = true })
    await vi.waitFor(() => { expect(folding).toBe(true) })
    await new Promise(resolve => { setTimeout(resolve, 300) })
    expect(returned).toBe(false)
    fold.go()
    await caught
    expect(await p.shown()).toEqual([0, 1])
    expect((await p.reader.readView()).topic('t')).toEqual([0, 1])
  }, 30_000)

  it('a fold that cannot go on is not waited for: the status names what it stopped at', async () => {
    const p = await page(2, { step: () => { throw new Error('THE_SANDBOX_IS_GONE') } })
    const delivered = give(p.reader.session, 'app', p.facts)
    await p.reader.caughtUp()
    await delivered
    expect(p.reader.status.interruptedFolds).toMatchObject([{ domain: 'app', reason: 'host-fault', factId: p.ids[0] }])
    expect(await p.shown()).toEqual([])
  }, 30_000)

  it.each(['in order', 'the first one late'] as const)('offline too, and while more keeps arriving without a pause: %s', async order => {
    const total = 300
    let next = 3, reader: LogApplicationSession | null = null, facts: readonly AuthoredEntry[] = []
    const p = await page(total, { step: async () => {
      // One more fact at each step, before the fold can end
      if (reader !== null && next < total) void give(reader.session, 'app', [facts[next++]!])
      await new Promise(resolve => { setTimeout(resolve, 3) })
    } })
    if (order !== 'in order') await give(p.reader.session, 'app', [p.facts[1]!])
    // The wait for the folds alone: a pull from the service ends with its fold at rest
    p.reader.setOnline(false)
    reader = p.reader
    facts = p.facts
    void give(reader.session, 'app', facts.slice(0, 3))
    await vi.waitFor(() => { expect(next).toBeGreaterThan(4) })
    const held = p.ids.filter(id => p.reader.session.knownFact('app', id) !== undefined).length
    await reader.caughtUp()
    const shown = await p.shown()
    expect(held).toBeGreaterThanOrEqual(3)
    expect(shown.slice(0, held)).toEqual(Array.from({ length: held }, (_, i) => i))
    expect(next).toBeLessThan(total)
    reader = null
  }, 60_000)
})
