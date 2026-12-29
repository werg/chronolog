/**
 * What a device that is online costs its service: the requests, by kind, that it makes while nothing happens, as somebody else writes, as it writes
 * itself, and as it comes back. What it reads may not grow with the number of domains, and nothing may be missed. The clock is simulated.
 */
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { DEFAULT_CHECKPOINT_QUIET_MS, LogApplicationSession } from './log-application.js'
import { groupEpoch, generateEpochKey, LOG_SERVICE_METHODS, LogSession, admitPrincipal, createLog, createLogIdentity, type LogServiceApi, type RelayedSignal } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { createInProcessSandbox } from '@chronolog/materializer'

const MINUTE = 60_000, HOUR = 60 * MINUTE, GROUP = 'ab'.repeat(32)
const LIST = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
/** What a device asks to learn what the service has. */
const READS = new Set(['boot', 'pullAfter', 'newsSince', 'certificatesAfter', 'entriesNamed', 'compareCopies', 'getLatestCheckpoint', 'watchSignals'])
const realTimeout = globalThis.setTimeout

afterEach(() => { vi.useRealTimers() })

/** A log with `count` public domains, or with these, each with a list. `owner` is on the counted connection, `writer` on another. */
async function page(domains: number | Readonly<Record<string, 'public' | 'private'>>) {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => Date.now() })
  const owner = createLogIdentity(), writer = createLogIdentity(), key = generateEpochKey()
  const kinds = typeof domains === 'number' ? Object.fromEntries(Array.from({ length: domains - 1 }, (_, i) => [`d${i + 1}`, 'public' as const])) : domains
  const genesis = await createLog(service, {
    creator: owner, initialGroups: [groupEpoch(GROUP, key)],
    settings: Object.fromEntries(Object.entries(kinds).map(([name, kind]) => [name, { readers: kind === 'public' ? kind : { group: GROUP } }])),
  })
  await admitPrincipal(service, genesis.logId, { admitter: owner, principalHex: writer.id, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), module = `cas:sha256-${await cas.put(utf8(LIST), [], 'public')}`
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, genesis, modules: { cas, sandbox: createInProcessSandbox() } })
  setup.setGroupKey(GROUP, key)
  await setup.bootFromHost()
  const topics = ['list', ...Object.keys(kinds).map(name => `${name}/list`)]
  for (const topic of topics) expect((await setup.bindTopic({ topic, module, initialState: [] })).ok).toBe(true)
  // Which the device would do some seconds after it opened, in time that isn't simulated
  await setup.carryInterpreter()
  await setup.close()

  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] })
  const pass = async (ms: number) => {
    const end = Date.now() + ms
    while (Date.now() < end) await vi.advanceTimersByTimeAsync(Math.min(1_000, end - Date.now()))
    await new Promise(resolve => { realTimeout(resolve, 20) })
    await vi.advanceTimersByTimeAsync(0)
  }
  /** Time passes until `work` is done. */
  const until = async <T>(work: Promise<T>): Promise<T> => {
    let over = false
    void work.catch(() => undefined).finally(() => { over = true })
    while (!over) { await new Promise(resolve => { realTimeout(resolve, 1) }); await vi.advanceTimersByTimeAsync(10) }
    return work
  }
  const asked: { readonly method: string; readonly domain: string }[] = [], watchers = new Map<(signal: RelayedSignal) => void, () => void>()
  /** `deaf`: what the service tells gets lost. `before`: what happens before a request is answered. */
  const line = { deaf: false, down: false, before: null as ((method: string) => unknown) | null }
  service.signalListener = (_logId, signal) => { for (const tell of [...watchers.keys()]) tell(signal) }
  const host = {
    ...Object.fromEntries(LOG_SERVICE_METHODS.map(method => [method, async (...args: unknown[]) => {
      asked.push({ method, domain: typeof args[1] === 'string' ? args[1] : '' })
      const answer: unknown = await (service[method] as (...a: unknown[]) => unknown).apply(service, args)
      await line.before?.(method)
      return answer
    }])),
    address: service.address,
    relaySignalFrame: (...args: Parameters<LogService['relaySignalFrame']>) => service.relaySignalFrame(...args),
    watchSignals: async (request: Parameters<LogService['authorizeSignalWatch']>[0], onSignals: (batch: { ring: string; cursor: number; signals: readonly RelayedSignal[] }) => void, signal: AbortSignal) => {
      if (line.down) throw new Error('offline')
      asked.push({ method: 'watchSignals', domain: '' })
      const first = await service.authorizeSignalWatch(request)
      onSignals(first)
      let drop!: () => void
      const over = new Promise<void>(resolve => { drop = resolve })
      const tell = (one: RelayedSignal) => {
        if (!line.deaf && one.from !== first.signerHex && (one.to === null || one.to === first.signerHex)) setTimeout(() => { onSignals({ ring: first.ring, cursor: Math.max(first.cursor, one.seq), signals: [one] }) }, 0)
      }
      watchers.set(tell, drop)
      signal.addEventListener('abort', drop, { once: true })
      await over
      watchers.delete(tell)
    },
  } as unknown as LogServiceApi
  const open = async (identity: typeof owner, via: LogServiceApi, store = new MemoryBytesStore()) => {
    const app = await until(LogApplicationSession.open({ genesis, identity, host: via, store }))
    app.session.setGroupKey(GROUP, key)
    await until(app.sync())
    return app
  }
  const store = new MemoryBytesStore()
  /** What the counted device reads and hands in while `work` is done and `ms` pass. */
  const during = async (ms: number, work: () => unknown = () => undefined) => {
    asked.length = 0
    await work()
    await pass(ms)
    const reads: Record<string, number> = {}
    for (const { method } of asked) if (READS.has(method)) reads[method] = (reads[method] ?? 0) + 1
    return { reads, pulled: asked.flatMap(a => a.method === 'pullAfter' ? [a.domain] : []), given: asked.filter(a => !READS.has(a.method)).length }
  }
  const settled = 2 * DEFAULT_CHECKPOINT_QUIET_MS + 20 * MINUTE
  return {
    service, topics, line, pass, until, during, settled,
    device: (who: 'owner' | 'writer' = 'owner') => open(who === 'owner' ? owner : writer, host, store),
    other: (who: 'owner' | 'writer' = 'writer') => open(who === 'owner' ? owner : writer, service),
    write: (app: LogApplicationSession, topic: string, value: string) => until((async () => { await (await app.write(topic, 'add', value)).materialized(); await app.sync() })()),
    drop: () => { for (const end of [...watchers.values()]) end() },
  }
}

describe.each([1, 5, 20])('with %i domains', count => {
  it('asks only for what is new', async () => {
    const p = await page(count), app = await p.device(), last = p.topics.at(-1)!, w = await p.other()
    await p.pass(p.settled)
    await p.until(app.sync())

    const idle = await p.during(HOUR)
    expect(idle).toEqual({ reads: {}, pulled: [], given: 0 })
    await p.until(app.sync())
    // Another's entry comes with the notice of it. The checkpoint that falls due after it asks for nothing
    const entry = await p.during(5 * MINUTE, () => p.write(w, last, 'one'))
    expect(app.topic(last)).toEqual(['one'])
    expect(entry.reads).toEqual({})
    const own = await p.during(5 * MINUTE, () => p.until(app.write(p.topics[0]!, 'add', 'mine')))
    expect(own.reads).toEqual({})
    // After an hour it makes sure, in one request at most, that its connection told it everything. Where it wrote since, or voted, it pulls without
    // asking, and with one domain that is everywhere
    const asks = count === 1 ? 0 : 1
    await p.pass(HOUR)
    const rare = await p.during(5 * MINUTE, () => p.until(app.write(p.topics[0]!, 'add', 'again')))
    expect(rare.reads.newsSince ?? 0).toBe(asks)
    expect(rare.pulled.length).toBeLessThanOrEqual(3)
    const again = await p.during(5 * MINUTE, () => { p.drop() })
    expect([again.reads.watchSignals, again.reads.newsSince ?? 0]).toEqual([1, asks])
    expect(again.pulled.length).toBeLessThanOrEqual(2)
    const before = p.topics.map(topic => app.topic(topic))
    await p.until(app.close())
    let back!: LogApplicationSession
    const reopened = await p.during(5 * MINUTE, async () => { back = await p.device() })
    // The boot, its stream, and `sync()`: each asks once for all domains
    expect(reopened.reads).toMatchObject({ boot: 1, watchSignals: 1 })
    expect(reopened.reads.newsSince).toBeLessThanOrEqual(3)
    expect(reopened.pulled.length).toBeLessThanOrEqual(3)
    for (const { given } of [entry, own, rare, reopened]) expect(given).toBeLessThanOrEqual(12)
    if (process.env.CHRONOLOG_SHOW_COUNTS) console.log(JSON.stringify({ count, entry, own, rare, again, reopened }))
    expect(p.topics.map(topic => back.topic(topic))).toEqual(before)
    await p.until(back.close()); await p.until(w.close())
  }, 120_000)
})

describe('nothing is missed', () => {
  const kinds = { d1: 'public', d2: 'public', p: 'private' } as const

  it('a private entry, and a new right: only its domain is asked', async () => {
    const p = await page(kinds), app = await p.device(), w = await p.other()
    await p.pass(p.settled)
    await p.write(w, 'list', 'first')
    await p.until(app.sync())
    const secret = await p.during(MINUTE, () => p.write(w, 'p/list', 'secret'))
    expect(app.topic('p/list')).toEqual(['secret'])
    expect(secret.reads).toEqual({ pullAfter: 1 })
    expect(secret.pulled).toEqual(['p'])
    const right = await p.during(MINUTE, () => admitPrincipal(p.service, app.logId, { admitter: app.session.identity, principalHex: createLogIdentity().id, role: 'reader' }))
    expect(right.reads).toEqual({ pullAfter: 1 })
    expect(right.pulled).toEqual(['authority'])
    await p.until(app.close()); await p.until(w.close())
  }, 120_000)

  it('the votes of another make it final here: only their domain is asked', async () => {
    const p = await page(kinds), app = await p.device('writer'), votes = await p.other('owner')
    await p.pass(p.settled)
    await p.until(app.sync())
    const final = (domain: string) => app.session.finality(domain).finalThroughMs ?? 0
    for (const [topic, domain] of [['d1/list', 'd1'], ['p/list', 'p']] as const) {
      const from = Date.now(), closed = await p.during(5 * MINUTE, () => p.write(votes, topic, 'counted'))
      expect(app.topic(topic)).toEqual(['counted'])
      expect(final(domain)).toBeGreaterThanOrEqual(from)
      // A vote on the rights may come along with it
      expect(closed.pulled.filter(asked => asked !== 'authority')).toContain(domain)
      expect(closed.pulled.filter(asked => asked !== 'authority' && asked !== domain)).toEqual([])
      expect(closed.pulled.length).toBeLessThanOrEqual(6)
      if (process.env.CHRONOLOG_SHOW_COUNTS) console.log(JSON.stringify({ domain, closed }))
    }
    await p.until(app.close()); await p.until(votes.close())
  }, 120_000)

  it('an entry that comes while the device is asking, or was not told of', async () => {
    const p = await page(kinds), app = await p.device(), w = await p.other()
    await p.pass(p.settled)
    // It has its own votes back
    await p.until(app.sync())
    // As the answer that names no news is on its way, somebody writes
    let written: Promise<unknown> | null = null
    p.line.before = method => method === 'newsSince' && written === null ? written = p.write(w, 'p/list', 'meanwhile') : undefined
    await p.until(app.sync())
    p.line.before = null
    expect(written).not.toBeNull()
    await p.pass(MINUTE)
    expect(app.topic('p/list')).toEqual(['meanwhile'])

    // Written while no stream was open
    p.line.down = true; p.drop()
    await p.write(w, 'd1/list', 'unheard')
    p.line.down = false
    await p.pass(5 * MINUTE)
    expect(app.topic('d1/list')).toEqual(['unheard'])

    // A stream that is dead and doesn't show it: the notice of the device's own write doesn't come either
    p.line.deaf = true
    await p.write(w, 'd2/list', 'lost')
    await p.pass(MINUTE)
    expect(app.topic('d2/list')).toEqual([])
    await p.until(app.write('list', 'add', 'mine'))
    await p.pass(MINUTE)
    expect(app.topic('d2/list')).toEqual(['lost'])
    await p.until(app.close()); await p.until(w.close())
  }, 120_000)
})
