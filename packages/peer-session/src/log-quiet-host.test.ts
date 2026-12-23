/**
 * What an open tab asks of a service that refuses it, says the log is gone, or lacks what a sync
 * needs, and while a fold cannot go on: requests and stream attempts in an hour of simulated time, in a visible and a
 * hidden tab. Waiting backs off; a log that is gone is not asked for again until someone asks.
 */
import { utf8 } from '@chronolog/canonical'
import { HostFaultError, QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { LOG_SERVICE_METHODS, LogService, LogSession, createLog, createLogIdentity, type LogServiceApi } from './log-session.js'

const HOUR = 3_600_000
const PROGRAM = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
/** `lacking`: the service has not got a module; `stopped`: a program faults on this device, so its fold stops. */
type Mode = 'serves' | 'refused' | 'gone' | 'lacking' | 'stopped' | 'down'

afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals() })

/** A page open in a tab: `set` changes how its service answers, `asked` holds the time of every request and stream attempt. */
async function openPage(first: Mode, visibilityState: 'visible' | 'hidden' = 'visible') {
  const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => Date.now() }), owner = createLogIdentity()
  const genesis = await createLog(service, { finality: 'none', creator: owner, domains: [{ domain: 'feed', isDefaultDomain: true, topics: ['feed'] }] })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8(PROGRAM), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'feed', topic: 'feed', module, initialState: [] })).ok).toBe(true)
  // Loads what a session uses, in real time, and gives the fold something to do
  const writer = await LogApplicationSession.open({ genesis, identity: owner, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  await writer.submit({ updates: [{ topic: 'feed', command: 'add', input: 0 }] })
  await writer.sync()
  await writer.close()

  let mode = first
  const asked: { readonly at: number; readonly what: string }[] = []
  const call = async (what: string, args: readonly unknown[]): Promise<unknown> => {
    asked.push({ at: Date.now(), what })
    if (mode === 'refused') throw new Error('FORBIDDEN: not the page log')
    if (mode === 'gone') throw new Error('LOG_GONE: this page was deleted')
    if (mode === 'down') throw new TypeError('fetch failed')
    if (mode === 'lacking' && what === 'getContent') return { nodes: [], absent: args[1] }
    return (service[what as 'pullAfter'] as (...a: unknown[]) => unknown).apply(service, [...args])
  }
  const host = {
    address: service.address, ...Object.fromEntries(LOG_SERVICE_METHODS.map(what => [what, (...args: unknown[]) => call(what, args)])),
    // A page sees no more of a refused stream than that it did not open
    relaySignalFrame: async () => { throw new Error('SIGNAL_STREAM_UNAVAILABLE') },
    watchSignals: async () => { asked.push({ at: Date.now(), what: 'watchSignals' }); throw new Error('SIGNAL_WATCH_UNAVAILABLE') },
  } as unknown as LogServiceApi
  const doc = Object.assign(new EventTarget(), { visibilityState: visibilityState })
  vi.stubGlobal('document', doc)
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'setInterval', 'clearInterval', 'Date'] })
  const quickjs = new QuickJsSandbox()
  const sandbox = new Proxy(quickjs, { get(target, key) {
    if (key === 'invoke' && mode === 'stopped') return async () => { throw new HostFaultError('no memory') }
    const value = Reflect.get(target, key, target) as unknown
    return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
  } })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, sandbox, store: new MemoryBytesStore(), prefetch: false })
  const pulls = (from: number, to = Date.now()) => asked.filter(a => a.what !== 'watchSignals' && a.at >= from && a.at <= to)
  const show = (state: 'visible' | 'hidden') => { doc.visibilityState = state; doc.dispatchEvent(new Event('visibilitychange')) }
  return { app, asked, pulls, show, set: (next: Mode) => { mode = next }, close: async () => { const closing = app.close(); await vi.advanceTimersByTimeAsync(1_000); await closing } }
}

describe('an hour of a page its service does not serve', () => {
  it.each([
    ['refused', 'visible'], ['refused', 'hidden'], ['lacking', 'visible'], ['lacking', 'hidden'], ['stopped', 'visible'], ['stopped', 'hidden'], ['gone', 'visible'], ['gone', 'hidden'],
  ] as const)('%s, in a %s tab', async (mode, tab) => {
    const page = await openPage(mode, tab), from = Date.now()
    try {
      await vi.advanceTimersByTimeAsync(HOUR)
      const pulls = page.pulls(from), streams = page.asked.length - pulls.length
      const rounds = new Set(pulls.map(a => a.at)).size
      if (mode === 'gone') {
        expect(page.app.status.hostGone).toBe(true)
        expect(page.asked.length).toBeLessThanOrEqual(3)
        return
      }
      expect(page.app.status.hostGone).toBe(false)
      expect(page.app.status.interruptedFolds.map(f => f.reason)).toEqual(mode === 'stopped' ? ['host-fault'] : [])
      expect(rounds).toBeGreaterThan(10)
      expect(rounds).toBeLessThanOrEqual(tab === 'hidden' ? 30 : 75)
      expect(streams).toBeLessThanOrEqual(tab === 'hidden' ? 50 : 100)
    } finally { await page.close() }
  }, 60_000)
})

describe('what ends the waiting', () => {
  it('a write made in a short outage goes out within one interval of its end', async () => {
    const page = await openPage('serves')
    try {
      await vi.advanceTimersByTimeAsync(5_000)
      page.set('down')
      const sent = page.app.submit({ updates: [{ topic: 'feed', command: 'add', input: 1 }] })
      sent.catch(() => undefined)
      await vi.advanceTimersByTimeAsync(7_000)
      expect(page.app.status.pendingOperations).toBe(1)
      page.set('serves')
      await vi.advanceTimersByTimeAsync(2_100)
      await sent
      expect(page.app.status.pendingOperations).toBe(0)
    } finally { await page.close() }
  }, 60_000)

  it('after a long refusal, a write, the tab shown and the network back each ask at once, and soon again', async () => {
    const page = await openPage('refused')
    try {
      for (const moves of [
        () => { void page.app.submit({ updates: [{ topic: 'feed', command: 'add', input: 1 }] }).catch(() => undefined) },
        () => { page.show('hidden'); page.show('visible') },
        () => { page.app.setOnline(false); page.app.setOnline(true) },
      ]) {
        await vi.advanceTimersByTimeAsync(20 * 60_000)
        const before = Date.now()
        await vi.advanceTimersByTimeAsync(9_000)
        expect(new Set(page.pulls(before + 1).map(a => a.at)).size).toBeLessThanOrEqual(1)
        const from = Date.now()
        moves()
        await vi.advanceTimersByTimeAsync(9_000)
        expect(new Set(page.pulls(from).map(a => a.at)).size).toBeGreaterThanOrEqual(4)
      }
    } finally { await page.close() }
  }, 60_000)

  it('a log that was gone is asked for again when the page asks, and synced as before once it is served', async () => {
    const page = await openPage('gone')
    try {
      await vi.advanceTimersByTimeAsync(60_000)
      page.set('serves')
      const from = Date.now()
      page.show('hidden'); page.show('visible')
      await vi.advanceTimersByTimeAsync(10 * 60_000)
      expect(page.asked.filter(a => a.at >= from)).toEqual([])
      const syncing = page.app.sync()
      await vi.advanceTimersByTimeAsync(100)
      await syncing
      expect(page.app.status).toMatchObject({ hostGone: false, syncError: null })
      const synced = Date.now()
      await vi.advanceTimersByTimeAsync(10 * 60_000)
      expect(page.pulls(synced + 1).length).toBeGreaterThan(5)
      expect(page.asked.some(a => a.what === 'watchSignals' && a.at >= from)).toBe(true)
    } finally { await page.close() }
  }, 60_000)

  it('a wait for finality ends with LOG_GONE once the log is gone, and goes on when it is served', async () => {
    const page = await openPage('serves')
    try {
      const write = await page.app.submit({ updates: [{ topic: 'feed', command: 'add', input: 1 }] })
      const ends: string[] = []
      const watch = (name: string, wait: Promise<unknown>) => { wait.then(() => ends.push(name), (error: Error) => ends.push(`${name}: ${error.message}`)) }
      watch('write', write.finalized())
      watch('domain', page.app.whenFinal())
      await vi.advanceTimersByTimeAsync(5 * 60_000)
      expect(ends).toEqual([])
      page.set('gone')
      await vi.advanceTimersByTimeAsync(2 * 60_000)
      expect(ends.sort()).toEqual([expect.stringMatching(/^domain: LOG_GONE: this page was deleted$/u), expect.stringMatching(/^write: .*LOG_GONE: this page was deleted/u)])
      // One that begins now ends at once; what the fold says needs no service
      ends.length = 0
      watch('write', write.finalized())
      watch('domain', page.app.whenFinal())
      expect((await write.materialized()).outcome).toBe('accepted')
      await vi.advanceTimersByTimeAsync(0)
      expect(ends).toHaveLength(2)
      page.set('serves')
      const syncing = page.app.sync()
      await vi.advanceTimersByTimeAsync(100)
      await syncing
      ends.length = 0
      watch('domain', page.app.whenFinal())
      await vi.advanceTimersByTimeAsync(5 * 60_000)
      expect(ends).toEqual([])
    } finally { await page.close() }
  }, 60_000)

  it('a hidden tab whose stream does not open tries one again at once when it is shown', async () => {
    const page = await openPage('serves', 'hidden')
    try {
      await vi.advanceTimersByTimeAsync(20 * 60_000)
      const streams = (from: number) => page.asked.filter(a => a.what === 'watchSignals' && a.at >= from).length
      expect(streams(Date.now() - 10 * 60_000)).toBeLessThanOrEqual(3)
      const from = Date.now()
      page.show('visible')
      await vi.advanceTimersByTimeAsync(100)
      expect(streams(from)).toBe(1)
    } finally { await page.close() }
  }, 60_000)
})
