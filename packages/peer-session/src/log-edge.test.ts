import { MemoryBytesStore } from '@chronolog/records'
import { signFact } from '@chronolog/kernel'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { clearMLDSA65Memo } from '@chronolog/protocol/primitives'
import { describe, expect, it } from 'vitest'
import { createLog, createLogIdentity } from './log-session.js'
import { acceptLogCallReceipts, connectLogService, createLogServiceHandler, edgeCheckLogCall, openLogServiceHost, PULL_CACHE_SETTLED_SECONDS, PULL_CACHE_TAIL_SECONDS } from './log-service.js'
import { decodeLogWire, encodeLogWire } from './log-wire.js'

async function openLog() {
  const host = openLogServiceHost({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host.service, {
    creator: owner,
    domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['t'], order: 'arrival' }],
  })
  let n = 0
  const fact = (who = owner) => signFact({ v: 1, author: who.publicKey, authorTime: Date.now() + n++, target: { kind: 'log', logId: genesis.logId }, label: 'public',
    parts: [{ kind: 'command', topic: 't', command: 'c', input: { n } }] }, who.signingSeed)
  return { host, service: host.service, logId: genesis.logId, fact }
}

describe('edge checks', () => {
  it('a front tier checks a write\'s signature; the service takes its receipt and does not check it again', async () => {
    const { service, logId, fact } = await openLog()
    const f = fact()
    const args = [logId, { domain: 'app', publicFact: f }] as const
    const receipts = edgeCheckLogCall('submitEntry', args)
    expect(receipts).toHaveLength(1)
    // The service's isolate has not seen the signature
    clearMLDSA65Memo()
    expect(acceptLogCallReceipts(receipts)).toBe(1)
    resetPerfCounters()
    const res = await service.submitEntry(logId, { domain: 'app', publicFact: f })
    expect(res.ok).toBe(true)
    const withReceipt = perfCounters()['mldsa65.verify'] ?? 0
    // Without one, the service checks the signature itself: one check more
    const g = fact()
    clearMLDSA65Memo()
    resetPerfCounters()
    expect((await service.submitEntry(logId, { domain: 'app', publicFact: g })).ok).toBe(true)
    expect(perfCounters()['mldsa65.verify'] ?? 0).toBe(withReceipt + 1)

    // A forged signature gets no receipt; more signatures than the budget get none checked
    const forged = { ...fact(), signature: new Uint8Array(f.signature.length) }
    expect(edgeCheckLogCall('submitEntry', [logId, { domain: 'app', publicFact: forged }])).toEqual([])
    const two = [logId, { domain: 'app', items: [{ publicFact: fact() }, { publicFact: fact() }] }]
    expect(edgeCheckLogCall('submitEntries', two)).toEqual([])
    expect(edgeCheckLogCall('submitEntries', two, { maxSignatures: 2 })).toHaveLength(2)
    expect(edgeCheckLogCall('pullAfter', [logId, 'app', 0])).toEqual([])
    expect(acceptLogCallReceipts(['not a receipt'])).toBe(0)
  })

  it('a public pull is a GET that caches may keep: settled pages long, the last page only after a notice', async () => {
    const { host, service, logId, fact } = await openLog()
    for (let i = 0; i < 4; i++) expect((await service.submitEntry(logId, { domain: 'app', publicFact: fact() })).ok).toBe(true)
    const handler = createLogServiceHandler(host, { prefix: '/log' })
    const seen: { method: string; url: string; cache: string | null }[] = []
    const api = connectLogService('https://svc.test/log', {
      webSocket: false,
      pullByGet: true,
      fetch: async (url, init) => {
        const res = (await handler(new Request(url, init)))!
        seen.push({ method: init.method ?? 'GET', url, cache: res.headers.get('cache-control') })
        return res
      },
    })
    const page = await api.pullAfter(logId, 'app', 0, { limit: 2 })
    expect(page.more).toBe(true)
    expect(seen.at(-1)).toMatchObject({ method: 'GET', cache: `public, max-age=${PULL_CACHE_SETTLED_SECONDS}` })
    const tail = page.entries.at(-1)!
    const cursor = { afterFactId: tail.factId }
    const last = await api.pullAfter(logId, 'app', tail.receipt.receivedAtMs, cursor)
    expect(last.more).toBe(false)
    expect(last.entries.length).toBeGreaterThan(0)
    // No notice heard yet: the last page is not kept
    expect(seen.at(-1)).toMatchObject({ method: 'GET', cache: 'no-store' })
    const a = encodeURIComponent(encodeLogWire([logId, 'app', tail.receipt.receivedAtMs, cursor]))
    const withNotice = (await handler(new Request(`https://svc.test/log/pullAfter?a=${a}&s=ring.3.0`)))!
    expect(withNotice.headers.get('cache-control')).toBe(`public, max-age=${PULL_CACHE_TAIL_SECONDS}`)
    // Without pullByGet, a pull is a POST
    await connectLogService('https://svc.test/log', { webSocket: false, fetch: async (url, init) => { seen.push({ method: init.method ?? 'GET', url, cache: null }); return (await handler(new Request(url, init)))! } }).pullAfter(logId, 'app', 0)
    expect(seen.at(-1)!.method).toBe('POST')
    // A signed pull never goes by GET
    const signed = encodeURIComponent(encodeLogWire([logId, 'app', 0, { reader: { body: {} } }]))
    expect((await handler(new Request(`https://svc.test/log/pullAfter?a=${signed}`)))!.status).toBe(400)
  })

  it('a pull after a notice of newly settled facts misses a cache that kept the page before it', async () => {
    const { host, service, logId, fact } = await openLog()
    const initial = await service.submitEntry(logId, { domain: 'app', publicFact: fact() })
    if (!initial.ok) throw new Error(initial.code)
    const handler = createLogServiceHandler(host, { prefix: '/log' })
    // A cache in front of the service, as a page's router keeps public pulls: by URL, while public
    const cache = new Map<string, Response>()
    const fetchThroughCache = async (url: string, init: RequestInit): Promise<Response> => {
      const kept = (init.method ?? 'GET') === 'GET' ? cache.get(url) : undefined
      if (kept !== undefined) return kept.clone()
      const res = (await handler(new Request(url, init)))!
      if (/\bpublic\b/u.test(res.headers.get('cache-control') ?? '')) cache.set(url, res.clone())
      return res
    }
    // The service's pushed stream, as a page host relays it: participants' signals and its `$log` notices
    const sockets = new Set<FakeSocket>()
    class FakeSocket {
      readonly #listeners = new Map<string, ((event: { data?: unknown }) => void)[]>()
      constructor() {
        sockets.add(this)
        queueMicrotask(() => this.#emit('open', {}))
      }
      addEventListener(type: string, fn: (event: { data?: unknown }) => void): void {
        this.#listeners.set(type, [...(this.#listeners.get(type) ?? []), fn])
      }
      send(): void {
        this.push({ ring: 'ring', cursor: 0, signals: [] })
      }
      close(): void {
        sockets.delete(this)
        this.#emit('close', {})
      }
      push(frame: unknown): void {
        this.#emit('message', { data: encodeLogWire(frame) })
      }
      #emit(type: string, event: { data?: unknown }): void {
        for (const fn of this.#listeners.get(type) ?? []) fn(event)
      }
    }
    service.signalListener = (_logId, signal) => {
      for (const socket of sockets) socket.push({ ring: 'ring', cursor: signal.seq, signals: [signal] })
    }
    const api = connectLogService('https://svc.test/log', {
      pullByGet: true,
      fetch: fetchThroughCache,
      webSocket: FakeSocket as unknown as new (url: string) => WebSocket,
    })
    const stop = new AbortController()
    const watching = api.watchSignals!({} as never, () => {}, stop.signal)
    // A fact settles: the stream hears the notice, and the pull after it is kept
    expect((await service.submitEntry(logId, { domain: 'app', publicFact: fact() })).ok).toBe(true)
    const first = await api.pullAfter(logId, 'app', initial.entry.receipt.receivedAtMs, { afterFactId: initial.entry.factId })
    expect(first.entries).toHaveLength(1)
    expect(cache.size).toBe(1)
    // Another settles: its notice leaves the ring's cursor where it was, and names a new mark
    expect((await service.submitEntry(logId, { domain: 'app', publicFact: fact() })).ok).toBe(true)
    const after = await api.pullAfter(logId, 'app', initial.entry.receipt.receivedAtMs, { afterFactId: initial.entry.factId })
    expect(after.entries).toHaveLength(2)
    expect(cache.size).toBe(2)
    stop.abort()
    await watching
  })
})

describe('wire', () => {
  it('sends a long byte string that repeats in a message once', () => {
    const key = crypto.getRandomValues(new Uint8Array(1952))
    const sig = () => crypto.getRandomValues(new Uint8Array(3309))
    const facts = Array.from({ length: 10 }, () => ({ author: key, signature: sig(), small: new Uint8Array([1, 2, 3]) }))
    const message = { facts, other: key, nested: new Map([['k', key]]), literal: { $B: 'not a tag' }, ['constructor']: key }
    const text = encodeLogWire(message)
    expect(text.length).toBeLessThan(10 * 4500 + 3000)
    const back = decodeLogWire(text) as typeof message
    expect(back.facts.map(f => f.author)).toEqual(facts.map(f => f.author))
    expect(back.facts.map(f => f.signature)).toEqual(facts.map(f => f.signature))
    expect(back.other).toEqual(key)
    expect(back.nested.get('k')).toEqual(key)
    expect(back.literal).toEqual({ $B: 'not a tag' })
    // Each repeat decodes to its own copy
    back.facts[0]!.author[0] = (back.facts[0]!.author[0]! + 1) & 0xff
    expect(back.facts[1]!.author).toEqual(key)
    expect(() => decodeLogWire('{"$r":7}')).toThrow(/LOG_WIRE_MALFORMED/u)
  })
})
