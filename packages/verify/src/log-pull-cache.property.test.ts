/**
 * Layer 3: public pulls by GET (`pullByGet`) may be kept by a cache in front of the service (a
 * page's router keeps them by URL while they say `public`). A client that heard every notice the
 * service pushed, `$log` notices of newly settled facts included, must get every settled entry
 * from such a cache: a pull names the last notice it heard, and the next notice changes that name.
 * Whatever the interleaving of settlements (application facts, authority facts admitting devices,
 * withdrawals that drop settled bodies), participants' signals and pulls of either domain from any
 * position, a pull through the cache answers what the service itself answers, and each `$log`
 * notice names a settlement mark no earlier notice named.
 */
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { encodeCasNode, hashCasNode, MemoryBytesStore } from '@chronolog/records'
import { signFact } from '@chronolog/kernel'
import { admitAs, createAuthorityFact, createLog, createLogIdentity } from '@chronolog/peer-session'
import { connectLogService, createLogServiceHandler, encodeLogWire, LOG_CHANGED_SIGNAL, openLogServiceHost, signHostRequest, type RelayedSignal } from '@chronolog/peer-session/log-service'

type Domain = 'app' | 'authority'
type Step =
  | { readonly kind: 'settle'; readonly n: number }
  | { readonly kind: 'admit' }
  | { readonly kind: 'withdraw'; readonly pick: number }
  | { readonly kind: 'signal' }
  | { readonly kind: 'pull'; readonly domain: Domain; readonly from: number }

const step: fc.Arbitrary<Step> = fc.oneof(
  fc.record({ kind: fc.constant('settle' as const), n: fc.integer({ min: 1, max: 2 }) }),
  fc.record({ kind: fc.constant('admit' as const) }),
  fc.record({ kind: fc.constant('withdraw' as const), pick: fc.nat() }),
  fc.record({ kind: fc.constant('signal' as const) }),
  fc.record({ kind: fc.constant('pull' as const), domain: fc.constantFrom<Domain>('app', 'authority'), from: fc.integer({ min: 0, max: 8 }) }),
)

/** A pushed signal stream as a page host relays it: each frame the service's `signalListener` reports. */
function pushedStreams(): { readonly Socket: new (url: string) => WebSocket; push(frame: unknown): void } {
  const sockets = new Set<{ push(frame: unknown): void }>()
  class Socket {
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
  return { Socket: Socket as unknown as new (url: string) => WebSocket, push: frame => { for (const s of sockets) s.push(frame) } }
}

describe('Layer 3: cached public pulls after notices', () => {
  it('cached content matches direct reads across a partial miss, later publication and repeated reads', async () => {
    const host = openLogServiceHost({ origins: ['https://svc.test'], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity()
    const { logId } = await createLog(host, { creator: owner })
    const handler = createLogServiceHandler(host)
    const cache = new Map<string, Response>()
    let hits = 0
    const api = connectLogService('https://svc.test/log', {
      fetch: async (url, init) => {
        expect(init.method).toBe('GET')
        const kept = cache.get(url)
        if (kept !== undefined) { hits++; return kept.clone() }
        const response = (await handler(new Request(url, init)))!
        if (response.headers.get('cache-control')?.includes('immutable')) cache.set(url, response.clone())
        return response
      },
    })
    const nodes = [1, 2].map(n => {
      const encoded = encodeCasNode(new Uint8Array(4096).fill(n))
      return { hash: hashCasNode(encoded), encoded, partition: 'public' as const }
    })
    const hashes = nodes.map(node => node.hash)
    for (const node of nodes) {
      await host.putContent(signHostRequest({ to: host.address, action: 'put_content', logId, signer: owner, issuedAtMs: Date.now(), body: { nodes: [node], roots: [node.hash] } }))
      for (const options of [undefined, { encodings: ['deflate-raw'] }]) {
        const fresh = await host.getContent(logId, hashes, options)
        expect(await api.getContent(logId, hashes, options)).toEqual(fresh)
        expect(await api.getContent(logId, hashes, options)).toEqual(fresh)
      }
    }
    expect(hits).toBe(2)
  })

  it('a pull through a URL-keyed cache answers what the service answers after every notice the client heard', async () => {
    await fc.assert(
      fc.asyncProperty(fc.array(step, { minLength: 1, maxLength: 14 }), async steps => {
        const start = Date.now()
        let ms = start
        const host = openLogServiceHost({ origins: ['https://svc.test'], identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => ms })
        const service = host.service
        const owner = createLogIdentity()
        const genesis = await createLog(service, {
          creator: owner,
          domains: [{ domain: 'app', isDefaultDomain: true, topics: ['t'] }],
        })
        const logId = genesis.logId
        let n = 0
        const settled: string[] = []
        const cursors: Record<Domain, string[]> = { app: [''], authority: [''] }
        const authority = async (...assertions: Parameters<typeof createAuthorityFact>[0]['assertions'][number][]) => {
          const res = await service.submitAuthorityFact(logId, createAuthorityFact({ logId, author: owner, authorTimeMs: genesis.createdAtMs + n++, assertions }))
          expect(res.ok).toBe(true)
        }
        const fact = () => signFact({ v: 1, author: owner.publicKey, authorTime: genesis.createdAtMs + n++, target: { kind: 'log', logId }, label: 'public',
          parts: [{ kind: 'command', topic: 't', command: 'c', input: { n } }] }, owner.signingSeed)
        const handler = createLogServiceHandler(host, { prefix: '/log' })
        const cache = new Map<string, Response>()
        const streams = pushedStreams()
        const marks: string[] = []
        let ringSeq = 0
        service.signalListener = (_logId, signal: RelayedSignal) => {
          if (signal.topic === LOG_CHANGED_SIGNAL) marks.push(String((signal.payload as { mark?: unknown } | null)?.mark))
          streams.push({ ring: 'ring', cursor: signal.seq, signals: [signal] })
        }
        const api = connectLogService('https://svc.test/log', {
          signals: streams.Socket,
          fetch: async (url, init) => {
            const kept = (init.method ?? 'GET') === 'GET' ? cache.get(url) : undefined
            if (kept !== undefined) return kept.clone()
            const res = (await handler(new Request(url, init)))!
            if (/\bpublic\b/u.test(res.headers.get('cache-control') ?? '')) cache.set(url, res.clone())
            return res
          },
        })
        const stop = new AbortController()
        const watching = api.watchSignals!({} as never, () => {}, stop.signal)
        try {
          // The stream is open (its first frame heard) before anything settles
          await new Promise(resolve => setTimeout(resolve, 0))
          for (const s of steps) {
            if (s.kind === 'settle' || s.kind === 'admit' || s.kind === 'withdraw' && settled.length) ms++
            if (s.kind === 'settle') {
              for (let i = 0; i < s.n; i++) {
                const res = await service.submitEntry(logId, { domain: 'app', publicFact: fact() })
                expect(res.ok).toBe(true)
              }
              settled.splice(0, settled.length, ...(await service.pullAfter(logId, 'app', '')).entries.map(e => e.factId))
            } else if (s.kind === 'admit') {
              await authority(...admitAs(createLogIdentity().publicKeyHex, 'reader'))
            } else if (s.kind === 'withdraw') {
              // The service drops the withdrawn body: a pull's answer changes once the withdrawal is stored
              if (settled.length > 0) await authority({ relation: 'withdraw', domain: 'app', factIds: [settled[s.pick % settled.length]!] })
            } else if (s.kind === 'signal') {
              // A participant's signal moves the ring's cursor
              ringSeq += 1
              streams.push({ ring: 'ring', cursor: ringSeq, signals: [] })
            } else {
              // From the start or from a cursor an earlier pull handed out (cursors are opaque)
              const known = cursors[s.domain]
              const cursor = known[s.from % known.length]!
              const cached = await api.pullAfter(logId, s.domain, cursor)
              const fresh = await service.pullAfter(logId, s.domain, cursor)
              expect(cached).toEqual(fresh)
              if (!known.includes(fresh.next)) known.push(fresh.next)
            }
          }
          // Every notice names a mark no earlier notice named
          expect(new Set(marks).size).toBe(marks.length)
        } finally {
          stop.abort()
          await watching
        }
      }),
      { numRuns: 25, examples: [
        [[{ kind: 'settle', n: 1 }, { kind: 'pull', domain: 'app', from: 0 }, { kind: 'settle', n: 1 }, { kind: 'pull', domain: 'app', from: 0 }]],
        [[{ kind: 'settle', n: 2 }, { kind: 'pull', domain: 'app', from: 0 }, { kind: 'withdraw', pick: 0 }, { kind: 'pull', domain: 'app', from: 0 }]],
        [[{ kind: 'pull', domain: 'authority', from: 0 }, { kind: 'admit' }, { kind: 'pull', domain: 'authority', from: 0 }]],
      ] },
    )
  }, 120_000)
})
