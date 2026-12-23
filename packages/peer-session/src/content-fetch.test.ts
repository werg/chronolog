import { utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { computeCasHash, ContentAddressedStore, deflateRawDeterministic, encodeCasBody, encodeCasNode, hashCasNode, MemoryBytesStore, PUBLIC_CAS_STORE_PREFIX } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import * as contentMirror from './content-mirror.js'
import { LogApplicationSession } from './log-application.js'
import { CONTENT_FETCH_PARALLEL, CONTENT_FETCH_PART_NODES, CONTENT_TREE_FETCH_LIMITS, fetchBoundedContent, type ContentFetchLimits } from './content-fetch.js'
import { domainRecordOf } from './domain-records.js'
import { createLog, createLogIdentity, LOG_SERVICE_CONTENT_BATCH_BYTES, LogService, LogSession } from './log-session.js'

const fresh = () => new ContentAddressedStore({ store: new MemoryBytesStore(), maxCacheBytes: 1 })
const limits = (overrides: Partial<ContentFetchLimits> = {}): ContentFetchLimits => ({
  maxRoots: 4, maxNodes: 16, maxBytes: 4096, maxEdges: 32, ...overrides,
})

async function graph() {
  const cas = fresh()
  const left = await cas.put(utf8('left leaf'), [], 'public')
  const right = await cas.put(utf8('right leaf'), [], 'public')
  const root = await cas.put(utf8('root'), [left, right], 'public')
  const encoded = new Map<string, Uint8Array>()
  for (const hash of [root, left, right]) encoded.set(hash, (await cas.getRaw(hash, 'public'))!)
  const fetch = vi.fn(async (hashes: readonly string[]) => ({
    nodes: hashes.filter(hash => encoded.has(hash)).map(hash => ({ hash, encoded: encoded.get(hash)!, partition: 'public' as const })),
    absent: hashes.filter(hash => !encoded.has(hash)),
  }))
  return { cas, root, left, right, encoded, fetch, bytes: [...encoded.values()].reduce((sum, bytes) => sum + bytes.length, 0) }
}

describe('bounded public content retrieval', () => {
  it('batches sorted log mirror reads, shares in-flight requests and retries only byte-truncated hashes', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const identity = createLogIdentity()
    const genesis = await createLog(host, { creator: identity })
    const attach = vi.spyOn(contentMirror, 'casMirrorContentSource')
    context.onTestFinished(() => attach.mockRestore())
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    const mirror = attach.mock.calls[0]![0][0]!
    await app.sync()
    // Two canonical bodies are just over the real byte cap. Ask the host for plain transfer
    // bodies to exercise that cap even though these test nodes compress well at rest.
    const sorted = (await Promise.all([1, 2, 3].map(n =>
      app.cas.put(new Uint8Array(LOG_SERVICE_CONTENT_BATCH_BYTES / 2).fill(n), [], 'public')))).sort()
    await app.session.publishContent(sorted)
    const missing = '0'.repeat(64)
    const getContent = host.getContent.bind(host)
    const requests = vi.spyOn(host, 'getContent').mockImplementation((logId, hashes) => getContent(logId, hashes))
    const reads = [...sorted].reverse().map(hash => mirror.fetchNode(hash))
    const miss = mirror.fetchNode(missing)
    const duplicate = mirror.fetchNode(sorted[0]!)
    await Promise.resolve() // the first batch is in flight
    expect(mirror.fetchNode(sorted[0]!)).toBe(duplicate)
    expect((await Promise.all(reads)).map(node => hashCasNode(node!.bytes))).toEqual([...sorted].reverse())
    expect(await miss).toBeNull()
    expect(requests.mock.calls.map(([, hashes]) => hashes)).toEqual([[missing, ...sorted], sorted.slice(1), sorted.slice(2)])

    requests.mockClear().mockImplementation(getContent)
    const many = Array.from({ length: 19 }, (_, i) => i.toString(16).padStart(64, '0')).reverse()
    await Promise.all(many.map(hash => mirror.fetchNode(hash)))
    expect(requests.mock.calls.map(([, hashes]) => hashes.length)).toEqual([8, 8, 3])
    expect(requests.mock.calls.flatMap(([, hashes]) => hashes)).toEqual(many.sort())
    requests.mockResolvedValueOnce({ nodes: [], absent: [] })
    await expect(mirror.fetchNode(sorted[0]!)).rejects.toThrow('CONTENT_FETCH_NO_PROGRESS')
    const retry = await mirror.fetchNode(sorted[0]!)
    expect(hashCasNode(retry!.bytes)).toBe(sorted[0])
  })

  it('hydrates a partial cached graph and honors an explicit root-only fetch', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const identity = createLogIdentity()
    const genesis = await createLog(host, {
      creator: identity,
      domains: [{ domain: 'files', isDefaultDomain: true, topics: ['files'] }],
    })
    const source = await graph()
    const publisher = new LogSession({
      logId: genesis.logId, identity, host, domains: genesis.domains,
      modules: { cas: source.cas, sandbox: new QuickJsSandbox() },
    })
    await publisher.bootFromHost()
    await publisher.publishContent([source.root])
    const cas = fresh()
    await cas.putRaw(source.root, source.encoded.get(source.root)!, 'public')
    const reader = new LogSession({
      logId: genesis.logId, identity, host, domains: genesis.domains,
      modules: { cas, sandbox: new QuickJsSandbox() },
    })
    expect(await reader.fetchContent([source.root], undefined, { links: false })).toBe(0)
    expect(await cas.get(source.left, 'public')).toBeNull()
    expect(await reader.fetchContent([source.root], limits({ maxRoots: 1, maxNodes: 3, maxBytes: source.bytes, maxEdges: 2 }))).toBe(2)
    expect(await cas.getRaw(source.left, 'public')).toEqual(source.encoded.get(source.left))
    expect(await reader.fetchContent([source.root], limits({ maxRoots: 1, maxNodes: 3, maxBytes: source.bytes, maxEdges: 2 }))).toBe(0)
    const partial = fresh()
    await partial.putRaw(source.root, source.encoded.get(source.root)!, 'public')
    const partly = new LogSession({ logId: genesis.logId, identity, host, domains: genesis.domains,
      modules: { cas: partial, sandbox: new QuickJsSandbox() } })
    expect(await partly.fetchContent([source.root])).toBe(2)
    expect(await partial.getRaw(source.left, 'public')).toEqual(source.encoded.get(source.left))
    // Cached data consumes the same closure budget as a cold transfer.
    await expect(reader.fetchContent([source.root], limits({ maxBytes: source.bytes - 1 })))
      .rejects.toThrow('CONTENT_FETCH_LIMIT_EXCEEDED:bytes')
  })

  it('stops a cancelled prefetch during cached reads, including the last leaf', async () => {
    const source = await graph()
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const reader = new LogSession({
      logId: 'a'.repeat(64), identity: createLogIdentity(), host,
      domains: [domainRecordOf({ domain: 'files', isDefaultDomain: true, topics: ['files'] })],
      modules: { cas: source.cas, sandbox: new QuickJsSandbox() },
    })
    const readMany = source.cas.getMany.bind(source.cas)
    const requests = vi.spyOn(host, 'getContent')
    for (const stopAfter of [0, 1, 2]) {
      const controller = new AbortController()
      const reason = new Error('no longer needed')
      let reads = 0
      if (stopAfter === 0) controller.abort(reason)
      const spy = vi.spyOn(source.cas, 'getMany').mockImplementation(async (...args) => {
        const nodes = await readMany(...args)
        if (++reads === stopAfter) controller.abort(reason)
        return nodes
      })
      await expect(reader.fetchContent([source.root], undefined, { signal: controller.signal })).rejects.toBe(reason)
      expect(reads).toBe(stopAfter)
      spy.mockRestore()
    }
    expect(await reader.fetchContent([source.root])).toBe(0)
    expect(requests).not.toHaveBeenCalled()
  })

  it('publishes only what the host does not hold yet: a second root sharing a subtree sends just its new nodes', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const identity = createLogIdentity()
    const genesis = await createLog(host, {
      creator: identity,
      domains: [{ domain: 'files', isDefaultDomain: true, topics: ['files'] }],
    })
    const source = await graph()
    const publisher = new LogSession({
      logId: genesis.logId, identity, host, domains: genesis.domains,
      modules: { cas: source.cas, sandbox: new QuickJsSandbox() },
    })
    await publisher.bootFromHost()
    expect(await publisher.publishContent([source.root])).toBe(3)
    // A new root over the same left leaf and a new right one: two new nodes, the shared leaf stays home
    const right = await source.cas.put(utf8('another right leaf'), [], 'public')
    const next = await source.cas.put(utf8('next root'), [source.left, right], 'public')
    expect(await publisher.publishContent([next])).toBe(2)
    expect(await publisher.publishContent([next, source.root])).toBe(0)
    // A reader fetches the whole of the new root from the host
    const readerCas = fresh()
    const reader = new LogSession({
      logId: genesis.logId, identity, host, domains: genesis.domains,
      modules: { cas: readerCas, sandbox: new QuickJsSandbox() },
    })
    await reader.bootFromHost()
    await reader.fetchContent([next])
    for (const hash of [next, source.left, right]) expect(await readerCas.get(hash, 'public')).not.toBeNull()
    // A lazy reader that fetched only the root node (links: false) learns its unfetched children
    // are held by the host, so publishing a CoW sibling root skips holdsContent and uploads only new nodes.
    const lazyCas = fresh()
    const lazyReader = new LogSession({
      logId: genesis.logId, identity, host, domains: genesis.domains,
      modules: { cas: lazyCas, sandbox: new QuickJsSandbox() },
    })
    await lazyReader.bootFromHost()
    await lazyReader.fetchContent([next], undefined, { links: false })
    expect(await lazyCas.get(source.left, 'public')).toBeNull()
    const thirdRight = await lazyCas.put(utf8('third right leaf'), [], 'public')
    const cowRoot = await lazyCas.put(utf8('cow root'), [source.left, thirdRight], 'public')
    const probes = vi.spyOn(host, 'holdsContent')
    expect(await lazyReader.publishContent([cowRoot])).toBe(2)
    expect(probes).not.toHaveBeenCalled()
    probes.mockRestore()
  })

  it('rejects root, discovered-node and edge overflows before following or storing the offending batch', async () => {
    const source = await graph()
    const cases: readonly [Partial<ContentFetchLimits>, string, number][] = [
      [{ maxRoots: 0 }, 'roots', 0],
      [{ maxNodes: 2 }, 'nodes', 1],
      [{ maxEdges: 1 }, 'edges', 1],
    ]
    for (const [bound, code, calls] of cases) {
      const cas = fresh()
      source.fetch.mockClear()
      await expect(fetchBoundedContent(cas, [source.root], limits(bound), source.fetch))
        .rejects.toThrow(`CONTENT_FETCH_LIMIT_EXCEEDED:${code}`)
      expect(source.fetch).toHaveBeenCalledTimes(calls)
      expect(await cas.get(source.root, 'public')).toBeNull()
      expect(await cas.get(source.left, 'public')).toBeNull()
    }
  })

  it('checks a whole response before storing any row, and resumes a valid prefix on a later attempt', async () => {
    const source = await graph()
    const cas = fresh()
    await expect(fetchBoundedContent(cas, [source.root], limits({ maxBytes: source.bytes - 1 }), source.fetch))
      .rejects.toThrow('CONTENT_FETCH_LIMIT_EXCEEDED:bytes')
    // The small root was a prior admitted response; neither leaf from the oversized next
    // response is stored, even though its first row would fit independently.
    expect(await cas.get(source.root, 'public')).not.toBeNull()
    expect(await cas.get(source.left, 'public')).toBeNull()
    expect(await cas.get(source.right, 'public')).toBeNull()
    expect(await fetchBoundedContent(cas, [source.root], limits({ maxBytes: source.bytes }), source.fetch)).toBe(2)
  })

  it('handles byte-capped host replies and counts shared children once', async () => {
    const source = await graph()
    const other = await source.cas.put(utf8('another root'), [source.left], 'public')
    source.encoded.set(other, (await source.cas.getRaw(other, 'public'))!)
    const fetch = vi.fn(async (hashes: readonly string[]) => ({
      nodes: [{ hash: hashes[0]!, encoded: source.encoded.get(hashes[0]!)!, partition: 'public' as const }], absent: [],
    }))
    const bytes = [...source.encoded.values()].reduce((sum, value) => sum + value.length, 0)
    expect(await fetchBoundedContent(fresh(), [source.root, other], limits({ maxRoots: 2, maxNodes: 4, maxBytes: bytes, maxEdges: 3 }), fetch)).toBe(4)
    expect(fetch).toHaveBeenCalledTimes(4)
  })

  it('keeps every requested node across queue compaction under minimal host progress', async () => {
    const encoded = new Map(Array.from({ length: 64 }, (_, index) => {
      const bytes = utf8(`bounded leaf ${index}`)
      return [computeCasHash(bytes, []), encodeCasNode(bytes, [])] as const
    }))
    const cas = fresh()
    const fetch = vi.fn(async (hashes: readonly string[]) => ({
      nodes: [{ hash: hashes.at(-1)!, encoded: encoded.get(hashes.at(-1)!)!, partition: 'public' as const }], absent: [],
    }))
    expect(await fetchBoundedContent(cas, [...encoded.keys()], {
      maxRoots: 64, maxNodes: 64, maxEdges: 0,
      maxBytes: [...encoded.values()].reduce((sum, bytes) => sum + bytes.length, 0),
    }, fetch)).toBe(64)
    expect(fetch).toHaveBeenCalledTimes(64)
    for (const [hash, bytes] of encoded) expect(await cas.getRaw(hash, 'public')).toEqual(bytes)
  })

  it('rejects unsolicited, duplicate, private, mismatched and no-progress responses without persistence', async () => {
    const source = await graph()
    const row = { hash: source.left, encoded: source.encoded.get(source.left)!, partition: 'public' as const }
    const cases = [
      { response: { nodes: [{ ...row, hash: source.right }], absent: [] }, error: 'CONTENT_FETCH_NODE_INVALID', roots: [source.right] },
      { response: { nodes: [{ ...row, hash: source.root }], absent: [] }, error: 'CONTENT_FETCH_RESPONSE_INVALID', roots: [source.left] },
      { response: { nodes: [row, row], absent: [] }, error: 'CONTENT_FETCH_RESPONSE_INVALID', roots: [source.left, source.right] },
      { response: { nodes: [{ ...row, partition: 'private' as const }], absent: [] }, error: 'CONTENT_FETCH_RESPONSE_INVALID', roots: [source.left] },
      { response: { nodes: [], absent: [] }, error: 'CONTENT_FETCH_NO_PROGRESS', roots: [source.left] },
    ]
    for (const { response, error, roots } of cases) {
      const cas = fresh()
      const fetch = vi.fn(async () => response)
      await expect(fetchBoundedContent(cas, roots, limits(), fetch)).rejects.toThrow(error)
      expect(fetch).toHaveBeenCalledTimes(1)
      for (const hash of [source.root, source.left, source.right]) expect(await cas.get(hash, 'public')).toBeNull()
    }
  })

  it('does not use private cache entries as public content and fails closed offline', async () => {
    const source = await graph()
    const cas = fresh()
    await cas.putRaw(source.left, source.encoded.get(source.left)!, 'private')
    await expect(fetchBoundedContent(cas, [source.left], limits())).rejects.toThrow(`CONTENT_MISSING:${source.left}`)
    expect(await cas.get(source.left, 'public')).toBeNull()
    expect(await fetchBoundedContent(cas, [source.left], limits(), source.fetch)).toBe(1)
    expect(await cas.getRaw(source.left, 'public')).toEqual(source.encoded.get(source.left))
  })

  it('validates resident graphs through an offline LogSession and refuses missing descendants', async () => {
    const source = await graph()
    const identity = createLogIdentity()
    const session = (cas: ContentAddressedStore) => new LogSession({
      logId: 'offline-content', identity,
      domains: [domainRecordOf({ domain: 'files', isDefaultDomain: true, topics: ['files'] })],
      modules: { cas, sandbox: new QuickJsSandbox() },
    })
    const complete = session(source.cas)
    expect(complete.host).toBeNull()
    expect(await complete.fetchContent([source.root], limits())).toBe(0)
    const partial = fresh()
    await partial.putRaw(source.root, source.encoded.get(source.root)!, 'public')
    await expect(session(partial).fetchContent([source.root], limits())).rejects.toThrow('CONTENT_MISSING:')
  })

  it('a session refuses a host that answers with neither the content nor its absence, and asks again later', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const identity = createLogIdentity()
    const genesis = await createLog(host, { creator: identity })
    const open = async () => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      context.onTestFinished(() => app.close())
      return app
    }
    const app = await open(), reader = await open()
    const node = await app.cas.put(utf8('left out'), [], 'public')
    await app.session.publishContent([node])
    const requests = vi.spyOn(host, 'getContent').mockResolvedValueOnce({ nodes: [], absent: [] })
    await expect(reader.session.fetchContent([node])).rejects.toThrow('CONTENT_FETCH_NO_PROGRESS')
    expect(requests).toHaveBeenCalledTimes(1)
    expect(await reader.session.fetchContent([node])).toBe(1)
  })

  it('fetches a whole cold tree in one closure answer, checked node by node, and only once', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const identity = createLogIdentity()
    const genesis = await createLog(host, { creator: identity })
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    // Four levels: a root, 8 branches, 64 leaves and a shared leaf under every branch.
    const shared = await app.cas.put(utf8('shared'), [], 'public')
    const branches: string[] = []
    for (let b = 0; b < 8; b++) {
      const leaves = await Promise.all(Array.from({ length: 8 }, (_, i) => app.cas.put(utf8(`leaf ${b}.${i}`), [], 'public')))
      branches.push(await app.cas.put(utf8(`branch ${b}`), [...leaves, shared].sort(), 'public'))
    }
    const root = await app.cas.put(utf8('root'), [...branches].sort(), 'public')
    await app.session.publishContent([root])
    const requests = vi.spyOn(host, 'getContent')
    const fetchTree = (cas: ContentAddressedStore, closure: boolean) => fetchBoundedContent(cas, [root], CONTENT_TREE_FETCH_LIMITS,
      hashes => host.getContent(genesis.logId, hashes, { encodings: ['deflate-raw'], closure }), 'tree', { closure })
    const cold = fresh()
    expect(await fetchTree(cold, true)).toBe(1 + 8 + 64 + 1)
    expect(requests).toHaveBeenCalledTimes(1)
    for (const hash of [root, shared, ...branches]) expect(await cold.get(hash, 'public')).not.toBeNull()
    // Level by level, each level splits into <= CONTENT_FETCH_PART_NODES CDN-cacheable slices
    // (1 root + 8 branches + ceil(64 / 24) = 3 leaf slices = 5 requests total).
    requests.mockClear()
    expect(await fetchTree(fresh(), false)).toBe(74)
    expect(requests).toHaveBeenCalledTimes(1 + 1 + Math.ceil(64 / CONTENT_FETCH_PART_NODES))
    // A store holding part of the tree still gets it whole in one answer: the host cannot know what
    // it holds, so the answer may carry a node it has (stored again, unchanged).
    requests.mockClear()
    const partial = fresh()
    await partial.putRaw(branches[0]!, (await cold.getRaw(branches[0]!, 'public'))!, 'public')
    expect(await fetchTree(partial, true)).toBe(74)
    expect(requests).toHaveBeenCalledTimes(1)
    for (const hash of [root, shared, ...branches]) expect(await partial.get(hash, 'public')).not.toBeNull()

    // The session's own fetch asks for closures too, and refuses an answer carrying a node that no
    // node before it links.
    requests.mockClear()
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false })
    context.onTestFinished(() => reader.close())
    expect(await reader.session.fetchContent([root])).toBe(74)
    expect(requests.mock.calls.map(([, , options]) => options?.closure)).toEqual([true])
    const stray = await app.cas.put(utf8('stray'), [], 'public')
    await app.session.publishContent([stray])
    const honest = LogService.prototype.getContent.bind(host)
    requests.mockImplementation(async (logId, hashes, options) => {
      const answer = await honest(logId, hashes, options)
      const extra = await honest(logId, [stray])
      return { ...answer, nodes: [...answer.nodes, ...extra.nodes] }
    })
    const victim = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false })
    context.onTestFinished(() => victim.close())
    await expect(victim.session.fetchContent([root])).rejects.toThrow('CONTENT_FETCH_RESPONSE_INVALID')
    expect(await victim.cas.get(stray, 'public')).toBeNull()
    requests.mockRestore()
  })

  it('stores the compressed bodies a host answers as they came, by a bounded fetch and by the session\'s own, and reads the same nodes', async context => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const identity = createLogIdentity()
    const genesis = await createLog(host, { creator: identity })
    const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    context.onTestFinished(() => app.close())
    // Two compressible pages under a small root (sent plain), compressed by another encoder than
    // this one's (fflate at level 1), as another host may have: frames no store here would write
    const page = (n: number) => utf8(`page ${n}: ${'compressible text '.repeat(400)}`)
    const foreign = (plain: Uint8Array) => {
      const deflated = deflateRawDeterministic(plain, 1)
      const out = new Uint8Array(8 + deflated.byteLength)
      out.set([0x43, 0x5a, 0x42, 0x01]); new DataView(out.buffer).setUint32(4, plain.byteLength); out.set(deflated, 8)
      expect(out).not.toEqual(encodeCasBody(plain))
      return out
    }
    const pages = [computeCasHash(page(1)), computeCasHash(page(2))].sort()
    await app.cas.putManyVerified([1, 2].map(n => ({ hash: computeCasHash(page(n)), bytes: foreign(encodeCasNode(page(n), [])), partition: 'public' as const })))
    const root = await app.cas.put(utf8('root'), pages, 'public')
    await app.session.publishContent([root])
    const answer = await host.getContent(genesis.logId, [root], { encodings: ['deflate-raw'], closure: true })
    const sent = new Map(answer.nodes.map(n => [n.hash, n.encoded]))
    expect([...sent.keys()].sort()).toEqual([root, ...pages].sort())
    for (const n of [1, 2]) expect(sent.get(computeCasHash(page(n)))).toEqual(foreign(encodeCasNode(page(n), [])))
    const check = async (store: MemoryBytesStore, cas: ContentAddressedStore) => {
      for (const hash of pages) expect(await store.get(`${PUBLIC_CAS_STORE_PREFIX}${hash}`)).toEqual(sent.get(hash))
      for (const [i, hash] of [page(1), page(2)].map(p => [p, computeCasHash(p)] as const)) expect((await cas.get(hash, 'public'))!.bytes).toEqual(i)
      expect((await cas.get(root, 'public'))!.links).toEqual(pages)
    }
    const store = new MemoryBytesStore()
    const cold = new ContentAddressedStore({ store, maxCacheBytes: 1 })
    expect(await fetchBoundedContent(cold, [root], CONTENT_TREE_FETCH_LIMITS,
      hashes => host.getContent(genesis.logId, hashes, { encodings: ['deflate-raw'], closure: true }), 'tree', { closure: true })).toBe(3)
    await check(store, cold)
    const readerStore = new MemoryBytesStore()
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: readerStore, syncIntervalMs: 0, prefetch: false })
    context.onTestFinished(() => reader.close())
    expect(await reader.session.fetchContent([root])).toBe(3)
    await check(readerStore, reader.cas)
  })

  it('refuses a closure answer that carries a node no admitted node links, or counts past the node limit', async () => {
    const source = await graph()
    const other = await source.cas.put(utf8('unrelated'), [], 'public')
    const row = (hash: string) => ({ hash, encoded: source.encoded.get(hash)!, partition: 'public' as const })
    const unrelated = { hash: other, encoded: (await source.cas.getRaw(other, 'public'))!, partition: 'public' as const }
    const closure = { closure: true } as const
    const stuffed = vi.fn(async () => ({ nodes: [row(source.root), unrelated], absent: [] }))
    const cas = fresh()
    await expect(fetchBoundedContent(cas, [source.root], limits(), stuffed, 'tree', closure)).rejects.toThrow('CONTENT_FETCH_RESPONSE_INVALID')
    expect(await cas.get(source.root, 'public')).toBeNull()
    // A child before its parent is not linked yet when it arrives.
    const reordered = vi.fn(async () => ({ nodes: [row(source.left), row(source.root)], absent: [] }))
    await expect(fetchBoundedContent(fresh(), [source.root], limits(), reordered, 'tree', closure)).rejects.toThrow('CONTENT_FETCH_RESPONSE_INVALID')
    // Without `closure` the same well-formed closure answer is unsolicited.
    const whole = vi.fn(async () => ({ nodes: [row(source.root), row(source.left), row(source.right)], absent: [] }))
    await expect(fetchBoundedContent(fresh(), [source.root], limits(), whole)).rejects.toThrow('CONTENT_FETCH_RESPONSE_INVALID')
    expect(await fetchBoundedContent(fresh(), [source.root], limits(), whole, 'tree', closure)).toBe(3)
    // Carried nodes count against the node limit like requested ones, also down a chain where no
    // single node links more than one.
    await expect(fetchBoundedContent(fresh(), [source.root], limits({ maxNodes: 2 }), whole, 'tree', closure)).rejects.toThrow('CONTENT_FETCH_LIMIT_EXCEEDED:nodes')
    const chain: string[] = [await source.cas.put(utf8('end'), [], 'public')]
    for (let i = 0; i < 3; i++) chain.unshift(await source.cas.put(utf8(`link ${i}`), [chain[0]!], 'public'))
    const rows = await Promise.all(chain.map(async hash => ({ hash, encoded: (await source.cas.getRaw(hash, 'public'))!, partition: 'public' as const })))
    const down = vi.fn(async () => ({ nodes: rows, absent: [] }))
    await expect(fetchBoundedContent(fresh(), [chain[0]!], limits({ maxNodes: 2 }), down, 'tree', closure)).rejects.toThrow('CONTENT_FETCH_LIMIT_EXCEEDED:nodes')
    expect(await fetchBoundedContent(fresh(), [chain[0]!], limits({ maxNodes: 4 }), down, 'tree', closure)).toBe(4)
  })

  it('asks for a wide tree\'s next level in parallel requests, each answered to the host\'s budget, and admits a node two answers carry once', async () => {
    const source = fresh()
    // A root over 384 subtrees of one leaf each, and a node every subtree links: whichever request
    // asks for it, an answer before it in the round carries it too
    const shared = await source.put(utf8('shared by every subtree'), [], 'public')
    const middles: string[] = []
    for (let i = 0; middles.length < 384; i++) {
      const leaf = await source.put(utf8(`leaf ${i} `.padEnd(512, '.')), [], 'public')
      middles.push(await source.put(utf8(`subtree ${i}`), [leaf, shared].sort(), 'public'))
    }
    // The shared node sorts after the first request's share of the root's links: a later request asks for it
    const sorted = [...middles].sort()
    expect(shared > sorted[CONTENT_FETCH_PART_NODES]!).toBe(true)
    const root = await source.put(utf8('wide root'), [...middles, shared].sort(), 'public')
    const all = await source.reachable([root])
    const encoded = new Map<string, Uint8Array>()
    for (const hash of all) encoded.set(hash, (await source.getRaw(hash, 'public'))!)
    const total = [...encoded.values()].reduce((sum, bytes) => sum + bytes.length, 0)
    // A host whose closure answer stops at 16 KiB, breadth first from what was asked
    const BUDGET = 16 * 1024
    let inFlight = 0, most = 0
    const asked: (readonly string[])[] = []
    const host = vi.fn(async (hashes: readonly string[]) => {
      asked.push(hashes)
      inFlight++
      most = Math.max(most, inFlight)
      await new Promise(resolve => setTimeout(resolve, 5))
      inFlight--
      const nodes: { hash: string; encoded: Uint8Array; partition: 'public' }[] = []
      const queue = [...hashes]
      const seen = new Set<string>()
      let bytes = 0
      while (queue.length > 0) {
        const hash = queue.shift()!
        if (seen.has(hash)) continue
        seen.add(hash)
        const body = encoded.get(hash)!
        if (nodes.length > 0 && bytes + body.length > BUDGET) break
        bytes += body.length
        nodes.push({ hash, encoded: body, partition: 'public' })
        queue.push(...(await source.get(hash, 'public'))!.links)
      }
      return { nodes, absent: [] }
    })
    const cas = fresh()
    const bounds = { maxRoots: 1, maxNodes: all.size, maxEdges: 2 * all.size, maxBytes: total }
    // Every node once, within a budget of exactly the tree's bytes
    await expect(fetchBoundedContent(cas, [root], bounds, host, 'tree', { closure: true })).resolves.toBe(all.size)
    for (const hash of all) expect(await cas.getRaw(hash, 'public')).toEqual(encoded.get(hash))
    // The root's level went out as CONTENT_FETCH_PARALLEL requests at once, each capped at
    // CONTENT_FETCH_PART_NODES so every slice stays within CDN-cacheable HTTP GET URL limits.
    expect(most).toBe(CONTENT_FETCH_PARALLEL)
    expect(asked[1]!.length).toBe(CONTENT_FETCH_PART_NODES)
    expect(asked.every(batch => batch.length <= CONTENT_FETCH_PART_NODES)).toBe(true)
    // About total / (budget × parallel) rounds, not total / budget answers one after another
    const serial = Math.ceil(total / BUDGET)
    expect(host.mock.calls.length).toBeLessThan(serial * 2)
    const rounds = asked.length / CONTENT_FETCH_PARALLEL
    expect(rounds).toBeLessThan(serial / 2)
  })

  it('captures immutable limits and roots before awaiting an untrusted source', async () => {
    const source = await graph()
    const cas = fresh()
    const bound = { ...limits({ maxBytes: source.encoded.get(source.root)!.length }) }
    const roots = [source.root]
    const fetch = async (hashes: readonly string[]) => {
      bound.maxBytes = Number.MAX_SAFE_INTEGER
      roots.push(source.left)
      return source.fetch(hashes)
    }
    await expect(fetchBoundedContent(cas, roots, bound, fetch)).rejects.toThrow('CONTENT_FETCH_LIMIT_EXCEEDED:bytes')
    expect(await cas.get(source.left, 'public')).toBeNull()
    await expect(fetchBoundedContent(cas, [], limits({ maxBytes: Infinity }), source.fetch)).rejects.toThrow('CONTENT_FETCH_LIMITS_INVALID')
    expect(await fetchBoundedContent(cas, [], limits({ maxRoots: 0, maxNodes: 0, maxBytes: 0, maxEdges: 0 }))).toBe(0)
  })
})
