import { QuickJsSandbox } from '@chronolog/materializer'
import {
  ContentAddressedStore,
  encodeCasBody,
  encodeCasNode,
  hashCasNode,
  isCompressedCasBody,
  MemoryBytesStore,
  PUBLIC_CAS_STORE_PREFIX,
  type CasCompression,
} from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import {
  CAS_BODY_ENCODING_HEADER,
  CAS_SUBGRAPH_MEDIA_TYPE,
  createBytesStoreCasMirrorStore,
  createCasAdapterMirrorStore,
  createCasMirrorClient,
  createCasMirrorHandler,
  decodeCasSubgraphBundle,
  encodeCasSubgraphBundle,
} from './cas-mirror.js'
import { fetchBoundedContent } from './content-fetch.js'
import { createHttpSyncHandler, decodeHttpSyncPayload, encodeHttpSyncPayload, type BlindSyncStore } from './http-sync.js'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'

/** A 4 KiB guest RAM page: zero but for a few words. */
function page(seed: number): Uint8Array {
  const bytes = new Uint8Array(4096)
  for (let i = 0; i < 32; i++) bytes[(seed * 257 + i * 113) % 4096] = (seed + i) | 1
  return bytes
}

async function source(compression: CasCompression = 'deflate-raw') {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore(), compression })
  const leaves = [] as string[]
  for (let i = 0; i < 8; i++) leaves.push(await cas.put(page(i), [], 'public'))
  const root = await cas.put(page(99), leaves, 'public')
  return { cas, root, leaves }
}

describe('compressed CAS transfer over the mirror', () => {
  it.each(['ignore', 'reject'])('bounds static mirror BFS when servers %s subgraph queries', async behavior => {
    const { cas, leaves } = await source()
    const child = await cas.put(page(88), [leaves[0]!, leaves[1]!], 'public')
    const siblings = [child, ...leaves.slice(1)].sort()
    const root = await cas.put(page(99), siblings, 'public')
    const reads: string[] = []
    let active = 0, peak = 0
    const mirror = createCasMirrorClient('https://m.test', { fetch: async input => {
      const url = new URL(new Request(input).url)
      if (url.search && behavior === 'reject') return new Response(null, { status: 404 })
      const hash = url.pathname.split('sha256-')[1]!
      reads.push(hash)
      peak = Math.max(peak, ++active)
      const bytes = await cas.getRaw(hash, 'public')
      if (hash === siblings[0]) await new Promise(resolve => setTimeout(resolve, 0))
      active--
      return new Response(bytes!.slice())
    } })
    const result = await mirror.fetchSubgraph(root, { maxNodes: 10 })
    expect(result.map(n => n.hash)).toEqual([root, ...siblings, leaves[0]])
    expect(peak).toBe(6)
    reads.length = 0
    expect((await mirror.fetchSubgraph(root, { maxNodes: 3 })).map(n => n.hash)).toEqual([root, ...siblings.slice(0, 2)])
    expect(reads).toEqual([root, ...siblings.slice(0, 2)])
  })

  it('serves compressed bodies only to clients that read them, and interoperates in every mix', async () => {
    const { cas, root, leaves } = await source()
    for (const server of ['deflate-raw', 'none'] as const) {
      const handler = createCasMirrorHandler({ store: createCasAdapterMirrorStore(cas), compression: server })
      for (const client of ['deflate-raw', 'none'] as const) {
        const headers: Record<string, string> = client === 'none' ? {} : { [CAS_BODY_ENCODING_HEADER]: 'deflate-raw' }
        const response = await handler(new Request(`https://m.test/cas/sha256-${root}?subgraph=1`, { headers }))
        expect(response.headers.get(CAS_BODY_ENCODING_HEADER)).toBe(server === 'none' ? null : 'deflate-raw')
        const bundle = decodeCasSubgraphBundle(new Uint8Array(await response.arrayBuffer()))
        expect(bundle.nodes.every(node => isCompressedCasBody(node.bytes))).toBe(server !== 'none' && client !== 'none')
        const mirror = createCasMirrorClient('https://m.test', { compression: client, fetch: (input, init) => handler(new Request(input, init)) })
        const fetched = await mirror.fetchSubgraph(root)
        expect(fetched.map(node => node.hash).sort()).toEqual([root, ...leaves].sort())
        for (const node of fetched) expect(hashCasNode(node.bytes)).toBe(node.hash)
      }
    }
    // A single-node GET stays plain (it serves Range requests).
    const handler = createCasMirrorHandler({ store: createCasAdapterMirrorStore(cas) })
    const single = await handler(new Request(`https://m.test/cas/sha256-${leaves[0]}`, { headers: { [CAS_BODY_ENCODING_HEADER]: 'deflate-raw' } }))
    expect(new Uint8Array(await single.arrayBuffer())).toEqual(encodeCasNode(page(0)))
  })

  it('pushes compressed bodies once the mirror reads them, and refuses tampered or inflating batches', async () => {
    const { cas, root, leaves } = await source()
    const store = new MemoryBytesStore()
    const handler = createCasMirrorHandler({ store: createBytesStoreCasMirrorStore(store), allowWrites: true, maxSubgraphBytes: 64 * 1024 })
    const sent: Uint8Array[] = []
    const mirror = createCasMirrorClient('https://m.test', { fetch: async (input, init) => {
      const request = new Request(input, init)
      if (request.method === 'POST') sent.push(new Uint8Array(await request.clone().arrayBuffer()))
      return handler(request)
    } })
    const nodes = await Promise.all([root, ...leaves].map(async hash => ({ hash, bytes: (await cas.getRaw(hash, 'public'))! })))
    expect(await mirror.pushSubgraph(root, nodes)).toBe(true)
    // The first push went plain; after any response the client knows the mirror reads frames.
    expect(decodeCasSubgraphBundle(sent[0]!).nodes.some(node => isCompressedCasBody(node.bytes))).toBe(false)
    expect(await mirror.pushSubgraph(root, nodes)).toBe(true)
    expect(decodeCasSubgraphBundle(sent[1]!).nodes.every(node => isCompressedCasBody(node.bytes))).toBe(true)
    expect(sent[1]!.byteLength).toBeLessThan(sent[0]!.byteLength / 8)
    // The mirror store holds bodies compressed at rest and serves them back verified.
    expect(isCompressedCasBody((await store.get(`mirror/cas/${leaves[0]}`))!)).toBe(true)
    expect((await mirror.fetchNode(leaves[0]!))!.bytes).toEqual(encodeCasNode(page(0)))

    const post = (body: Uint8Array) => handler(new Request('https://m.test/cas/batch', { method: 'POST', headers: { 'Content-Type': CAS_SUBGRAPH_MEDIA_TYPE }, body: body.slice() }))
    const tampered = encodeCasBody(encodeCasNode(page(0))).slice()
    tampered[tampered.byteLength - 2] = tampered[tampered.byteLength - 2]! ^ 0x10
    expect((await post(encodeCasSubgraphBundle(leaves[0]!, [{ hash: leaves[0]!, bytes: tampered }]))).status).toBe(400)
    const swapped = encodeCasBody(encodeCasNode(page(1)))
    expect((await post(encodeCasSubgraphBundle(leaves[0]!, [{ hash: leaves[0]!, bytes: swapped }]))).status).toBe(400)
    // Small frames that together inflate past the batch's plain bound (64 KiB here).
    const big = await Promise.all(Array.from({ length: 20 }, async (_, i) => {
      const plain = encodeCasNode(new Uint8Array(8192).fill(i + 1))
      return { hash: hashCasNode(plain), bytes: encodeCasBody(plain) }
    }))
    expect((await post(encodeCasSubgraphBundle(big[0]!.hash, big))).status).toBe(413)
  })
})

describe('compressed CAS transfer over HTTP sync', () => {
  it('replies with compressed bodies only when asked, and refuses a tampered compressed push', async () => {
    const plain = encodeCasNode(page(3))
    const hash = hashCasNode(plain)
    const stored: { hash: string; bytes: Uint8Array }[] = []
    const store: BlindSyncStore = {
      listIds: async () => [],
      getFacts: async () => [],
      putFacts: async (_endpoint, _items, cas) => { stored.push(...cas); return { accepted: 0 } },
      getCasNodes: async (_endpoint, hashes) => hashes.includes(hash) ? [{ hash, bytes: plain }] : [],
    }
    const handler = createHttpSyncHandler({ store })
    const call = async (payload: Parameters<typeof encodeHttpSyncPayload>[0]) => handler(new Request('https://h.test/sync/control', { method: 'POST', body: encodeHttpSyncPayload(payload).slice() }))
    const base = { format: 'chronolog-http-sync/v3', ranges: [], push: [], want: [], casWant: [hash] } as const
    const asked = decodeHttpSyncPayload(new Uint8Array(await (await call({ ...base, casEncodings: ['deflate-raw'] })).arrayBuffer()))
    expect(asked.casEncodings).toEqual(['deflate-raw'])
    expect(isCompressedCasBody(asked.casPush![0]!.bytes)).toBe(true)
    const notAsked = decodeHttpSyncPayload(new Uint8Array(await (await call(base)).arrayBuffer()))
    expect(notAsked.casPush![0]!.bytes).toEqual(plain)

    const ok = await call({ format: 'chronolog-http-sync/v3', ranges: [], push: [], want: [], casPush: [{ hash, bytes: encodeCasBody(plain) }] })
    expect(ok.status).toBe(200)
    expect(stored).toEqual([{ hash, bytes: plain }])
    const tampered = encodeCasBody(plain).slice(); tampered[10] = tampered[10]! ^ 0xff
    const bad = await call({ format: 'chronolog-http-sync/v3', ranges: [], push: [], want: [], casPush: [{ hash, bytes: tampered }] })
    expect(bad.status).toBe(400)
  })
})

describe('compressed content on the log service', () => {
  it('puts and gets compressed bodies, bounds fetched frames, and keeps plain callers plain', async () => {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const identity = createLogIdentity()
    const genesis = await createLog(host, {
      creator: identity,
      domains: [{ domain: 'files', label: 'public', isDefaultDomain: true, topics: ['files'], order: 'arrival' }],
    })
    const { cas, root, leaves } = await source()
    const session = (store: ContentAddressedStore) => new LogSession({
      logId: genesis.logId, identity, host, domains: genesis.domains, modules: { cas: store, sandbox: new QuickJsSandbox() },
    })
    const publisher = session(cas)
    await publisher.bootFromHost()
    expect(await publisher.publishContent([root])).toBe(leaves.length + 1)
    // The service holds the content compressed at rest.
    expect(isCompressedCasBody((await host.store.get(`${PUBLIC_CAS_STORE_PREFIX}${leaves[0]}`))!)).toBe(true)

    const compressed = await host.getContent(genesis.logId, [root, ...leaves], { encodings: ['deflate-raw'] })
    expect(compressed.nodes.every(node => isCompressedCasBody(node.encoded))).toBe(true)
    const plain = await host.getContent(genesis.logId, [root, ...leaves])
    expect(plain.nodes.every(node => !isCompressedCasBody(node.encoded))).toBe(true)
    expect(plain.nodes.map(node => hashCasNode(node.encoded))).toEqual(plain.nodes.map(node => node.hash))

    for (const mode of ['deflate-raw', 'none'] as const) {
      const reader = new ContentAddressedStore({ store: new MemoryBytesStore(), compression: mode })
      expect(await session(reader).fetchContent([root])).toBe(leaves.length + 1)
      for (const hash of leaves) expect(await reader.getRaw(hash, 'public')).toEqual(await cas.getRaw(hash, 'public'))
    }

    // A bounded fetch holds a frame to its declared plain size and refuses one that lies.
    const limits = { maxRoots: 1, maxNodes: 1, maxBytes: 4096, maxEdges: 0 }
    const leaf = leaves[0]!
    const answer = (encoded: Uint8Array) => async () => ({ nodes: [{ hash: leaf, encoded, partition: 'public' as const }], absent: [] })
    await expect(fetchBoundedContent(new ContentAddressedStore({ store: new MemoryBytesStore() }), [leaf], limits, answer(encodeCasBody(encodeCasNode(page(0))))))
      .rejects.toThrow('CONTENT_FETCH_LIMIT_EXCEEDED:bytes')
    const lying = encodeCasBody(encodeCasNode(page(0))).slice()
    new DataView(lying.buffer).setUint32(4, 100)
    await expect(fetchBoundedContent(new ContentAddressedStore({ store: new MemoryBytesStore() }), [leaf], { ...limits, maxBytes: 1 << 20 }, answer(lying)))
      .rejects.toThrow('CONTENT_FETCH_NODE_INVALID')
    // A frame of 1 MiB of zeros that declares 4111 bytes: inflation stops at the declared size.
    const bomb = encodeCasBody(encodeCasNode(new Uint8Array(1 << 20))).slice()
    new DataView(bomb.buffer).setUint32(4, 4111)
    await expect(fetchBoundedContent(new ContentAddressedStore({ store: new MemoryBytesStore() }), [leaf], { ...limits, maxBytes: 1 << 20 }, answer(bomb)))
      .rejects.toThrow('CONTENT_FETCH_NODE_INVALID')
  })
})

describe('compressed CAS transfer between peers', () => {
  it('sends stored public bodies compressed only when asked, keeps private ones plain, and ingests either', async () => {
    const { createLogGenesis } = await import('./genesis.js')
    const { openApplicationDevice } = await import('./device.js')
    const { createApplicationSession } = await import('./runtime.js')
    const devices = await Promise.all([0, 1].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const created = await createLogGenesis({
      creator: { publicKey: devices[0]!.identity.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      imports: { 'app/main': 'export default { reduce(s, tx) { return { ok: true, state: tx.payload } } }' },
      topics: { main: { module: 'app/main' } },
    })
    const [a, b] = await Promise.all(devices.map(device => createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })))
    try {
      const pub = await a!.cas.put(page(5), [], 'public')
      const priv = await a!.cas.put(page(6), [], 'private')
      const asked = await a!.exportCasNodes([pub, priv], true, { compression: 'deflate-raw' })
      expect(asked.map(node => [node.partition, isCompressedCasBody(node.bytes)])).toEqual([['public', true], ['private', false]])
      const plain = await a!.exportCasNodes([pub], true)
      expect(isCompressedCasBody(plain[0]!.bytes)).toBe(false)
      const sub = await a!.exportCasNodes([pub], false, { subgraph: true, compression: 'deflate-raw' })
      expect(isCompressedCasBody(sub[0]!.bytes)).toBe(true)
      // The receiving peer inflates, checks and stores them like plain nodes.
      await (await b!.ingestFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [asked[0]!], retentions: [], evidence: [] })).materialized
      expect((await b!.cas.get(pub, 'public'))!.bytes).toEqual(page(5))
      const tampered = asked[0]!.bytes.slice(); tampered[9] = tampered[9]! ^ 0x40
      await expect(b!.ingestFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [{ ...asked[0]!, hash: hashCasNode(encodeCasNode(page(7))), bytes: tampered }], retentions: [], evidence: [] }))
        .rejects.toThrow(/HASH_MISMATCH|CAS_/u)
    } finally { await Promise.all([a!.close(), b!.close()]) }
  })
})
