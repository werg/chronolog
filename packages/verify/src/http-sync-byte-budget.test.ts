import { describe, expect, it } from 'vitest'
import fc from 'fast-check'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { computeCasHash, decodeCasNode, encodeCasNode, hashCasNode, MemoryBytesStore } from '@chronolog/records'
import { connectHttpSync, createApplicationSession, createLogGenesis, openApplicationDevice } from '@chronolog/peer-session'
import {
  createHttpSyncClient, createHttpSyncHandler, decodeHttpSyncPayload, encodeHttpSyncPayload,
  FactIdSet, type BlindSyncStore, type HttpSyncFactItem, type HttpSyncPayload,
} from '../../peer-session/src/http-sync.js'
import { normalizeVerifiedCasNode, type MirrorCasNode } from '../../peer-session/src/cas-mirror.js'

const fact = (label: string, length: number): HttpSyncFactItem => {
  const bytes = new Uint8Array(Math.max(length, 32)).fill(0xa5)
  bytes.set(sha256Sync(utf8(label)))
  return { id: bytesToHex(sha256Sync(bytes)), bytes }
}
const node = (label: string, length: number): MirrorCasNode => {
  const bytes = encodeCasNode(fact(label, length).bytes)
  return { hash: hashCasNode(bytes), bytes }
}
const idsOf = (facts: ReadonlyMap<string, Uint8Array>): FactIdSet => {
  const ids = new FactIdSet()
  for (const id of facts.keys()) ids.add(id)
  return ids
}

/** Real CBOR handler and hash-checking stores, compared with a plain immutable-map oracle. */
function transport(options: {
  readonly serverFacts?: readonly HttpSyncFactItem[]
  readonly localFacts?: readonly HttpSyncFactItem[]
  readonly serverNodes?: readonly MirrorCasNode[]
  readonly neededNodes?: readonly string[]
  readonly casSubgraphs?: boolean
  readonly requestBytes?: number
  readonly responseBytes?: number
  readonly retryFact?: string
  readonly retryCas?: string
  readonly refuseFact?: string
  readonly maxRounds?: number
}) {
  const serverFacts = new Map((options.serverFacts ?? []).map(item => [item.id, item.bytes]))
  const localFacts = new Map((options.localFacts ?? []).map(item => [item.id, item.bytes]))
  const serverNodes = new Map((options.serverNodes ?? []).map(item => [item.hash, item.bytes]))
  const localNodes = new Map<string, Uint8Array>()
  const attempts = new Map<string, number>()
  const store: BlindSyncStore = {
    listIds: async () => [...serverFacts.keys()],
    getFacts: async (_scope, ids) => ids.flatMap(id => serverFacts.has(id) ? [{ id, bytes: serverFacts.get(id)! }] : []),
    getCasNodes: async (_scope, hashes) => {
      const queue = [...hashes], seen = new Set<string>(), nodes: MirrorCasNode[] = []
      for (let i = 0; i < queue.length; i++) {
        const hash = queue[i]!, bytes = serverNodes.get(hash)
        if (seen.has(hash) || bytes === undefined) continue
        seen.add(hash); nodes.push({ hash, bytes })
        if (options.casSubgraphs) queue.push(...decodeCasNode(bytes).links)
      }
      return nodes
    },
    getMeta: async () => ({ casWant: (options.neededNodes ?? []).filter(hash => !serverNodes.has(hash)).slice(0, 256) }),
    async putFacts(_scope, items, nodes) {
      const rejected: { id: string; code: string; retryable?: boolean }[] = []
      const casRejected: { hash: string; code: string; retryable: boolean }[] = []
      let accepted = 0
      for (const item of items) {
        expect(bytesToHex(sha256Sync(item.bytes))).toBe(item.id)
        const n = (attempts.get(item.id) ?? 0) + 1; attempts.set(item.id, n)
        if (item.id === options.refuseFact) rejected.push({ id: item.id, code: 'auth' })
        else if (item.id === options.retryFact && n === 1) rejected.push({ id: item.id, code: 'quota', retryable: true })
        else { if (!serverFacts.has(item.id)) accepted++; serverFacts.set(item.id, item.bytes) }
      }
      for (const item of nodes) {
        const n = (attempts.get(item.hash) ?? 0) + 1; attempts.set(item.hash, n)
        if (item.hash === options.retryCas && n === 1) casRejected.push({ hash: item.hash, code: 'quota', retryable: true })
        else serverNodes.set(item.hash, item.bytes)
      }
      return { accepted, rejected, casRejected }
    },
  }
  // Exact wire-byte boundaries: plain bodies (compressed ones are covered in cas-compression tests).
  const handler = createHttpSyncHandler({ store, compression: 'none', ...(options.requestBytes === undefined ? {} : { maxRequestBytes: options.requestBytes }),
    ...(options.responseBytes === undefined ? {} : { maxResponseBytes: options.responseBytes }) })
  const requests: HttpSyncPayload[] = [], replies: HttpSyncPayload[] = [], requestSizes: number[] = [], replySizes: number[] = []
  let loseReplyAt = 0
  const http = createHttpSyncClient('https://host.example', {
    retryDelayMs: 0, compression: 'none',
    ...(options.maxRounds === undefined ? {} : { maxRounds: options.maxRounds }),
    ...(options.requestBytes === undefined ? {} : { maxRequestBytes: options.requestBytes }),
    fetch: async (input, init) => {
      const request = new Request(input, init)
      const bytes = new Uint8Array(await request.clone().arrayBuffer())
      expect(bytes.byteLength).toBeLessThanOrEqual(options.requestBytes ?? 8 * 1024 * 1024)
      requestSizes.push(bytes.byteLength); requests.push(decodeHttpSyncPayload(bytes))
      const response = await handler(request)
      if (!response.ok) throw new Error(`unexpected response ${response.status}: ${await response.text()}`)
      const raw = new Uint8Array(await response.clone().arrayBuffer())
      expect(raw.byteLength).toBeLessThanOrEqual(options.responseBytes ?? 16 * 1024 * 1024)
      replySizes.push(raw.byteLength); replies.push(decodeHttpSyncPayload(raw))
      if (requests.length === loseReplyAt) throw new Error('lost response')
      return response
    },
  })
  const local = {
    ids: idsOf(localFacts),
    getFacts: async (ids: readonly string[]) => ids.flatMap(id => localFacts.has(id) ? [{ id, bytes: localFacts.get(id)! }] : []),
    async onReceive(items: readonly HttpSyncFactItem[], nodes: readonly MirrorCasNode[]) {
      for (const item of items) {
        expect(bytesToHex(sha256Sync(item.bytes))).toBe(item.id)
        localFacts.set(item.id, item.bytes)
      }
      for (const item of nodes) {
        const verified = normalizeVerifiedCasNode(item.hash, item.bytes)
        expect(verified).not.toBeNull()
        localNodes.set(item.hash, verified!)
      }
      return items.map(item => item.id)
    },
  }
  return { http, local, serverFacts, localFacts, serverNodes, localNodes, requests, replies, requestSizes, replySizes, attempts,
    loseReply: (n: number) => { loseReplyAt = n } }
}

describe('Layer 3: byte-bounded HTTP fact and CAS reconciliation', () => {
  it('matches an immutable-map oracle across generated byte limits, partial replies and refusals', async () => {
    await fc.assert(fc.asyncProperty(
      fc.integer({ min: 4096, max: 12_288 }), fc.integer({ min: 4096, max: 12_288 }),
      fc.array(fc.integer({ min: 32, max: 1800 }), { minLength: 35, maxLength: 70 }),
      async (requestBytes, responseBytes, lengths) => {
        const all = lengths.map((length, i) => fact(`fact-${i}`, length))
        const upload = lengths.map((length, i) => node(`upload-${i}`, length))
        const download = lengths.map((length, i) => node(`download-${i}`, length))
        const shared = all.slice(0, 5), clientOnly = all.slice(5, 20), serverOnly = all.slice(20)
        const p = transport({ requestBytes, responseBytes, serverFacts: [...shared, ...serverOnly], localFacts: [...shared, ...clientOnly],
          serverNodes: download, retryFact: clientOnly[0]!.id, refuseFact: clientOnly[1]!.id, retryCas: upload[0]!.hash })
        const missing = node('unavailable', 32).hash
        const result = await p.http.reconcile('control', { ...p.local, optimisticPush: clientOnly.map(item => item.id),
          casPush: upload, casWant: [...download.map(item => item.hash), missing] })
        expect(result.converged).toBe(true)
        expect(result.rejected).toBeUndefined()
        expect(result.casRejected).toBeUndefined()
        expect(result.refused).toEqual([{ id: clientOnly[1]!.id, code: 'auth' }])
        expect([...p.serverFacts.keys()].sort()).toEqual(all.filter(item => item.id !== clientOnly[1]!.id).map(item => item.id).sort())
        expect([...p.localFacts.keys()].sort()).toEqual(all.map(item => item.id).sort())
        expect([...p.localNodes.keys()].sort()).toEqual(download.map(item => item.hash).sort())
        expect([...p.serverNodes.keys()].sort()).toEqual([...upload, ...download].map(item => item.hash).sort())
        expect(p.attempts.get(clientOnly[0]!.id)).toBe(2)
        expect(p.attempts.get(upload[0]!.hash)).toBe(2)
        expect(p.attempts.get(clientOnly[1]!.id)).toBe(1)
        expect(p.requests.length).toBeGreaterThan(1)
        expect(p.requests.length).toBeLessThan(256)
        for (const request of p.requests) {
          expect(request.push.length).toBeLessThanOrEqual(256)
          expect(request.ranges.length).toBeLessThanOrEqual(256)
          expect(request.casPush?.length ?? 0).toBeLessThanOrEqual(256)
          expect(request.casWant?.length ?? 0).toBeLessThanOrEqual(256)
        }
      }), { numRuns: 20, seed: 0x43cba1 })
  })

  it('uploads and downloads a complete 256-leaf 16 MiB DAG under the unchanged default limits', async () => {
    const leaves = Array.from({ length: 256 }, (_, i) => node(`proof-leaf-${i}`, 65_536))
    const rootBytes = encodeCasNode(utf8('large-cas-dag'), leaves.map(item => item.hash))
    const root = { hash: hashCasNode(rootBytes), bytes: rootBytes }
    const nodes = [...leaves, root]
    const p = transport({ neededNodes: nodes.map(item => item.hash) })
    const byHash = new Map(nodes.map(item => [item.hash, item]))
    expect(await p.http.reconcile('control', { ...p.local,
      getCasNodes: async hashes => hashes.flatMap(hash => byHash.has(hash) ? [byHash.get(hash)!] : []),
    })).toMatchObject({ converged: true })
    expect(p.serverNodes.size).toBe(nodes.length)
    expect(p.requests.length).toBeGreaterThan(1)
    const before = p.requests.length
    expect(await p.http.reconcile('control', { ...p.local, casWant: nodes.map(item => item.hash) })).toMatchObject({ converged: true })
    expect(p.requests.length - before).toBeGreaterThan(1)
    expect(p.replies.some(reply => reply.casMore === true)).toBe(true)
    expect(p.localNodes.size).toBe(nodes.length)
    expect(decodeCasNode(p.localNodes.get(root.hash)!).links).toEqual([...leaves.map(item => item.hash)].sort())
    for (const item of nodes) expect(hashCasNode(p.localNodes.get(item.hash)!)).toBe(item.hash)
  })

  it('pages many range lists and wanted ids with a request budget below the full root list', async () => {
    const shared = Array.from({ length: 160 }, (_, i) => fact(`range-shared-${i}`, 32))
    const local = Array.from({ length: 160 }, (_, i) => fact(`range-local-${i}`, 32))
    const remote = Array.from({ length: 160 }, (_, i) => fact(`range-remote-${i}`, 32))
    const p = transport({ requestBytes: 4096, responseBytes: 4096, localFacts: [...shared, ...local], serverFacts: [...shared, ...remote] })
    expect(await p.http.reconcile('control', { ...p.local, settled: remote.map(item => item.id) })).toMatchObject({ converged: true })
    expect(p.requests[0]!.ranges[0]).toHaveProperty('count', 480)
    const expected = [...shared, ...local, ...remote].map(item => item.id).sort()
    expect([...p.localFacts.keys()].sort()).toEqual(expected)
    expect([...p.serverFacts.keys()].sort()).toEqual(expected)
    expect(p.requests.some(request => request.ranges.some(range => 'ids' in range))).toBe(true)
    expect(p.requests.some(request => request.want.length > 0)).toBe(true)
  })

  it('preserves authorized BFS descendants within the shared byte/count budget without continuing omitted supplements', async () => {
    const leaves = Array.from({ length: 300 }, (_, i) => node(`prefetched-leaf-${i}`, i === 0 ? 32_000 : 128))
    const rootBytes = encodeCasNode(utf8('authorized-prefetch-root'), leaves.map(item => item.hash))
    const root = { hash: hashCasNode(rootBytes), bytes: rootBytes }
    const nodes = [root, ...leaves]
    for (const responseBytes of [16 * 1024 * 1024, rootBytes.byteLength + 2048]) {
      const p = transport({ responseBytes, serverNodes: nodes, casSubgraphs: true })
      expect(await p.http.reconcile('control', { ...p.local, casWant: [root.hash] })).toMatchObject({ converged: true, rounds: 1 })
      expect(p.replies[0]!.casPush?.[0]?.hash).toBe(root.hash)
      expect(p.replies[0]!.casMore).toBeUndefined()
      expect(p.localNodes.has(root.hash)).toBe(true)
      expect(p.localNodes.size).toBeGreaterThan(1)
      expect(p.localNodes.size).toBeLessThanOrEqual(256)
      expect(p.localNodes.size).toBeLessThan(nodes.length)
      if (responseBytes === 16 * 1024 * 1024) {
        expect(p.localNodes.size).toBe(256)
        const remaining = leaves.filter(item => !p.localNodes.has(item.hash)).map(item => item.hash)
        expect(await p.http.reconcile('control', { ...p.local, casWant: remaining })).toMatchObject({ converged: true })
        expect(p.localNodes.size).toBe(nodes.length)
      } else {
        expect(p.localNodes.has(leaves[0]!.hash)).toBe(false)
      }
    }
  })

  it('fits exact CBOR byte-string header boundaries and rejects an impossible item before fetching', async () => {
    for (const length of [23, 24, 255, 256, 65_535, 65_536]) {
      const bytes = new Uint8Array(length).fill(0x5a)
      const item = { hash: computeCasHash(bytes, []), bytes }
      const limit = encodeHttpSyncPayload({ format: 'chronolog-http-sync/v3', ranges: [], push: [], want: [], casPush: [item] }).byteLength
      const p = transport({ requestBytes: limit })
      expect(await p.http.reconcile('control', { ...p.local, casPush: [item] })).toMatchObject({ converged: true })
      expect(Math.max(...p.requestSizes)).toBe(limit)
      const tooSmall = transport({ requestBytes: limit - 1 })
      await expect(tooSmall.http.reconcile('control', { ...tooSmall.local, casPush: [item] })).rejects.toThrow('HTTP_SYNC_ITEM_TOO_LARGE:casPush')
      expect(tooSmall.requests).toHaveLength(0)
    }
  })

  it('uses only the required continuation fields at an exact response-byte boundary', async () => {
    const nodes = [node('exact-reply-1', 1000), node('exact-reply-2', 1000)]
    const root = new FactIdSet().summary('')
    const limit = encodeHttpSyncPayload({ format: 'chronolog-http-sync/v3', ranges: [], push: [], want: [], root, casPush: [nodes[0]!], casMore: true }).byteLength
    const handler = createHttpSyncHandler({ maxResponseBytes: limit, compression: 'none', store: {
      listIds: async () => [], getFacts: async () => [], putFacts: async () => ({ accepted: 0 }),
      getCasNodes: async (_scope, hashes) => nodes.filter(item => hashes.includes(item.hash)),
    } })
    const sizes: number[] = [], replies: HttpSyncPayload[] = [], received = new Set<string>()
    const http = createHttpSyncClient('https://host.example', { compression: 'none', fetch: async (input, init) => {
      const response = await handler(new Request(input, init))
      expect(response.status).toBe(200)
      const bytes = new Uint8Array(await response.clone().arrayBuffer())
      sizes.push(bytes.byteLength); replies.push(decodeHttpSyncPayload(bytes))
      return response
    } })
    expect(await http.reconcile('control', { ids: new FactIdSet(), getFacts: async () => [], casWant: nodes.map(item => item.hash),
      onReceive: async (_items, items) => { for (const item of items) received.add(item.hash); return [] },
    })).toMatchObject({ converged: true, rounds: 2 })
    expect(sizes[0]).toBe(limit)
    expect(replies[0]!.more).toBeUndefined()
    expect(replies[0]!.casMore).toBe(true)
    expect(received.size).toBe(2)
  })

  it('restarts after a lost response without losing deferred CAS nodes or repeating unavailable wants forever', async () => {
    const upload = Array.from({ length: 20 }, (_, i) => node(`retry-upload-${i}`, 1500))
    const download = Array.from({ length: 20 }, (_, i) => node(`retry-download-${i}`, 1500))
    const p = transport({ requestBytes: 4096, responseBytes: 4096, serverNodes: download })
    const options = { ...p.local, casPush: upload, casWant: [...download.map(item => item.hash), node('missing', 32).hash] }
    p.loseReply(2)
    await expect(p.http.reconcile('control', options)).rejects.toThrow('lost response')
    p.loseReply(0)
    expect(await p.http.reconcile('control', options)).toMatchObject({ converged: true })
    expect(p.localNodes.size).toBe(download.length)
    expect(p.serverNodes.size).toBe(upload.length + download.length)
    expect(p.requests.length).toBeLessThan(30)
  })

  it('keeps unsent CAS wants pending when the request-round budget expires', async () => {
    const nodes = Array.from({ length: 8 }, (_, i) => node(`budget-${i}`, 1500))
    const p = transport({ responseBytes: 4096, serverNodes: nodes, maxRounds: 1 })
    const result = await p.http.reconcile('control', { ...p.local, casWant: nodes.map(item => item.hash) })
    expect(result.converged).toBe(false)
    expect(p.localNodes.size).toBeGreaterThan(0)
    expect(p.localNodes.size).toBeLessThan(nodes.length)
    expect(p.requests).toHaveLength(1)
  })

  it('rejects a CAS reply item that cannot fit, and bounds a dishonest empty continuation', async () => {
    const item = node('oversize-reply', 5000)
    const p = transport({ responseBytes: 4096, serverNodes: [item] })
    await expect(p.http.reconcile('control', { ...p.local, casWant: [item.hash] })).rejects.toThrow('HTTP_SYNC_ITEM_TOO_LARGE:casPush')
    let requests = 0
    const http = createHttpSyncClient('https://host.example', { maxRounds: 3, compression: 'none', fetch: async () => {
      requests++
      return new Response(encodeHttpSyncPayload({ format: 'chronolog-http-sync/v3', ranges: [], push: [], want: [], casMore: true,
        root: new FactIdSet().summary('') }).slice())
    } })
    expect(await http.reconcile('control', { ids: new FactIdSet(), getFacts: async () => [], onReceive: async () => [], casWant: [item.hash] })).toMatchObject({ converged: false, rounds: 3 })
    expect(requests).toBe(3)
  })

  it('keeps locally authored facts pending across a byte-limited partial link round', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({ creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey }, privateLog: false })
    const session = await createApplicationSession({ device, genesis: created.genesisBytes, casNodes: created.casNodes })
    const held = new Map<string, Uint8Array>()
    const handler = createHttpSyncHandler({ compression: 'none', store: {
      listIds: async () => [...held.keys()], getFacts: async () => [],
      putFacts: async (_scope, items) => { for (const item of items) held.set(item.id, item.bytes); return { accepted: items.length } },
    } })
    const link = connectHttpSync(session, { baseUrl: 'https://host.example', intervalMs: 0, pushDelayMs: 3_600_000, maxRounds: 1, maxPushPerRequest: 1,
      fetch: async (input, init) => handler(new Request(input, init)) })
    try {
      await link.synchronize()
      for (let i = 0; i < 3; i++) {
        const control = await session.submit({ updates: [{ topic: '$admission', input: { action: 'setMinClientVersion', version: '1.0.' + i } }] })
        expect((await control.materialized()).outcome).toBe('accepted')
      }
      expect(link.pendingDelivery).toBe(3)
      const first = await link.synchronize()
      expect(first.control.converged).toBe(false)
      expect(link.pendingDelivery).toBe(2)
      await link.synchronize(); await link.synchronize()
      expect(link.pendingDelivery).toBe(0)
    } finally { link.close(); await session.close(); await device.close?.() }
  })
})
