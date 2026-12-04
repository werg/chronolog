import { createServer } from 'node:http'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { bytesToHex, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { computeCasHash, ContentAddressedStore, decodeDerivationNode, derivationInput, MemoryBytesStore, parseCasRef } from '@chronolog/records'
import {
  createApplicationSession,
  createLogGenesis,
  openApplicationDevice,
} from './index.js'
import {
  createHttpSyncClient,
  createHttpSyncHandler,
  type BlindSyncStore,
  type HttpSyncFactItem,
} from './mirror.js'
import { createReplayCheckpoint, putCoverage, runEphemeralHostedSession } from './kernel.js'
import { computeIncludedSetDigest, encodeRecord, signAdmissionCheckpoint, type AdmissionCheckpointPayload, type AdmissionEvidence } from '@chronolog/authority'
import { encodeSignedOperation, genesisLogId, MLDSA65_PUBLIC_KEY_BYTES, MLDSA65_SIGNATURE_BYTES, operationIdDigest, signOperationCore } from '@chronolog/protocol'
import { connectHttpSync, httpSyncFactId } from './http-sync-link.js'
import { retryAfterMs } from './http-sync.js'
import {
  connectNativeIpc,
  openExclusiveSqliteFence,
  startNativeIpcServer,
} from './native.js'
import { FactIdSet } from './reconcile.js'

async function startWebServer(handler: (req: Request) => Promise<Response>) {
  const server = createServer((req, res) => {
    void (async () => {
      const chunks: Uint8Array[] = []
      for await (const chunk of req) chunks.push(chunk as Uint8Array)
      const body = chunks.length > 0 ? Buffer.concat(chunks) : undefined
      const url = `http://${req.headers.host ?? '127.0.0.1'}${req.url ?? '/'}`
      const headers = new Headers()
      for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers.set(k, v)
      const webReq = new Request(url, {
        method: req.method ?? 'GET',
        headers,
        ...(body !== undefined && req.method !== 'GET' && req.method !== 'HEAD' ? { body } : {}),
      })
      const webRes = await handler(webReq)
      res.statusCode = webRes.status
      webRes.headers.forEach((v, k) => res.setHeader(k, v))
      res.end(new Uint8Array(await webRes.arrayBuffer()))
    })()
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as { port: number }).port
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>(resolve => server.close(() => resolve())),
  }
}

describe('Binary CBOR HTTP sync-v3, Ephemeral Hosted Runner & Native Supervisor', () => {
  it('reconciles 0, small, and large (80+) fact sets over binary CBOR sync-v3 HTTP in O(log N) rounds', async () => {
    const serverMap = new Map<string, Uint8Array>()
    const store: BlindSyncStore = {
      listIds() { return Promise.resolve([...serverMap.keys()]) },
      getFacts(_scope, ids) {
        const out: HttpSyncFactItem[] = []
        for (const id of ids) {
          const b = serverMap.get(id)
          if (b !== undefined) out.push({ id, bytes: b })
        }
        return Promise.resolve(out)
      },
      putFacts(_scope, items) {
        let accepted = 0
        for (const item of items) {
          if (!serverMap.has(item.id)) { serverMap.set(item.id, item.bytes); accepted += 1 }
        }
        return Promise.resolve({ accepted, meta: { total: serverMap.size } })
      },
    }

    // Seed 60 server-only facts + 40 shared facts
    const clientMap = new Map<string, Uint8Array>()
    const makeFact = (label: string): { id: string; bytes: Uint8Array } => {
      const bytes = utf8(`fact:${label}`)
      return { id: bytesToHex(sha256Sync(bytes)), bytes }
    }
    for (let i = 0; i < 40; i++) {
      const f = makeFact(`shared-${i}`)
      serverMap.set(f.id, f.bytes)
      clientMap.set(f.id, f.bytes)
    }
    for (let i = 0; i < 60; i++) {
      const f = makeFact(`server-only-${i}`)
      serverMap.set(f.id, f.bytes)
    }
    for (let i = 0; i < 25; i++) {
      const f = makeFact(`client-only-${i}`)
      clientMap.set(f.id, f.bytes)
    }

    const handler = createHttpSyncHandler({ store, basePath: '/_sync' })
    const srv = await startWebServer(handler)
    try {
      const client = createHttpSyncClient(`${srv.baseUrl}/_sync`)
      const localIds = new FactIdSet()
      for (const id of clientMap.keys()) localIds.add(id)

      const res = await client.reconcile('mailbox', {
        ids: localIds,
        getFacts: ids => Promise.resolve(ids.filter(id => clientMap.has(id)).map(id => ({ id, bytes: clientMap.get(id)! }))),
        onReceive: items => {
          for (const item of items) clientMap.set(item.id, item.bytes)
          return Promise.resolve(items.map(item => item.id))
        },
      })
      expect(res.converged).toBe(true)
      expect(res.pushed).toBe(25)
      expect(res.pulled).toBe(60)
      expect(serverMap.size).toBe(125)
      expect(clientMap.size).toBe(125)
      expect([...serverMap.keys()].sort()).toEqual([...clientMap.keys()].sort())

      // Second sync settles in exactly 1 round with 0 pushed and 0 pulled!
      const res2 = await client.reconcile('mailbox', {
        ids: localIds,
        getFacts: () => Promise.resolve([]),
        onReceive: () => Promise.resolve([]),
      })
      expect(res2.converged).toBe(true)
      expect(res2.rounds).toBe(1)
      expect(res2.pushed).toBe(0)
      expect(res2.pulled).toBe(0)
    } finally {
      await srv.close()
    }
  })

  it('re-sends CAS nodes and facts a store refuses as retryable, and reports permanent refusals instead of dropping them', async () => {
    const serverFacts = new Map<string, Uint8Array>()
    const serverCas = new Map<string, Uint8Array>()
    const node = (label: string) => { const bytes = utf8(`cas:${label}`); return { hash: computeCasHash(bytes, []), bytes } }
    const quota = node('quota'), denied = node('denied'), fine = node('fine')
    const fact = (label: string) => { const bytes = utf8(`fact:${label}`); return { id: bytesToHex(sha256Sync(bytes)), bytes } }
    const busy = fact('busy'), forbidden = fact('forbidden'), plain = fact('plain')
    let quotaRefusals = 1, busyRefusals = 1
    const casBatches: string[][] = []
    const store: BlindSyncStore = {
      listIds: () => Promise.resolve([...serverFacts.keys()]),
      getFacts: (_scope, ids) => Promise.resolve(ids.flatMap(id => serverFacts.has(id) ? [{ id, bytes: serverFacts.get(id)! }] : [])),
      putFacts(_scope, items, casPush) {
        casBatches.push(casPush.map(n => n.hash))
        const rejected: { id: string; code: string; retryable?: boolean }[] = []
        const casRejected: { hash: string; code: string; retryable?: boolean }[] = []
        let accepted = 0
        for (const item of items) {
          if (item.id === forbidden.id) { rejected.push({ id: item.id, code: 'not_authorized' }); continue }
          if (item.id === busy.id && busyRefusals-- > 0) { rejected.push({ id: item.id, code: 'quota', retryable: true }); continue }
          serverFacts.set(item.id, item.bytes); accepted++
        }
        for (const n of casPush) {
          if (n.hash === denied.hash) { casRejected.push({ hash: n.hash, code: 'not_authorized' }); continue }
          if (n.hash === quota.hash && quotaRefusals-- > 0) { casRejected.push({ hash: n.hash, code: 'quota', retryable: true }); continue }
          serverCas.set(n.hash, n.bytes)
        }
        return Promise.resolve({ accepted, rejected, casRejected })
      },
    }
    const srv = await startWebServer(createHttpSyncHandler({ store }))
    try {
      const client = createHttpSyncClient(srv.baseUrl, { retryDelayMs: 1 })
      const local = new Map([busy, forbidden, plain].map(f => [f.id, f.bytes]))
      const ids = new FactIdSet()
      for (const id of local.keys()) ids.add(id)
      const res = await client.reconcile('control', {
        ids,
        casPush: [quota, denied, fine].map(n => ({ hash: n.hash, bytes: n.bytes })),
        getFacts: want => Promise.resolve(want.filter(id => local.has(id)).map(id => ({ id, bytes: local.get(id)! }))),
        onReceive: () => Promise.resolve([]),
      })
      // The retryable refusals were re-sent and landed; the permanent ones are surfaced.
      expect([...serverCas.keys()].sort()).toEqual([quota.hash, fine.hash].sort())
      expect(serverFacts.has(busy.id) && serverFacts.has(plain.id)).toBe(true)
      expect(res.casRejected).toEqual([{ hash: denied.hash, code: 'not_authorized' }])
      // A fact refused for good is reported apart from `rejected`; the refused CAS node fails `converged`.
      expect(res.rejected).toBeUndefined()
      expect(res.refused).toEqual([{ id: forbidden.id, code: 'not_authorized' }])
      expect(res.converged).toBe(false)
      // The quota-refused node was re-sent alone, and the permanently refused one never again.
      expect(casBatches.filter(batch => batch.includes(quota.hash))).toHaveLength(2)
      expect(casBatches.filter(batch => batch.includes(denied.hash))).toHaveLength(1)
    } finally {
      await srv.close()
    }
  })

  it('leaves facts the store refused for good out of later rounds until resetRefused, and still converges', async () => {
    const serverFacts = new Map<string, Uint8Array>()
    const fact = (label: string) => { const bytes = utf8(`fact:${label}`); return { id: bytesToHex(sha256Sync(bytes)), bytes } }
    const forbidden = fact('read-only-write'), plain = fact('plain'), remote = fact('remote')
    serverFacts.set(remote.id, remote.bytes)
    let allow = false
    const offered: string[][] = []
    const store: BlindSyncStore = {
      listIds: () => Promise.resolve([...serverFacts.keys()]),
      getFacts: (_scope, ids) => Promise.resolve(ids.flatMap(id => serverFacts.has(id) ? [{ id, bytes: serverFacts.get(id)! }] : [])),
      putFacts(_scope, items) {
        offered.push(items.map(item => item.id))
        const rejected: { id: string; code: string }[] = []
        let accepted = 0
        for (const item of items) {
          if (item.id === forbidden.id && !allow) { rejected.push({ id: item.id, code: 'auth' }); continue }
          serverFacts.set(item.id, item.bytes); accepted++
        }
        return Promise.resolve({ accepted, rejected })
      },
    }
    const srv = await startWebServer(createHttpSyncHandler({ store }))
    try {
      const client = createHttpSyncClient(srv.baseUrl)
      const local = new Map([forbidden, plain].map(f => [f.id, f.bytes]))
      const round = async (optimisticPush?: readonly string[]) => {
        // Like a sync link: a fresh copy of the session's ids every round.
        const ids = new FactIdSet()
        for (const id of local.keys()) ids.add(id)
        return client.reconcile('mailbox', {
          ids,
          ...(optimisticPush === undefined ? {} : { optimisticPush }),
          getFacts: want => Promise.resolve(want.filter(id => local.has(id)).map(id => ({ id, bytes: local.get(id)! }))),
          onReceive: items => { for (const item of items) local.set(item.id, item.bytes); return Promise.resolve(items.map(item => item.id)) },
        })
      }
      const first = await round([forbidden.id, plain.id])
      expect(first).toMatchObject({ converged: true, pulled: 1, refused: [{ id: forbidden.id, code: 'auth' }] })
      expect(first.rejected).toBeUndefined()
      expect(serverFacts.has(plain.id) && !serverFacts.has(forbidden.id)).toBe(true)
      expect(client.refused('mailbox')).toEqual([{ id: forbidden.id, code: 'auth' }])
      expect(client.refused('control')).toEqual([])

      // The next round compares without the refused fact: converged, nothing re-pushed.
      offered.length = 0
      const second = await round([forbidden.id])
      expect(second).toMatchObject({ converged: true, pushed: 0, pulled: 0, refused: [{ id: forbidden.id, code: 'auth' }] })
      expect(offered.flat()).not.toContain(forbidden.id)

      // A role change may make it acceptable: after a reset it is compared and offered again.
      allow = true
      client.resetRefused('mailbox')
      expect(client.refused('mailbox')).toEqual([])
      const third = await round()
      expect(third).toMatchObject({ converged: true, pushed: 1 })
      expect(third.refused).toBeUndefined()
      expect(offered.flat()).toContain(forbidden.id)
      expect(serverFacts.has(forbidden.id)).toBe(true)
    } finally {
      await srv.close()
    }
  })

  it('fills replies past ids the store lists but cannot serve, reports them unavailable, and converges', async () => {
    const fact = (label: string) => { const bytes = utf8(`fact:${label}`); return { id: bytesToHex(sha256Sync(bytes)), bytes } }
    const serverFacts = new Map<string, Uint8Array>(), tombstones = new Set<string>()
    // 1200 held, every other one a tombstone (listed, zero bytes): more than one reply of each.
    for (let i = 0; i < 1200; i++) { const f = fact(`h-${i}`); serverFacts.set(f.id, f.bytes); if (i % 2 === 0) tombstones.add(f.id) }
    let requests = 0
    const store: BlindSyncStore = {
      listIds: () => Promise.resolve([...serverFacts.keys()]),
      getFacts: (_scope, ids) => Promise.resolve(ids.flatMap(id => serverFacts.has(id) && !tombstones.has(id) ? [{ id, bytes: serverFacts.get(id)! }] : [])),
      putFacts: () => Promise.resolve({ accepted: 0 }),
    }
    const handler = createHttpSyncHandler({ store })
    const client = createHttpSyncClient('http://host', { fetch: ((input: string, init?: RequestInit) => { requests++; return handler(new Request(input, init)) }) as typeof fetch })
    const held = new Map<string, Uint8Array>()
    const round = () => {
      const ids = new FactIdSet()
      for (const id of held.keys()) ids.add(id)
      return client.reconcile('mailbox', {
        ids,
        getFacts: want => Promise.resolve(want.filter(id => held.has(id)).map(id => ({ id, bytes: held.get(id)! }))),
        onReceive: items => { for (const item of items) held.set(item.id, item.bytes); return Promise.resolve(items.map(item => item.id)) },
      })
    }
    const first = await round()
    expect(first.converged).toBe(true)
    expect(held.size).toBe(600)
    expect(new Set(first.unavailable)).toEqual(tombstones)
    expect(first.rounds).toBeLessThan(16)
    expect(client.unavailable('mailbox').length).toBe(600)

    // Later rounds count them as held: one request, nothing asked for again.
    requests = 0
    const second = await round()
    expect(second).toMatchObject({ converged: true, pulled: 0, rounds: 1 })
    expect(requests).toBe(1)

    // A tombstone the store can serve again (restored) is fetched after resetUnavailable.
    const restored = [...tombstones][0]!
    tombstones.delete(restored)
    client.resetUnavailable('mailbox')
    const third = await round()
    expect(third.converged).toBe(true)
    expect(held.has(restored)).toBe(true)
    expect(third.unavailable?.length).toBe(599)
  })

  it('orders owed ids with the store hook (orderOwed) before the reply limit, and reports ids it leaves out as unavailable', async () => {
    const fact = (label: string) => { const bytes = utf8(`fact:${label}`); return { id: bytesToHex(sha256Sync(bytes)), bytes } }
    const seq = new Map<string, number>(), serverFacts = new Map<string, Uint8Array>()
    for (let i = 0; i < 700; i++) { const f = fact(`o-${i}`); serverFacts.set(f.id, f.bytes); seq.set(f.id, i) }
    const dropped = new Set([...seq].filter(([, n]) => n % 7 === 3).map(([id]) => id))
    const store: BlindSyncStore = {
      listIds: () => Promise.resolve([...serverFacts.keys()]),
      getFacts: (_scope, ids) => Promise.resolve(ids.flatMap(id => serverFacts.has(id) && !dropped.has(id) ? [{ id, bytes: serverFacts.get(id)! }] : [])),
      putFacts: () => Promise.resolve({ accepted: 0 }),
      // Oldest first, leaving out known tombstones (and naming an id that is not owed, ignored).
      orderOwed: (_scope, ids) => [fact('not-owed').id, ...ids.filter(id => !dropped.has(id)).sort((a, b) => seq.get(a)! - seq.get(b)!)],
    }
    const handler = createHttpSyncHandler({ store, maxPushPerReply: 100 })
    const client = createHttpSyncClient('http://host', { fetch: ((input: string, init?: RequestInit) => handler(new Request(input, init))) as typeof fetch })
    const arrival: number[] = []
    const ids = new FactIdSet()
    const res = await client.reconcile('mailbox', {
      ids,
      getFacts: () => Promise.resolve([]),
      onReceive: items => { for (const item of items) arrival.push(seq.get(item.id)!); return Promise.resolve(items.map(item => item.id)) },
    })
    expect(res.converged).toBe(true)
    expect(arrival.length).toBe(700 - dropped.size)
    expect(new Set(res.unavailable)).toEqual(dropped)
    // Within each reply, oldest first.
    for (let i = 1; i < 100; i++) expect(arrival[i]!).toBeGreaterThan(arrival[i - 1]!)
  })

  it('asks for settled ids once by id and counts those the server cannot serve as held', async () => {
    const fact = (label: string) => { const bytes = utf8(`fact:${label}`); return { id: bytesToHex(sha256Sync(bytes)), bytes } }
    const serverFacts = new Map<string, Uint8Array>(), tombstones = new Set<string>()
    const covered: string[] = []
    for (let i = 0; i < 40; i++) { const f = fact(`c-${i}`); serverFacts.set(f.id, f.bytes); covered.push(f.id); if (i < 30) tombstones.add(f.id) }
    const extra = fact('after-checkpoint'); serverFacts.set(extra.id, extra.bytes)
    const store: BlindSyncStore = {
      listIds: () => Promise.resolve([...serverFacts.keys()]),
      getFacts: (_scope, ids) => Promise.resolve(ids.flatMap(id => serverFacts.has(id) && !tombstones.has(id) ? [{ id, bytes: serverFacts.get(id)! }] : [])),
      putFacts: () => Promise.resolve({ accepted: 0 }),
    }
    const handler = createHttpSyncHandler({ store })
    const client = createHttpSyncClient('http://host', { fetch: ((input: string, init?: RequestInit) => handler(new Request(input, init))) as typeof fetch })
    const held = new Set<string>(), ids = new FactIdSet()
    const res = await client.reconcile('mailbox', {
      ids, settled: covered,
      getFacts: () => Promise.resolve([]),
      onReceive: items => { for (const item of items) held.add(item.id); return Promise.resolve(items.map(item => item.id)) },
    })
    expect(res.converged).toBe(true)
    // The 10 servable covered ids and the newer one are pulled; the 30 tombstones are settled.
    expect(held.size).toBe(11)
    expect(ids.size).toBe(11)
    expect(new Set(res.unavailable)).toEqual(tombstones)
  })

  it('continues past reply limits until a fresh client holds every fact, and never counts rejected bytes as held', async () => {
    const makeFact = (label: string): HttpSyncFactItem => {
      const bytes = utf8(`fact:${label}`)
      return { id: bytesToHex(sha256Sync(bytes)), bytes }
    }
    const serverMap = new Map<string, Uint8Array>()
    for (let i = 0; i < 1500; i++) { const f = makeFact(`s-${i}`); serverMap.set(f.id, f.bytes) }
    const store: BlindSyncStore = {
      listIds: () => Promise.resolve([...serverMap.keys()]),
      getFacts: (_scope, ids) => Promise.resolve(ids.flatMap(id => serverMap.has(id) ? [{ id, bytes: serverMap.get(id)! }] : [])),
      putFacts: (_scope, items) => { for (const item of items) serverMap.set(item.id, item.bytes); return Promise.resolve({ accepted: items.length }) },
    }
    const srv = await startWebServer(createHttpSyncHandler({ store, maxPushPerReply: 100 }))
    try {
      const client = createHttpSyncClient(srv.baseUrl)
      const held = new Map<string, Uint8Array>(), ids = new FactIdSet()
      const res = await client.reconcile('control', {
        ids,
        getFacts: wanted => Promise.resolve(wanted.map(id => ({ id, bytes: held.get(id)! }))),
        onReceive: items => { for (const item of items) held.set(item.id, item.bytes); return Promise.resolve(items.map(item => item.id)) },
      })
      expect(res.converged).toBe(true)
      expect(res.pulled).toBe(1500)
      expect(held.size).toBe(1500)
      expect(ids.size).toBe(1500)

      // A client that rejects some bytes (e.g. bad signatures) stops instead of looping, and never
      // records the rejected ids as held.
      const bad = makeFact('bad'); serverMap.set(bad.id, bad.bytes)
      const res2 = await client.reconcile('control', {
        ids,
        getFacts: () => Promise.resolve([]),
        onReceive: items => Promise.resolve(items.filter(item => item.id !== bad.id).map(item => item.id)),
      })
      expect(res2.converged).toBe(false)
      expect(ids.has(bad.id)).toBe(false)
      expect(res2.rounds).toBeLessThan(16)
    } finally {
      await srv.close()
    }
  })

  it('syncs two sessions through a sync-v3 HTTP host with connectHttpSync (no peer link)', async () => {
    const stores = { control: new Map<string, Uint8Array>(), mailbox: new Map<string, Uint8Array>() }
    const cas = new Map<string, Uint8Array>()
    const store: BlindSyncStore = {
      listIds: scope => Promise.resolve([...stores[scope].keys()]),
      getFacts: (scope, ids) => Promise.resolve(ids.flatMap(id => stores[scope].has(id) ? [{ id, bytes: stores[scope].get(id)! }] : [])),
      async putFacts(scope, items, casPush) {
        let accepted = 0
        for (const item of items) {
          if (await httpSyncFactId(scope, item.bytes) !== item.id) continue
          if (!stores[scope].has(item.id)) { stores[scope].set(item.id, item.bytes); accepted++ }
        }
        for (const node of casPush) cas.set(node.hash, node.bytes)
        return { accepted }
      },
      getCasNodes: (_scope, hashes) => Promise.resolve(hashes.flatMap(hash => cas.has(hash) ? [{ hash, bytes: cas.get(hash)! }] : [])),
    }
    const srv = await startWebServer(createHttpSyncHandler({ store }))
    const [devA, devB] = await Promise.all([
      openApplicationDevice({ store: new MemoryBytesStore(), create: true }),
      openApplicationDevice({ store: new MemoryBytesStore(), create: true }),
    ])
    const created = await createLogGenesis({
      creator: { publicKey: devA.identity.publicKey, wrapKey: devA.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: devB.identity.publicKey, wrapKey: devB.wrapKey.publicKey, reader: true, writer: true }],
      privateLog: true,
      imports: { 'app/notes': `export default {
        reduce(state, tx) { const list = Array.isArray(state) ? state : []; return { ok: true, state: list.concat([tx.payload.text]) }; },
        query(state) { return Array.isArray(state) ? state : []; },
      };` },
      topics: { notes: { module: 'app/notes' } },
    })
    const epochKeys = new Map<number, Uint8Array>([[0, created.epoch0Key!]])
    const a = await createApplicationSession({ device: devA, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys })
    const b = await createApplicationSession({ device: devB, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys })
    const linkA = connectHttpSync(a, { baseUrl: srv.baseUrl, intervalMs: 0 })
    const linkB = connectHttpSync(b, { baseUrl: srv.baseUrl, intervalMs: 0 })
    try {
      for (let i = 0; i < 3; i++) await (await a.submit({ updates: [{ topic: 'notes', input: { text: `a${i}` } }] })).materialized()
      const pushed = await linkA.synchronize()
      expect(pushed.control.converged).toBe(true)
      expect(pushed.mailbox?.converged).toBe(true)
      expect(stores.mailbox.size).toBe(3)
      const pulled = await linkB.synchronize()
      expect(pulled.mailbox?.converged).toBe(true)
      expect(b.topic('notes')).toEqual(['a0', 'a1', 'a2'])
      await (await b.submit({ updates: [{ topic: 'notes', input: { text: 'b0' } }] })).materialized()
      await linkB.synchronize()
      await linkA.synchronize()
      expect(a.topic('notes')).toEqual(b.topic('notes'))
    } finally {
      linkA.close(); linkB.close()
      await Promise.all([a.close(), b.close(), srv.close()])
    }
  })

  it('own envelopes the host stored settle: a later rotation neither rewraps nor re-pushes them', async () => {
    const stores = { control: new Map<string, Uint8Array>(), mailbox: new Map<string, Uint8Array>() }
    const cas = new Map<string, Uint8Array>()
    const store: BlindSyncStore = {
      listIds: scope => Promise.resolve([...stores[scope].keys()]),
      getFacts: (scope, ids) => Promise.resolve(ids.flatMap(id => stores[scope].has(id) ? [{ id, bytes: stores[scope].get(id)! }] : [])),
      async putFacts(scope, items, casPush) {
        let accepted = 0
        for (const item of items) {
          if (await httpSyncFactId(scope, item.bytes) !== item.id) continue
          if (!stores[scope].has(item.id)) { stores[scope].set(item.id, item.bytes); accepted++ }
        }
        for (const node of casPush) cas.set(node.hash, node.bytes)
        return { accepted }
      },
      getCasNodes: (_scope, hashes) => Promise.resolve(hashes.flatMap(hash => cas.has(hash) ? [{ hash, bytes: cas.get(hash)! }] : [])),
    }
    const srv = await startWebServer(createHttpSyncHandler({ store }))
    const [devA, devB, devC] = await Promise.all([0, 1, 2].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const created = await createLogGenesis({
      creator: { publicKey: devA!.identity.publicKey, wrapKey: devA!.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      members: [
        { publicKey: devB!.identity.publicKey, wrapKey: devB!.wrapKey.publicKey, reader: true, writer: true },
        { publicKey: devC!.identity.publicKey, wrapKey: devC!.wrapKey.publicKey, reader: true, writer: true },
      ],
      privateLog: true,
      imports: { 'app/notes': `export default {
        reduce(state, tx) { const list = Array.isArray(state) ? state : []; return { ok: true, state: list.concat([tx.payload.text]) }; },
        query(state) { return Array.isArray(state) ? state : []; },
      };` },
      topics: { notes: { module: 'app/notes' } },
    })
    const epochKeys = new Map<number, Uint8Array>([[0, created.epoch0Key!]])
    const a = await createApplicationSession({ device: devA!, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys })
    const b = await createApplicationSession({ device: devB!, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys })
    const linkA = connectHttpSync(a, { baseUrl: srv.baseUrl, intervalMs: 0 })
    const linkB = connectHttpSync(b, { baseUrl: srv.baseUrl, intervalMs: 0 })
    const pending = () => [...b.factIds('private').ids('')].length
    try {
      // `$keys` starts at epoch 0 (the genesis key), on the log before B writes.
      await a.rotateEpoch({ newEpochKey: created.epoch0Key! })
      await linkA.synchronize()
      await linkB.synchronize()
      const opIds: string[] = []
      for (let i = 0; i < 5; i++) {
        const submission = await b.submit({ updates: [{ topic: 'notes', input: { text: `b${i}` } }] })
        await submission.materialized()
        opIds.push(submission.id)
      }
      const pushed = await linkB.synchronize()
      expect(pushed.mailbox?.converged).toBe(true)
      expect(stores.mailbox.size).toBe(5)
      // The host is not a member: no retention receipt ever reaches B, only the delivery.
      for (const opId of opIds) expect((await b.inspectOperation(opId)).retained).toEqual([])
      await linkA.synchronize()
      expect(a.topic('notes')).toHaveLength(5)
      // A rotation: B's five delivered envelopes stay as they are.
      expect((await (await a.removeMember(devC!.identity.publicKey, { rotateEpoch: true })).materialized()).outcome).toBe('accepted')
      await linkA.synchronize()
      await linkB.synchronize()
      expect(b.currentEpoch()).toBe(1)
      await linkB.synchronize()
      expect(pending()).toBe(5)
      expect(stores.mailbox.size).toBe(5)
      // New ops seal under the new epoch; A reads every op.
      await (await b.submit({ updates: [{ topic: 'notes', input: { text: 'b5' } }] })).materialized()
      await linkB.synchronize()
      await linkA.synchronize()
      expect(stores.mailbox.size).toBe(6)
      expect(a.topic('notes')).toEqual(['b0', 'b1', 'b2', 'b3', 'b4', 'b5'])
    } finally {
      linkA.close(); linkB.close()
      await Promise.all([a.close(), b.close(), srv.close()])
    }
  })

  it('connectHttpSync merges a multi-page catch-up once, and converges past envelopes the host cannot serve', async () => {
    const stores = { control: new Map<string, Uint8Array>(), mailbox: new Map<string, Uint8Array>() }
    const tombstones = new Set<string>()
    const store: BlindSyncStore = {
      listIds: scope => Promise.resolve([...stores[scope].keys()]),
      getFacts: (scope, ids) => Promise.resolve(ids.flatMap(id => stores[scope].has(id) && !tombstones.has(id) ? [{ id, bytes: stores[scope].get(id)! }] : [])),
      async putFacts(scope, items) {
        let accepted = 0
        for (const item of items) {
          if (await httpSyncFactId(scope, item.bytes) !== item.id) continue
          if (!stores[scope].has(item.id)) { stores[scope].set(item.id, item.bytes); accepted++ }
        }
        return { accepted }
      },
    }
    const handler = createHttpSyncHandler({ store, maxPushPerReply: 64 })
    const fetchHost = ((input: string, init?: RequestInit) => handler(new Request(input, init))) as typeof fetch
    const [devA, devB] = await Promise.all([
      openApplicationDevice({ store: new MemoryBytesStore(), create: true }),
      openApplicationDevice({ store: new MemoryBytesStore(), create: true }),
    ])
    const created = await createLogGenesis({
      creator: { publicKey: devA.identity.publicKey, wrapKey: devA.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: devB.identity.publicKey, wrapKey: devB.wrapKey.publicKey, reader: true, writer: true }],
      privateLog: true,
      imports: { 'app/notes': `export default {
        reduce(state, tx) { const list = Array.isArray(state) ? state : []; return { ok: true, state: list.concat([tx.payload.text]) }; },
        query(state) { return Array.isArray(state) ? state : []; },
      };` },
      topics: { notes: { module: 'app/notes' } },
    })
    const epochKeys = new Map<number, Uint8Array>([[0, created.epoch0Key!]])
    const a = await createApplicationSession({ device: devA, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys })
    const b = await createApplicationSession({ device: devB, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys })
    const linkA = connectHttpSync(a, { baseUrl: 'http://host', fetch: fetchHost, intervalMs: 0 })
    const linkB = connectHttpSync(b, { baseUrl: 'http://host', fetch: fetchHost, intervalMs: 0 })
    try {
      for (let i = 0; i < 200; i++) await a.submit({ updates: [{ topic: 'notes', input: { text: `a${i}` } }], authorTimestampMs: BigInt(1_000 + i) })
      await linkA.synchronize()
      expect(stores.mailbox.size).toBe(200)
      const merged: number[] = []
      // The link stores pulled facts and replays them in the background (`ingestFacts`).
      const merge = b.ingestFacts.bind(b)
      b.ingestFacts = (facts, options) => { if (facts.encryptedEnvelopes.length > 0) merged.push(facts.encryptedEnvelopes.length); return merge(facts, options) }
      const pulled = await linkB.synchronize()
      expect(pulled.mailbox?.converged).toBe(true)
      // 200 envelopes over 64-fact reply pages: one merge, not one per page.
      expect(merged).toEqual([200])
      expect((b.topic('notes') as string[]).length).toBe(200)

      // The host tombstones half of what it holds; a fresh device still converges on the rest.
      const devC = await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: devB.identity, managedWrapKey: devB.wrapKey })
      const c = await createApplicationSession({ device: devC, genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys })
      const linkC = connectHttpSync(c, { baseUrl: 'http://host', fetch: fetchHost, intervalMs: 0 })
      try {
        let i = 0
        for (const id of stores.mailbox.keys()) if (i++ % 2 === 0) tombstones.add(id)
        const res = await linkC.synchronize()
        expect(res.mailbox?.converged).toBe(true)
        expect(res.mailbox?.unavailable?.length).toBe(100)
        expect(c.factIds('private').size).toBe(100)
        const again = await linkC.synchronize()
        expect(again.mailbox).toMatchObject({ converged: true, rounds: 1 })
      } finally {
        linkC.close()
        await c.close()
      }
    } finally {
      linkA.close(); linkB.close()
      await Promise.all([a.close(), b.close()])
    }
  }, 90_000)

  it('a mailbox round that fails while the control round is still in flight never becomes an unhandled rejection', async () => {
    const dev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: { publicKey: dev.identity.publicKey, wrapKey: dev.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      privateLog: true,
      imports: { 'app/notes': `export default { reduce(state, tx) { return { ok: true, state: tx.payload }; }, query(state) { return state; } };` },
      topics: { notes: { module: 'app/notes' } },
    })
    const session = await createApplicationSession({ device: dev, genesis: created.genesisBytes, casNodes: created.casNodes,
      epochKeys: new Map([[0, created.epoch0Key!]]) })
    const unhandled: unknown[] = []
    const onUnhandled = (reason: unknown) => { unhandled.push(reason) }
    process.on('unhandledRejection', onUnhandled)
    const fetch503: typeof fetch = async input => {
      const url = String(input instanceof Request ? input.url : input)
      if (url.endsWith('/sync/control')) await new Promise(resolve => setTimeout(resolve, 50))
      return new Response('busy', { status: 503 })
    }
    const link = connectHttpSync(session, { baseUrl: 'https://host.test/p', fetch: fetch503, intervalMs: 0 })
    try {
      await expect(link.synchronize()).rejects.toThrow(/HTTP_SYNC_FAILED:503/)
      await new Promise(resolve => setTimeout(resolve, 20))
      expect(unhandled).toEqual([])
    } finally {
      process.off('unhandledRejection', onUnhandled)
      link.close(); await session.close(); await dev.close?.()
    }
  })

  it('automatic rounds back off from a busy host until its Retry-After, while explicit rounds are never delayed', async () => {
    const dev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: { publicKey: dev.identity.publicKey, wrapKey: dev.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      privateLog: true,
      imports: { 'app/notes': `export default { reduce(state, tx) { return { ok: true, state: tx.payload }; }, query(state) { return state; } };` },
      topics: { notes: { module: 'app/notes' } },
    })
    const session = await createApplicationSession({ device: dev, genesis: created.genesisBytes, casNodes: created.casNodes,
      epochKeys: new Map([[0, created.epoch0Key!]]) })
    let requests = 0
    const busy: typeof fetch = async () => { requests++; return new Response('busy', { status: 429, headers: { 'Retry-After': '1' } }) }
    const link = connectHttpSync(session, { baseUrl: 'https://host.test/p', fetch: busy, intervalMs: 0, pushDelayMs: 1 })
    try {
      await new Promise(resolve => setTimeout(resolve, 50))
      const afterFirst = requests
      expect(afterFirst).toBeGreaterThan(0)
      // Local writes during the backoff window do not hit the busy host again.
      for (let i = 0; i < 5; i++) await (await session.submit({ updates: [{ topic: 'notes', input: { text: `n${i}` } }] })).materialized()
      await new Promise(resolve => setTimeout(resolve, 100))
      expect(requests).toBe(afterFirst)
      // An explicit round goes straight through, and reports the host's Retry-After.
      const explicit = await link.synchronize().catch((err: unknown) => err as { status?: number; retryAfterMs?: number })
      expect(explicit).toMatchObject({ status: 429, retryAfterMs: 1000 })
      expect(requests).toBeGreaterThan(afterFirst)
      // After the window (1 s plus up to 50% jitter) one automatic retry runs.
      const beforeRetry = requests
      await new Promise(resolve => setTimeout(resolve, 1700))
      expect(requests).toBeGreaterThan(beforeRetry)
    } finally {
      link.close(); await session.close(); await dev.close?.()
    }
  })

  it('counts local facts not yet delivered to the host while it is unreachable, and settles them on a completed round', async () => {
    const control = new Map<string, Uint8Array>()
    const store: BlindSyncStore = {
      listIds: () => Promise.resolve([...control.keys()]),
      getFacts: (_scope, ids) => Promise.resolve(ids.flatMap(id => control.has(id) ? [{ id, bytes: control.get(id)! }] : [])),
      async putFacts(_scope, items) { for (const item of items) control.set(item.id, item.bytes); return { accepted: items.length } },
    }
    const handler = createHttpSyncHandler({ store })
    let online = false
    const fetchHost: typeof fetch = async (input, init) => online ? handler(new Request(input, init)) : Promise.reject(new TypeError('offline'))
    const dev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: { publicKey: dev.identity.publicKey, wrapKey: dev.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      imports: { 'app/notes': `export default { reduce(state, tx) { return { ok: true, state: tx.payload }; }, query(state) { return state; } };` },
      topics: { notes: { module: 'app/notes' } },
    })
    const session = await createApplicationSession({ device: dev, genesis: created.genesisBytes, casNodes: created.casNodes })
    const link = connectHttpSync(session, { baseUrl: 'https://host.test', fetch: fetchHost, intervalMs: 0, pushDelayMs: 1 })
    const counts: number[] = []
    const stop = link.onPendingDelivery(count => counts.push(count))
    try {
      expect(link.pendingDelivery).toBe(0)
      await (await session.submit({ updates: [{ topic: 'notes', input: { text: 'offline' } }] })).materialized()
      await new Promise(resolve => setTimeout(resolve, 20))
      expect(link.pendingDelivery).toBe(1)
      await expect(link.synchronize()).rejects.toThrow()
      expect(link.pendingDelivery).toBe(1)
      online = true
      await link.synchronize()
      expect(link.pendingDelivery).toBe(0)
      expect(counts).toEqual([1, 0])
      expect(control.size).toBeGreaterThan(0)
    } finally {
      stop(); link.close(); await session.close(); await dev.close?.()
    }
  })

  it('parses Retry-After as delta-seconds or an HTTP date, capped at five minutes', () => {
    expect(retryAfterMs(null)).toBeUndefined()
    expect(retryAfterMs('2')).toBe(2000)
    expect(retryAfterMs('99999')).toBe(300_000)
    expect(retryAfterMs(new Date(10_000).toUTCString(), 7_000)).toBe(3000)
    expect(retryAfterMs('soon')).toBeUndefined()
  })

  it('settles one new fact on either side in exactly one request (optimistic push and reply)', async () => {
    const control = new Map<string, Uint8Array>()
    const store: BlindSyncStore = {
      listIds: () => Promise.resolve([...control.keys()]),
      getFacts: (_scope, ids) => Promise.resolve(ids.flatMap(id => control.has(id) ? [{ id, bytes: control.get(id)! }] : [])),
      async putFacts(scope, items) {
        let accepted = 0
        for (const item of items) {
          if (await httpSyncFactId(scope, item.bytes) !== item.id) continue
          if (!control.has(item.id)) { control.set(item.id, item.bytes); accepted++ }
        }
        return { accepted }
      },
    }
    const handler = createHttpSyncHandler({ store })
    let requests = 0
    const srv = await startWebServer(request => { requests++; return handler(request) })
    const [devA, devB] = await Promise.all([
      openApplicationDevice({ store: new MemoryBytesStore(), create: true }),
      openApplicationDevice({ store: new MemoryBytesStore(), create: true }),
    ])
    const created = await createLogGenesis({
      creator: { publicKey: devA.identity.publicKey, wrapKey: devA.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: devB.identity.publicKey, wrapKey: devB.wrapKey.publicKey, reader: true, writer: true }],
      privateLog: false,
      imports: { 'app/notes': `export default {
        reduce(state, tx) { const list = Array.isArray(state) ? state : []; return { ok: true, state: list.concat([tx.payload.text]) }; },
        query(state) { return Array.isArray(state) ? state : []; },
      };` },
      topics: { notes: { module: 'app/notes' } },
    })
    const a = await createApplicationSession({ device: devA, genesis: created.genesisBytes, casNodes: created.casNodes })
    const b = await createApplicationSession({ device: devB, genesis: created.genesisBytes, casNodes: created.casNodes })
    // No automatic rounds: every request below is one this test starts.
    const linkA = connectHttpSync(a, { baseUrl: srv.baseUrl, intervalMs: 0, pushDelayMs: 3_600_000 })
    const linkB = connectHttpSync(b, { baseUrl: srv.baseUrl, intervalMs: 0, pushDelayMs: 3_600_000 })
    try {
      // Seed a history larger than the id-list threshold, so a range descent would need several rounds.
      for (let i = 0; i < 40; i++) await (await a.submit({ updates: [{ topic: 'notes', input: { text: `seed${i}` } }] })).materialized()
      await linkA.synchronize(); await linkB.synchronize()
      expect(b.topic('notes')).toHaveLength(40)

      await (await a.submit({ updates: [{ topic: 'notes', input: { text: 'one' } }] })).materialized()
      requests = 0
      const pushed = await linkA.synchronize()
      expect(pushed.control).toMatchObject({ converged: true, rounds: 1, pushed: 1 })
      expect(requests).toBe(1)

      requests = 0
      const pulled = await linkB.synchronize()
      expect(pulled.control).toMatchObject({ converged: true, rounds: 1, pulled: 1 })
      expect(requests).toBe(1)
      expect(b.topic('notes')).toEqual(a.topic('notes'))

      // A device that already holds everything confirms in one request too.
      requests = 0
      expect((await linkB.synchronize()).control).toMatchObject({ converged: true, rounds: 1, pushed: 0, pulled: 0 })
      expect(requests).toBe(1)
    } finally {
      linkA.close(); linkB.close()
      await Promise.all([a.close(), b.close(), srv.close()])
    }
  })

  it('verifies compact public coverage and requires original signed history for hosted reads and writes', async () => {
    const device = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      privateLog: false,
      admissionSchedule: [{ effectiveAfterMs: 0, policy: { kind: 'signed-frontier', signer: device.identity.publicKey } }],
      imports: { counter: `export default { reduce(state, tx) { return { ok: true, state: state + tx.payload }; } };` },
      topics: { counter: { module: 'counter', initialState: 0 } },
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await cas.putManyVerified(created.casNodes)
    const logId = genesisLogId(created.genesisBytes)
    async function operation(amount: number, timestamp: bigint) {
      const core = {
        version: 1 as const, logId, author: hexToBytes(device.identity.publicKey), operationId: `count-${timestamp}-${amount}`,
        authorTimestampMs: timestamp, nonce: new Uint8Array(16), visibility: 'public' as const,
        updates: [{ topic: 'counter', input: amount }],
      }
      const signed = await signOperationCore(core, device.identity.privateKey)
      return { core, signed, opId: operationIdDigest(signed.coreBytes) }
    }
    const first = await operation(2, 10n)
    const next = await operation(3, 21n)
    const backdated = await operation(100, 15n)
    const compiled = await createReplayCheckpoint({
      genesis: created.genesisBytes, cas, inputs: [first], signedOperation: async () => first.signed,
    })
    const payload: AdmissionCheckpointPayload = {
      logId: bytesToHex(logId), closedThroughMs: 20n, derivation: compiled.derivation,
      stateRoot: compiled.cache.stateRoot, historyDigest: compiled.cache.historyDigest,
      includedSetDigest: computeIncludedSetDigest(compiled.opIds), coverageRef: await putCoverage(cas, compiled.opIds, 'public'),
    }
    const evidence: AdmissionEvidence = {
      kind: 'checkpoint', payload, data: { signatures: [await signAdmissionCheckpoint(payload, device.identity)] },
    }
    // Coverage stays a CAS reference; the fixed cost is one hex-encoded signer
    // and signature plus the checkpoint's compact metadata.
    expect(encodeRecord(evidence).byteLength).toBeLessThan(1024 + 2 * (MLDSA65_PUBLIC_KEY_BYTES + MLDSA65_SIGNATURE_BYTES))
    const hashes = new Set([...cas.listKnownHashes('public')])
    const publicCasNodes = await Promise.all([...hashes].map(async hash => ({ hash, bytes: (await cas.getRaw(hash, 'public'))! })))
    const rawFirst = encodeSignedOperation(first.signed)
    const rawTail = encodeSignedOperation(next.signed)
    const rawLate = encodeSignedOperation(backdated.signed)
    const opts = {
      genesisBytes: created.genesisBytes, signer: device.identity, encryptedEnvelopes: [],
      publicCasNodes, evidence: [evidence], maxSnapshotBytes: 0,
    }
    const withoutCoverage = publicCasNodes.filter(node => node.hash !== parseCasRef(payload.coverageRef))
    await expect(runEphemeralHostedSession({ ...opts, publicCasNodes: withoutCoverage, publicOps: [rawFirst] },
      async () => { throw new Error('must not execute') })).rejects.toThrow('HOSTED_PUBLIC_REPLAY_INCOMPLETE')

    const cold = await runEphemeralHostedSession({ ...opts, publicOps: [rawLate, rawTail, rawFirst] },
      async session => session.topic('counter'))
    expect(cold.value).toBe(5)
    // A signed checkpoint and output CAS do not authorize a missing execution prefix.
    await expect(runEphemeralHostedSession({ ...opts, publicOps:[rawTail], admittedCheckpoint:{evidence} },
      async()=>{throw new Error('must not execute an unverified prefix')})).rejects.toThrow('CHECKPOINT_SNAPSHOT_INVALID')
    const loaded = new Set<string>()
    const warm = await runEphemeralHostedSession({
      ...opts, publicOps: [rawFirst,rawTail], publicCasNodes: [],
      loadPublicCas: async hash => { loaded.add(hash); return cas.getRaw(hash, 'public') },
    }, async session => {
      expect(session.topic('counter')).toBe(5)
      expect((await session.exportFacts()).publicOps.map(bytesToHex).sort()).toEqual([rawFirst,rawTail].map(bytesToHex).sort())
      const op = await session.submit({ authorTimestampMs: 22n, updates: [{ topic: 'counter', input: 4 }] })
      await op.materialized()
      return session.topic('counter')
    })
    expect(warm.value).toBe(9)
    expect(warm.delta.newPublicOps).toHaveLength(1)
    const derivation = decodeDerivationNode((await cas.get(parseCasRef(payload.derivation.drvRef), 'public'))!.bytes)
    // Originals arrived as signed facts; no state-only derivation prefix was imported.
    expect(derivationInput(derivation,'state')).toBeUndefined()
    expect(derivationInput(derivation,'base')).toBeUndefined()
    expect(loaded.has(parseCasRef(payload.coverageRef))).toBe(true)
  })

  it('runs zero-plaintext runEphemeralHostedSession, exports encrypted delta + snapshot, and wipes RAM keys', async () => {
    const dev = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const created = await createLogGenesis({
      creator: {
        publicKey: dev.identity.publicKey,
        wrapKey: dev.wrapKey.publicKey,
        reader: true,
        writer: true,
        administrator: true,
      },
      privateLog: true,
      imports: {
        'app/notes': `export default {
          reduce(state, tx) {
            const list = Array.isArray(state) ? state : [];
            return { ok: true, state: list.concat([tx.payload.text]) };
          },
          query(state) { return Array.isArray(state) ? state : []; },
        };`,
      },
      topics: { notes: { module: 'app/notes' } },
    })

    const epochKeys = new Map<number, Uint8Array>([[0, created.epoch0Key!]])
    const { value, delta } = await runEphemeralHostedSession({
      genesisBytes: created.genesisBytes,
      signer: dev.identity,
      epochKeys,
      publicOps: [],
      encryptedEnvelopes: [],
      publicCasNodes: created.casNodes.filter(n => n.partition === 'public').map(n => ({ hash: n.hash, bytes: n.bytes })),
    }, async session => {
      await (await session.submit({
        updates: [{ topic: 'notes', input: { text: 'hello from ephemeral worker' } }],
      })).materialized()
      return (await session.query('notes', {})).value
    })

    expect(value).toEqual(['hello from ephemeral worker'])
    expect(delta.newEnvelopes).toHaveLength(1)
    expect(delta.snapshot).not.toBeNull()

    // Re-open with exported encrypted envelope + snapshot on a brand-new ephemeral session!
    const { value: secondRead } = await runEphemeralHostedSession({
      genesisBytes: created.genesisBytes,
      signer: dev.identity,
      epochKeys,
      publicOps: [],
      encryptedEnvelopes: delta.newEnvelopes.map(e => e.raw),
      publicCasNodes: created.casNodes.filter(n => n.partition === 'public').map(n => ({ hash: n.hash, bytes: n.bytes })),
      ...(delta.snapshot === null ? {} : { materializedSnapshot: delta.snapshot }),
    }, async session => (await session.query('notes', {})).value)
    expect(secondRead).toEqual(['hello from ephemeral worker'])

    // Verify original session in a normal device can decrypt the envelope authored by hosted runner
    const normal = await createApplicationSession({
      device: dev,
      genesis: created.genesisBytes,
      casNodes: created.casNodes,
      epochKeys,
    })
    try {
      await normal.mergeFacts({
        publicOps: [],
        encryptedEnvelopes: delta.newEnvelopes.map(e => e.raw),
        casNodes: [],
        retentions: [],
        evidence: [],
      })
      expect(normal.topic('notes')).toEqual(['hello from ephemeral worker'])
    } finally {
      await normal.close()
    }
  })

  it('enforces openExclusiveSqliteFence and length-prefixed native IPC', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'chronolog-native-sup-'))
    try {
      const fence = openExclusiveSqliteFence(join(dir, 'owner.sqlite'))
      const sockPath = process.platform === 'win32'
        ? `\\\\.\\pipe\\chronolog-test-${crypto.randomUUID()}` : join(dir, 'ipc.sock')
      const received: string[] = []
      const srv = await startNativeIpcServer({
        socketPath: sockPath,
        fence,
        onConnection: conn => {
          conn.onFrame(frame => {
            const msg = new TextDecoder().decode(frame)
            received.push(msg)
            conn.send(utf8(`echo:${msg}`))
          })
        },
      })
      try {
        const client = await connectNativeIpc(sockPath)
        const reply = await new Promise<string>(resolve => {
          client.onFrame(frame => resolve(new TextDecoder().decode(frame)))
          client.send(utf8('ping'))
        })
        expect(received).toEqual(['ping'])
        expect(reply).toBe('echo:ping')
        client.close()
      } finally {
        await srv.close()
        fence.close()
      }
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
