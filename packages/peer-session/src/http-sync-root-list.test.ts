import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import {
  createHttpSyncClient,
  createHttpSyncHandler,
  decodeHttpSyncPayload,
  FactIdSet,
  ROOT_ID_LIST_MAX,
  type BlindSyncStore,
  type HttpSyncPayload,
} from './http-sync.js'

const fact = (label: string): { id: string; bytes: Uint8Array } => {
  const bytes = utf8(`fact:${label}`)
  return { id: bytesToHex(sha256Sync(bytes)), bytes }
}

/** A host (in-process handler) and a client; counts requests and records the first one. */
function pair(serverLabels: readonly string[], clientLabels: readonly string[], coveredLabels: readonly string[] = [], bodilessLabels: readonly string[] = []) {
  const server = new Map(serverLabels.map(l => { const f = fact(l); return [f.id, f.bytes] as const }))
  const client = new Map(clientLabels.map(l => { const f = fact(l); return [f.id, f.bytes] as const }))
  const store: BlindSyncStore = {
    listIds: () => Promise.resolve([...server.keys()]),
    getFacts: (_scope, ids) => Promise.resolve(ids.flatMap(id => { const b = server.get(id); return b === undefined ? [] : [{ id, bytes: b }] })),
    putFacts: (_scope, items) => {
      let accepted = 0
      for (const item of items) if (!server.has(item.id)) { server.set(item.id, item.bytes); accepted++ }
      return Promise.resolve({ accepted })
    },
  }
  const handler = createHttpSyncHandler({ store })
  const requests: HttpSyncPayload[] = []
  const http = createHttpSyncClient('https://host.example', {
    fetch: async (input, init) => {
      requests.push(decodeHttpSyncPayload(new Uint8Array(init!.body as Uint8Array)))
      return handler(new Request(input, init))
    },
  })
  const ids = new FactIdSet()
  for (const id of client.keys()) ids.add(id)
  for (const l of bodilessLabels) ids.add(fact(l).id)
  const reconcile = () => http.reconcile('mailbox', {
    ids,
    getFacts: want => Promise.resolve(want.flatMap(id => { const b = client.get(id); return b === undefined ? [] : [{ id, bytes: b }] })),
    onReceive: items => { for (const item of items) client.set(item.id, item.bytes); return Promise.resolve(items.map(item => item.id)) },
    ...(coveredLabels.length > 0 ? { covered: coveredLabels.map(l => fact(l).id) } : {}),
  })
  const converged = () => [...server.keys()].sort().join() === [...client.keys()].sort().join() && ids.count('') === client.size
  return { reconcile, requests, converged, server, client }
}

const labels = (prefix: string, n: number): string[] => Array.from({ length: n }, (_, i) => `${prefix}-${i}`)

describe('sync-v3 HTTP: small sets open with their id list', () => {
  it('settles a host superset in one round trip', async () => {
    const p = pair([...labels('shared', 100), ...labels('host', 40)], labels('shared', 100))
    const res = await p.reconcile()
    expect(res).toMatchObject({ converged: true, rounds: 1, pulled: 40, pushed: 0 })
    expect(p.requests[0]!.ranges).toEqual([{ prefix: '', ids: expect.any(Array) }])
    expect(p.converged()).toBe(true)
  })

  it('settles a host subset in two requests (the reply wants, the next request pushes)', async () => {
    const p = pair(labels('shared', 60), [...labels('shared', 60), ...labels('client', 40)])
    const res = await p.reconcile()
    expect(res).toMatchObject({ converged: true, rounds: 2, pulled: 0, pushed: 40 })
    expect(p.converged()).toBe(true)
  })

  it('settles differences on both sides, and equal sets, without a range descent', async () => {
    const p = pair([...labels('shared', 30), ...labels('host', 50)], [...labels('shared', 30), ...labels('client', 20)])
    expect(await p.reconcile()).toMatchObject({ converged: true, rounds: 2, pulled: 50, pushed: 20 })
    expect(p.converged()).toBe(true)
    expect(await p.reconcile()).toMatchObject({ converged: true, rounds: 1, pulled: 0, pushed: 0 })
    expect(p.requests.every(r => r.ranges.every(range => 'ids' in range && range.prefix === ''))).toBe(true)
  })

  it('pages a large host surplus to a small client across passes', async () => {
    const p = pair([...labels('shared', 5), ...labels('host', 700)], labels('shared', 5))
    const res = await p.reconcile()
    expect(res).toMatchObject({ converged: true, pulled: 700 })
    expect(p.converged()).toBe(true)
  })

  it('keeps sets above the limit on the summary path', async () => {
    const n = ROOT_ID_LIST_MAX + 1
    const p = pair([...labels('shared', n), 'host-1'], labels('shared', n))
    const res = await p.reconcile()
    expect(res).toMatchObject({ converged: true, pulled: 1 })
    expect(p.requests[0]!.ranges).toEqual([{ prefix: '', count: n, fp: expect.any(Uint8Array) }])
    expect(p.converged()).toBe(true)
    const q = pair([...labels('shared', 2000), ...labels('host', 3)], labels('shared', 2000))
    const big = await q.reconcile()
    expect(big).toMatchObject({ converged: true, pulled: 3 })
    expect(big.rounds).toBeGreaterThan(1)
    expect('count' in q.requests[0]!.ranges[0]!).toBe(true)
  })
})

describe('sync-v3 HTTP: ids a settled frontier covers', () => {
  it('counts covered ids as held: never pulled, never pushed, converged', async () => {
    const p = pair([...labels('shared', 20), ...labels('history', 60)], labels('shared', 20), labels('history', 60))
    expect(await p.reconcile()).toMatchObject({ converged: true, pulled: 0, pushed: 0 })
    expect(p.client.size).toBe(20)
    // Covered ids the host lacks are not offered either.
    const q = pair(labels('shared', 10), labels('shared', 10), labels('elsewhere', 5))
    expect(await q.reconcile()).toMatchObject({ pulled: 0, pushed: 0 })
    expect(q.server.size).toBe(10)
  })
})

describe('sync-v3 HTTP: ids held in name only', () => {
  // Superseded admission evidence: its digest stays a held id, its body is gone. A host that
  // pruned the same checkpoint lacks the id, and this side can never push it.
  for (const [label, shared] of [['a small set', 20], ['a large set', ROOT_ID_LIST_MAX + 200]] as const) {
    it(`converges when this side lists an id it cannot produce and the host lacks (${label})`, async () => {
      const p = pair([...labels('shared', shared), 'host-new'], labels('shared', shared), [], ['superseded'])
      expect(await p.reconcile()).toMatchObject({ converged: true, pulled: 1, pushed: 0 })
      expect(p.server.has(fact('superseded').id)).toBe(false)
      // Remembered: the next call opens with matching roots.
      expect(await p.reconcile()).toMatchObject({ converged: true, rounds: 1, pulled: 0, pushed: 0 })
    })
  }

  it('still compares a name-only id the host holds as held', async () => {
    const p = pair([...labels('shared', 20), 'superseded'], labels('shared', 20), [], ['superseded'])
    expect(await p.reconcile()).toMatchObject({ converged: true, rounds: 1, pulled: 0, pushed: 0 })
  })
})
