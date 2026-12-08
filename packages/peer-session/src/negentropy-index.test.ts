import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { NegentropyReconciler, computeNegentropyFingerprint, type NegentropyItem, type NegentropyMessage } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { NegentropyIndex, negentropyFingerprint, type NegentropyIndexStore } from './negentropy-index.js'

/** A seeded generator, so a failure names the set that caused it. */
function rng(seed: number): () => number {
  let x = seed >>> 0 || 1
  return () => {
    x ^= x << 13
    x ^= x >>> 17
    x ^= x << 5
    return (x >>> 0) / 2 ** 32
  }
}

const idOf = (n: number, salt: string) => bytesToHex(sha256Sync(utf8(`${salt}:${n}`)))

function memoryStore(): NegentropyIndexStore & { reads: number } {
  const map = new Map<string, unknown>()
  const store = {
    reads: 0,
    get: <T,>(key: string) => {
      store.reads++
      return Promise.resolve((map.get(key) ?? null) as T | null)
    },
    put: (key: string, value: unknown) => void map.set(key, structuredClone(value)),
  }
  return store
}

async function indexOf(items: readonly NegentropyItem[]): Promise<{ index: NegentropyIndex; store: ReturnType<typeof memoryStore> }> {
  const store = memoryStore()
  const index = new NegentropyIndex(store, 'n/')
  for (const it of items) await index.insert(it)
  return { index, store }
}

/** Run a whole reconciliation from `client`'s side against `answer`, returning what each lacks. */
async function sync(
  client: NegentropyReconciler,
  answer: (m: NegentropyMessage) => Promise<{ nextMessage: NegentropyMessage | null; haveIds: readonly string[]; needIds: readonly string[] }>,
) {
  const serverHas: string[] = []
  const serverNeeds: string[] = []
  const transcript: unknown[] = []
  let msg: NegentropyMessage | null = client.initiate()
  for (let round = 0; msg !== null && round < 64; round++) {
    const res = await answer(msg)
    transcript.push(res)
    serverHas.push(...res.haveIds)
    serverNeeds.push(...res.needIds)
    if (res.nextMessage === null) break
    const back = client.reconcile(res.nextMessage)
    serverHas.push(...back.needIds)
    serverNeeds.push(...back.haveIds)
    msg = back.nextMessage
  }
  return { serverHas: [...new Set(serverHas)].sort(), serverNeeds: [...new Set(serverNeeds)].sort(), transcript }
}

describe('persistent Negentropy index', () => {
  it('fingerprints exactly as the kernel does', () => {
    const items = Array.from({ length: 40 }, (_, i) => ({ timestamp: i, id: idOf(i, 'fp') }))
    let sum = 0n
    for (const it of items) {
      let v = 0n
      for (let i = 31; i >= 0; i--) v = (v << 8n) | BigInt(parseInt(it.id.slice(i * 2, i * 2 + 2), 16))
      sum += v
    }
    expect(negentropyFingerprint(sum, items.length)).toBe(computeNegentropyFingerprint(items))
    expect(negentropyFingerprint(0n, 0)).toBe(computeNegentropyFingerprint([]))
  })

  it('answers every round exactly as the in-memory reconciler over the same items', async () => {
    for (const seed of [1, 7, 42, 1234, 99991]) {
      const r = rng(seed)
      const n = 50 + Math.floor(r() * 1500)
      const all = Array.from({ length: n }, (_, i) => ({ timestamp: r() < 0.2 ? 0 : Math.floor(r() * 5000), id: idOf(i, `s${seed}`) }))
      const serverItems = all.filter(() => r() < 0.9)
      const clientItems = all.filter(() => r() < 0.85)
      // Insert in a shuffled order: the tree's shape must not change the answers
      const shuffled = [...serverItems].sort(() => r() - 0.5)
      const { index } = await indexOf(shuffled)
      expect(await index.size()).toBe(new Set(serverItems.map(i => `${i.timestamp}:${i.id}`)).size)

      const viaMemory = await sync(new NegentropyReconciler(clientItems), m => Promise.resolve(new NegentropyReconciler(serverItems).reconcile(m)))
      const viaIndex = await sync(new NegentropyReconciler(clientItems), m => index.reconcile(m))
      expect(viaIndex.transcript).toEqual(viaMemory.transcript)
      const serverIds = new Set(serverItems.map(i => i.id))
      const clientIds = new Set(clientItems.map(i => i.id))
      expect(viaIndex.serverHas).toEqual([...serverIds].filter(id => !clientIds.has(id)).sort())
      expect(viaIndex.serverNeeds).toEqual([...clientIds].filter(id => !serverIds.has(id)).sort())
    }
  })

  it('ignores an item it already holds', async () => {
    const { index, store } = await indexOf([{ timestamp: 1, id: idOf(1, 'd') }])
    await index.insert({ timestamp: 1, id: idOf(1, 'd') })
    expect(await index.size()).toBe(1)
    expect(store.reads).toBeGreaterThan(0)
  })

  it('reads a number of nodes per round that does not grow with the set', async () => {
    const readsFor = async (n: number): Promise<number> => {
      const items = Array.from({ length: n }, (_, i) => ({ timestamp: i, id: idOf(i, `g${n}`) }))
      const { index, store } = await indexOf(items)
      // A client one item behind: the first round splits the whole range
      const client = new NegentropyReconciler(items.slice(0, -1))
      store.reads = 0
      await index.reconcile(client.initiate())
      return store.reads
    }
    const small = await readsFor(5_000)
    const large = await readsFor(40_000)
    // Height grows by at most one level between these sizes; a scan would read 8x more
    expect(large).toBeLessThanOrEqual(small + 20)
    expect(large).toBeLessThan(200)
  // Building the 40k-item index takes ~9 s alone; the default 30 s is too tight under a full-suite load
  }, 120_000)
})
