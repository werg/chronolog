import { utf8 } from '@chronolog/canonical'
import { BYTES_STORE_BATCH_LIMIT, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { contentInStore } from './content-host.js'
import { LOG_SERVICE_CONTENT_BATCH_BYTES, LOG_SERVICE_CONTENT_READ_AHEAD } from './log-session-wire-limits.js'
import { createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'

/** Bytes that do not compress: stored plain, as a host's shared image keeps every node. */
function noise(seed: number, length: number): Uint8Array {
  const out = new Uint8Array(length)
  let x = (seed * 0x9e3779b1) >>> 0 || 1
  for (let i = 0; i < length; i++) { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; out[i] = x & 0xff }
  return out
}

/**
 * A host's shared store a round trip away: each read waits, and is counted by key, with the most
 * reads out at once. `fail` makes a key's read throw.
 */
function remote(inner: MemoryBytesStore) {
  const reads = new Map<string, number>()
  let out = 0, most = 0
  const fail = new Set<string>()
  const store = {
    async get(key: string) {
      reads.set(key, (reads.get(key) ?? 0) + 1)
      out++; most = Math.max(most, out)
      try {
        await new Promise(resolve => setTimeout(resolve, 2))
        if (fail.has(key)) throw new Error(`STORE_READ_FAILED:${key}`)
        return await inner.get(key)
      } finally { out-- }
    },
    put: () => Promise.reject(new Error('read only')),
    delete: () => Promise.reject(new Error('read only')),
  }
  return { store, reads, fail, most: () => most, reset: () => { reads.clear(); most = 0 } }
}

/** `remote`, serving a batch in one call (`getMany`, as a host's pack reads do), each call's keys recorded; `failBatches` makes a call fail whole. */
function batched(inner: MemoryBytesStore) {
  const base = remote(inner)
  const calls: (readonly string[])[] = []
  const state = { failBatches: false }
  const store = {
    ...base.store,
    async getMany(keys: readonly string[]) {
      calls.push(keys)
      await new Promise(resolve => setTimeout(resolve, 2))
      if (keys.length > BYTES_STORE_BATCH_LIMIT) throw new Error('BYTES_STORE_BATCH_LIMIT')
      if (state.failBatches) throw new Error('BATCH_READ_FAILED')
      return Promise.all(keys.map(async key => { if (base.fail.has(key)) throw new Error(`STORE_READ_FAILED:${key}`); return inner.get(key) }))
    },
  }
  return { ...base, store, calls, state }
}

/** A shared image over 300 pages of 20 KiB (6 MiB, three answers' budget), and a page log on a host reading it. */
async function hosted(options: { readonly batches?: true } = {}) {
  const inner = new MemoryBytesStore()
  const image = new ContentAddressedStore({ store: inner })
  const pages = await Promise.all(Array.from({ length: 300 }, (_, i) => image.put(noise(i + 1, 20 * 1024), [], 'public')))
  // One page that compresses: stored as a frame, sent as it is stored
  const text = await image.put(utf8('compressible '.repeat(2000)), [], 'public')
  const root = await image.put(utf8('image'), [...pages, text].sort(), 'public')
  const shared = options.batches === true ? batched(inner) : remote(inner)
  const nodes = new Set([root, text, ...pages])
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), content: [contentInStore({ store: shared.store, whole: async hashes => hashes.map(h => h === root) })] })
  const genesis = await createLog(host, { creator: createLogIdentity() })
  return { host, logId: genesis.logId, inner, shared, root, text, pages, nodes }
}

/** The answer as the host reads one node after another: the requested ones, then what they link breadth first, to the byte budget. */
async function oneByOne(inner: MemoryBytesStore, hashes: readonly string[], closure: boolean) {
  const image = new ContentAddressedStore({ store: inner })
  const nodes: string[] = [], absent: string[] = [], linked: string[] = []
  let bytes = 0
  const add = async (hash: string) => {
    const stored = await inner.get(`cas/pub/${hash}`)
    if (stored === null) return 'absent'
    if (nodes.length > 0 && bytes + stored.byteLength > LOG_SERVICE_CONTENT_BATCH_BYTES) return 'full'
    nodes.push(hash)
    bytes += stored.byteLength
    if (closure) linked.push(...(await image.get(hash, 'public'))!.links)
    return 'added'
  }
  for (const hash of hashes) {
    if (nodes.includes(hash)) continue
    const added = await add(hash)
    if (added === 'absent') absent.push(hash)
    if (added === 'full') return { nodes, absent }
  }
  for (const hash of linked) if (!nodes.includes(hash) && await add(hash) === 'full') break
  return { nodes, absent }
}

describe('a content answer from a store a round trip away', () => {
  it('reads each node once, LOG_SERVICE_CONTENT_READ_AHEAD at a time, and is the answer read one node after another gives', async () => {
    const { host, logId, inner, shared, root } = await hosted()
    shared.reset()
    const answer = await host.getContent(logId, [root], { encodings: ['deflate-raw'], closure: true })
    const expected = await oneByOne(inner, [root], true)
    // The same nodes, in the same order, cut off at the same node, with the bodies as stored
    expect(answer.nodes.map(n => n.hash)).toEqual(expected.nodes)
    expect(answer.nodes.length).toBeLessThan(302)
    for (const n of answer.nodes) expect(n.encoded).toEqual(await inner.get(`cas/pub/${n.hash}`))
    // Each node read once, in parallel windows
    for (const n of answer.nodes) expect(shared.reads.get(`cas/pub/${n.hash}`)).toBe(1)
    expect([...shared.reads.values()].every(n => n === 1)).toBe(true)
    // past the cut-off, at most what the margin of a batch adds: half the nodes of the answer
    expect(shared.reads.size).toBeLessThanOrEqual(answer.nodes.length * 3 / 2 + LOG_SERVICE_CONTENT_READ_AHEAD)
    expect(shared.most()).toBe(LOG_SERVICE_CONTENT_READ_AHEAD)
  })

  it('answers a node it lacks, one whose read fails past the cut-off and one that is not what it is named, as one node after another does', async () => {
    const { host, logId, inner, shared, root, text, pages } = await hosted()
    const missing = 'ab'.repeat(32)
    // Requested, with one the host lacks among them: absent, read once, and the others still come
    shared.reset()
    const asked = [pages[3]!, missing, text, pages[3]!, pages[7]!]
    const answer = await host.getContent(logId, asked, { encodings: ['deflate-raw'] })
    expect(answer).toEqual({ ...await oneByOne(inner, asked, false), nodes: expect.anything() })
    expect(answer.nodes.map(n => n.hash)).toEqual([pages[3], text, pages[7]])
    expect(answer.absent).toEqual([missing])
    expect(shared.reads.get(`cas/pub/${missing}`)).toBe(1)
    // A read the answer never reaches may fail: the answer is unchanged. (The first node past the
    // budget is read either way: its size is what cuts the answer off.)
    const full = await oneByOne(inner, [root], true)
    const beyond = [...pages, text].sort().filter(h => !full.nodes.includes(h)).slice(1)
    expect(beyond.length).toBeGreaterThan(LOG_SERVICE_CONTENT_READ_AHEAD)
    for (const hash of beyond) shared.fail.add(`cas/pub/${hash}`)
    await expect(host.getContent(logId, [root], { encodings: ['deflate-raw'], closure: true }).then(a => a.nodes.map(n => n.hash))).resolves.toEqual(full.nodes)
    shared.fail.clear()
    // A node within the answer that is not what it is named fails it, as before
    const victim = full.nodes[5]!
    await inner.put(`cas/pub/${victim}`, (await inner.get(`cas/pub/${full.nodes[6]!}`))!)
    await expect(host.getContent(logId, [root], { encodings: ['deflate-raw'], closure: true })).rejects.toThrow(`CAS_CORRUPT: ${victim}`)
  })

  it('reads a batch in one call where the store serves one, the same answer, and a batch that fails is read again key by key', async () => {
    const { host, logId, inner, shared, root } = await hosted({ batches: true })
    const { calls, state } = shared as ReturnType<typeof batched>
    const expected = await oneByOne(inner, [root], true)
    calls.length = 0
    shared.reset()
    const answer = await host.getContent(logId, [root], { encodings: ['deflate-raw'], closure: true })
    expect(answer.nodes.map(n => n.hash)).toEqual(expected.nodes)
    // Every node through a batch call, each key once: the root, LOG_SERVICE_CONTENT_READ_AHEAD of
    // its links, then a batch sized by what the budget has left, which is more than one call takes
    const keys = calls.flat()
    expect(new Set(keys).size).toBe(keys.length)
    for (const n of answer.nodes) expect(keys).toContain(`cas/pub/${n.hash}`)
    expect(answer.nodes.length).toBeGreaterThan(90)
    expect(calls.length).toBeLessThanOrEqual(4)
    expect(keys.length).toBeLessThanOrEqual(answer.nodes.length * 3 / 2 + LOG_SERVICE_CONTENT_READ_AHEAD)
    expect(shared.reads.size).toBe(0)
    // A batch call that fails whole: each of its keys is read alone, and the answer is the same
    state.failBatches = true
    shared.reset()
    expect((await host.getContent(logId, [root], { encodings: ['deflate-raw'], closure: true })).nodes.map(n => n.hash)).toEqual(expected.nodes)
    for (const n of answer.nodes) expect(shared.reads.get(`cas/pub/${n.hash}`)).toBe(1)
  })
})

it('shares a pending transfer across clients without sharing their buffers', async () => {
  const inner = new MemoryBytesStore()
  const image = new ContentAddressedStore({ store: inner })
  const hash = await image.put(utf8('shared image'), [], 'public')
  const shared = remote(inner)
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(),
    content: [contentInStore({ store: shared.store, whole: async hashes => hashes.map(h => h === hash) })] })
  const { logId } = await createLog(host, { creator: createLogIdentity() })
  const [a, b] = await Promise.all([host.getContent(logId, [hash]), host.getContent(logId, [hash])])
  expect(shared.reads.get('cas/pub/' + hash)).toBe(1)
  expect(a.nodes[0]!.encoded).toEqual(b.nodes[0]!.encoded)
  expect(a.nodes[0]!.encoded.buffer).not.toBe(b.nodes[0]!.encoded.buffer)
})
