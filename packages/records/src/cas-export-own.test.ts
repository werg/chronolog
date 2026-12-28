import { describe, expect, it } from 'vitest'
import { perfCounters, utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from './bytes-store.js'
import { isCompressedCasBody } from './cas-body-encoding.js'
import { ContentAddressedStore, decodeCasNode, encodeCasNode, trustedCasNodeLinks } from './cas.js'

const counters = (): { readonly sha: number; readonly cbor: number } => {
  const now = perfCounters()
  return { sha: now['sha256Sync.bytes'] ?? 0, cbor: now['cbor.decode.bytes'] ?? 0 }
}

/** A diamond over a compressible leaf (stored as a compressed frame) and a small one. */
async function diamond(store: MemoryBytesStore): Promise<{ readonly cas: ContentAddressedStore; readonly root: string; readonly nodes: readonly string[] }> {
  const cas = new ContentAddressedStore({ store })
  const big = await cas.put(new Uint8Array(64 * 1024).fill(0x41), [], 'public')
  const small = await cas.put(utf8('small leaf'), [], 'public')
  const left = await cas.put(utf8('left'), [big, small], 'public')
  const right = await cas.put(utf8('right'), [big], 'public')
  const root = await cas.put(utf8('root'), [left, right], 'public')
  return { cas, root, nodes: [root, left, right, big, small] }
}

describe('exportOwnBodies: a store\'s own stored bodies without hashing or decoding them again', () => {
  it('exports every node a root reaches once, as stored, with no SHA-256 or CBOR decode, and the copy imports verified', async () => {
    const store = new MemoryBytesStore()
    const { cas, root, nodes } = await diamond(store)
    // A fresh view of the store: nothing in memory, every body read from the store
    const own = new ContentAddressedStore({ store })
    const before = counters()
    const bodies = await own.exportOwnBodies([root])
    expect(counters()).toEqual(before)
    expect(bodies).not.toBeNull()
    expect(bodies!.map(b => b.hash).sort()).toEqual([...nodes].sort())
    expect(new Set(bodies!.map(b => b.hash)).size).toBe(bodies!.length)
    expect(bodies!.some(b => isCompressedCasBody(b.body))).toBe(true)
    // The importer verifies each body against its hash, as with any transfer
    const copy = new ContentAddressedStore({ store: new MemoryBytesStore() })
    expect(await copy.putManyVerified(bodies!.map(({ hash, body }) => ({ hash, bytes: body, partition: 'public' as const })))).toBe(nodes.length)
    for (const hash of nodes) expect(await copy.get(hash, 'public')).toEqual(await own.get(hash, 'public'))
    // The writing store, which still holds the nodes in memory, exports the same nodes, unhashed too
    const warm = counters()
    expect((await cas.exportOwnBodies([root]))!.map(b => b.hash).sort()).toEqual([...nodes].sort())
    expect(counters()).toEqual(warm)
  })

  it('nearest refusals: a body altered at rest is exported as a claim the importer refuses, and a missing node exports nothing', async () => {
    const store = new MemoryBytesStore()
    const { root, nodes } = await diamond(store)
    const small = nodes[4]!
    await store.put(`cas/pub/${small}`, encodeCasNode(utf8('altered at rest')))
    const bodies = await new ContentAddressedStore({ store }).exportOwnBodies([root])
    const copy = new ContentAddressedStore({ store: new MemoryBytesStore() })
    await expect(copy.putManyVerified(bodies!.map(({ hash, body }) => ({ hash, bytes: body, partition: 'public' as const }))))
      .rejects.toThrow(/CAS_NODE_HASH_MISMATCH|CAS_CORRUPT/u)
    expect(await copy.get(small, 'public')).toBeNull()
    await store.delete(`cas/pub/${small}`)
    expect(await new ContentAddressedStore({ store }).exportOwnBodies([root])).toBeNull()
  })

  it('reads a node\'s links from its framing alone, for every data length and link count, and refuses other framing', () => {
    const link = (i: number): string => i.toString(16).padStart(64, '0')
    for (const length of [0, 23, 24, 255, 256, 65_535, 65_536]) {
      for (const count of [0, 1, 23, 24, 300]) {
        const encoded = encodeCasNode(new Uint8Array(length).fill(7), Array.from({ length: count }, (_, i) => link(i + 1)))
        expect(trustedCasNodeLinks(encoded)).toEqual(decodeCasNode(encoded).links)
      }
    }
    const node = encodeCasNode(utf8('x'), [link(1)])
    for (const bad of [new Uint8Array(0), node.subarray(0, node.length - 1), Uint8Array.of(...node, 0), utf8('a bare leaf')]) {
      expect(() => trustedCasNodeLinks(bad)).toThrow('CAS_NODE_INVALID')
    }
  })

  it('gives a receiver that checks for itself the stored bodies unread, and one altered at rest is refused there', async () => {
    const store = new MemoryBytesStore(), { nodes } = await diamond(store), own = new ContentAddressedStore({ store })
    const before = perfCounters()['cas.inflate'] ?? 0
    const send = async () => (await own.getTransferBodies(nodes, 'deflate-raw', { unread: true })).map((got, i) => {
      if (!got.ok || got.value === null) throw new Error('not held')
      return { hash: nodes[i]!, bytes: got.value.body, plain: got.value.plainByteLength, partition: 'public' as const }
    })
    const sent = await send()
    expect(perfCounters()['cas.inflate'] ?? 0).toBe(before)
    expect(sent.map(({ plain }) => plain)).toEqual(await Promise.all(nodes.map(async hash => (await own.getRaw(hash, 'public'))!.byteLength)))
    const receiver = () => new ContentAddressedStore({ store: new MemoryBytesStore() })
    expect(await receiver().putManyVerified(sent)).toBe(nodes.length)
    const key = (await store.entries()).map(e => e.key).find(k => k.endsWith(nodes[3]!))!
    const body = (await store.get(key))!.slice()
    body[body.byteLength - 2]! ^= 0x55
    await store.put(key, body)
    await expect(send().then(items => receiver().putManyVerified(items))).rejects.toThrow('CAS_NODE_HASH_MISMATCH')
  })

  it('sends plain stored bodies unread without re-hashing them, and a receiver still rejects corruption', async () => {
    const store = new MemoryBytesStore(), writer = new ContentAddressedStore({ store, compressWrites: false })
    const plain = new Uint8Array(64 * 1024).fill(0x33)
    const hash = await writer.put(plain, [], 'public')
    plain.fill(0) // caller mutation after write leaves stored node unchanged
    const cold = new ContentAddressedStore({ store, compressWrites: false })
    const before = perfCounters()['cas.hash'] ?? 0
    const [got] = await cold.getTransferBodies([hash], 'deflate-raw', { unread: true })
    expect(perfCounters()['cas.hash'] ?? 0).toBe(before)
    expect(got?.ok).toBe(true)
    const body = (got as { ok: true; value: { body: Uint8Array; plainByteLength: number } }).value.body
    expect(await new ContentAddressedStore({ store: new MemoryBytesStore() }).putManyVerified([{ hash, bytes: body, partition: 'public' }])).toBe(1)
    const key = `cas/pub/${hash}`, corrupted = new Uint8Array((await store.get(key))!)
    corrupted[corrupted.byteLength - 1]! ^= 1
    await store.put(key, corrupted)
    const [bad] = await cold.getTransferBodies([hash], 'deflate-raw', { unread: true })
    await expect(new ContentAddressedStore({ store: new MemoryBytesStore() }).putManyVerified([
      { hash, bytes: (bad as { ok: true; value: { body: Uint8Array } }).value.body, partition: 'public' },
    ])).rejects.toThrow('CAS_NODE_HASH_MISMATCH')
  })
})
