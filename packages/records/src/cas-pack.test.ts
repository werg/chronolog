import { describe, expect, it } from 'vitest'
import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from './bytes-store.js'
import { encodeCasBody, isCompressedCasBody } from './cas-body-encoding.js'
import { computeCasHash, ContentAddressedStore, encodeCasNode, PUBLIC_CAS_STORE_PREFIX } from './cas.js'
import {
  CAS_PACK_MAGIC,
  encodeCasPackEnd,
  encodeCasPackFrame,
  streamDecodeCasPack,
  type VerifiedPackNode,
} from './cas-pack.js'

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((n, p) => n + p.byteLength, 0)
  const out = new Uint8Array(total)
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.byteLength
  }
  return out
}

function chunkedStream(bytes: Uint8Array, chunkSize: number): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (let i = 0; i < bytes.byteLength; i += chunkSize) {
        controller.enqueue(bytes.subarray(i, Math.min(i + chunkSize, bytes.byteLength)))
      }
      controller.close()
    },
  })
}

describe('CLPK v1 streaming CAS subgraph pack', () => {
  const leafA = encodeCasNode(utf8('alpha'), [])
  const hashA = computeCasHash(utf8('alpha'), [])
  const leafB = encodeCasNode(utf8('beta-payload'), [])
  const hashB = computeCasHash(utf8('beta-payload'), [])
  const mid = encodeCasNode(utf8('mid'), [hashA, hashB])
  const hashMid = computeCasHash(utf8('mid'), [hashA, hashB])
  const root = encodeCasNode(utf8('root'), [hashMid, hashA])
  const hashRoot = computeCasHash(utf8('root'), [hashMid, hashA])

  it('decodes and verifies a complete multi-level DAG across 1-byte stream chunks', async () => {
    const wire = concat([
      CAS_PACK_MAGIC,
      encodeCasPackFrame(root),
      encodeCasPackFrame(mid),
      encodeCasPackFrame(leafA),
      encodeCasPackFrame(leafB),
      encodeCasPackEnd(true),
    ])
    const received: VerifiedPackNode[] = []
    const res = await streamDecodeCasPack(chunkedStream(wire, 1), {
      rootHash: hashRoot,
      maxBytes: 1024 * 1024,
      maxNodes: 64,
      maxNodeBytes: 64 * 1024,
      onBatch: async batch => { received.push(...batch) },
    })
    expect(res.complete).toBe(true)
    expect(res.nodeCount).toBe(4)
    expect(res.frontier).toEqual([])
    expect(received.map(n => n.hash)).toEqual([hashRoot, hashMid, hashA, hashB])
  })

  it('reports exact unreceived frontier on PACK_PARTIAL', async () => {
    const wire = concat([
      CAS_PACK_MAGIC,
      encodeCasPackFrame(root),
      encodeCasPackFrame(mid),
      encodeCasPackEnd(false),
    ])
    const received: VerifiedPackNode[] = []
    const res = await streamDecodeCasPack(chunkedStream(wire, 7), {
      rootHash: hashRoot,
      maxBytes: 1024 * 1024,
      maxNodes: 64,
      maxNodeBytes: 64 * 1024,
      onBatch: async batch => { received.push(...batch) },
    })
    expect(res.complete).toBe(false)
    expect(res.nodeCount).toBe(2)
    expect([...res.frontier].sort()).toEqual([hashA, hashB].sort())
    expect(received.map(n => n.hash)).toEqual([hashRoot, hashMid])
  })

  it('rejects tampered bytes, unlinked nodes, incomplete PACK_COMPLETE, truncation, and budget overflow', async () => {
    const opts = {
      rootHash: hashRoot,
      maxBytes: 1024 * 1024,
      maxNodes: 64,
      maxNodeBytes: 64 * 1024,
      onBatch: async () => {},
    }

    // 1. Tampered root node
    const badRoot = root.slice()
    badRoot[badRoot.length - 1]! ^= 0x01
    await expect(streamDecodeCasPack(
      chunkedStream(concat([CAS_PACK_MAGIC, encodeCasPackFrame(badRoot), encodeCasPackEnd(true)]), 13),
      opts,
    )).rejects.toThrow('CAS_PACK_INVALID')

    // 2. Unlinked injected node
    const stranger = encodeCasNode(utf8('stranger'), [])
    await expect(streamDecodeCasPack(
      chunkedStream(concat([CAS_PACK_MAGIC, encodeCasPackFrame(root), encodeCasPackFrame(stranger), encodeCasPackEnd(true)]), 19),
      opts,
    )).rejects.toThrow('CAS_PACK_INVALID')

    // 3. PACK_COMPLETE missing a linked child
    await expect(streamDecodeCasPack(
      chunkedStream(concat([CAS_PACK_MAGIC, encodeCasPackFrame(root), encodeCasPackFrame(mid), encodeCasPackFrame(leafA), encodeCasPackEnd(true)]), 11),
      opts,
    )).rejects.toThrow('CAS_PACK_INCOMPLETE')

    // 4. Truncated stream (no end sentinel)
    await expect(streamDecodeCasPack(
      chunkedStream(concat([CAS_PACK_MAGIC, encodeCasPackFrame(root)]), 5),
      opts,
    )).rejects.toThrow('CAS_PACK_TRUNCATED')

    // 5. Trailing garbage after end sentinel
    await expect(streamDecodeCasPack(
      chunkedStream(concat([CAS_PACK_MAGIC, encodeCasPackFrame(leafA), encodeCasPackEnd(true), Uint8Array.of(9)]), 3),
      { ...opts, rootHash: hashA },
    )).rejects.toThrow('CAS_PACK_INVALID:trailing_bytes')

    // 6. Node count cap exceeded
    await expect(streamDecodeCasPack(
      chunkedStream(concat([CAS_PACK_MAGIC, encodeCasPackFrame(root), encodeCasPackFrame(mid), encodeCasPackEnd(false)]), 9),
      { ...opts, maxNodes: 1 },
    )).rejects.toThrow('CAS_PACK_LIMIT_EXCEEDED:nodes')
  })

  it('a node comes as the sender stores it, is hashed and unpacked once, and is stored as it came', async () => {
    const pages = Array.from({ length: 600 }, (_, i) => encodeCasNode(new Uint8Array(4096).fill(1 + i % 255, 0, 2000 + i)))
    const hashes = pages.map((_, i) => computeCasHash(new Uint8Array(4096).fill(1 + i % 255, 0, 2000 + i)))
    const top = encodeCasNode(utf8('top'), hashes), hashTop = computeCasHash(utf8('top'), hashes)
    const bodies = [top, ...hashes.map((_, i) => encodeCasBody(pages[i]!))]
    expect(bodies.slice(1).every(isCompressedCasBody)).toBe(true)
    const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
    resetPerfCounters()
    const res = await streamDecodeCasPack(chunkedStream(concat([CAS_PACK_MAGIC, ...bodies.map(encodeCasPackFrame), encodeCasPackEnd(true)]), 50_000), {
      rootHash: hashTop, maxBytes: 16 * 1024 * 1024, maxNodes: 1024, maxNodeBytes: 64 * 1024,
      onBatch: async batch => { await cas.putManyVerified(batch.map(({ hash, encoded }) => ({ hash, bytes: encoded, partition: 'public' as const }))) },
    })
    const counts = perfCounters()
    expect([counts['cas.hash'], counts['cas.inflate'], counts['cas.deflate'] ?? 0]).toEqual([601, 600, 0])
    // The bounds count what the nodes are, not how they came
    expect(res.totalBytes).toBe(top.byteLength + pages.reduce((sum, { byteLength }) => sum + byteLength, 0))
    expect(await store.get(`${PUBLIC_CAS_STORE_PREFIX}${hashes[7]!}`)).toEqual(bodies[8])
    expect(await cas.getRaw(hashes[7]!, 'public')).toEqual(pages[7])
  })

  it('refuses a body that does not unpack, one of another node, and one past the bounds before it is unpacked', async () => {
    const node = encodeCasNode(new Uint8Array(4096).fill(7)), hash = computeCasHash(new Uint8Array(4096).fill(7)), body = encodeCasBody(node)
    const decode = (frame: Uint8Array, more: object = {}) => streamDecodeCasPack(chunkedStream(concat([CAS_PACK_MAGIC, encodeCasPackFrame(frame), encodeCasPackEnd(true)]), 64), {
      rootHash: hash, maxBytes: 1024 * 1024, maxNodes: 64, maxNodeBytes: 64 * 1024, onBatch: async () => {}, ...more,
    })
    expect((await decode(body)).nodeCount).toBe(1)
    const broken = body.slice()
    broken[body.length - 3]! ^= 0xff
    await expect(decode(broken)).rejects.toThrow('CAS_PACK_INVALID')
    await expect(decode(encodeCasBody(encodeCasNode(new Uint8Array(4096).fill(8))))).rejects.toThrow('CAS_PACK_INVALID')
    resetPerfCounters()
    await expect(decode(body, { maxNodeBytes: 1000 })).rejects.toThrow('CAS_PACK_LIMIT_EXCEEDED:node')
    await expect(decode(body, { maxBytes: 1000 })).rejects.toThrow('CAS_PACK_LIMIT_EXCEEDED:bytes')
    expect(perfCounters()['cas.inflate'] ?? 0).toBe(0)
  })
})
