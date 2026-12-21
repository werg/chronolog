import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { computeCasHash, encodeCasNode } from './cas.js'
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
})
