import { afterEach, describe, expect, it, vi } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { decodeCasBodyAsync, encodeCasBodyAsync } from './cas-body-encoding.js'
import type * as RecordsModule from './index.js'
import type * as CanonicalModule from '@chronolog/canonical'
import {
  ContentAddressedStore, decodeCasBody, encodeCasBody, encodeCasNode, hashCasNode, MemoryBytesStore, plainCasTransferBodies, putBlobDag, readBlobDag,
} from './index.js'

// A browser has no node:zlib or node:crypto: a CAS read there inflates each compressed node with
// the platform's DecompressionStream and hashes the batch with WebCrypto, not with the pure
// JavaScript fflate and SHA-256 (5-10x slower), and reads the same bytes.

type Records = typeof RecordsModule
type Canonical = typeof CanonicalModule

let streams = 0, deflates = 0
const Native = globalThis.DecompressionStream, NativeDeflate = globalThis.CompressionStream

/** The records and canonical modules as a browser loads them: without node:zlib or node:crypto, counting native inflates. */
async function browserModules(): Promise<{ records: Records; canonical: Canonical }> {
  vi.resetModules()
  vi.stubGlobal('DecompressionStream', class extends Native { constructor(format: CompressionFormat) { super(format); streams++ } })
  vi.stubGlobal('CompressionStream', class extends NativeDeflate { constructor(format: CompressionFormat) { super(format); deflates++ } })
  const proc = process as { getBuiltinModule: (id: string) => unknown }
  const builtin = proc.getBuiltinModule
  proc.getBuiltinModule = (id: string) => (id === 'node:zlib' || id === 'node:crypto' ? undefined : builtin.call(proc, id))
  try {
    const records = await import('./index.js')
    const canonical = await import('@chronolog/canonical')
    return { records, canonical }
  } finally {
    proc.getBuiltinModule = builtin
  }
}

afterEach(() => {
  vi.unstubAllGlobals()
  streams = deflates = 0
})

/** 600 KB that deflate shrinks (text), in ten 64 KiB leaves. */
const TEXT = utf8(Array.from({ length: 30_000 }, (_, i) => `line ${i}: ${(i * 7919) % 1013}\n`).join(''))

describe('CAS reads in a host without node:zlib', () => {
  it('inflate natively and hash in one WebCrypto batch, reading the same bytes', async () => {
    const backing = new MemoryBytesStore()
    const blob = await putBlobDag(new ContentAddressedStore({ store: backing }), TEXT, 'public')
    const { records, canonical } = await browserModules()
    streams = 0
    canonical.resetPerfCounters()
    const reader = new records.ContentAddressedStore({ store: backing })
    const release = reader.retainReads({ wholeTrees: true })
    expect(await reader.hydrateTree(blob.hash, 'public')).toBe(true)
    expect(records.readBlobDagSync(reader, blob.hash, 'public', () => { throw new Error('not loaded') })).toEqual(TEXT)
    release()
    // The rest behind the last whole leaf may be too small to start a stream for
    const leaves = Math.floor(TEXT.byteLength / 65_536)
    expect(streams).toBeGreaterThanOrEqual(leaves)
    const counters = canonical.perfCounters()
    expect(counters['sha256Many.bytes'] ?? 0).toBeGreaterThanOrEqual(TEXT.byteLength)
    expect(counters['sha256Sync.bytes'] ?? 0).toBeLessThan(65_536)
    // A fault's read-ahead too
    const third = await putBlobDag(new ContentAddressedStore({ store: backing }), TEXT.subarray(2), 'public')
    const faulting = new records.ContentAddressedStore({ store: backing })
    faulting.markPartial()
    streams = 0
    canonical.resetPerfCounters()
    expect(await faulting.ensureLoaded(third.hash, 'public')).toBe(true)
    expect(records.readBlobDagSync(faulting, third.hash, 'public', () => { throw new Error('not loaded') })).toEqual(TEXT.subarray(2))
    expect(streams).toBeGreaterThanOrEqual(leaves)
    expect(canonical.perfCounters()['sha256Sync.bytes'] ?? 0).toBeLessThan(65_536)
  })

  it('decodes a transferred batch natively to the bytes Node decodes, and any frame Node takes', async () => {
    const node = encodeCasNode(TEXT.subarray(0, 60_000), [])
    const frame = encodeCasBody(node)
    expect(frame.byteLength).toBeLessThan(node.byteLength / 2)
    const { records } = await browserModules()
    streams = 0
    const hash = hashCasNode(node)
    expect(await records.plainCasTransferBodies([{ hash, body: frame }], 1 << 20)).toEqual(await plainCasTransferBodies([{ hash, body: frame }], 1 << 20))
    expect(streams).toBe(1)
    // A stream with bytes after its end: the native inflate rejects it, fflate and node:zlib decode it
    const trailing = new Uint8Array([...frame, 1, 2, 3])
    await expect(records.decodeCasBodyAsync(trailing, 1 << 20)).resolves.toEqual(decodeCasBody(trailing, 1 << 20))
    // A stream that inflates past what it declares, a corrupt one, and an empty one are rejected as before
    const short = frame.slice()
    new DataView(short.buffer).setUint32(4, node.byteLength - 1)
    await expect(records.decodeCasBodyAsync(short, 1 << 20)).rejects.toThrow('CAS_BODY_INVALID: length mismatch')
    expect(() => decodeCasBody(short, 1 << 20)).toThrow('CAS_BODY_INVALID: length mismatch')
    const corrupt = frame.slice(0, 40)
    await expect(records.decodeCasBodyAsync(corrupt, 1 << 20)).rejects.toThrow('CAS_BODY_INVALID')
    expect(() => decodeCasBody(corrupt, 1 << 20)).toThrow('CAS_BODY_INVALID')
    const oversized = frame.slice()
    new DataView(oversized.buffer).setUint32(4, 2 << 20)
    await expect(records.decodeCasBodyAsync(oversized, 1 << 20)).rejects.toThrow('declared length out of bounds')
  })
})

describe('CAS writes in a host without node:zlib', () => {
  it('deflate large nodes natively, small and incompressible ones as before, and read back anywhere', async () => {
    const { records } = await browserModules()
    const backing = new MemoryBytesStore()
    const cas = new records.ContentAddressedStore({ store: backing })
    deflates = 0
    const blob = await records.putBlobDag(cas, TEXT, 'public')
    await cas.looseSettled
    expect(deflates).toBe(Math.floor(TEXT.byteLength / 65_536) + (TEXT.byteLength % 65_536 >= 8 * 1024 ? 1 : 0))
    expect(cas.bytesWritten).toBeGreaterThan(0)
    expect(cas.bytesWritten).toBeLessThan(TEXT.byteLength / 2)
    // Node, with zlib, reads what the browser wrote
    expect(await readBlobDag(new ContentAddressedStore({ store: backing }), blob.hash, 'public')).toEqual(TEXT)
    // Random bytes stay plain, and a small node takes no stream
    deflates = 0
    const random = encodeCasNode(crypto.getRandomValues(new Uint8Array(32 * 1024)), []), small = encodeCasNode(TEXT.subarray(0, 4_000), [])
    expect(await records.encodeCasBodyAsync(random)).toBe(random)
    expect(await records.encodeCasBodyAsync(small)).toEqual(records.encodeCasBody(small))
    expect(deflates).toBe(0)
  })
})

describe('CAS bodies inflated on Node’s thread pool', () => {
  it('give the same bytes, and refuse the same bodies the same way', async () => {
    const plain = encodeCasNode(TEXT, []), body = encodeCasBody(plain), max = plain.byteLength
    const changed = (at: number, byte: number) => { const copy = body.slice(); copy[at] = byte; return copy }
    const longer = body.slice(), shorter = body.slice()
    new DataView(longer.buffer).setUint32(4, plain.byteLength + 1)
    new DataView(shorter.buffer).setUint32(4, plain.byteLength - 1)
    const outcome = async (read: () => Uint8Array | Promise<Uint8Array>) => {
      try { return await read() } catch (error) { return (error as Error).message }
    }
    expect(await decodeCasBodyAsync(body, max)).toEqual(plain)
    for (const [bad, limit] of [[body, max - 1], [longer, max + 1], [shorter, max], [body.slice(0, -20), max], [changed(8, 0xff), max], [changed(0, 0), max]] as const) {
      const said = await outcome(() => decodeCasBody(bad, limit))
      expect(said).toMatch(/^CAS_BODY_INVALID/u)
      expect(await outcome(() => decodeCasBodyAsync(bad, limit))).toBe(said)
    }
  })
})

describe('CAS bodies deflated on Node’s thread pool', () => {
  /** What `work` gives, and whether the event loop turned before that. */
  const beside = async <T>(work: Promise<T>) => {
    let turned = false
    setImmediate(() => { turned = true })
    return { value: await work, turned }
  }
  it('are the bytes this thread would make, while the event loop goes on', async () => {
    const plain = encodeCasNode(TEXT, [])
    expect(plain.byteLength).toBeGreaterThan(32 * 1024)
    expect(await beside(encodeCasBodyAsync(plain))).toEqual({ value: encodeCasBody(plain), turned: true })
  })
  it('stay here where they are small or saving nothing', async () => {
    const small = encodeCasNode(TEXT.subarray(0, 4096), []), noise = crypto.getRandomValues(new Uint8Array(60_000))
    expect(await beside(encodeCasBodyAsync(small))).toEqual({ value: encodeCasBody(small), turned: false })
    const same = await beside(encodeCasBodyAsync(noise))
    expect(same.value).toBe(noise)
    expect(same.turned).toBe(false)
  })
})
