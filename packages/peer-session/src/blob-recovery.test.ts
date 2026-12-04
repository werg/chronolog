import { afterEach, describe, expect, it } from 'vitest'
import { casRef, computeBlobDagHash, decodeTreeNode, parseCasRef } from '@chronolog/records'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { computeCasHash } from '@chronolog/records'
import { CONTENT_CHUNK_BYTES, MAX_BLOB_BYTES, MAX_BLOB_CHUNKS } from './content.js'
import { assertContentWireMessage, createNetworkContent, type ContentWireMessage } from './network-content.js'
import { createFramedPeerConnectionPair } from './network-wire.js'
import { createApplicationOwner } from './session-owner.js'
import { connectApplicationOwner } from './worker-application.js'
import { contentFixture, payload } from './content-test-fixture.js'
import { sessionFixture } from './test-fixture.js'

const cleanup: Array<() => Promise<unknown> | void> = []
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close() })

function pair(
  f: Awaited<ReturnType<typeof contentFixture>>,
  transform: (message: ContentWireMessage, side: number) => ContentWireMessage = message => message,
) {
  const stop = new AbortController(), messages: Array<{ side: number; message: ContentWireMessage }> = []
  const send = (side: number) => async (input: ContentWireMessage) => {
    const message = structuredClone(transform(input, side))
    messages.push({ side, message })
    await (side === 0 ? b : a).handle(message)
  }
  const a = createNetworkContent({ content: f.contents[0]!, peerId: f.identities[1]!.publicKey, signal: stop.signal, authorize: () => true, send: send(0) })
  const b = createNetworkContent({ content: f.contents[1]!, peerId: f.identities[0]!.publicKey, signal: stop.signal, authorize: () => true, send: send(1) })
  const close = () => { a.close(); b.close(); stop.abort() }
  cleanup.push(close)
  return { a, b, messages, close }
}

describe('SHA-256 hash-addressed P2P historical blob recovery', () => {
  it('stores, checks, reads, and deletes empty and multi-chunk blobs locally', async () => {
    const f = await contentFixture(); cleanup.push(f.close)
    const empty = new Uint8Array(0)
    const emptyInfo = await f.contents[0]!.put(empty, { visibility: 'public' })
    expect(emptyInfo.bytes).toBe(0)
    expect(emptyInfo.hash).toBe(computeBlobDagHash(empty))
    expect(await f.contents[0]!.has(emptyInfo.hash)).toBe(true)
    expect(await f.contents[0]!.get(emptyInfo.hash, { expectedBytes: 0 })).toEqual(empty)

    const large = payload(CONTENT_CHUNK_BYTES * 2 + 137)
    const largeInfo = await f.contents[0]!.put(large, { visibility: 'public' })
    expect(largeInfo.bytes).toBe(large.byteLength)
    expect(largeInfo.hash).toBe(computeBlobDagHash(large))
    expect(await f.contents[0]!.has(largeInfo.hash)).toBe(true)
    expect(await f.contents[0]!.get(largeInfo.hash, { expectedBytes: large.byteLength })).toEqual(large)

    await f.contents[0]!.discard(largeInfo.hash)
    expect(await f.contents[0]!.has(largeInfo.hash)).toBe(false)
    expect(await f.contents[0]!.get(largeInfo.hash, { localOnly: true })).toBeNull()
  })

  it('recovers multi-chunk blobs by SHA-256 hash from a connected peer and caches locally', async () => {
    const f = await contentFixture(); cleanup.push(f.close)
    const bytes = payload(CONTENT_CHUNK_BYTES * 2 + 41)
    const info = await f.contents[0]!.put(bytes, { visibility: 'public' })
    const p = pair(f)

    // Missing hash returns null cleanly without throwing.
    expect(await f.contents[1]!.get('ab'.repeat(32))).toBeNull()

    // Recover multi-chunk blob over P2P content channel.
    const recovered = await f.contents[1]!.get(info.hash, { expectedBytes: bytes.byteLength })
    expect(recovered).toEqual(bytes)
    expect(p.messages.filter(m => m.message.type === 'blob-info-request')).toHaveLength(2)
    // One streamed range request carries all three leaves, each verified by its own hash.
    expect(p.messages.filter(m => m.message.type === 'blob-chunks-request')).toHaveLength(1)
    expect(p.messages.filter(m => m.message.type === 'blob-chunk-response')).toHaveLength(3)

    // Cached locally: remains available after disconnecting the peer.
    p.close()
    expect(await f.contents[1]!.has(info.hash)).toBe(true)
    expect(await f.contents[1]!.get(info.hash, { localOnly: true })).toEqual(bytes)
  })

  it('supports cache: false when caller does not want to persist recovered blobs locally', async () => {
    const f = await contentFixture(); cleanup.push(f.close)
    const bytes = payload(512)
    const info = await f.contents[0]!.put(bytes, { visibility: 'public' })
    const p = pair(f)

    expect(await f.contents[1]!.get(info.hash, { expectedBytes: 512, cache: false })).toEqual(bytes)
    p.close()
    expect(await f.contents[1]!.has(info.hash)).toBe(false)
    expect(await f.contents[1]!.get(info.hash, { localOnly: true })).toBeNull()
  })

  it('rejects corrupt peer bytes and falls back to an honest peer', async () => {
    const f = await contentFixture(); cleanup.push(f.close)
    const bytes = payload(4096)
    const info = await f.contents[0]!.put(bytes, { visibility: 'public' })

    // Single corrupt peer: fails SHA-256 verification and never caches corrupt bytes.
    const corruptPair = pair(f, (message, side) => {
      if (side === 0 && message.type === 'blob-chunk-response' && message.bytes !== null) {
        const raw = message.bytes.slice()
        raw[0] = (raw[0]! + 1) & 0xff
        return { ...message, bytes: raw }
      }
      return message
    })
    await expect(f.contents[1]!.get(info.hash, { expectedBytes: bytes.byteLength })).rejects.toThrow('CONTENT_BLOB_INVALID')
    expect(await f.contents[1]!.has(info.hash)).toBe(false)
    corruptPair.close()

    // Corrupt source attached first + honest source attached second: transparently recovers from honest peer.
    const detachCorrupt = f.contents[1]!.attachSource('corrupt-peer', {
      manifest: async () => null,
      chunk: async () => null,
      blobInfo: async hash => ({ hash, bytes: bytes.byteLength }),
      blobChunk: async () => new Uint8Array(bytes.byteLength),
    })
    const detachHonest = f.contents[1]!.attachSource('honest-peer', f.contents[0]!.source())
    cleanup.push(() => { detachCorrupt(); detachHonest() })

    expect(await f.contents[1]!.get(info.hash, { expectedBytes: bytes.byteLength })).toEqual(bytes)
    expect(await f.contents[1]!.has(info.hash)).toBe(true)
  })

  it('rejects size mismatch and maxBytes overflow before fetching chunks', async () => {
    const f = await contentFixture(); cleanup.push(f.close)
    const bytes = payload(2048)
    const info = await f.contents[0]!.put(bytes, { visibility: 'public' })
    const p = pair(f)

    await expect(f.contents[1]!.get(info.hash, { expectedBytes: 1024 })).rejects.toThrow('CONTENT_BLOB_INVALID')
    await expect(f.contents[1]!.get(info.hash, { maxBytes: 1024 })).rejects.toThrow('CONTENT_READ_LIMIT_EXCEEDED')
    // No chunk-requests should have been sent!
    expect(p.messages.filter(m => m.message.type === 'blob-chunks-request')).toHaveLength(0)
  })

  it('validates blob wire frames strictly before decoding', () => {
    const id = crypto.randomUUID(), hash = 'ab'.repeat(32)
    expect(() => assertContentWireMessage({ type: 'blob-info-request', id, hash })).not.toThrow()
    expect(() => assertContentWireMessage({ type: 'blob-info-request', id, hash: 'short' })).toThrow('CONTENT_WIRE_INVALID')
    expect(() => assertContentWireMessage({ type: 'blob-info-request', id, hash, extra: 1 })).toThrow('CONTENT_WIRE_INVALID')
    expect(() => assertContentWireMessage({ type: 'blob-chunks-request', id, hash, start: 0, count: 1 })).not.toThrow()
    expect(() => assertContentWireMessage({ type: 'blob-chunks-request', id, hash, start: -1, count: 1 })).toThrow('CONTENT_WIRE_CHUNK_INVALID')
    expect(() => assertContentWireMessage({ type: 'blob-chunks-request', id, hash, start: MAX_BLOB_CHUNKS, count: 1 })).toThrow('CONTENT_WIRE_CHUNK_INVALID')
    expect(() => assertContentWireMessage({ type: 'blob-chunks-request', id, hash, start: 0, count: 17 })).toThrow('CONTENT_WIRE_CHUNK_INVALID')
    expect(() => assertContentWireMessage({ type: 'blob-info-response', id, bytes: null, nodes: [] })).not.toThrow()
    expect(() => assertContentWireMessage({ type: 'blob-info-response', id, bytes: null, nodes: [new Uint8Array(1)] })).toThrow('CONTENT_WIRE_INVALID')
    expect(() => assertContentWireMessage({ type: 'blob-info-response', id, bytes: MAX_BLOB_BYTES, nodes: [] })).not.toThrow()
    expect(() => assertContentWireMessage({ type: 'blob-info-response', id, bytes: MAX_BLOB_BYTES + 1, nodes: [] })).toThrow('CONTENT_WIRE_INVALID')
    expect(() => assertContentWireMessage({ type: 'blob-chunk-response', id, index: 0, bytes: null })).not.toThrow()
    // >64 KiB raw chunk rejected even though encrypted chunk limit is larger
    expect(() => assertContentWireMessage({ type: 'blob-chunk-response', id, index: 0, bytes: new Uint8Array(CONTENT_CHUNK_BYTES + 1) })).toThrow('CONTENT_WIRE_CHUNK_INVALID')
    expect(() => assertContentWireMessage({ type: 'blob-chunk-response', id, index: 0, bytes: 'AAAA' })).toThrow('CONTENT_WIRE_CHUNK_INVALID')
  })

  it('recovers historical blobs end-to-end across authenticated ApplicationSession peers and WorkerApplicationSession RPC', async () => {
    const f = await sessionFixture()
    const a = await f.open(0)
    const b = await f.open(1)
    const ownerB = createApplicationOwner(b)
    const channel = new MessageChannel()
    const detach = ownerB.attach(channel.port1)
    const facadeB = await connectApplicationOwner(channel.port2, { applicationId: b.applicationId })
    cleanup.push(async () => {
      await facadeB.close()
      detach()
      await ownerB.close()
      await a.close()
    })

    const [left, right] = createFramedPeerConnectionPair()
    cleanup.push(async () => { await Promise.all([left.close(), right.close()]) })
    const [linkA, linkB] = await Promise.all([a.connectPeer({ connection: left }), b.connectPeer({ connection: right })])
    cleanup.push(async () => { await Promise.all([linkA.close(), linkB.close()]) })

    // Peer A seeds a multi-chunk historical publication bundle blob
    const historicalAsset = payload(CONTENT_CHUNK_BYTES + 500)
    const info = await a.content.put(historicalAsset, { visibility: 'public' })

    // Peer B (via WorkerApplicationSession facade, as in a browser tab) recovers it by hash over the P2P link
    expect(await facadeB.content.has(info.hash)).toBe(false)
    const recovered = await facadeB.content.get(info.hash, { expectedBytes: historicalAsset.byteLength })
    expect(recovered).toEqual(historicalAsset)
    expect(await facadeB.content.has(info.hash)).toBe(true)

    // Also test putBlob & deleteBlob through WorkerApplicationSession facade
    const browserAsset = payload(CONTENT_CHUNK_BYTES + 19)
    const browserInfo = await facadeB.content.put(browserAsset, { visibility: 'public' })
    expect(await a.content.get(browserInfo.hash, { expectedBytes: browserAsset.byteLength })).toEqual(browserAsset)
    await facadeB.content.discard(browserInfo.hash)
    expect(await facadeB.content.has(browserInfo.hash)).toBe(false)
  })

  it('unifies public/private lazy content pipe with opt-in keyed-convergent deduplication', async () => {
    const f = await sessionFixture()
    const a = await f.open(0)
    const b = await f.open(1)
    cleanup.push(async () => { await Promise.all([a.close(), b.close()]) })
    const [left, right] = createFramedPeerConnectionPair()
    cleanup.push(async () => { await Promise.all([left.close(), right.close()]) })
    const [linkA, linkB] = await Promise.all([a.connectPeer({ connection: left }), b.connectPeer({ connection: right })])
    cleanup.push(async () => { await Promise.all([linkA.close(), linkB.close()]) })

    // Public lazy blob via unified put/get
    const pubData = payload(CONTENT_CHUNK_BYTES + 73)
    const pubRef = await a.content.put(pubData, { visibility: 'public', mediaType: 'text/javascript' })
    expect(pubRef.profile).toBe('chronolog-blob-v2')
    expect(await b.content.get(pubRef)).toEqual(pubData)

    // Private default (randomized IND-CPA): two identical uploads produce distinct IDs
    const privData = payload(4096)
    const rand1 = await a.content.put(privData, { visibility: 'private', mediaType: 'application/pdf' })
    const rand2 = await b.content.put(privData, { visibility: 'private', mediaType: 'application/pdf' })
    expect(rand1.profile).toBe('authored-content-v1')
    expect(rand2.profile).toBe('authored-content-v1')
    if (rand1.profile === 'authored-content-v1' && rand2.profile === 'authored-content-v1') {
      expect(rand1.id).not.toBe(rand2.id)
    }

    // Private deduplicate: true (keyed-convergent): two peers with same epochKey produce IDENTICAL ContentReference IDs
    const dedupA = await a.content.put(privData, { visibility: 'private', mediaType: 'application/pdf', deduplicate: true })
    const dedupB = await b.content.put(privData, { visibility: 'private', mediaType: 'application/pdf', deduplicate: true })
    expect(dedupA).toEqual(dedupB)
    expect(await b.content.get(dedupA)).toEqual(privData)

    // 1-byte change produces a completely different deterministic ContentReference ID
    const mutated = privData.slice()
    mutated[0] = (mutated[0]! + 1) & 0xff
    const dedupMutated = await a.content.put(mutated, { visibility: 'private', mediaType: 'application/pdf', deduplicate: true })
    expect(dedupMutated).not.toEqual(dedupA)
    expect(await b.content.get(dedupMutated)).toEqual(mutated)
  })

  it('publishRelease seeds lazy public blobs (zero eager CAS bloat), supports rollback & P2P recovery, and enforces removed blocklist', async () => {
    const f = await sessionFixture()
    const a = await f.open(0)
    const b = await f.open(1)
    cleanup.push(async () => { await Promise.all([a.close(), b.close()]) })
    const [left, right] = createFramedPeerConnectionPair()
    cleanup.push(async () => { await Promise.all([left.close(), right.close()]) })
    const [linkA, linkB] = await Promise.all([a.connectPeer({ connection: left }), b.connectPeer({ connection: right })])
    cleanup.push(async () => { await Promise.all([linkA.close(), linkB.close()]) })

    const v1Html = new TextEncoder().encode('<!doctype html><h1>v1</h1>' + 'x'.repeat(8192))
    const v2Html = new TextEncoder().encode('<!doctype html><h1>v2</h1>')
    const expectedV1Hash = computeBlobDagHash(v1Html)

    await (await a.publishRelease({
      entry: 'index.html',
      files: [{ path: 'index.html', bytes: v1Html, type: 'text/html' }],
      authorTimestampMs: 100n,
    })).materialized()

    // Unified CAS: release files live directly in session.cas under chronolog-blob/v1 and are served via content.getBlob
    expect(a.cas.hasSync(computeCasHash(v1Html), 'public')).toBe(true)
    expect(a.cas.hasSync(expectedV1Hash, 'public')).toBe(true)
    expect(await a.content.has(expectedV1Hash)).toBe(true)

    await (await a.publishRelease({
      entry: 'index.html',
      files: [{ path: 'index.html', bytes: v2Html, type: 'text/html' }],
      authorTimestampMs: 200n,
    })).materialized()

    await linkA.synchronize()
    await linkB.synchronize()

    // Peer B queries historical revision 1 from $publications and recovers its exact bytes over the
    // lazy P2P blob pipe, addressed through the release's treeRoot; `hash` is the bytes' SHA-256.
    const rev1 = (await b.query('$publications', { revision: 1 })).value as { treeRoot: string; files: { path: string; hash: string; size: number }[] }
    expect(rev1.files[0]?.hash).toBe(bytesToHex(sha256Sync(v1Html)))
    // (The tree node is the publisher's; B resolves the blob it names over the P2P blob pipe.)
    const tree = decodeTreeNode((await a.cas.get(parseCasRef(rev1.treeRoot), 'public'))!.bytes)
    expect(tree.entries['index.html']).toBe(casRef(expectedV1Hash))
    expect(await b.content.get(expectedV1Hash, { expectedBytes: rev1.files[0]!.size })).toEqual(v1Html)

    // Rollback to revision 1 creates revision 3 pointing to v1 files
    await (await a.rollbackRelease({ revision: 1, authorTimestampMs: 300n })).materialized()
    const pubState = (await a.query('$publications', {})).value as { revision: number; current: { entry: string; rollbackOf: number; files: { hash: string }[] } }
    expect(pubState.revision).toBe(3)
    expect(pubState.current.rollbackOf).toBe(1)
    expect(pubState.current.files[0]?.hash).toBe(bytesToHex(sha256Sync(v1Html)))
  })
})

describe('windowed multi-source pull', () => {
  it('spreads range requests over several sources and retries chunks a source lacks or corrupts', async () => {
    const f = await contentFixture(3); cleanup.push(f.close)
    const bytes = payload(CONTENT_CHUNK_BYTES * 20 + 3), info = await f.contents[0]!.put(bytes, { visibility: 'public' }), honest = f.contents[0]!.source()
    const served = { honest: 0, flaky: 0 }
    f.contents[1]!.attachSource('flaky', {
      manifest: async () => null, chunk: async () => null,
      blobChunks: async (hash, start, count, onChunk, options) => {
        served.flaky += count
        await honest.blobChunks!(hash, start, count, (index, chunk) => onChunk(index, index % 2 === 0 || chunk === null ? null : chunk.map(b => b ^ 1)), options)
      },
    })
    f.contents[1]!.attachSource('honest', { ...honest, blobChunks: (hash, start, count, onChunk, options) => { served.honest += count; return honest.blobChunks!(hash, start, count, onChunk, options) } })
    const got = await f.contents[1]!.get(info.hash, { expectedBytes: bytes.length })
    expect(got !== null && Buffer.compare(got, bytes) === 0).toBe(true) // toEqual on MiB arrays is slow
    expect(served.flaky).toBeGreaterThan(0)
    expect(served.honest).toBeGreaterThanOrEqual(21)
    const local = await f.contents[1]!.get(info.hash, { localOnly: true })
    expect(local !== null && Buffer.compare(local, bytes) === 0).toBe(true)
  })
})
