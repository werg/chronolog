import { syncBuiltinESMExports } from 'node:module'
import os from 'node:os'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { FramedPeerConnection } from '@chronolog/records'
import { openWebRtcConnection, type PeerSignaling, type PeerSignalingMessage } from '@chronolog/transport-webrtc'
import { createNativePeerConnection } from '@chronolog/transport-webrtc/native'
import { CONTENT_CHUNK_BYTES } from './content.js'
import { deferred, payload } from './content-test-fixture.js'
import { sessionFixture } from './test-fixture.js'

const cleanup: Array<() => Promise<unknown>> = []
afterEach(async () => { for (const close of cleanup.splice(0).reverse()) await close() })
function mailbox() {
  const items: PeerSignalingMessage[] = []
  let wake: (() => void) | undefined, closed = false
  return {
    push(value: PeerSignalingMessage) { if (!closed) { items.push(value); wake?.(); wake = undefined } },
    async *messages() {
      while (true) {
        if (items.length > 0) { yield items.shift()!; continue }
        if (closed) return
        await new Promise<void>(resolve => { wake = resolve })
      }
    },
    close() { closed = true; wake?.(); wake = undefined },
  }
}
function signaling(): readonly [PeerSignaling, PeerSignaling] {
  const left = mailbox(), right = mailbox()
  return [
    { messages: left.messages(), send: async value => { right.push(structuredClone(value)) }, close: () => left.close() },
    { messages: right.messages(), send: async value => { left.push(structuredClone(value)) }, close: () => right.close() },
  ]
}
async function rtc(): Promise<readonly [FramedPeerConnection, FramedPeerConnection]> {
  const [a, b] = signaling()
  const factory = () => createNativePeerConnection({}, { iceInterfaceAddresses: { udp4: '127.0.0.1' }, iceAdditionalHostAddresses: ['127.0.0.1'], iceUseIpv6: false, iceUseTcp: false })
  // Keep the real UDP/DTLS/SCTP exchange independent of ambient host interfaces.
  const interfaces = vi.spyOn(os, 'networkInterfaces').mockReturnValue({})
  syncBuiltinESMExports()
  const pair = await Promise.all([
    openWebRtcConnection({ role: 'offerer', signaling: a, createPeerConnection: factory, timeoutMs: 15_000 }),
    openWebRtcConnection({ role: 'answerer', signaling: b, createPeerConnection: factory, timeoutMs: 15_000 }),
  ]).finally(() => { interfaces.mockRestore(); syncBuiltinESMExports() })
  expect(await pair[0].session.getRoute()).toMatchObject({ route: 'direct' })
  return pair
}

describe('actual encrypted content transport qualification', () => {
  it('rtc: interrupts an in-flight chunk, reopens cached bytes, reconnects and resumes with authenticated retention', async () => {
    const f = await sessionFixture(), a = await f.open(0)
    let b = await f.open(1)
    cleanup.push(async () => { await Promise.all([a.close(), b.close()]) })
    const connection = () => rtc()
    const bytes = payload(CONTENT_CHUNK_BYTES * 3 + 37), reference = await a.content.put(bytes), manifest = (await a.content.source().manifest(reference))!
    const hashes = manifest.chunks.map(chunk => chunk.hash), counts = new Map<string, number>(), casGet = a.cas.get.bind(a.cas)
    const entered = deferred<void>(), gate = deferred<void>()
    let hold = true
    a.cas.get = async (hash, partition) => {
      if (hashes.includes(hash)) {
        counts.set(hash, (counts.get(hash) ?? 0) + 1)
        if (hold && hash === hashes[1]) { entered.resolve(); await gate.promise }
      }
      return casGet(hash, partition)
    }
    const connect = async () => {
      const [left, right] = await connection()
      cleanup.push(async () => { await Promise.all([left.close(), right.close()]) })
      return Promise.all([a.connectPeer({ connection: left }), b.connectPeer({ connection: right })])
    }
    await a.retryMaterialization(); const applicationRevision = a.revision().digest, physicalRevision = a.status.connectionRevision ?? 0
    expect(a.diagnostics()).toEqual([])
    let links = await connect()
    const firstDiagnostics = a.diagnostics()
    expect(firstDiagnostics).toHaveLength(1); expect(firstDiagnostics[0]).toMatchObject({ peerId: b.identity.publicKey, kind: 'unknown' })
    expect(firstDiagnostics[0]!.sentReliableBytes).toBeGreaterThan(0); expect(firstDiagnostics[0]!.receivedReliableBytes).toBeGreaterThan(0)
    expect('sentBytes' in firstDiagnostics[0]!).toBe(false); expect(a.status.connectionRevision).toBe(physicalRevision + 1)
    Reflect.set(firstDiagnostics[0]!, 'peerId', 'forged-copy'); expect(a.diagnostics()[0]!.peerId).toBe(b.identity.publicKey)
    const liveStop = new AbortController(), liveReader = b.signals.subscribe({ topics: ['transport-live-probe'], signal: liveStop.signal })[Symbol.asyncIterator](), liveNext = liveReader.next()
    await a.signals.send('transport-live-probe', { transport: 'rtc', active: true }, { awaitDispatch: true }); expect((await liveNext).value?.payload).toEqual({ transport: 'rtc', active: true })
    liveStop.abort(); await liveReader.return?.()
    const sentLive = a.diagnostics()[0]!, receivedLive = b.diagnostics()[0]!
    expect(sentLive.sentLiveBytes).toBeGreaterThan(0); expect(receivedLive.receivedLiveBytes).toBeGreaterThan(0)
    expect(links[0].stats.sentLiveBytes).toBe(sentLive.sentLiveBytes); expect(links[1].stats.receivedLiveBytes).toBe(receivedLive.receivedLiveBytes)
    expect(receivedLive.signalRejections).toEqual({ total: 0, clockSkew: 0, expired: 0, unauthorized: 0, duplicate: 0, capacity: 0 })
    Reflect.set(receivedLive.signalRejections!, 'total', 999); expect(b.diagnostics()[0]!.signalRejections!.total).toBe(0)
    const read = b.content.get(reference, { stream: true })[Symbol.asyncIterator]()
    expect((await read.next()).value).toEqual(bytes.subarray(0, CONTENT_CHUNK_BYTES))
    const interrupted = expect(read.next()).rejects.toThrow()
    await entered.promise
    await Promise.all(links.map(link => link.close()))
    await interrupted
    expect(a.diagnostics()).toEqual([]); expect(a.status.connectionRevision).toBe(physicalRevision + 2)
    hold = false; gate.resolve()
    await b.close(); b = await f.open(1)
    expect((await b.content.source().manifest(reference))?.chunks).toHaveLength(4)
    expect(counts.get(hashes[0]!)).toBe(1)
    links = await connect()
    expect(a.diagnostics()[0]!.connectionId).not.toBe(firstDiagnostics[0]!.connectionId)
    expect(await b.content.get(reference, { maxBytes: bytes.length })).toEqual(bytes)
    expect(counts.get(hashes[0]!)).toBe(1)
    expect(counts.get(hashes[1]!)).toBe(2)
    const receipts = await a.content.retention(reference)
    expect(receipts).toHaveLength(1)
    expect(receipts[0]?.signer).toBe(f.identities[1]!.publicKey)
    expect(receipts[0]?.payload.storageId).toBe(b.device.storageId)
    expect(await a.content.retained(reference)).toEqual(receipts)
    expect(links.every(link => link.stats.sentBytes > 0 && link.stats.receivedBytes > 0)).toBe(true)
    await Promise.all(links.map(link => link.close()))
    expect(await b.content.get(reference, { maxBytes: bytes.length })).toEqual(bytes)
    expect(a.diagnostics()).toEqual([]); expect(a.status.connectionRevision).toBe(physicalRevision + 4); expect(a.revision().digest).toBe(applicationRevision)
  }, 90_000)
})
