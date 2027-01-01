import os from 'node:os'
import { syncBuiltinESMExports } from 'node:module'
import { MemoryBytesStore } from '@chronolog/records'
import { createNativeAudioTrack, createNativePeerConnection } from '@chronolog/transport-webrtc/native'
import { describe, expect, it, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { connectLogPeer, connectWorkerLogPeer, LOG_RTC_SIGNAL_TOPIC } from './log-rtc.js'
import { serveWorkerWebRtcConnections, type ApplicationWorkerEndpoint } from './worker-transport.js'
import { admitPrincipal, createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'

const loopback = () => createNativePeerConnection({}, { iceInterfaceAddresses: { udp4: '127.0.0.1' }, iceUseIpv6: false, iceUseTcp: false })

async function twoMembers() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const writer = createLogIdentity()
  const genesis = await createLog(host, { creator: owner })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.id, role: 'writer' })
  const open = (who: typeof owner) => LogApplicationSession.open({ genesis, identity: who, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  const [a, b] = [await open(owner), await open(writer)]
  await Promise.all([a.sync(), b.sync()])
  return { owner, writer, a, b }
}

/** Loopback ICE only (no host interfaces), for the duration of `run`. */
async function onLoopback<T>(run: () => Promise<T>): Promise<T> {
  const interfaces = vi.spyOn(os, 'networkInterfaces').mockReturnValue({})
  syncBuiltinESMExports()
  try { return await run() } finally { interfaces.mockRestore(); syncBuiltinESMExports() }
}

/** The two ends of a Worker <-> page channel. */
function workerChannel(): { worker: ApplicationWorkerEndpoint; page: ApplicationWorkerEndpoint; close(): void } {
  const channel = new MessageChannel()
  channel.port1.start(); channel.port2.start()
  return {
    worker: channel.port1,
    page: channel.port2,
    close: () => { channel.port1.close(); channel.port2.close() },
  }
}

describe('direct WebRTC between page-log members', () => {
  it('rendezvous over signed log signals, then app streams flow peer to peer', async () => {
    const { owner, writer, a, b } = await twoMembers()

    // Not a member of the log: no rendezvous at all
    await expect(connectLogPeer(a, { peer: createLogIdentity().id, createPeerConnection: loopback })).rejects.toThrow('LOG_RTC_NOT_A_MEMBER')

    // A rendezvous message in a frame addressed to nobody in particular is ignored: the rendezvous still completes
    const dropped = b.signals.diagnostics().dropped.invalid
    await a.signals.send(LOG_RTC_SIGNAL_TOPIC, { v: 4, nonce: '0'.repeat(32), peerNonce: null, seq: 0, body: { kind: 'hello' } })

    const [left, right] = await onLoopback(() => Promise.all([
      connectLogPeer(a, { peer: writer.id, createPeerConnection: loopback }),
      connectLogPeer(b, { peer: owner.id, createPeerConnection: loopback }),
    ]))
    try {
      expect(b.signals.diagnostics().dropped.invalid).toBe(dropped + 1)
      expect(left.peer).toBe(writer.id)
      expect(right.peer).toBe(owner.id)
      expect(await left.session.getRoute()).toMatchObject({ route: 'direct' })
      const incoming = new Promise<ReturnType<typeof left.session.streams.open>>(resolve => { right.session.streams.onStream(resolve) })
      const outbound = left.session.streams.open('chat')
      const inbound = await incoming
      await vi.waitFor(() => expect(outbound.readyState).toBe('open'))
      const reader = inbound.messages()[Symbol.asyncIterator]()
      outbound.send(new TextEncoder().encode('hello, peer'))
      expect(new TextDecoder().decode((await reader.next()).value as Uint8Array)).toBe('hello, peer')
      const liveRead = right.live.frames()[Symbol.asyncIterator]()
      await left.live.trySend(new Uint8Array([1, 2, 3]))
      expect((await liveRead.next()).value).toEqual(new Uint8Array([1, 2, 3]))
      // The reliable facts lane (id 2), separate from the in-band renegotiation lane
      const factsRead = right.facts.frames()[Symbol.asyncIterator]()
      const big = new Uint8Array(200_000).map((_, i) => i % 251)
      await left.facts.send(new Uint8Array([7, 8]))
      await left.facts.send(big)
      expect((await factsRead.next()).value).toEqual(new Uint8Array([7, 8]))
      expect((await factsRead.next()).value).toEqual(big)
    } finally {
      await Promise.all([left.close(), right.close()])
      await Promise.all([a.close(), b.close()])
    }
  }, 120_000)

  it('a native track goes sealed under the link key, and ends with its member', async () => {
    const { owner, writer, a, b } = await twoMembers()
    /** What goes in and comes out of the transform of each packet. */
    const packets: { readonly direction: string; readonly before: Uint8Array; readonly after: Uint8Array | null }[] = []
    const watched = () => {
      const made = loopback()
      return Object.assign(made, { transformRtp: ((transform: NonNullable<typeof made.transformRtp>): typeof transform => (end, direction, run) => {
        transform(end, direction, async payload => {
          const before = payload.slice(), after = await run(payload)
          packets.push({ direction, before, after })
          return after
        })
      })(made.transformRtp!.bind(made)) })
    }
    const [left, right] = await onLoopback(() => Promise.all([
      connectLogPeer(a, { peer: writer.id, createPeerConnection: watched }),
      connectLogPeer(b, { peer: owner.id, createPeerConnection: watched }),
    ]))
    const track = createNativeAudioTrack()
    let timer: ReturnType<typeof setInterval> | undefined
    try {
      expect('connection' in left.session).toBe(false)
      expect(() => left.session.media.addTrack({ kind: 'video' })).toThrow('LINK_MEDIA_VIDEO_UNSEALED')
      const heard: Uint8Array[] = []
      right.session.media.onTrack(event => {
        (event.track as { onReceiveRtp: { subscribe(run: (packet: { payload: Uint8Array }) => void): unknown } }).onReceiveRtp.subscribe(({ payload }) => { heard.push(new Uint8Array(payload)) })
      })
      left.session.media.addTrack(track.raw)
      const payload = new Uint8Array(40).map((_, i) => i * 5 + 1)
      let sequenceNumber = 0
      timer = setInterval(() => {
        sequenceNumber += 1
        // (Version 2, payload type 96, number, time, source)
        const packet = new Uint8Array(12 + payload.length), view = new DataView(packet.buffer)
        view.setUint16(0, 0x8060)
        view.setUint16(2, sequenceNumber)
        view.setUint32(4, sequenceNumber * 960)
        view.setUint32(8, 1234)
        packet.set(payload, 12)
        try { track.writeRtp(packet) } catch { /* not connected yet */ }
      }, 20)
      await vi.waitFor(() => expect(heard.length).toBeGreaterThan(3), { timeout: 20_000 })
      expect(heard.every(got => Buffer.compare(got, payload) === 0)).toBe(true)
      const wire = packets.filter(({ direction }) => direction === 'send').map(({ after }) => after!), came = packets.filter(({ direction }) => direction === 'receive')
      expect(wire.length).toBeGreaterThan(3)
      expect([...wire, ...came.map(({ before }) => before)].some(bytes => Buffer.from(bytes).includes(Buffer.from(payload.subarray(0, 8))))).toBe(false)
      // The writer is out of the log: the owner sends nothing more, whatever becomes of the connection
      await a.ban(writer.id)
      await vi.waitFor(() => expect(left.session.media.unavailableReason).toBe('closed'), { timeout: 20_000 })
      await new Promise(resolve => { setTimeout(resolve, 100) })
      const sent = packets.filter(({ direction, after }) => direction === 'send' && after !== null).length
      await new Promise(resolve => { setTimeout(resolve, 200) })
      expect(packets.filter(({ direction, after }) => direction === 'send' && after !== null)).toHaveLength(sent)
    } finally {
      clearInterval(timer)
      track.stop()
      await Promise.all([left.close(), right.close()])
      await Promise.all([a.close(), b.close()])
    }
  }, 120_000)

  it('a session in a Worker signals and the page connects: the page lists the peer with its streams', async () => {
    const { owner, writer, a, b } = await twoMembers()
    const channel = workerChannel()
    const page = serveWorkerWebRtcConnections(channel.page, { createPeerConnection: loopback })
    const events: string[] = []
    page.onPeer(({ type, peer }) => { events.push(`${type}:${peer.peerId === writer.id}`) })

    // The same membership rules as connectLogPeer, before anything reaches the page
    await expect(connectWorkerLogPeer(a, channel.worker, { peer: createLogIdentity().id })).rejects.toThrow('LOG_RTC_NOT_A_MEMBER')
    await expect(connectWorkerLogPeer(a, channel.worker, { peer: owner.id })).rejects.toThrow('LOG_RTC_SELF')

    // The owner's session is the Worker's; the writer connects natively, as an agent would
    const [left, right] = await onLoopback(() => Promise.all([
      connectWorkerLogPeer(a, channel.worker, { peer: writer.id }),
      connectLogPeer(b, { peer: owner.id, createPeerConnection: loopback }),
    ]))
    try {
      expect(left.peer).toBe(writer.id)
      expect(await left.getRoute()).toMatchObject({ route: 'direct' })
      await vi.waitFor(() => expect(page.getPeer(writer.id)).toBeDefined())
      const handle = page.getPeer(writer.id)!
      expect(handle.transportKind).toBe('direct')
      // The page's data channel reaches the other member directly
      const incoming = new Promise<ReturnType<typeof right.session.streams.open>>(resolve => { right.session.streams.onStream(resolve) })
      const outbound = handle.streams.open('chat')
      const inbound = await incoming
      await vi.waitFor(() => expect(outbound.readyState).toBe('open'))
      const reader = inbound.messages()[Symbol.asyncIterator]()
      outbound.send(new TextEncoder().encode('from the page'))
      expect(new TextDecoder().decode((await reader.next()).value as Uint8Array)).toBe('from the page')
      // The Worker's live lane is the connection's
      const liveRead = right.live.frames()[Symbol.asyncIterator]()
      await left.live.trySend(new Uint8Array([4, 5, 6]))
      expect((await liveRead.next()).value).toEqual(new Uint8Array([4, 5, 6]))
      // Closing from the Worker takes the peer off the page
      await left.close()
      await vi.waitFor(() => expect(page.getPeer(writer.id)).toBeUndefined())
      expect(events).toEqual(['connected:true', 'disconnected:true'])
    } finally {
      await Promise.all([left.close(), right.close()])
      await page.close()
      channel.close()
      await Promise.all([a.close(), b.close()])
    }
  }, 120_000)
})
