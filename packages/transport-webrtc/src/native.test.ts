import os from 'node:os'
import { syncBuiltinESMExports } from 'node:module'

import { describe, expect, it, vi } from 'vitest'
import { RtpHeader, RtpPacket } from 'werift'

import type { MediaStreamTrack } from 'werift'
import { createNativeAudioTrack, createNativePeerConnection } from './native.js'
import { openWebRtcConnection } from './negotiation.js'
import type { PeerDescription, PeerSignaling, PeerSignalingMessage } from './types.js'

function queue() {
  const items: PeerSignalingMessage[] = []
  let wake: (() => void) | undefined
  let closed = false
  return {
    push(value: PeerSignalingMessage) {
      if (closed) return
      items.push(value); wake?.(); wake = undefined
    },
    async *messages() {
      while (true) {
        if (items.length > 0) { yield items.shift()!; continue }
        if (closed) return
        await new Promise<void>(resolve => { wake = resolve })
      }
    },
    close() { closed = true; wake?.(); wake = undefined },
    get closed() { return closed },
  }
}

export function signalingPair() {
  const left = queue(), right = queue()
  const descriptions: PeerDescription[] = []
  let candidates = 0
  const forward = (target: ReturnType<typeof queue>) => async (value: PeerSignalingMessage) => {
    if ('type' in value) descriptions.push(value)
    else if (value.kind === 'candidate') candidates += 1
    target.push(structuredClone(value))
  }
  const a: PeerSignaling = { messages: left.messages(), send: forward(right), close: () => left.close() }
  const b: PeerSignaling = { messages: right.messages(), send: forward(left), close: () => right.close() }
  return { a, b, descriptions, candidates: () => candidates, closed: () => left.closed && right.closed }
}

describe('native WebRTC interoperability', () => {
  it('negotiates trickle ICE/DTLS/SCTP then sends large bidirectional frames after signaling closes', async () => {
    const signals = signalingPair()
    const factory = () => createNativePeerConnection({}, { iceInterfaceAddresses: { udp4: '127.0.0.1' }, iceUseIpv6: false, iceUseTcp: false })
    const interfaces = vi.spyOn(os, 'networkInterfaces').mockReturnValue({})
    syncBuiltinESMExports()
    const [left, right] = await Promise.all([
      openWebRtcConnection({ role: 'offerer', signaling: signals.a, createPeerConnection: factory }),
      openWebRtcConnection({ role: 'answerer', signaling: signals.b, createPeerConnection: factory }),
    ]).finally(() => { interfaces.mockRestore(); syncBuiltinESMExports() })
    try {
      expect(signals.descriptions.map(description => description.type)).toEqual(['offer', 'answer'])
      expect(signals.closed()).toBe(true)
      expect(await left.session.getRoute()).toEqual({ route: 'direct', localCandidateType: 'host', remoteCandidateType: 'host' })
      expect(await right.session.getRoute()).toEqual({ route: 'direct', localCandidateType: 'host', remoteCandidateType: 'host' })
      const leftRead = left.frames()[Symbol.asyncIterator](), rightRead = right.frames()[Symbol.asyncIterator]()
      const body = new Uint8Array(512 * 1024 + 13).fill(67)
      await Promise.all([left.send(body), right.send(new Uint8Array([7, 8, 9]))])
      expect((await rightRead.next()).value).toEqual(body)
      expect((await leftRead.next()).value).toEqual(new Uint8Array([7, 8, 9]))
      expect(left.stats.sentBytes).toBe(body.length)
      const liveRead = right.live.frames()[Symbol.asyncIterator]()
      await left.live.trySend(new Uint8Array([4, 5, 6]))
      expect((await liveRead.next()).value).toEqual(new Uint8Array([4, 5, 6]))
      expect(right.live.stats.receivedBytes).toBe(3)
      expect(left.stats.sentBytes).toBe(body.length + 3)
      // The application's reliable lane is separate from the renegotiation lane
      const dataRead = right.data.frames()[Symbol.asyncIterator]()
      await left.data.send(new Uint8Array([1, 2]))
      expect((await dataRead.next()).value).toEqual(new Uint8Array([1, 2]))
      expect(left.stats.sentBytes).toBe(body.length + 3)
      await leftRead.return?.()
      expect(left.signal.aborted).toBe(true)
      expect(left.session.signal.aborted).toBe(true)
    } finally { await Promise.all([left.close(), right.close()]) }
  })

  it('supports in-band Perfect Negotiation for custom app:* binary streams and Opus RTP audio tracks', async () => {
    const signals = signalingPair()
    const factory = () => createNativePeerConnection({}, { iceInterfaceAddresses: { udp4: '127.0.0.1' }, iceUseIpv6: false, iceUseTcp: false })
    const interfaces = vi.spyOn(os, 'networkInterfaces').mockReturnValue({})
    syncBuiltinESMExports()
    const [left, right] = await Promise.all([
      openWebRtcConnection({ role: 'offerer', signaling: signals.a, createPeerConnection: factory }),
      openWebRtcConnection({ role: 'answerer', signaling: signals.b, createPeerConnection: factory }),
    ]).finally(() => { interfaces.mockRestore(); syncBuiltinESMExports() })
    try {
      // Attach in-band signaling (deterministic polite/impolite roles, async delivery like a real wire).
      const sendTo = { left: undefined as ReturnType<typeof left.session.attachInBandSignaling> | undefined, right: undefined as ReturnType<typeof right.session.attachInBandSignaling> | undefined }
      sendTo.left = left.session.attachInBandSignaling({
        polite: true,
        async send(msg) { const copy = structuredClone(msg); queueMicrotask(() => { void sendTo.right?.receive(copy) }) },
      })
      sendTo.right = right.session.attachInBandSignaling({
        polite: false,
        async send(msg) { const copy = structuredClone(msg); queueMicrotask(() => { void sendTo.left?.receive(copy) }) },
      })

      // 1. Dynamic custom app:* binary DataChannel (zero SDP renegotiation).
      const incomingStream = new Promise<ReturnType<typeof left.session.streams.open>>(resolve => {
        right.session.streams.onStream(resolve)
      })
      const outbound = left.session.streams.open('whiteboard', { ordered: false, maxRetransmits: 0 })
      const inbound = await incomingStream
      expect(inbound.label).toBe('whiteboard')
      expect(inbound.ordered).toBe(false)
      await vi.waitFor(() => expect(outbound.readyState).toBe('open'))
      const reader = inbound.messages()[Symbol.asyncIterator]()
      outbound.send(new Uint8Array([10, 20, 30, 40]))
      expect((await reader.next()).value).toEqual(new Uint8Array([10, 20, 30, 40]))
      // A message of the stream limit crosses real SCTP in packets, on an ordered stream
      const incomingBulk = new Promise<ReturnType<typeof left.session.streams.open>>(resolve => { right.session.streams.onStream(resolve) })
      const bulkOut = left.session.streams.open('bulk')
      const bulkIn = await incomingBulk
      await vi.waitFor(() => expect(bulkOut.readyState).toBe('open'))
      const bulkReader = bulkIn.messages()[Symbol.asyncIterator]()
      const big = new Uint8Array(1024 * 1024)
      for (let i = 0; i < big.length; i++) big[i] = (i * 13) & 255
      bulkOut.send(big)
      const bulk = (await bulkReader.next()).value as Uint8Array
      expect(Buffer.compare(bulk, big)).toBe(0)

      // 2. Dynamic audio RTP track added mid-session via in-band Perfect Negotiation.
      const receivedTrack = new Promise<MediaStreamTrack>(resolve => {
        right.session.media.onTrack(event => { resolve(event.track as MediaStreamTrack) })
      })
      const localAudio = createNativeAudioTrack()
      left.session.media.addTrack(localAudio.raw)
      const remoteAudio = await receivedTrack
      expect(remoteAudio.kind).toBe('audio')

      // Send an RTP audio packet and verify reception while chronolog.reliable stays healthy.
      const rtpReceived = new Promise<Buffer>(resolve => {
        remoteAudio.onReceiveRtp.subscribe(packet => resolve(packet.payload))
      })
      const payload = Buffer.from([0xf8, 0xff, 0xfe, 1, 2, 3, 4])
      const header = new RtpHeader({ payloadType: 96, sequenceNumber: 1, timestamp: 960, ssrc: 0x12345678 })
      // Serialized RTP in a plain Uint8Array (not a Node Buffer), as a portable publisher writes it
      const packet = Uint8Array.from(new RtpPacket(header, payload).serialize())
      // Allow SRTP keys/transceiver to finish settling after answer before pumping packets.
      const pump = setInterval(() => { try { localAudio.writeRtp(packet) } catch { /* Wait for SRTP readiness. */ } }, 25)
      try {
        expect(await rtpReceived).toEqual(payload)
      } finally { clearInterval(pump) }

      // Verify pre-negotiated Chronolog sync channel is completely unaffected!
      const syncRead = right.frames()[Symbol.asyncIterator]()
      await left.send(new Uint8Array([99, 100]))
      expect((await syncRead.next()).value).toEqual(new Uint8Array([99, 100]))
    } finally { await Promise.all([left.close(), right.close()]) }
  })

  it('gives the transform of a packet bytes of its own, and none of the memory that Node buffers share', async () => {
    const connection = createNativePeerConnection({}, { iceUseTcp: false }), given: Uint8Array[] = [], out: number[][] = []
    try {
      const receiver = { kind: 'audio', emitReceiveRtp: (_track: unknown, packet: RtpPacket) => { out.push([...packet.payload]) } }
      connection.transformRtp!(receiver, 'receive', async payload => { given.push(payload); return payload.slice(1) })
      const shared = Buffer.from([9, 9, 9, 1, 2, 3, 9])
      receiver.emitReceiveRtp({}, new RtpPacket(new RtpHeader({ payloadType: 96 }), shared.subarray(3, 6)))
      await vi.waitFor(() => { expect(out).toEqual([[2, 3]]) })
      expect([Buffer.isBuffer(given[0]), given[0]!.byteOffset, given[0]!.buffer.byteLength]).toEqual([false, 0, 3])
    } finally { await connection.close() }
  })

  it('aborting the native session wakes a blocked frame reader and closes its channel', async () => {
    const signals = signalingPair(), controller = new AbortController()
    const factory = () => createNativePeerConnection({}, { iceInterfaceAddresses: { udp4: '127.0.0.1' }, iceUseIpv6: false, iceUseTcp: false })
    const interfaces = vi.spyOn(os, 'networkInterfaces').mockReturnValue({})
    syncBuiltinESMExports()
    const [left, right] = await Promise.all([
      openWebRtcConnection({ role: 'offerer', signaling: signals.a, createPeerConnection: factory, signal: controller.signal }),
      openWebRtcConnection({ role: 'answerer', signaling: signals.b, createPeerConnection: factory }),
    ]).finally(() => { interfaces.mockRestore(); syncBuiltinESMExports() })
    try {
      const reading = left.frames()[Symbol.asyncIterator]().next()
      const rejected = expect(reading).rejects.toThrow('PEER_MESSAGE_CONNECTION_ENDED')
      controller.abort()
      await rejected
      expect(left.session.signal.aborted).toBe(true)
      await expect(left.send(new Uint8Array([1]))).rejects.toThrow('PEER_MESSAGE_CONNECTION_ENDED')
    } finally { await Promise.all([left.close(), right.close()]) }
  })
})

describe('native STUN gathering budget', () => {
  it('keeps an unreachable configured STUN server within the five-second direct attempt', async () => {
    const signals = signalingPair(), stop = new AbortController(), started = performance.now()
    // This is a loopback transport test; host-interface enumeration is unrelated to its budget.
    const interfaces = vi.spyOn(os, 'networkInterfaces').mockReturnValue({})
    syncBuiltinESMExports()
    const configuration: RTCConfiguration = { iceServers: [{ urls: 'stun:127.0.0.1:9' }] }
    Object.freeze(configuration.iceServers); Object.freeze(configuration)
    const factory = (configuration: RTCConfiguration) => createNativePeerConnection(configuration, {
      iceInterfaceAddresses: { udp4: '127.0.0.1' }, iceAdditionalHostAddresses: ['127.0.0.1'], iceUseIpv6: false, iceUseTcp: false,
    })
    const opening = [
      openWebRtcConnection({ role: 'offerer', signaling: signals.a, configuration, createPeerConnection: factory, timeoutMs: 5000, signal: stop.signal }),
      openWebRtcConnection({ role: 'answerer', signaling: signals.b, configuration, createPeerConnection: factory, timeoutMs: 5000, signal: stop.signal }),
    ] as const
    try {
      const [left, right] = await Promise.all(opening)
      expect(performance.now() - started).toBeLessThan(5000)
      const reader = right.frames()[Symbol.asyncIterator]()
      await left.send(new Uint8Array([1, 2, 3]))
      expect((await reader.next()).value).toEqual(new Uint8Array([1, 2, 3]))
      await reader.return?.()
    } finally {
      interfaces.mockRestore(); syncBuiltinESMExports()
      stop.abort()
      const settled = await Promise.allSettled(opening)
      await Promise.all(settled.filter(value => value.status === 'fulfilled').map(value => value.value.close()))
    }
  })
})
