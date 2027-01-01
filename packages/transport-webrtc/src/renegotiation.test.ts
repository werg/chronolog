import { afterEach, describe, expect, it, vi } from 'vitest'

import { APP_STREAM_PACKET_BYTES, createPeerMediaAndStreams, MAX_APP_STREAM_MESSAGE_BYTES, RENEGOTIATION_STALL_MS } from './renegotiation.js'
import type { PeerIceCandidate, PeerNegotiationFailure, RtcDataChannel, RtcPeerConnection, RtcSignalMessage } from './types.js'

class MockChannel extends EventTarget implements RtcDataChannel {
  readonly maxPacketLifeTime = null
  readonly maxRetransmits: number | null = null
  readyState = 'open'
  bufferedAmount = 0
  bufferedAmountLowThreshold = 0
  binaryType = 'arraybuffer'
  sent: Array<ArrayBuffer | string> = []
  constructor(readonly label: string, readonly ordered = true) { super() }
  send(data: ArrayBuffer | string): void { this.sent.push(data) }
  close(): void { this.readyState = 'closed'; this.dispatchEvent(new Event('close')) }
}

class MockPeerConnection extends EventTarget implements RtcPeerConnection {
  localDescription: { type: string; sdp: string } | null = null
  iceGatheringState = 'complete'
  connectionState = 'connected'
  signalingState = 'stable'
  iceConnectionState = 'connected'
  rollbacks = 0
  restarts = 0
  addedCandidates: Array<PeerIceCandidate | null> = []
  createdChannels: MockChannel[] = []
  createDataChannel(label: string, options: { ordered?: boolean }): RtcDataChannel {
    const channel = new MockChannel(label, options.ordered ?? true)
    this.createdChannels.push(channel)
    return channel
  }
  async createOffer(options?: { readonly iceRestart?: boolean }): Promise<RTCSessionDescriptionInit> {
    if (options?.iceRestart) this.restarts += 1
    return { type: 'offer', sdp: options?.iceRestart ? 'v=0\r\no=restart\r\n' : 'v=0\r\no=offer\r\n' }
  }
  async createAnswer(): Promise<RTCSessionDescriptionInit> {
    return { type: 'answer', sdp: 'v=0\r\no=answer\r\n' }
  }
  async setLocalDescription(desc?: RTCSessionDescriptionInit | { readonly type: 'rollback' }): Promise<void> {
    if (desc?.type === 'rollback') {
      this.rollbacks += 1
      this.signalingState = 'stable'
      return
    }
    this.localDescription = { type: desc!.type, sdp: desc!.sdp! }
    this.signalingState = desc!.type === 'offer' ? 'have-local-offer' : 'stable'
  }
  async setRemoteDescription(desc: RTCSessionDescriptionInit): Promise<void> {
    this.signalingState = desc.type === 'offer' ? 'have-remote-offer' : 'stable'
  }
  async addIceCandidate(candidate: PeerIceCandidate | null): Promise<void> {
    this.addedCandidates.push(candidate)
  }
  restartIce(): void { /* handled in createOffer({ iceRestart: true }) */ }
  addTrack(): unknown { return {} }
  removeTrack(): void {}
  addTransceiver(): unknown { return {} }
  getTransceivers(): readonly unknown[] { return [] }
  close(): void { this.connectionState = 'closed'; this.signalingState = 'closed' }
}

afterEach(() => { vi.useRealTimers() })

describe('W3C Perfect Negotiation and dynamic app:* streams', () => {
  it('resolves offer glare deterministically: impolite ignores colliding offer, polite rolls back and answers', async () => {
    const stop = new AbortController()
    const politePc = new MockPeerConnection(), impolitePc = new MockPeerConnection()
    const politeSent: RtcSignalMessage[] = [], impoliteSent: RtcSignalMessage[] = []
    const politeRuntime = createPeerMediaAndStreams(politePc, stop.signal, { onUnexpectedPreAuthChannel() {} })
    const impoliteRuntime = createPeerMediaAndStreams(impolitePc, stop.signal, { onUnexpectedPreAuthChannel() {} })
    const politeHandle = politeRuntime.attachInBandSignaling({ polite: true, async send(msg) { politeSent.push(msg) } })
    const impoliteHandle = impoliteRuntime.attachInBandSignaling({ polite: false, async send(msg) { impoliteSent.push(msg) } })

    // Both peers are simultaneously in have-local-offer (glare).
    await politePc.setLocalDescription({ type: 'offer', sdp: 'v=0\r\no=polite\r\n' })
    await impolitePc.setLocalDescription({ type: 'offer', sdp: 'v=0\r\no=impolite\r\n' })

    // Impolite ignores colliding remote offer.
    await impoliteHandle.receive({ kind: 'description', description: { type: 'offer', sdp: 'v=0\r\no=polite\r\n' } })
    expect(impolitePc.rollbacks).toBe(0)
    expect(impoliteSent).toHaveLength(0)

    // Polite rolls back its local offer, accepts remote offer, and sends an answer.
    await politeHandle.receive({ kind: 'description', description: { type: 'offer', sdp: 'v=0\r\no=impolite\r\n' } })
    expect(politePc.rollbacks).toBe(1)
    expect(politeSent).toEqual([{ kind: 'description', description: { type: 'answer', sdp: 'v=0\r\no=answer\r\n' } }])
    stop.abort()
  })

  it('rejects non-app:* DataChannels post-auth without closing the peer connection', () => {
    const stop = new AbortController()
    const pc = new MockPeerConnection()
    let preAuthAborted = false
    const runtime = createPeerMediaAndStreams(pc, stop.signal, { onUnexpectedPreAuthChannel() { preAuthAborted = true } })
    runtime.attachInBandSignaling({ polite: true, async send() {} })
    const received: string[] = []
    runtime.streams.onStream(stream => received.push(stream.label))

    const rogue = new MockChannel('chronolog.injected')
    pc.dispatchEvent(Object.assign(new Event('datachannel'), { channel: rogue }))
    expect(rogue.readyState).toBe('closed')
    expect(preAuthAborted).toBe(false)
    expect(pc.connectionState).toBe('connected')
    expect(received).toEqual([])

    const valid = new MockChannel('app:telemetry', false)
    pc.dispatchEvent(Object.assign(new Event('datachannel'), { channel: valid }))
    expect(valid.readyState).toBe('open')
    expect(received).toEqual(['telemetry'])
    stop.abort()
  })

  it('triggers debounced ICE restart when iceConnectionState becomes disconnected', async () => {
    vi.useFakeTimers()
    const stop = new AbortController()
    const pc = new MockPeerConnection()
    const sent: RtcSignalMessage[] = []
    const runtime = createPeerMediaAndStreams(pc, stop.signal, { onUnexpectedPreAuthChannel() {} })
    runtime.attachInBandSignaling({ polite: true, async send(msg) { sent.push(msg) } })

    pc.iceConnectionState = 'disconnected'
    pc.dispatchEvent(new Event('iceconnectionstatechange'))
    await vi.advanceTimersByTimeAsync(2100)
    expect(pc.restarts).toBe(1)
    expect(sent).toEqual([{ kind: 'description', description: { type: 'offer', sdp: 'v=0\r\no=restart\r\n' } }])
    stop.abort()
  })

  it('never lets a failing signaling send escape an ICE candidate event (sync throw or rejection)', async () => {
    const uncaught: unknown[] = []
    const onUncaught = (error: unknown): void => { uncaught.push(error) }
    process.on('uncaughtException', onUncaught)
    process.on('unhandledRejection', onUncaught)
    try {
      const stop = new AbortController()
      const pc = new MockPeerConnection()
      const errors: unknown[] = []
      const runtime = createPeerMediaAndStreams(pc, stop.signal, { onUnexpectedPreAuthChannel() {} })
      let mode: 'throw' | 'reject' = 'throw'
      runtime.attachInBandSignaling({
        polite: true,
        send() {
          if (mode === 'throw') throw new Error('APPLICATION_NETWORK_BACKPRESSURE')
          return Promise.reject(new Error('APPLICATION_NETWORK_BACKPRESSURE'))
        },
        onError(error) { errors.push(error); throw new Error('observer failure is isolated too') },
      })
      const candidate = { candidate: 'candidate:1 1 udp 2122260223 192.0.2.1 54400 typ host', sdpMid: '0', sdpMLineIndex: 0 }
      for (let i = 0; i < 50; i++) {
        mode = i % 2 === 0 ? 'throw' : 'reject'
        expect(() => pc.dispatchEvent(Object.assign(new Event('icecandidate'), { candidate }))).not.toThrow()
      }
      await new Promise(resolve => setTimeout(resolve, 20))
      expect(errors.length).toBe(50)
      stop.abort()
    } finally {
      process.off('uncaughtException', onUncaught)
      process.off('unhandledRejection', onUncaught)
    }
    expect(uncaught).toEqual([])
  })

  it('never abandons a slow renegotiation that is still progressing', async () => {
    vi.useFakeTimers()
    const stop = new AbortController()
    const pc = new MockPeerConnection()
    const sent: RtcSignalMessage[] = [], errors: unknown[] = [], failures: PeerNegotiationFailure[] = []
    const runtime = createPeerMediaAndStreams(pc, stop.signal, { onUnexpectedPreAuthChannel() {} })
    runtime.media.onNegotiationFailed(event => failures.push(event))
    const handle = runtime.attachInBandSignaling({ polite: true, async send(msg) { sent.push(msg) }, onError(error) { errors.push(error) } })
    // Applying the remote offer takes four stall windows, but ICE gathering keeps reporting.
    let apply!: () => void
    pc.setRemoteDescription = desc => new Promise<void>(resolve => {
      apply = () => { pc.signalingState = desc.type === 'offer' ? 'have-remote-offer' : 'stable'; resolve() }
    })
    const done = handle.receive({ kind: 'description', description: { type: 'offer', sdp: 'v=0\r\no=slow\r\n' } })
    for (let elapsed = 0; elapsed < RENEGOTIATION_STALL_MS * 4; elapsed += RENEGOTIATION_STALL_MS / 2) {
      await vi.advanceTimersByTimeAsync(RENEGOTIATION_STALL_MS / 2)
      pc.dispatchEvent(new Event('icegatheringstatechange'))
    }
    apply()
    await done
    expect(sent).toEqual([{ kind: 'description', description: { type: 'answer', sdp: 'v=0\r\no=answer\r\n' } }])
    expect(pc.signalingState).toBe('stable')
    await vi.advanceTimersByTimeAsync(RENEGOTIATION_STALL_MS * 2)
    expect(failures).toEqual([])
    expect(errors).toEqual([])
    stop.abort()
  })

  it('offers a track although the connection said that it needs an offer before anybody could take one', async () => {
    const stop = new AbortController(), pc = new MockPeerConnection(), sent: RtcSignalMessage[] = []
    const runtime = createPeerMediaAndStreams(pc, stop.signal, { onUnexpectedPreAuthChannel() {} })
    // Werift says it once, and not again for what changes before an answer came
    pc.dispatchEvent(new Event('negotiationneeded'))
    const handle = runtime.attachInBandSignaling({ polite: false, async send(msg) { sent.push(msg) } })
    await new Promise(resolve => { setTimeout(resolve, 0) })
    expect(sent).toEqual([])
    runtime.media.addTrack({ kind: 'audio' })
    await vi.waitFor(() => { expect(sent).toEqual([{ kind: 'description', description: { type: 'offer', sdp: 'v=0\r\no=offer\r\n' } }]) })
    // From then on it is for the connection to say
    await handle.receive({ kind: 'description', description: { type: 'answer', sdp: 'v=0\r\no=answer\r\n' } })
    runtime.media.addTrack({ kind: 'audio' })
    await new Promise(resolve => { setTimeout(resolve, 0) })
    expect(sent).toHaveLength(1)
    stop.abort()
  })

  it('gives up an unanswered offer only after a full quiet window, rolls it back and reports it', async () => {
    vi.useFakeTimers()
    const stop = new AbortController()
    const pc = new MockPeerConnection()
    const sent: RtcSignalMessage[] = [], errors: unknown[] = [], failures: PeerNegotiationFailure[] = []
    const runtime = createPeerMediaAndStreams(pc, stop.signal, { onUnexpectedPreAuthChannel() {} })
    runtime.media.onNegotiationFailed(event => failures.push(event))
    const handle = runtime.attachInBandSignaling({ polite: false, async send(msg) { sent.push(msg) }, onError(error) { errors.push(error) } })
    pc.dispatchEvent(new Event('negotiationneeded'))
    await vi.advanceTimersByTimeAsync(0)
    expect(sent).toEqual([{ kind: 'description', description: { type: 'offer', sdp: 'v=0\r\no=offer\r\n' } }])
    expect(pc.signalingState).toBe('have-local-offer')

    // A remote candidate just before the deadline is progress: the window starts over.
    await vi.advanceTimersByTimeAsync(RENEGOTIATION_STALL_MS - 1)
    await handle.receive({ kind: 'candidate', candidate: { candidate: 'candidate:1' } })
    await vi.advanceTimersByTimeAsync(RENEGOTIATION_STALL_MS - 1)
    expect(failures).toEqual([])
    expect(pc.rollbacks).toBe(0)

    await vi.advanceTimersByTimeAsync(1)
    expect(pc.rollbacks).toBe(1)
    expect(pc.signalingState).toBe('stable')
    expect(failures).toEqual([{ reason: 'stalled', signalingState: 'have-local-offer', failures: 1 }])
    expect(errors.map(error => (error as Error).message)).toEqual(['WEBRTC_RENEGOTIATION_STALLED'])

    // The application retries: a fresh offer goes out from the stable connection.
    await runtime.media.restartIce()
    expect(sent.at(-1)).toEqual({ kind: 'description', description: { type: 'offer', sdp: 'v=0\r\no=restart\r\n' } })
    stop.abort()
  })

  it('releases a negotiation step that hangs without progress, so later signals still apply', async () => {
    vi.useFakeTimers()
    const stop = new AbortController()
    const pc = new MockPeerConnection()
    const sent: RtcSignalMessage[] = [], failures: PeerNegotiationFailure[] = []
    const runtime = createPeerMediaAndStreams(pc, stop.signal, { onUnexpectedPreAuthChannel() {} })
    runtime.media.onNegotiationFailed(event => failures.push(event))
    const handle = runtime.attachInBandSignaling({ polite: true, async send(msg) { sent.push(msg) } })
    const setRemote = pc.setRemoteDescription.bind(pc)
    pc.setRemoteDescription = desc => {
      if (desc.type === 'offer' && desc.sdp?.includes('hang')) { pc.signalingState = 'have-remote-offer'; return new Promise<void>(() => {}) }
      if (desc.type === 'rollback') { pc.signalingState = 'stable'; return Promise.resolve() }
      return setRemote(desc)
    }
    void handle.receive({ kind: 'description', description: { type: 'offer', sdp: 'v=0\r\no=hang\r\n' } })
    const next = handle.receive({ kind: 'description', description: { type: 'offer', sdp: 'v=0\r\no=next\r\n' } })
    await vi.advanceTimersByTimeAsync(RENEGOTIATION_STALL_MS)
    await next
    expect(failures).toEqual([{ reason: 'stalled', signalingState: 'have-remote-offer', failures: 1 }])
    expect(sent).toEqual([{ kind: 'description', description: { type: 'answer', sdp: 'v=0\r\no=answer\r\n' } }])
    stop.abort()
  })

  describe('app streams to a peer whose SCTP max-message-size is 256 KiB', () => {
    const SCTP_MAX_MESSAGE = 256 * 1024
    /** Two runtimes joined by one app channel: what one side sends, the other receives, unless `wire` holds it. */
    const linked = (ordered = true) => {
      const stop = new AbortController()
      const leftPc = new MockPeerConnection(), rightPc = new MockPeerConnection()
      const left = createPeerMediaAndStreams(leftPc, stop.signal, { onUnexpectedPreAuthChannel() {} })
      const right = createPeerMediaAndStreams(rightPc, stop.signal, { onUnexpectedPreAuthChannel() {} })
      left.attachInBandSignaling({ polite: true, async send() {} })
      right.attachInBandSignaling({ polite: false, async send() {} })
      let inbound: ReturnType<typeof right.streams.open> | undefined
      right.streams.onStream(stream => { inbound = stream })
      const outbound = left.streams.open('bulk', { ordered })
      const sending = leftPc.createdChannels.at(-1)!
      const receiving = new MockChannel('app:bulk', ordered)
      rightPc.dispatchEvent(Object.assign(new Event('datachannel'), { channel: receiving }))
      const packets: ArrayBuffer[] = []
      let hold = false
      // A browser refuses a message over the peer's max-message-size: RTCDataChannel.send throws
      sending.send = (data: ArrayBuffer | string): void => {
        const size = typeof data === 'string' ? new TextEncoder().encode(data).byteLength : data.byteLength
        if (size > SCTP_MAX_MESSAGE) throw new TypeError('Message too large')
        const copy = typeof data === 'string' ? data : data.slice(0)
        if (hold) packets.push(copy as ArrayBuffer)
        else receiving.dispatchEvent(new MessageEvent('message', { data: copy }))
      }
      const reader = inbound!.messages()[Symbol.asyncIterator]()
      return {
        outbound, reader, packets, stop,
        holding: (on: boolean) => { hold = on },
        arrive: (packet: ArrayBuffer) => { receiving.dispatchEvent(new MessageEvent('message', { data: packet })) },
      }
    }

    it('sends a message up to the stream limit in packets the peer takes, and receives it whole', async () => {
      const { outbound, reader, packets, holding, arrive, stop } = linked()
      const big = new Uint8Array(MAX_APP_STREAM_MESSAGE_BYTES)
      for (let i = 0; i < big.length; i++) big[i] = (i * 7) & 255
      holding(true)
      expect(() => outbound.send(big)).not.toThrow()
      expect(packets.length).toBeGreaterThan(1)
      expect(Math.max(...packets.map(p => p.byteLength))).toBeLessThanOrEqual(APP_STREAM_PACKET_BYTES)
      for (const packet of packets) arrive(packet)
      const got = (await reader.next()).value as Uint8Array
      expect(got.byteLength).toBe(big.byteLength)
      expect(Buffer.compare(got, big)).toBe(0)
      holding(false)
      // Text crosses as text, characters split across packets included
      const text = 'é€𝄞'.repeat(60_000)
      expect(() => outbound.send(text)).not.toThrow()
      expect((await reader.next()).value).toBe(text)
      // Small and empty messages still cross alone, in order
      outbound.send(new Uint8Array([1, 2, 3]))
      outbound.send('')
      expect((await reader.next()).value).toEqual(new Uint8Array([1, 2, 3]))
      expect((await reader.next()).value).toBe('')
      // One byte over the limit is refused before anything is sent
      holding(true)
      packets.length = 0
      expect(() => outbound.send(new Uint8Array(MAX_APP_STREAM_MESSAGE_BYTES + 1))).toThrow('WEBRTC_STREAM_MESSAGE_TOO_LARGE')
      expect(packets).toEqual([])
      stop.abort()
    })

    it('puts interleaved and reordered packets of an unordered stream together, and drops a message missing one', async () => {
      const { outbound, reader, packets, holding, arrive, stop } = linked(false)
      const message = (fill: number) => new Uint8Array(3 * APP_STREAM_PACKET_BYTES).fill(fill)
      holding(true)
      outbound.send(message(1))
      const first = packets.splice(0)
      outbound.send(message(2))
      const second = packets.splice(0)
      outbound.send(message(3))
      const third = packets.splice(0)
      expect([first.length, second.length, third.length]).toEqual([4, 4, 4])
      // The first loses a packet; the second and third arrive interleaved, each in reverse
      for (let i = 3; i >= 0; i--) {
        if (i !== 1) arrive(first[i]!)
        arrive(second[i]!)
        arrive(third[i]!)
      }
      // A packet repeated, and packets that are not this framing, change nothing
      arrive(second[0]!)
      arrive(new Uint8Array([0, 0, 0, 0, 9, 0, 5, 0, 2]).buffer)
      arrive(new Uint8Array(4).buffer)
      // More messages that each lose a packet: the oldest unfinished ones are given up, never delivered in part
      for (let fill = 4; fill < 9; fill++) {
        outbound.send(message(fill))
        for (const packet of packets.splice(0).slice(1)) arrive(packet)
      }
      outbound.send(new Uint8Array([7]))
      for (const packet of packets.splice(0)) arrive(packet)
      expect((await reader.next()).value).toEqual(message(2))
      expect((await reader.next()).value).toEqual(message(3))
      expect((await reader.next()).value).toEqual(new Uint8Array([7]))
      stop.abort()
      expect((await reader.next()).done).toBe(true)
    })
  })
})
