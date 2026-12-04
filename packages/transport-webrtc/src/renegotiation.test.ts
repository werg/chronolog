import { afterEach, describe, expect, it, vi } from 'vitest'

import { createPeerMediaAndStreams, RENEGOTIATION_STALL_MS } from './renegotiation.js'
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
})
