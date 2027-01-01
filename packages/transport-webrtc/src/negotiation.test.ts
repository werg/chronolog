import { afterEach, describe, expect, it, vi } from 'vitest'

import { WEBRTC_LIMITS } from './channel.js'
import { negotiateWebRtc, openWebRtcConnection } from './negotiation.js'
import type { PeerDescription, PeerSignaling, RtcDataChannel, RtcPeerConnection } from './types.js'

class Channel extends EventTarget implements RtcDataChannel {
  readonly maxPacketLifeTime = null
  constructor(readonly label = 'chronolog.reliable', readonly ordered = true, readonly maxRetransmits: number | null = null) { super() }
  readyState = 'open'
  bufferedAmount = 0
  bufferedAmountLowThreshold = 0
  binaryType = 'arraybuffer'
  send(): void { /* Deliberately withhold the remote framing HELLO. */ }
  close(): void { this.readyState = 'closed'; this.dispatchEvent(new Event('close')) }
}
class Peer extends EventTarget implements RtcPeerConnection {
  readonly channel = new Channel()
  readonly liveChannel = new Channel('chronolog.live', false, 0)
  readonly dataChannel = new Channel('chronolog.data')
  localDescription: { type: string; sdp: string } | null = null
  iceGatheringState = 'complete'
  connectionState = 'connected'
  closed = false
  createDataChannel(_label: string, options: Parameters<RtcPeerConnection['createDataChannel']>[1]): RtcDataChannel {
    return options.id === 0 ? this.channel : options.id === 1 ? this.liveChannel : this.dataChannel
  }
  createOffer(): Promise<RTCSessionDescriptionInit> { return Promise.resolve({ type: 'offer', sdp: 'fixture-offer' }) }
  createAnswer(): Promise<RTCSessionDescriptionInit> { return Promise.resolve({ type: 'answer', sdp: 'fixture-answer' }) }
  setLocalDescription(value: RTCSessionDescriptionInit): Promise<void> { this.localDescription = { type: value.type, sdp: value.sdp! }; return Promise.resolve() }
  setRemoteDescription(): Promise<void> { return Promise.resolve() }
  close(): void { this.closed = true; this.channel.close(); this.liveChannel.close(); this.dataChannel.close() }
}
function fixture() {
  const peer = new Peer()
  let closed = false
  const signaling: PeerSignaling = { messages: { async *[Symbol.asyncIterator]() { yield { type: 'answer', sdp: 'fixture-answer' } } },
    async send() {}, close() { closed = true } }
  return { peer, signaling, closed: () => closed, options: { role: 'offerer' as const, signaling, createPeerConnection: () => peer } }
}

afterEach(() => { vi.useRealTimers() })

describe('WebRTC session lifecycle', () => {
  it('bounds a connected peer that never sends its framing HELLO', async () => {
    const value = fixture()
    await expect(openWebRtcConnection({ ...value.options, timeoutMs: 20 })).rejects.toThrow('WEBRTC_HANDSHAKE_TIMEOUT')
    expect(value.peer.closed).toBe(true)
    expect(value.closed()).toBe(true)
  })

  it('cancels signaling and closes the channel while waiting for an answer', async () => {
    const value = fixture(), controller = new AbortController()
    let send!: () => void
    const sent = new Promise<void>(resolve => { send = resolve })
    const signaling: PeerSignaling = { ...value.signaling, messages: { async *[Symbol.asyncIterator]() {
      await new Promise(() => undefined); yield { type: 'answer', sdp: 'unreachable' }
    } }, async send() { send() } }
    const opening = negotiateWebRtc({ ...value.options, signaling, signal: controller.signal, onDataChannels() {} })
    const rejected = expect(opening).rejects.toThrow('fixture aborted')
    await sent; controller.abort(new Error('fixture aborted'))
    await rejected
    expect(value.peer.closed).toBe(true); expect(value.closed()).toBe(true)
  })

  it('disposes a successful session when its peer connection fails', async () => {
    const value = fixture()
    const session = await negotiateWebRtc({ ...value.options, onDataChannels() {} })
    expect(session.signal.aborted).toBe(false)
    value.peer.connectionState = 'failed'; value.peer.dispatchEvent(new Event('connectionstatechange'))
    await session.close()
    expect(session.signal.aborted).toBe(true)
    expect(value.peer.closed).toBe(true)
  })

  it('refuses a second data channel after successful negotiation', async () => {
    const value = fixture()
    const session = await negotiateWebRtc({ ...value.options, onDataChannels() {} })
    const extra = new Channel()
    value.peer.dispatchEvent(Object.assign(new Event('datachannel'), { channel: extra }))
    await session.close()
    expect(extra.readyState).toBe('closed'); expect(value.peer.closed).toBe(true)
    expect(session.signal.aborted).toBe(true)
  })
})

describe('bounded batch ICE gathering', () => {
  const host = 'a=candidate:1 1 udp 2122260223 peer.local 49152 typ host'
  const srflx = 'a=candidate:2 1 udp 1686052607 203.0.113.1 49153 typ srflx raddr 10.0.0.1 rport 49152'
  function gathering() {
    const value = fixture()
    value.peer.iceGatheringState = 'gathering'
    value.peer.createOffer = async () => ({ type: 'offer', sdp: `v=0\r\n${host}\r\n${srflx}\r\n` })
    const sent: PeerDescription[] = []
    return { ...value, sent, options: { ...value.options, timeoutMs: 5000,
      signaling: { ...value.signaling, async send(description: PeerDescription) { sent.push(description) } } } }
  }
  it('publishes all current candidates at the shared budget despite incomplete gathering', async () => {
    vi.useFakeTimers(); const value = gathering()
    const opening = negotiateWebRtc({ ...value.options, onDataChannels() {} })
    await vi.advanceTimersByTimeAsync(WEBRTC_LIMITS.gatheringMs - 1); expect(value.sent).toHaveLength(0)
    await vi.advanceTimersByTimeAsync(1); const session = await opening
    expect(value.peer.iceGatheringState).toBe('gathering')
    expect(value.sent).toEqual([{ type: 'offer', sdp: `v=0\r\n${host}\r\n${srflx}\r\n` }])
    expect(vi.getTimerCount()).toBe(0); await session.close()
  })
  it.each(['unspecified', 'relay-policy'] as const)('fails bounded partial gathering with no usable allowed candidate (%s)', async reason => {
    vi.useFakeTimers(); const value = gathering()
    if (reason === 'unspecified') value.peer.createOffer = async () => ({ type: 'offer', sdp: 'v=0\r\na=candidate:1 1 udp 1 0.0.0.0 0 typ host\r\n' })
    if (reason === 'relay-policy') value.peer.createOffer = async () => ({ type: 'offer', sdp: `v=0\r\n${host}\r\n` })
    const opening = negotiateWebRtc({ ...value.options, ...(reason === 'relay-policy' ? { configuration: { iceTransportPolicy: 'relay' as const } } : {}), onDataChannels() {} })
    const rejected = expect(opening).rejects.toThrow('WEBRTC_ICE_CANDIDATES_UNAVAILABLE')
    await vi.advanceTimersByTimeAsync(WEBRTC_LIMITS.gatheringMs); await rejected
    expect(value.sent).toHaveLength(0); expect(value.peer.closed).toBe(true); expect(value.closed()).toBe(true); expect(vi.getTimerCount()).toBe(0)
  })
  it('early-settles batch ICE gathering shortly after a usable candidate arrives instead of waiting the full budget', async () => {
    vi.useFakeTimers(); const value = gathering()
    // Simulate a real browser/native peer whose localDescription starts without candidates until icecandidate fires.
    value.peer.createOffer = async () => ({ type: 'offer', sdp: 'v=0\r\n' })
    const opening = negotiateWebRtc({ ...value.options, onDataChannels() {} })
    await vi.advanceTimersByTimeAsync(5)
    value.peer.localDescription = { type: 'offer', sdp: `v=0\r\n${host}\r\n` }
    value.peer.dispatchEvent(Object.assign(new Event('icecandidate'), { candidate: { candidate: host.slice(2) } }))
    await vi.advanceTimersByTimeAsync(200)
    const session = await opening
    expect(value.sent).toHaveLength(1)
    expect(vi.getTimerCount()).toBe(0)
    await session.close()
  })
})
