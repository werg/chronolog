import { WEBRTC_LIMITS } from './channel.js'
import { guarded } from './types.js'
import type {
  InBandSignalingHandle, InBandSignalingOptions, PeerDataStream, PeerDataStreamOptions,
  PeerDescription, PeerIceCandidate, PeerMediaController, PeerNegotiationFailure, PeerStreamsController,
  PeerTrackEvent, RtcDataChannel, RtcPeerConnection, RtcSignalMessage,
} from './types.js'

export const APP_STREAM_PREFIX = 'app:'
export const MAX_APP_STREAMS = 16
export const MAX_APP_STREAM_LABEL = 128
export const MAX_APP_STREAM_MESSAGE_BYTES = 1024 * 1024
export const MAX_APP_STREAM_QUEUE = 256
export const MAX_APP_STREAM_QUEUE_BYTES = 16 * 1024 * 1024
/**
 * An app stream sends each message as packets of at most this many bytes, so a message up to
 * `MAX_APP_STREAM_MESSAGE_BYTES` reaches a peer whose SCTP max-message-size is smaller (256 KiB in
 * Chromium, 64 KiB where none is signaled). 16 KiB is the size every implementation takes
 * (RFC 8831, section 6.6), as for the reliable lane's packets.
 */
export const APP_STREAM_PACKET_BYTES = 16 * 1024
/** A packet: `[flags u8][message u32][index u16][count u16]`, then its part of the message. */
const PACKET_HEADER = 9
const PACKET_PAYLOAD = APP_STREAM_PACKET_BYTES - PACKET_HEADER
const MAX_PACKETS = Math.ceil(MAX_APP_STREAM_MESSAGE_BYTES / PACKET_PAYLOAD)
/** Flag: the message is text (UTF-8). */
const PACKET_TEXT = 1
/**
 * Messages being put together at once. An unordered or partially reliable stream may interleave
 * or lose packets: beyond this many, the oldest unfinished message is dropped, as a lost message is.
 */
const MAX_PARTIAL_MESSAGES = 4
export const MAX_ICE_CANDIDATE_BYTES = 2048
/**
 * A renegotiation is given up only after this long without progress: any signaling, ICE
 * gathering, ICE or connection state change, local or remote ICE candidate, incoming signal, or
 * completed negotiation step resets the clock, so a slow negotiation that is still moving is
 * never abandoned.
 */
export const RENEGOTIATION_STALL_MS = 10_000
export const ICE_RESTART_DEBOUNCE_MS = 2000

const utf8Bytes = (value: string): number => new TextEncoder().encode(value).length
const strictUtf8 = new TextDecoder('utf-8', { fatal: true })
const isStall = (error: unknown): boolean => error instanceof Error && error.message === 'WEBRTC_RENEGOTIATION_STALLED'

export function validatePeerDescription(value: unknown, expectedType?: PeerDescription['type']): PeerDescription {
  if (typeof value !== 'object' || value === null || !('type' in value) || !('sdp' in value)) {
    throw new Error('WEBRTC_DESCRIPTION_INVALID')
  }
  const type = (value as { type: unknown }).type
  const sdp = (value as { sdp: unknown }).sdp
  if ((type !== 'offer' && type !== 'answer') || (expectedType !== undefined && type !== expectedType) ||
      typeof sdp !== 'string' || sdp.length < 1 || utf8Bytes(sdp) > WEBRTC_LIMITS.sdpBytes) {
    throw new Error('WEBRTC_DESCRIPTION_INVALID')
  }
  return { type, sdp }
}

export function validatePeerIceCandidate(value: unknown): PeerIceCandidate | null {
  if (value === null) return null
  if (typeof value !== 'object' || Array.isArray(value)) throw new Error('WEBRTC_CANDIDATE_INVALID')
  const record = value as Record<string, unknown>
  if (typeof record.candidate !== 'string' || utf8Bytes(record.candidate) > MAX_ICE_CANDIDATE_BYTES) {
    throw new Error('WEBRTC_CANDIDATE_INVALID')
  }
  const sdpMid = record.sdpMid === undefined || record.sdpMid === null
    ? null
    : (typeof record.sdpMid === 'string' && record.sdpMid.length <= 128 ? record.sdpMid : undefined)
  if (sdpMid === undefined) throw new Error('WEBRTC_CANDIDATE_INVALID')
  const sdpMLineIndex = record.sdpMLineIndex === undefined || record.sdpMLineIndex === null
    ? null
    : (typeof record.sdpMLineIndex === 'number' && Number.isSafeInteger(record.sdpMLineIndex) && record.sdpMLineIndex >= 0 && record.sdpMLineIndex <= 1024 ? record.sdpMLineIndex : undefined)
  if (sdpMLineIndex === undefined) throw new Error('WEBRTC_CANDIDATE_INVALID')
  const usernameFragment = record.usernameFragment === undefined || record.usernameFragment === null
    ? null
    : (typeof record.usernameFragment === 'string' && record.usernameFragment.length <= 256 ? record.usernameFragment : undefined)
  if (usernameFragment === undefined) throw new Error('WEBRTC_CANDIDATE_INVALID')
  return {
    candidate: record.candidate,
    ...(sdpMid !== null ? { sdpMid } : {}),
    ...(sdpMLineIndex !== null ? { sdpMLineIndex } : {}),
    ...(usernameFragment !== null ? { usernameFragment } : {}),
  }
}

export function validateRtcSignalMessage(value: unknown): RtcSignalMessage {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) throw new Error('WEBRTC_SIGNAL_INVALID')
  const record = value as Record<string, unknown>
  if (record.kind === 'description') {
    return { kind: 'description', description: validatePeerDescription(record.description) }
  }
  if (record.kind === 'candidate') {
    return { kind: 'candidate', candidate: validatePeerIceCandidate(record.candidate) }
  }
  throw new Error('WEBRTC_SIGNAL_INVALID')
}

export function serializeIceCandidate(candidate: unknown): PeerIceCandidate | null {
  if (candidate === null || candidate === undefined) return null
  const raw = candidate as {
    candidate?: unknown; sdpMid?: unknown; sdpMLineIndex?: unknown; usernameFragment?: unknown
    toJSON?: () => Record<string, unknown>
  }
  const source = typeof raw.toJSON === 'function' ? raw.toJSON() : raw
  if (typeof source.candidate !== 'string') return null
  return validatePeerIceCandidate({
    candidate: source.candidate,
    sdpMid: source.sdpMid ?? null,
    sdpMLineIndex: source.sdpMLineIndex ?? null,
    usernameFragment: source.usernameFragment ?? null,
  })
}

function validStreamLabel(label: string): string {
  if (typeof label !== 'string' || !label.length || label.length > MAX_APP_STREAM_LABEL || !/^[A-Za-z0-9_.:/-]{1,128}$/u.test(label)) {
    throw new Error('WEBRTC_STREAM_LABEL_INVALID')
  }
  return label
}

function wrapDataStream(channel: RtcDataChannel, label: string, parentSignal: AbortSignal, onClose: () => void): PeerDataStream {
  try { channel.binaryType = 'arraybuffer' } catch { /* Adapter may use default binaryType. */ }
  const controller = new AbortController()
  const signal = AbortSignal.any([controller.signal, parentSignal])
  const queue: Array<Uint8Array | string> = []
  let queuedBytes = 0
  let failure: Error | null = null
  let wake: (() => void) | undefined
  let reading = false
  let closed = false
  let nextMessage = 0

  const itemBytes = (item: Uint8Array | string): number => typeof item === 'string' ? utf8Bytes(item) : item.byteLength
  const finish = (reason?: Error): void => {
    if (closed) return
    closed = true
    if (reason !== undefined) failure = reason
    controller.abort(reason ?? new Error('WEBRTC_STREAM_CLOSED'))
    channel.removeEventListener('message', onMessage)
    channel.removeEventListener('close', onChannelClose)
    channel.removeEventListener('error', onChannelClose)
    parentSignal.removeEventListener('abort', onParentAbort)
    wake?.(); wake = undefined
    onClose()
  }
  const onParentAbort = (): void => {
    try { channel.close() } catch { /* Already closed. */ }
    finish()
  }
  const onChannelClose = (): void => { finish() }
  const deliver = (item: Uint8Array | string, bytes: number): void => {
    while (queue.length >= MAX_APP_STREAM_QUEUE || queuedBytes + bytes > MAX_APP_STREAM_QUEUE_BYTES) {
      if (!channel.ordered && queue.length > 0) {
        const dropped = queue.shift()!
        queuedBytes -= itemBytes(dropped)
      } else {
        try { channel.close() } catch { /* Already closed. */ }
        finish(new Error('WEBRTC_STREAM_OVERFLOW'))
        return
      }
    }
    queue.push(item)
    queuedBytes += bytes
    wake?.(); wake = undefined
  }
  /** Messages whose packets have not all arrived, oldest first (by message number). */
  const partial = new Map<number, { readonly flags: number; readonly parts: (Uint8Array | undefined)[]; have: number }>()
  const assemble = (flags: number, parts: readonly Uint8Array[]): void => {
    const bytes = parts.reduce((n, part) => n + part.byteLength, 0)
    if (bytes > MAX_APP_STREAM_MESSAGE_BYTES) return
    const whole = new Uint8Array(bytes)
    let at = 0
    for (const part of parts) { whole.set(part, at); at += part.byteLength }
    if ((flags & PACKET_TEXT) === 0) { deliver(whole, bytes); return }
    let text: string
    try { text = strictUtf8.decode(whole) } catch { return }
    deliver(text, bytes)
  }
  const onMessage: EventListener = guarded((event: Event) => {
    if (closed) return
    const data: unknown = (event as MessageEvent).data
    const packet = data instanceof ArrayBuffer ? new Uint8Array(data)
      : ArrayBuffer.isView(data) ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength) : null
    if (packet === null || packet.byteLength < PACKET_HEADER || packet.byteLength > APP_STREAM_PACKET_BYTES) return
    const view = new DataView(packet.buffer, packet.byteOffset, PACKET_HEADER)
    const flags = view.getUint8(0), message = view.getUint32(1), index = view.getUint16(5), count = view.getUint16(7)
    const payload = packet.byteLength - PACKET_HEADER
    // Every packet but a message's last is full, so a message's size follows from its count
    if ((flags & ~PACKET_TEXT) !== 0 || count < 1 || count > MAX_PACKETS || index >= count || (index < count - 1 && payload !== PACKET_PAYLOAD)) return
    const part = packet.slice(PACKET_HEADER)
    if (count === 1) { assemble(flags, [part]); return }
    let entry = partial.get(message)
    if (entry !== undefined && (entry.flags !== flags || entry.parts.length !== count)) return
    if (entry === undefined) {
      entry = { flags, parts: new Array<Uint8Array | undefined>(count), have: 0 }
      partial.set(message, entry)
      if (partial.size > MAX_PARTIAL_MESSAGES) partial.delete(partial.keys().next().value!)
    }
    if (entry.parts[index] !== undefined) return
    entry.parts[index] = part
    if (++entry.have < count) return
    partial.delete(message)
    assemble(flags, entry.parts as Uint8Array[])
  })

  channel.addEventListener('message', onMessage)
  channel.addEventListener('close', onChannelClose)
  channel.addEventListener('error', onChannelClose)
  parentSignal.addEventListener('abort', onParentAbort, { once: true })
  if (parentSignal.aborted || channel.readyState === 'closed') onParentAbort()

  return {
    label,
    ordered: channel.ordered,
    get readyState() { return closed ? 'closed' : channel.readyState },
    get bufferedAmount() { return channel.bufferedAmount },
    signal,
    send(data: Uint8Array | string) {
      if (closed || channel.readyState !== 'open') throw new Error('WEBRTC_STREAM_NOT_OPEN')
      let bytes: Uint8Array
      if (typeof data === 'string') bytes = new TextEncoder().encode(data)
      else if (data instanceof Uint8Array) bytes = data
      else throw new Error('WEBRTC_STREAM_PAYLOAD_INVALID')
      if (bytes.byteLength > MAX_APP_STREAM_MESSAGE_BYTES) throw new Error('WEBRTC_STREAM_MESSAGE_TOO_LARGE')
      const flags = typeof data === 'string' ? PACKET_TEXT : 0
      const message = nextMessage
      nextMessage = (nextMessage + 1) >>> 0
      const count = Math.max(1, Math.ceil(bytes.byteLength / PACKET_PAYLOAD))
      for (let index = 0; index < count; index++) {
        const part = bytes.subarray(index * PACKET_PAYLOAD, Math.min(bytes.byteLength, (index + 1) * PACKET_PAYLOAD))
        const packet = new Uint8Array(PACKET_HEADER + part.byteLength)
        const view = new DataView(packet.buffer)
        view.setUint8(0, flags); view.setUint32(1, message); view.setUint16(5, index); view.setUint16(7, count)
        packet.set(part, PACKET_HEADER)
        channel.send(packet.buffer)
      }
    },
    messages(readSignal?: AbortSignal): AsyncIterable<Uint8Array | string> {
      return {
        async *[Symbol.asyncIterator]() {
          if (reading) throw new Error('WEBRTC_STREAM_READER_ACTIVE')
          reading = true
          const combined = readSignal ? AbortSignal.any([signal, readSignal]) : signal
          const onAbort = () => { wake?.(); wake = undefined }
          combined.addEventListener('abort', onAbort, { once: true })
          try {
            while (true) {
              if (queue.length > 0) {
                const next = queue.shift()!
                queuedBytes -= itemBytes(next)
                yield next
                continue
              }
              if (failure !== null) throw failure
              if (closed || combined.aborted) return
              await new Promise<void>(resolve => { wake = resolve })
            }
          } finally {
            combined.removeEventListener('abort', onAbort)
            reading = false
          }
        },
      }
    },
    close() {
      try { channel.close() } catch { /* Already closed. */ }
      finish()
    },
  }
}

export interface PeerMediaAndStreamsRuntime {
  readonly media: PeerMediaController
  readonly streams: PeerStreamsController
  attachInBandSignaling(options: InBandSignalingOptions): InBandSignalingHandle
  close(): void
}

/**
 * Manages W3C Perfect Negotiation, ICE restart, RTP tracks, and dynamic `app:*`
 * DataChannels on an authenticated Chronolog WebRTC connection without disrupting
 * the pre-negotiated `chronolog.reliable` (id:0), `chronolog.live` (id:1) and `chronolog.data` (id:2) lanes.
 */
export function createPeerMediaAndStreams(
  connection: RtcPeerConnection,
  sessionSignal: AbortSignal,
  options: { readonly onUnexpectedPreAuthChannel: (channel: RtcDataChannel) => void },
): PeerMediaAndStreamsRuntime {
  const activeStreams = new Set<PeerDataStream>()
  const streamListeners = new Set<(stream: PeerDataStream) => void>()
  const trackListeners = new Set<(event: PeerTrackEvent) => void>()
  const failureListeners = new Set<(event: PeerNegotiationFailure) => void>()
  const activeTracks = new Map<unknown, PeerTrackEvent>()

  let inBand: InBandSignalingOptions | null = null
  let makingOffer = false
  let ignoreOffer = false
  let isSettingRemoteAnswerPending = false
  let pendingCandidates: Array<PeerIceCandidate | null> = []
  let negotiateTail: Promise<void> = Promise.resolve()
  let restartTimer: ReturnType<typeof setTimeout> | undefined
  let lastRestartAt = 0
  let closed = false
  // Progress-aware stall watchdog: armed while a negotiation step is in flight or the connection
  // is not `stable`, re-armed on every sign of progress, fires only after a full quiet window.
  let stallTimer: ReturnType<typeof setTimeout> | undefined
  let stepsInFlight = 0
  let failures = 0
  const stallWaiters = new Set<(error: Error) => void>()

  const supportsMedia = typeof connection.addTrack === 'function' && typeof connection.addTransceiver === 'function'

  const reportError = (error: unknown): void => {
    if (closed || sessionSignal.aborted) return
    try { inBand?.onError?.(error) } catch { /* Observer error cannot tear down sync. */ }
  }

  const pendingNegotiation = (): boolean => {
    const state = connection.signalingState
    return stepsInFlight > 0 || (state !== undefined && state !== 'stable' && state !== 'closed')
  }
  const disarmStall = (): void => {
    if (stallTimer !== undefined) { clearTimeout(stallTimer); stallTimer = undefined }
  }
  /** Any sign of negotiation progress: restart the quiet window (or stop it when settled). */
  const progress = (): void => {
    disarmStall()
    if (!inBand || closed || sessionSignal.aborted || !pendingNegotiation()) return
    stallTimer = setTimeout(onStall, RENEGOTIATION_STALL_MS)
    if (typeof stallTimer === 'object' && 'unref' in stallTimer) (stallTimer as { unref(): void }).unref()
  }
  const rollbackPending = async (): Promise<void> => {
    try {
      if (connection.signalingState === 'have-local-offer') await connection.setLocalDescription({ type: 'rollback' })
      else if (connection.signalingState === 'have-remote-offer') await connection.setRemoteDescription({ type: 'rollback' })
    } catch { /* Best-effort rollback; the next offer starts over. */ }
  }
  const onStall = (): void => {
    stallTimer = undefined
    if (!inBand || closed || sessionSignal.aborted || !pendingNegotiation()) return
    const event: PeerNegotiationFailure = Object.freeze({ reason: 'stalled', signalingState: connection.signalingState ?? 'unknown', failures: ++failures })
    const error = new Error('WEBRTC_RENEGOTIATION_STALLED')
    // Release the steps stuck on this negotiation so later signals are not queued behind them.
    for (const fail of [...stallWaiters]) fail(error)
    // Roll the stuck offer back to `stable` (after the released steps unwind), so the next
    // `negotiationneeded` or retry starts a fresh offer, then tell the application.
    negotiateTail = negotiateTail.then(rollbackPending).then(() => {
      if (closed || sessionSignal.aborted) return
      reportError(error)
      for (const listener of failureListeners) {
        try { listener(event) } catch { /* Listener failure stays isolated. */ }
      }
    }).catch(reportError)
  }
  /** One negotiation step: counts as progress when it settles, fails only on a stall or abort. */
  const step = <T>(operation: Promise<T>): Promise<T> => {
    if (sessionSignal.aborted) { void operation.catch(() => undefined); return Promise.reject(sessionSignal.reason) }
    stepsInFlight++
    progress()
    return new Promise<T>((resolve, reject) => {
      let done = false
      const finish = (): void => {
        done = true
        stallWaiters.delete(onStalled); sessionSignal.removeEventListener('abort', onAbort)
        stepsInFlight--
        progress()
      }
      const onStalled = (error: Error): void => { if (!done) { finish(); reject(error) } }
      const onAbort = (): void => { if (!done) { finish(); reject(sessionSignal.reason) } }
      stallWaiters.add(onStalled)
      sessionSignal.addEventListener('abort', onAbort, { once: true })
      void operation.then(
        value => { if (!done) { finish(); resolve(value) } },
        error => { if (!done) { finish(); reject(error) } },
      )
    })
  }

  const runOffer = async (iceRestart = false): Promise<void> => {
    if (!inBand || closed || sessionSignal.aborted) return
    makingOffer = true
    let local: PeerDescription | undefined
    try {
      const offer = await step(connection.createOffer(iceRestart ? { iceRestart: true } : undefined))
      if (closed || sessionSignal.aborted || !inBand) return
      if (connection.signalingState !== undefined && connection.signalingState !== 'stable') return
      await step(connection.setLocalDescription(offer))
      local = validatePeerDescription(connection.localDescription, 'offer')
    } catch (error) {
      // Roll back a half-applied local offer so channels 0/1 remain unaffected. A stalled
      // negotiation is rolled back by the watchdog, which also reports it.
      if (isStall(error)) return
      if (!closed && connection.signalingState === 'have-local-offer') {
        try { await connection.setLocalDescription({ type: 'rollback' }) } catch { /* Best-effort rollback. */ }
      }
      reportError(error)
      return
    } finally {
      makingOffer = false
    }
    if (local !== undefined && inBand && !closed && !sessionSignal.aborted) {
      // Sending runs beside the queue: the answer to this offer arrives as an incoming signal.
      const link = inBand
      void step(Promise.resolve().then(() => link.send({ kind: 'description', description: local }))).catch(error => { if (!isStall(error)) reportError(error) })
    }
  }

  const enqueueOffer = (iceRestart = false): Promise<void> => {
    negotiateTail = negotiateTail.then(() => runOffer(iceRestart)).catch(reportError)
    return negotiateTail
  }

  const flushPendingCandidates = async (): Promise<void> => {
    if (typeof connection.addIceCandidate !== 'function' || !pendingCandidates.length) return
    const batch = pendingCandidates.splice(0)
    for (const candidate of batch) {
      if (closed || sessionSignal.aborted) return
      try { await connection.addIceCandidate(candidate) }
      catch (error) { if (!ignoreOffer) reportError(error) }
    }
  }

  const handleIncomingSignal = async (raw: RtcSignalMessage): Promise<void> => {
    if (!inBand || closed || sessionSignal.aborted) return
    const message = validateRtcSignalMessage(raw)
    if (message.kind === 'candidate') {
      if (typeof connection.addIceCandidate !== 'function') return
      if (connection.signalingState === 'closed') return
      try {
        await connection.addIceCandidate(message.candidate)
      } catch (error) {
        if (!ignoreOffer) {
          // Buffer if remote description isn't installed yet; otherwise report cleanly.
          if (pendingCandidates.length < 64) pendingCandidates.push(message.candidate)
          else reportError(error)
        }
      }
      return
    }
    const { description } = message
    const readyForOffer = !makingOffer && (connection.signalingState === undefined || connection.signalingState === 'stable' || isSettingRemoteAnswerPending)
    const offerCollision = description.type === 'offer' && !readyForOffer
    ignoreOffer = !inBand.polite && offerCollision
    if (ignoreOffer) return

    isSettingRemoteAnswerPending = description.type === 'answer'
    try {
      if (offerCollision && inBand.polite && connection.signalingState === 'have-local-offer') {
        try { await connection.setLocalDescription({ type: 'rollback' }) } catch { /* Implicit rollback if supported. */ }
      }
      await step(connection.setRemoteDescription(description))
      await flushPendingCandidates()
      if (description.type === 'offer') {
        const answer = await step(connection.createAnswer())
        await step(connection.setLocalDescription(answer))
        const local = validatePeerDescription(connection.localDescription, 'answer')
        const link = inBand
        await step(Promise.resolve().then(() => link.send({ kind: 'description', description: local })))
      }
    } catch (error) {
      if (!isStall(error)) reportError(error)
    } finally {
      isSettingRemoteAnswerPending = false
    }
  }

  const onProgress: EventListener = guarded(() => { progress() }, reportError)
  const progressEvents = ['signalingstatechange', 'icegatheringstatechange', 'connectionstatechange'] as const

  const onNegotiationNeeded: EventListener = guarded(() => {
    if (!inBand || closed || sessionSignal.aborted) return
    void enqueueOffer(false)
  }, reportError)

  const onIceCandidate: EventListener = guarded((event: Event) => {
    if (!inBand || closed || sessionSignal.aborted) return
    progress()
    const raw = (event as { candidate?: unknown }).candidate
    let candidate: PeerIceCandidate | null
    try { candidate = serializeIceCandidate(raw) } catch { return }
    const link = inBand
    // A send may throw synchronously (a full or closed link): turn it into a rejection.
    void Promise.resolve().then(() => link.send({ kind: 'candidate', candidate })).catch(reportError)
  }, reportError)

  const onIceConnectionStateChange: EventListener = guarded(() => {
    if (!inBand || closed || sessionSignal.aborted) return
    progress()
    const state = connection.iceConnectionState
    if (state === 'connected' || state === 'completed') {
      if (restartTimer !== undefined) { clearTimeout(restartTimer); restartTimer = undefined }
      return
    }
    if (state === 'disconnected' && restartTimer === undefined) {
      restartTimer = setTimeout(() => {
        restartTimer = undefined
        if (!inBand || closed || sessionSignal.aborted || connection.iceConnectionState !== 'disconnected') return
        if (Date.now() - lastRestartAt < ICE_RESTART_DEBOUNCE_MS) return
        lastRestartAt = Date.now()
        try { connection.restartIce?.() } catch { /* Fall back to explicit offer flag. */ }
        void enqueueOffer(true)
      }, ICE_RESTART_DEBOUNCE_MS)
      if (typeof restartTimer === 'object' && 'unref' in restartTimer) (restartTimer as { unref(): void }).unref()
    }
  }, reportError)

  const onDataChannel: EventListener = guarded((event: Event) => {
    const channel = (event as unknown as { channel?: RtcDataChannel }).channel
    if (!channel) return
    if (!inBand) {
      options.onUnexpectedPreAuthChannel(channel)
      return
    }
    if (closed || !channel.label.startsWith(APP_STREAM_PREFIX) || activeStreams.size >= MAX_APP_STREAMS) {
      try { channel.close() } catch { /* Reject unauthorized/over-limit DCEP channel without killing sync. */ }
      return
    }
    const stripped = channel.label.slice(APP_STREAM_PREFIX.length)
    try { validStreamLabel(stripped) } catch {
      try { channel.close() } catch { /* Ignore invalid label. */ }
      return
    }
    const stream = wrapDataStream(channel, stripped, sessionSignal, () => { activeStreams.delete(stream) })
    activeStreams.add(stream)
    for (const listener of streamListeners) {
      try { listener(stream) } catch { /* Listener failure stays isolated. */ }
    }
  }, reportError)

  const onTrack: EventListener = guarded((event: Event) => {
    if (closed || sessionSignal.aborted) return
    const raw = event as unknown as { track?: unknown; streams?: readonly unknown[]; transceiver?: unknown }
    if (!raw.track) return
    const trackEvent: PeerTrackEvent = Object.freeze({
      track: raw.track,
      streams: Object.freeze(Array.isArray(raw.streams) ? [...(raw.streams as readonly unknown[])] : []),
      ...(raw.transceiver !== undefined ? { transceiver: raw.transceiver } : {}),
    })
    activeTracks.set(raw.track, trackEvent)
    const maybeTrack = raw.track as { addEventListener?: (t: string, fn: () => void, o?: { once?: boolean }) => void }
    maybeTrack.addEventListener?.('ended', () => { activeTracks.delete(raw.track) }, { once: true })
    if (!inBand) return // Hold track notifications until ML-DSA-65 peer auth completes.
    for (const listener of trackListeners) {
      try { listener(trackEvent) } catch { /* Listener failure stays isolated. */ }
    }
  }, reportError)

  connection.addEventListener('datachannel', onDataChannel)
  connection.addEventListener('track', onTrack)
  connection.addEventListener('negotiationneeded', onNegotiationNeeded)
  connection.addEventListener('icecandidate', onIceCandidate)
  connection.addEventListener('iceconnectionstatechange', onIceConnectionStateChange)
  for (const type of progressEvents) connection.addEventListener(type, onProgress)

  const close = (): void => {
    if (closed) return
    closed = true
    inBand = null
    if (restartTimer !== undefined) { clearTimeout(restartTimer); restartTimer = undefined }
    connection.removeEventListener('datachannel', onDataChannel)
    connection.removeEventListener('track', onTrack)
    connection.removeEventListener('negotiationneeded', onNegotiationNeeded)
    connection.removeEventListener('icecandidate', onIceCandidate)
    connection.removeEventListener('iceconnectionstatechange', onIceConnectionStateChange)
    for (const type of progressEvents) connection.removeEventListener(type, onProgress)
    disarmStall()
    stallWaiters.clear()
    failureListeners.clear()
    for (const stream of [...activeStreams]) stream.close()
    activeStreams.clear()
    activeTracks.clear()
    streamListeners.clear()
    trackListeners.clear()
    pendingCandidates = []
  }

  sessionSignal.addEventListener('abort', close, { once: true })

  const media: PeerMediaController = {
    get available() { return !closed && !sessionSignal.aborted && supportsMedia },
    get unavailableReason() {
      if (closed || sessionSignal.aborted) return 'closed'
      return supportsMedia ? undefined : 'unsupported'
    },
    addTrack(track, ...streams) {
      if (!this.available || !inBand) throw new Error('WEBRTC_MEDIA_UNAVAILABLE')
      return connection.addTrack!(track, ...streams)
    },
    removeTrack(sender) {
      if (!this.available || !inBand) throw new Error('WEBRTC_MEDIA_UNAVAILABLE')
      connection.removeTrack!(sender)
    },
    addTransceiver(kindOrTrack, init) {
      if (!this.available || !inBand) throw new Error('WEBRTC_MEDIA_UNAVAILABLE')
      return connection.addTransceiver!(kindOrTrack, init)
    },
    getTransceivers() {
      return connection.getTransceivers?.() ?? []
    },
    onTrack(listener) {
      trackListeners.add(listener)
      if (inBand) {
        for (const existing of activeTracks.values()) {
          try { listener(existing) } catch { /* Isolate observer errors. */ }
        }
      }
      return () => { trackListeners.delete(listener) }
    },
    async restartIce() {
      if (closed || sessionSignal.aborted || !inBand) throw new Error('WEBRTC_MEDIA_UNAVAILABLE')
      lastRestartAt = Date.now()
      try { connection.restartIce?.() } catch { /* Fall back to explicit offer flag. */ }
      await enqueueOffer(true)
    },
    onNegotiationFailed(listener) {
      failureListeners.add(listener)
      return () => { failureListeners.delete(listener) }
    },
  }

  const streams: PeerStreamsController = {
    get available() { return !closed && !sessionSignal.aborted },
    get unavailableReason() { return closed || sessionSignal.aborted ? 'closed' : undefined },
    open(label: string, streamOptions: PeerDataStreamOptions = {}): PeerDataStream {
      if (closed || sessionSignal.aborted || !inBand) throw new Error('WEBRTC_STREAMS_UNAVAILABLE')
      if (activeStreams.size >= MAX_APP_STREAMS) throw new Error('WEBRTC_STREAM_LIMIT')
      const clean = validStreamLabel(label)
      const ordered = streamOptions.ordered ?? true
      const channel = connection.createDataChannel(`${APP_STREAM_PREFIX}${clean}`, {
        ordered,
        negotiated: false,
        protocol: 'chronolog.app.v1',
        ...(streamOptions.maxRetransmits !== undefined ? { maxRetransmits: streamOptions.maxRetransmits } : {}),
        ...(streamOptions.maxPacketLifeTime !== undefined ? { maxPacketLifeTime: streamOptions.maxPacketLifeTime } : {}),
      })
      const stream = wrapDataStream(channel, clean, sessionSignal, () => { activeStreams.delete(stream) })
      activeStreams.add(stream)
      return stream
    },
    onStream(listener) {
      streamListeners.add(listener)
      return () => { streamListeners.delete(listener) }
    },
  }

  return {
    media,
    streams,
    attachInBandSignaling(binding: InBandSignalingOptions): InBandSignalingHandle {
      if (closed || sessionSignal.aborted) throw new Error('WEBRTC_CONNECTION_CLOSED')
      if (inBand !== null) throw new Error('WEBRTC_INBAND_ALREADY_ATTACHED')
      inBand = binding
      // Flush any tracks that arrived right before auth finalized.
      for (const existing of activeTracks.values()) {
        for (const listener of trackListeners) {
          try { listener(existing) } catch { /* Isolate observer errors. */ }
        }
      }
      return {
        receive(message: RtcSignalMessage): Promise<void> {
          progress()
          negotiateTail = negotiateTail.then(() => handleIncomingSignal(message)).catch(reportError)
          return negotiateTail
        },
        close() {
          if (inBand === binding) inBand = null
        },
      }
    },
    close,
  }
}
