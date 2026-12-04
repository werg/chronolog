import {
  framePeerMessageChannels, type PeerMessageChannel, type PeerMessageConnection,
} from '@chronolog/records'

/** The standard browser/Worker/native WebSocket surface, including relay socket ports. */
export interface PeerWebSocket {
  readonly readyState: number
  readonly bufferedAmount: number
  binaryType: string
  send(data: ArrayBuffer): void
  close(): void
  addEventListener(type: string, listener: EventListener): void
  removeEventListener(type: string, listener: EventListener): void
}

export interface WebSocketPeerChannels {
  readonly reliable: PeerWebSocket
  readonly live: PeerWebSocket
}

export interface WebSocketPeerOptions {
  /** Transport admission may finish after listeners have been installed. */
  readonly ready?: Promise<unknown>
  readonly signal?: AbortSignal
  readonly openTimeoutMs?: number
}

/** Acquire both lanes synchronously, then return only after bounded admission and framing. */
export async function openWebSocketConnection(sockets: WebSocketPeerChannels,
  options: WebSocketPeerOptions = {}): Promise<PeerMessageConnection> {
  const connection = frameWebSocketPeerConnection(sockets, options)
  try { await connection.ready; return connection }
  catch (error) { await connection.close(); throw error }
}

/**
 * Two independent WebSockets use the same bounded framing owner as WebRTC.
 * This is the only WebSocket framing: each lane owns its socket and its
 * `bufferedAmount`, so a congested reliable lane never delays live frames
 * (no head-of-line blocking between lanes).
 * Install this synchronously when acquiring the sockets: no frame may arrive
 * before its reader is attached. Peer authentication/encryption belongs to the
 * application session above this byte transport.
 */
export function frameWebSocketPeerConnection(sockets: WebSocketPeerChannels,
  options: WebSocketPeerOptions = {}): PeerMessageConnection {
  const timeoutMs = options.openTimeoutMs ?? 30_000
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 120_000 || sockets.reliable === sockets.live)
    throw new Error('PEER_WEBSOCKET_OPTIONS_INVALID')
  const lifetime = new AbortController()
  const fail = (reason: unknown): void => { lifetime.abort(reason) }
  const ready = options.ready ?? Promise.resolve()
  const channels = { reliable: messageChannel(sockets.reliable, ready, fail), live: messageChannel(sockets.live, ready, fail) }
  let framed: PeerMessageConnection
  try { framed = framePeerMessageChannels(channels) }
  catch (error) { channels.reliable.close(); channels.live.close(); throw error }
  const signal = AbortSignal.any([lifetime.signal, framed.signal])
  const abort = (): void => { fail(options.signal?.reason ?? new Error('PEER_WEBSOCKET_CLOSED')) }
  const timer = setTimeout(() => fail(new Error('PEER_WEBSOCKET_OPEN_TIMEOUT')), timeoutMs)
  const stop = (): void => {
    clearTimeout(timer)
    options.signal?.removeEventListener('abort', abort)
    void framed.close()
  }
  signal.addEventListener('abort', stop, { once: true })
  options.signal?.addEventListener('abort', abort, { once: true })
  if (options.signal?.aborted === true) abort()
  if (signal.aborted) stop()
  void framed.ready.then(() => clearTimeout(timer), fail)
  return {
    signal, ready: framed.ready, live: framed.live,
    get stats() { return framed.stats },
    send: (frame, input) => framed.send(frame, input),
    frames: input => framed.frames(input),
    close: () => framed.close(),
  }
}

/** WebSocket has no drain event; only this physical adapter polls its writable buffer. */
function messageChannel(socket: PeerWebSocket, admitted: Promise<unknown>, fail: (reason: unknown) => void): PeerMessageChannel {
  const events = new EventTarget(), listeners: Array<readonly [string, EventListener]> = []
  let closed = false, allowed = false, threshold = 0, timer: ReturnType<typeof setTimeout> | undefined
  socket.binaryType = 'arraybuffer'
  // Socket events and our own listeners run outside any caller: a throw would be an uncaught
  // exception (process exit in Node). Every error goes to the channel's failure path instead.
  const guard = (listener: EventListener): EventListener => event => {
    try { listener(event) } catch (error) { try { failed(error) } catch { /* already closing */ } }
  }
  const wrapped = new WeakMap<EventListener, Map<string, EventListener>>()
  const on = (type: string, listener: EventListener): void => {
    const safe = guard(listener)
    listeners.push([type, safe]); socket.addEventListener(type, safe)
  }
  const close = (): void => {
    if (closed) return
    closed = true; clearTimeout(timer)
    for (const [type, listener] of listeners) socket.removeEventListener(type, listener)
    try { socket.close() } catch { /* The framing owner is already closed. */ }
  }
  const failed = (error: unknown): void => { if (!closed) { fail(error); close() } }
  const opened = (): void => { if (!closed && allowed && socket.readyState === 1) events.dispatchEvent(new Event('open')) }
  const buffered = (): number => {
    const value = socket.bufferedAmount
    if (!Number.isFinite(value) || value < 0) { failed(new Error('PEER_WEBSOCKET_BUFFER_INVALID')); return Infinity }
    return value
  }
  const poll = (): void => {
    timer = undefined
    try { pollNow() } catch (error) { failed(error) }
  }
  const pollNow = (): void => {
    if (closed) return
    if (buffered() <= threshold) events.dispatchEvent(new Event('bufferedamountlow'))
    else if (!closed) timer = setTimeout(poll, 10)
  }
  const watch = (): void => { if (timer === undefined && !closed && buffered() > threshold) timer = setTimeout(poll, 10) }
  on('open', opened)
  on('close', () => failed(new Error('PEER_WEBSOCKET_ENDED')))
  on('error', () => failed(new Error('PEER_WEBSOCKET_ERROR')))
  on('message', event => {
    if (closed) return
    const data = (event as MessageEvent<unknown>).data
    if (!(data instanceof ArrayBuffer)) { failed(new Error('PEER_WEBSOCKET_BINARY_REQUIRED')); return }
    events.dispatchEvent(new MessageEvent('message', { data }))
  })
  void admitted.then(() => {
    if (closed) return
    allowed = true
    if (socket.readyState >= 2) failed(new Error('PEER_WEBSOCKET_CLOSED'))
    else opened()
  }, failed)
  return {
    get readyState() { return closed || socket.readyState >= 2 ? 'closed' : allowed && socket.readyState === 1 ? 'open' : 'connecting' },
    get bufferedAmount() { const value = buffered(); watch(); return value },
    get bufferedAmountLowThreshold() { return threshold },
    set bufferedAmountLowThreshold(value) { threshold = value; watch() },
    get binaryType() { return socket.binaryType },
    set binaryType(value) { socket.binaryType = value },
    send(data) {
      if (closed || !allowed || socket.readyState !== 1) throw new Error('PEER_WEBSOCKET_NOT_OPEN')
      socket.send(data); watch()
    },
    close,
    addEventListener: (type, listener) => {
      let byType = wrapped.get(listener)
      if (byType === undefined) { byType = new Map(); wrapped.set(listener, byType) }
      let safe = byType.get(type)
      if (safe === undefined) { safe = guard(listener); byType.set(type, safe) }
      events.addEventListener(type, safe)
    },
    removeEventListener: (type, listener) => {
      const safe = wrapped.get(listener)?.get(type)
      if (safe !== undefined) events.removeEventListener(type, safe)
    },
  }
}
