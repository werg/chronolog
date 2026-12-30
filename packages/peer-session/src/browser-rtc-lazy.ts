import type { RtcPeerConnection } from '@chronolog/transport-webrtc'
import type { ApplicationWorkerEndpoint, PagePeerHandle, WorkerWebRtcServer } from './worker-transport.js'

export type { ApplicationWorkerEndpoint, PagePeerHandle, WorkerWebRtcServer }

const RTC_PROTOCOL_PREFIX = 'chronolog/peer-session/rtc-endpoint'

/**
 * Lazy page-side WebRTC server shell (`browser.ts`): keeps `worker-transport.ts`, `log-link.ts`,
 * `@noble/ciphers` and `@chronolog/transport-webrtc` out of page boot until the Worker actually
 * sends its first RTC endpoint message, then loads `./rtc-connections.js` and replays any queued
 * messages in order.
 */
export function serveWorkerWebRtcConnections(endpoint: ApplicationWorkerEndpoint, options: {
  readonly createPeerConnection?: (configuration: RTCConfiguration) => RtcPeerConnection
  readonly signal?: AbortSignal
} = {}): WorkerWebRtcServer {
  type Listener = (event: { readonly type: 'connected' | 'disconnected'; readonly peer: PagePeerHandle }) => void
  const listeners = new Set<Listener>()
  const queued: MessageEvent[] = []
  let inner: WorkerWebRtcServer | undefined
  let loading: Promise<void> | undefined
  let closed = false

  const load = (): void => {
    if (loading !== undefined || closed) return
    loading = import('./rtc-connections.js').then(({ serveWorkerWebRtcConnections: start }) => {
      if (closed) return
      const pending = queued.splice(0)
      const bridge: ApplicationWorkerEndpoint = {
        postMessage: (msg, transfer) => endpoint.postMessage(msg, transfer),
        addEventListener: (type, fn) => {
          endpoint.addEventListener(type, fn)
          for (const ev of pending) fn(ev)
        },
        removeEventListener: (type, fn) => endpoint.removeEventListener(type, fn),
        ...(endpoint.close === undefined ? {} : { close: () => endpoint.close!() }),
      }
      endpoint.removeEventListener('message', onMessage)
      const server = start(bridge, options)
      inner = server
      for (const listener of listeners) server.onPeer(listener)
      listeners.clear()
    }).catch(() => {
      loading = undefined
      queued.length = 0
    })
  }

  const onMessage = (event: MessageEvent): void => {
    if (closed || inner !== undefined) return
    const data = event.data as { readonly type?: unknown; readonly from?: unknown } | null
    if (data === null || typeof data !== 'object' || data.from !== 'worker') return
    if (typeof data.type !== 'string' || !data.type.startsWith(RTC_PROTOCOL_PREFIX)) return
    queued.push(event)
    load()
  }

  endpoint.addEventListener('message', onMessage)
  const onAbort = (): void => { void close() }
  options.signal?.addEventListener('abort', onAbort, { once: true })

  const close = async (): Promise<void> => {
    if (closed) return
    closed = true
    endpoint.removeEventListener('message', onMessage)
    options.signal?.removeEventListener('abort', onAbort)
    queued.length = 0
    listeners.clear()
    if (loading !== undefined) await loading
    if (inner !== undefined) await inner.close()
  }

  return {
    getPeer: (peerId, peerSession) => inner?.getPeer(peerId, peerSession),
    peers: () => inner?.peers() ?? [],
    onPeer: listener => {
      if (inner !== undefined) return inner.onPeer(listener)
      listeners.add(listener)
      return () => { listeners.delete(listener) }
    },
    close,
  }
}
