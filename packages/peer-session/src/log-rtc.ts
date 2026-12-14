/**
 * Direct WebRTC between two members of a page log, signalled through the log's own live signals.
 *
 * The log service relays signals and never stores them (on a private log it relays ciphertext), so
 * it is the rendezvous; it is not trusted with the connection. Every signalling message is a signal
 * frame signed by the sending device's ML-DSA-65 key and bound to the log and the recipient
 * (`log-signal-frame.ts`); inside it, each message names both devices and both sides' fresh nonces
 * and a sequence, so the SDP (and with it the DTLS fingerprints the connection authenticates
 * against) comes from the named member and from this attempt only: a service that drops, replays
 * or rewrites signals can stop a connection, never splice itself into one. Each side takes a peer
 * only while the log lets it read.
 *
 * With the `peers` option the session's mesh (`app.peers`) dials links itself; use
 * `app.peers.connect(peer)` there rather than a second `connectLogPeer` to the same peer.
 */
import { assertKnownOptions, bytesToHex, optionKeys, utf8 } from '@chronolog/canonical'
import { openWebRtcConnection, validateRtcSignalMessage, type InBandSignalingHandle, type PeerSignaling, type PeerSignalingMessage, type WebRtcOptions, type WebRtcRoute, type WebRtcSession } from '@chronolog/transport-webrtc'
import type { LiveMessageConnection, PeerFrameLane, PeerLiveLane } from '@chronolog/records'
import type { LogApplicationSession } from './log-application.js'
import { openWorkerWebRtcConnection, type ApplicationWorkerEndpoint, type WorkerWebRtcConnection } from './worker-transport.js'

import { LOG_RTC_SIGNAL_TOPIC } from './log-signals.js'

export { LOG_RTC_SIGNAL_TOPIC }
const HELLO_INTERVAL_MS = 1_000
/** Unanswered hellos back off to this interval: every attempt of every device sends them, signed. */
const HELLO_MAX_INTERVAL_MS = 4_000
/** Least time between two hellos sent in answer to the peer's. */
const HELLO_REPLY_GAP_MS = 250
const NONCE = /^[0-9a-f]{32}$/u
const SESSION = /^[0-9a-f]{32}$/u

type RtcBody = { readonly kind: 'hello' } | { readonly kind: 'rtc'; readonly message: PeerSignalingMessage }
/**
 * A rendezvous message, carried in a signal frame its sender signed and addressed to its recipient:
 * the frame names both (its author, and the recipient's key digest), so the message repeats neither
 * (two ML-DSA keys in hex were most of a rendezvous frame's bytes).
 */
interface RtcWire {
  readonly v: 3
  readonly nonce: string
  /** The nonce of the receiver's attempt this message answers; null in a first hello. */
  readonly peerNonce: string | null
  /**
   * The receiver's signal session, when the sender dials one: the frame is addressed to a device
   * key, and the relay hands it to every session (tab, process) of that device, which each run
   * their own links. Absent from an earlier release's messages (any session may take them).
   */
  readonly peerSession?: string
  readonly seq: number
  readonly body: RtcBody
}

function randomNonce(): string {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(16)))
}

/**
 * A direct connection to another member. `session.streams` opens `app:*` data channels and
 * `session.media` adds tracks (renegotiated in-band over the connection's reliable lane, which
 * carries nothing else); `live` sends disposable frames.
 */
export interface LogPeerConnection {
  readonly peer: string
  /** The session of `peer` linked (`ConnectLogPeerOptions.peerSession`), or null when none was named. */
  readonly peerSession: string | null
  readonly session: WebRtcSession
  /** The reliable ordered lane the peer fabric's fact protocol runs on (`chronolog.data`). */
  readonly facts: PeerFrameLane
  readonly live: LiveMessageConnection
  readonly signal: AbortSignal
  close(): Promise<void>
}

export interface ConnectLogPeerOptions extends Pick<WebRtcOptions, 'configuration' | 'createPeerConnection' | 'gatheringTimeoutMs' | 'trickle'> {
  /** The other device's public key: it calls `connectLogPeer` with this device's. */
  readonly peer: string
  /**
   * The session of `peer` to link (`app.signals.session` there, as presence lists it): a device's
   * tabs and processes share its key. Without it, whichever session answers first.
   */
  readonly peerSession?: string
  readonly signal?: AbortSignal
  /** Rendezvous and negotiation, together (default 30 s). */
  readonly timeoutMs?: number
}

/**
 * Signalling between this session and `peer` (its session `peerSession`, or any when null) over the
 * log's signals: a hello exchange fixes both sides' nonces, then WebRTC messages flow, each signed
 * and in order. Exported for tests.
 */
export function logPeerSignaling(app: LogApplicationSession, peer: string, signal: AbortSignal, peerSession: string | null = null): PeerSignaling {
  if (peer === app.publicKeyHex) throw new Error('LOG_RTC_SELF')
  if (!app.isReader(peer)) throw Object.assign(new Error('LOG_RTC_NOT_A_MEMBER'), { code: 'LOG_RTC_NOT_A_MEMBER' })
  const nonce = randomNonce()
  const stop = new AbortController()
  const done = AbortSignal.any([signal, stop.signal, app.signal])
  let peerNonce: string | null = null
  /** The peer named this attempt's nonce: its nonce is fixed. */
  let fixed = false
  /** The peer is fixed on this attempt too (it sent a WebRTC message naming it). */
  let heardBack = false
  let sent = 0
  let received = -1
  const inbox: PeerSignalingMessage[] = []
  let wake: (() => void) | null = null
  const notify = (): void => { const w = wake; wake = null; w?.() }
  const send = async (body: RtcBody): Promise<void> => {
    const wire: RtcWire = { v: 3, nonce, peerNonce, ...(peerSession !== null ? { peerSession } : {}), seq: sent++, body }
    await app.signals.send(LOG_RTC_SIGNAL_TOPIC, wire, { to: peer, signal: done })
  }
  /** When the peer signed the latest message this attempt took from it. */
  let lastHeardAt = -Infinity
  // `authorId` and `session` are the verified signer of the frame that carried the message and its
  // session, `sentAtMs` its signed time
  const accept = (authorId: string, session: string, payload: unknown, sentAtMs: number): void => {
    const w = payload as Partial<RtcWire> | null
    if (authorId !== peer || (peerSession !== null && session !== peerSession) || w === null || typeof w !== 'object' || w.v !== 3 ||
      // Another session of this device is dialed
      (w.peerSession !== undefined && (typeof w.peerSession !== 'string' || !SESSION.test(w.peerSession) || w.peerSession !== app.signals.session)) ||
      typeof w.nonce !== 'string' || !NONCE.test(w.nonce) || !(w.peerNonce === null || (typeof w.peerNonce === 'string' && NONCE.test(w.peerNonce))) ||
      typeof w.seq !== 'number' || !Number.isSafeInteger(w.seq) || w.body === null || typeof w.body !== 'object') return
    if (fixed && w.nonce !== peerNonce) {
      // The peer gave up the attempt this one is fixed on and started afresh (a first hello, signed
      // after everything this attempt took from it): end this one, so both meet in the next
      if (w.peerNonce === null && w.body.kind === 'hello' && sentAtMs > lastHeardAt && app.isReader(peer)) {
        stop.abort(Object.assign(new Error('LOG_RTC_PEER_RESTARTED'), { code: 'LOG_RTC_PEER_RESTARTED' }))
        notify()
      }
      // Otherwise another attempt of the peer's (one it abandoned, or one this attempt never named)
      return
    }
    if (w.peerNonce !== null && w.peerNonce !== nonce) return
    if (w.seq <= received && w.nonce === peerNonce) return
    if (!app.isReader(peer)) return
    if (w.nonce !== peerNonce) received = -1
    received = w.seq
    lastHeardAt = Math.max(lastHeardAt, sentAtMs)
    peerNonce = w.nonce
    if (w.peerNonce === nonce) fixed = true
    // The peer still says hello, so it has not heard this attempt name its nonce: say it once more
    // (an attempt fixed on the peer sends no hellos of its own; see below)
    if (w.body.kind === 'hello' && fixed && !heardBack) replyHello()
    if (w.body.kind === 'rtc' && fixed) {
      heardBack = true
      inbox.push(w.body.message)
      notify()
    }
  }
  let lastReplyAt = -Infinity
  const replyHello = (): void => {
    const now = Date.now()
    if (now - lastReplyAt < HELLO_REPLY_GAP_MS || done.aborted) return
    lastReplyAt = now
    void send({ kind: 'hello' }).catch(() => undefined)
  }
  // Listen first, then say hello until the peer names this attempt's nonce, more slowly while it
  // stays silent. After that this side only answers the peer's hellos: signed hellos from every
  // attempt of every member otherwise swamp the relay and the members once a mesh has a few peers
  void (async () => {
    try {
      for await (const s of app.signals.subscribe({ topics: [LOG_RTC_SIGNAL_TOPIC], signal: done })) {
        accept(s.authorId, s.session, s.payload, s.sentAtMs)
        if (done.aborted) break
      }
    } catch { /* the session closed */ }
    notify()
  })()
  void (async () => {
    let interval = HELLO_INTERVAL_MS
    while (!done.aborted && !heardBack && !fixed) {
      await send({ kind: 'hello' }).catch(() => undefined)
      await new Promise<void>(resolve => {
        const t = setTimeout(resolve, interval)
        done.addEventListener('abort', () => { clearTimeout(t); resolve() }, { once: true })
      })
      interval = Math.min(interval * 2, HELLO_MAX_INTERVAL_MS)
    }
  })()
  let ready: Promise<void> | null = null
  const whenFixed = (): Promise<void> => ready ??= new Promise<void>((resolve, reject) => {
    const check = setInterval(() => {
      if (fixed) { clearInterval(check); resolve() } else if (done.aborted) { clearInterval(check); reject(done.reason ?? new Error('LOG_RTC_CLOSED')) }
    }, 25)
  })
  return {
    messages: (async function* () {
      for (;;) {
        while (inbox.length > 0) yield inbox.shift()!
        if (done.aborted) return
        await new Promise<void>(resolve => { wake = resolve; if (done.aborted || inbox.length > 0) resolve() })
        wake = null
      }
    })(),
    async send(message: PeerSignalingMessage) {
      await whenFixed()
      await send({ kind: 'rtc', message: JSON.parse(JSON.stringify(message)) as PeerSignalingMessage })
    },
    close() {
      stop.abort(new Error('LOG_RTC_SIGNALING_CLOSED'))
      notify()
    },
  }
}

/** The lower key offers; the answerer is the polite side of later in-band negotiations. */
function offers(app: LogApplicationSession, peer: string): boolean {
  return app.publicKeyHex < peer
}

/**
 * Later negotiations (tracks, ICE restarts) go over the connection itself, authenticated by DTLS:
 * its reliable lane carries nothing else.
 */
function serveInBand(connection: { frames(): AsyncIterable<Uint8Array> }, inBand: InBandSignalingHandle): void {
  void (async () => {
    const decoder = new TextDecoder()
    try {
      for await (const frame of connection.frames()) {
        try { await inBand.receive(validateRtcSignalMessage(JSON.parse(decoder.decode(frame)))) } catch { /* a malformed renegotiation is dropped */ }
      }
    } catch { /* the connection closed */ } finally { inBand.close() }
  })()
}

/**
 * Each rendezvous message is a signed frame through the relay (about 5 KB of key and signature
 * before its body): an offer and an answer carry their candidates, gathered for up to
 * `LOG_RTC_GATHERING_MS`, rather than one frame per trickled candidate.
 */
export const LOG_RTC_GATHERING_MS = 2_000

function negotiation(options: ConnectLogPeerOptions | ConnectWorkerLogPeerOptions) {
  const timeoutMs = options.timeoutMs ?? 30_000
  return {
    timeoutMs,
    ...(options.configuration !== undefined ? { configuration: options.configuration } : {}),
    gatheringTimeoutMs: options.gatheringTimeoutMs ?? Math.min(LOG_RTC_GATHERING_MS, timeoutMs),
    trickle: options.trickle ?? false,
  }
}

/**
 * Open a direct WebRTC connection to another member of the log: both devices call it with each
 * other's key; the lower key offers. Resolves with the connection (its `session` carries
 * `streams` for `app:*` data channels and `media` for tracks) once DTLS/SCTP is up.
 */
const CONNECT_LOG_PEER_OPTIONS = optionKeys<ConnectLogPeerOptions>()([
  'peer', 'peerSession', 'signal', 'timeoutMs', 'configuration', 'createPeerConnection', 'gatheringTimeoutMs', 'trickle',
])

export async function connectLogPeer(app: LogApplicationSession, options: ConnectLogPeerOptions): Promise<LogPeerConnection> {
  assertKnownOptions(options, CONNECT_LOG_PEER_OPTIONS, 'connectLogPeer')
  // The connection's lifetime (the rendezvous and negotiation are bounded by `timeoutMs` alone)
  const signal = options.signal === undefined ? app.signal : AbortSignal.any([app.signal, options.signal])
  const signaling = logPeerSignaling(app, options.peer, signal, options.peerSession ?? null)
  const offerer = offers(app, options.peer)
  let connection: Awaited<ReturnType<typeof openWebRtcConnection>>
  try {
    connection = await openWebRtcConnection({
      role: offerer ? 'offerer' : 'answerer',
      signaling,
      signal,
      ...negotiation(options),
      ...(options.createPeerConnection !== undefined ? { createPeerConnection: options.createPeerConnection } : {}),
    })
  } finally {
    void signaling.close()
  }
  serveInBand(connection, connection.session.attachInBandSignaling({
    polite: !offerer,
    send: async message => { await connection.send(utf8(JSON.stringify(message))) },
  }))
  return {
    peer: options.peer,
    peerSession: options.peerSession ?? null,
    session: connection.session,
    facts: connection.data,
    live: connection.live,
    signal: connection.signal,
    close: () => connection.close(),
  }
}

/**
 * A direct connection opened from a Worker: the Worker holds the signing key, the signalling and
 * the connection's lanes; the RTCPeerConnection, its media tracks and its `app:*` data channels
 * live in the page that serves `serveWorkerWebRtcConnections` on the endpoint, where the
 * connection is listed (`peers()`, `onPeer`) once it is up.
 */
export interface WorkerLogPeerConnection {
  readonly peer: string
  /** The session of `peer` linked (`peerSession`), or null when none was named. */
  readonly peerSession: string | null
  /** The reliable fact lane, relayed through the page. */
  readonly facts: PeerFrameLane
  /** Disposable frames over the connection, relayed through the page. */
  readonly live: PeerLiveLane
  readonly signal: AbortSignal
  /** The ICE route the page's RTCPeerConnection selected. */
  getRoute(): Promise<WebRtcRoute>
  close(): Promise<void>
}

export type ConnectWorkerLogPeerOptions = Omit<ConnectLogPeerOptions, 'createPeerConnection'>

/**
 * `connectLogPeer` for a session that runs in a Worker, where browsers have no RTCPeerConnection:
 * the rendezvous and every signature stay in the Worker (the signing key never crosses the
 * endpoint) and the page connects. `endpoint` is the Worker's end of the channel the page serves
 * with `serveWorkerWebRtcConnections`. The other device calls `connectLogPeer` (or this) with this
 * device's key, as with `connectLogPeer`.
 */
export async function connectWorkerLogPeer(app: LogApplicationSession, endpoint: ApplicationWorkerEndpoint, options: ConnectWorkerLogPeerOptions): Promise<WorkerLogPeerConnection> {
  const signal = options.signal === undefined ? app.signal : AbortSignal.any([app.signal, options.signal])
  const signaling = logPeerSignaling(app, options.peer, signal, options.peerSession ?? null)
  const offerer = offers(app, options.peer)
  let connection: WorkerWebRtcConnection
  try {
    connection = await openWorkerWebRtcConnection(endpoint, { role: offerer ? 'offerer' : 'answerer', signaling, signal, ...negotiation(options) })
  } finally {
    void signaling.close()
  }
  // Names the peer (and its session) to the page, which lists the connection from here on
  serveInBand(connection, connection.attachInBandSignaling({
    peerId: options.peer,
    ...(options.peerSession !== undefined ? { peerSession: options.peerSession } : {}),
    polite: !offerer,
    send: async message => { await connection.send(utf8(JSON.stringify(message))) },
  }))
  return {
    peer: options.peer,
    peerSession: options.peerSession ?? null,
    facts: connection.data,
    live: connection.live,
    signal: connection.signal,
    getRoute: () => connection.getRoute(),
    close: () => connection.close(),
  }
}
