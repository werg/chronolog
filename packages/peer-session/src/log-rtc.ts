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
 * The signed offer carries a fresh ML-KEM-768 encapsulation key and the signed answer the
 * ciphertext to it: the link key (`log-link.ts`) that every data-channel frame of the connection is
 * sealed under, post-quantum and independent of DTLS. A peer whose offer or answer lacks its KEM
 * part is refused: there is no link without the key.
 *
 * With the `peers` option the session's mesh (`app.peers`) dials links itself; use
 * `app.peers.connect(peer)` there rather than a second `connectLogPeer` to the same peer.
 */
import { assertKnownOptions, base64ToBytes, bytesToBase64, bytesToHex, concatBytes, equalBytes, optionKeys, sha256Sync, utf8 } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import { openWebRtcConnection, validateRtcSignalMessage, type InBandSignalingHandle, type PeerSignaling, type PeerSignalingMessage, type WebRtcOptions, type WebRtcRoute, type WebRtcSession } from '@chronolog/transport-webrtc'
import type { LiveMessageConnection, PeerFrameLane, PeerLiveLane } from '@chronolog/records'
import type { LogApplicationSession } from './log-application.js'
import { openWorkerWebRtcConnection, type ApplicationWorkerEndpoint, type WorkerWebRtcConnection } from './worker-transport.js'

import { LOG_RTC_SIGNAL_TOPIC } from './log-signals.js'
import { LinkError, LinkKemOffer, answerLinkKem, sealFrameLane, sealLiveLane, sealStreams, type LinkKeys, type LinkLaneKeys } from './log-link.js'
import { MLKEM_ENCAPSULATED_KEY_BYTES, MLKEM_PUBLIC_KEY_BYTES, signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import { PEER_LIVE_MESSAGE_LIMITS } from '@chronolog/records'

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
  readonly v: 4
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
  /**
   * The link KEM (`log-link.ts`): in the offer, the offerer's ML-KEM-768 encapsulation key; in the
   * answer, the ciphertext to it. Required in both.
   */
  readonly kem?: Uint8Array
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
 * and in order; the offer and the answer carry the link KEM, and `linkKeys()` gives the link's keys
 * once both went by. Exported for tests (`kem: false` leaves the KEM out, as a downgrading peer would).
 */
export function logPeerSignaling(app: LogApplicationSession, peer: string, signal: AbortSignal, peerSession: string | null = null, testing: { readonly kem?: boolean } = {}): LogPeerSignaling {
  if (peer === app.publicKeyHex) throw new Error('LOG_RTC_SELF')
  if (!app.canPeerLink(peer)) throw Object.assign(new Error('LOG_RTC_NOT_A_MEMBER'), { code: 'LOG_RTC_NOT_A_MEMBER' })
  const nonce = randomNonce()
  const offerer = offers(app, peer)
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
  // The link KEM: the offerer's pending half, the answerer's view of the offer, and the result
  let kemOffer: LinkKemOffer | null = null
  let offered: { readonly sdp: string; readonly session: string; readonly encapsulationKey: Uint8Array } | null = null
  let offerSdp: string | null = null
  let keys: LinkKeys | null = null
  let linkSession: string | null = null
  const refuse = (code: string): void => {
    stop.abort(Object.assign(new LinkError(code), { code }))
    notify()
  }
  const party = (key: string, session: string, partyNonce: string) => ({ key, session, nonce: partyNonce })
  const send = async (body: RtcBody): Promise<void> => {
    let kem: Uint8Array | undefined
    if (body.kind === 'rtc' && 'type' in body.message && testing.kem !== false) {
      if (offerer && body.message.type === 'offer' && kemOffer === null) {
        kemOffer = new LinkKemOffer()
        offerSdp = body.message.sdp
        kem = kemOffer.encapsulationKey
      } else if (!offerer && body.message.type === 'answer' && keys === null) {
        if (offered === null || peerNonce === null) throw new LinkError('LINK_KEM_MISSING')
        const answer = answerLinkKem({
          logId: app.logId,
          offerer: party(peer, offered.session, peerNonce),
          answerer: party(app.publicKeyHex, app.signals.session, nonce),
          offerSdp: offered.sdp, answerSdp: body.message.sdp, encapsulationKey: offered.encapsulationKey,
        })
        keys = answer.keys
        linkSession = offered.session
        kem = answer.ciphertext
      }
    }
    const wire: RtcWire = { v: 4, nonce, peerNonce, ...(peerSession !== null ? { peerSession } : {}), seq: sent++, body, ...(kem !== undefined ? { kem } : {}) }
    await app.signals.send(LOG_RTC_SIGNAL_TOPIC, wire, { to: peer, signal: done })
  }
  /** The KEM part of a description the peer signed: the offer's key, or the answer's ciphertext. False refuses the attempt. */
  const takeKem = (w: Partial<RtcWire>, message: PeerSignalingMessage, session: string): boolean => {
    if (!('type' in message)) return true
    const kem = w.kem
    if (!offerer && message.type === 'offer') {
      if (offered !== null) return true
      if (!(kem instanceof Uint8Array) || kem.length !== MLKEM_PUBLIC_KEY_BYTES) { refuse('LINK_KEM_MISSING'); return false }
      offered = { sdp: message.sdp, session, encapsulationKey: kem.slice() }
      return true
    }
    if (offerer && message.type === 'answer') {
      if (keys !== null) return true
      if (kemOffer === null || offerSdp === null || peerNonce === null) { refuse('LINK_KEM_MISSING'); return false }
      if (!(kem instanceof Uint8Array) || kem.length !== MLKEM_ENCAPSULATED_KEY_BYTES) { kemOffer.erase(); refuse('LINK_KEM_MISSING'); return false }
      try {
        keys = kemOffer.finish({
          logId: app.logId,
          offerer: party(app.publicKeyHex, app.signals.session, nonce),
          answerer: party(peer, session, peerNonce),
          offerSdp, answerSdp: message.sdp, ciphertext: kem,
        })
        linkSession = session
      } catch { refuse('LINK_KEM_INVALID'); return false }
      return true
    }
    // A description of the wrong kind for this side's role
    return true
  }
  /** When the peer signed the latest message this attempt took from it. */
  let lastHeardAt = -Infinity
  // `authorId` and `session` are the verified signer of the frame that carried the message and its
  // session, `sentAtMs` its signed time
  const accept = (authorId: string, session: string, payload: unknown, sentAtMs: number): void => {
    const w = payload as Partial<RtcWire> | null
    if (authorId !== peer || (peerSession !== null && session !== peerSession) || w === null || typeof w !== 'object' || w.v !== 4 ||
      // Another session of this device is dialed
      (w.peerSession !== undefined && (typeof w.peerSession !== 'string' || !SESSION.test(w.peerSession) || w.peerSession !== app.signals.session)) ||
      typeof w.nonce !== 'string' || !NONCE.test(w.nonce) || !(w.peerNonce === null || (typeof w.peerNonce === 'string' && NONCE.test(w.peerNonce))) ||
      typeof w.seq !== 'number' || !Number.isSafeInteger(w.seq) || w.body === null || typeof w.body !== 'object') return
    if (fixed && w.nonce !== peerNonce) {
      // The peer gave up the attempt this one is fixed on and started afresh (a first hello, signed
      // after everything this attempt took from it): end this one, so both meet in the next
      if (w.peerNonce === null && w.body.kind === 'hello' && sentAtMs > lastHeardAt && app.canPeerLink(peer)) {
        stop.abort(Object.assign(new Error('LOG_RTC_PEER_RESTARTED'), { code: 'LOG_RTC_PEER_RESTARTED' }))
        notify()
      }
      // Otherwise another attempt of the peer's (one it abandoned, or one this attempt never named)
      return
    }
    if (w.peerNonce !== null && w.peerNonce !== nonce) return
    if (w.seq <= received && w.nonce === peerNonce) return
    if (!app.canPeerLink(peer)) return
    if (w.nonce !== peerNonce) received = -1
    received = w.seq
    lastHeardAt = Math.max(lastHeardAt, sentAtMs)
    peerNonce = w.nonce
    if (w.peerNonce === nonce) fixed = true
    // The peer still says hello, so it has not heard this attempt name its nonce: say it once more
    // (an attempt fixed on the peer sends no hellos of its own; see below)
    if (w.body.kind === 'hello' && fixed && !heardBack) replyHello()
    if (w.body.kind === 'rtc' && fixed) {
      if (w.body.message === null || typeof w.body.message !== 'object' || !takeKem(w, w.body.message, session)) return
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
      if (!stop.signal.aborted) stop.abort(new Error('LOG_RTC_SIGNALING_CLOSED'))
      kemOffer?.erase()
      notify()
    },
    refusal() {
      const reason = stop.signal.reason as { code?: unknown } | undefined
      return reason instanceof LinkError ? reason : null
    },
    linkKeys() {
      if (keys === null || linkSession === null) {
        const reason = stop.signal.reason as { code?: unknown } | undefined
        throw new LinkError(typeof reason?.code === 'string' && reason.code.startsWith('LINK_') ? reason.code : 'LINK_KEM_MISSING')
      }
      return { keys, peerSession: linkSession }
    },
  }
}

/** The rendezvous' signalling, and the link keys it established. */
export interface LogPeerSignaling extends PeerSignaling {
  /** The link's keys and the peer's authenticated session; throws `LinkError` when the KEM did not complete. */
  linkKeys(): { readonly keys: LinkKeys; readonly peerSession: string }
  /** Why the rendezvous refused the peer (`LINK_KEM_MISSING`, `LINK_KEM_INVALID`), or null. */
  refusal(): LinkError | null
}

/** The keys of every lane of a link, exported once and the link secret erased. */
function linkLanes(keys: LinkKeys): { readonly facts: LinkLaneKeys; readonly live: LinkLaneKeys; readonly reliable: LinkLaneKeys; readonly app: LinkLaneKeys } {
  try {
    return { facts: keys.lane('facts'), live: keys.lane('live'), reliable: keys.lane('reliable'), app: keys.lane('app') }
  } finally { keys.erase() }
}

/** The lower key offers; the answerer is the polite side of later in-band negotiations. */
function offers(app: LogApplicationSession, peer: string): boolean {
  return app.publicKeyHex < peer
}

/**
 * Later negotiations (tracks, ICE restarts) go over the connection itself, sealed under the link
 * key: its reliable lane carries nothing else.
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
 * Each rendezvous message is a signed frame through the relay (a signature of 3.3 KB before its
 * body; the offer and the answer also carry the link KEM): an offer and an answer carry their candidates, gathered for up to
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
  } catch (error) {
    throw signaling.refusal() ?? error
  } finally {
    void signaling.close()
  }
  let lanes: ReturnType<typeof linkLanes>
  try { lanes = linkLanes(signaling.linkKeys().keys) } catch (error) {
    await connection.close().catch(() => undefined)
    throw error
  }
  const inBand = sealFrameLane({ send: (bytes, o) => connection.send(bytes, o), frames: s => connection.frames(s), close: () => connection.close() }, lanes.reliable)
  serveInBand(inBand, connection.session.attachInBandSignaling({
    polite: !offerer,
    send: async message => { await inBand.send(utf8(JSON.stringify(message))) },
  }))
  return {
    peer: options.peer,
    peerSession: options.peerSession ?? null,
    session: { ...connection.session, streams: sealStreams(connection.session.streams, lanes.app) },
    facts: sealFrameLane(connection.data, lanes.facts),
    live: sealLiveLane(connection.live, lanes.live, { maxFrameBytes: PEER_LIVE_MESSAGE_LIMITS.frameBytes }),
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
  } catch (error) {
    throw signaling.refusal() ?? error
  } finally {
    void signaling.close()
  }
  let lanes: ReturnType<typeof linkLanes>
  try { lanes = linkLanes(signaling.linkKeys().keys) } catch (error) {
    await connection.close().catch(() => undefined)
    throw error
  }
  const inBand = sealFrameLane({ send: (bytes, o) => connection.send(bytes, o), frames: s => connection.frames(s), close: () => connection.close() }, lanes.reliable)
  // Names the peer (and its session) to the page, which lists the connection from here on with its
  // `app:*` streams sealed under the keys handed over (the link secret stays in the Worker)
  serveInBand(inBand, connection.attachInBandSignaling({
    peerId: options.peer,
    ...(options.peerSession !== undefined ? { peerSession: options.peerSession } : {}),
    polite: !offerer,
    streamKeys: lanes.app,
    send: async message => { await inBand.send(utf8(JSON.stringify(message))) },
  }))
  return {
    peer: options.peer,
    peerSession: options.peerSession ?? null,
    facts: sealFrameLane(connection.data, lanes.facts),
    live: sealLiveLane(connection.live, lanes.live, { maxFrameBytes: PEER_LIVE_MESSAGE_LIMITS.frameBytes }),
    signal: connection.signal,
    getRoute: () => connection.getRoute(),
    close: () => connection.close(),
  }
}

// ── Serverless out-of-band (copy-paste / QR / LAN) WebRTC handshake ───────────

export const MANUAL_RTC_TOKEN_PREFIX = 'clrtc1.'
const MANUAL_RTC_OFFER_DOMAIN = 'chronolog/manual-rtc-offer/v1'
const MANUAL_RTC_ANSWER_DOMAIN = 'chronolog/manual-rtc-answer/v1'
const DEFAULT_MANUAL_RTC_TTL_MS = 120_000
const MAX_MANUAL_RTC_TTL_MS = 120_000
const MANUAL_RTC_CBOR_LIMITS = Object.freeze({
  maxBytes: 128 * 1024,
  maxDepth: 8,
  maxCollectionLength: 32,
  maxTextBytes: 64 * 1024,
  maxBlobBytes: 64 * 1024,
})

function toBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/gu, '-').replace(/\//gu, '_').replace(/=+$/u, '')
}

function fromBase64Url(encoded: string): Uint8Array {
  const clean = encoded.trim()
  if (!/^[A-Za-z0-9_-]+$/u.test(clean)) throw new LinkError('LOG_RTC_MANUAL_TOKEN_INVALID')
  const pad = (4 - (clean.length % 4)) % 4
  return base64ToBytes(clean.replace(/-/gu, '+').replace(/_/gu, '/') + '='.repeat(pad))
}

function encodeManualToken(payload: Record<string, unknown>): string {
  return MANUAL_RTC_TOKEN_PREFIX + toBase64Url(encodeKernelCbor(payload))
}

function decodeManualToken(token: string): Record<string, unknown> {
  const trimmed = String(token ?? '').trim()
  if (!trimmed.startsWith(MANUAL_RTC_TOKEN_PREFIX)) throw new LinkError('LOG_RTC_MANUAL_TOKEN_INVALID')
  let decoded: unknown
  try {
    decoded = decodeKernelCbor(fromBase64Url(trimmed.slice(MANUAL_RTC_TOKEN_PREFIX.length)), MANUAL_RTC_CBOR_LIMITS)
  } catch {
    throw new LinkError('LOG_RTC_MANUAL_TOKEN_INVALID')
  }
  if (decoded === null || typeof decoded !== 'object' || Array.isArray(decoded)) {
    throw new LinkError('LOG_RTC_MANUAL_TOKEN_INVALID')
  }
  return decoded as Record<string, unknown>
}

interface ManualSignalingChannel {
  readonly signaling: PeerSignaling
  readonly outgoing: Promise<PeerSignalingMessage>
  deliver(message: PeerSignalingMessage): void
  finish(error?: unknown): void
}

function createManualSignalingChannel(signal: AbortSignal): ManualSignalingChannel {
  const queue: PeerSignalingMessage[] = []
  let waiting: ((next: IteratorResult<PeerSignalingMessage>) => void) | null = null
  let done = false
  let resolveOutgoing!: (message: PeerSignalingMessage) => void
  let rejectOutgoing!: (error: unknown) => void
  let outgoingSettled = false
  const outgoing = new Promise<PeerSignalingMessage>((resolve, reject) => {
    resolveOutgoing = resolve
    rejectOutgoing = reject
  })
  const finish = (error?: unknown) => {
    if (!outgoingSettled) {
      outgoingSettled = true
      rejectOutgoing(error ?? new LinkError('LOG_RTC_MANUAL_CANCELLED'))
    }
    if (done) return
    done = true
    const w = waiting
    waiting = null
    w?.({ value: undefined, done: true })
  }
  signal.addEventListener('abort', () => finish(signal.reason), { once: true })
  const signaling: PeerSignaling = {
    async send(message) {
      if (!outgoingSettled) {
        outgoingSettled = true
        resolveOutgoing(message)
      }
    },
    close() {
      finish()
    },
    messages: {
      [Symbol.asyncIterator]() {
        return {
          next() {
            if (queue.length > 0) return Promise.resolve({ value: queue.shift()!, done: false })
            if (done) return Promise.resolve({ value: undefined, done: true })
            return new Promise<IteratorResult<PeerSignalingMessage>>(resolve => { waiting = resolve })
          },
          return() {
            finish()
            return Promise.resolve({ value: undefined, done: true })
          },
        }
      },
    },
  }
  return {
    signaling,
    outgoing,
    deliver(message) {
      if (done) return
      if (waiting !== null) {
        const w = waiting
        waiting = null
        w({ value: message, done: false })
      } else {
        queue.push(message)
      }
    },
    finish,
  }
}

export interface ManualPeerOfferOptions {
  /** Optional target member's ML-DSA-65 public key hex (when known in advance). */
  readonly peer?: string
  readonly signal?: AbortSignal
  /** ICE gathering ceiling before embedding candidates into the offer token (ms). */
  readonly gatheringTimeoutMs?: number
  /** Token lifetime & negotiation timeout (ms, capped at 120_000). */
  readonly ttlMs?: number
  readonly configuration?: WebRtcOptions['configuration']
  readonly createPeerConnection?: WebRtcOptions['createPeerConnection']
  /** Worker endpoint when running inside a browser Worker without RTCPeerConnection. */
  readonly endpoint?: ApplicationWorkerEndpoint
}

export interface ManualPeerAnswerOptions {
  readonly signal?: AbortSignal
  /** ICE gathering ceiling before embedding candidates into the answer token (ms). */
  readonly gatheringTimeoutMs?: number
  /** Token lifetime & negotiation timeout (ms, capped at 120_000). */
  readonly ttlMs?: number
  readonly configuration?: WebRtcOptions['configuration']
  readonly createPeerConnection?: WebRtcOptions['createPeerConnection']
  /** Worker endpoint when running inside a browser Worker without RTCPeerConnection. */
  readonly endpoint?: ApplicationWorkerEndpoint
}

export interface PendingManualPeerOffer<Conn extends LogPeerConnection | WorkerLogPeerConnection = LogPeerConnection> {
  /** Signed, post-quantum-authenticated offer token (`clrtc1.…`) to share out-of-band (copy/paste, QR, LAN). */
  readonly token: string
  /** Target peer key if pinned, else null (any authorized member of the same log may answer). */
  readonly peer: string | null
  readonly expiresAtMs: number
  /** Verify the peer's signed answer token and complete the PQ-sealed direct WebRTC connection. */
  complete(answerToken: string): Promise<Conn>
  /** Cancel the pending offer and close the underlying RTCPeerConnection. */
  cancel(): Promise<void>
}

export interface ManualPeerAnswer<Conn extends LogPeerConnection | WorkerLogPeerConnection = LogPeerConnection> {
  /** Signed answer token (`clrtc1.…`) to hand back to the offerer out-of-band. */
  readonly token: string
  /** Verified ML-DSA-65 public key hex of the offerer. */
  readonly peer: string
  /** Verified 32-hex signal session ID of the offerer. */
  readonly peerSession: string
  readonly expiresAtMs: number
  /** Resolves with the PQ-sealed direct WebRTC connection once the offerer applies `token`. */
  readonly connected: Promise<Conn>
  /** Cancel the pending answer and close the underlying RTCPeerConnection. */
  cancel(): Promise<void>
}

const MANUAL_OFFER_OPTIONS = optionKeys<ManualPeerOfferOptions>()([
  'peer', 'signal', 'gatheringTimeoutMs', 'ttlMs', 'configuration', 'createPeerConnection', 'endpoint',
])
const MANUAL_ANSWER_OPTIONS = optionKeys<ManualPeerAnswerOptions>()([
  'signal', 'gatheringTimeoutMs', 'ttlMs', 'configuration', 'createPeerConnection', 'endpoint',
])

function manualOfferSignBytes(body: {
  readonly logId: string
  readonly offererKey: Uint8Array
  readonly offererSession: string
  readonly nonce: string
  readonly targetPeer: string | null
  readonly issuedAtMs: number
  readonly expiresAtMs: number
  readonly sdp: string
  readonly kem: Uint8Array
}): Uint8Array {
  return concatBytes(utf8(MANUAL_RTC_OFFER_DOMAIN), encodeKernelCbor([
    1, 'offer', body.logId, body.offererKey, body.offererSession, body.nonce,
    body.targetPeer, body.issuedAtMs, body.expiresAtMs, body.sdp, body.kem,
  ]))
}

function manualAnswerSignBytes(body: {
  readonly logId: string
  readonly offererKey: Uint8Array
  readonly offererSession: string
  readonly offererNonce: string
  readonly answererKey: Uint8Array
  readonly answererSession: string
  readonly answererNonce: string
  readonly offerSdpHash: Uint8Array
  readonly issuedAtMs: number
  readonly expiresAtMs: number
  readonly sdp: string
  readonly kem: Uint8Array
}): Uint8Array {
  return concatBytes(utf8(MANUAL_RTC_ANSWER_DOMAIN), encodeKernelCbor([
    1, 'answer', body.logId, body.offererKey, body.offererSession, body.offererNonce,
    body.answererKey, body.answererSession, body.answererNonce, body.offerSdpHash,
    body.issuedAtMs, body.expiresAtMs, body.sdp, body.kem,
  ]))
}

function sealDirectConnection(
  connection: Awaited<ReturnType<typeof openWebRtcConnection>>,
  keys: LinkKeys,
  peer: string,
  peerSession: string,
  isOfferer: boolean,
): LogPeerConnection {
  const lanes = linkLanes(keys)
  const inBand = sealFrameLane({ send: (bytes, o) => connection.send(bytes, o), frames: s => connection.frames(s), close: () => connection.close() }, lanes.reliable)
  serveInBand(inBand, connection.session.attachInBandSignaling({
    polite: !isOfferer,
    send: async message => { await inBand.send(utf8(JSON.stringify(message))) },
  }))
  return {
    peer,
    peerSession,
    session: { ...connection.session, streams: sealStreams(connection.session.streams, lanes.app) },
    facts: sealFrameLane(connection.data, lanes.facts),
    live: sealLiveLane(connection.live, lanes.live, { maxFrameBytes: PEER_LIVE_MESSAGE_LIMITS.frameBytes }),
    signal: connection.signal,
    close: () => connection.close(),
  }
}

function sealWorkerConnection(
  connection: WorkerWebRtcConnection,
  keys: LinkKeys,
  peer: string,
  peerSession: string,
  isOfferer: boolean,
): WorkerLogPeerConnection {
  const lanes = linkLanes(keys)
  const inBand = sealFrameLane({ send: (bytes, o) => connection.send(bytes, o), frames: s => connection.frames(s), close: () => connection.close() }, lanes.reliable)
  serveInBand(inBand, connection.attachInBandSignaling({
    peerId: peer,
    peerSession,
    polite: !isOfferer,
    streamKeys: lanes.app,
    send: async message => { await inBand.send(utf8(JSON.stringify(message))) },
  }))
  return {
    peer,
    peerSession,
    facts: sealFrameLane(connection.data, lanes.facts),
    live: sealLiveLane(connection.live, lanes.live, { maxFrameBytes: PEER_LIVE_MESSAGE_LIMITS.frameBytes }),
    signal: connection.signal,
    getRoute: () => connection.getRoute(),
    close: () => connection.close(),
  }
}

/**
 * Create a serverless out-of-band WebRTC offer token (`clrtc1.…`) signed with ML-DSA-65 and carrying
 * a fresh ML-KEM-768 encapsulation key + gathered ICE candidates. Share the token over QR, clipboard,
 * or LAN, then pass the peer's answer token to `pending.complete(answerToken)` (or
 * `completeManualPeerAnswer(pending, answerToken)`) and attach the resulting connection with
 * `app.peers.attach(conn)`. Works completely offline from any signaling or log server (`host: null`).
 */
export async function createManualPeerOffer(
  app: LogApplicationSession,
  options: ManualPeerOfferOptions & { readonly endpoint: ApplicationWorkerEndpoint },
): Promise<PendingManualPeerOffer<WorkerLogPeerConnection>>
export async function createManualPeerOffer(
  app: LogApplicationSession,
  options?: ManualPeerOfferOptions & { readonly endpoint?: undefined },
): Promise<PendingManualPeerOffer<LogPeerConnection>>
export async function createManualPeerOffer(
  app: LogApplicationSession,
  options: ManualPeerOfferOptions = {},
): Promise<PendingManualPeerOffer<LogPeerConnection | WorkerLogPeerConnection>> {
  assertKnownOptions(options, MANUAL_OFFER_OPTIONS, 'createManualPeerOffer')
  if (options.peer !== undefined) {
    if (options.peer === app.publicKeyHex) throw new LinkError('LOG_RTC_SELF')
    if (!app.canPeerLink(options.peer)) throw new LinkError('LOG_RTC_NOT_A_MEMBER')
  }
  const ttlMs = Math.max(5_000, Math.min(MAX_MANUAL_RTC_TTL_MS, Math.floor(options.ttlMs ?? DEFAULT_MANUAL_RTC_TTL_MS)))
  const gatheringTimeoutMs = Math.max(100, Math.min(ttlMs, Math.floor(options.gatheringTimeoutMs ?? LOG_RTC_GATHERING_MS)))
  const stop = new AbortController()
  const signal = options.signal === undefined
    ? AbortSignal.any([app.signal, stop.signal])
    : AbortSignal.any([app.signal, options.signal, stop.signal])
  const channel = createManualSignalingChannel(signal)
  const kemOffer = new LinkKemOffer()
  const offererSession = app.signals.session
  const nonce = randomNonce()
  const connPromise: Promise<Awaited<ReturnType<typeof openWebRtcConnection>> | WorkerWebRtcConnection> = options.endpoint !== undefined
    ? openWorkerWebRtcConnection(options.endpoint, {
      role: 'offerer',
      signaling: channel.signaling,
      signal,
      timeoutMs: ttlMs,
      gatheringTimeoutMs,
      trickle: false,
      ...(options.configuration !== undefined ? { configuration: options.configuration } : {}),
    })
    : openWebRtcConnection({
      role: 'offerer',
      signaling: channel.signaling,
      signal,
      timeoutMs: ttlMs,
      gatheringTimeoutMs,
      trickle: false,
      ...(options.configuration !== undefined ? { configuration: options.configuration } : {}),
      ...(options.createPeerConnection !== undefined ? { createPeerConnection: options.createPeerConnection } : {}),
    })
  // Prevent unhandled rejection if the user cancels or never completes the manual offer.
  void connPromise.catch(() => undefined)

  let offerMessage: PeerSignalingMessage
  try {
    offerMessage = await channel.outgoing
  } catch (error) {
    kemOffer.erase()
    stop.abort(error)
    throw error
  }
  if (!('type' in offerMessage) || offerMessage.type !== 'offer' || typeof offerMessage.sdp !== 'string' || !offerMessage.sdp) {
    kemOffer.erase()
    stop.abort()
    throw new LinkError('LOG_RTC_MANUAL_OFFER_FAILED')
  }
  const offerSdp = offerMessage.sdp
  const offerSdpHash = sha256Sync(utf8(offerSdp))
  const issuedAtMs = Date.now()
  const expiresAtMs = issuedAtMs + ttlMs
  const offerBody = {
    logId: app.logId,
    offererKey: app.identity.publicKey,
    offererSession,
    nonce,
    targetPeer: options.peer ?? null,
    issuedAtMs,
    expiresAtMs,
    sdp: offerSdp,
    kem: kemOffer.encapsulationKey,
  }
  const signature = signMLDSA65Sync(app.identity.signingSeed, manualOfferSignBytes(offerBody))
  const token = encodeManualToken({
    v: 1,
    kind: 'offer',
    ...offerBody,
    signature,
  })
  let consumed = false
  return {
    token,
    peer: options.peer ?? null,
    expiresAtMs,
    async complete(answerToken: string) {
      if (consumed) throw new LinkError('LOG_RTC_MANUAL_ALREADY_CONSUMED')
      const raw = decodeManualToken(answerToken)
      if (raw.v !== 1 || raw.kind !== 'answer') throw new LinkError('LOG_RTC_MANUAL_TOKEN_INVALID')
      if (raw.logId !== app.logId) throw new LinkError('LOG_RTC_MANUAL_WRONG_LOG')
      if (
        !(raw.offererKey instanceof Uint8Array) ||
        typeof raw.offererSession !== 'string' || !SESSION.test(raw.offererSession) ||
        typeof raw.offererNonce !== 'string' || !NONCE.test(raw.offererNonce) ||
        !(raw.answererKey instanceof Uint8Array) ||
        typeof raw.answererSession !== 'string' || !SESSION.test(raw.answererSession) ||
        typeof raw.answererNonce !== 'string' || !NONCE.test(raw.answererNonce) ||
        !(raw.offerSdpHash instanceof Uint8Array) ||
        typeof raw.issuedAtMs !== 'number' || !Number.isFinite(raw.issuedAtMs) ||
        typeof raw.expiresAtMs !== 'number' || !Number.isFinite(raw.expiresAtMs) ||
        typeof raw.sdp !== 'string' || !raw.sdp ||
        !(raw.kem instanceof Uint8Array) || raw.kem.byteLength !== MLKEM_ENCAPSULATED_KEY_BYTES ||
        !(raw.signature instanceof Uint8Array)
      ) {
        throw new LinkError('LOG_RTC_MANUAL_TOKEN_INVALID')
      }
      const now = Date.now()
      if (raw.expiresAtMs <= now || expiresAtMs <= now) throw new LinkError('LOG_RTC_MANUAL_EXPIRED')
      if (
        !equalBytes(raw.offererKey, app.identity.publicKey) ||
        raw.offererSession !== offererSession ||
        raw.offererNonce !== nonce ||
        !equalBytes(raw.offerSdpHash, offerSdpHash)
      ) {
        throw new LinkError('LOG_RTC_MANUAL_MISMATCH')
      }
      const answererKeyHex = bytesToHex(raw.answererKey)
      if (answererKeyHex === app.publicKeyHex) throw new LinkError('LOG_RTC_SELF')
      if (options.peer !== undefined && answererKeyHex !== options.peer) throw new LinkError('LOG_RTC_MANUAL_WRONG_PEER')
      if (!app.canPeerLink(answererKeyHex)) throw new LinkError('LOG_RTC_NOT_A_MEMBER')
      const verified = verifyMLDSA65Sync(raw.answererKey, manualAnswerSignBytes({
        logId: app.logId,
        offererKey: raw.offererKey,
        offererSession: raw.offererSession,
        offererNonce: raw.offererNonce,
        answererKey: raw.answererKey,
        answererSession: raw.answererSession,
        answererNonce: raw.answererNonce,
        offerSdpHash: raw.offerSdpHash,
        issuedAtMs: raw.issuedAtMs,
        expiresAtMs: raw.expiresAtMs,
        sdp: raw.sdp,
        kem: raw.kem,
      }), raw.signature)
      if (!verified) throw new LinkError('LOG_RTC_MANUAL_BAD_SIGNATURE')
      consumed = true
      const keys = kemOffer.finish({
        logId: app.logId,
        offerer: { key: app.publicKeyHex, session: offererSession, nonce },
        answerer: { key: answererKeyHex, session: raw.answererSession, nonce: raw.answererNonce },
        offerSdp,
        answerSdp: raw.sdp,
        ciphertext: raw.kem,
      })
      channel.deliver({ type: 'answer', sdp: raw.sdp })
      const connection = await connPromise
      try {
        return options.endpoint !== undefined
          ? sealWorkerConnection(connection as WorkerWebRtcConnection, keys, answererKeyHex, raw.answererSession, true)
          : sealDirectConnection(connection as Awaited<ReturnType<typeof openWebRtcConnection>>, keys, answererKeyHex, raw.answererSession, true)
      } catch (error) {
        await connection.close().catch(() => undefined)
        throw error
      }
    },
    async cancel() {
      consumed = true
      kemOffer.erase()
      stop.abort(new LinkError('LOG_RTC_MANUAL_CANCELLED'))
      channel.finish()
      const conn = await connPromise.catch(() => null)
      if (conn !== null) await conn.close().catch(() => undefined)
    },
  }
}

/**
 * Accept a peer's serverless out-of-band offer token (`clrtc1.…`), verify its ML-DSA-65 signature and
 * log membership, generate the signed ML-KEM-768 answer token, and return `{ token, connected }`.
 * Hand `token` back to the offerer out-of-band while awaiting `connected`, then attach `connected`
 * with `app.peers.attach(conn)`.
 */
export async function acceptManualPeerOffer(
  app: LogApplicationSession,
  offerToken: string,
  options: ManualPeerAnswerOptions & { readonly endpoint: ApplicationWorkerEndpoint },
): Promise<ManualPeerAnswer<WorkerLogPeerConnection>>
export async function acceptManualPeerOffer(
  app: LogApplicationSession,
  offerToken: string,
  options?: ManualPeerAnswerOptions & { readonly endpoint?: undefined },
): Promise<ManualPeerAnswer<LogPeerConnection>>
export async function acceptManualPeerOffer(
  app: LogApplicationSession,
  offerToken: string,
  options: ManualPeerAnswerOptions = {},
): Promise<ManualPeerAnswer<LogPeerConnection | WorkerLogPeerConnection>> {
  assertKnownOptions(options, MANUAL_ANSWER_OPTIONS, 'acceptManualPeerOffer')
  const raw = decodeManualToken(offerToken)
  if (raw.v !== 1 || raw.kind !== 'offer') throw new LinkError('LOG_RTC_MANUAL_TOKEN_INVALID')
  if (raw.logId !== app.logId) throw new LinkError('LOG_RTC_MANUAL_WRONG_LOG')
  if (
    !(raw.offererKey instanceof Uint8Array) ||
    typeof raw.offererSession !== 'string' || !SESSION.test(raw.offererSession) ||
    typeof raw.nonce !== 'string' || !NONCE.test(raw.nonce) ||
    (raw.targetPeer !== null && typeof raw.targetPeer !== 'string') ||
    typeof raw.issuedAtMs !== 'number' || !Number.isFinite(raw.issuedAtMs) ||
    typeof raw.expiresAtMs !== 'number' || !Number.isFinite(raw.expiresAtMs) ||
    typeof raw.sdp !== 'string' || !raw.sdp ||
    !(raw.kem instanceof Uint8Array) || raw.kem.byteLength !== MLKEM_PUBLIC_KEY_BYTES ||
    !(raw.signature instanceof Uint8Array)
  ) {
    throw new LinkError('LOG_RTC_MANUAL_TOKEN_INVALID')
  }
  const now = Date.now()
  if (raw.expiresAtMs <= now) throw new LinkError('LOG_RTC_MANUAL_EXPIRED')
  const offererKeyHex = bytesToHex(raw.offererKey)
  if (offererKeyHex === app.publicKeyHex) throw new LinkError('LOG_RTC_SELF')
  if (raw.targetPeer !== null && raw.targetPeer !== app.publicKeyHex) throw new LinkError('LOG_RTC_MANUAL_WRONG_PEER')
  if (!app.canPeerLink(offererKeyHex)) throw new LinkError('LOG_RTC_NOT_A_MEMBER')
  const offererSession = raw.offererSession
  const offererNonce = raw.nonce
  const offererSdp = raw.sdp
  const offererKem = raw.kem
  const offererKey = raw.offererKey
  const offerExpiresAtMs = raw.expiresAtMs
  const verified = verifyMLDSA65Sync(offererKey, manualOfferSignBytes({
    logId: app.logId,
    offererKey,
    offererSession,
    nonce: offererNonce,
    targetPeer: raw.targetPeer,
    issuedAtMs: raw.issuedAtMs,
    expiresAtMs: offerExpiresAtMs,
    sdp: offererSdp,
    kem: offererKem,
  }), raw.signature)
  if (!verified) throw new LinkError('LOG_RTC_MANUAL_BAD_SIGNATURE')

  const ttlMs = Math.max(5_000, Math.min(MAX_MANUAL_RTC_TTL_MS, Math.floor(options.ttlMs ?? DEFAULT_MANUAL_RTC_TTL_MS)))
  const gatheringTimeoutMs = Math.max(100, Math.min(ttlMs, Math.floor(options.gatheringTimeoutMs ?? LOG_RTC_GATHERING_MS)))
  const stop = new AbortController()
  const signal = options.signal === undefined
    ? AbortSignal.any([app.signal, stop.signal])
    : AbortSignal.any([app.signal, options.signal, stop.signal])
  const channel = createManualSignalingChannel(signal)
  const connPromise: Promise<Awaited<ReturnType<typeof openWebRtcConnection>> | WorkerWebRtcConnection> = options.endpoint !== undefined
    ? openWorkerWebRtcConnection(options.endpoint, {
      role: 'answerer',
      signaling: channel.signaling,
      signal,
      timeoutMs: ttlMs,
      gatheringTimeoutMs,
      trickle: false,
      ...(options.configuration !== undefined ? { configuration: options.configuration } : {}),
    })
    : openWebRtcConnection({
      role: 'answerer',
      signaling: channel.signaling,
      signal,
      timeoutMs: ttlMs,
      gatheringTimeoutMs,
      trickle: false,
      ...(options.configuration !== undefined ? { configuration: options.configuration } : {}),
      ...(options.createPeerConnection !== undefined ? { createPeerConnection: options.createPeerConnection } : {}),
    })
  void connPromise.catch(() => undefined)
  channel.deliver({ type: 'offer', sdp: offererSdp })

  let answerMessage: PeerSignalingMessage
  try {
    answerMessage = await channel.outgoing
  } catch (error) {
    stop.abort(error)
    throw error
  }
  if (!('type' in answerMessage) || answerMessage.type !== 'answer' || typeof answerMessage.sdp !== 'string' || !answerMessage.sdp) {
    stop.abort()
    throw new LinkError('LOG_RTC_MANUAL_ANSWER_FAILED')
  }
  const answerSdp = answerMessage.sdp
  const answererSession = app.signals.session
  const answererNonce = randomNonce()
  const { ciphertext, keys } = answerLinkKem({
    logId: app.logId,
    offerer: { key: offererKeyHex, session: offererSession, nonce: offererNonce },
    answerer: { key: app.publicKeyHex, session: answererSession, nonce: answererNonce },
    offerSdp: offererSdp,
    answerSdp,
    encapsulationKey: offererKem,
  })
  const issuedAtMs = Date.now()
  const expiresAtMs = Math.min(offerExpiresAtMs, issuedAtMs + ttlMs)
  const answerBody = {
    logId: app.logId,
    offererKey,
    offererSession,
    offererNonce,
    answererKey: app.identity.publicKey,
    answererSession,
    answererNonce,
    offerSdpHash: sha256Sync(utf8(offererSdp)),
    issuedAtMs,
    expiresAtMs,
    sdp: answerSdp,
    kem: ciphertext,
  }
  const signature = signMLDSA65Sync(app.identity.signingSeed, manualAnswerSignBytes(answerBody))
  const token = encodeManualToken({
    v: 1,
    kind: 'answer',
    ...answerBody,
    signature,
  })
  const connected = connPromise.then(connection => {
    try {
      return options.endpoint !== undefined
        ? sealWorkerConnection(connection as WorkerWebRtcConnection, keys, offererKeyHex, offererSession, false)
        : sealDirectConnection(connection as Awaited<ReturnType<typeof openWebRtcConnection>>, keys, offererKeyHex, offererSession, false)
    } catch (error) {
      void connection.close().catch(() => undefined)
      throw error
    }
  })
  void connected.catch(() => undefined)
  return {
    token,
    peer: offererKeyHex,
    peerSession: offererSession,
    expiresAtMs,
    connected,
    async cancel() {
      stop.abort(new LinkError('LOG_RTC_MANUAL_CANCELLED'))
      channel.finish()
      const conn = await connPromise.catch(() => null)
      if (conn !== null) await conn.close().catch(() => undefined)
    },
  }
}

/** Complete a pending serverless manual WebRTC offer with the peer's signed answer token. */
export function completeManualPeerAnswer<Conn extends LogPeerConnection | WorkerLogPeerConnection>(
  pendingOffer: PendingManualPeerOffer<Conn>,
  answerToken: string,
): Promise<Conn> {
  return pendingOffer.complete(answerToken)
}
