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
import { assertKnownOptions, bytesToHex, optionKeys, utf8, principalOf, type PrincipalId } from '@chronolog/canonical'
import { openWebRtcConnection, validateRtcSignalMessage, type InBandSignalingHandle, type PeerSignaling, type PeerSignalingMessage, type WebRtcOptions, type WebRtcRoute, type WebRtcSession } from '@chronolog/transport-webrtc'
import { CHRONOLOG_PROTOCOL } from '@chronolog/protocol'
import type { LiveMessageConnection, PeerFrameLane, PeerLiveLane } from '@chronolog/records'
import type { LogApplicationSession } from './log-application.js'
import { openWorkerWebRtcConnection, type ApplicationWorkerEndpoint, type WorkerWebRtcConnection } from './worker-transport.js'

import { LOG_RTC_SIGNAL_TOPIC } from './log-signal-constants.js'
import { LinkError, LinkKemOffer, answerLinkKem, sealFrameLane, sealLiveLane, sealStreams, type LinkKeys, type LinkLaneKeys } from './log-link.js'
import { mediaConfiguration, sealMedia, type SealedMedia } from './media-seal.js'
import { MLKEM_ENCAPSULATED_KEY_BYTES, MLKEM_PUBLIC_KEY_BYTES } from '@chronolog/crypto'
import { PEER_LIVE_MESSAGE_LIMITS } from '@chronolog/records'

export { LOG_RTC_SIGNAL_TOPIC }
const HELLO_INTERVAL_MS = 1_000
/** Unanswered hellos back off to this interval: every attempt of every device sends them, signed. */
const HELLO_MAX_INTERVAL_MS = 4_000
/** Least time between two hellos sent in answer to the peer's. */
const HELLO_REPLY_GAP_MS = 250
export const NONCE_RE = /^[0-9a-f]{32}$/u
export const SESSION_RE = /^[0-9a-f]{32}$/u
const NONCE = NONCE_RE
const SESSION = SESSION_RE

type RtcBody = { readonly kind: 'hello' } | { readonly kind: 'rtc'; readonly message: PeerSignalingMessage }
/**
 * A rendezvous message, carried in a signal frame its sender signed and addressed to its recipient:
 * the frame names both (its author, and the recipient's key digest), so the message repeats neither
 * (two ML-DSA keys in hex were most of a rendezvous frame's bytes).
 */
interface RtcWire {
  /** The sender's `CHRONOLOG_PROTOCOL`: another one ends the attempt, whichever way the signals came. */
  readonly protocol: number
  readonly nonce: string
  /** The nonce of the receiver's attempt this message answers; null in a first hello. */
  readonly peerNonce: string | null
  /**
   * The receiver's signal session, when the sender dials one: the frame is addressed to a device
   * key, and the relay hands it to every session (tab, process) of that device, which each run
   * their own links. Absent when the sender names none: any session may take the message.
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

export function randomNonce(): string {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(16)))
}

/**
 * A direct connection to another member. `session.streams` opens `app:*` data channels and
 * `session.media` adds tracks, sealed under the link's keys (`media-seal.ts`; renegotiated in-band over the
 * connection's reliable lane, which carries nothing else); `live` sends disposable frames.
 */
export interface LogPeerConnection {
  readonly peer: PrincipalId
  /** The session of `peer` linked (`ConnectLogPeerOptions.peerSession`), or null when none was named. */
  readonly peerSession: string | null
  /** (Without the connection itself: a track put on that would not be sealed.) */
  readonly session: Omit<WebRtcSession, 'connection' | 'attachInBandSignaling'>
  /** The reliable ordered lane the peer fabric's fact protocol runs on (`chronolog.data`). */
  readonly facts: PeerFrameLane
  readonly live: LiveMessageConnection
  readonly signal: AbortSignal
  close(): Promise<void>
}

export interface ConnectLogPeerOptions extends Pick<WebRtcOptions, 'configuration' | 'createPeerConnection' | 'gatheringTimeoutMs' | 'trickle'> {
  /** The other device, by its key or the key's id: it calls `connectLogPeer` with this device's. */
  readonly peer: string
  /**
   * The session of `peer` to link (`app.signals.session` there, as presence lists it): a device's
   * tabs and processes share its key. Without it, whichever session answers first.
   */
  readonly peerSession?: string
  /** Peer's triggering hello nonce when answering a dial, saving one rendezvous RTT. */
  readonly initialPeerNonce?: string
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
export function logPeerSignaling(app: LogApplicationSession, peer: PrincipalId, signal: AbortSignal, peerSession: string | null = null, testing: { readonly kem?: boolean } = {}, initialPeerNonce: string | null = null): LogPeerSignaling {
  if (peer === app.id) throw new Error('LOG_RTC_SELF')
  if (!app.canPeerLink(peer)) throw Object.assign(new Error('LOG_RTC_NOT_A_MEMBER'), { code: 'LOG_RTC_NOT_A_MEMBER' })
  const nonce = randomNonce()
  const offerer = offers(app, peer)
  const stop = new AbortController()
  const done = AbortSignal.any([signal, stop.signal, app.signal])
  let peerNonce: string | null = initialPeerNonce !== null && NONCE.test(initialPeerNonce) ? initialPeerNonce : null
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
  const party = (key: PrincipalId, session: string, partyNonce: string) => ({ key, session, nonce: partyNonce })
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
          answerer: party(app.id, app.signals.session, nonce),
          carrier: { kind: 'rtc', offerSdp: offered.sdp, answerSdp: body.message.sdp }, encapsulationKey: offered.encapsulationKey,
        })
        keys = answer.keys
        linkSession = offered.session
        kem = answer.ciphertext
      }
    }
    const wire: RtcWire = { protocol: CHRONOLOG_PROTOCOL, nonce, peerNonce, ...(peerSession !== null ? { peerSession } : {}), seq: sent++, body, ...(kem !== undefined ? { kem } : {}) }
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
          offerer: party(app.id, app.signals.session, nonce),
          answerer: party(peer, session, peerNonce),
          carrier: { kind: 'rtc', offerSdp, answerSdp: message.sdp }, ciphertext: kem,
        })
        linkSession = session
      } catch { refuse('LINK_KEM_INVALID'); return false }
      return true
    }
    // W3C Perfect Negotiation glare or mid-session renegotiation from the other role:
    // linkKeys only completes once the designated offerer/answerer KEM exchange succeeds.
    return true
  }
  /** When the peer signed the latest message this attempt took from it. */
  let lastHeardAt = -Infinity
  // `authorId` and `session` are the verified signer of the frame that carried the message and its
  // session, `sentAtMs` its signed time
  const accept = (authorId: string, session: string, payload: unknown, sentAtMs: number): void => {
    const w = payload as Partial<RtcWire> | null
    if (authorId !== peer || (peerSession !== null && session !== peerSession) || w === null || typeof w !== 'object') return
    if (w.protocol !== CHRONOLOG_PROTOCOL) { refuse('PROTOCOL_MISMATCH'); return }
    if (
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
    const learnedPeerNonce = peerNonce !== w.nonce
    peerNonce = w.nonce
    if (w.peerNonce === nonce) { fixed = true; notifyFixed() }
    // Reply immediately when the peer says hello without knowing our nonce (either fixed on us
    // or simultaneous/first hello with peerNonce: null), avoiding the 1,000 ms retry timer.
    if (w.body.kind === 'hello' && !heardBack && (fixed || w.peerNonce === null)) {
      if (learnedPeerNonce) lastReplyAt = -Infinity
      replyHello()
    }
    if (w.body.kind === 'rtc' && fixed) {
      if (w.body.message === null || typeof w.body.message !== 'object' || !takeKem(w, w.body.message, session)) return
      heardBack = true
      inbox.push(w.body.message)
      notify()
    }
  }
  let resolveFixed: (() => void) | null = null
  const notifyFixed = (): void => { const r = resolveFixed; resolveFixed = null; r?.() }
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
  const whenFixed = (): Promise<void> => ready ??= fixed
    ? Promise.resolve()
    : new Promise<void>((resolve, reject) => {
      if (done.aborted) { reject(done.reason ?? new Error('LOG_RTC_CLOSED')); return }
      const onAbort = (): void => { resolveFixed = null; reject(done.reason ?? new Error('LOG_RTC_CLOSED')) }
      resolveFixed = () => { done.removeEventListener('abort', onAbort); resolve() }
      done.addEventListener('abort', onAbort, { once: true })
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
function linkLanes(keys: LinkKeys): { readonly facts: LinkLaneKeys; readonly live: LinkLaneKeys; readonly reliable: LinkLaneKeys; readonly app: LinkLaneKeys; readonly media: LinkLaneKeys } {
  try {
    return { facts: keys.lane('facts'), live: keys.lane('live'), reliable: keys.lane('reliable'), app: keys.lane('app'), media: keys.lane('media') }
  } finally { keys.erase() }
}

/** The lower key offers; the answerer is the polite side of later in-band negotiations. */
function offers(app: LogApplicationSession, peer: PrincipalId): boolean {
  return app.id < peer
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

/** `configuration` as a connection whose media is sealed needs it, where that is another. */
export function mediaReady(given: RTCConfiguration | undefined): { readonly configuration?: RTCConfiguration } {
  const configuration = mediaConfiguration(given)
  return configuration === undefined ? {} : { configuration }
}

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
  'peer', 'peerSession', 'initialPeerNonce', 'signal', 'timeoutMs', 'configuration', 'createPeerConnection', 'gatheringTimeoutMs', 'trickle',
])

/** A change of the log's authority gives a link's media new keys, and ends it at once for a peer that is out. */
function mediaFollowsAuthority(app: LogApplicationSession, peer: PrincipalId, signal: AbortSignal, media: Pick<SealedMedia, 'rotate' | 'end'>): void {
  const version = (): number => (app.session.authority?.size ?? 0) + app.session.signedInGuestsVersion
  let seen = version()
  const off = app.onStatus(() => {
    const now = version()
    if (now === seen) return
    seen = now
    if (app.canPeerLink(peer)) media.rotate()
    else media.end()
  })
  const over = (): void => { off(); media.end() }
  if (signal.aborted) over()
  else signal.addEventListener('abort', over, { once: true })
}

export function sealDirectLogConnection(
  app: LogApplicationSession,
  connection: Awaited<ReturnType<typeof openWebRtcConnection>>,
  keys: LinkKeys,
  peer: PrincipalId,
  peerSession: string | null,
  isOfferer: boolean,
): LogPeerConnection {
  const lanes = linkLanes(keys)
  // Before the in-band negotiation, which brings tracks
  const sealed = sealMedia(connection.session, lanes.media)
  mediaFollowsAuthority(app, peer, connection.signal, sealed)
  const inBand = sealFrameLane({ send: (bytes, o) => connection.send(bytes, o), frames: s => connection.frames(s), close: () => connection.close() }, lanes.reliable)
  serveInBand(inBand, connection.session.attachInBandSignaling({
    polite: !isOfferer,
    send: async message => { await inBand.send(utf8(JSON.stringify(message))) },
  }))
  return {
    peer,
    peerSession,
    session: {
      signal: connection.session.signal,
      signaling: connection.session.signaling,
      media: sealed.media,
      streams: sealStreams(connection.session.streams, lanes.app),
      getRoute: () => connection.session.getRoute(),
      close: () => connection.session.close(),
    },
    facts: sealFrameLane(connection.data, lanes.facts),
    live: sealLiveLane(connection.live, lanes.live, { maxFrameBytes: PEER_LIVE_MESSAGE_LIMITS.frameBytes }),
    signal: connection.signal,
    close: () => connection.close(),
  }
}

export function sealWorkerLogConnection(
  app: LogApplicationSession,
  connection: WorkerWebRtcConnection,
  keys: LinkKeys,
  peer: PrincipalId,
  peerSession: string | null,
  isOfferer: boolean,
): WorkerLogPeerConnection {
  const lanes = linkLanes(keys)
  const inBand = sealFrameLane({ send: (bytes, o) => connection.send(bytes, o), frames: s => connection.frames(s), close: () => connection.close() }, lanes.reliable)
  // Names the peer (and its session) to the page, which lists the connection from here on with its
  // `app:*` streams and its media sealed under the keys handed over (the link secret stays in the Worker)
  serveInBand(inBand, connection.attachInBandSignaling({
    peerId: peer,
    ...(peerSession !== null ? { peerSession } : {}),
    polite: !isOfferer,
    streamKeys: lanes.app,
    mediaKeys: lanes.media,
    send: async message => { await inBand.send(utf8(JSON.stringify(message))) },
  }))
  mediaFollowsAuthority(app, peer, connection.signal, { rotate: () => { connection.tellMedia('rotate') }, end: () => { connection.tellMedia('end') } })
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

export async function connectLogPeer(app: LogApplicationSession, options: ConnectLogPeerOptions): Promise<LogPeerConnection> {
  assertKnownOptions(options, CONNECT_LOG_PEER_OPTIONS, 'connectLogPeer')
  // The connection's lifetime (the rendezvous and negotiation are bounded by `timeoutMs` alone)
  const signal = options.signal === undefined ? app.signal : AbortSignal.any([app.signal, options.signal])
  const peer = principalOf(options.peer)
  const signaling = logPeerSignaling(app, peer, signal, options.peerSession ?? null, {}, options.initialPeerNonce ?? null)
  const offerer = offers(app, peer)
  let connection: Awaited<ReturnType<typeof openWebRtcConnection>>
  try {
    connection = await openWebRtcConnection({
      role: offerer ? 'offerer' : 'answerer',
      signaling,
      signal,
      ...negotiation({ ...options, ...mediaReady(options.configuration) }),
      ...(options.createPeerConnection !== undefined ? { createPeerConnection: options.createPeerConnection } : {}),
    })
  } catch (error) {
    throw signaling.refusal() ?? error
  } finally {
    void signaling.close()
  }
  try {
    return sealDirectLogConnection(app, connection, signaling.linkKeys().keys, peer, options.peerSession ?? null, offerer)
  } catch (error) {
    await connection.close().catch(() => undefined)
    throw error
  }
}

/**
 * A direct connection opened from a Worker: the Worker holds the signing key, the signalling and
 * the connection's lanes; the RTCPeerConnection, its media tracks and its `app:*` data channels
 * live in the page that serves `serveWorkerWebRtcConnections` on the endpoint, where the
 * connection is listed (`peers()`, `onPeer`) once it is up.
 */
export interface WorkerLogPeerConnection {
  readonly peer: PrincipalId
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
  const peer = principalOf(options.peer)
  const signaling = logPeerSignaling(app, peer, signal, options.peerSession ?? null, {}, options.initialPeerNonce ?? null)
  const offerer = offers(app, peer)
  let connection: WorkerWebRtcConnection
  try {
    connection = await openWorkerWebRtcConnection(endpoint, { role: offerer ? 'offerer' : 'answerer', signaling, signal, ...negotiation(options) })
  } catch (error) {
    throw signaling.refusal() ?? error
  } finally {
    void signaling.close()
  }
  try {
    return sealWorkerLogConnection(app, connection, signaling.linkKeys().keys, peer, options.peerSession ?? null, offerer)
  } catch (error) {
    await connection.close().catch(() => undefined)
    throw error
  }
}
