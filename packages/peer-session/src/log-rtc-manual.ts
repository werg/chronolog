/**
 * Serverless out-of-band (copy-paste / QR / LAN) WebRTC handshake for Chronolog peer sessions.
 *
 * Establishes the exact same ML-DSA-65 authenticated, ML-KEM-768 post-quantum-sealed direct
 * WebRTC connection as `connectLogPeer`, but with zero signaling or log server (`host: null`).
 * Both peers exchange compact CBOR + base64url tokens (`clrtc1.…`) containing their gathered ICE
 * SDP, ML-KEM-768 material, log/session/nonce bindings, and ML-DSA-65 signature.
 */
import { assertKnownOptions, base64ToBytes, bytesToBase64, concatBytes, isPrincipalId, principalIdHexSync, principalOf, type PrincipalId, equalBytes, optionKeys, sha256Sync, utf8 } from '@chronolog/canonical'
import { MLKEM_ENCAPSULATED_KEY_BYTES, MLKEM_PUBLIC_KEY_BYTES, signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import { decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import { CHRONOLOG_PROTOCOL, protocolMismatch } from '@chronolog/protocol'
import { openWebRtcConnection, type PeerSignaling, type PeerSignalingMessage, type WebRtcOptions } from '@chronolog/transport-webrtc'
import type { LogApplicationSession } from './log-application.js'
import { LinkError, LinkKemOffer, answerLinkKem, type LinkKeys } from './log-link.js'
import {
  LOG_RTC_GATHERING_MS,
  NONCE_RE,
  SESSION_RE,
  mediaReady,
  randomNonce,
  sealDirectLogConnection,
  sealWorkerLogConnection,
  type LogPeerConnection,
  type WorkerLogPeerConnection,
} from './log-rtc.js'
import { openWorkerWebRtcConnection, type ApplicationWorkerEndpoint, type WorkerWebRtcConnection } from './worker-transport.js'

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

type RawWebRtcConnection = Awaited<ReturnType<typeof openWebRtcConnection>> | WorkerWebRtcConnection

export interface ManualPeerOfferOptions {
  /** The member it is for, by its key or the key's id (when known in advance). */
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
  /** The id of the member it is for, else null (any authorized member of the same log may answer). */
  readonly peer: PrincipalId | null
  readonly expiresAtMs: number
  /** Verify the peer's signed answer token and complete the PQ-sealed direct WebRTC connection. */
  complete(answerToken: string): Promise<Conn>
  /** Cancel the pending offer and close the underlying RTCPeerConnection. */
  cancel(): Promise<void>
}

export interface ManualPeerAnswer<Conn extends LogPeerConnection | WorkerLogPeerConnection = LogPeerConnection> {
  /** Signed answer token (`clrtc1.…`) to hand back to the offerer out-of-band. */
  readonly token: string
  /** The id of the offerer's key, which signed the offer. */
  readonly peer: PrincipalId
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

// ── Token codec & canonical signing payloads ──────────────────────────────────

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
  const { protocol } = decoded as Record<string, unknown>
  const mismatch = protocolMismatch(typeof protocol === 'number' ? String(protocol) : null)
  if (mismatch !== null) throw mismatch
  return decoded as Record<string, unknown>
}

interface OfferTokenBody {
  readonly logId: string
  readonly offererKey: Uint8Array
  readonly offererSession: string
  readonly nonce: string
  readonly targetPeer: PrincipalId | null
  readonly issuedAtMs: number
  readonly expiresAtMs: number
  readonly sdp: string
  readonly kem: Uint8Array
}

interface AnswerTokenBody {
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
}

function manualOfferSignBytes(body: OfferTokenBody): Uint8Array {
  return concatBytes(utf8(MANUAL_RTC_OFFER_DOMAIN), encodeKernelCbor([
    CHRONOLOG_PROTOCOL, 'offer', body.logId, body.offererKey, body.offererSession, body.nonce,
    body.targetPeer, body.issuedAtMs, body.expiresAtMs, body.sdp, body.kem,
  ]))
}

function manualAnswerSignBytes(body: AnswerTokenBody): Uint8Array {
  return concatBytes(utf8(MANUAL_RTC_ANSWER_DOMAIN), encodeKernelCbor([
    CHRONOLOG_PROTOCOL, 'answer', body.logId, body.offererKey, body.offererSession, body.offererNonce,
    body.answererKey, body.answererSession, body.answererNonce, body.offerSdpHash,
    body.issuedAtMs, body.expiresAtMs, body.sdp, body.kem,
  ]))
}

function parseOfferToken(token: string, expectedLogId: string): OfferTokenBody & { readonly signature: Uint8Array } {
  const raw = decodeManualToken(token)
  if (raw.kind !== 'offer') throw new LinkError('LOG_RTC_MANUAL_TOKEN_INVALID')
  if (raw.logId !== expectedLogId) throw new LinkError('LOG_RTC_MANUAL_WRONG_LOG')
  if (
    !(raw.offererKey instanceof Uint8Array) ||
    typeof raw.offererSession !== 'string' || !SESSION_RE.test(raw.offererSession) ||
    typeof raw.nonce !== 'string' || !NONCE_RE.test(raw.nonce) ||
    (raw.targetPeer !== null && !isPrincipalId(raw.targetPeer)) ||
    typeof raw.issuedAtMs !== 'number' || !Number.isFinite(raw.issuedAtMs) ||
    typeof raw.expiresAtMs !== 'number' || !Number.isFinite(raw.expiresAtMs) ||
    typeof raw.sdp !== 'string' || !raw.sdp ||
    !(raw.kem instanceof Uint8Array) || raw.kem.byteLength !== MLKEM_PUBLIC_KEY_BYTES ||
    !(raw.signature instanceof Uint8Array)
  ) {
    throw new LinkError('LOG_RTC_MANUAL_TOKEN_INVALID')
  }
  return {
    logId: expectedLogId,
    offererKey: raw.offererKey,
    offererSession: raw.offererSession,
    nonce: raw.nonce,
    targetPeer: raw.targetPeer,
    issuedAtMs: raw.issuedAtMs,
    expiresAtMs: raw.expiresAtMs,
    sdp: raw.sdp,
    kem: raw.kem,
    signature: raw.signature,
  }
}

function parseAnswerToken(token: string, expectedLogId: string): AnswerTokenBody & { readonly signature: Uint8Array } {
  const raw = decodeManualToken(token)
  if (raw.kind !== 'answer') throw new LinkError('LOG_RTC_MANUAL_TOKEN_INVALID')
  if (raw.logId !== expectedLogId) throw new LinkError('LOG_RTC_MANUAL_WRONG_LOG')
  if (
    !(raw.offererKey instanceof Uint8Array) ||
    typeof raw.offererSession !== 'string' || !SESSION_RE.test(raw.offererSession) ||
    typeof raw.offererNonce !== 'string' || !NONCE_RE.test(raw.offererNonce) ||
    !(raw.answererKey instanceof Uint8Array) ||
    typeof raw.answererSession !== 'string' || !SESSION_RE.test(raw.answererSession) ||
    typeof raw.answererNonce !== 'string' || !NONCE_RE.test(raw.answererNonce) ||
    !(raw.offerSdpHash instanceof Uint8Array) ||
    typeof raw.issuedAtMs !== 'number' || !Number.isFinite(raw.issuedAtMs) ||
    typeof raw.expiresAtMs !== 'number' || !Number.isFinite(raw.expiresAtMs) ||
    typeof raw.sdp !== 'string' || !raw.sdp ||
    !(raw.kem instanceof Uint8Array) || raw.kem.byteLength !== MLKEM_ENCAPSULATED_KEY_BYTES ||
    !(raw.signature instanceof Uint8Array)
  ) {
    throw new LinkError('LOG_RTC_MANUAL_TOKEN_INVALID')
  }
  return {
    logId: expectedLogId,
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
    signature: raw.signature,
  }
}

// ── In-memory one-shot signaling channel & shared WebRTC opener ───────────────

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
    close() { finish() },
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

function openManualRtcConnection(
  role: 'offerer' | 'answerer',
  signaling: PeerSignaling,
  signal: AbortSignal,
  ttlMs: number,
  gatheringTimeoutMs: number,
  options: ManualPeerAnswerOptions,
): Promise<RawWebRtcConnection> {
  const promise = options.endpoint !== undefined
    ? openWorkerWebRtcConnection(options.endpoint, {
      role,
      signaling,
      signal,
      timeoutMs: ttlMs,
      gatheringTimeoutMs,
      trickle: false,
      ...(options.configuration !== undefined ? { configuration: options.configuration } : {}),
    })
    : openWebRtcConnection({
      role,
      signaling,
      signal,
      timeoutMs: ttlMs,
      gatheringTimeoutMs,
      trickle: false,
      ...mediaReady(options.configuration),
      ...(options.createPeerConnection !== undefined ? { createPeerConnection: options.createPeerConnection } : {}),
    })
  // Prevent unhandled rejection when a caller cancels or abandons a pending token.
  void promise.catch(() => undefined)
  return promise
}

function sealManualConnection(
  app: LogApplicationSession,
  connection: RawWebRtcConnection,
  keys: LinkKeys,
  peer: PrincipalId,
  peerSession: string,
  isOfferer: boolean,
  isWorker: boolean,
): LogPeerConnection | WorkerLogPeerConnection {
  try {
    return isWorker
      ? sealWorkerLogConnection(app, connection as WorkerWebRtcConnection, keys, peer, peerSession, isOfferer)
      : sealDirectLogConnection(app, connection as Awaited<ReturnType<typeof openWebRtcConnection>>, keys, peer, peerSession, isOfferer)
  } catch (error) {
    void connection.close().catch(() => undefined)
    throw error
  }
}

function clampManualTimings(options: ManualPeerAnswerOptions): { readonly ttlMs: number; readonly gatheringTimeoutMs: number } {
  const ttlMs = Math.max(5_000, Math.min(MAX_MANUAL_RTC_TTL_MS, Math.floor(options.ttlMs ?? DEFAULT_MANUAL_RTC_TTL_MS)))
  const gatheringTimeoutMs = Math.max(100, Math.min(ttlMs, Math.floor(options.gatheringTimeoutMs ?? LOG_RTC_GATHERING_MS)))
  return { ttlMs, gatheringTimeoutMs }
}

// ── Public API ────────────────────────────────────────────────────────────────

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
  const target = options.peer === undefined ? null : principalOf(options.peer)
  if (target !== null) {
    if (target === app.id) throw new LinkError('LOG_RTC_SELF')
    if (!app.canPeerLink(target)) throw new LinkError('LOG_RTC_NOT_A_MEMBER')
  }
  const { ttlMs, gatheringTimeoutMs } = clampManualTimings(options)
  const stop = new AbortController()
  const signal = options.signal === undefined
    ? AbortSignal.any([app.signal, stop.signal])
    : AbortSignal.any([app.signal, options.signal, stop.signal])
  const channel = createManualSignalingChannel(signal)
  const kemOffer = new LinkKemOffer()
  const offererSession = app.signals.session
  const nonce = randomNonce()
  const connPromise = openManualRtcConnection('offerer', channel.signaling, signal, ttlMs, gatheringTimeoutMs, options)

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
  const offerBody: OfferTokenBody = {
    logId: app.logId,
    offererKey: app.identity.publicKey,
    offererSession,
    nonce,
    targetPeer: target,
    issuedAtMs,
    expiresAtMs,
    sdp: offerSdp,
    kem: kemOffer.encapsulationKey,
  }
  const signature = signMLDSA65Sync(app.identity.signingSeed, manualOfferSignBytes(offerBody))
  const token = encodeManualToken({ protocol: CHRONOLOG_PROTOCOL, kind: 'offer', ...offerBody, signature })
  let consumed = false

  return {
    token,
    peer: target,
    expiresAtMs,
    async complete(answerToken: string) {
      if (consumed) throw new LinkError('LOG_RTC_MANUAL_ALREADY_CONSUMED')
      const answer = parseAnswerToken(answerToken, app.logId)
      const now = Date.now()
      if (answer.expiresAtMs <= now || expiresAtMs <= now) throw new LinkError('LOG_RTC_MANUAL_EXPIRED')
      if (
        !equalBytes(answer.offererKey, app.identity.publicKey) ||
        answer.offererSession !== offererSession ||
        answer.offererNonce !== nonce ||
        !equalBytes(answer.offerSdpHash, offerSdpHash)
      ) {
        throw new LinkError('LOG_RTC_MANUAL_MISMATCH')
      }
      const answererId = principalIdHexSync(answer.answererKey)
      if (answererId === app.id) throw new LinkError('LOG_RTC_SELF')
      if (target !== null && answererId !== target) throw new LinkError('LOG_RTC_MANUAL_WRONG_PEER')
      if (!app.canPeerLink(answererId)) throw new LinkError('LOG_RTC_NOT_A_MEMBER')
      if (!verifyMLDSA65Sync(answer.answererKey, manualAnswerSignBytes(answer), answer.signature)) {
        throw new LinkError('LOG_RTC_MANUAL_BAD_SIGNATURE')
      }
      consumed = true
      const keys = kemOffer.finish({
        logId: app.logId,
        offerer: { key: app.id, session: offererSession, nonce },
        answerer: { key: answererId, session: answer.answererSession, nonce: answer.answererNonce },
        carrier: { kind: 'rtc', offerSdp, answerSdp: answer.sdp },
        ciphertext: answer.kem,
      })
      channel.deliver({ type: 'answer', sdp: answer.sdp })
      const connection = await connPromise
      return sealManualConnection(app, connection, keys, answererId, answer.answererSession, true, options.endpoint !== undefined)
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
  const offer = parseOfferToken(offerToken, app.logId)
  if (offer.expiresAtMs <= Date.now()) throw new LinkError('LOG_RTC_MANUAL_EXPIRED')
  const offererId = principalIdHexSync(offer.offererKey)
  if (offererId === app.id) throw new LinkError('LOG_RTC_SELF')
  if (offer.targetPeer !== null && offer.targetPeer !== app.id) throw new LinkError('LOG_RTC_MANUAL_WRONG_PEER')
  if (!app.canPeerLink(offererId)) throw new LinkError('LOG_RTC_NOT_A_MEMBER')
  if (!verifyMLDSA65Sync(offer.offererKey, manualOfferSignBytes(offer), offer.signature)) {
    throw new LinkError('LOG_RTC_MANUAL_BAD_SIGNATURE')
  }

  const { ttlMs, gatheringTimeoutMs } = clampManualTimings(options)
  const stop = new AbortController()
  const signal = options.signal === undefined
    ? AbortSignal.any([app.signal, stop.signal])
    : AbortSignal.any([app.signal, options.signal, stop.signal])
  const channel = createManualSignalingChannel(signal)
  const connPromise = openManualRtcConnection('answerer', channel.signaling, signal, ttlMs, gatheringTimeoutMs, options)
  channel.deliver({ type: 'offer', sdp: offer.sdp })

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
    offerer: { key: offererId, session: offer.offererSession, nonce: offer.nonce },
    answerer: { key: app.id, session: answererSession, nonce: answererNonce },
    carrier: { kind: 'rtc', offerSdp: offer.sdp, answerSdp },
    encapsulationKey: offer.kem,
  })
  const issuedAtMs = Date.now()
  const expiresAtMs = Math.min(offer.expiresAtMs, issuedAtMs + ttlMs)
  const answerBody: AnswerTokenBody = {
    logId: app.logId,
    offererKey: offer.offererKey,
    offererSession: offer.offererSession,
    offererNonce: offer.nonce,
    answererKey: app.identity.publicKey,
    answererSession,
    answererNonce,
    offerSdpHash: sha256Sync(utf8(offer.sdp)),
    issuedAtMs,
    expiresAtMs,
    sdp: answerSdp,
    kem: ciphertext,
  }
  const signature = signMLDSA65Sync(app.identity.signingSeed, manualAnswerSignBytes(answerBody))
  const token = encodeManualToken({ protocol: CHRONOLOG_PROTOCOL, kind: 'answer', ...answerBody, signature })
  const connected = connPromise.then(connection =>
    sealManualConnection(app, connection, keys, offererId, offer.offererSession, false, options.endpoint !== undefined),
  )
  void connected.catch(() => undefined)

  return {
    token,
    peer: offererId,
    peerSession: offer.offererSession,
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
