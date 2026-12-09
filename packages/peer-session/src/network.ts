import type { CasPartition } from '@chronolog/records'
import type { ApplicationSession, FactsDelta, SessionCasNode } from './session.js'
import type { FramedPeerConnection } from '@chronolog/records'
import type {
  InBandSignalingHandle, InBandSignalingOptions, PeerMediaController,
  PeerStreamsController, RtcSignalMessage, WebRtcSession,
} from '@chronolog/transport-webrtc'
import { bytesToHex, perfCount } from '@chronolog/canonical'
import { decodeEncryptedEnvelope, decodeSignedOperation, operationIdDigest } from '@chronolog/protocol'
import { check, signRecord, verifyRecord, type Signed } from '@chronolog/authority'
import type { AdmissionEvidence } from '@chronolog/authority'
import type { RetentionEvidence } from './operation.js'
import { reconcileRanges, type ReconcileRange } from './reconcile.js'
import { createNetworkContent, type ContentWireMessage } from './network-content.js'
import { ApplicationSecureChannel, type ApplicationChannelHello } from './secure-channel.js'
import type { SignalRoute, SignalReceiveDiagnostics } from '@chronolog/signals'
import { APPLICATION_NETWORK_LIMITS, ApplicationMessageWire, interruptible as interruptibleWait } from './network-wire.js'
import { RtcSignalInbox, type RtcSignalInboxDiagnostics } from './rtc-signal-inbox.js'

export interface PeerLinkTransportCapabilities {
  readonly session?: WebRtcSession
  attachInBandSignaling?(options: InBandSignalingOptions & { readonly peerId: string }): InBandSignalingHandle
}

export interface ApplicationPeerConnectOptions {
  readonly connection: FramedPeerConnection & PeerLinkTransportCapabilities
  readonly peerIdentity?: string
  readonly signal?: AbortSignal
  readonly handshakeTimeoutMs?: number
}

export interface ApplicationPeerLiveDiagnostics {
  readonly sentLiveBytes: number
  readonly receivedLiveBytes: number
  readonly signalRejections: SignalReceiveDiagnostics
}

export interface ApplicationPeerLinkStats extends Partial<ApplicationPeerLiveDiagnostics> {
  readonly sentBytes: number
  readonly receivedBytes: number
  /** In-band WebRTC signal delivery (absent on links without in-band signaling). */
  readonly rtcSignals?: RtcSignalInboxDiagnostics
}

export interface ApplicationPeerLink {
  readonly peerIdentity: string
  readonly transportKind: 'direct' | 'relay' | 'unknown'
  readonly media: PeerMediaController
  readonly streams: PeerStreamsController
  readonly signal: AbortSignal
  readonly completion: Promise<void>
  readonly stats: ApplicationPeerLinkStats
  synchronize(): Promise<void>
  close(): Promise<void>
}

export interface ApplicationPeerDiagnostics extends Partial<ApplicationPeerLiveDiagnostics> {
  readonly connectionId: string
  readonly peerId: string
  readonly kind: 'direct' | 'relay' | 'unknown'
  readonly sentReliableBytes: number
  readonly receivedReliableBytes: number
  readonly rtcSignals?: RtcSignalInboxDiagnostics
}

const tracked = new WeakMap<ApplicationSession, Map<string, () => ApplicationPeerDiagnostics>>()
const activeLinks = new WeakMap<ApplicationSession, Map<string, ApplicationPeerLink>>()
const linkListeners = new WeakMap<ApplicationSession, Set<(event: { readonly type: 'connected' | 'disconnected'; readonly link: ApplicationPeerLink }) => void>>()

export function applicationPeerDiagnostics(session: ApplicationSession): readonly ApplicationPeerDiagnostics[] {
  return [...(tracked.get(session)?.values() ?? [])].map(snapshot => snapshot())
}

export function applicationPeerLinks(session: ApplicationSession): readonly ApplicationPeerLink[] {
  return [...(activeLinks.get(session)?.values() ?? [])]
}

export function onApplicationPeerLink(
  session: ApplicationSession,
  listener: (event: { readonly type: 'connected' | 'disconnected'; readonly link: ApplicationPeerLink }) => void,
): () => void {
  let set = linkListeners.get(session)
  if (!set) linkListeners.set(session, set = new Set())
  set.add(listener)
  for (const link of applicationPeerLinks(session)) {
    try { listener({ type: 'connected', link }) } catch { /* Isolate observer errors. */ }
  }
  return () => { set.delete(listener) }
}

const unavailableMedia: PeerMediaController = Object.freeze({
  available: false,
  unavailableReason: 'unsupported',
  addTrack() { throw new Error('WEBRTC_MEDIA_UNAVAILABLE') },
  removeTrack() { throw new Error('WEBRTC_MEDIA_UNAVAILABLE') },
  addTransceiver() { throw new Error('WEBRTC_MEDIA_UNAVAILABLE') },
  getTransceivers() { return [] },
  onTrack() { return () => {} },
  async restartIce() { throw new Error('WEBRTC_MEDIA_UNAVAILABLE') },
  onNegotiationFailed() { return () => {} },
})

const unavailableStreams: PeerStreamsController = Object.freeze({
  available: false,
  unavailableReason: 'unsupported',
  open() { throw new Error('WEBRTC_STREAMS_UNAVAILABLE') },
  onStream() { return () => {} },
})

/** Sync v3 hello: identity, freshness and key share only — facts move by reconciliation. */
interface Hello {
  readonly applicationId: string
  readonly nonce: string
  readonly channel: ApplicationChannelHello
}
interface Proof {
  readonly applicationId: string
  readonly localNonce: string
  readonly peerNonce: string
  readonly encapsulatedKey: string
}
interface WireFacts {
  readonly publicOps: readonly Uint8Array[]
  readonly encryptedEnvelopes: readonly Uint8Array[]
  readonly evidence: readonly AdmissionEvidence[]
}
type Message =
  | { readonly kind: 'hello'; readonly value: Signed<Hello> }
  | { readonly kind: 'proof'; readonly value: Signed<Proof> }
  /** Reconciliation step of round `round` (owned by the side that started it). */
  | { readonly kind: 'recon'; readonly round: string; readonly partition: CasPartition; readonly owner: boolean; readonly ranges: readonly ReconcileRange[] }
  /** Owner finished round `round`; the peer acks once everything sent before it is merged. */
  | { readonly kind: 'recon-end'; readonly round: string; readonly partition: CasPartition }
  /** Initial reconciliation done (sent by the initiator). */
  | { readonly kind: 'ready' }
  | { readonly kind: 'want'; readonly requestId: string; readonly partition: CasPartition; readonly ids: readonly string[] }
  /** Facts batch; a non-empty requestId answers a `want` (sent once, on the final batch). */
  | { readonly kind: 'facts'; readonly requestId: string; readonly facts: WireFacts }
  /** `encodings`: the requester reads compressed public node bodies (`encodeCasBody`) in the reply. */
  | { readonly kind: 'cas-want'; readonly requestId: string; readonly hashes: readonly string[]; readonly subgraph?: boolean; readonly encodings?: readonly string[] }
  | { readonly kind: 'cas'; readonly requestId: string; readonly nodes: readonly SessionCasNode[] }
  /** Batched, signed retention receipt for facts this peer received from us. */
  | { readonly kind: 'receipt'; readonly evidence: RetentionEvidence }
  | { readonly kind: 'ack'; readonly requestId: string }
  | { readonly kind: 'content'; readonly message: ContentWireMessage }
  | { readonly kind: 'rtc'; readonly message: RtcSignalMessage }
  /** A replica without history asks for the peer's latest signed (and, on private logs, encrypted) snapshot. */
  | { readonly kind: 'snapshot-want'; readonly requestId: string }
  /** Snapshot bundle (opaque bytes; see snapshot-codec.ts), or null when the peer has none to offer. */
  | { readonly kind: 'snapshot'; readonly requestId: string; readonly bytes: Uint8Array | null }

/** Physical feed counters only protect framing. Every operation authenticates its own immutable authored order. */
/** Snapshot exports served per peer link; a bootstrap needs one (the second covers a retry). */
const SNAPSHOTS_PER_LINK = 2
const snapshotExports = new WeakMap<ApplicationSession, { readonly revision: string; readonly bytes: Promise<Uint8Array | null> }>()

/**
 * The session's current materialized snapshot, exported once per local revision and shared by
 * every link (the bytes are opaque here). Null when the log is too small to beat replay
 * (`minOps`), the export fails, or it exceeds `maxBytes`.
 */
function cachedSnapshot(session: ApplicationSession, maxBytes: number): Promise<Uint8Array | null> {
  const revision = session.revision('local').digest, cached = snapshotExports.get(session)
  if (cached !== undefined && cached.revision === revision) return cached.bytes
  // Only serve a frontier-only P2P snapshot when the log has enough ops to beat direct replay;
  // tiny logs replay faster, use less bandwidth, and preserve events.
  const bytes = session.exportMaterializedSnapshot({ minOps: 16 })
    .then(value => value !== null && value.length <= maxBytes ? value : null, () => null)
  snapshotExports.set(session, { revision, bytes })
  return bytes
}

export async function connectApplicationPeer(session: ApplicationSession, options: ApplicationPeerConnectOptions): Promise<ApplicationPeerLink> {
  check(session.status.connectedPeers < APPLICATION_NETWORK_LIMITS.peers, 'SESSION_PEER_LIMIT')
  const lifetime = new AbortController()
  const signal = AbortSignal.any([lifetime.signal, session.signal, options.connection.signal, ...(options.signal === undefined ? [] : [options.signal])])
  const secure = new ApplicationSecureChannel(options.connection, signal)
  const wire = new ApplicationMessageWire(secure.connection, signal, options.handshakeTimeoutMs ?? 30_000)
  const iterator = wire.messages()[Symbol.asyncIterator]()
  const localNonce = crypto.randomUUID(), connectionId = crypto.randomUUID()
  const timeout = setTimeout(() => lifetime.abort(new Error('PEER_HANDSHAKE_TIMEOUT')), options.handshakeTimeoutMs ?? 30_000)

  let authenticated = false
  let stopping: Promise<void> | undefined
  let stopFacts: (() => void) | undefined
  let stopStatus: (() => void) | undefined
  let signalRoute: SignalRoute | undefined
  let contentLink: ReturnType<typeof createNetworkContent> | undefined
  let inBandRtc: InBandSignalingHandle | undefined
  let rtcInbox: RtcSignalInbox | undefined
  let createdLink: ApplicationPeerLink | undefined
  let sentLiveBytes = 0, receivedLiveBytes = 0
  const liveDiagnostics = (): Partial<ApplicationPeerLiveDiagnostics> & { readonly rtcSignals?: RtcSignalInboxDiagnostics } => ({
    ...(signalRoute === undefined ? {} : { sentLiveBytes, receivedLiveBytes, signalRejections: signalRoute.diagnostics }),
    ...(rtcInbox === undefined ? {} : { rtcSignals: rtcInbox.diagnostics }),
  })

  const close = (): Promise<void> => stopping ??= (async () => {
    lifetime.abort(new Error('PEER_CLOSED'))
    stopFacts?.(); stopStatus?.(); signalRoute?.close(); contentLink?.close(); rtcInbox?.close(); inBandRtc?.close(); secure.clear()
    if (authenticated) {
      authenticated = false
      tracked.get(session)?.delete(connectionId)
      if (createdLink) {
        const links = activeLinks.get(session)
        if (links?.get(connectionId) === createdLink) links.delete(connectionId)
        for (const listener of linkListeners.get(session) ?? []) {
          try { listener({ type: 'disconnected', link: createdLink }) } catch { /* Isolate observer errors. */ }
        }
      }
      session.setConnectedPeers(tracked.get(session)?.size ?? 0)
    }
    // Closing never rejects: it runs from event handlers, timers and abort listeners.
    try { await options.connection.close() } catch { /* the transport is gone either way */ }
    try { void Promise.resolve(iterator.return?.()).catch(() => undefined) } catch { /* ignore */ }
  })().catch(() => undefined)

  signal.addEventListener('abort', () => { void close().catch(() => undefined) }, { once: true })

  try {
    await wire.send({
      kind: 'hello',
      value: await signRecord('peer-hello', {
        applicationId: session.applicationId,
        nonce: localNonce,
        channel: await secure.hello(),
      }, session.device.identity),
    } satisfies Message)

    const next = await iterator.next(); check(!next.done, 'PEER_HELLO_MISSING')
    const hello = next.value as Message; check(hello.kind === 'hello', 'PEER_HELLO_INVALID')
    await verifyRecord('peer-hello', hello.value)
    check(
      hello.value.payload.applicationId === session.applicationId &&
      typeof hello.value.payload.nonce === 'string' &&
      hello.value.payload.nonce.length <= 128 &&
      (options.peerIdentity === undefined || options.peerIdentity === hello.value.signer),
      'PEER_SCOPE_MISMATCH',
    )

    // Membership is gated after the public reconciliation round (so in-flight admissions apply first);
    // until then only public facts flow on this link.

    const localContext = { applicationId: session.applicationId, identity: session.device.identity.publicKey, nonce: localNonce }
    const peerContext = { applicationId: session.applicationId, identity: hello.value.signer, nonce: hello.value.payload.nonce }
    const encapsulatedKey = await secure.prepare(hello.value.payload.channel.receiverKey, localContext, peerContext)
    await wire.send({
      kind: 'proof',
      value: await signRecord('peer-proof', {
        applicationId: session.applicationId,
        localNonce,
        peerNonce: hello.value.payload.nonce,
        encapsulatedKey,
      }, session.device.identity),
    } satisfies Message)
    secure.enableSending()

    const proofNext = await iterator.next(); check(!proofNext.done, 'PEER_PROOF_MISSING')
    const proof = proofNext.value as Message; check(proof.kind === 'proof', 'PEER_PROOF_INVALID')
    await verifyRecord('peer-proof', proof.value, hello.value.signer)
    check(
      proof.value.payload.applicationId === session.applicationId &&
      proof.value.payload.localNonce === hello.value.payload.nonce &&
      proof.value.payload.peerNonce === localNonce,
      'PEER_PROOF_CONTEXT_INVALID',
    )
    await secure.accept(proof.value.payload.encapsulatedKey, peerContext, localContext)
    clearTimeout(timeout)

    const peerId = hello.value.signer
    const connections = tracked.get(session) ?? new Map<string, () => ApplicationPeerDiagnostics>()
    check(connections.size < APPLICATION_NETWORK_LIMITS.peers, 'SESSION_PEER_LIMIT')
    tracked.set(session, connections); authenticated = true
    connections.set(connectionId, () => ({
      connectionId,
      peerId,
      kind: options.connection.routeKind ?? 'unknown',
      sentReliableBytes: wire.stats.sentBytes,
      receivedReliableBytes: wire.stats.receivedBytes,
      ...liveDiagnostics(),
    }))
    session.setConnectedPeers(connections.size)

    const authorizeReader = (): void => {
      check(session.isReader(peerId) && session.isReader(session.device.identity.publicKey), 'RTC_FORBIDDEN')
    }
    // Signaling rides the wire's signal lane, past data backpressure. When even that lane is full
    // an ICE candidate is dropped (trickle candidates are redundant and an ICE restart re-gathers
    // them); anything else rejects, and the WebRTC layer reports it on the link's error path.
    const sendRtc = (rtcMessage: RtcSignalMessage): Promise<void> => {
      const message = { kind: 'rtc', message: rtcMessage } satisfies Message
      if (rtcMessage.kind === 'candidate' && !wire.signalLaneHasRoom(4096)) {
        perfCount('wire.rtc.candidate.dropped')
        return Promise.resolve()
      }
      return wire.send(message, authorizeReader, { lane: 'signal' })
    }
    const self = session.device.identity.publicKey
    const peerNonce = hello.value.payload.nonce
    const polite = self !== peerId ? self < peerId : localNonce < peerNonce
    const rtcSession = options.connection.session
    if (rtcSession !== undefined) {
      inBandRtc = rtcSession.attachInBandSignaling({ polite, send: sendRtc })
    } else if (typeof options.connection.attachInBandSignaling === 'function') {
      inBandRtc = options.connection.attachInBandSignaling({ peerId, polite, send: sendRtc })
    }
    const transportKind: 'direct' | 'relay' = rtcSession !== undefined || typeof options.connection.attachInBandSignaling === 'function' ? 'direct' : 'relay'
    // The peer may renegotiate as soon as the channel is up, before this side has verified it as a
    // member: its signals wait in the inbox (bounded, short TTL) and are delivered in order once
    // `verifyMember` passes. They are read off the wire ahead of sync work (see the receive pump).
    if (inBandRtc !== undefined) {
      const handle = inBandRtc
      rtcInbox = new RtcSignalInbox({
        allowed: () => session.isMember(peerId) && session.isReader(peerId),
        deliver: message => { void handle.receive(message).catch(() => undefined) },
      })
    }

    if (secure.connection.live !== undefined && session.isReader(peerId)) {
      const live = secure.connection.live
      signalRoute = session.signals.attachRoute({
        async trySend(frame: Uint8Array, input: { readonly signal: AbortSignal }) {
          if (!session.isReader(peerId)) return false
          const accepted = await live.trySend(frame, input)
          if (accepted) sentLiveBytes = Math.min(Number.MAX_SAFE_INTEGER, sentLiveBytes + frame.length)
          return accepted
        },
      })
      void (async () => {
        try {
          for await (const frame of live.frames(signal)) {
            if (!session.isReader(peerId)) break
            receivedLiveBytes = Math.min(Number.MAX_SAFE_INTEGER, receivedLiveBytes + frame.length)
            await signalRoute?.receive(frame)
          }
        } catch { /* Independent live lane is disposable. */ }
      })()
    }

    // Content has its own ordered lane into the wire: many pipelined requests and streamed chunk
    // responses never exceed the wire's bounded message queue, and each sender is paced by delivery.
    let contentOut: Promise<void> = Promise.resolve()
    contentLink = createNetworkContent({
      content: session.content,
      peerId,
      signal,
      authorize: () => session.isReader(peerId) && session.isReader(session.device.identity.publicKey),
      send: message => {
        const task = contentOut.then(() => wire.send(
          { kind: 'content', message } satisfies Message,
          () => check(session.isReader(peerId) && session.isReader(session.device.identity.publicKey), 'CONTENT_FORBIDDEN'),
        ))
        contentOut = task.catch(() => undefined)
        return task
      },
    })

    const initiator = self !== peerId ? self < peerId : localNonce < peerNonce
    // Ordered outbox: the receive loop never awaits transmission, so two peers bulk-pushing to each
    // other cannot deadlock on full transport buffers. Wire order == post order.
    let outTail: Promise<void> = Promise.resolve()
    const post = (message: Message): Promise<void> => {
      const task = outTail.then(() => wire.send(message))
      outTail = task.catch(() => undefined)
      task.catch(() => { void close() })
      return task
    }
    let memberVerified = false
    let markMember!: () => void
    const memberReady = new Promise<void>(resolve => { markMember = resolve })
    const privateAllowed = (): boolean => memberVerified && session.isReader(peerId) && session.isReader(self)
    const verifyMember = (): void => {
      if (memberVerified) return
      check(session.isMember(peerId), 'PEER_MEMBER_REQUIRED')
      memberVerified = true
      markMember()
      rtcInbox?.open()
    }

    // ---- outgoing facts (batched, size-bounded) ----
    const FACT_BATCH_BYTES = 512 * 1024
    const sendFactBatches = async (facts: WireFacts, requestId = ''): Promise<void> => {
      const batches: { publicOps: Uint8Array[]; encryptedEnvelopes: Uint8Array[]; evidence: AdmissionEvidence[] }[] = []
      let current = { publicOps: [] as Uint8Array[], encryptedEnvelopes: [] as Uint8Array[], evidence: [] as AdmissionEvidence[] }, size = 0
      const roll = (bytes: number): void => {
        if (size + bytes > FACT_BATCH_BYTES && size > 0) { batches.push(current); current = { publicOps: [], encryptedEnvelopes: [], evidence: [] }; size = 0 }
        size += bytes
      }
      for (const raw of facts.publicOps) { roll(raw.length); current.publicOps.push(raw) }
      for (const raw of facts.encryptedEnvelopes) { if (!privateAllowed()) break; roll(raw.length); current.encryptedEnvelopes.push(raw) }
      for (const ev of facts.evidence) { roll(4096); current.evidence.push(ev) }
      batches.push(current)
      let sent: Promise<void> = Promise.resolve()
      for (let i = 0; i < batches.length; i++) {
        const batch = batches[i]!, last = i === batches.length - 1
        if (!last && batch.publicOps.length + batch.encryptedEnvelopes.length + batch.evidence.length === 0) continue
        if (last && requestId === '' && batch.publicOps.length + batch.encryptedEnvelopes.length + batch.evidence.length === 0) continue
        sent = post({ kind: 'facts', requestId: last ? requestId : '', facts: batch })
      }
      await sent
    }
    const pushIds = (partition: CasPartition, ids: readonly string[]): Promise<void> => {
      if (ids.length === 0 || (partition === 'private' && !privateAllowed())) return Promise.resolve()
      return session.exportFactsById(partition, ids).then(sendFactBatches)
    }
    // Preparing local bytes may yield, but every selected fact must enter the ordered outbox
    // before the reconciliation reply that accounts for it. Do not wait for wire drain here:
    // the receive pump must remain available while the peer is sending its own fact batches.
    const queueFactIds = async (partition: CasPartition, ids: readonly string[], requestId = ''): Promise<void> => {
      const allowed = partition === 'public' || privateAllowed()
      const facts = allowed ? await session.exportFactsById(partition, ids) : { publicOps: [], encryptedEnvelopes: [], evidence: [] }
      void sendFactBatches(facts, requestId).catch(error => { lifetime.abort(error) })
    }

    // ---- live push of new facts (never echo facts back to the link that delivered them) ----
    const livePending: { partition: CasPartition; id: string }[] = []
    let liveFlush: Promise<void> | undefined
    const flushLive = (): Promise<void> => liveFlush ??= (async () => {
      try {
        while (livePending.length > 0 && !signal.aborted) {
          const items = livePending.splice(0)
          await pushIds('public', items.filter(item => item.partition === 'public').map(item => item.id))
          await pushIds('private', items.filter(item => item.partition === 'private').map(item => item.id))
        }
      } finally { liveFlush = undefined }
    })()
    stopFacts = session.onFacts((delta: FactsDelta) => {
      let hasOutOfBand = false
      for (const item of delta.items) {
        if (item.source === connectionId) continue
        if (item.source === undefined) hasOutOfBand = true
        if (item.partition === 'private' && !privateAllowed()) continue
        livePending.push({ partition: item.partition, id: item.id })
      }
      if (livePending.length > 0) void flushLive().catch(() => close())
      if (hasOutOfBand && memberVerified) queueOutOfBandReceipts()
    })

    // ---- retention receipts (one signature per debounced batch) ----
    let receiptItems: { opId: string }[] = []
    let receiptTimer: ReturnType<typeof setTimeout> | undefined
    const flushReceipts = async (): Promise<void> => {
      receiptTimer = undefined
      const items = receiptItems; receiptItems = []
      if (items.length === 0 || signal.aborted) return
      for (let i = 0; i < items.length; i += 1024) {
        const chunk = items.slice(i, i + 1024)
        const evidence = await session.retainMany(chunk)
        const own = evidence.find(ev => ev.signer === self)
        if (own !== undefined) void post({ kind: 'receipt', evidence: own })
      }
    }
    const scheduleReceipts = (): void => {
      if (receiptItems.length > 0 && receiptTimer === undefined) {
        receiptTimer = setTimeout(() => { void flushReceipts().catch(() => undefined) }, 25)
      }
    }
    const queueOutOfBandReceipts = (): void => {
      if (signal.aborted) return
      for (const opId of session.unreceiptedOpIdsByAuthor(peerId, privateAllowed())) {
        receiptItems.push({ opId })
      }
      scheduleReceipts()
    }
    const queueReceipts = (facts: WireFacts): void => {
      for (const raw of facts.publicOps) {
        try { receiptItems.push({ opId: bytesToHex(operationIdDigest(decodeSignedOperation(raw).coreBytes)) }) } catch { /* rejected by merge */ }
      }
      for (const raw of facts.encryptedEnvelopes) {
        try { receiptItems.push({ opId: bytesToHex(decodeEncryptedEnvelope(raw).opId) }) } catch { /* ignore */ }
      }
      scheduleReceipts()
    }

    // ---- on-demand CAS pull (modules, packages, reducer-read nodes, SQLite pages); derived CAS is never pushed ----
    // Track public-only and private-authorized asks separately: an ask sent before both peers have
    // completed `verifyMember()` only sees public CAS, so private CAS hashes must be eligible again
    // once membership is verified on both sides.
    const casRequests = new Map<string, { resolve(): void; reject(error: unknown): void }>()
    const requestedPublicCas = new Set<string>()
    const requestedPrivateCas = new Set<string>()
    let peerVerified = !session.genesis.privateLog
    let casPull: Promise<void> | undefined
    const pullMissingCas = (): Promise<void> => {
      if (casPull !== undefined) return casPull
      const task = (async () => {
        for (let attempt = 0; attempt < 8 && !signal.aborted; attempt++) {
          const asked = privateAllowed() && peerVerified ? requestedPrivateCas : requestedPublicCas
          const missing = session.missingCasDependencies().filter(hash => !asked.has(hash)).slice(0, 1024)
          if (missing.length === 0) return
          // Mark only the batch actually requested. Remaining dependencies stay eligible.
          for (const hash of missing) asked.add(hash)
          const requestId = crypto.randomUUID()
          const done = new Promise<void>((resolve, reject) => casRequests.set(requestId, { resolve, reject }))
          void post({ kind: 'cas-want', requestId, hashes: missing, subgraph: true, encodings: ['deflate-raw'] })
          await interruptibleWait(done, signal)
        }
      })()
      casPull = task
      const clear = (): void => { if (casPull === task) casPull = undefined }
      void task.then(clear, clear)
      return task
    }
    const markPeerVerified = (): void => {
      if (peerVerified) return
      peerVerified = true
      if (session.missingCasDependencies().length > 0) void pullMissingCas().catch(() => undefined)
    }
    // Pull immediately when local authoring or replay introduces a missing CAS dependency (e.g. an
    // operation referencing a module or blob already held by a connected peer).
    stopStatus = session.onStatus(() => {
      if (session.missingCasDependencies().length > 0) void pullMissingCas().catch(() => undefined)
    })

    // ---- snapshot bootstrap: a replica with no history adopts a member-signed snapshot as its
    // frontier, then reconciles facts as usual (frontier ops are not replayed). The request goes
    // out before the round that would deliver the bulk of history (public logs: before the public
    // round; private logs: right after membership is verified), and the serving side posts its
    // reply before handling anything that follows, so the snapshot lands ahead of those facts.
    const SNAPSHOT_MAX_BYTES = 24 * 1024 * 1024
    const snapshotWaiters = new Map<string, () => void>()
    let snapshotRequested = false, snapshotsServed = 0
    const snapshotScopeAllowed = (): boolean => !session.genesis.privateLog || privateAllowed()
    const requestSnapshot = (): Promise<void> => {
      if (snapshotRequested || !snapshotScopeAllowed() || !session.wantsSnapshotBootstrap()) return Promise.resolve()
      snapshotRequested = true
      const requestId = crypto.randomUUID()
      return new Promise<void>(resolve => {
        const timer = setTimeout(() => { snapshotWaiters.delete(requestId); resolve() }, 30_000)
        snapshotWaiters.set(requestId, () => { clearTimeout(timer); snapshotWaiters.delete(requestId); resolve() })
        void post({ kind: 'snapshot-want', requestId })
      })
    }

    // Ingestion is durable before replay finishes. A round must join every earlier receive's
    // materialization before checking for dependencies: a worker can discover missing CAS only
    // after that background replay runs. These joins never occupy the receive processor.
    let receivedMaterialization: Promise<void> = Promise.resolve()
    const trackMaterialization = (task: Promise<void>): void => {
      receivedMaterialization = Promise.all([receivedMaterialization, task]).then(() => undefined)
      void receivedMaterialization.catch(error => { lifetime.abort(error) })
    }
    const settleReceived = async (): Promise<void> => {
      await interruptibleWait(receivedMaterialization, signal)
      await pullMissingCas()
    }

    // ---- reconciliation rounds ----
    interface Round { readonly partition: CasPartition; outstanding: number; readonly wants: Set<string>; finishing: boolean; ended: boolean; resolve(): void; reject(error: unknown): void }
    const rounds = new Map<string, Round>()
    const wantRequests = new Map<string, string>() // want requestId -> round id
    const acknowledgements = new Map<string, CasPartition>()
    const acknowledgeRound = (id: string, partition: CasPartition): void => {
      const pending = acknowledgements.get(id)
      if (pending !== undefined) { check(pending === partition, 'PEER_REQUEST_INVALID'); return }
      check(acknowledgements.size < 8, 'PEER_REQUEST_LIMIT')
      acknowledgements.set(id, partition)
      // The responder must also finish processing dependency replies before acknowledging.
      // Keeping this continuation outside the receive pump lets those replies be consumed.
      void settleReceived().then(async () => {
        if (signal.aborted) return
        if (partition === 'public') {
          verifyMember()
          // Posted before the ack, so the peer serves it before starting the private round.
          if (session.genesis.privateLog) void requestSnapshot()
        } else queueOutOfBandReceipts()
        await post({ kind: 'ack', requestId: id })
      }).catch(error => { lifetime.abort(error) }).finally(() => { acknowledgements.delete(id) })
    }
    const maybeFinishRound = (id: string): void => {
      const round = rounds.get(id)
      if (round === undefined || round.finishing || round.outstanding > 0 || round.wants.size > 0) return
      round.finishing = true
      // CAS replies need the receive loop too. Finish outside that loop, but keep the round
      // pending until the shared pull has merged its response (including an empty response).
      void settleReceived().then(async () => {
        if (signal.aborted || rounds.get(id) !== round) return
        round.ended = true
        await post({ kind: 'recon-end', round: id, partition: round.partition })
      }).catch(error => { round.reject(error); lifetime.abort(error) })
    }
    const applyStep = async (roundId: string, partition: CasPartition, ranges: readonly ReconcileRange[], owner: boolean): Promise<void> => {
      const allowed = partition === 'public' || privateAllowed()
      const local = allowed ? session.syncFactIds(partition) : undefined
      const step = local === undefined ? { reply: ranges.filter(r => !('ids' in r)).map(r => ({ prefix: r.prefix, ids: [] })), push: [], want: [] } : reconcileRanges(local, ranges)
      if (allowed && step.push.length > 0) await queueFactIds(partition, step.push)
      if (allowed && step.want.length > 0) {
        const requestId = crypto.randomUUID()
        if (owner) { wantRequests.set(requestId, roundId); rounds.get(roundId)?.wants.add(requestId) }
        void post({ kind: 'want', requestId, partition, ids: step.want })
      }
      if (owner) {
        // Our round: continue while summaries need answers; id lists still get one (empty) reply.
        const round = rounds.get(roundId)
        if (round === undefined) return
        if (step.reply.length > 0) {
          round.outstanding++
          void post({ kind: 'recon', round: roundId, partition, owner: true, ranges: step.reply })
        }
        maybeFinishRound(roundId)
      } else {
        // Peer's round: always answer so the owner can count outstanding exchanges.
        void post({ kind: 'recon', round: roundId, partition, owner: false, ranges: step.reply })
      }
    }
    const runRound = (partition: CasPartition): Promise<void> => {
      check(!signal.aborted && rounds.size < 8, 'PEER_REQUEST_LIMIT')
      const id = crypto.randomUUID()
      return new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => { rounds.delete(id); reject(new Error('PEER_SYNC_TIMEOUT')); void close() }, 60_000)
        rounds.set(id, {
          partition, outstanding: 1, wants: new Set(), finishing: false, ended: false,
          resolve: () => { clearTimeout(timer); rounds.delete(id); resolve() },
          reject: (error) => { clearTimeout(timer); rounds.delete(id); reject(error) },
        })
        const local = partition === 'private' && !privateAllowed() ? undefined : session.syncFactIds(partition)
        const root: ReconcileRange = local === undefined ? { prefix: '', count: 0, fp: new Uint8Array(16) } : local.summary('')
        void post({ kind: 'recon', round: id, partition, owner: false, ranges: [root] })
          .catch(error => { rounds.get(id)?.reject(error) })
      })
    }

    let markReady!: () => void
    const initialSync = new Promise<void>(resolve => { markReady = resolve })
    void initialSync.catch(() => undefined)
    const runInitialSync = async (): Promise<void> => {
      // Cold open: dependencies already known locally (e.g. TreeKEM nodes of a restored `$keys`)
      // are requested before the first round instead of waiting for new facts.
      await pullMissingCas()
      if (!session.genesis.privateLog) await requestSnapshot()
      await runRound('public')
      verifyMember()
      markPeerVerified()
      if (session.genesis.privateLog) await requestSnapshot()
      await runRound('private')
      // Reconciliation is complete: a snapshot adopted provisionally that replay still cannot
      // confirm is dropped in favour of replaying the full history now held.
      await session.settleProvisionalSnapshot()
      queueOutOfBandReceipts()
      void post({ kind: 'ready' })
      markReady()
    }
    let contentTail: Promise<void> = Promise.resolve()
    // ---- receive pump: signals take their own path, everything else queues for the processor ----
    // The processor awaits sync work (merges, exports, snapshot imports). WebRTC signals must not
    // wait behind it, so the pump reads the wire, hands `rtc` messages to the inbox at once, and
    // queues the rest (bounded: a full queue pauses reading, which keeps the wire's backpressure).
    const INBOUND_QUEUE = 32
    const inbound: Message[] = []
    let inboundEnded = false
    let wakeProcessor: (() => void) | undefined, wakePump: (() => void) | undefined
    const wakeAll = (): void => { wakeProcessor?.(); wakeProcessor = undefined; wakePump?.(); wakePump = undefined }
    signal.addEventListener('abort', wakeAll, { once: true })
    void (async () => {
      try {
        while (!signal.aborted) {
          const incoming = await iterator.next(); if (incoming.done) break
          const message = incoming.value as Message
          if (typeof message === 'object' && message !== null && message.kind === 'rtc') {
            rtcInbox?.push(message.message)
            continue
          }
          while (inbound.length >= INBOUND_QUEUE && !signal.aborted) await new Promise<void>(resolve => { wakePump = resolve })
          if (signal.aborted) break
          inbound.push(message)
          wakeProcessor?.(); wakeProcessor = undefined
        }
      } catch (error) { lifetime.abort(error) }
      finally { inboundEnded = true; wakeAll() }
    })()
    void (async () => {
      try {
        while (!signal.aborted) {
          if (inbound.length === 0) {
            if (inboundEnded) break
            await new Promise<void>(resolve => { wakeProcessor = resolve })
            continue
          }
          const message = inbound.shift()!
          wakePump?.(); wakePump = undefined
          if (memberVerified) check(session.isMember(peerId), 'PEER_REVOKED')
          switch (message.kind) {
            case 'recon': {
              check(typeof message.round === 'string' && message.round.length <= 64 && Array.isArray(message.ranges) && message.ranges.length <= 4096, 'PEER_REQUEST_INVALID')
              check(message.partition === 'public' || message.partition === 'private', 'PEER_REQUEST_INVALID')
              if (message.partition === 'private') markPeerVerified()
              const round = rounds.get(message.round)
              // A message flagged owner:false addressed to one of OUR rounds is the peer's reply.
              if (round !== undefined && !message.owner) {
                round.outstanding--
                await applyStep(message.round, message.partition, message.ranges, true)
              } else {
                await applyStep(message.round, message.partition, message.ranges, false)
              }
              break
            }
            case 'recon-end': {
              check(typeof message.round === 'string' && message.round.length <= 64 && (message.partition === 'public' || message.partition === 'private'), 'PEER_REQUEST_INVALID')
              if (message.partition === 'private') markPeerVerified()
              acknowledgeRound(message.round, message.partition)
              break
            }
            case 'ready': markPeerVerified(); markReady(); break
            case 'want': {
              check(Array.isArray(message.ids) && message.ids.length <= 100_000, 'PEER_REQUEST_INVALID')
              check(message.partition === 'public' || message.partition === 'private', 'PEER_REQUEST_INVALID')
              await queueFactIds(message.partition, message.ids, message.requestId)
              break
            }
            case 'facts': {
              check(typeof message.requestId === 'string' && message.requestId.length <= 128, 'PEER_REQUEST_INVALID')
              const facts = message.facts
              const encryptedEnvelopes = privateAllowed() ? facts.encryptedEnvelopes : []
              // Stored (and receipted) now; replayed in the background, so a long reducer call never
              // holds up this link (docs/KERNEL_WORKER.md).
              const { materialized } = await session.ingestFacts({ publicOps: facts.publicOps, encryptedEnvelopes, casNodes: [], retentions: [], evidence: facts.evidence }, { source: connectionId })
              trackMaterialization(materialized)
              queueReceipts({ publicOps: facts.publicOps, encryptedEnvelopes, evidence: [] })
              if (message.requestId !== '') {
                const roundId = wantRequests.get(message.requestId)
                wantRequests.delete(message.requestId)
                const round = roundId === undefined ? undefined : rounds.get(roundId)
                if (round !== undefined) { round.wants.delete(message.requestId); maybeFinishRound(roundId!) }
              }
              if (facts.publicOps.length > 0 || encryptedEnvelopes.length > 0) {
                requestedPublicCas.clear()
                requestedPrivateCas.clear()
              }
              void materialized.then(() => session.missingCasDependencies().length > 0 ? pullMissingCas() : undefined).catch(() => undefined)
              break
            }
            case 'cas-want': {
              check(Array.isArray(message.hashes) && message.hashes.length <= 1024, 'PEER_REQUEST_INVALID')
              const nodes = await session.exportCasNodes(
                message.hashes.filter((h: unknown): h is string => typeof h === 'string' && /^[0-9a-f]{64}$/u.test(h)),
                privateAllowed(),
                // Public nodes stored compressed leave as they are to a peer that reads them (the
                // channel's AES-GCM records carry their bytes; private nodes always go plain).
                { subgraph: message.subgraph !== false, maxNodes: 2048, compression: Array.isArray(message.encodings) && message.encodings.includes('deflate-raw') ? 'deflate-raw' : 'none' },
              )
              void post({ kind: 'cas', requestId: message.requestId, nodes })
              break
            }
            case 'cas': {
              const nodes = message.nodes.filter(node => node.partition === 'public' || privateAllowed())
              const waiter = casRequests.get(message.requestId)
              casRequests.delete(message.requestId)
              // The puller asks again for what the replay of these nodes still misses.
              const materialized = nodes.length > 0
                ? (await session.ingestFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: nodes, retentions: [], evidence: [] }, { source: connectionId })).materialized
                : Promise.resolve()
              trackMaterialization(materialized)
              void materialized.then(() => { waiter?.resolve() }, error => { waiter?.reject(error) })
              break
            }
            case 'receipt': {
              const { materialized } = await session.ingestFacts({ publicOps: [], encryptedEnvelopes: [], casNodes: [], retentions: [message.evidence], evidence: [] }, { source: connectionId })
              trackMaterialization(materialized)
              break
            }
            case 'content': {
              const content = message.message
              if (memberVerified) await contentLink.handle(content)
              else contentTail = contentTail.then(() => memberReady).then(() => contentLink!.handle(content)).catch(() => undefined)
              break
            }
            case 'snapshot-want': {
              check(typeof message.requestId === 'string' && message.requestId.length <= 64, 'PEER_REQUEST_INVALID')
              let bytes: Uint8Array | null = null
              // Private-log peers ask only after their public round settled (just before the ack
              // that would trigger our own check), so verify membership here as that ack would.
              if (session.genesis.privateLog) verifyMember()
              // A bootstrap needs one snapshot per link; members only, and every link shares one
              // export per revision, so repeated requests cannot make us re-export and re-sign.
              if (snapshotScopeAllowed() && session.isMember(peerId) && snapshotsServed < SNAPSHOTS_PER_LINK) {
                snapshotsServed++
                bytes = await cachedSnapshot(session, SNAPSHOT_MAX_BYTES)
              }
              void post({ kind: 'snapshot', requestId: message.requestId, bytes })
              break
            }
            case 'snapshot': {
              const waiter = snapshotWaiters.get(message.requestId)
              if (waiter === undefined) break
              // Imported inline: facts the peer sent after this message merge on top of the frontier.
              if (message.bytes instanceof Uint8Array && snapshotScopeAllowed()) {
                try { await session.importMaterializedSnapshot(message.bytes) } catch { /* fall back to replay */ }
              }
              waiter()
              break
            }
            case 'ack': {
              const round = rounds.get(message.requestId)
              if (round?.ended === true) round.resolve()
              break
            }
            default: throw new Error('PEER_MESSAGE_INVALID')
          }
        }
      } catch (error) { lifetime.abort(error) }
      finally {
        for (const round of rounds.values()) round.reject(signal.reason ?? new Error('PEER_CLOSED'))
        for (const waiter of casRequests.values()) waiter.reject(signal.reason ?? new Error('PEER_CLOSED'))
        for (const waiter of snapshotWaiters.values()) waiter()
        if (receiptTimer !== undefined) clearTimeout(receiptTimer)
        await close()
      }
    })()

    if (initiator) void runInitialSync().catch(error => { lifetime.abort(error) })
    else if (!session.genesis.privateLog) void requestSnapshot()
    const completion = signal.aborted ? Promise.resolve() : new Promise<void>(resolve => signal.addEventListener('abort', () => resolve(), { once: true }))
    const link: ApplicationPeerLink = {
      peerIdentity: peerId,
      get transportKind() { return options.connection.routeKind ?? transportKind },
      media: rtcSession?.media ?? unavailableMedia,
      streams: rtcSession?.streams ?? unavailableStreams,
      signal,
      completion,
      get stats() { return { ...wire.stats, ...liveDiagnostics() } },
      close,
      async synchronize() {
        check(!signal.aborted, 'PEER_REQUEST_LIMIT')
        await interruptibleWait(initialSync, signal)
        requestedPublicCas.clear()
        requestedPrivateCas.clear()
        await runRound('public')
        await runRound('private')
      },
    }
    createdLink = link
    let sessionLinks = activeLinks.get(session)
    if (!sessionLinks) { sessionLinks = new Map<string, ApplicationPeerLink>(); activeLinks.set(session, sessionLinks) }
    sessionLinks.set(connectionId, link)
    for (const listener of linkListeners.get(session) ?? []) {
      try { listener({ type: 'connected', link }) } catch { /* Isolate observer errors. */ }
    }
    return link
  } catch (error) {
    await close()
    throw error
  } finally {
    clearTimeout(timeout)
  }
}
