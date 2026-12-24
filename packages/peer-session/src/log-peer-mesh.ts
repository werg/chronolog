/**
 * The peer mesh of a page log (`LogApplicationSession`'s `peers` option): each device links a
 * bounded set of online readers by itself and runs the fabric over each link: the fact protocol
 * (`log-peer-facts.ts`) on the link's reliable `facts` lane and signed signals
 * (`log-signals.ts`) on its unreliable `live` lane.
 *
 * Who is online comes from presence. Each device links its ring neighbourhood among the online
 * readers, ordered by key (`wantedNeighbours`: ring neighbours at a few geometric distances, at
 * most `maxNeighbours`, every pair while there are at most `maxNeighbours + 1`), plus, for each
 * signal topic it joined, the same neighbourhood among that topic's members (at most
 * `maxGroupNeighbours` each), plus peers asked for with `connect` (a call's members). The relation
 * is symmetric, so both ends dial each other (`connectLogPeer` needs both). Dials are queued, three
 * at once, with jittered exponential backoff after a failure; a closed link is redialled while it
 * is still wanted; a link to a peer that stops being a reader is closed.
 *
 * The mesh's members are sessions, not devices (`signalMember`): every tab or process of a device
 * runs its own session under the device's one key, so each is linked on its own and presence's
 * sessions are what the ring orders. A rendezvous names the session it dials (`log-rtc.ts`). A
 * device's own sessions stay in the ring but never link each other: the relay never hands a
 * device's frames to the device, so they could not meet.
 *
 * A paused mesh (`pause`, from `app.network.pause()`) closes every link, abandons the dials in
 * flight, answers no hello and dials no one until `resume`, which links the neighbourhood again.
 */
import type { PrincipalId } from '@chronolog/canonical'
import { backoffMs } from './backoff.js'
import { votedOn } from './entry-log.js'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { hostFaultIn } from '@chronolog/crypto'
import type { RtcPeerConnection } from '@chronolog/transport-webrtc'
import type { PeerFrameLane, PeerLiveLane } from '@chronolog/records'
import { PEER_LIVE_MESSAGE_LIMITS } from '@chronolog/records'
import { PeerFactLink, type PeerFactStats } from './log-peer-facts.js'
import { LOG_ALL_TOPICS, LOG_RTC_SIGNAL_TOPIC, signalMember, signalMemberDevice, type LogPresenceMember, type LogSignal, type LogSignals } from './log-signals.js'
import type { LogSession } from './log-session.js'
import type { GroupLockbox } from './log-session-identity.js'
import type { ApplicationWorkerEndpoint } from './worker-transport.js'
import type { ExportedViewCut } from './log-signatures.js'
import type { ImportProofBundle } from './release-track.js'

export const DEFAULT_MAX_NEIGHBOURS = 8
export const DEFAULT_MAX_GROUP_NEIGHBOURS = 8
export const DEFAULT_MAX_LINKS = 16
export const DEFAULT_DIAL_CONCURRENCY = 3
/** Failures a protocol violation counts as: the violating peer is held `retry.baseMs · 2^5` (capped at `retry.maxMs`, less up to a quarter). */
const VIOLATION_FAILURES = 5

/**
 * The ICE input of the peer mesh: an `RTCConfiguration` (ICE servers and transport policy), or a
 * function that returns one, called before every dial so that it can fetch short-lived TURN
 * credentials (Tendriller: the page's `_tendril/peers/ice` answer) and cache them until they expire.
 */
export type LogPeersIce = RTCConfiguration | (() => RTCConfiguration | Promise<RTCConfiguration>)

/** The `peers` option of `LogApplicationSession.open`. */
export interface LogPeersOptions {
  /**
   * ICE servers and policy for every link: the page's input, from its host (STUN, and TURN where
   * the plan has it). Chronolog chooses none: without it a link gathers host candidates only and
   * connects only devices that reach each other directly. Replace it later with
   * `app.peers.setIce`. A session in a Worker passes it here too; the page that holds the
   * connections receives it with each one.
   */
  readonly ice?: LogPeersIce
  /** A custom RTCPeerConnection factory (native WebRTC in Node, an in-memory network in tests). */
  readonly createPeerConnection?: (configuration: RTCConfiguration) => RtcPeerConnection
  /**
   * For a session running in a Worker: the Worker's end of the channel the page serves with
   * `serveWorkerWebRtcConnections`; links are opened with `connectWorkerLogPeer`.
   */
  readonly endpoint?: ApplicationWorkerEndpoint
  /** Ring neighbours linked among the online readers (default 8). */
  readonly maxNeighbours?: number
  /** Neighbours linked among each joined topic's members (default 8). */
  readonly maxGroupNeighbours?: number
  /** Links held at most (default 16). */
  readonly maxLinks?: number
  /** Dials in flight at once (default 3). */
  readonly dialConcurrency?: number
  /** One dial's rendezvous and negotiation (default 30 s). */
  readonly timeoutMs?: number
  /**
   * How long a link stays open once this device no longer wants it (default 10 s; three times that
   * for a link the peer dialed, which the peer normally closes first). A link only one end asks
   * for (`connect`) therefore does not last: both members of a call ask for each other.
   */
  readonly lingerMs?: number
  /** Redial backoff: `baseMs` doubling to `maxMs`, less up to a quarter at random (defaults 1 s, 60 s). */
  readonly retry?: { readonly baseMs?: number; readonly maxMs?: number }
}

/** A verified cross-log cut gossiped over a link (`import-cut`, docs/SOVEREIGN_UPDATES.md §5.5). */
export interface LogImportCut {
  readonly alias: string
  readonly sourceLogId: string
  readonly viewName: string
  readonly cut: ExportedViewCut
  readonly proofs?: ImportProofBundle
}

/**
 * What verifies and follows cross-log cuts (`ChannelFollowerPool`): attached to each link, it sends
 * the link the cuts it verified and takes the link's cuts, verifying each itself.
 */
export interface LogImportCutSource {
  attachPeerGossip(link: { readonly sendImportCut: (payload: LogImportCut) => void }, options?: { readonly alias?: string }): {
    readonly onImportCut: (payload: LogImportCut) => Promise<number>
    readonly broadcastCurrent: () => void
    readonly detach: () => void
  }
}

type LogImportCutBridge = ReturnType<LogImportCutSource['attachPeerGossip']>

/** A link as the mesh holds it. */
export interface LogPeerLinkConnection {
  readonly peer: PrincipalId
  /** The session of `peer` the link goes to (null: whichever answered a dial that named none). */
  readonly peerSession: string | null
  readonly facts: PeerFrameLane
  readonly live: PeerLiveLane
  readonly signal: AbortSignal
  close(): Promise<void>
}

/** A linked peer (`app.peers.list()`): one session of its device. */
export interface LogPeerInfo {
  readonly peer: PrincipalId
  /** The peer's session (a device's tabs and processes are linked each on its own). */
  readonly session: string
  readonly since: number
  /** Why this device links it: `neighbour`, `group:<topic>`, `requested`, or `accepted` (the peer dialed). */
  readonly reasons: readonly string[]
  readonly facts: PeerFactStats
}

/** What the mesh needs from its session. */
export interface LogPeerMeshHost {
  /** This device, by its key's id. */
  readonly id: PrincipalId
  readonly session: LogSession
  readonly signals: LogSignals
  readonly lifetime: AbortSignal
  isReader(device: PrincipalId): boolean
  /**
   * When `device` stops being a reader with no change the mesh hears of (a signed-in guest's
   * sign-in window ends), or null: the mesh looks at its link again then.
   */
  linkValidUntil?(device: PrincipalId): number | null
  /** Whether `device` may be sent `domain` (a private domain: it holds the domain's key group). */
  peerMayRead(device: PrincipalId, domain: string): boolean
  /** Whether this device reads `domain`. */
  selfReads(domain: string): boolean
  /** Open a link to one session of `peer` (both ends call it with each other's key and session). */
  connect(peer: PrincipalId, session: string, signal: AbortSignal): Promise<LogPeerLinkConnection>
  now(): number
}

/** Geometric ring distances `1 .. floor(n/2)` for a ring of `n` (at most `fanout`, distinct). */
export function overlayDistances(n: number, fanout: number): number[] {
  const half = Math.floor(n / 2)
  if (half < 1) return []
  const out: number[] = []
  for (let k = 0; k < fanout; k++) {
    const raw = fanout === 1 ? 1 : Math.round(half ** (k / (fanout - 1)))
    const d = Math.min(half, Math.max(out.length > 0 ? out[out.length - 1]! + 1 : 1, raw))
    if (!out.includes(d)) out.push(d)
  }
  return out
}

/**
 * The neighbours `self` links among `devices` (online readers, `self` included or not): all of
 * them while there are at most `max`, else its ring neighbours (devices sorted by key) at
 * `overlayDistances` in both directions, at most `max`. Symmetric: a wants b exactly when b wants
 * a, for the same set.
 */
export function wantedNeighbours<K extends string>(self: K, devices: Iterable<K>, max = DEFAULT_MAX_NEIGHBOURS): Set<K> {
  const ring = [...new Set([...devices, self])].sort()
  const others = ring.filter(id => id !== self)
  if (others.length <= max) return new Set(others)
  const fanout = Math.max(1, Math.floor(max / 2))
  const n = ring.length
  const index = ring.indexOf(self)
  const wanted = new Set<K>()
  for (const d of overlayDistances(n, fanout)) {
    wanted.add(ring[(index + d) % n]!)
    wanted.add(ring[(index - d + n) % n]!)
  }
  wanted.delete(self)
  return wanted
}

interface Link {
  readonly peer: PrincipalId
  readonly session: string
  readonly connection: LogPeerLinkConnection
  readonly facts: PeerFactLink
  readonly since: number
  readonly stop: AbortController
  readonly detach: () => void
  readonly accepted: boolean
  /** The cut sources attached to this link (`gossipCuts`). */
  readonly cuts: Map<LogImportCutSource, LogImportCutBridge>
  /** Since when this device no longer wants the link (null: wanted). */
  unwantedSince: number | null
}

/** How long a connection stays to tell a peer that it is out (`#letGo`). */
const LAST_WORD_MS = 1_000

/** The mesh behind `app.peers`. Its maps are keyed by member (`signalMember`: device and session). */
export class LogPeerMesh {
  readonly #host: LogPeerMeshHost
  readonly #maxNeighbours: number
  readonly #maxGroupNeighbours: number
  readonly #maxLinks: number
  readonly #concurrency: number
  readonly #retryBase: number
  readonly #retryMax: number
  readonly #lingerMs: number
  readonly #links = new Map<string, Link>()
  readonly #dialing = new Set<string>()
  readonly #queue: string[] = []
  readonly #failures = new Map<string, number>()
  readonly #holds = new Map<string, ReturnType<typeof setTimeout>>()
  /** Members (device and session) held after a failure whose hello was already answered in this hold (one answer per hold). */
  readonly #answeredInHold = new Set<string>()
  /** Devices (each of their online sessions is wanted) and members asked for with `connect`, counted. */
  readonly #requested = new Map<string, number>()
  /** Members that dialed this session and were answered (kept while there is room). */
  readonly #accepted = new Set<string>()
  /** Members attached directly via out-of-band / serverless WebRTC handshakes (exempt from linger & capacity eviction). */
  readonly #manual = new Set<string>()
  readonly #listeners = new Set<(peers: readonly LogPeerInfo[]) => void>()
  /** Cut sources every link, open and later, gossips (`gossipCuts`). */
  readonly #cutSources = new Map<LogImportCutSource, { readonly alias?: string }>()
  readonly #waiters = new Map<string, Set<{ resolve(link: LogPeerLinkConnection): void }>>()
  #inFlight = 0
  #reconcileQueued = false
  #wanted = new Map<string, string[]>()
  readonly #stop = new AbortController()
  readonly #unsubscribe: (() => void)[] = []
  /** Aborted by `pause`: ends the dials in flight (a new one is made on `resume`). */
  #pauseStop = new AbortController()
  #paused = false

  constructor(host: LogPeerMeshHost, options: LogPeersOptions = {}) {
    this.#host = host
    this.#maxNeighbours = bounded(options.maxNeighbours ?? DEFAULT_MAX_NEIGHBOURS, 1, 64, 'maxNeighbours')
    this.#maxGroupNeighbours = bounded(options.maxGroupNeighbours ?? DEFAULT_MAX_GROUP_NEIGHBOURS, 1, 64, 'maxGroupNeighbours')
    this.#maxLinks = bounded(options.maxLinks ?? DEFAULT_MAX_LINKS, 1, 64, 'maxLinks')
    this.#concurrency = bounded(options.dialConcurrency ?? DEFAULT_DIAL_CONCURRENCY, 1, 16, 'dialConcurrency')
    this.#retryBase = bounded(options.retry?.baseMs ?? 1_000, 1, 600_000, 'retry.baseMs')
    this.#retryMax = bounded(options.retry?.maxMs ?? 60_000, this.#retryBase, 3_600_000, 'retry.maxMs')
    this.#lingerMs = bounded(options.lingerMs ?? 10_000, 0, 600_000, 'lingerMs')
    host.lifetime.addEventListener('abort', () => { void this.close() }, { once: true })
    this.#unsubscribe.push(host.signals.presence.onChange(() => this.#reconcileSoon()))
    this.#unsubscribe.push(host.session.onPeerFacts(event => {
      const on = votedOn(event.domain)
      // A vote goes on wherever it came from: a member that doesn't reach the service counts it, too
      const copies = event.source === 'service' && on === null ? event.copies.filter(copy => host.session.isOwnEntry(event.domain, copy))
        : event.source === 'store' ? [] : event.copies
      if (copies.length === 0) return
      // Not back over the link they came by: it already holds them
      for (const link of this.#links.values()) if (link.facts !== event.from) { if (on === null) link.facts.push(event.domain, copies); else link.facts.pushVotes(on, copies) }
    }))
    this.#unsubscribe.push(host.session.onEvidence((domains, from) => {
      for (const link of this.#links.values()) if (link.facts !== from) for (const d of domains) link.facts.pushEvidence(d)
    }))
    // A group key a link brought opens the group's domains: ask the links for what they hold there
    this.#unsubscribe.push(host.session.onPeerKeys(() => {
      for (const link of this.#links.values()) link.facts.reconcileShared()
    }))
    // Focusing or leaving a topic updates presence discovery and prioritizes shared-topic peers
    this.#unsubscribe.push(host.session.interests.onChange(() => {
      host.signals.presence.changed()
      this.#reconcileSoon()
    }))
    this.#listenForDials()
    host.signals.presence.start()
    this.#reconcileSoon()
  }

  /** Hand each linked member the lockboxes sealed to it; returns the recipients that got theirs. */
  pushLockboxes(lockboxes: readonly GroupLockbox[]): Set<string> {
    const reached = new Set<string>()
    if (lockboxes.length === 0) return reached
    for (const link of this.#links.values()) {
      const theirs = lockboxes.filter(lb => lb.recipientHex === link.peer)
      if (theirs.length === 0) continue
      link.facts.sendLockboxes(theirs)
      reached.add(link.peer)
    }
    return reached
  }

  /**
   * Gossip `source`'s verified cross-log cuts (a `ChannelFollowerPool`) over every link, open and
   * later, and hand it the cuts the links bring: it verifies each before taking it, so a peer can
   * only speed a follower up, never mislead it. Returns the detach.
   */
  gossipCuts(source: LogImportCutSource, options: { readonly alias?: string } = {}): () => void {
    if (this.#stop.signal.aborted || this.#cutSources.has(source)) return () => undefined
    this.#cutSources.set(source, options)
    for (const link of this.#links.values()) this.#bridgeCuts(link, source, options)
    return () => {
      if (!this.#cutSources.delete(source)) return
      for (const link of this.#links.values()) {
        link.cuts.get(source)?.detach()
        link.cuts.delete(source)
      }
    }
  }

  #bridgeCuts(link: Link, source: LogImportCutSource, options: { readonly alias?: string }): void {
    if (link.cuts.has(source)) return
    let bridge: LogImportCutBridge
    try { bridge = source.attachPeerGossip(link.facts, options) } catch { return }
    link.cuts.set(source, bridge)
    try { bridge.broadcastCurrent() } catch { /* The link closed */ }
  }

  /** Look again at who to link (the log's authority changed). */
  refresh(): void {
    this.#reconcileSoon()
  }

  /**
   * Reconcile `domain` on every link now (a domain this device just started reading: one held for
   * its checkpoint and released, from the checkpoint or the genesis).
   */
  reconcileDomain(domain: string): void {
    for (const link of this.#links.values()) link.facts.reconcile(domain)
  }

  /** Whether the mesh is paused (`pause`): no links, no dials. */
  get paused(): boolean { return this.#paused }

  /**
   * Close every link and dial no one until `resume`: dials in flight are abandoned, hellos go
   * unanswered, and `connect` refuses (`LOG_NETWORK_PAUSED`). Resolves once the links closed.
   */
  async pause(): Promise<void> {
    if (this.#paused || this.#stop.signal.aborted) return
    this.#paused = true
    this.#pauseStop.abort(Object.assign(new Error('LOG_NETWORK_PAUSED'), { code: 'LOG_NETWORK_PAUSED' }))
    this.#wanted = new Map()
    this.#queue.length = 0
    for (const timer of this.#holds.values()) clearTimeout(timer)
    this.#holds.clear()
    this.#answeredInHold.clear()
    this.#accepted.clear()
    this.#manual.clear()
    const links = [...this.#links]
    for (const [peer, link] of links) this.#retire(peer, link)
    await Promise.all(links.map(([, link]) => link.connection.close().catch(() => undefined)))
    this.#emit()
  }

  /** Link the neighbourhood again after `pause`, with no backoff left from before it. */
  resume(): void {
    if (!this.#paused || this.#stop.signal.aborted) return
    this.#paused = false
    this.#pauseStop = new AbortController()
    this.#failures.clear()
    this.#reconcileSoon()
  }

  /** This session as a member of the mesh. */
  get #self(): string {
    return signalMember(this.#host.id, this.#host.signals.session)
  }

  /** Linked peers now (one entry per linked session). */
  list(): LogPeerInfo[] {
    return [...this.#links].map(([member, link]) => ({ peer: link.peer, session: link.session, since: link.since, reasons: this.#reasons(member, link), facts: link.facts.stats }))
      .sort((a, b) => (a.peer < b.peer ? -1 : a.peer > b.peer ? 1 : a.session < b.session ? -1 : 1))
  }

  #reasons(member: string, link: Link): string[] {
    const reasons = [...(this.#wanted.get(member) ?? [])]
    if (this.#manual.has(member) && !reasons.includes('manual')) reasons.push('manual')
    if (link.accepted && reasons.length === 0) reasons.push('accepted')
    return reasons
  }

  /**
   * Attach an already-opened direct WebRTC connection (such as a serverless out-of-band offer/answer
   * handshake via `createManualPeerOffer` / `acceptManualPeerOffer`) to the mesh. The link carries
   * facts, content, presence, and live signals immediately, stays pinned until closed or revoked by
   * the log's authority (`!isReader`), and requires no signaling server.
   */
  attach(connection: LogPeerLinkConnection, options: { readonly signal?: AbortSignal } = {}): () => Promise<void> {
    if (this.#stop.signal.aborted) throw Object.assign(new Error('LOG_PEERS_CLOSED'), { code: 'LOG_PEERS_CLOSED' })
    if (this.#paused) throw Object.assign(new Error('LOG_NETWORK_PAUSED'), { code: 'LOG_NETWORK_PAUSED' })
    if (connection.peer === this.#host.id) throw Object.assign(new Error('LOG_RTC_SELF'), { code: 'LOG_RTC_SELF' })
    if (!this.#host.isReader(connection.peer)) throw Object.assign(new Error('LOG_RTC_NOT_A_MEMBER'), { code: 'LOG_RTC_NOT_A_MEMBER' })
    const session = connection.peerSession !== null && /^[0-9a-f]{32}$/u.test(connection.peerSession)
      ? connection.peerSession
      : '0'.repeat(32)
    const member = signalMember(connection.peer, session)
    const existing = this.#links.get(member)
    if (existing !== undefined) this.#retire(member, existing)
    this.#manual.add(member)
    this.#failures.delete(member)
    this.#open(connection.peer, session, connection, false)
    const detach = async (): Promise<void> => {
      this.#manual.delete(member)
      const current = this.#links.get(member)
      if (current?.connection === connection) this.#retire(member, current)
      else await connection.close().catch(() => undefined)
    }
    if (options.signal !== undefined) {
      if (options.signal.aborted) void detach()
      else options.signal.addEventListener('abort', () => { void detach() }, { once: true })
    }
    return detach
  }

  /** The link to `peer` (to its `session`, or to the session linked longest), if one is open. */
  connection(peer: PrincipalId, session?: string): LogPeerLinkConnection | undefined {
    if (session !== undefined) return this.#links.get(signalMember(peer, session))?.connection
    return this.#linkTo(peer)?.connection
  }

  /** The longest-held link to a session of `device`. */
  #linkTo(device: PrincipalId): Link | undefined {
    let found: Link | undefined
    for (const link of this.#links.values()) if (link.peer === device && (found === undefined || link.since < found.since)) found = link
    return found
  }

  /**
   * Link `peer` beside the neighbourhood (a call's members), until `signal` aborts; resolves with
   * the link once it is open. With `session`, that session of `peer` alone (the tab in the call, as
   * its presence names it); without, each of its online sessions, resolving with the first link.
   * The peer must ask for this device too (or have room to answer).
   */
  connect(peer: PrincipalId, options: { readonly signal?: AbortSignal; readonly session?: string } = {}): Promise<LogPeerLinkConnection> {
    if (peer === this.#host.id) return Promise.reject(new Error('LOG_RTC_SELF'))
    if (this.#paused) return Promise.reject(Object.assign(new Error('LOG_NETWORK_PAUSED'), { code: 'LOG_NETWORK_PAUSED' }))
    if (!this.#host.isReader(peer)) return Promise.reject(Object.assign(new Error('LOG_RTC_NOT_A_MEMBER'), { code: 'LOG_RTC_NOT_A_MEMBER' }))
    if (options.session !== undefined && !/^[0-9a-f]{32}$/u.test(options.session)) return Promise.reject(Object.assign(new Error('LOG_RTC_SESSION_INVALID'), { code: 'LOG_RTC_SESSION_INVALID' }))
    const key = options.session === undefined ? peer : signalMember(peer, options.session)
    this.#requested.set(key, (this.#requested.get(key) ?? 0) + 1)
    const release = () => {
      const count = this.#requested.get(key) ?? 0
      if (count <= 1) this.#requested.delete(key)
      else this.#requested.set(key, count - 1)
      this.#reconcileSoon()
    }
    options.signal?.addEventListener('abort', release, { once: true })
    for (const member of [...this.#failures.keys()]) if (member === key || signalMemberDevice(member) === key) this.#failures.delete(member)
    this.#reconcileSoon()
    const open = options.session === undefined ? this.#linkTo(peer) : this.#links.get(key)
    if (open !== undefined) return Promise.resolve(open.connection)
    return new Promise((resolve, reject) => {
      const waiter = { resolve }
      let set = this.#waiters.get(key)
      if (set === undefined) this.#waiters.set(key, set = new Set())
      set.add(waiter)
      const abort = () => { set.delete(waiter); reject(options.signal?.reason ?? this.#stop.signal.reason) }
      options.signal?.addEventListener('abort', abort, { once: true })
      this.#stop.signal.addEventListener('abort', abort, { once: true })
    })
  }

  onChange(listener: (peers: readonly LogPeerInfo[]) => void): () => void {
    this.#listeners.add(listener)
    return () => { this.#listeners.delete(listener) }
  }

  /** Resolves once every link's fact protocol is idle (nothing reconciling, ingesting or sending). */
  async settled(): Promise<void> {
    for (;;) {
      await Promise.all([...this.#links.values()].map(l => l.facts.settled()))
      await new Promise(resolve => setTimeout(resolve, 0))
      if ([...this.#links.values()].every(l => !l.facts.busy)) return
    }
  }

  #emit(): void {
    const peers = this.list()
    for (const l of this.#listeners) {
      try { l(peers) } catch { /* A listener's failure is its own */ }
    }
  }

  // ── who to link ──

  #computeWanted(): Map<string, string[]> {
    // A device that may not signal (a visitor) cannot rendezvous, and a paused one dials no one: it links no one
    if (this.#paused || !this.#host.signals.canSend) return new Map()
    const device = this.#host.id
    const me = this.#self
    // Online sessions of readers, this device's other sessions included: they hold their places in
    // the ring (every member orders the same set), though this session never links them
    const online = this.#host.signals.presence.members()
      .filter(e => e.online && this.#host.isReader(e.device) && signalMember(e.device, e.session) !== me)
    const wanted = new Map<string, string[]>()
    const add = (member: string, reason: string) => {
      if (signalMemberDevice(member) === device) return
      const reasons = wanted.get(member)
      if (reasons === undefined) wanted.set(member, [reason])
      else if (!reasons.includes(reason)) reasons.push(reason)
    }
    const id = (e: LogPresenceMember) => signalMember(e.device, e.session)
    for (const key of this.#requested.keys()) {
      const peer = signalMemberDevice(key)
      if (!this.#host.isReader(peer)) continue
      for (const e of online) if (key === peer ? e.device === peer : id(e) === key) add(id(e), 'requested')
    }
    for (const member of wantedNeighbours(me, online.map(id), this.#maxNeighbours)) add(member, 'neighbour')
    const groupTopics = new Set([...this.#host.signals.joined(), ...this.#host.session.interests.joined()])
    for (const topic of groupTopics) {
      if (topic === LOG_ALL_TOPICS) continue
      const members = online.filter(e => e.topics.includes(topic)).map(id)
      if (members.length === 0) continue
      for (const member of wantedNeighbours(me, members, this.#maxGroupNeighbours)) add(member, `group:${topic}`)
    }
    // At most maxLinks: requested (0), then shared topic/signal groups (1), then background ring neighbours (2).
    // Reserve a small floor of ring neighbours so global mesh connectivity stays intact under heavy group focus.
    const isGroup = (reasons: string[]) => reasons.some(r => r.startsWith('group:'))
    const rank = (reasons: string[]) => reasons.includes('requested') ? 0 : isGroup(reasons) ? 1 : 2
    const sorted = [...wanted].sort((a, b) => rank(a[1]) - rank(b[1]) || (a[0] < b[0] ? -1 : 1))
    if (sorted.length <= this.#maxLinks) return new Map(sorted)
    const ringFloor = Math.min(2, this.#maxNeighbours, this.#maxLinks)
    const kept = sorted.slice(0, this.#maxLinks)
    const ringCount = kept.filter(([, r]) => r.includes('neighbour')).length
    if (ringCount < ringFloor) {
      const need = ringFloor - ringCount
      const extraRings = sorted.slice(this.#maxLinks).filter(([, r]) => r.includes('neighbour')).slice(0, need)
      if (extraRings.length > 0) {
        let replace = extraRings.length
        for (let i = kept.length - 1; i >= 0 && replace > 0; i--) {
          if (!kept[i]![1].includes('requested') && !kept[i]![1].includes('neighbour')) {
            kept.splice(i, 1)
            replace -= 1
          }
        }
        kept.push(...extraRings.slice(0, this.#maxLinks - kept.length))
      }
    }
    return new Map(kept)
  }

  #reconcileSoon(): void {
    if (this.#reconcileQueued || this.#stop.signal.aborted) return
    this.#reconcileQueued = true
    queueMicrotask(() => {
      this.#reconcileQueued = false
      if (!this.#stop.signal.aborted) this.#reconcile()
    })
  }

  #reconcile(): void {
    this.#wanted = this.#computeWanted()
    const now = this.#host.now()
    let recheck = Infinity
    for (const [peer, link] of [...this.#links]) {
      // The log no longer lets it read: drop the link at once
      if (!this.#host.isReader(link.peer)) { this.#letGo(peer, link); continue }
      // A guest's sign-in ends with no authority change: look again then
      const until = this.#host.linkValidUntil?.(link.peer) ?? null
      if (until !== null && until >= now && Number.isFinite(until)) recheck = Math.min(recheck, until - now)
      if (this.#wanted.has(peer) || this.#manual.has(peer)) { link.unwantedSince = null; continue }
      // A link this device no longer wants (the ring moved as members came and went): close it once
      // it stayed unwanted a while. A link the peer dialed is the peer's to close first: it waits
      // three times as long here (both ends answered each other's dials, or only the peer asks).
      link.unwantedSince ??= now
      const due = link.unwantedSince + this.#lingerMs * (link.accepted ? 3 : 1)
      if (due <= now) this.#retire(peer, link)
      else recheck = Math.min(recheck, due - now)
    }
    // Over capacity: drop links this device does not want, whoever dialed them
    if (this.#links.size > this.#maxLinks) {
      for (const [peer, link] of [...this.#links]) {
        if (this.#links.size <= this.#maxLinks) break
        if (!this.#wanted.has(peer) && !this.#manual.has(peer)) this.#retire(peer, link)
      }
    }
    if (recheck !== Infinity) this.#recheckIn(recheck)
    for (const peer of this.#dialOrder()) this.#enqueue(peer)
    this.#pump()
    this.#emit()
  }

  /**
   * Wanted peers in the order to dial them: asked-for peers first, then by ring distance from this
   * device, so that each pair dials each other at about the same time (rather than every device
   * dialing the same lowest keys first).
   */
  #dialOrder(): string[] {
    const me = this.#self
    const ring = [...new Set([...this.#wanted.keys(), me])].sort()
    const at = ring.indexOf(me)
    const n = ring.length
    const distance = (peer: string) => {
      const d = Math.abs(ring.indexOf(peer) - at)
      return Math.min(d, n - d)
    }
    const requested = (peer: string) => (this.#wanted.get(peer)?.includes('requested') === true ? 0 : 1)
    return [...this.#wanted.keys()].sort((a, b) => requested(a) - requested(b) || distance(a) - distance(b) || (a < b ? -1 : 1))
  }

  #recheck: ReturnType<typeof setTimeout> | null = null
  #recheckAt = Infinity

  /** Reconcile again in `ms` (an earlier recheck already set stands; a later one is brought forward). */
  #recheckIn(ms: number): void {
    if (this.#stop.signal.aborted) return
    const at = this.#host.now() + ms
    if (this.#recheck !== null) {
      if (this.#recheckAt <= at) return
      clearTimeout(this.#recheck)
    }
    this.#recheckAt = at
    this.#recheck = setTimeout(() => { this.#recheck = null; this.#recheckAt = Infinity; this.#reconcileSoon() }, ms + 1)
    ;(this.#recheck as { unref?: () => void }).unref?.()
  }

  #enqueue(peer: string): void {
    if (this.#links.has(peer) || this.#dialing.has(peer) || this.#holds.has(peer) || this.#queue.includes(peer)) return
    this.#queue.push(peer)
  }

  #pump(): void {
    while (this.#inFlight < this.#concurrency && this.#queue.length > 0) {
      const peer = this.#queue.shift()!
      if (!this.#wanted.has(peer) || this.#links.has(peer) || this.#dialing.has(peer)) continue
      void this.#dial(peer)
    }
  }

  // ── dialing ──

  /** Answer a peer's rendezvous hello at once when it is a reader and there is room (it wants this device). */
  #listenForDials(): void {
    void (async () => {
      try {
        for await (const s of this.#host.signals.subscribe({ topics: [LOG_RTC_SIGNAL_TOPIC], signal: this.#stop.signal })) this.#heardDial(s)
      } catch { /* The session closed */ }
    })()
  }

  #heardDial(s: LogSignal): void {
    const body = (s.payload as { body?: { kind?: unknown }; peerNonce?: unknown; peerSession?: unknown } | null)
    if (body?.body?.kind !== 'hello' || body.peerNonce !== null || this.#paused || !this.#host.signals.canSend) return
    // The hello dials another session of this device (the relay hands each of them the frame)
    if (body.peerSession !== undefined && body.peerSession !== this.#host.signals.session) return
    if (s.authorId === this.#host.id || !this.#host.isReader(s.authorId)) return
    const peer = signalMember(s.authorId, s.session)
    if (this.#links.has(peer) || this.#dialing.has(peer)) return
    if (!this.#wanted.has(peer) && this.#links.size + this.#dialing.size >= this.#maxLinks) return
    // Negotiations in flight are bounded too (the peer's hellos keep coming: it is answered later)
    if (this.#dialing.size >= this.#concurrency * 2) return
    // A peer held after a failure is answered once per hold: an answer is itself a dial, whose
    // hello the peer answers in turn, so answering every hello of a pair whose links always fail
    // (no WebRTC, ICE that never connects) would ping-pong rendezvous through the relay unthrottled
    if (this.#holds.has(peer)) {
      if (this.#answeredInHold.has(peer)) return
      this.#answeredInHold.add(peer)
    }
    this.#accepted.add(peer)
    void this.#dial(peer, true)
  }

  /** Dials started (this device's own, and in answer to a peer's hello) and dials that failed. */
  readonly #diag = { dials: 0, answered: 0, failed: 0 }

  diagnostics(): { readonly dials: number; readonly answered: number; readonly failed: number } {
    return { ...this.#diag }
  }

  async #dial(peer: string, answering = false): Promise<void> {
    const device = signalMemberDevice(peer)
    const session = peer.slice(device.length + 1)
    if (answering) this.#diag.answered += 1
    else this.#diag.dials += 1
    this.#dialing.add(peer)
    if (!answering) this.#inFlight += 1
    const stop = new AbortController()
    const paused = this.#pauseStop.signal
    const signal = AbortSignal.any([stop.signal, this.#stop.signal, paused])
    try {
      const connection = await this.#host.connect(device, session, signal)
      if (this.#stop.signal.aborted || paused.aborted || this.#links.has(peer)) { await connection.close(); return }
      this.#failures.delete(peer)
      this.#open(device, session, connection, answering)
    } catch (error) {
      if (this.#stop.signal.aborted || paused.aborted) return
      this.#diag.failed += 1
      // The peer restarted its side: its next hello starts a fresh attempt here (`#heardDial`)
      if ((error as { code?: unknown } | null)?.code !== 'LOG_RTC_PEER_RESTARTED') this.#hold(peer)
      else this.#reconcileSoon()
    } finally {
      this.#dialing.delete(peer)
      if (!answering) this.#inFlight -= 1
      this.#pump()
    }
  }

  /** After a failed dial or a closed link: wait (jittered, doubling), then dial again if still wanted. */
  #hold(peer: string, minimumMs = 0): void {
    if (this.#holds.has(peer) || this.#stop.signal.aborted) return
    const failures = (this.#failures.get(peer) ?? 0) + 1
    this.#failures.set(peer, failures)
    const delay = Math.max(minimumMs, backoffMs(failures - 1, { baseMs: this.#retryBase, maxMs: this.#retryMax, jitter: 0.25 }))
    const timer = setTimeout(() => {
      this.#holds.delete(peer)
      this.#answeredInHold.delete(peer)
      this.#reconcileSoon()
    }, delay)
    ;(timer as { unref?: () => void }).unref?.()
    this.#holds.set(peer, timer)
  }

  #open(device: PrincipalId, session: string, connection: LogPeerLinkConnection, accepted: boolean): void {
    const host = this.#host
    const peer = signalMember(device, session)
    const stop = new AbortController()
    const signal = AbortSignal.any([stop.signal, connection.signal, this.#stop.signal])
    const cuts = new Map<LogImportCutSource, LogImportCutBridge>()
    const facts = new PeerFactLink({
      session: host.session,
      lane: connection.facts,
      peerMayRead: domain => host.peerMayRead(device, domain),
      selfReads: domain => host.selfReads(domain),
      initiator: host.id < device,
      signal,
      peer: device,
      onPresence: frames => { for (const frame of frames) void host.signals.receiveFromLink(frame, device, session) },
      // Each attached source verifies the cut itself; one it refuses is no violation (it may be older)
      onImportCut: async payload => {
        for (const bridge of [...cuts.values()]) {
          try { await bridge.onImportCut(payload) } catch { /* The source's own failure */ }
        }
      },
      // A peer that sends invalid facts or breaks the protocol loses its link for a while: the hold
      // is taken with the penalty before the link is retired (`#closed` would otherwise hold it for
      // the first step of the backoff only, as the successful dial cleared its failures), and also
      // when this device does not want the link (the peer dialed): its hellos are then answered
      // once per hold, not at once. If it was this device that failed, the link ends without the penalty
      onViolation: error => {
        if (hostFaultIn(error) === null) this.#failures.set(peer, Math.max(this.#failures.get(peer) ?? 0, VIOLATION_FAILURES))
        this.#hold(peer)
        const held = this.#links.get(peer)
        if (held !== undefined) this.#retire(peer, held)
      },
    })
    const detach = host.signals.attachRoute({
      peer: device,
      session,
      trySend: async frame => frame.byteLength <= PEER_LIVE_MESSAGE_LIMITS.frameBytes && !signal.aborted && await connection.live.trySend(frame, { signal }),
    })
    const link: Link = { peer: device, session, connection, facts, since: host.now(), stop, detach, accepted, cuts, unwantedSince: null }
    this.#links.set(peer, link)
    // A guest linked for its sign-in's window: the link is looked at again when it ends
    const until = host.linkValidUntil?.(device) ?? null
    if (until !== null && Number.isFinite(until) && until >= link.since) this.#recheckIn(until - link.since)
    signal.addEventListener('abort', () => this.#closed(peer, link), { once: true })
    void (async () => {
      try {
        for await (const frame of connection.live.frames(signal)) void host.signals.receiveFromLink(frame, device, session)
      } catch { /* The link closed */ }
      stop.abort()
    })()
    facts.start()
    facts.sendPresence(host.signals.presence.frames())
    for (const [source, options] of this.#cutSources) this.#bridgeCuts(link, source, options)
    for (const key of [device, peer]) {
      for (const waiter of this.#waiters.get(key) ?? []) waiter.resolve(connection)
      this.#waiters.delete(key)
    }
    this.#emit()
  }

  #retire(peer: string, link: Link): void {
    this.#end(link)
    this.#closed(peer, link)
  }

  #end(link: Link): void {
    link.stop.abort()
    void link.connection.close().catch(() => undefined)
  }

  /**
   * End the link to a peer the log no longer lets read. It is no link of this device from now on; the connection stays for a moment, to
   * tell the peer by which entry it is out: without a service nobody else would. An entry the service is still being asked about follows when it is given out.
   */
  #letGo(peer: string, link: Link): void {
    const { session } = this.#host, tell = (): void => link.facts.sayLast(session.lastReadBy(link.peer))
    if (session.lastReadBy(link.peer).length === 0) return this.#retire(peer, link)
    tell()
    const over = new AbortController(), quiet = session.onPeerFacts(event => { if (event.domain === AUTHORITY_DOMAIN && !this.#host.isReader(link.peer)) tell() })
    const end = (): void => { over.abort(); clearTimeout(timer); quiet(); this.#end(link) }
    const timer = setTimeout(end, LAST_WORD_MS)
    ;(timer as { unref?: () => void }).unref?.()
    for (const signal of [this.#stop.signal, this.#pauseStop.signal, link.connection.signal]) signal.addEventListener('abort', end, { once: true, signal: over.signal })
    this.#closed(peer, link, false)
  }

  #closed(peer: string, link: Link, end = true): void {
    if (this.#links.get(peer) !== link) return
    this.#links.delete(peer)
    this.#accepted.delete(peer)
    this.#manual.delete(peer)
    link.detach()
    for (const bridge of link.cuts.values()) bridge.detach()
    link.cuts.clear()
    if (end) this.#end(link)
    if (!this.#stop.signal.aborted) {
      // Redial while still wanted, after a short jittered wait
      if (this.#wanted.has(peer)) this.#hold(peer)
      this.#reconcileSoon()
    }
    this.#emit()
  }

  async close(): Promise<void> {
    if (this.#stop.signal.aborted) return
    // Taken before stopping, which ends each link (`#closed`): the close waits for every connection
    // to close, which first sends what it holds (this session's offline presence; bounded by the
    // transport, `WEBRTC_CLOSE_FLUSH_MS`)
    const links = [...this.#links]
    this.#stop.abort(new Error('LOG_PEERS_CLOSED'))
    for (const off of this.#unsubscribe) off()
    if (this.#recheck !== null) clearTimeout(this.#recheck)
    for (const timer of this.#holds.values()) clearTimeout(timer)
    this.#holds.clear()
    this.#answeredInHold.clear()
    this.#links.clear()
    for (const [, link] of links) {
      link.detach()
      for (const bridge of link.cuts.values()) bridge.detach()
      link.cuts.clear()
      link.stop.abort()
    }
    this.#cutSources.clear()
    await Promise.all(links.map(([, link]) => link.connection.close().catch(() => undefined)))
    this.#emit()
  }
}

function bounded(value: number, min: number, max: number, name: string): number {
  if (!Number.isSafeInteger(value) || value < min || value > max) throw new Error(`LOG_PEERS_OPTION_INVALID: ${name} must be an integer in [${min}, ${max}]`)
  return value
}
