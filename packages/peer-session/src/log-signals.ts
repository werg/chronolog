/**
 * Live signals and presence of a page log on the peer fabric.
 *
 * Every signal is one signed frame (`log-signal-frame.ts`). A frame goes over the `live` lanes of
 * linked members first; members a sender cannot reach over links get it from the log service's
 * relay, which carries the same signed frame and is trusted with nothing (a receiver verifies the
 * frame whatever path it came by, and ignores who relayed it).
 *
 * Topics are groups: a member joins a topic (`join`, or by subscribing to it; subscribing to every
 * topic joins `*`) and its presence says so. A frame of a topic goes only to the members that
 * joined it: over links among them (a member forwards a frame it got from a link to its other
 * links in the group, once), and through the relay, addressed to each one no link reaches. The
 * mesh also links a group's members directly, so the group's traffic stays among them.
 *
 * Presence is one signed, latest-value-per-device state with a TTL on the reserved topic
 * `chronolog:presence`: online, an optional user-defined JSON value (at most 1 KiB), the topics
 * joined, and the links held. A newly linked neighbour gets the current set when the link opens.
 * The mesh discovers online readers from it; there is no other heartbeat.
 *
 * A device can run several sessions at once (browser tabs, CLI processes), each with its own
 * signal session and links but the device's one key. The fabric's members are sessions
 * (`signalMember`): links, routes, reach and the link digests presence publishes are per session,
 * so every session of a device is linked and reached on its own. Presence still lists one entry
 * per device (`entries`), merged over its sessions; `members` lists the sessions.
 *
 * A device's sessions never link each other, and the relay never hands a device its own frames.
 * Sessions of one browser profile (tabs) or one process (threads) hear each other on a local
 * `BroadcastChannel` instead (`LogSignalSiblings`): each session posts its own frames there, and a
 * session takes a sibling's frame as from anyone else (`via: 'tab'`), checked the same way and
 * never forwarded to its links. A newly opened session asks its siblings for their presence. Like
 * every signal, none of this is stored.
 *
 * A paused session (`setPaused`, `app.network.pause()`) sends nothing to links or the relay: its
 * frames reach its sibling sessions alone. Resuming announces its presence again.
 */
import { bytesToHex } from '@chronolog/canonical'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import {
  LOG_SIGNAL_MAX_SKEW_MS, LOG_SIGNAL_MAX_TTL_MS, LogSignalFrameError, checkLogSignalFrame, decodeLogSignalFrame, signLogSignalFrame, signalRecipientDigest,
  type DecodedLogSignalFrame, type LogSignalBody, type LogSignalFrame,
} from './log-signal-frame.js'

/** The live-signal topic page-log WebRTC signalling uses (the rendezvous: always through the relay). */
export const LOG_RTC_SIGNAL_TOPIC = 'rtc'
/** The reserved presence topic. */
export const LOG_PRESENCE_TOPIC = 'chronolog:presence'
/** Topics under this prefix are the fabric's own: applications cannot send on them. */
export const LOG_RESERVED_TOPIC_PREFIX = 'chronolog:'
/** Joining this topic receives every topic. */
export const LOG_ALL_TOPICS = '*'
export const DEFAULT_SIGNAL_TTL_MS = 30_000
export const DEFAULT_PRESENCE_TTL_MS = 30_000

/** How long presence waits for a burst of link changes to settle before it republishes them. */
export const PRESENCE_LINKS_COALESCE_MS = 2_000
export const MAX_PRESENCE_STATE_BYTES = 1024
const MAX_PRESENCE_TOPICS = 64
const MAX_PRESENCE_LINKS = 64
/** Above this many unreachable group members, a sender's relay copy is one broadcast instead of one per member. */
const MAX_ADDRESSED_RELAY_COPIES = 16
const MAX_REMEMBERED_FRAMES = 100_000
const LINK_DIGEST_CHARS = 16
const MAX_PARKED_FRAMES = 256
/**
 * Frames a forwarder held back from one neighbour because that neighbour's presence declared a link
 * covering it (`#route`), kept until the declaration changes; and how long one is kept at most.
 */
const MAX_HELD_BACK_PER_LINK = 64
const HELD_BACK_MS = 60_000

export interface LogSignal {
  readonly topic: string
  readonly payload: unknown
  /** The sending device's key: the frame's verified signer. */
  readonly authorId: string
  /** The sending session of that device (signed with the frame). */
  readonly session: string
  readonly sentAtMs: number
  /** How the frame reached this session: a link (`peer`), the service relay, or another session of this device on this machine (`tab`). */
  readonly via: 'peer' | 'relay' | 'tab'
}

export interface LogSignalSendOptions {
  /** One recipient's device key: the frame goes to it alone (over links to its sessions, else the relay, which hands it to each). */
  readonly to?: string | null
  readonly stream?: { readonly target?: string }
  readonly signal?: AbortSignal
  /** How long the frame lives (default 30 s, at most 120 s). */
  readonly ttlMs?: number
}

export interface LogSignalDiagnostics {
  readonly sent: number
  /** Application signals delivered to this session's subscribers (`viaPeer` + `viaRelay` + `viaTab`). */
  readonly delivered: number
  /** WebRTC rendezvous messages received (`rtc`). */
  readonly rendezvous: number
  readonly viaPeer: number
  readonly viaRelay: number
  /** Delivered from another session of this device on this machine (`LogSignalSiblings`). */
  readonly viaTab: number
  readonly forwarded: number
  readonly relayed: number
  readonly dropped: {
    readonly invalid: number
    readonly forged: number
    readonly duplicate: number
    readonly expired: number
    readonly unauthorized: number
    readonly undecryptable: number
    readonly notJoined: number
    readonly notForMe: number
  }
}

/** One device's presence as last published. */
export interface LogPresenceEntry {
  readonly device: string
  readonly online: boolean
  /** The device's user-defined state (JSON, at most 1 KiB), or null. */
  readonly state: unknown
  /** Signal topics the device joined (`*`: every topic). */
  readonly topics: readonly string[]
  /** First 16 hex characters of the SHA-256 of each linked member's key and session (`linkDigestOf`). */
  readonly links: readonly string[]
  readonly issuedAtMs: number
  readonly expiresAtMs: number
}

/** One session's presence (`LogPresence.members`): a device's entry is these merged. */
export interface LogPresenceMember extends LogPresenceEntry {
  readonly session: string
}

/** What the fabric needs from its session. */
export interface LogSignalsHost {
  readonly logId: string
  readonly publicKeyHex: string
  readonly signingSeed: Uint8Array
  readonly lifetime: AbortSignal
  now(): number
  /** Whether `author` may send signals on this log (a reader, or a guest where guests write). */
  mayUseSignals(author: string): boolean
  /** Whether `device` reads the log (the mesh links readers). */
  isReader(device: string): boolean
  seal(topic: string, text: string): Promise<LogSignalBody>
  open(topic: string, body: LogSignalBody): Promise<string | null>
  /** Hand a frame to the service relay (`to`: one recipient's key, or null for every reader). */
  relay(topic: string, frame: Uint8Array, to: string | null): Promise<void>
  /** The relay loop must run (someone listens). */
  wakeRelay(): void
}

/**
 * A channel among the sessions of one device on one machine: the tabs of a browser profile, or the
 * threads of a process (`BroadcastChannel`, which a session's own posts do not reach). Never the
 * network: what goes here stays on the machine.
 */
export interface LogSignalSiblings {
  postMessage(message: unknown): void
  close(): void
  onmessage: ((event: { readonly data: unknown }) => void) | null
}

/** Make the sibling channel named `name`, or null where there is none. */
export type LogSignalSiblingsFactory = (name: string) => LogSignalSiblings | null

/** The platform's `BroadcastChannel` (browsers, Node, Deno, workers), unreferenced so it never keeps a process alive. */
export function broadcastSiblings(name: string): LogSignalSiblings | null {
  const Channel = (globalThis as { BroadcastChannel?: new (name: string) => LogSignalSiblings & { unref?: () => void } }).BroadcastChannel
  if (Channel === undefined) return null
  const channel = new Channel(name)
  channel.unref?.()
  return channel
}

/** The sibling channel of a device's sessions of a log: named by the log and a digest of the device key. */
export function siblingChannelName(logId: string, publicKeyHex: string): string {
  return `chronolog-signals:${logId}:${signalRecipientDigest(publicKeyHex)}`
}

/** Where a frame came from: a link to a member (`signalMember`), the service relay, or a sibling session. */
type FrameSource = { readonly link: string } | 'relay' | 'tab'

/** A link's live lane as signals see it: to one session of the peer's device. */
export interface LogSignalRoute {
  readonly peer: string
  readonly session: string
  trySend(frame: Uint8Array): Promise<boolean>
}

/**
 * The fabric's name for one session of a device: links, routes and reach are per session, since
 * every session (a tab, a process) runs its own connections under the device's one key.
 */
export function signalMember(device: string, session: string): string {
  return `${device}:${session}`
}

/** The device of a member (`signalMember`). */
export function signalMemberDevice(member: string): string {
  const at = member.indexOf(':')
  return at < 0 ? member : member.slice(0, at)
}

/** The session of a member (`signalMember`). */
function memberSession(member: string): string {
  return member.slice(member.indexOf(':') + 1)
}

interface Subscriber {
  readonly topics: ReadonlySet<string> | null
  push(signal: LogSignal): void
}

type Mutable<T> = { -readonly [K in keyof T]: T[K] extends object ? Mutable<T[K]> : T[K] }

/** The signal and presence engine behind `app.signals` and `app.presence`. */
export class LogSignals {
  readonly #host: LogSignalsHost
  readonly #session = bytesToHex(crypto.getRandomValues(new Uint8Array(16)))
  readonly #selfDigest: string
  #seq = 0
  readonly #seen = new Map<string, number>()
  readonly #subscribers = new Set<Subscriber>()
  readonly #joins = new Map<string, number>()
  readonly #routes = new Map<string, LogSignalRoute>()
  readonly #routeDigests = new Map<string, string>()
  /**
   * Per neighbour (`signalMember`): frames skipped for it on the strength of links its presence
   * declared (`claimed`: the declared link digests that covered it), until its presence drops them.
   */
  readonly #heldBack = new Map<string, { readonly bytes: Uint8Array; readonly claimed: readonly string[]; readonly untilMs: number }[]>()
  readonly #diag: Mutable<LogSignalDiagnostics> = {
    sent: 0, delivered: 0, rendezvous: 0, viaPeer: 0, viaRelay: 0, viaTab: 0, forwarded: 0, relayed: 0,
    dropped: { invalid: 0, forged: 0, duplicate: 0, expired: 0, unauthorized: 0, undecryptable: 0, notJoined: 0, notForMe: 0 },
  }
  readonly presence: LogPresence
  readonly #siblings: LogSignalSiblings | null
  #paused = false

  /** `siblings`: the channel to this device's other sessions on this machine (default `broadcastSiblings`; null: none). */
  constructor(host: LogSignalsHost, options: { readonly presenceTtlMs?: number; readonly siblings?: LogSignalSiblingsFactory | null } = {}) {
    this.#host = host
    this.#selfDigest = signalRecipientDigest(host.publicKeyHex)
    this.presence = new LogPresence(this, host, options.presenceTtlMs ?? DEFAULT_PRESENCE_TTL_MS)
    const siblings = options.siblings === undefined ? broadcastSiblings : options.siblings
    this.#siblings = host.lifetime.aborted || siblings === null ? null : siblings(siblingChannelName(host.logId, host.publicKeyHex))
    if (this.#siblings !== null) {
      const channel = this.#siblings
      channel.onmessage = event => this.#fromSibling(event.data)
      host.lifetime.addEventListener('abort', () => { channel.onmessage = null; channel.close() }, { once: true })
      // A session that opens asks the device's other sessions for their presence
      channel.postMessage({ v: 1, hello: this.#session })
    }
  }

  get session(): string { return this.#session }

  /** Whether this session's frames stay off the network (`setPaused`). */
  get paused(): boolean { return this.#paused }

  /**
   * Stop (true) or resume sending to links and the relay. While paused, this session's frames reach
   * its sibling sessions alone; resuming announces its presence again through the relay, since the
   * others may have let it lapse.
   */
  setPaused(paused: boolean): void {
    if (this.#paused === paused) return
    this.#paused = paused
    if (!paused) this.presence.announce()
  }

  /** A sibling session's message: its own frame, or a newly opened session asking for presence. */
  #fromSibling(data: unknown): void {
    const message = data as { v?: unknown; f?: unknown; hello?: unknown } | null
    if (message === null || typeof message !== 'object' || message.v !== 1) { this.#diag.dropped.invalid += 1; return }
    if (typeof message.hello === 'string') {
      const frame = this.presence.lastFrame()
      if (frame !== null) this.#siblings?.postMessage({ v: 1, f: frame.bytes })
      return
    }
    if (!(message.f instanceof Uint8Array)) { this.#diag.dropped.invalid += 1; return }
    void this.#receive(message.f, 'tab').catch(() => undefined)
  }

  /** This session's own frame to its siblings: broadcast and presence frames, and frames addressed to this device. */
  #toSiblings(frame: LogSignalFrame): void {
    if (this.#siblings === null || frame.topic === LOG_RTC_SIGNAL_TOPIC) return
    if (frame.to !== null && frame.to !== this.#selfDigest) return
    try { this.#siblings.postMessage({ v: 1, f: frame.bytes }) } catch { /* A closed channel: the session is closing */ }
  }

  /**
   * Whether this device may send signals (a reader, or a guest where anyone may write). One that may
   * not (a visitor on a page it only reads) signs and sends nothing: it would only be refused.
   */
  get canSend(): boolean {
    return this.#host.mayUseSignals(this.#host.publicKeyHex)
  }

  /** Whether anything listens (subscribers, joins or presence): the relay loop runs while so. */
  get listening(): boolean {
    return this.#subscribers.size > 0 || this.#joins.size > 0 || this.presence.active
  }

  diagnostics(): LogSignalDiagnostics {
    return structuredClone(this.#diag)
  }

  /** Topics this device joined (reserved topics excluded). */
  joined(): string[] {
    return [...this.#joins.keys()].sort()
  }

  isJoined(topic: string): boolean {
    return this.#joins.has(topic) || (this.#joins.has(LOG_ALL_TOPICS) && !topic.startsWith(LOG_RESERVED_TOPIC_PREFIX) && topic !== LOG_RTC_SIGNAL_TOPIC)
  }

  /** Join a topic's group (counted: each join needs its own leave). Returns the leave. */
  join(topic: string): () => void {
    if (topic !== LOG_ALL_TOPICS) assertAppTopic(topic)
    const before = this.#joins.size
    this.#joins.set(topic, (this.#joins.get(topic) ?? 0) + 1)
    if (this.#joins.size !== before) this.presence.changed()
    this.#host.wakeRelay()
    let left = false
    return () => {
      if (left) return
      left = true
      this.leave(topic)
    }
  }

  /** Leave a topic's group once. */
  leave(topic: string): void {
    const count = this.#joins.get(topic)
    if (count === undefined) return
    if (count > 1) this.#joins.set(topic, count - 1)
    else { this.#joins.delete(topic); this.presence.changed() }
  }

  /** The mesh attaches a link's live lane (to one session of the peer); returns the detach. */
  attachRoute(route: LogSignalRoute): () => void {
    const member = signalMember(route.peer, route.session)
    const digest = memberDigest(route.peer, route.session)
    this.#routes.set(member, route)
    this.#routeDigests.set(digest, member)
    this.presence.linksChanged()
    return () => {
      if (this.#routes.get(member) !== route) return
      this.#routes.delete(member)
      this.#routeDigests.delete(digest)
      this.#heldBack.delete(member)
      this.presence.linksChanged()
    }
  }

  /** Digests of the linked members (key and session), as presence publishes them. */
  linkDigests(): string[] {
    return [...this.#routeDigests.keys()].sort()
  }

  // ── sending ──

  async send(topic: string, payload: unknown, options: LogSignalSendOptions = {}): Promise<{ readonly seq: number }> {
    options.signal?.throwIfAborted()
    if (topic !== LOG_RTC_SIGNAL_TOPIC) assertAppTopic(topic)
    if (!this.canSend) throw new LogSignalFrameError('SIGNAL_UNAUTHORIZED')
    const to = options.to ?? options.stream?.target ?? null
    const frame = await this.#sign(topic, payload, to, options.ttlMs ?? DEFAULT_SIGNAL_TTL_MS)
    this.#toSiblings(frame)
    if (!this.#paused) await this.#route(frame, null, to)
    return { seq: frame.seq }
  }

  /**
   * Sign and route a frame on a reserved topic (presence). `announce`: the relay carries it to every
   * reader even if no member is known online (this device's first presence in the session).
   */
  async sendReserved(topic: string, payload: unknown, ttlMs: number, options: { readonly announce?: boolean } = {}): Promise<LogSignalFrame> {
    // A visitor's presence would only be refused: it publishes none (the refresh tries again once it may)
    if (!this.canSend) throw new LogSignalFrameError('SIGNAL_UNAUTHORIZED')
    const frame = await this.#sign(topic, payload, null, ttlMs)
    // Remembered as seen: an echo from a neighbour is a duplicate
    this.#remember(frame)
    this.#toSiblings(frame)
    if (!this.#paused) await this.#route(frame, null, null, options.announce === true)
    return frame
  }

  async #sign(topic: string, payload: unknown, to: string | null, ttlMs: number): Promise<LogSignalFrame> {
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > LOG_SIGNAL_MAX_TTL_MS) throw new LogSignalFrameError('SIGNAL_TTL_INVALID')
    if (to !== null && !/^[0-9a-f]{64,4000}$/u.test(to)) throw new LogSignalFrameError('SIGNAL_RECIPIENT_INVALID')
    const body = await this.#host.seal(topic, encodeLogWire(payload ?? null))
    const issuedAtMs = this.#host.now()
    const frame = signLogSignalFrame(this.#host.signingSeed, {
      logId: this.#host.logId, author: this.#host.publicKeyHex, session: this.#session, seq: ++this.#seq,
      issuedAtMs, expiresAtMs: issuedAtMs + ttlMs, topic, to: to === null ? null : signalRecipientDigest(to), body,
    })
    this.#diag.sent += 1
    return frame
  }

  /**
   * Route a frame: this device's own (`from` null) or one a link gave it (`from`: that link's
   * member). `toKey` is the recipient's full key when this device sends an addressed frame.
   */
  async #route(frame: LogSignalFrame, from: string | null, toKey: string | null, announce = false): Promise<void> {
    // The rendezvous bootstraps links: always the relay, always addressed
    if (frame.topic === LOG_RTC_SIGNAL_TOPIC) {
      if (from === null) await this.#relay(frame, toKey)
      return
    }
    if (frame.to !== null) {
      // Addressed frames are not forwarded: over the links to the recipient's sessions, else the
      // relay, which hands it to every session of the device (each drops a second copy)
      if (from !== null || toKey === null) return
      const sent = new Set<string>()
      await Promise.all([...this.#routes].filter(([, route]) => route.peer === toKey).map(async ([member, route]) => {
        if (await route.trySend(frame.bytes).catch(() => false)) sent.add(member)
      }))
      if (sent.size > 0 && this.presence.members().every(e => e.device !== toKey || !e.online || sent.has(signalMember(e.device, e.session)))) return
      // A link took it: the device has the frame, and the relay copy for its other sessions is
      // best effort. A relay that is down (the host stopped) does not fail the send, since one of
      // those sessions may be presence that has not lapsed yet (a session that closed with its links)
      if (sent.size > 0) { await this.#relay(frame, toKey).catch(() => undefined); return }
      await this.#relay(frame, toKey)
      return
    }
    const recipients = this.#recipients(frame.topic)
    const presence = frame.topic === LOG_PRESENCE_TOPIC
    // A frame from a link skips a neighbour linked to its author's session or to the link it came
    // over (per that neighbour's presence): the author sends its own frame to every link, and a
    // forwarder to every link this rule leaves it, so the neighbour hears it from them instead.
    // That presence may declare a link that has just closed: the frame is held back, and sent once
    // the neighbour's presence no longer declares it (`presenceUpdated`).
    // Never to the author's own device: its sessions do not take each other's frames
    const covered = from === null ? null : new Set([memberDigest(frame.author, frame.session), ...memberDigests(from)])
    for (const [member, route] of this.#routes) {
      if (member === from || route.peer === frame.author || (!presence && !recipients.has(member))) continue
      const claimed = covered === null ? [] : (this.presence.member(route.peer, route.session)?.links ?? []).filter(d => covered.has(d))
      if (claimed.length > 0) { this.#holdBack(member, frame, claimed); continue }
      if (from !== null) this.#diag.forwarded += 1
      void route.trySend(frame.bytes).catch(() => false)
    }
    if (from !== null) return
    // This device's own presence: the relay carries it when it announces this session, and while
    // an online member is out of the links' reach (a newcomer hears the others answer its
    // announcement; a member alone sends nothing between)
    if (presence) {
      if (announce || this.#unreachable(recipients).length > 0) await this.#relay(frame, null)
      return
    }
    // This device's own frame: the relay carries it to the members no link reaches
    if (this.#routes.size === 0 || !this.presence.active) {
      await this.#relay(frame, null)
      return
    }
    // One relay copy per device: the relay hands an addressed frame to each of its sessions
    const unreachable = [...new Set(this.#unreachable(recipients).map(signalMemberDevice))]
    if (unreachable.length === 0) return
    if (unreachable.length > MAX_ADDRESSED_RELAY_COPIES) {
      await this.#relay(frame, null)
      return
    }
    await Promise.all(unreachable.map(device => this.#relay(frame, device)))
  }

  #holdBack(member: string, frame: LogSignalFrame, claimed: readonly string[]): void {
    const now = this.#host.now()
    const held = (this.#heldBack.get(member) ?? []).filter(h => h.untilMs > now)
    if (held.length >= MAX_HELD_BACK_PER_LINK) held.shift()
    held.push({ bytes: frame.bytes, claimed, untilMs: Math.min(frame.expiresAtMs, now + HELD_BACK_MS) })
    this.#heldBack.set(member, held)
  }

  /**
   * A neighbour's presence changed (`LogPresence.ingest`): the frames held back from it on account
   * of a link it no longer declares go to it now (it drops any it heard meanwhile as duplicates).
   */
  presenceUpdated(member: string): void {
    const held = this.#heldBack.get(member)
    if (held === undefined) return
    const route = this.#routes.get(member)
    if (route === undefined) { this.#heldBack.delete(member); return }
    const links = new Set(this.presence.member(route.peer, route.session)?.links ?? [])
    const now = this.#host.now()
    const kept = held.filter(h => h.untilMs > now && h.claimed.some(d => links.has(d)))
    for (const h of held) {
      if (h.untilMs <= now || kept.includes(h)) continue
      this.#diag.forwarded += 1
      void route.trySend(h.bytes).catch(() => false)
    }
    if (kept.length > 0) this.#heldBack.set(member, kept)
    else this.#heldBack.delete(member)
  }

  async #relay(frame: LogSignalFrame, to: string | null): Promise<void> {
    this.#diag.relayed += 1
    await this.#host.relay(frame.topic, frame.bytes, to)
  }

  /** Online sessions (per presence) in a topic's group, other than this device's (`signalMember`s). */
  #recipients(topic: string): Set<string> {
    const out = new Set<string>()
    const all = topic === LOG_PRESENCE_TOPIC
    for (const entry of this.presence.members()) {
      if (entry.device === this.#host.publicKeyHex || !entry.online) continue
      if (all || entry.topics.includes(topic) || entry.topics.includes(LOG_ALL_TOPICS)) out.add(signalMember(entry.device, entry.session))
    }
    return out
  }

  /**
   * Recipients no chain of links among the group reaches from this device: each member forwards a
   * frame from a link to its own links in the group, so the reach is a walk over the links each
   * member's presence declares (this device's own links as they are now). A session is reached
   * only by a link to it: another session of its device being linked does not count.
   */
  #unreachable(recipients: ReadonlySet<string>): string[] {
    const byDigest = new Map<string, string[]>()
    const add = (digest: string, member: string) => {
      const list = byDigest.get(digest)
      if (list === undefined) byDigest.set(digest, [member])
      else list.push(member)
    }
    for (const member of recipients) {
      const device = signalMemberDevice(member)
      add(memberDigest(device, memberSession(member)), member)
      // A member running an earlier release declares a link by the device key alone
      add(linkDigest(device), member)
    }
    const reached = new Set<string>()
    const queue: string[] = []
    for (const member of this.#routes.keys()) if (recipients.has(member)) { reached.add(member); queue.push(member) }
    while (queue.length > 0) {
      const member = queue.shift()!
      for (const digest of this.presence.member(signalMemberDevice(member), memberSession(member))?.links ?? []) {
        for (const next of byDigest.get(digest) ?? []) if (!reached.has(next)) { reached.add(next); queue.push(next) }
      }
    }
    return [...recipients].filter(member => !reached.has(member))
  }

  // ── receiving ──

  /** A frame from a link's live lane (or a presence snapshot): the link goes to `peer`'s `session`. */
  receiveFromLink(bytes: Uint8Array, peer: string, session: string): Promise<boolean> {
    return this.#receive(bytes, { link: signalMember(peer, session) })
  }

  /** A signal the service relayed: its payload must carry a frame; who relayed it is ignored. */
  receiveRelayed(payload: unknown): Promise<boolean> {
    const bytes = (payload as { f?: unknown } | null)?.f
    if (!(bytes instanceof Uint8Array)) { this.#diag.dropped.invalid += 1; return Promise.resolve(false) }
    return this.#receive(bytes, 'relay')
  }

  #remember(frame: LogSignalFrame): boolean {
    if (this.#seen.has(frame.id)) return false
    if (this.#seen.size >= MAX_REMEMBERED_FRAMES) this.#prune()
    if (this.#seen.size >= MAX_REMEMBERED_FRAMES) return false
    this.#seen.set(frame.id, frame.expiresAtMs)
    if (this.#seen.size % 1024 === 0) this.#prune()
    return true
  }

  #prune(): void {
    const now = this.#host.now()
    for (const [id, expires] of this.#seen) if (expires <= now - LOG_SIGNAL_MAX_SKEW_MS) this.#seen.delete(id)
  }

  /**
   * Take a frame: what this device would drop anyway (its own echo, a replay of a frame it took, an
   * expired one, one addressed to another device) is dropped before its signature is checked; a
   * frame is remembered as seen only once its signature holds, so a forged copy cannot shadow the
   * genuine frame.
   */
  async #receive(bytes: Uint8Array, source: FrameSource): Promise<boolean> {
    let decoded: DecodedLogSignalFrame
    try {
      decoded = decodeLogSignalFrame(bytes, this.#host.logId)
    } catch {
      this.#diag.dropped.invalid += 1
      return false
    }
    const unchecked = decoded.frame
    if (unchecked.author === this.#host.publicKeyHex && unchecked.session === this.#session) { this.#diag.dropped.duplicate += 1; return false }
    const now = this.#host.now()
    if (unchecked.expiresAtMs <= now || unchecked.issuedAtMs > now + LOG_SIGNAL_MAX_SKEW_MS) { this.#diag.dropped.expired += 1; return false }
    if (this.#seen.has(unchecked.id)) { this.#diag.dropped.duplicate += 1; return false }
    if (unchecked.to !== null && unchecked.to !== this.#selfDigest) { this.#diag.dropped.notForMe += 1; return false }
    let frame: LogSignalFrame
    try {
      frame = checkLogSignalFrame(decoded)
    } catch {
      this.#diag.dropped.forged += 1
      return false
    }
    if (!this.#remember(frame)) { this.#diag.dropped.duplicate += 1; return false }
    if (!this.#host.mayUseSignals(frame.author)) {
      // The authority this device folded may lag the sender's admission (or not be pulled yet):
      // hold the frame until it expires, and look again when the authority changes
      this.#diag.dropped.unauthorized += 1
      if (this.#parked.length >= MAX_PARKED_FRAMES) this.#parked.shift()
      this.#parked.push({ frame, source })
      return false
    }
    return this.#accept(frame, source)
  }

  /** Frames from senders this device did not yet know as allowed, waiting for an authority change. */
  readonly #parked: { readonly frame: LogSignalFrame; readonly source: FrameSource }[] = []

  /** The log's authority changed: frames held for an unknown sender are looked at again. */
  authorityChanged(): void {
    if (this.#parked.length === 0) return
    const now = this.#host.now()
    const parked = this.#parked.splice(0)
    for (const { frame, source } of parked) {
      if (frame.expiresAtMs <= now) continue
      if (this.#host.mayUseSignals(frame.author)) {
        this.#diag.dropped.unauthorized -= 1
        void this.#accept(frame, source).catch(() => undefined)
      }
      else this.#parked.push({ frame, source })
    }
  }

  async #accept(frame: LogSignalFrame, source: FrameSource): Promise<boolean> {
    // A frame from a link goes on to the other links; one from the relay or a sibling session does not
    if (typeof source === 'object' && !this.#paused) void this.#route(frame, source.link, null).catch(() => undefined)
    if (frame.topic === LOG_PRESENCE_TOPIC) {
      const text = await this.#host.open(frame.topic, frame.body)
      if (text === null) { this.#diag.dropped.undecryptable += 1; return false }
      return this.presence.ingest(frame, text, source === 'relay')
    }
    if (frame.topic !== LOG_RTC_SIGNAL_TOPIC && frame.to === null && !this.isJoined(frame.topic)) { this.#diag.dropped.notJoined += 1; return false }
    // A rendezvous message is always addressed: the frame's recipient is the message's
    if (frame.topic === LOG_RTC_SIGNAL_TOPIC && frame.to === null) { this.#diag.dropped.invalid += 1; return false }
    const text = await this.#host.open(frame.topic, frame.body)
    if (text === null) { this.#diag.dropped.undecryptable += 1; return false }
    let payload: unknown
    try { payload = decodeLogWire(text) } catch { this.#diag.dropped.invalid += 1; return false }
    const via = typeof source === 'object' ? 'peer' : source
    const signal: LogSignal = { topic: frame.topic, payload, authorId: frame.author, session: frame.session, sentAtMs: frame.issuedAtMs, via }
    // Rendezvous messages are the mesh's own business: counted apart from application signals
    if (frame.topic === LOG_RTC_SIGNAL_TOPIC) this.#diag.rendezvous += 1
    else {
      this.#diag.delivered += 1
      if (via === 'relay') this.#diag.viaRelay += 1
      else if (via === 'tab') this.#diag.viaTab += 1
      else this.#diag.viaPeer += 1
    }
    for (const sub of this.#subscribers) if (sub.topics === null ? frame.topic !== LOG_RTC_SIGNAL_TOPIC : sub.topics.has(frame.topic)) sub.push(signal)
    return true
  }

  /**
   * Signals of `topics` (every application topic when omitted) from other sessions (other devices'
   * and this device's other tabs), until `signal` aborts or the session closes. Subscribing joins
   * the topics' groups for its lifetime.
   */
  subscribe(options: { readonly topics?: readonly string[]; readonly signal?: AbortSignal } = {}): AsyncIterable<LogSignal> {
    const self = this
    const host = this.#host
    return {
      async *[Symbol.asyncIterator]() {
        const queue: LogSignal[] = []
        let wake: (() => void) | null = null
        const sub: Subscriber = { topics: options.topics === undefined ? null : new Set(options.topics), push(s: LogSignal) { queue.push(s); wake?.() } }
        const end = () => wake?.()
        const leaves = (options.topics ?? [LOG_ALL_TOPICS]).filter(t => t !== LOG_RTC_SIGNAL_TOPIC && !t.startsWith(LOG_RESERVED_TOPIC_PREFIX)).map(t => self.join(t))
        self.#subscribers.add(sub)
        options.signal?.addEventListener('abort', end, { once: true })
        host.lifetime.addEventListener('abort', end, { once: true })
        host.wakeRelay()
        try {
          for (;;) {
            while (queue.length > 0) yield queue.shift()!
            if (options.signal?.aborted === true || host.lifetime.aborted) return
            await new Promise<void>(resolve => { wake = resolve })
            wake = null
          }
        } finally {
          self.#subscribers.delete(sub)
          for (const leave of leaves) leave()
          options.signal?.removeEventListener('abort', end)
          host.lifetime.removeEventListener('abort', end)
        }
      },
    }
  }
}

function assertAppTopic(topic: string): void {
  if (typeof topic !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,159}$/u.test(topic)) throw Object.assign(new Error('SIGNAL_TOPIC_INVALID'), { code: 'SIGNAL_TOPIC_INVALID' })
  if (topic.startsWith(LOG_RESERVED_TOPIC_PREFIX) || topic === LOG_RTC_SIGNAL_TOPIC) throw Object.assign(new Error('SIGNAL_TOPIC_RESERVED'), { code: 'SIGNAL_TOPIC_RESERVED' })
}

function linkDigest(publicKeyHex: string): string {
  return signalRecipientDigest(publicKeyHex).slice(0, LINK_DIGEST_CHARS)
}

const memberDigestCache = new Map<string, string>()

/** A link digest names one session of a device: the first 16 hex characters of SHA-256(key ‖ session). */
function memberDigest(device: string, session: string): string {
  const member = signalMember(device, session)
  let digest = memberDigestCache.get(member)
  if (digest !== undefined) return digest
  digest = signalRecipientDigest(`${device}${session}`).slice(0, LINK_DIGEST_CHARS)
  if (memberDigestCache.size >= 4096) memberDigestCache.clear()
  memberDigestCache.set(member, digest)
  return digest
}

/** The digests a member's links may be declared under: its own, and (an earlier release's) its device's. */
function memberDigests(member: string): string[] {
  const device = signalMemberDevice(member)
  return [memberDigest(device, memberSession(member)), linkDigest(device)]
}

/** The link digest presence publishes for a link to `session` of `publicKeyHex`. */
export function linkDigestOf(publicKeyHex: string, session: string): string {
  return memberDigest(publicKeyHex, session)
}

interface HeldPresence {
  readonly entry: LogPresenceMember
  readonly frame: LogSignalFrame
}

/** Sessions of one device whose presence is held at once (the oldest gives way). */
const MAX_PRESENCE_SESSIONS = 16

/**
 * One presence for the log (`app.presence`): this device's signed state, republished before its TTL
 * runs out and when it changes, and the latest unexpired state of every other device (of each of
 * its sessions, merged into one entry per device).
 */
export class LogPresence {
  readonly #signals: LogSignals
  readonly #host: LogSignalsHost
  readonly #ttlMs: number
  readonly #held = new Map<string, HeldPresence>()
  readonly #listeners = new Set<(entries: readonly LogPresenceEntry[]) => void>()
  #state: unknown = null
  #active = false
  #refresh: ReturnType<typeof setTimeout> | null = null
  #expiry: ReturnType<typeof setTimeout> | null = null
  #publishing: Promise<void> | null = null
  #again = false
  #last: LogSignalFrame | null = null
  /** Whether this session's first presence went out (through the relay to every reader). */
  #announced = false
  /** A pending republish for links that opened or closed (`PRESENCE_LINKS_COALESCE_MS`). */
  #linksTimer: ReturnType<typeof setTimeout> | null = null

  constructor(signals: LogSignals, host: LogSignalsHost, ttlMs: number) {
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1_000 || ttlMs > LOG_SIGNAL_MAX_TTL_MS) throw new Error('PRESENCE_TTL_INVALID')
    this.#signals = signals
    this.#host = host
    this.#ttlMs = ttlMs
    host.lifetime.addEventListener('abort', () => {
      if (this.#refresh !== null) clearTimeout(this.#refresh)
      if (this.#expiry !== null) clearTimeout(this.#expiry)
      if (this.#linksTimer !== null) clearTimeout(this.#linksTimer)
    }, { once: true })
  }

  get active(): boolean { return this.#active }
  get ttlMs(): number { return this.#ttlMs }

  /** Publish this device's presence from now on (the mesh, `set`, `join` and `subscribe` start it). */
  start(): void {
    if (this.#active || this.#host.lifetime.aborted) return
    this.#active = true
    this.#host.wakeRelay()
    this.changed()
  }

  /** Announce this device again through the relay (back after an outage the others may have lapsed it in). */
  announce(): void {
    if (!this.#active || !this.#announced) return
    this.#announced = false
    this.changed()
  }

  /** Set this device's user-defined state (JSON, at most 1 KiB; null clears it) and publish. */
  set(state: unknown): Promise<void> {
    const bytes = new TextEncoder().encode(encodeLogWire(state ?? null)).byteLength
    if (bytes > MAX_PRESENCE_STATE_BYTES) return Promise.reject(Object.assign(new Error('PRESENCE_STATE_TOO_LARGE'), { code: 'PRESENCE_STATE_TOO_LARGE' }))
    this.#state = state ?? null
    if (!this.#active) { this.start(); return this.#publishing ?? Promise.resolve() }
    return this.#publish()
  }

  /** This device's state as last set. */
  get state(): unknown { return this.#state }

  /** Something this device publishes changed (joins, links, state): republish soon. */
  changed(): void {
    if (!this.#active) return
    void this.#publish().catch(() => undefined)
  }

  /**
   * This device's links opened or closed: republish once they settle (a forming mesh opens several
   * links within seconds, and each presence frame goes to every member).
   */
  linksChanged(): void {
    if (!this.#active || this.#linksTimer !== null || this.#host.lifetime.aborted) return
    this.#linksTimer = setTimeout(() => { this.#linksTimer = null; this.changed() }, PRESENCE_LINKS_COALESCE_MS)
    ;(this.#linksTimer as { unref?: () => void }).unref?.()
  }

  #publish(): Promise<void> {
    if (this.#publishing !== null) { this.#again = true; return this.#publishing }
    this.#publishing = (async () => {
      do {
        this.#again = false
        // Coalesce a burst of changes (link churn) into one frame
        await new Promise(resolve => setTimeout(resolve, 0))
        if (this.#host.lifetime.aborted) return
        // This frame carries the links as they are now
        if (this.#linksTimer !== null) { clearTimeout(this.#linksTimer); this.#linksTimer = null }
        try {
          this.#last = await this.#signals.sendReserved(LOG_PRESENCE_TOPIC, this.#payload(true), this.#ttlMs, { announce: !this.#announced })
          this.#announced = true
        } catch { /* Offline or no key yet: the refresh tries again */ }
      } while (this.#again)
    })().finally(() => {
      this.#publishing = null
      this.#schedule()
    })
    return this.#publishing
  }

  #payload(online: boolean): unknown {
    return { v: 1, online, state: this.#state, topics: this.#signals.joined(), links: this.#signals.linkDigests() }
  }

  #schedule(): void {
    if (this.#refresh !== null) clearTimeout(this.#refresh)
    if (!this.#active || this.#host.lifetime.aborted) return
    this.#refresh = setTimeout(() => { this.#refresh = null; this.changed() }, Math.max(500, Math.floor(this.#ttlMs / 3)))
    ;(this.#refresh as { unref?: () => void }).unref?.()
  }

  /** Tell the others this device left (short-lived offline state); the session is closing. */
  async leave(): Promise<void> {
    if (!this.#active) return
    this.#active = false
    if (this.#refresh !== null) clearTimeout(this.#refresh)
    if (this.#linksTimer !== null) { clearTimeout(this.#linksTimer); this.#linksTimer = null }
    try { await this.#signals.sendReserved(LOG_PRESENCE_TOPIC, this.#payload(false), Math.min(5_000, this.#ttlMs)) } catch { /* Best effort */ }
  }

  /**
   * A verified presence frame and its opened text. One the relay brought from a device new to this
   * one (or newly online, or in a new session) is answered with this device's presence, so a
   * newcomer learns of the members it cannot link yet without anyone refreshing through the relay.
   */
  ingest(frame: LogSignalFrame, text: string, viaRelay = false): boolean {
    let value: unknown
    try { value = decodeLogWire(text) } catch { return false }
    const entry = presenceEntry(frame, value)
    if (entry === null) return false
    const member = signalMember(frame.author, frame.session)
    const held = this.#held.get(member)
    if (held !== undefined && (held.entry.issuedAtMs > entry.issuedAtMs || (held.entry.issuedAtMs === entry.issuedAtMs && held.frame.seq >= frame.seq))) return false
    const fresh = held === undefined || (!held.entry.online && entry.online) || held.entry.expiresAtMs <= this.#host.now()
    this.#held.set(member, { entry, frame })
    this.#signals.presenceUpdated(member)
    if (held === undefined) this.#bound(frame.author)
    this.#scheduleExpiry()
    this.#emit()
    if (viaRelay && fresh && entry.online && frame.author !== this.#host.publicKeyHex) this.changed()
    return true
  }

  /** At most `MAX_PRESENCE_SESSIONS` held for one device: the least recently published go. */
  #bound(device: string): void {
    const sessions = [...this.#held].filter(([, { entry }]) => entry.device === device)
    if (sessions.length <= MAX_PRESENCE_SESSIONS) return
    sessions.sort((a, b) => a[1].entry.issuedAtMs - b[1].entry.issuedAtMs)
    for (const [member] of sessions.slice(0, sessions.length - MAX_PRESENCE_SESSIONS)) this.#held.delete(member)
  }

  #scheduleExpiry(): void {
    if (this.#expiry !== null) clearTimeout(this.#expiry)
    this.#expiry = null
    let next = Infinity
    for (const { entry } of this.#held.values()) next = Math.min(next, entry.expiresAtMs)
    if (next === Infinity || this.#host.lifetime.aborted) return
    this.#expiry = setTimeout(() => {
      this.#expiry = null
      const now = this.#host.now()
      let removed = false
      for (const [member, { entry }] of this.#held) if (entry.expiresAtMs <= now) { this.#held.delete(member); removed = true }
      this.#scheduleExpiry()
      if (removed) this.#emit()
    }, Math.max(0, next - this.#host.now()) + 1)
    ;(this.#expiry as { unref?: () => void }).unref?.()
  }

  #emit(): void {
    const entries = this.entries()
    for (const l of this.#listeners) {
      try { l(entries) } catch { /* A listener's failure is its own */ }
    }
  }

  /**
   * The latest unexpired presence of every other device (offline ones included until they expire),
   * and this device's own once published: one entry per device, its sessions merged (`members`).
   */
  entries(): LogPresenceEntry[] {
    const byDevice = new Map<string, LogPresenceMember[]>()
    for (const entry of this.members()) {
      const list = byDevice.get(entry.device)
      if (list === undefined) byDevice.set(entry.device, [entry])
      else list.push(entry)
    }
    return [...byDevice.values()].map(mergePresence)
  }

  /** The latest unexpired presence of each session of every device, ordered by device. */
  members(): LogPresenceMember[] {
    const now = this.#host.now()
    const out: LogPresenceMember[] = []
    for (const { entry } of this.#held.values()) if (entry.expiresAtMs > now && this.#host.mayUseSignals(entry.device)) out.push(entry)
    return out.sort((a, b) => (a.device < b.device ? -1 : a.device > b.device ? 1 : a.session < b.session ? -1 : a.session > b.session ? 1 : 0))
  }

  /**
   * Online devices, each with its online sessions other than this one merged: this device too while
   * another of its sessions (a second tab) is online.
   */
  online(): LogPresenceEntry[] {
    return this.entries().filter(e => e.online)
  }

  /** This session's last presence frame while it is unexpired (a newly opened sibling session asks for it). */
  lastFrame(): LogSignalFrame | null {
    return this.#last !== null && this.#last.expiresAtMs > this.#host.now() ? this.#last : null
  }

  /** A device's presence, its sessions merged; none for a device that may not use signals now (a ban). */
  get(device: string): LogPresenceEntry | undefined {
    const now = this.#host.now()
    if (!this.#host.mayUseSignals(device)) return undefined
    const sessions = [...this.#held.values()].filter(({ entry }) => entry.device === device && entry.expiresAtMs > now).map(({ entry }) => entry)
    return sessions.length === 0 ? undefined : mergePresence(sessions)
  }

  /** One session's presence. */
  member(device: string, session: string): LogPresenceMember | undefined {
    const held = this.#held.get(signalMember(device, session))
    return held !== undefined && held.entry.expiresAtMs > this.#host.now() && this.#host.mayUseSignals(device) ? held.entry : undefined
  }

  /** Signed frames of the current set (this device's own included), for a neighbour whose link just opened. */
  frames(): Uint8Array[] {
    const now = this.#host.now()
    const out: Uint8Array[] = []
    if (this.#last !== null && this.#last.expiresAtMs > now) out.push(this.#last.bytes)
    for (const { entry, frame } of this.#held.values()) if (entry.expiresAtMs > now && this.#host.mayUseSignals(entry.device)) out.push(frame.bytes)
    return out
  }

  onChange(listener: (entries: readonly LogPresenceEntry[]) => void): () => void {
    this.#listeners.add(listener)
    return () => { this.#listeners.delete(listener) }
  }
}

/**
 * A device's entry from its sessions': online while any is, the state of its latest online session
 * (of its latest session when none is), and the topics and links of its online sessions together.
 */
function mergePresence(sessions: readonly LogPresenceMember[]): LogPresenceEntry {
  const online = sessions.filter(e => e.online)
  const pool = online.length > 0 ? online : sessions
  const latest = pool.reduce((a, b) => (b.issuedAtMs > a.issuedAtMs ? b : a))
  return {
    device: latest.device, online: online.length > 0, state: latest.state,
    topics: [...new Set(pool.flatMap(e => e.topics))].sort(),
    links: [...new Set(pool.flatMap(e => e.links))].sort(),
    issuedAtMs: latest.issuedAtMs,
    expiresAtMs: Math.max(...pool.map(e => e.expiresAtMs)),
  }
}

function presenceEntry(frame: LogSignalFrame, value: unknown): LogPresenceMember | null {
  const v = value as { v?: unknown; online?: unknown; state?: unknown; topics?: unknown; links?: unknown } | null
  if (v === null || typeof v !== 'object' || v.v !== 1 || typeof v.online !== 'boolean') return null
  if (!Array.isArray(v.topics) || v.topics.length > MAX_PRESENCE_TOPICS || !v.topics.every(t => typeof t === 'string' && t.length <= 160)) return null
  if (!Array.isArray(v.links) || v.links.length > MAX_PRESENCE_LINKS || !v.links.every(l => typeof l === 'string' && /^[0-9a-f]{16}$/u.test(l))) return null
  if (new TextEncoder().encode(encodeLogWire(v.state ?? null)).byteLength > MAX_PRESENCE_STATE_BYTES) return null
  return {
    device: frame.author, session: frame.session, online: v.online, state: v.state ?? null, topics: v.topics as string[], links: v.links as string[],
    issuedAtMs: frame.issuedAtMs, expiresAtMs: frame.expiresAtMs,
  }
}
