/**
 * Live signals and presence of a page log on the peer fabric.
 *
 * A signal is one frame (`log-signal-frame.ts`). A frame goes over the `live` lanes of linked
 * members first; members a sender cannot reach over links get it from the log service's relay,
 * which carries the frame signed and is trusted with nothing (a receiver verifies the frame whatever
 * path it came by, and ignores who relayed it). A frame every recipient of which the sender links
 * directly is not signed at all: it goes as a link frame, which each link's post-quantum key
 * authenticates (`log-link.ts`). A frame that must be forwarded or relayed is signed once, and a
 * link frame is never forwarded or re-shared.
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
import type { KeyOf } from './log-keys.js'
import { DueWork } from './due-work.js'
import { bytesToHex, hexToBytes, principalOf, sha256Sync, type PrincipalId } from '@chronolog/canonical'
import { CHRONOLOG_PROTOCOL } from '@chronolog/protocol'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
import {
  LOG_SIGNAL_MAX_CLOCK_OFFSET_MS, LOG_SIGNAL_MAX_SKEW_MS, LOG_SIGNAL_MAX_TTL_MS, LogSignalAuthorUnknownError, atReceiverClock, signalClockOffset, LogSignalFrameError, checkLogSignalFrame, decodeLinkSignalFrame, decodeLogSignalFrame, encodeLinkSignalFrame,
  isLinkSignalFrame, signLogSignalFrame,
  MAX_PRESENCE_CHAIN_STEPS, checkSignalChain, createSignalChain, decodePresenceTick, encodePresenceTick, isPresenceTick,
  type DecodedLogSignalFrame, type SignalChain, type PresenceTick, type LogSignalBody, type LogSignalFrame, type LogSignalFrameFields,
} from './log-signal-frame.js'

import {
  DEFAULT_PRESENCE_TTL_MS,
  DEFAULT_SIGNAL_TTL_MS,
  LOG_ALL_TOPICS,
  LOG_CLAIMS_TOPIC,
  LOG_DRAFTS_TOPIC,
  LOG_PRESENCE_TOPIC,
  LOG_RESERVED_TOPIC_PREFIX,
  LOG_RTC_SIGNAL_TOPIC,
  LOG_VOTES_TOPIC,
  MAX_PRESENCE_STATE_BYTES,
  PRESENCE_LINKS_COALESCE_MS,
} from './log-signal-constants.js'
export {
  DEFAULT_PRESENCE_TTL_MS,
  DEFAULT_SIGNAL_TTL_MS,
  LOG_ALL_TOPICS,
  LOG_CLAIMS_TOPIC,
  LOG_DRAFTS_TOPIC,
  LOG_PRESENCE_TOPIC,
  LOG_RESERVED_TOPIC_PREFIX,
  LOG_RTC_SIGNAL_TOPIC,
  LOG_VOTES_TOPIC,
  MAX_PRESENCE_STATE_BYTES,
  PRESENCE_LINKS_COALESCE_MS,
}
const MAX_PRESENCE_TOPICS = 64
const MAX_PRESENCE_LINKS = 64
/** Above this many unreachable group members, a sender's relay copy is one broadcast instead of one per member. */
const MAX_ADDRESSED_RELAY_COPIES = 16
/**
 * The replay window (`#remember`): a session's frame is taken once while its sequence is within
 * this many of the newest one taken from that session (68 s of a 60 Hz sender); one further behind
 * is refused. One bit per sequence: memory goes by sessions, not by frames.
 */
const SEQ_WINDOW = 4096
/** Sessions remembered at once: past this, a new session's frames wait for one to lapse. */
const MAX_REMEMBERED_SESSIONS = 16_384
/** A session's presence frames remembered by sequence (a presence snapshot hands over an anchor older than the window). */
const PRESENCE_SEQS_KEPT = 8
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
  /** The id of the sending device's key: the frame's verified signer. */
  readonly authorId: PrincipalId
  /** The sending session of that device (signed with the frame). */
  readonly session: string
  readonly sentAtMs: number
  /** How the frame reached this session: a link (`peer`), the service relay, or another session of this device on this machine (`tab`). */
  readonly via: 'peer' | 'relay' | 'tab'
}

export interface LogSignalSendOptions {
  /** One recipient's device, by its key or the key's id: the frame goes to it alone (over links to its sessions, else the relay, which hands it to each). */
  readonly to?: string | null
  readonly stream?: { readonly target?: string }
  readonly signal?: AbortSignal
  /** How long the frame lives (default 30 s, at most 120 s). */
  readonly ttlMs?: number
  /** Over links or not at all: the frame goes to those recipients this session is linked to, unsigned, and to nobody else. */
  readonly linksOnly?: boolean
}

export interface LogSignalDiagnostics {
  readonly sent: number
  /**
   * Of `sent`, frames signed (forwarded or relayed beyond the sender's links, or for this device's
   * sibling sessions, which hold no link to it)...
   */
  readonly signed: number
  /** ...and frames sent only as link frames, unsigned. */
  readonly linkOnly: number
  /** Presence refreshes sent as hash-chain ticks, unsigned (`LogPresence`). */
  readonly ticks: number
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
    /** Frames naming their author by a key id the authority does not list (held until it changes). */
    readonly unknownAuthor: number
    /** Presence ticks of a chain this device holds no anchor for. */
    readonly unknownChain: number
    readonly undecryptable: number
    readonly notJoined: number
    readonly notForMe: number
    /** Frames that trail a newer frame of their session by more than the clock allowance: held back on the way. */
    readonly late: number
  }
}

/** One device's presence as last published. */
export interface LogPresenceEntry {
  readonly device: PrincipalId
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
  /** This device, by its key's id, and the key itself. */
  readonly id: PrincipalId
  readonly signingSeed: Uint8Array
  readonly lifetime: AbortSignal
  now(): number
  /** Whether `author` may send signals on this log (a reader, or a guest where guests write). */
  mayUseSignals(author: PrincipalId): boolean
  readonly keyOf: KeyOf
  /** A frame waits for the key of `id`: get it from whoever has it, then call `authorityChanged`. */
  missesKey(id: PrincipalId): void
  /** A key that came beside a relayed frame: kept in passing under the id it hashes to. */
  passKey(key: Uint8Array): void
  /** Whether `device` reads the log (the mesh links readers). */
  isReader(device: PrincipalId): boolean
  /** `group`: for its readers alone (null: in clear). Undefined: as the log's signals are. */
  seal(topic: string, text: string, group?: string | null): Promise<LogSignalBody>
  open(topic: string, body: LogSignalBody): Promise<string | null>
  /** Hand a frame to the service relay (`to`: one recipient's key id; null for every reader). It may have nothing by this device yet: then with the key beside it. */
  relay(frame: Uint8Array, to: PrincipalId | null): Promise<void>
  /** The relay loop must run (someone listens). */
  wakeRelay(): void
  /** `by` waits for claims (`LOG_CLAIMS_TOPIC`), and says what it needs. */
  claimsAsked(by: PrincipalId, payload: unknown): void
  /** `by` shows a write that is still open (`LOG_DRAFTS_TOPIC`), sealed for `group` (null: in clear). */
  drafted(by: PrincipalId, payload: unknown, group: string | null): void
  /** Optional actively focused data topics (`session.interests.joined()`), merged into presence for peer group discovery. */
  affinityTopics?(): readonly string[]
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

/** The sibling channel of a device's sessions of a log: named by the log and the id of the device's key. */
export function siblingChannelName(logId: string, device: PrincipalId): string {
  return `chronolog-signals:${logId}:${device}`
}

/** Where a frame came from: a link to a member (`signalMember`), the service relay, or a sibling session. */
type FrameSource = { readonly link: string } | 'relay' | 'tab'

/** A link's live lane as signals see it: to one session of the peer's device. */
export interface LogSignalRoute {
  readonly peer: PrincipalId
  readonly session: string
  trySend(frame: Uint8Array): Promise<boolean>
}

/**
 * The fabric's name for one session of a device: links, routes and reach are per session, since
 * every session (a tab, a process) runs its own connections under the device's one key.
 */
export function signalMember(device: PrincipalId, session: string): string {
  return `${device}:${session}`
}

/** The device of a member (`signalMember`). */
export function signalMemberDevice(member: string): PrincipalId {
  const at = member.indexOf(':')
  return (at < 0 ? member : member.slice(0, at)) as PrincipalId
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
  readonly #session: string
  readonly #self: PrincipalId
  #seq = 0
  /** The replay cache, by session (`#remember`). */
  readonly #seen = new Map<string, SeenSession>()
  /** When `#seen` next forgets the sessions none of whose frames any clock offset could take again. */
  #pruneAt = 0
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
    sent: 0, signed: 0, linkOnly: 0, ticks: 0, delivered: 0, rendezvous: 0, viaPeer: 0, viaRelay: 0, viaTab: 0, forwarded: 0, relayed: 0,
    dropped: { invalid: 0, forged: 0, duplicate: 0, expired: 0, unauthorized: 0, unknownAuthor: 0, unknownChain: 0, undecryptable: 0, notJoined: 0, notForMe: 0, late: 0 },
  }
  readonly presence: LogPresence
  readonly #siblings: LogSignalSiblings | null
  /**
   * Whether a sibling session was heard on the channel. Only then does a frame that went to links
   * alone, unsigned, get signed for the siblings too: a link frame authenticates nothing on the
   * channel, and a device with one tab signs nothing for it.
   */
  #siblingsHeard = false
  readonly #siblingSessions = new Set<string>()
  #paused = false

  /** `siblings`: the channel to this device's other sessions on this machine (default `broadcastSiblings`; null: none). */
  constructor(host: LogSignalsHost, options: { readonly presenceTtlMs?: number; readonly siblings?: LogSignalSiblingsFactory | null; readonly session?: string } = {}) {
    this.#host = host
    this.#session = options.session ?? bytesToHex(crypto.getRandomValues(new Uint8Array(16)))
    this.#self = host.id
    this.presence = new LogPresence(this, host, options.presenceTtlMs ?? DEFAULT_PRESENCE_TTL_MS)
    const siblings = options.siblings === undefined ? broadcastSiblings : options.siblings
    this.#siblings = host.lifetime.aborted || siblings === null ? null : siblings(siblingChannelName(host.logId, host.id))
    if (this.#siblings !== null) {
      const channel = this.#siblings
      channel.onmessage = event => this.#fromSibling(event.data)
      host.lifetime.addEventListener('abort', () => {
        try { channel.postMessage({ protocol: CHRONOLOG_PROTOCOL, bye: this.#session }) } catch { /* channel already closed */ }
        channel.onmessage = null
        channel.close()
      }, { once: true })
      // A session that opens asks the device's other sessions for their presence
      channel.postMessage({ protocol: CHRONOLOG_PROTOCOL, hello: this.#session })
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

  /** A sibling session's message: its own frame, a newly opened session asking for presence, or a closing sibling. */
  #fromSibling(data: unknown): void {
    const message = data as { protocol?: unknown; f?: unknown; hello?: unknown; bye?: unknown } | null
    if (message === null || typeof message !== 'object' || message.protocol !== CHRONOLOG_PROTOCOL) { this.#diag.dropped.invalid += 1; return }
    if (typeof message.bye === 'string') {
      this.#siblingSessions.delete(message.bye)
      if (this.#siblingSessions.size === 0) this.#siblingsHeard = false
      return
    }
    if (typeof message.hello === 'string') {
      this.#siblingSessions.add(message.hello)
      this.#siblingsHeard = true
      // Frames a sibling can check: the chain's anchor and newest tick, or the last signed frame.
      // Presence that went to links alone, unsigned, is published again, signed for the siblings
      const frames = this.presence.siblingFrames()
      if (frames === null) this.presence.changed()
      else for (const bytes of frames) this.#postSiblings(bytes)
      return
    }
    if (!(message.f instanceof Uint8Array)) { this.#diag.dropped.invalid += 1; return }
    this.#siblingsHeard = true
    void this.#receive(message.f, 'tab').catch(() => undefined)
  }

  /**
   * This session's own frame to its siblings: broadcast and presence frames, and frames addressed to
   * this device. `sent` is the frame as the network got it (null while paused): its bytes when a
   * sibling can check them (signed, or a tick of a signed anchor), else `fields` signed for them.
   */
  #toSiblings(fields: LogSignalFrameFields, sent: LogSignalFrame | null): void {
    if (this.#siblings === null || fields.topic === LOG_RTC_SIGNAL_TOPIC) return
    if (fields.to !== null && fields.to !== this.#self) return
    if (sent !== null && sent.signed) { this.#postSiblings(sent.bytes); return }
    if (!this.#siblingsHeard) return
    this.#postSiblings(this.#sign(fields).bytes)
  }

  #postSiblings(bytes: Uint8Array): void {
    try { this.#siblings?.postMessage({ protocol: CHRONOLOG_PROTOCOL, f: bytes }) } catch { /* A closed channel: the session is closing */ }
  }

  /**
   * Whether this device may send signals (a reader, or a guest where anyone may write). One that may
   * not (a visitor on a page it only reads) signs and sends nothing: it would only be refused.
   */
  get canSend(): boolean {
    return this.#host.mayUseSignals(this.#self)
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
    const digest = linkDigestOf(route.peer, route.session)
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
    const target = options.to ?? options.stream?.target ?? null, to = target === null ? null : principalOf(target)
    const draft = await this.#compose(topic, payload, to, options.ttlMs ?? DEFAULT_SIGNAL_TTL_MS)
    if (options.linksOnly === true) {
      if (this.#paused) return { seq: draft.seq }
      const recipients = this.#recipients(topic), frame = encodeLinkSignalFrame(draft)
      const sent = await Promise.all([...this.#routes].filter(([member, route]) => to === null ? recipients.has(member) : route.peer === to).map(([, route]) => route.trySend(frame.bytes).catch(() => false)))
      if (sent.includes(true)) this.#diag.linkOnly += 1
      return { seq: draft.seq }
    }
    // A paused session's frame reaches its sibling sessions alone
    const frame = this.#paused ? null : await this.#send(draft, to)
    this.#toSiblings(draft, frame)
    return { seq: draft.seq }
  }

  /**
   * Refresh this device's presence by revealing step `step` of the chain `anchor` committed to:
   * unsigned, on the same routes a signed presence frame takes (its links, forwarders, the relay
   * while some member is out of the links' reach).
   */
  async sendTick(anchor: LogSignalFrame, step: number, value: Uint8Array): Promise<LogSignalFrame> {
    if (!this.canSend) throw new LogSignalFrameError('SIGNAL_UNAUTHORIZED')
    const bytes = encodePresenceTick(this.#host.logId, this.#self, this.#session, step, value)
    const frame: LogSignalFrame = { ...anchor, bytes, id: `${anchor.id}#${step}`, tick: step, signed: true }
    this.#diag.ticks += 1
    this.#remember(frame, frame.issuedAtMs)
    this.#toSiblings(frame, frame)
    if (!this.#paused) await this.#route(frame, null, null, false)
    return frame
  }

  /**
   * Send a frame on a reserved topic (presence), signed or as link frames (`#send`). `announce`:
   * the relay carries it to every reader even if no member is known online (this device's first
   * presence in the session). While paused, it goes to the sibling sessions alone, and the frame
   * returned is the link frame nobody was sent (it anchors no chain).
   */
  async sendReserved(topic: string, payload: unknown, ttlMs: number, options: { readonly announce?: boolean; readonly chain?: SignalChain; readonly group?: string | null } = {}): Promise<LogSignalFrame> {
    // A visitor's presence would only be refused: it publishes none (the refresh tries again once it may)
    if (!this.canSend) throw new LogSignalFrameError('SIGNAL_UNAUTHORIZED')
    const chain = options.chain
    // A frame that anchors a chain lives on for its steps; its presence alone lasts `ttlMs`
    const draft = await this.#compose(topic, payload, null, chain === undefined ? ttlMs : ttlMs + chain.steps * chain.stepMs, options.group)
    const fields = chain === undefined ? draft : { ...draft, chain }
    // Paused: nothing goes out; the frame kept is the link frame, which anchors no chain
    const frame = this.#paused ? encodeLinkSignalFrame(chain === undefined ? draft : { ...draft, expiresAtMs: draft.expiresAtMs - chain.steps * chain.stepMs }) : await this.#send(fields, null, options.announce === true)
    this.#toSiblings(fields, this.#paused ? null : frame)
    // Remembered as seen: an echo from a neighbour is a duplicate
    this.#remember(frame, frame.issuedAtMs)
    return frame
  }

  async #compose(topic: string, payload: unknown, to: PrincipalId | null, ttlMs: number, group?: string | null): Promise<LogSignalFrameFields> {
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1 || ttlMs > LOG_SIGNAL_MAX_TTL_MS) throw new LogSignalFrameError('SIGNAL_TTL_INVALID')
    if (to !== null && !/^[0-9a-f]{64}$/u.test(to)) throw new LogSignalFrameError('SIGNAL_RECIPIENT_INVALID')
    // Numbered and dated in the order of the calls, before sealing: seals may finish in another
    // order, and a receiver takes the higher number as the newer word (a leave after a refresh)
    const seq = ++this.#seq
    const issuedAtMs = this.#host.now()
    const body = await this.#host.seal(topic, encodeLogWire(payload ?? null), group)
    this.#diag.sent += 1
    return {
      logId: this.#host.logId, author: this.#self, session: this.#session, seq,
      issuedAtMs, expiresAtMs: issuedAtMs + ttlMs, topic, to, body,
    }
  }

  #sign(fields: LogSignalFrameFields): LogSignalFrame {
    this.#diag.signed += 1
    return signLogSignalFrame(this.#host.signingSeed, fields)
  }

  /**
   * Send this device's own frame. Every recipient linked directly (each online session of an
   * addressed device; each online group member, or for presence each online member): a link frame
   * on each of those links, unsigned. Otherwise the frame is signed once and routed as a forwarded
   * frame is, the relay included. Returns the frame as sent (signed when any copy was).
   */
  async #send(fields: LogSignalFrameFields, to: PrincipalId | null, announce = false): Promise<LogSignalFrame> {
    // The rendezvous bootstraps links: always the relay, always addressed, always signed
    if (fields.topic === LOG_RTC_SIGNAL_TOPIC) {
      const frame = this.#sign(fields)
      await this.#relay(frame, to)
      return frame
    }
    const links = this.#directLinks(fields, to, announce)
    let alreadySent: Set<string> | undefined
    if (links !== null) {
      // A link frame anchors no chain: it lives as long as the presence it carries
      const { chain, ...plain } = fields
      const frame = encodeLinkSignalFrame(chain === undefined ? plain : { ...plain, expiresAtMs: plain.expiresAtMs - chain.steps * chain.stepMs })
      const sent = await Promise.all(links.map(([, route]) => route.trySend(frame.bytes).catch(() => false)))
      // A link that refused the frame (closing, congested) leaves its member to the signed route
      if (sent.every(Boolean)) {
        this.#diag.linkOnly += 1
        return frame
      }
      // Remember links that already accepted the unsigned copy so fallback routing skips them.
      alreadySent = new Set<string>()
      for (let i = 0; i < links.length; i++) if (sent[i]) alreadySent.add(links[i]![0])
    }
    const frame = this.#sign(fields)
    await this.#route(frame, null, to, announce, alreadySent)
    return frame
  }

  /** The links that reach every recipient of this device's frame directly, or null when some recipient needs a forwarder or the relay. */
  #directLinks(fields: LogSignalFrameFields, to: PrincipalId | null, announce: boolean): [string, LogSignalRoute][] | null {
    if (announce) return null
    if (fields.to !== null) {
      if (to === null) return null
      const routes = [...this.#routes].filter(([, route]) => route.peer === to)
      if (routes.length === 0) return null
      const linked = new Set(routes.map(([member]) => member))
      if (!this.presence.members().every(e => e.device !== to || !e.online || linked.has(signalMember(e.device, e.session)))) return null
      return routes
    }
    const presence = fields.topic === LOG_PRESENCE_TOPIC
    // Without presence this device knows no group: the relay carries the frame to every reader
    if (!presence && (this.#routes.size === 0 || !this.presence.active)) return null
    const recipients = this.#recipients(fields.topic)
    for (const member of recipients) if (!this.#routes.has(member)) return null
    // Presence goes to every link (a neighbour learns of this device before it shows in presence)
    return [...this.#routes].filter(([member]) => presence || recipients.has(member))
  }

  /**
   * Route a signed frame: this device's own (`from` null) or one a link gave it (`from`: that
   * link's member). `to` is the recipient's full key when this device sends an addressed frame.
   */
  async #route(frame: LogSignalFrame, from: string | null, to: PrincipalId | null, announce = false, alreadySent?: ReadonlySet<string>): Promise<void> {
    // A link frame reached its recipient: nobody else may take it on the link's word
    if (!frame.signed) return
    if (frame.topic === LOG_RTC_SIGNAL_TOPIC) return
    if (frame.to !== null) {
      // Addressed frames are not forwarded: over the links to the recipient's sessions, else the
      // relay, which hands it to every session of the device (each drops a second copy)
      if (from !== null || to === null) return
      const sent = new Set<string>(alreadySent)
      await Promise.all([...this.#routes].filter(([member, route]) => route.peer === to && !sent.has(member)).map(async ([member, route]) => {
        if (await route.trySend(frame.bytes).catch(() => false)) sent.add(member)
      }))
      if (sent.size > 0 && this.presence.members().every(e => e.device !== to || !e.online || sent.has(signalMember(e.device, e.session)))) return
      // A link took it: the device has the frame, and the relay copy for its other sessions is
      // best effort. A relay that is down (the host stopped) does not fail the send, since one of
      // those sessions may be presence that has not lapsed yet (a session that closed with its links)
      if (sent.size > 0) { await this.#relay(frame, to).catch(() => undefined); return }
      await this.#relay(frame, to)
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
    const covered = from === null ? null : new Set([linkDigestOf(frame.author, frame.session), linkDigestOf(signalMemberDevice(from), memberSession(from))])
    const linkSends: Promise<boolean>[] = []
    for (const [member, route] of this.#routes) {
      if (member === from || route.peer === frame.author || alreadySent?.has(member) || (!presence && !recipients.has(member))) continue
      const claimed = covered === null ? [] : (this.presence.member(route.peer, route.session)?.links ?? []).filter(d => covered.has(d))
      if (claimed.length > 0) { this.#holdBack(member, frame, claimed); continue }
      if (from !== null) this.#diag.forwarded += 1
      linkSends.push(route.trySend(frame.bytes).catch(() => false))
    }
    if (from !== null) return
    // This device's own frame is on its links (sealed and handed to them) before the relay copy
    // goes, so a linked session hears it over its link first
    await Promise.all(linkSends)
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

  async #relay(frame: LogSignalFrame, to: PrincipalId | null): Promise<void> {
    this.#diag.relayed += 1
    await this.#host.relay(frame.bytes, to)
  }

  /** Online sessions (per presence) in a topic's group, other than this device's (`signalMember`s). */
  #recipients(topic: string): Set<string> {
    const out = new Set<string>()
    const all = topic === LOG_PRESENCE_TOPIC || topic === LOG_CLAIMS_TOPIC || topic === LOG_DRAFTS_TOPIC
    for (const entry of this.presence.members()) {
      if (entry.device === this.#self || !entry.online) continue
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
    const byDigest = new Map([...recipients].map(member => [linkDigestOf(signalMemberDevice(member), memberSession(member)), member]))
    const reached = new Set<string>()
    const queue: string[] = []
    for (const member of this.#routes.keys()) if (recipients.has(member)) { reached.add(member); queue.push(member) }
    while (queue.length > 0) {
      const member = queue.shift()!
      for (const digest of this.presence.member(signalMemberDevice(member), memberSession(member))?.links ?? []) {
        const next = byDigest.get(digest)
        if (next !== undefined && !reached.has(next)) { reached.add(next); queue.push(next) }
      }
    }
    return [...recipients].filter(member => !reached.has(member))
  }

  // ── receiving ──

  /**
   * A frame from a link's live lane (or a presence snapshot): the link goes to `peer`'s `session`.
   * The bytes are what the link's sealed lane opened: a signed frame, or a link frame of `peer`.
   */
  receiveFromLink(bytes: Uint8Array, peer: PrincipalId, session: string): Promise<boolean> {
    if (isLinkSignalFrame(bytes)) return this.#receiveLinkFrame(bytes, peer, session)
    return this.#receive(bytes, { link: signalMember(peer, session) })
  }

  /** A link frame: its author and session are the link's, which authenticated it. */
  async #receiveLinkFrame(bytes: Uint8Array, peer: PrincipalId, session: string): Promise<boolean> {
    let frame: LogSignalFrame
    try {
      frame = decodeLinkSignalFrame(bytes, this.#host.logId, peer, session)
    } catch {
      this.#diag.dropped.invalid += 1
      return false
    }
    const offset = signalClockOffset(frame, this.#host.now())
    if (offset === null) { this.#diag.dropped.expired += 1; return false }
    if (frame.to !== null && frame.to !== this.#self) { this.#diag.dropped.notForMe += 1; return false }
    return this.#admit(atReceiverClock(frame, offset), { link: signalMember(peer, session) }, frame.issuedAtMs)
  }

  /**
   * A signal the service relayed: its payload must carry a frame, and may carry its author's key
   * where the log does not store it; who relayed it is ignored.
   */
  receiveRelayed(payload: unknown): Promise<boolean> {
    const { f: bytes, k } = (payload ?? {}) as { f?: unknown; k?: unknown }
    if (k instanceof Uint8Array) this.#host.passKey(k)
    if (!(bytes instanceof Uint8Array)) { this.#diag.dropped.invalid += 1; return Promise.resolve(false) }
    return this.#receive(bytes, 'relay')
  }

  /**
   * Whether a frame of an established session would be taken again: `duplicate` (taken already, or
   * further behind the session's newest than `SEQ_WINDOW`), `late`, or null (take it). A frame
   * behind the newest of its session is late when it took longer on the way than that one by more
   * than the clock allowance: the sender's clock moved no more between them, so a relay or
   * forwarder held it back, and the allowance for a clock that is off (`signalClockOffset`) must not
   * take it as fresh. Reordered frames, which overtook each other by less, are taken. Presence
   * frames go by their own sequences: presence refuses an older one itself, and a snapshot hands
   * over an anchor as old as its chain.
   */
  #replayed(frame: Pick<LogSignalFrame, 'id' | 'seq' | 'topic'>, sentIssuedAtMs: number, now: number): 'duplicate' | 'late' | null {
    const seen = this.#seen.get(seenSession(frame.id))
    if (seen === undefined) return null
    if (frame.topic === LOG_PRESENCE_TOPIC) {
      return seen.presence.includes(frame.seq) || (seen.presence.length >= PRESENCE_SEQS_KEPT && frame.seq < seen.presence[0]!) ? 'duplicate' : null
    }
    if (frame.seq > seen.high) return null
    if (frame.seq <= seen.high - SEQ_WINDOW || windowHas(seen.window, frame.seq)) return 'duplicate'
    return sentIssuedAtMs - now < seen.ahead - LOG_SIGNAL_MAX_SKEW_MS ? 'late' : null
  }

  /**
   * Remember a frame as taken (`#replayed` first: what it refuses is not remembered). Its session
   * is remembered until no copy of any frame of it could be taken again: a copy is read as from a
   * device whose clock is off until `LOG_SIGNAL_MAX_CLOCK_OFFSET_MS` past its issue time as sent.
   * Sessions are forgotten by time (at most every `LOG_SIGNAL_MAX_SKEW_MS`) and when there are too
   * many; with too many that could still come again, a new session's frame is not taken (dropped as
   * a duplicate, never readmitting an old one).
   */
  #remember(frame: LogSignalFrame, sentIssuedAtMs: number): 'duplicate' | 'late' | null {
    const now = this.#host.now()
    const refused = this.#replayed(frame, sentIssuedAtMs, now)
    if (refused !== null) return refused
    if (now >= this.#pruneAt) this.#prune(now)
    const key = seenSession(frame.id)
    let seen = this.#seen.get(key)
    if (seen === undefined) {
      if (this.#seen.size >= MAX_REMEMBERED_SESSIONS) this.#prune(now)
      if (this.#seen.size >= MAX_REMEMBERED_SESSIONS) return 'duplicate'
      seen = { high: -1, ahead: 0, window: new Uint32Array(SEQ_WINDOW / 32), presence: [], until: 0 }
      this.#seen.set(key, seen)
    }
    if (frame.topic === LOG_PRESENCE_TOPIC) {
      // The newest PRESENCE_SEQS_KEPT, ascending: an older one not among them is refused
      const at = seen.presence.findIndex(seq => seq > frame.seq)
      seen.presence.splice(at === -1 ? seen.presence.length : at, 0, frame.seq)
      if (seen.presence.length > PRESENCE_SEQS_KEPT) seen.presence.shift()
    } else {
      if (frame.seq > seen.high) {
        // The window slides: the sequences it newly covers are not taken yet
        if (seen.high < 0 || frame.seq - seen.high >= SEQ_WINDOW) seen.window.fill(0)
        else for (let seq = seen.high + 1; seq < frame.seq; seq++) windowSet(seen.window, seq, false)
        seen.high = frame.seq
        // The sender's clock against this one's, less this frame's time on the way
        seen.ahead = sentIssuedAtMs - now
      }
      windowSet(seen.window, frame.seq, true)
    }
    seen.until = Math.max(seen.until, frame.expiresAtMs, sentIssuedAtMs + LOG_SIGNAL_MAX_CLOCK_OFFSET_MS)
    return null
  }

  #prune(now: number): void {
    this.#pruneAt = now + LOG_SIGNAL_MAX_SKEW_MS
    for (const [key, seen] of this.#seen) if (seen.until <= now - LOG_SIGNAL_MAX_SKEW_MS) this.#seen.delete(key)
  }

  /**
   * Take a frame: what this device would drop anyway (its own echo, a replay of a frame it took, an
   * expired one, one addressed to another device) is dropped before its signature is checked; a
   * frame is remembered as seen only once its signature holds, so a forged copy cannot shadow the
   * genuine frame.
   */
  async #receive(bytes: Uint8Array, source: FrameSource): Promise<boolean> {
    if (isPresenceTick(bytes)) return this.#receiveTick(bytes, source)
    let decoded: DecodedLogSignalFrame
    try {
      decoded = decodeLogSignalFrame(bytes, this.#host.logId, this.#host.keyOf)
    } catch (error) {
      if (error instanceof LogSignalAuthorUnknownError && error.expiresAtMs > this.#host.now() - LOG_SIGNAL_MAX_CLOCK_OFFSET_MS) {
        // An author whose key isn't here yet: held until it came, never trusted
        this.#diag.dropped.unknownAuthor += 1
        // Of nobody else: a link could make this device ask for any number of them
        if (this.#host.mayUseSignals(error.keyId)) this.#host.missesKey(error.keyId)
        if (this.#unresolved.length >= MAX_PARKED_FRAMES) this.#unresolved.shift()
        this.#unresolved.push({ bytes, source, expiresAtMs: error.expiresAtMs })
      } else this.#diag.dropped.invalid += 1
      return false
    }
    const unchecked = decoded.frame
    if (unchecked.author === this.#self && unchecked.session === this.#session) { this.#diag.dropped.duplicate += 1; return false }
    const now = this.#host.now()
    const offset = signalClockOffset(unchecked, now)
    if (offset === null) { this.#diag.dropped.expired += 1; return false }
    const replayed = this.#replayed(unchecked, unchecked.issuedAtMs, now)
    if (replayed !== null) { this.#diag.dropped[replayed] += 1; return false }
    if (unchecked.to !== null && unchecked.to !== this.#self) { this.#diag.dropped.notForMe += 1; return false }
    let frame: LogSignalFrame
    try {
      frame = checkLogSignalFrame(decoded)
    } catch {
      this.#diag.dropped.forged += 1
      return false
    }
    // On this device's clock from here on: presence, its chain's ticks and holding all read it so
    return this.#admit(atReceiverClock(frame, offset), source, unchecked.issuedAtMs)
  }

  /**
   * A presence tick: checked against the chain of the presence frame this device holds for its
   * session (none held: dropped, the next anchor or the peer's answer brings one), then forwarded
   * as that frame would be.
   */
  #receiveTick(bytes: Uint8Array, source: FrameSource): boolean {
    let tick: PresenceTick
    try { tick = decodePresenceTick(bytes, this.#host.logId) } catch { this.#diag.dropped.invalid += 1; return false }
    if (tick.authorKeyId === this.#self && tick.session === this.#session) { this.#diag.dropped.duplicate += 1; return false }
    const result = this.presence.tick(tick)
    if (typeof result === 'string') {
      if (result === 'unknown') this.#diag.dropped.unknownChain += 1
      else if (result === 'stale') this.#diag.dropped.duplicate += 1
      else if (result === 'expired') this.#diag.dropped.expired += 1
      else this.#diag.dropped.forged += 1
      return false
    }
    if (!this.#host.mayUseSignals(result.author)) { this.#diag.dropped.unauthorized += 1; return false }
    // As a frame: on from a link to the other links, never on from the relay or a sibling session
    if (typeof source === 'object' && !this.#paused) void this.#route(result, source.link, null).catch(() => undefined)
    return true
  }

  /** A frame whose author is established (its signature, or its link): remembered, then taken if its author may signal. */
  #admit(frame: LogSignalFrame, source: FrameSource, sentIssuedAtMs: number): Promise<boolean> | boolean {
    const replayed = this.#remember(frame, sentIssuedAtMs)
    if (replayed !== null) { this.#diag.dropped[replayed] += 1; return false }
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
  /** Frames whose author's key wasn't here, as they came (their signature unchecked). */
  readonly #unresolved: { readonly bytes: Uint8Array; readonly source: FrameSource; readonly expiresAtMs: number }[] = []

  /** The log's authority changed, or keys came: frames held for an unknown sender are looked at again. */
  authorityChanged(): void {
    const now = this.#host.now()
    for (const { bytes, source, expiresAtMs } of this.#unresolved.splice(0)) {
      // As sent: one from a device whose clock is behind is read on this one's (`signalClockOffset`)
      if (expiresAtMs <= now - LOG_SIGNAL_MAX_CLOCK_OFFSET_MS) continue
      this.#diag.dropped.unknownAuthor -= 1
      void this.#receive(bytes, source).catch(() => undefined)
    }
    if (this.#parked.length === 0) return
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
    if (frame.topic !== LOG_RTC_SIGNAL_TOPIC && frame.topic !== LOG_CLAIMS_TOPIC && frame.topic !== LOG_DRAFTS_TOPIC && frame.to === null && !this.isJoined(frame.topic)) { this.#diag.dropped.notJoined += 1; return false }
    // A rendezvous message is always addressed: the frame's recipient is the message's
    if (frame.topic === LOG_RTC_SIGNAL_TOPIC && frame.to === null) { this.#diag.dropped.invalid += 1; return false }
    const text = await this.#host.open(frame.topic, frame.body)
    if (text === null) { this.#diag.dropped.undecryptable += 1; return false }
    let payload: unknown
    try { payload = decodeLogWire(text) } catch { this.#diag.dropped.invalid += 1; return false }
    if (frame.topic === LOG_CLAIMS_TOPIC) { this.#host.claimsAsked(frame.author, payload); return true }
    if (frame.topic === LOG_DRAFTS_TOPIC) { this.#host.drafted(frame.author, payload, frame.body.kind === 'sealed' ? frame.body.group : null); return true }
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

/** What `LogSignals` remembers of a session whose frames it took (`#remember`). */
interface SeenSession {
  /** The newest sequence taken (-1: none but presence). */
  high: number
  /** That frame's issue time as sent less its arrival time on this device's clock. */
  ahead: number
  /** Bit `seq % SEQ_WINDOW`: taken, for the sequences after `high - SEQ_WINDOW` up to `high`. */
  readonly window: Uint32Array
  /** Presence frames' sequences taken: the newest `PRESENCE_SEQS_KEPT`, ascending. */
  readonly presence: number[]
  /** Until when a copy of a frame taken could still be read (`signalClockOffset`). */
  until: number
}

/** The session a frame id names: `author-digest:session` (a tick's id carries its anchor's). */
function seenSession(id: string): string {
  return id.slice(0, id.lastIndexOf(':'))
}

function windowHas(window: Uint32Array, seq: number): boolean {
  const bit = seq % SEQ_WINDOW
  return (window[bit >>> 5]! & (1 << (bit & 31))) !== 0
}

function windowSet(window: Uint32Array, seq: number, taken: boolean): void {
  const bit = seq % SEQ_WINDOW
  if (taken) window[bit >>> 5]! |= 1 << (bit & 31)
  else window[bit >>> 5]! &= ~(1 << (bit & 31))
}

function assertAppTopic(topic: string): void {
  if (typeof topic !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,159}$/u.test(topic)) throw Object.assign(new Error('SIGNAL_TOPIC_INVALID'), { code: 'SIGNAL_TOPIC_INVALID' })
  if (topic.startsWith(LOG_RESERVED_TOPIC_PREFIX) || topic === LOG_RTC_SIGNAL_TOPIC) throw Object.assign(new Error('SIGNAL_TOPIC_RESERVED'), { code: 'SIGNAL_TOPIC_RESERVED' })
}

const linkDigestCache = new Map<string, string>()

/** What presence publishes for a link to `session` of `device`: the first 16 hex characters of SHA-256(key id ‖ session). */
export function linkDigestOf(device: PrincipalId, session: string): string {
  const member = signalMember(device, session)
  let digest = linkDigestCache.get(member)
  if (digest !== undefined) return digest
  digest = bytesToHex(sha256Sync(hexToBytes(device + session))).slice(0, LINK_DIGEST_CHARS)
  if (linkDigestCache.size >= 4096) linkDigestCache.clear()
  linkDigestCache.set(member, digest)
  return digest
}

interface HeldPresence {
  readonly entry: LogPresenceMember
  readonly frame: LogSignalFrame
}

/** A chain another session's signed presence anchored, and the newest step it revealed. */
interface HeldChain {
  readonly member: string
  readonly anchor: LogSignalFrame & { readonly chain: SignalChain }
  /** How long presence lasts after a step's time. */
  readonly liveMs: number
  step: number
  value: Uint8Array
  tick: LogSignalFrame | null
}

/** This session's own chain: its values, the frame that anchored it and what it said. */
interface OwnChain {
  readonly values: readonly Uint8Array[]
  readonly anchor: LogSignalFrame
  readonly content: string
  revealed: number
  tick: LogSignalFrame | null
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
  /** Chains of other sessions, by `keyId:session`. */
  readonly #chains = new Map<string, HeldChain>()
  #own: OwnChain | null = null
  readonly #listeners = new Set<(entries: readonly LogPresenceEntry[]) => void>()
  #state: unknown = null
  #active = false
  readonly #due = new DueWork()
  #publishing: Promise<void> | null = null
  #again = false
  #last: LogSignalFrame | null = null
  /** Whether this session's first presence went out (through the relay to every reader). */
  #announced = false

  constructor(signals: LogSignals, host: LogSignalsHost, ttlMs: number) {
    if (!Number.isSafeInteger(ttlMs) || ttlMs < 1_000 || ttlMs > LOG_SIGNAL_MAX_TTL_MS) throw new Error('PRESENCE_TTL_INVALID')
    this.#signals = signals
    this.#host = host
    this.#ttlMs = ttlMs
    host.lifetime.addEventListener('abort', () => { this.#due.end() }, { once: true })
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
    this.#emit()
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
  #hadLinks = false
  linksChanged(): void {
    if (!this.#active) return
    const hasLinks = this.#signals.linkDigests().length > 0
    // Publish promptly on the 0 -> 1 link transition so multi-hop routing sees the link at once;
    // coalesce subsequent link bursts over a short window.
    const delayMs = !this.#hadLinks && hasLinks ? 25 : PRESENCE_LINKS_COALESCE_MS
    this.#hadLinks = hasLinks
    this.#due.in('links', delayMs, () => { this.changed() })
  }

  #publish(): Promise<void> {
    if (this.#publishing !== null) { this.#again = true; return this.#publishing }
    this.#publishing = (async () => {
      do {
        this.#again = false
        // Before the first announcement, yield one macrotask so open() + initial sync()/joins
        // settle together; once announced, coalesce synchronous state bursts on a microtask
        // with zero timer clamp.
        if (!this.#announced) await new Promise(resolve => setTimeout(resolve, 0))
        else await Promise.resolve()
        // Left while this waited (`leave`): an online frame now would follow the offline one and
        // show the device online again until it expired
        if (!this.#active || this.#host.lifetime.aborted) return
        // This frame carries the links as they are now
        this.#due.drop('links')
        const payload = this.#payload(true)
        const content = encodeLogWire(payload)
        const own = this.#own
        // Nothing changed since the chain's frame: reveal its next step instead of signing
        if (this.#announced && own !== null && own.content === content && own.anchor.chain !== undefined) {
          const step = Math.min(own.anchor.chain.steps, Math.floor((this.#host.now() - own.anchor.issuedAtMs) / own.anchor.chain.stepMs))
          if (step > own.revealed) {
            try {
              own.tick = await this.#signals.sendTick(own.anchor, step, own.values[step]!)
              own.revealed = step
            } catch {
              // The relay lost the chain (or is down): the next publication anchors a new one
              this.#own = null
            }
            continue
          }
          if (step < own.anchor.chain.steps) continue
        }
        try {
          const steps = this.#chainSteps()
          const values = steps > 0 ? createSignalChain(steps) : null
          const chain = values === null ? undefined : { head: bytesToHex(values[0]!), steps, stepMs: this.#stepMs() }
          const frame = await this.#signals.sendReserved(LOG_PRESENCE_TOPIC, payload, this.#ttlMs, { announce: !this.#announced, ...(chain !== undefined ? { chain } : {}) })
          this.#last = frame
          // A link frame anchors nothing: a chain anchored before stays while it says the same
          if (frame.signed) this.#own = values !== null && frame.chain !== undefined ? { values, anchor: frame, content, revealed: 0, tick: null } : null
          this.#announced = true
        } catch { /* Offline or no key yet: the refresh tries again */ }
      } while (this.#again)
    })().finally(() => {
      this.#publishing = null
      this.#schedule()
    })
    return this.#publishing
  }

  /** The refresh interval, and a chain's step. */
  #stepMs(): number {
    return Math.max(500, Math.floor(this.#ttlMs / 3))
  }

  /** Steps a chain gets: as many refreshes as fit in a frame's longest life after its presence's. */
  #chainSteps(): number {
    return Math.max(0, Math.min(MAX_PRESENCE_CHAIN_STEPS, Math.floor((LOG_SIGNAL_MAX_TTL_MS - this.#ttlMs) / this.#stepMs())))
  }

  #payload(online: boolean): unknown {
    const extra = this.#host.affinityTopics?.() ?? []
    const topics = extra.length === 0 ? this.#signals.joined() : [...new Set([...this.#signals.joined(), ...extra])].sort()
    return { online, state: this.#state, topics, links: this.#signals.linkDigests() }
  }

  #schedule(): void {
    this.#due.drop('refresh')
    if (this.#active) this.#due.in('refresh', this.#stepMs(), () => { this.changed() })
  }

  /** Tell the others this device left (short-lived offline state); the session is closing. */
  async leave(): Promise<void> {
    if (!this.#active) return
    this.#active = false
    this.#due.drop('refresh')
    this.#due.drop('links')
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
    // A session's frames are numbered in the order it sent them: a lower number is older, whatever
    // its time says. (A frame read on the receiver's clock, `signalClockOffset`, takes its arrival
    // as its issue time, so an old frame an untrusted relay held back would otherwise look newest.)
    if (held !== undefined && (held.frame.seq > frame.seq || held.entry.issuedAtMs > entry.issuedAtMs || (held.entry.issuedAtMs === entry.issuedAtMs && held.frame.seq >= frame.seq))) return false
    const fresh = held === undefined || (!held.entry.online && entry.online) || held.entry.expiresAtMs <= this.#host.now()
    this.#held.set(member, { entry, frame })
    // A newer signed frame replaces the session's chain (with its own, or none); a link frame
    // leaves it, since the sender may still refresh other members through it. A sibling session of
    // this device (`via: 'tab'`) refreshes its presence by chain too
    if (frame.signed && (frame.author !== this.#host.id || frame.session !== this.#signals.session)) {
      const key = `${frame.author}:${frame.session}`
      if (frame.chain === undefined) this.#chains.delete(key)
      else {
        this.#chains.set(key, {
          member, anchor: frame as LogSignalFrame & { readonly chain: SignalChain }, liveMs: entry.expiresAtMs - frame.issuedAtMs,
          step: 0, value: hexToBytes(frame.chain.head), tick: null,
        })
      }
    }
    this.#signals.presenceUpdated(member)
    if (held === undefined) this.#bound(frame.author)
    this.#scheduleExpiry()
    this.#emit()
    // The answer must carry a frame the newcomer can check: a new anchor, not a tick of one it lacks
    if (viaRelay && fresh && entry.online && frame.author !== this.#host.id) {
      this.#own = null
      // Lapsed already on this device's clock, which then runs ahead of the sender's: it is no member to send the answer
      // to, so announce. The sender corrects for the difference as it reads it
      if (entry.expiresAtMs <= this.#host.now()) this.#announced = false
      this.changed()
    }
    return true
  }

  /**
   * A tick of a chain this device holds: the frame to forward (the anchor's fields, the tick's
   * bytes) once it hashes back to the newest step held, or why not. A lost tick costs nothing
   * (the next hashes further back); an older or repeated one is stale.
   */
  tick(tick: PresenceTick): LogSignalFrame | 'unknown' | 'stale' | 'expired' | 'forged' {
    const chain = this.#chains.get(`${tick.authorKeyId}:${tick.session}`)
    if (chain === undefined) return 'unknown'
    const now = this.#host.now()
    const { anchor } = chain
    if (anchor.expiresAtMs <= now) { this.#chains.delete(`${tick.authorKeyId}:${tick.session}`); return 'expired' }
    if (tick.step <= chain.step) return 'stale'
    const at = anchor.issuedAtMs + tick.step * anchor.chain.stepMs
    // A step revealed before its time would claim presence the device has not shown yet
    if (tick.step > anchor.chain.steps || at > now + LOG_SIGNAL_MAX_SKEW_MS) return 'forged'
    if (!checkSignalChain(chain.value, chain.step, tick.value, tick.step)) return 'forged'
    chain.step = tick.step
    chain.value = tick.value
    const frame: LogSignalFrame = { ...anchor, bytes: tick.bytes, id: `${anchor.id}#${tick.step}`, tick: tick.step, signed: true }
    chain.tick = frame
    const held = this.#held.get(chain.member)
    if (held !== undefined) {
      const expiresAtMs = Math.max(held.entry.expiresAtMs, Math.min(at + chain.liveMs, anchor.expiresAtMs))
      if (expiresAtMs !== held.entry.expiresAtMs) {
        this.#held.set(chain.member, { entry: { ...held.entry, expiresAtMs }, frame: held.frame })
        this.#scheduleExpiry()
        this.#emit()
      }
    }
    return frame
  }

  /** At most `MAX_PRESENCE_SESSIONS` held for one device: the least recently published go. */
  #bound(device: PrincipalId): void {
    const sessions = [...this.#held].filter(([, { entry }]) => entry.device === device)
    if (sessions.length <= MAX_PRESENCE_SESSIONS) return
    sessions.sort((a, b) => a[1].entry.issuedAtMs - b[1].entry.issuedAtMs)
    for (const [member] of sessions.slice(0, sessions.length - MAX_PRESENCE_SESSIONS)) this.#held.delete(member)
  }

  #scheduleExpiry(): void {
    this.#due.drop('expiry')
    let next = Infinity
    for (const { entry } of this.#held.values()) next = Math.min(next, entry.expiresAtMs)
    if (next === Infinity) return
    this.#due.in('expiry', Math.max(0, next - this.#host.now()) + 1, () => {
      const now = this.#host.now()
      let removed = false
      for (const [member, { entry }] of this.#held) if (entry.expiresAtMs <= now) { this.#held.delete(member); removed = true }
      for (const [key, chain] of this.#chains) if (chain.anchor.expiresAtMs <= now || !this.#held.has(chain.member)) this.#chains.delete(key)
      this.#scheduleExpiry()
      if (removed) this.#emit()
    })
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

  /**
   * This session's presence as a newly opened sibling session can check it: the chain's anchor and
   * newest tick, or the last frame when it is signed. Empty when there is none unexpired; null when
   * the last frame went to links alone, unsigned (`LogSignals` publishes again, signed for them).
   */
  siblingFrames(): Uint8Array[] | null {
    const now = this.#host.now()
    const own = this.#own
    if (own !== null && own.anchor.expiresAtMs > now && this.#last !== null && (this.#last === own.anchor || !this.#last.signed)) {
      return own.tick === null ? [own.anchor.bytes] : [own.anchor.bytes, own.tick.bytes]
    }
    if (this.#last === null || this.#last.expiresAtMs <= now) return []
    return this.#last.signed ? [this.#last.bytes] : null
  }

  /** A device's presence, its sessions merged; none for a device that may not use signals now (a ban). */
  get(device: PrincipalId): LogPresenceEntry | undefined {
    const now = this.#host.now()
    if (!this.#host.mayUseSignals(device)) return undefined
    const sessions = [...this.#held.values()].filter(({ entry }) => entry.device === device && entry.expiresAtMs > now).map(({ entry }) => entry)
    return sessions.length === 0 ? undefined : mergePresence(sessions)
  }

  /** One session's presence. */
  member(device: PrincipalId, session: string): LogPresenceMember | undefined {
    const held = this.#held.get(signalMember(device, session))
    return held !== undefined && held.entry.expiresAtMs > this.#host.now() && this.#host.mayUseSignals(device) ? held.entry : undefined
  }

  /**
   * Frames of the current set for a neighbour whose link just opened: this device's own (a link
   * frame is this device's own on any of its links) and the others' signed ones (a link frame
   * another device sent this one authenticates nothing to a third).
   */
  frames(): Uint8Array[] {
    const now = this.#host.now()
    const out: Uint8Array[] = []
    // A chain goes as its anchor and newest tick, which a receiver checks against it
    const own = this.#own
    if (own !== null && own.anchor.expiresAtMs > now && this.#last !== null && (this.#last === own.anchor || !this.#last.signed)) {
      out.push(own.anchor.bytes)
      if (own.tick !== null) out.push(own.tick.bytes)
    } else if (this.#last !== null && this.#last.expiresAtMs > now) out.push(this.#last.bytes)
    const chains = new Map([...this.#chains.values()].map(c => [c.member, c]))
    for (const [member, { entry, frame }] of this.#held) {
      // A banned device's presence goes to nobody
      if (entry.expiresAtMs <= now || !this.#host.mayUseSignals(entry.device)) continue
      const chain = chains.get(member)
      if (chain !== undefined && chain.anchor.expiresAtMs > now) {
        out.push(chain.anchor.bytes)
        if (chain.tick !== null) out.push(chain.tick.bytes)
      } else if (frame.signed) out.push(frame.bytes)
    }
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
  const v = value as { online?: unknown; state?: unknown; topics?: unknown; links?: unknown } | null
  if (v === null || typeof v !== 'object' || typeof v.online !== 'boolean') return null
  if (!Array.isArray(v.topics) || v.topics.length > MAX_PRESENCE_TOPICS || !v.topics.every(t => typeof t === 'string' && t.length <= 160)) return null
  if (!Array.isArray(v.links) || v.links.length > MAX_PRESENCE_LINKS || !v.links.every(l => typeof l === 'string' && /^[0-9a-f]{16}$/u.test(l))) return null
  if (new TextEncoder().encode(encodeLogWire(v.state ?? null)).byteLength > MAX_PRESENCE_STATE_BYTES) return null
  return {
    device: frame.author, session: frame.session, online: v.online, state: v.state ?? null, topics: v.topics as string[], links: v.links as string[],
    issuedAtMs: frame.issuedAtMs,
    // A chain's anchor lives on for its ticks; its presence alone lasts its time to live
    expiresAtMs: frame.chain === undefined ? frame.expiresAtMs : frame.expiresAtMs - frame.chain.steps * frame.chain.stepMs,
  }
}
