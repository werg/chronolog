import { readClaimAsk } from './claims-needed.js'
import { guestMaySignal } from './authority-credentials.js'
import { domainLabel } from './domain-records.js'
import type { LogBoot } from './log-application-boot.js'
import type { LogDraftDesk } from './log-application-drafts.js'
import type { LogLife } from './log-application-life.js'
import type { OpenLogApplicationOptions } from './log-application-options.js'
import type { LogPeers } from './log-application-peers.js'
import type { LogRights } from './log-application-rights.js'
import type { LogSignalStream } from './log-application-signal-stream.js'
import type { LogSync } from './log-application-sync.js'
import { domainRecordOf } from './log-session-genesis.js'
import type { TagRelay } from './log-session-tags.js'
import type { DomainLogGenesis, LogPrincipalIdentity, LogSession } from './log-session.js'
import { DEFAULT_PRESENCE_TTL_MS, LOG_CLAIMS_TOPIC, LOG_DRAFTS_TOPIC } from './log-signal-constants.js'
import type { LogSignalBody } from './log-signal-frame.js'
import type { LogPresenceEntry, LogPresenceMember, LogSignal, LogSignalDiagnostics, LogSignalSendOptions, LogSignals } from './log-signals.js'
import type { TagMailer } from './tag-mail.js'
import { ROOT_TOPIC, bytesToHex, decodeUtf8, principalOf, utf8, type PrincipalId } from '@chronolog/canonical'
import { decryptEpochPayload, encryptEpochPayload } from '@chronolog/crypto'

/** Whoever hears later that somebody waits for claims needn't act on it. */
const CLAIMS_ASKED_TTL_MS = 10_000

/**
 * `app.signals`: live signals, each a frame signed by the sending device (`log-signal-frame.ts`)
 * and verified on receipt whatever path it took; on a private log the payload is sealed under its
 * key group. Topics are groups: subscribing to a topic (or `join`) joins it, and a frame goes only
 * to the members that joined its topic, over links among them first and the service relay for
 * members no link reaches. On a public log guests may listen, and may send when anyone can write
 * as a guest. Never stored.
 */
export interface LogSignalsApi {
  readonly available: true
  /** `peers` while the session runs the peer mesh (`peers` option), else `relay`. */
  readonly delivery: 'peers' | 'relay'
  /** This session's id among the device's sessions (each tab or process has its own): signed into its frames. */
  readonly session: string
  /**
   * Whether this device may send (a reader, or a guest where anyone may write). A visitor on a page
   * it only reads hears signals and sends none: `send` fails with `SIGNAL_UNAUTHORIZED` at once,
   * and its presence and mesh stay silent.
   */
  readonly canSend: boolean
  /** Sign and send; resolves once handed to links and the relay (no receipt). */
  send(topic: string, payload: unknown, options?: LogSignalSendOptions): Promise<{ readonly seq: number }>
  /** Signals of `topics` (every application topic when omitted) until `signal` aborts; joins their groups meanwhile. */
  subscribe(options?: { readonly topics?: readonly string[]; readonly signal?: AbortSignal }): AsyncIterable<LogSignal>
  /** Join a topic's group without subscribing (presence says so; the mesh links group members). Returns the leave. */
  join(topic: string): () => void
  /** Leave a topic's group once (each `join` counts). */
  leave(topic: string): void
  /** Topics this device joined. */
  joined(): readonly string[]
  /** Counters of sent, delivered, forwarded and dropped frames (by reason). */
  diagnostics(): LogSignalDiagnostics
}

/** `app.presence`: one signed, latest-value-per-device presence with a TTL. */
export interface LogPresenceApi {
  /** Publish this device's state (JSON, at most 1 KiB; null clears it). */
  set(state: unknown): Promise<void>
  /** This device's state as last set. */
  readonly state: unknown
  /** Start publishing this device's presence without a state. */
  start(): void
  /**
   * The latest unexpired presence of every device but this session (offline ones until they
   * expire), this device's other sessions (tabs) merged into its own entry.
   */
  list(): readonly LogPresenceEntry[]
  /** Devices online now other than this session: this device too while another of its tabs is online. */
  online(): readonly LogPresenceEntry[]
  get(device: string): LogPresenceEntry | undefined
  /** Each session's presence (a device's tabs and processes each publish their own; `list` merges them per device). */
  members(): readonly LogPresenceMember[]
  onChange(listener: (entries: readonly LogPresenceEntry[]) => void): () => void
  readonly ttlMs: number
}

/** What `LogLiveSignals` works with. */
export interface LogLiveSignalsParts {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly options: Pick<OpenLogApplicationOptions, 'presence'>
  readonly life: LogLife
  readonly clock: () => number
  readonly boot: Pick<LogBoot, 'answered_'>
  readonly drafts: Pick<LogDraftDesk, 'receive_' | 'showAgain_'>
  readonly peers: Pick<LogPeers, 'canPeerLink' | 'enabled_'>
  readonly rights: Pick<LogRights, 'can'>
  readonly stream: Pick<LogSignalStream, 'pushed_' | 'start_'>
  readonly sync: Pick<LogSync, 'paused_'>
}

/** Live signals and presence: signed frames over links first, the service relay for the rest. The engine (`log-signals.ts`) loads on first use. */
export class LogLiveSignals {
  readonly #parts: LogLiveSignalsParts
  readonly #session: LogSession

  constructor(parts: LogLiveSignalsParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  #signalEngine: LogSignals | null = null
  get engine_(): LogSignals | null { return this.#signalEngine }

  #signalEngineLoading: Promise<LogSignals> | null = null

  #signalSessionId: string | null = null

  readonly #pendingSignalJoins = new Map<string, number>()

  #pendingPresenceStart = false

  #pendingPresenceState: unknown = null

  readonly #pendingPresenceListeners = new Map<(entries: readonly LogPresenceEntry[]) => void, { stop?: () => void }>()

  get #signalSession(): string {
    return this.#signalSessionId ??= bytesToHex(crypto.getRandomValues(new Uint8Array(16)))
  }

  /** Load and initialize the signal and presence engine (`log-signals.ts`) on first use. */
  load_(): Promise<LogSignals> {
    if (this.#signalEngine !== null) return Promise.resolve(this.#signalEngine)
    if (this.#signalEngineLoading !== null) return this.#signalEngineLoading
    const app = this
    const now = this.#parts.clock
    const session = this.#signalSession
    const loading = import(/*! @chronolog-lazy */ './log-signals.js').then(({ LogSignals: Signals }) => {
      if (this.#signalEngine !== null) return this.#signalEngine
      const engine = new Signals({
        logId: this.#parts.genesis.logId,
        id: this.#parts.identity.id,
        signingSeed: this.#parts.identity.signingSeed,
        lifetime: this.#parts.life.signal,
        now,
        mayUseSignals: author => app.#mayUseSignals(author),
        keyOf: app.#session.keyOf,
        // Whoever relays signals answers, whatever else of the service is out: a new device finds the others by it
        missesKey: id => { void app.#session.wantKeys([id], true) },
        passKey: key => { app.#session.keys.pass(key) },
        isReader: device => app.#parts.peers.canPeerLink(device),
        seal: (topic, text, group) => app.#sealSignal(topic, text, group),
        open: (topic, body) => app.#openSignal(topic, body),
        relay: (frame, to) => app.#relayFrame(frame, to),
        wakeRelay: () => app.#parts.stream.start_(),
        claimsAsked: (by, payload) => {
          const ask = readClaimAsk(payload)
          if (ask !== null) app.#session.claimsAsked(by, ask)
        },
        drafted: (by, payload, group) => { app.#parts.drafts.receive_(by, payload, group) },
        affinityTopics: () => app.#session.interests.joined(),
      }, {
        session,
        ...(this.#parts.options.presence?.ttlMs !== undefined ? { presenceTtlMs: this.#parts.options.presence.ttlMs } : {}),
        ...(this.#parts.options.presence?.siblings !== undefined ? { siblings: this.#parts.options.presence.siblings } : {}),
      })
      this.#signalEngine = engine
      this.#session.onKeys(() => engine.authorityChanged())
      let there = new Set<string>()
      engine.presence.onChange(entries => {
        this.#session.claimPeersChanged()
        const nowOnline = new Set(entries.filter(e => e.online).map(e => e.device)), came = [...nowOnline].some(device => !there.has(device))
        there = nowOnline
        if (came) this.#parts.drafts.showAgain_()
      })
      if (this.#parts.sync.paused_) engine.setPaused(true)
      for (const [listener, entry] of this.#pendingPresenceListeners) {
        entry.stop = engine.presence.onChange(listener)
      }
      this.#pendingPresenceListeners.clear()
      for (const [topic, count] of this.#pendingSignalJoins) {
        for (let i = 0; i < count; i++) engine.join(topic)
      }
      this.#pendingSignalJoins.clear()
      if (this.#pendingPresenceStart) {
        this.#pendingPresenceStart = false
        engine.presence.start()
      }
      return engine
    })
    loading.catch(() => { if (this.#signalEngineLoading === loading) this.#signalEngineLoading = null })
    return this.#signalEngineLoading = loading
  }

  #relayChain: Promise<void> = Promise.resolve()

  /** Votes by tag over the service (tag-mail.ts), for those whom no link leads to. Only who votes with many others loads what they need. */
  readonly #tagRelay: TagRelay & { take(payload: unknown): Promise<void> } = {
    online: () => {
      const engine = this.#signalEngine
      if (engine === null) {
        this.#pendingPresenceStart = true
        void this.load_().catch(() => undefined)
        return new Set()
      }
      const { presence } = engine
      // Whoever votes so has to be seen, and to listen
      if (!presence.active) presence.start()
      return this.#parts.stream.pushed_ ? new Set(presence.online().map(e => e.device)) : new Set()
    },
    send: mail => { void this.#tagMailer().then(mailer => { mailer.send(mail) }).catch(() => undefined) },
    take: async payload => {
      const { tags } = this.#session
      if (tags !== null) await tags.receiveMail(this.#tagRelay, (await import('./tag-mail.js')).openTagMail((payload as { m?: unknown } | null)?.m))
    },
  }
  get tagRelay_(): TagRelay & { take(payload: unknown): Promise<void> } { return this.#tagRelay }

  #mailer: Promise<TagMailer> | null = null

  #tagMailer(): Promise<TagMailer> {
    return this.#mailer ??= import('./tag-mail.js').then(({ TagMailer }) => new TagMailer({
      logId: this.#parts.genesis.logId, identity: this.#parts.identity, now: this.#parts.clock,
      relay: async (frame, to) => { if (!this.#parts.sync.paused_) await this.#relayFrame(frame, to) },
    }))
  }

  /** One at a time, in order, on the signal stream. The relay may have nothing by this device yet: with the key beside the frame it can check it. */
  async #relayFrame(frame: Uint8Array, to: PrincipalId | null, withKey = false): Promise<void> {
    const sent = this.#relayChain.then(() => this.#session.relaySignalFrame(frame, to, withKey))
    this.#relayChain = sent.then(() => undefined, () => undefined)
    try { await sent } catch (error) {
      if (withKey || !String((error as Error)?.message).includes('SIGNAL_AUTHOR_UNKNOWN')) throw error
      await this.#relayFrame(frame, to, true)
    }
  }

  /**
   * Who may send signals here, as the relay admits them, judged by the latest authority: a reader;
   * on a log whose signal domain is public and a guest key or account not banned, anyone where
   * anyone may write, or a signed-in guest within the window of the sign-in its guest facts folded
   * here carried (`guestMaySignal`). Frames and presence from anyone else are dropped. This device
   * too, when it writes as a guest.
   */
  #mayUseSignals(author: string): boolean {
    if (this.#parts.rights.can('read', { who: author })) return true
    // This device before it read the log's authority from anywhere (a cold device the service does
    // not answer): it cannot know its own admission yet, so it announces itself; every receiver (and
    // the relay) judges its frames by its own authority, so a link that brings the authority starts
    if (author === this.#parts.identity.id && !this.#parts.boot.answered_ && (this.#session.authority?.size ?? 0) === 0) return true
    if (domainLabel(domainRecordOf(this.#parts.genesis, ROOT_TOPIC)) !== 'public') return false
    const regs = this.#session.authority?.latest().registers
    if (regs === undefined) return false
    return guestMaySignal(regs, author, this.#session.signedInGuest(author), this.#parts.clock())
  }

  /** The group a private log's signals are sealed under (those of the root), or null when public. */
  #signalGroup(): string | null {
    const label = domainLabel(domainRecordOf(this.#parts.genesis, ROOT_TOPIC)!)
    return label === 'public' ? null : label
  }

  #signalAad(topic: string): Uint8Array {
    return utf8(`chronolog/signal/v1:${this.#parts.genesis.logId}:${topic}`)
  }

  async #sealSignal(topic: string, text: string, group = this.#signalGroup()): Promise<LogSignalBody> {
    if (group === null) return { kind: 'clear', text }
    const held = this.#session.getGroupKey(group)
    if (held === null) throw Object.assign(new Error('SIGNAL_KEY_MISSING'), { code: 'SIGNAL_KEY_MISSING' })
    const sealed = await encryptEpochPayload(held.key, utf8(text), this.#signalAad(topic))
    return { kind: 'sealed', group, epoch: held.epoch, nonce: sealed.nonce, ciphertext: sealed.ciphertext }
  }

  async #openSignal(topic: string, body: LogSignalBody): Promise<string | null> {
    // A draft is sealed for its domain's readers. Whether it was, `LogDrafts.receive` looks at
    const group = topic === LOG_DRAFTS_TOPIC ? body.kind === 'sealed' ? body.group : null : this.#signalGroup()
    if (group === null) return body.kind === 'clear' ? body.text : null
    if (body.kind !== 'sealed' || body.group !== group) return null
    const held = this.#session.getGroupKey(group, body.epoch)
    if (held === null) return null
    try {
      const plain = await decryptEpochPayload(held.key, body, this.#signalAad(topic))
      return decodeUtf8(plain)
    } catch {
      return null
    }
  }

  /**
   * Live signals: ephemeral messages between readers, each a frame signed by the sending device
   * (`log-signal-frame.ts`) and verified on receipt whatever path it took. On a private log the
   * payload is sealed under its key group. Topics are groups: subscribing to a topic (or `join`)
   * joins it, and a frame goes only to the members that joined its topic, over links among them
   * first and the service relay for members no link reaches. On a public log guests may listen,
   * and may send when anyone can write as a guest. Never stored.
   */
  #signalsApi: LogSignalsApi | null = null

  #presenceApi: LogPresenceApi | null = null

  get signals(): LogSignalsApi {
    if (this.#signalsApi !== null) return this.#signalsApi
    const app = this
    return this.#signalsApi = {
      available: true,
      get delivery() { return app.#parts.peers.enabled_ ? 'peers' : 'relay' },
      get session() { return app.#signalEngine?.session ?? app.#signalSession },
      get canSend() { return app.#signalEngine?.canSend ?? app.#mayUseSignals(app.#parts.identity.id) },
      send: async (topic, payload, options = {}) => (await app.load_()).send(topic, payload, options),
      subscribe: (options = {}) => {
        const loading = app.load_()
        void loading.catch(() => undefined)
        return {
          async *[Symbol.asyncIterator]() {
            const engine = await loading
            yield* engine.subscribe(options)
          },
        }
      },
      join: topic => {
        let left = false
        if (app.#signalEngine !== null) {
          const leave = app.#signalEngine.join(topic)
          app.#signalEngine.presence.start()
          return leave
        }
        app.#pendingSignalJoins.set(topic, (app.#pendingSignalJoins.get(topic) ?? 0) + 1)
        app.#pendingPresenceStart = true
        void app.load_().catch(() => undefined)
        return () => {
          if (left) return
          left = true
          if (app.#signalEngine !== null) { app.#signalEngine.leave(topic); return }
          const n = app.#pendingSignalJoins.get(topic) ?? 0
          if (n <= 1) app.#pendingSignalJoins.delete(topic)
          else app.#pendingSignalJoins.set(topic, n - 1)
        }
      },
      leave: topic => {
        if (app.#signalEngine !== null) { app.#signalEngine.leave(topic); return }
        const n = app.#pendingSignalJoins.get(topic) ?? 0
        if (n <= 1) app.#pendingSignalJoins.delete(topic)
        else app.#pendingSignalJoins.set(topic, n - 1)
      },
      joined: () => app.#signalEngine !== null ? app.#signalEngine.joined() : [...app.#pendingSignalJoins.keys()].sort(),
      diagnostics: () => app.#signalEngine?.diagnostics() ?? {
        sent: 0, signed: 0, linkOnly: 0, ticks: 0, delivered: 0, rendezvous: 0, viaPeer: 0, viaRelay: 0, viaTab: 0, forwarded: 0, relayed: 0,
        dropped: { invalid: 0, forged: 0, duplicate: 0, expired: 0, unauthorized: 0, unknownAuthor: 0, unknownChain: 0, undecryptable: 0, notJoined: 0, notForMe: 0, late: 0 },
      },
    }
  }

  /**
   * One presence for the log: each member's signed state (online, an optional user-defined JSON
   * value of at most 1 KiB, the topics it joined, its links) with a TTL, latest value per device.
   * Publishing starts with `set`, a `join`, a subscription or the peer mesh, and is refreshed before
   * the TTL runs out; a newly linked neighbour receives the current set when the link opens.
   */
  get presence(): LogPresenceApi {
    if (this.#presenceApi !== null) return this.#presenceApi
    const app = this
    return this.#presenceApi = {
      set: async state => {
        app.#pendingPresenceState = state
        await (await app.load_()).presence.set(state)
      },
      get state() { return app.#signalEngine !== null ? app.#signalEngine.presence.state : app.#pendingPresenceState },
      start: () => {
        if (app.#signalEngine !== null) { app.#signalEngine.presence.start(); return }
        app.#pendingPresenceStart = true
        void app.load_().catch(() => undefined)
      },
      list: () => app.#signalEngine?.presence.entries() ?? [],
      online: () => app.#signalEngine?.presence.online() ?? [],
      get: device => app.#signalEngine?.presence.get(principalOf(device)),
      members: () => app.#signalEngine?.presence.members() ?? [],
      onChange: listener => {
        if (app.#signalEngine !== null) return app.#signalEngine.presence.onChange(listener)
        const entry: { stop?: () => void } = {}
        app.#pendingPresenceListeners.set(listener, entry)
        void app.load_().catch(() => undefined)
        return () => {
          app.#pendingPresenceListeners.delete(listener)
          entry.stop?.()
        }
      },
      get ttlMs() { return app.#signalEngine?.presence.ttlMs ?? app.#parts.options.presence?.ttlMs ?? DEFAULT_PRESENCE_TTL_MS },
    }
  }

  /** Who could claim a step beside this device, and how they are asked (`LogSession.claimPeers`). */
  readonly claimPeers_: NonNullable<LogSession['claimPeers']> = {
    online: () => this.#signalEngine !== null
      ? (this.#signalEngine.presence.active ? new Set(this.#signalEngine.presence.online().map(e => e.device)) : null)
      : (this.#pendingPresenceStart ? new Set() : null),
    ask: ask => { void this.load_().then(s => s.sendReserved(LOG_CLAIMS_TOPIC, ask, CLAIMS_ASKED_TTL_MS)).catch(() => undefined) },
  }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogLiveSignalsCalls = Pick<LogLiveSignals, 'signals' | 'presence'>
