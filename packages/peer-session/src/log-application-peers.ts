import { guestMaySignal } from './authority-credentials.js'
import { opensWrites } from './authority-asked.js'
import { domainLabel } from './domain-records.js'
import type { LogCheckpointStarts } from './log-application-checkpoint-starts.js'
import type { LogGroupKeys } from './log-application-group-keys.js'
import type { LogLife } from './log-application-life.js'
import type { LogRights } from './log-application-rights.js'
import type { LogLiveSignals } from './log-application-signals.js'
import type { LogStatusFeed } from './log-application-status.js'
import type { LogSync } from './log-application-sync.js'
import type { LogApplicationSession } from './log-application.js'
import type { LogPeerInfo, LogPeerLinkConnection, LogPeerMesh, LogPeersIce, LogPeersOptions } from './log-peer-mesh.js'
import { domainRecordOf } from './log-session-genesis.js'
import type { DomainLogGenesis, GroupLockbox, LogPrincipalIdentity, LogSession } from './log-session.js'
import type { LogSignals } from './log-signals.js'
import { ANYONE } from '@chronolog/authority'
import { ROOT_TOPIC, principalOf, type PrincipalId } from '@chronolog/canonical'

/** For so long the ICE configuration asked for ahead of the first dial serves it: a credential in it can be short-lived. */
const ICE_AHEAD_MS = 30_000

/** `app.peers`: the peer mesh's links (empty, and `connect` refused, without the `peers` option). */
export interface LogPeersApi {
  readonly enabled: boolean
  /** Linked peers now. */
  list(): readonly LogPeerInfo[]
  onChange(listener: (peers: readonly LogPeerInfo[]) => void): () => void
  /**
   * The open link to `peer` (to its `session`, else to the one of its sessions linked longest): a
   * `LogPeerConnection` (its `session` has `app:*` streams and media) or, in a Worker, a
   * `WorkerLogPeerConnection`.
   */
  connection(peer: string, session?: string): LogPeerLinkConnection | undefined
  /**
   * Link `peer` beside the neighbourhood until `signal` aborts (the peer must ask too, or have
   * room); resolves once open. `session`: that session of `peer` alone (as its presence member
   * names it), else each of its online sessions.
   */
  connect(peer: string, options?: { readonly signal?: AbortSignal; readonly session?: string }): Promise<LogPeerLinkConnection>
  /**
   * Attach an already-opened direct peer connection (e.g. from serverless `createManualPeerOffer` /
   * `acceptManualPeerOffer`) to the session's peer mesh so facts, content, presence and live signals
   * flow over it immediately. A session opened without `peers` has them from then on. Resolves to what takes it off again.
   */
  attach(connection: LogPeerLinkConnection, options?: { readonly signal?: AbortSignal }): Promise<() => Promise<void>>
  /** Resolves once every link's fact exchange is idle. */
  settled(): Promise<void>
  /** Dials this device started, dials it made in answer to a peer's hello, and dials that failed. */
  diagnostics(): { readonly dials: number; readonly answered: number; readonly failed: number }
  /**
   * Replace the ICE input (`peers.ice`) for the dials from now on, for example when the host's
   * TURN credentials were renewed. Open links keep theirs.
   */
  setIce(ice: LogPeersIce | undefined): void
}

/** What `LogPeers` works with. */
export interface LogPeersParts {
  readonly app: LogApplicationSession
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly life: LogLife
  readonly clock: () => number
  readonly groups: Pick<LogGroupKeys, 'holdsGroup'>
  readonly rights: Pick<LogRights, 'can'>
  readonly signals: Pick<LogLiveSignals, 'load_'>
  readonly starts: Pick<LogCheckpointStarts, 'takes_'>
  readonly status: Pick<LogStatusFeed, 'emit_'>
  readonly sync: Pick<LogSync, 'paused_'>
}

/** The peer mesh of an application session (`peers` option): the links to other devices, and whom this device may link. */
export class LogPeers {
  readonly #parts: LogPeersParts
  readonly #session: LogSession

  constructor(parts: LogPeersParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /** Of a session with peers: null without them. */
  #peersOptions: LogPeersOptions | null = null

  /** It comes in a file of its own, for which nothing waits as the session opens. */
  #mesh: LogPeerMesh | null = null

  #meshComing: Promise<LogPeerMesh> | null = null

  readonly #peerListeners = new Set<(peers: readonly LogPeerInfo[]) => void>()

  #api: LogPeersApi | null = null

  #ice: LogPeersIce | undefined

  /** The ICE configuration for the next dial (a provider is asked each time). */
  async #iceConfiguration(): Promise<RTCConfiguration | undefined> {
    const ice = this.#ice
    if (ice === undefined) return undefined
    const configuration = typeof ice === 'function' ? await ice() : ice
    if (configuration === null || typeof configuration !== 'object') throw Object.assign(new Error('LOG_PEERS_ICE_INVALID'), { code: 'LOG_PEERS_ICE_INVALID' })
    return configuration
  }

  /** The ICE configuration that was asked for before there was a dial: one dial takes it, soon and under the same `ice`. */
  #iceAhead: { readonly ice: LogPeersIce | undefined; readonly untilMs: number; readonly configuration: Promise<RTCConfiguration | undefined> } | null = null

  async #iceForDial(): Promise<RTCConfiguration | undefined> {
    const ahead = this.#iceAhead
    this.#iceAhead = null
    if (ahead !== null && ahead.ice === this.#ice && performance.now() < ahead.untilMs) {
      try { return await ahead.configuration } catch { /* The dial asks itself */ }
    }
    return this.#iceConfiguration()
  }

  /** Once presence shows somebody whom this device may link, what the first dial needs is fetched beside finding out whom to dial. Who is alone fetches none of it. */
  #prepareFirstDial(signals: LogSignals): void {
    const { presence } = signals
    const prepare = (): void => {
      if (this.#parts.life.closed || this.#parts.sync.paused_ || !signals.canSend || !presence.members().some(m => m.online && m.device !== this.#parts.identity.id && this.canPeerLink(m.device))) return
      off()
      void import('./log-rtc.js').catch(() => undefined)
      const configuration = this.#iceConfiguration()
      configuration.catch(() => undefined)
      this.#iceAhead = { ice: this.#ice, untilMs: performance.now() + ICE_AHEAD_MS, configuration }
    }
    const off = presence.onChange(prepare)
    prepare()
  }

  start_(options: LogPeersOptions): void {
    this.#peersOptions = options
    this.#ice = options.ice
    // Asked for again whenever the authority changes, if it didn't come
    this.#meshed().catch(() => undefined)
  }

  #meshed(): Promise<LogPeerMesh> {
    const options = this.#peersOptions
    if (options === null) return Promise.reject(Object.assign(new Error('LOG_PEERS_DISABLED'), { code: 'LOG_PEERS_DISABLED' }))
    return this.#meshComing ??= Promise.all([import('./log-peer-mesh.js'), this.#parts.signals.load_()])
      .then(([{ LogPeerMesh: Mesh }, signals]) => this.#startMesh(Mesh, options, signals))
      .catch((error: unknown) => { this.#meshComing = null; throw error })
  }

  #startMesh(Mesh: typeof LogPeerMesh, options: LogPeersOptions, signals: LogSignals): LogPeerMesh {
    if (this.#parts.life.closed) throw Object.assign(new Error('LOG_PEERS_CLOSED'), { code: 'LOG_PEERS_CLOSED' })
    void import('./log-rtc.js').catch(() => undefined)
    void this.#iceConfiguration().catch(() => undefined)
    const app = this, mesh = this.#mesh = new Mesh({
      id: this.#parts.identity.id,
      session: this.#session,
      signals,
      lifetime: this.#parts.life.signal,
      now: this.#parts.clock,
      isReader: device => app.canPeerLink(device),
      linkValidUntil: device => app.#peerLinkUntil(device),
      peerMayRead: (device, domain) => {
        const spec = app.#session.peerDomain(domain)
        if (spec === undefined) return false
        return domainLabel(spec) === 'public'
          ? app.canPeerLink(device)
          : app.#parts.rights.can('read', { who: device }) && (app.#parts.groups.holdsGroup(domainLabel(spec), device) || app.#session.votesOnDomain(domain, device))
      },
      peerReads: (device, domain) => {
        const label = domainLabel(app.#session.peerDomain(domain))
        return label !== undefined && app.#parts.rights.can('read', { who: device }) && app.#parts.groups.holdsGroup(label, device)
      },
      selfReads: domain => app.#parts.starts.takes_(domain) && !app.#session.heldForCheckpoint(domain),
      connect: async (peer, peerSession, signal, initialPeerNonce) => {
        const [{ connectLogPeer, connectWorkerLogPeer }, configuration] = await Promise.all([
          import('./log-rtc.js'),
          app.#iceForDial(),
        ])
        const common = {
          peer, peerSession, signal,
          ...(initialPeerNonce !== undefined ? { initialPeerNonce } : {}),
          ...(configuration !== undefined ? { configuration } : {}),
          ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
        }
        if (options.endpoint !== undefined) return connectWorkerLogPeer(app.#parts.app, options.endpoint, common)
        return connectLogPeer(app.#parts.app, { ...common, ...(options.createPeerConnection !== undefined ? { createPeerConnection: options.createPeerConnection } : {}) })
      },
    }, options)
    // `status.links` follows the links
    let links = 0
    mesh.onChange(peers => {
      for (const listener of this.#peerListeners) {
        try { listener(peers) } catch { /* A listener's failure is its own */ }
      }
      if (peers.length === links || this.#parts.life.closed) return
      links = peers.length
      this.#parts.status.emit_()
    })
    if (this.#parts.sync.paused_) void mesh.pause()
    this.#prepareFirstDial(signals)
    return mesh
  }

  /**
   * The peer mesh (`peers` option): the members this device links directly, and the links
   * themselves (`connection(peer)` for `app:*` streams and media; `connect(peer)` asks for a link
   * beside the neighbourhood, as a call does). Facts and signals ride the links on their own.
   */
  get api_(): LogPeersApi {
    if (this.#api !== null) return this.#api
    const app = this
    return this.#api = {
      get enabled() { return app.#peersOptions !== null },
      list: () => app.#mesh?.list() ?? [],
      onChange: listener => { app.#peerListeners.add(listener); return () => { app.#peerListeners.delete(listener) } },
      connection: (peer, session) => app.#mesh?.connection(principalOf(peer), session),
      connect: async (peer, options) => (await app.#meshed()).connect(principalOf(peer), options),
      attach: async (connection, options) => {
        if (app.#peersOptions === null) app.start_({})
        return (await app.#meshed()).attach(connection, options)
      },
      settled: async () => { if (app.#peersOptions !== null) await (await app.#meshed()).settled() },
      diagnostics: () => app.#mesh?.diagnostics() ?? { dials: 0, answered: 0, failed: 0 },
      setIce: ice => {
        if (app.#peersOptions === null) throw Object.assign(new Error('LOG_PEERS_DISABLED'), { code: 'LOG_PEERS_DISABLED' })
        app.#ice = ice
      },
    }
  }

  /**
   * Whether `principalHex` may form direct WebRTC peer links on this log: any admitted reader, or
   * an unbanned guest permitted to signal on an open public-signal log (guests receive public
   * domains only; private domains remain restricted to group-holding members).
   */
  canPeerLink(principalHex: string = this.#parts.identity.id): boolean {
    if (this.#parts.rights.can('read', { who: principalHex })) return true
    if (domainLabel(domainRecordOf(this.#parts.genesis, ROOT_TOPIC)) !== 'public') return false
    const regs = this.#session.authority?.latest().registers
    if (regs === undefined) return false
    return guestMaySignal(regs, principalHex, this.#session.signedInGuest(principalHex), this.#parts.clock())
  }

  /**
   * Until when `principalHex` may stay linked with no change of the log's authority (`canPeerLink`):
   * the end of a signed-in guest's sign-in window, or null (a reader, a guest where anyone may
   * write, or one not linkable now: only an authority change moves those).
   */
  #peerLinkUntil(principalHex: PrincipalId): number | null {
    if (this.#parts.rights.can('read', { who: principalHex })) return null
    const regs = this.#session.authority?.latest().registers
    if (regs === undefined || opensWrites(regs, ANYONE)) return null
    return this.#session.signedInGuest(principalHex)?.expiresAtMs ?? null
  }

  /** Whether the session has peers at all. */
  get enabled_(): boolean { return this.#peersOptions !== null }

  /** Peer links open now. */
  get linkCount_(): number { return this.#mesh?.list().length ?? 0 }

  /** The devices linked now. */
  linked_(): readonly string[] { return this.#mesh?.list().map(info => info.peer) ?? [] }

  /** Hand linked members their keys. Returns whom a link reached. */
  pushLockboxes_(boxes: readonly GroupLockbox[]): ReadonlySet<string> { return this.#mesh?.pushLockboxes(boxes) ?? new Set() }

  /** The linked peers bring what a domain lacks. */
  reconcileDomain_(domain: string): void { this.#mesh?.reconcileDomain(domain) }

  /** Who may be linked may have changed. A mesh that did not come is asked for again. */
  authorityChanged_(): void {
    if (this.#mesh !== null) this.#mesh.refresh()
    else if (this.#peersOptions !== null) this.#meshed().catch(() => undefined)
  }

  async pause_(): Promise<void> { await this.#mesh?.pause() }
  resume_(): void { this.#mesh?.resume() }
  async close_(): Promise<void> { await this.#mesh?.close() }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogPeersCalls = Pick<LogPeers, 'canPeerLink'>
