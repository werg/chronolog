import type { PrincipalId } from '@chronolog/canonical'
import { type LogStanding, standingOf } from './authority-standing.js'
import { AUTHORITY_DOMAIN, type AuthorityRegisters, isReadRefused } from './datalog-authority.js'
import { votesDomain } from './entry-log.js'
import type { LogEntrance, LogJoin } from './log-entrance.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import { bootFirstPage, bootFromHost, type LogSessionAuthorityAccess, selfAdmit } from './log-session-authority.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionCopies } from './log-session-copies.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionFolding } from './log-session-folding.js'
import { authorityGenesisOf, familyRootOf, isOpen } from './log-session-genesis.js'
import type { SessionHost } from './log-session-host.js'
import type { GroupLockbox } from './log-session-identity.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionKeyring } from './log-session-keyring.js'
import { recovery } from './log-session-later.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionOutbox } from './log-session-outbox.js'
import type { SessionOwnBases } from './log-session-own-bases.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionSyncing } from './log-session-syncing.js'
import type { SessionTimes } from './log-session-times.js'
import type { BootRequest, BootResponse, GivenEntry, PullAfterResponse } from './log-session-types.js'
import { errorMessage } from './log-session-wire-limits.js'

/** What `SessionStanding` uses of the session. */
export interface SessionStandingParts extends Pick<SessionBase, 'entries' | 'genesis' | 'identity' | 'logId' | 'members' | 'now' | 'options' | 'seatSecrets' | 'store'> {
  readonly host: Pick<SessionHost, 'at' | 'host' | 'hostNow' | 'readRequest' | 'request' | 'withHostClock'>
  readonly programs: Pick<SessionPrograms, 'applyNewBindings' | 'bindingsAfterCheckpoint' | 'onBindings' | 'standardHere' | 'takeCheckpointContent' | 'takeStandardPrograms'>
  readonly keyring: Pick<SessionKeyring, 'boxesListed' | 'openHeldPeerLockboxes' | 'openLockbox'>
  readonly copies: Pick<SessionCopies, 'recoveryAccess'>
  readonly outbox: Pick<SessionOutbox, 'pendingCount' | 'publishPending' | 'sendTogether'>
  readonly authority: Pick<SessionAuthority, 'ensureAuthorityView' | 'pullAuthority' | 'view'>
  readonly bases: Pick<SessionBases, 'arriving' | 'awaited' | 'bringing' | 'checkpointBases' | 'holdForCheckpoint' | 'stale'>
  readonly judging: Pick<SessionJudging, 'passKeys' | 'takeEntries'>
  readonly own: Pick<SessionOwnWrites, 'copiesOf'>
  readonly times: Pick<SessionTimes, 'authorNow'>
  readonly folding: Pick<SessionFolding, 'rebuildDomainEngine' | 'settledEngines' | 'settledHistory'>
  readonly earlier: Pick<SessionOwnBases, 'holdEarlier' | 'withdrawnSince'>
  readonly sync: Pick<SessionSyncing, 'askNews' | 'pullDomain' | 'takeBootDelta'>
  readonly domains: Pick<SessionDomains, 'specs'>
  readonly life: Pick<SessionLife, 'whileOpen'>
}

/** Where this device stands with its host: its first request, whether it may still read there, and a log that is begun here. */
export class SessionStanding {
  readonly #parts: SessionStandingParts

  constructor(parts: SessionStandingParts) {
    this.#parts = parts
    this.begins = parts.options.begins ?? null
  }

  /** What was read at another host is compared with this one's first (`meetHost`). One that doesn't know this device yet lets it compare nothing: that is `addToRestored`'s to do. */
  async #meet(): Promise<void> {
    if (!this.#parts.host.at.unmet) return
    try { this.#parts.host.at.met = await (await recovery()).meetHost(this.#parts.copies.recoveryAccess) } catch (err) { if (!this.#shutOut(err)) throw err }
    this.#parts.host.at.unmet = false
  }

  /** Build the `BootRequest` this session would send to its current host (e.g. to piggyback onto `selfAdmit`). */
  async prepareBootRequest(options?: {
    readonly authenticated?: boolean
    readonly checkpoints?: boolean
    readonly pictures?: boolean
  }): Promise<BootRequest | undefined> {
    if (!this.#parts.host.host) return undefined
    const wantAuth = options?.authenticated ?? true
    const cursors: Record<string, string> = {}
    for (const [d, cursor] of this.#parts.host.at.cursors) cursors[d] = cursor
    const has = wantAuth ? this.#parts.programs.standardHere() : []
    const reader = wantAuth ? this.#parts.host.readRequest() : undefined
    return {
      logId: this.#parts.logId,
      ...(reader !== undefined ? { reader } : {}),
      ...(options?.checkpoints === false ? { checkpoints: false } : {}),
      ...(options?.pictures === true ? { pictures: true } : {}),
      ...(has.length > 0 ? { has } : {}),
      cursors,
    }
  }

  /** 1-RTT Boot against the host service (unauthenticated brand-new device OR returning authenticated principal). */
  bootFromHost(options?: {
    readonly authenticated?: boolean
    /** `false`: replay from the genesis; the boot answer offers no checkpoints. */
    readonly checkpoints?: boolean
    /** Bring the pictures beside the checkpoints along (`BootRequest.pictures`). */
    readonly pictures?: boolean
    /** Optional hook invoked right after `boot()` answers (before `pullAuthority`) to install an authority checkpoint. */
    readonly beforeAuthorityCatchUp?: (response: BootResponse) => Promise<void>
    /**
     * Runs once the boot answer is in and lockboxes are open, before the authority is pulled: the
     * place to start empty domains from the answer's checkpoints (`installCheckpoints`), so
     * neither the authority nor the domains are replayed from the genesis. It may go on installing
     * them after it returns (`installing`): see `catchUpFromBoot`.
     */
    readonly beforeCatchUp?: (response: BootResponse) => Promise<void | { readonly installing: Promise<void> }>
    /** Optional boot response already fetched (e.g. piggybacked on `selfAdmit`). */
    readonly preloadedBoot?: BootResponse
  }): Promise<{
    readonly response: BootResponse
    readonly unwrappedLockboxCount: number
  }> {
    return this.#parts.life.whileOpen(async () => { await this.#meet(); return bootFromHost(this.authorityAccess, options) }).then(async booted => {
      await this.#parts.members.loaded()
      this.toldOutside = null
      return booted
    }, async (err: unknown) => {
      if (this.#shutOut(err)) await this.standing()
      throw err
    })
  }

  /**
   * Take what boot answer `response` carried for `domain` once the domain's checkpoint is in place,
   * for a domain held for its checkpoint during that boot (which skipped it, its `beforeCatchUp`
   * still `installing`): the domain's bindings, the entries past the checkpoint the answer offered
   * (only from that checkpoint's installed state, as at boot), then the pull from where they end. The hold ends in between:
   * a sync that pulls the domain before it is known where the answer ended would read all of it from its first entry.
   */
  catchUpFromBoot(response: BootResponse, domain: string): Promise<void> {
    return this.#parts.life.whileOpen(async () => {
      if (!this.#parts.domains.specs.has(domain)) return
      let page: PullAfterResponse | undefined
      try {
        // Its programs, from the checkpoint the boot waited for (`bootFromHost`), or else from the service
        if (this.#parts.programs.bindingsAfterCheckpoint.delete(domain)) { this.#parts.programs.onBindings?.(); await this.#parts.programs.applyNewBindings() }
        page = this.#parts.host.at.cursors.has(domain) ? undefined : bootFirstPage(response, domain)
        if (!page && response.cursors?.[domain] !== undefined && !this.#parts.host.at.cursors.has(domain)) {
          await this.#parts.sync.takeBootDelta(domain, response, response.bestCheckpoints[domain] ?? null)
        }
        // It holds all that the answer said of the domain. What the pull finds is news, as for any device
        if (this.#parts.host.at.cursors.has(domain)) this.#parts.bases.arriving.get(domain)?.end()
      } finally { this.#parts.bases.holdForCheckpoint(domain, false) }
      await this.#parts.sync.pullDomain(domain, page)
    })
  }

  /** Join as this device (`LogEntrance.join`): the log decides its role. */
  selfAdmit(how: LogJoin & { readonly lockboxes?: readonly GroupLockbox[] }): Promise<{ readonly unwrappedLockboxCount: number }> {
    return this.#parts.life.whileOpen(() => selfAdmit(this.authorityAccess, how))
  }

  #entrance: LogEntrance | null = null

  /** Another host is in use: what the last one said of this device doesn't hold there. */
  standAnew(): void {
    this.toldOutside = null
    this.#entrance = null
  }

  /** The ways into the log for this device while it does not read it. */
  async entrance(): Promise<LogEntrance> {
    if (!this.#parts.host.host) throw new Error('SESSION_NO_HOST')
    const { LogEntrance } = await import('./log-entrance.js')
    return this.#entrance ??= new LogEntrance({ host: this.#parts.host.host, logId: this.#parts.logId, identity: this.#parts.identity, now: () => this.#parts.host.hostNow() })
  }

  toldOutside: LogStanding | null = null

  /** What the service last said of this device while it may not read the log (`standing`); null while it reads, and before it was asked. */
  get outside(): LogStanding | null { return this.toldOutside ?? this.#removedHere() }

  /** What the authority held here says of this device where it no longer reads the log: it may have heard of that over a link. Null: it reads, or never did. */
  #removedHere(): LogStanding | null {
    const view = this.#parts.authority.view
    if (view === null || isOpen(this.#parts.genesis) || this.authorityAllowsMe('read')) return null
    const { registers } = view.latest()
    if (this.#outBy?.registers !== registers) this.#outBy = { registers, out: view.stoppedReading(this.#parts.identity.id) !== null }
    return this.#outBy.out ? standingOf(authorityGenesisOf(this.#parts.genesis), registers, this.#parts.identity.id, this.#parts.host.hostNow()) : null
  }
  #outBy: { readonly registers: AuthorityRegisters; readonly out: boolean } | null = null

  /** The copies of the entries by which `who` stopped reading the log: a link tells it that much, and nothing after. */
  lastReadBy(who: PrincipalId): readonly string[] {
    return this.#parts.own.copiesOf(AUTHORITY_DOMAIN, (this.#parts.authority.view?.stoppedReading(who)?.by ?? []).map(e => e.id))
  }

  /**
   * Ask what the log holds of this device (`LogService.standing`), as whoever is refused its rights must. Of a device that was
   * removed the service shows the entries that did it: they are folded here, so the device takes nobody's word for it. What it
   * wrote since and had not sent the service refuses then, each by itself, so that its person hears of it.
   */
  async standing(): Promise<LogStanding> {
    const standing = await this.#askStanding()
    if (standing.removed && !standing.reads && this.#parts.outbox.pendingCount > 0) await this.#parts.outbox.publishPending()
    return standing
  }

  async #askStanding(): Promise<LogStanding> {
    if (!this.#parts.host.host) throw new Error('SESSION_NO_HOST')
    for (let sinceMs = -1; ;) {
      const since = Math.max(0, ...[...this.#parts.authority.view?.entries().values() ?? []].map(e => e.head.at!))
      const { removal, keys, nowMs: _nowMs, ...standing } = await this.#parts.host.withHostClock(() => this.#parts.host.host!.standing(this.#parts.logId, this.#parts.host.request('standing', this.#parts.logId, { sinceMs: since })))
      if (removal.length > 0 && this.#parts.authority.view !== null && since !== sinceMs) {
        await this.#parts.judging.takeEntries(AUTHORITY_DOMAIN, removal, 'service', { keys })
        sinceMs = since
        continue
      }
      this.takeStanding(standing)
      return standing
    }
  }

  /** What a way into the log heard of this device (`LogEntrance`); null: it is in. */
  takeStanding(standing: LogStanding | null): void { this.toldOutside = standing === null || standing.reads ? null : standing }

  /** The newest authority the service shows this device: all of it, or, where it is shut out, what the log holds of it. Whether it reads. */
  async refreshAuthority(told = false): Promise<boolean> {
    try {
      await this.#parts.authority.pullAuthority(undefined, told)
      this.toldOutside = null
    } catch (err) {
      if (!this.#shutOut(err)) throw err
      await this.#askStanding()
    }
    return this.toldOutside === null
  }

  /** Whether `err` is the refusal of a private log to one who does not read it. */
  #shutOut(err: unknown): boolean {
    return isReadRefused(err) || errorMessage(err).startsWith('LOG_PRIVATE')
  }

  /** For a copy of this log: the family root, when this log is itself a copy (else the copy's parent is the root). */
  async familyRootIfCopy(): Promise<{ readonly familyRootLogId?: string }> {
    const root = familyRootOf(this.#parts.genesis)
    return root === this.#parts.logId ? {} : { familyRootLogId: root }
  }

  /** The fork family this log belongs to (`familyRootOf` its genesis). */
  async familyRootLogId(): Promise<string> {
    return familyRootOf(this.#parts.genesis)
  }

  /** The first entries of a log made here that no host has yet (`LogSessionOptions.begins`). */
  begins: readonly GivenEntry[] | null = null

  /** Open the log at the host in use, which said that it doesn't have it. False where that isn't this device's to do: another one had it, and may have lost or deleted it. */
  async #beginAtHost(): Promise<boolean> {
    const begins = this.begins
    if (begins === null) return false
    await this.#parts.outbox.sendTogether()
    if (this.begins === null) return true
    try { await this.#parts.host.host!.openLog({ genesis: this.#parts.genesis, entries: begins.map(given => ({ domain: AUTHORITY_DOMAIN, ...given })) }) } catch (err) {
      // Another tab was first
      if (!errorMessage(err).startsWith('LOG_EXISTS')) throw err
    }
    return true
  }

  /** A host has the log. */
  begun(): void {
    if (this.begins === null) return
    this.begins = null
    this.#parts.store?.dropBegins()
  }

  /**
   * Whether this device may show `who` the log's rights: they are open to anybody, or `who` reads the log. A device that holds none beyond the genesis has
   * none to show, and doesn't know its readers yet: whoever offers it the log would else wait for its answer for good.
   */
  showsRightsTo(who: string): boolean {
    const view = this.#parts.authority.view
    return isOpen(this.#parts.genesis) || view === null || (!this.#parts.bases.checkpointBases.has(AUTHORITY_DOMAIN) && view.entries().size === 0) || view.can(who, 'read', this.#parts.logId, Number.MAX_SAFE_INTEGER)
  }

  /** Whether the log's latest authority lets this device `action` on the log. */
  authorityAllowsMe(action: string): boolean {
    return this.#parts.authority.view?.can(this.#parts.identity.publicKeyHex, action, this.#parts.logId, Number.MAX_SAFE_INTEGER) ?? false
  }

  #authorityAccessView?: LogSessionAuthorityAccess

  get authorityAccess(): LogSessionAuthorityAccess {
    if (this.#authorityAccessView !== undefined) return this.#authorityAccessView
    const parts = this.#parts
    const session = this
    return this.#authorityAccessView = {
      genesis: parts.genesis,
      ingestEntries: (domain, entries, keys = []) => parts.judging.takeEntries(domain, entries, 'service', { keys }),
      passKeys: keys => parts.judging.passKeys(keys),
      pullDomain: (...args) => parts.sync.pullDomain(...args),
      askNews: () => parts.sync.askNews(),
      // One held for its checkpoint takes it after the install (`catchUpFromBoot`)
      takeBootDelta: async (domain, response, from) => { if (!parts.bases.awaited.has(domain)) await parts.sync.takeBootDelta(domain, response, from) },
      repairServiceVotes: (domain, given) => parts.entries.again(votesDomain(domain), given),
      authorNow: domain => parts.times.authorNow(domain),
      get serviceCursors() { return parts.host.at.cursors },
      get host() { return parts.host.host },
      ensureAuthorityView: (...args) => parts.authority.ensureAuthorityView(...args),
      beginAtHost: () => this.#beginAtHost(),
      begun: () => { this.begun() },
      logId: parts.logId,
      get authorityView() { return parts.authority.view },
      domainSpecs: parts.domains.specs,
      settledHistory: parts.folding.settledHistory,
      entries: parts.entries,
      checkpointBases: parts.bases.checkpointBases,
      staleCheckpoints: parts.bases.stale,
      holdEarlier: domain => parts.earlier.holdEarlier(domain),
      withdrawnSince: domain => parts.earlier.withdrawnSince(domain),
      settledEngines: parts.folding.settledEngines,
      rebuildDomainEngine: (...args) => parts.folding.rebuildDomainEngine(...args),
      now: parts.now,
      identity: parts.identity,
      hostNow: (...args) => parts.host.hostNow(...args),
      withHostClock: (...args) => parts.host.withHostClock(...args),
      get lastBootResponse() { return parts.host.at.lastBoot },
      set lastBootResponse(value) { parts.host.at.lastBoot = value; parts.host.at.startless = new Set(value?.startless) },
      takeCheckpointContent: nodes => parts.programs.takeCheckpointContent(nodes),
      standardHere: () => parts.programs.standardHere(),
      takeStandardPrograms: hashes => parts.programs.takeStandardPrograms(hashes),
      get skewMs() { return parts.host.at.skewMs },
      set skewMs(value) { parts.host.at.skewMs = value },
      openLockbox: (...args) => parts.keyring.openLockbox(...args),
      openHeldPeerLockboxes: () => parts.keyring.openHeldPeerLockboxes(),
      readRequest: () => parts.host.readRequest(),
      boxesListed: boxes => { parts.keyring.boxesListed(boxes) },
      entrance: () => session.entrance(),
      seatSecrets: parts.seatSecrets,
      pullAuthority: (...args) => parts.authority.pullAuthority(...args),
      bindingsAfterCheckpoint: parts.programs.bindingsAfterCheckpoint,
      bringing: domains => parts.bases.bringing(domains),
      applyNewBindings: async () => { parts.programs.onBindings?.(); await parts.programs.applyNewBindings() },
    }
  }
}

/** What `LogSession` hands on to `SessionStanding`. */
export type SessionStandingCalls = Pick<SessionStanding, 'prepareBootRequest' | 'bootFromHost' | 'catchUpFromBoot' | 'selfAdmit' | 'entrance' | 'outside' | 'lastReadBy' | 'standing' | 'takeStanding' | 'familyRootLogId' | 'showsRightsTo'>
