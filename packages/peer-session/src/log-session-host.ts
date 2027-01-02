import { AtHost, type HostWatch } from './at-host.js'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { type HostRequestAction, type SignedHostRequest, signHostRequest } from './authority-fold.js'
import { domainLabel } from './domain-records.js'
import { meteredHost } from './log-costs.js'
import type { HostFault } from './log-hosts.js'
import { wholeKeys } from './log-keys.js'
import type { LogReader, LogServiceApi } from './log-service-runtime.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionDomains } from './log-session-domains.js'
import { isOpen } from './log-session-genesis.js'
import type { SessionGivenUp } from './log-session-given-up.js'
import type { SessionIdle } from './log-session-idle.js'
import { recovery } from './log-session-later.js'
import { sessionClosed, type SessionLife } from './log-session-life.js'
import type { SessionOwnWrites } from './log-session-own-writes.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionStanding } from './log-session-standing.js'
import type { BootResponse, RelayedSignal } from './log-session-types.js'
import { REQUEST_FRESHNESS_MS } from './log-session-wire-limits.js'

/** What `SessionHost` uses of the session. */
export interface SessionHostParts extends Pick<SessionBase, 'genesis' | 'identity' | 'keyOf' | 'logId' | 'meter' | 'now' | 'options' | 'readAt'> {
  readonly standing: Pick<SessionStanding, 'standAnew_'>
  readonly idle: Pick<SessionIdle, 'idleRequests_' | 'reading_'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly givenUp: Pick<SessionGivenUp, 'heardFrom'>
  readonly own: Pick<SessionOwnWrites, 'noteAway_'>
  readonly domains: Pick<SessionDomains, 'specOf_'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'closing_'>
}

/** The host in use: where it is, whether it is reached, its clock, and how a request to it is signed. */
export class SessionHost {
  readonly #parts: SessionHostParts

  constructor(parts: SessionHostParts) {
    this.#parts = parts
    this.firstHost_ = parts.options.host ?? null
    const host = parts.readAt ?? this.firstHost_
    this.at_ = new AtHost(host === null ? null : this.metered_(host), false, () => this.#hostWatch)
  }

  /** The service this session syncs with. */
  get host(): LogServiceApi | null {
    return this.at_.api
  }

  /** The host in use, and what this device knows of it. */
  at_: AtHost
  /** The host the log was opened at. */
  readonly firstHost_: LogServiceApi | null

  /** What a host is to this session, which counts what it costs (`costs()`). */
  readonly metered_ = (host: LogServiceApi): LogServiceApi => meteredHost(host, this.#parts.meter, request => {
    if (request !== undefined && this.#parts.idle.idleRequests_.has(request)) return undefined
    return this.#parts.idle.reading_()
  })

  /** The addresses of the hosts that keep all of the log, in the order its authority lists them (`hosts`); none where it has only the one it was opened at. */
  get hosts(): readonly string[] {
    return (this.#parts.authority.view_?.latest().registers.hosts ?? []).flatMap(h => (h.keeps === 'all' ? [h.address] : []))
  }

  /**
   * Go on at another host that keeps the log. What this device knows of the one before doesn't hold there: with the next boot it
   * compares all that it has with what that host has, in one request, and each gets what it lacks (`meetHost`).
   */
  useHost(host: LogServiceApi): void {
    this.#parts.life.assertOpen_()
    this.at_.leave()
    this.at_ = new AtHost(this.metered_(host), true, () => this.#hostWatch)
    this.#parts.standing.standAnew_()
  }

  /** Go no further with the host in use, which keeps silent: what waits for it fails. */
  leaveHost(): void { this.at_.leave() }

  #hostWatch: HostWatch | null = null
  get watch_(): HostWatch | null { return this.#hostWatch }
  alsoHosts_: readonly string[] = []
  #faultListener: ((fault: HostFault) => void | Promise<void>) | null = null

  /** Tell `watch` of calls that wait long. What takes this device's copy to another host is loaded now: the one that keeps silent then may be the one it comes from. */
  watchHost(watch: HostWatch, also?: readonly string[]): void {
    this.#hostWatch = watch
    if (also !== undefined) this.alsoHosts_ = also
    this.at_.watched()
    void recovery()
  }

  /** Register a listener notified when this session detects a verified fault from the active host. */
  setHostFaultListener(listener: ((fault: HostFault) => void | Promise<void>) | null): void {
    this.#faultListener = listener
  }

  /** Report a host-level submit, content, or echo-drop problem (delegates to the host watcher, or loads fault classification lazily on single-host sessions). */
  async noteProblem_(kind: 'submit' | 'content' | 'dropped', domain: string, detail: unknown): Promise<void> {
    if (kind === 'dropped') this.at_.submitError ??= new Error(`WRITE_DROPPED:${typeof detail === 'string' ? detail : ''}`)
    else if (kind === 'submit') this.at_.submitError ??= detail
    if (this.#hostWatch?.hostProblem !== undefined) { await this.#hostWatch.hostProblem(kind, domain, detail); return }
    const address = this.host?.url ?? this.host?.address
    if (address === undefined || this.#faultListener === null) return
    const fault = (await import('./log-application-host-faults.js')).classifyHostProblem(address, kind, domain, detail, this.#parts.now())
    if (fault !== null) await this.#faultListener(fault)
  }

  /** Active host's current pull cursors for `domain`. */
  hostCursor(domain: string): { readonly entries: string; readonly votes: string } {
    return { entries: this.at_.cursors.get(domain) ?? '', votes: this.at_.voteCursors.get(domain) ?? '' }
  }

  /** Return and clear any host-level submit/echo error recorded on the active host. */
  takeHostSubmitError(): unknown {
    const err = this.at_.submitError
    this.at_.submitError = null
    return err
  }

  /** `ServiceCursor.host` of what is read now. */
  get otherHost_(): { readonly host?: string } {
    const url = this.host?.url
    return url === undefined || url === this.firstHost_?.url ? {} : { host: url }
  }

  online = true

  setOnline(online: boolean): void {
    if (online && !this.online) this.#parts.own.noteAway_(this.#parts.now())
    this.online = online
  }

  get lastBootResponse(): BootResponse | null {
    return this.at_.lastBoot
  }

  /** Relay a signed signal frame on the signal stream (the frame authenticates it: no request signature). */
  async relaySignalFrame(frame: Uint8Array, to: string | null = null, withKey = false): Promise<{ readonly ring: string; readonly seq: number }> {
    this.#parts.life.assertOpen_()
    if (!this.host) throw new Error('SESSION_NO_HOST')
    if (this.host.relaySignalFrame === undefined) throw new Error('SIGNALS_UNAVAILABLE: this connection carries no signals')
    return this.withHostClock_(() => this.host!.relaySignalFrame!(this.#parts.logId, frame, to, withKey ? wholeKeys([this.#parts.identity.id], this.#parts.keyOf) : []))
  }

  /** Whether the service connection carries signals (a stream to hear and send them on; see `LogServiceApi.watchSignals`). */
  get canWatchSignals(): boolean {
    return typeof this.host?.watchSignals === 'function' && typeof this.host.relaySignalFrame === 'function'
  }

  watchSignals(
    params: { readonly ring?: string | null; readonly after?: number },
    onSignals: (batch: { readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }) => void,
    signal: AbortSignal,
  ): Promise<void> {
    if (this.#parts.life.closing_ !== null) return Promise.reject(sessionClosed())
    if (this.host?.watchSignals === undefined) return Promise.reject(new Error('SIGNAL_WATCH_UNAVAILABLE'))
    return this.withHostClock_(() => this.host!.watchSignals!(this.request_('signal_poll', this.#parts.logId, { ring: params.ring ?? null, after: params.after ?? 0 }), onSignals, signal))
  }

  hostNow_(): number {
    return this.#parts.now() + this.at_.skewMs
  }

  /** This device's clock (what it authors with and dates expiries by; no service clock is trusted). */
  nowMs(): number {
    return this.#parts.now()
  }

  /**
   * Run a call that signs requests in the service's time. A device whose clock is off signs
   * requests the service finds stale: then take the service's time once and run it again (it signs
   * anew, with a fresh nonce). Every signed request to this session's service goes through here.
   */
  async withHostClock_<T>(call: () => Promise<T>): Promise<T> {
    try {
      const answer = await call()
      this.#parts.givenUp.heardFrom()
      return answer
    } catch (err) {
      const at = err instanceof Error ? /\b(?:SIGNAL_)?REQUEST_STALE:(\d+)/u.exec(err.message)?.[1] : undefined
      if (at === undefined) throw err
      // The refusal tells the service's time: signed anew by that, once
      this.at_.skewMs = Number(at) - this.#parts.now()
      this.at_.reading = null
      return call()
    }
  }

  /** Learn the service's clock (after a request was refused as stale). */
  async syncClock_(): Promise<void> {
    if (!this.host) return
    const sentAt = this.#parts.now()
    const info = await this.host.info()
    this.at_.skewMs = info.nowMs - Math.round((sentAt + this.#parts.now()) / 2)
  }

  /** Who asks for `domain`, where not anybody may read it (`isOpen`). */
  reader(domain: string): LogReader {
    return (domain === AUTHORITY_DOMAIN ? isOpen(this.#parts.genesis) : domainLabel(this.#parts.domains.specOf_(domain)) === 'public') ? {} : { reader: this.readRequest_() }
  }

  /** What this device reads the log with, signed anew a little before the service would refuse it. */
  readRequest_(): SignedHostRequest<null> {
    const age = this.hostNow_() - (this.at_.reading?.issuedAtMs ?? 0)
    if (this.at_.reading === null || this.at_.reading.to !== this.host?.address || age < 0 || age >= REQUEST_FRESHNESS_MS * 0.9) this.at_.reading = this.request_('read', this.#parts.logId, null)
    return this.at_.reading
  }

  request_<B>(action: HostRequestAction, logId: string, body: B): SignedHostRequest<B> {
    return signHostRequest({ action, to: this.host!.address, logId, body, issuedAtMs: this.hostNow_(), signer: this.#parts.identity })
  }
}

/** What `LogSession` hands on to `SessionHost`. */
export type SessionHostCalls = Pick<SessionHost, 'host' | 'hosts' | 'useHost' | 'leaveHost' | 'watchHost' | 'online' | 'setOnline' | 'lastBootResponse' | 'relaySignalFrame' | 'canWatchSignals' | 'watchSignals' | 'nowMs' | 'reader' | 'hostCursor' | 'takeHostSubmitError' | 'setHostFaultListener'>
