import type { DueWork } from './due-work.js'
import type { LogBoot } from './log-application-boot.js'
import type { LogKeyDelivery } from './log-application-key-delivery.js'
import type { LogLife } from './log-application-life.js'
import type { OpenLogApplicationOptions } from './log-application-options.js'
import type { LogProposalResult, LogRules } from './log-application-rules.js'
import type { LogStatusFeed } from './log-application-status.js'
import type { LogSync } from './log-application-sync.js'
import type { HostChoice } from './log-host-choice.js'
import type { HostFaultBook } from './log-application-host-faults.js'
import type { HostState } from './log-host-list.js'
import type { HostCheckResult, HostFault, LogHost } from './log-hosts.js'
import type { CopySize } from './log-service-runtime.js'
import type { BootCheckpoint, DomainLogGenesis, LogServiceApi, LogSession } from './log-session.js'
import type { WrongRoot } from './signed-root.js'

const NO_FAULTS: readonly HostFault[] = []

/** What `LogHostDesk` works with. */
export interface LogHostDeskParts {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly options: Pick<OpenLogApplicationOptions, 'host' | 'hosts'>
  readonly life: LogLife
  readonly due: DueWork
  readonly boot: Pick<LogBoot, 'again_'>
  readonly delivery: Pick<LogKeyDelivery, 'askAnew_' | 'lostByService_'>
  readonly rules: Pick<LogRules, 'say_'>
  readonly status: Pick<LogStatusFeed, 'emit_'>
  readonly sync: Pick<LogSync, 'kick_' | 'sync'>
}

/** The hosts that keep the log: which one this device uses, and the list of them in the log's authority. */
export class LogHostDesk {
  readonly #parts: LogHostDeskParts
  readonly #session: LogSession

  constructor(parts: LogHostDeskParts) {
    this.#parts = parts
    this.#session = parts.session
  }

  /** The keys this device sealed for others went with the service's store: it seals them again. */
  #serviceLostKeys(): void {
    this.#parts.delivery.lostByService_()
    this.#parts.boot.again_()
  }

  /** Add what this device holds beyond a log that another copy gave back, once for each time the service lost it; whoever can't add all of it looks again after others wrote. */
  async addToRestored_(): Promise<void> {
    if (!this.#session.owesRestored && !this.#session.onlyHereMoved) return
    const first = this.#session.owesRestored
    await this.#session.addToRestored()
    if (!first || this.#session.owesRestored) return
    this.#serviceLostKeys()
    this.#parts.sync.kick_(0)
  }

  #hosts: HostChoice | null = null
  #faultBook: HostFaultBook | null = null
  #faultsLoading: Promise<HostFaultBook> | null = null
  readonly #faultListeners = new Set<(fault: HostFault) => void>()
  readonly #installed: [string, BootCheckpoint, string][] = []

  /** The address of the host this session currently uses, or null without a host. */
  get activeHost_(): string | null { return this.#session.host?.url ?? this.#session.host?.address ?? null }

  /** Verified faults observed from hosts of this log, oldest first. */
  get hostFaults_(): readonly HostFault[] { return this.#faultBook?.list_ ?? NO_FAULTS }

  /** Subscribe to verified host faults as they are noticed. Returns the unsubscribe. */
  onHostFault(listener: (fault: HostFault) => void): () => void {
    this.#faultListeners.add(listener)
    return () => { this.#faultListeners.delete(listener) }
  }

  /** Whether another host besides the active one is currently available. */
  hasOther_(): boolean { return this.#hosts?.hasOther() === true }

  /** Load the lazy fault book on first fault, wrong root, equivocation, or cross-host check. */
  faultBook_(): Promise<HostFaultBook> {
    if (this.#faultBook !== null) return Promise.resolve(this.#faultBook)
    return this.#faultsLoading ??= import('./log-application-host-faults.js').then(({ HostFaultBook }) => {
      const book = this.#faultBook = new HostFaultBook(this.#parts, this.#faultListeners, addr => { this.#hosts?.markDistrusted(addr) })
      for (const [domain, cp, address] of this.#installed.splice(0)) book.noteCheckpointInstalled_(domain, cp, address)
      return book
    }, (err: unknown) => { this.#faultsLoading = null; throw err })
  }

  /** Record a verified fault against a host, distrust it, and notify status/fault listeners. */
  noteFault_(fault: HostFault): Promise<void> | undefined {
    if (this.#faultBook !== null) { this.#faultBook.record_(fault); return undefined }
    return this.faultBook_().then(book => { book.record_(fault) })
  }

  /** Remember which host served an installed checkpoint so later wrong-root or equivocation checks attribute it. */
  noteCheckpointInstalled_(domain: string, cp: BootCheckpoint, address = this.activeHost_ ?? ''): void {
    if (address === '') return
    if (this.#faultBook !== null) { this.#faultBook.noteCheckpointInstalled_(domain, cp, address); return }
    const dup = this.#installed.some(([d, c]) => d === domain && c.throughMs === cp.throughMs)
    this.#installed.push([domain, cp, address])
    if (dup) void this.faultBook_().catch(() => undefined)
  }

  /** Handle an error or refusal while reading/installing the authority checkpoint on boot. */
  async authorityCheckpointFailed_(cp: BootCheckpoint, err: unknown, refused?: readonly { readonly reason: string }[]): Promise<void> {
    const [, book] = await Promise.all([this.choose_(), this.faultBook_()])
    book.authorityCheckpointFailed_(cp, this.activeHost_ ?? '', err, refused, this.hasOther_())
  }

  /** Attribute a `WrongRoot` discovered by `checkBases` or root comparison to the host that served or signed it, and leave that host if active. */
  onWrongRoot_(wrong: WrongRoot): void {
    void this.faultBook_().then(book => book.onWrongRoot_(wrong, this.hosts, () => this.activeHost_, async addr => {
      await this.choose_()
      if (await this.#hosts?.leaveIf(addr) === true && !this.#parts.life.closed) this.#atOtherHost()
    })).catch(() => undefined)
  }

  /** Forget prior per-host read lockouts after this device joins or approves its own join. */
  clearShutOut_(): void { this.#hosts?.clearShutOut() }

  /** Where the log is kept, as its authority lists it; null where it has only the host it was opened at. */
  get hosts(): readonly LogHost[] | null { return this.#session.authority?.latest().registers.hosts ?? null }

  /**
   * Keep another copy of all of the log at the host with this address (needs `govern`; where a rule asks others it is proposed, and this is called again once
   * that applied). The host fetches it from the others by itself. Called again, it tells a host that wasn't there the last time.
   * Without an address it is the host in use: one that lost the log (`status.hostMissing`) gets it back from this device, which seals the keys again
   * for members whose lockboxes went with it. That takes a device with the log's history that may give it (`status.canRestoreHost`).
   * With `keeps: 'content'` it is a place that has public content by its hash, for all logs: devices ask it for images without saying which log
   * they read, and for whatever the other hosts lack. It gets nothing of the log.
   */
  async addHost(address?: string, { keeps = 'all' }: { readonly keeps?: LogHost['keeps'] } = {}): Promise<LogProposalResult | null> {
    if (address === undefined || (address === this.#session.host?.url && keeps === 'all')) {
      if (!(await this.#session.restoreHost()).restored) return null
      this.#serviceLostKeys()
      await this.#parts.sync.sync()
      return null
    }
    const first = this.#firstHost(), list = await import('./log-host-list.js'), change = await list.hostAdded(this.#session, first, address, keeps)
    const proposed = change === null ? null : await this.#parts.rules.say_([change])
    if (proposed === null && keeps === 'all') await list.begin(this.#session, this.#parts.genesis, first.at!(address))
    await this.choose_()
    return proposed
  }

  /** Keep no copy at that host any more: it leaves the list, and deletes what it has. Throws where it is listed no longer and didn't answer: called again, it is asked again. */
  async removeHost(address: string): Promise<LogProposalResult | null> {
    const first = this.#firstHost(), list = await import('./log-host-list.js'), had = this.hosts?.find(h => h.address === address), change = list.hostRemoved(this.#session, first, address)
    const proposed = change === null ? null : await this.#parts.rules.say_([change])
    if (proposed === null && had?.keeps !== 'content') await list.deleteCopy(this.#session, first.at!(address))
    return proposed
  }

  /** How each host's copy stands to the others': whether it is whole, or what it lacks. */
  async hostStates(): Promise<readonly HostState[]> {
    return (await import('./log-host-list.js')).hostStates(this.#session, this.#firstHost(), this.#parts.options.hosts?.patienceMs)
  }

  /**
   * What another copy of the log would take (needs `govern`), to say before somebody adds a host: the log's own bytes, and apart from them the images
   * that its programs name, which a host keeps once for all its logs. `bytes` is null for an image whose size nobody knows.
   */
  async copySize(): Promise<CopySize> {
    return (await import('./log-host-list.js')).copySize(this.#session)
  }

  /** Delete the log at every host that has it (needs `govern`). Devices keep what they have. Gives the hosts that didn't do it, with why: called again, they are asked again. */
  async deleteLog(): Promise<readonly { readonly address: string; readonly error: string }[]> {
    return (await import('./log-host-list.js')).deleteEverywhere(this.#session, this.#firstHost())
  }

  /** Cross-check this session's state against every other listed host: pull missing verified entries/votes, push entries others lack, and detect withholding or equivocation. */
  async checkHosts(): Promise<HostCheckResult> {
    const [, book, list] = await Promise.all([this.choose_(), this.faultBook_(), import('./log-host-list.js')])
    return list.checkHosts(this.#session, this.#firstHost(), {
      ...this.#parts.options.hosts,
      noteFault: fault => { book.record_(fault) },
      seenRoots: book.seenRoots_,
      switchTo: api => {
        if (this.#hosts !== null) this.#hosts.useApi(api)
        else this.#session.useHost(api)
        this.#atOtherHost()
      },
    })
  }

  #firstHost(): LogServiceApi {
    const host = this.#parts.options.host
    if (host == null) throw new Error('SESSION_NO_HOST')
    return host
  }

  /** Once the log has another host than the one it was opened at, this device goes there where that one fails it. A log with one host costs nothing. */
  async choose_(): Promise<void> {
    const first = this.#parts.options.host ?? null, hosts = this.#parts.options.hosts
    if (this.#hosts !== null || first?.at === undefined || [...this.#session.hosts, ...hosts?.also ?? []].every(url => url === first.url)) return
    const { HostChoice } = await import('./log-host-choice.js')
    if (this.#hosts === null && !this.#parts.life.closed) {
      this.#hosts = new HostChoice(this.#session, first, hosts, fault => this.noteFault_(fault), afterMs => {
        this.#parts.due.in('check-hosts', afterMs, () => {
          if (this.#parts.life.closed || !this.#session.online) return
          void this.checkHosts().catch(() => undefined).finally(() => { if (!this.#parts.life.closed) this.#parts.status.emit_() })
        })
      })
      this.#faultBook?.markDistrusted_(addr => { this.#hosts?.markDistrusted(addr) })
      this.#session.watchHost(this.#hosts, hosts?.also)
    }
  }

  /** `ask`, and where the host in use fails it, the same at the next one that answers. */
  async atSome_<T>(ask: () => Promise<T>): Promise<T> {
    for (;;) {
      const { host } = this.#session
      try { return await ask() } catch (err) { if (!await this.wentOn_(host, err)) throw err }
    }
  }

  /** Whether this device is at another host than `host`, which failed it with `err`. */
  async wentOn_(host: LogServiceApi | null, err: unknown): Promise<boolean> {
    await this.choose_()
    if (this.#hosts === null || (this.#session.host === host && !await this.#hosts.failed(err))) return false
    this.#atOtherHost()
    return true
  }

  /** This device is at another host: everything is asked and given there anew. */
  #atOtherHost(): void {
    this.#serviceLostKeys()
    this.#parts.delivery.askAnew_()
    this.#parts.sync.kick_(0)
  }

  /** After a sync: take up a host the log has since, leave a faulted active host if another is available, and go back to the first one where that serves again. */
  async settle_(): Promise<void> {
    await this.choose_()
    const active = this.activeHost_
    if ((active !== null && this.#faultBook?.has_(active) === true && await this.#hosts?.leaveIf(active) === true) || await this.#hosts?.served() === true) this.#atOtherHost()
  }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogHostDeskCalls = Pick<LogHostDesk, 'hosts' | 'addHost' | 'removeHost' | 'hostStates' | 'copySize' | 'deleteLog' | 'checkHosts' | 'onHostFault'>
