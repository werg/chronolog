import { isLogHost, type LogHost } from './log-hosts.js'
import type { ServiceCallQueue } from './log-service-calls.js'
import type { ServiceContentNames } from './log-service-content-names.js'
import type { ServiceLogs } from './log-service-logs.js'
import { type HostLogState, laneSegmentsOf } from './log-service-state.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import { LogStoreKeys } from './log-session-storage.js'
import type { DomainLogGenesis } from './log-session-types.js'
import type { PrincipalId } from '@chronolog/canonical'

/** What `ServiceHosts` works with. */
export interface ServiceHostsParts {
  readonly identity: LogPrincipalIdentity
  readonly now: () => number
  readonly calls: ServiceCallQueue
  readonly logs: Pick<ServiceLogs, 'held_' | 'meta_'>
  readonly names: Pick<ServiceContentNames, 'lacking_'>
}

/** The other hosts of a log (`HostCopies`). */
export class ServiceHosts {
  readonly #parts: ServiceHostsParts
  readonly #calls: ServiceCallQueue
  /** Called when a log lists other hosts than before, or is gone. */
  hostsListener: ((logId: string) => void) | null = null
  readonly #hostsChanged = new Set<string>()
  /** When another host of a log last asked something here, by log and host. */
  readonly #heard = new Map<string, number>()

  constructor(parts: ServiceHostsParts) {
    this.#parts = parts
    this.#calls = parts.calls
  }

  /** Say whose hosts the call changed. */
  tellHosts_(): void {
    for (const logId of this.#hostsChanged) try { this.hostsListener?.(logId) } catch { /* its own fault */ }
  }

  forgetHostsChanged_(): void { this.#hostsChanged.clear() }

  noteHosts_(logId: string, hosts: readonly LogHost[] | null): void {
    if (isLogHost(hosts, this.#parts.identity.id) && hosts!.length > 1) this.#calls.put_(LogStoreKeys.copied(logId), 1)
    else this.#calls.del_(LogStoreKeys.copied(logId))
    this.#hostsChanged.add(logId)
  }

  /** The logs whose authority lists this host beside others. */
  copiedLogs(): Promise<readonly string[]> {
    return this.#calls.run_(async () => (await this.#calls.keysUnder_(LogStoreKeys.copied())).map(key => key.slice(LogStoreKeys.copied().length)))
  }

  /** Where a log is kept and which domains it has, by its authority here. `open`: false while this host doesn't have all of it yet. Null: it isn't here. */
  hostsOf(logId: string): Promise<{ readonly genesis: DomainLogGenesis; readonly open: boolean; readonly hosts: readonly LogHost[] | null; readonly domains: readonly string[]; readonly settlesInBatches: readonly string[] } | null> {
    return this.#calls.run_(async () => {
      const log = await this.#parts.logs.held_(logId)
      if (log === null || log.state === 'deleted') return null
      const domains = log.authority.began.records.map(({ domain }) => domain)
      return { genesis: log.genesis, open: log.state === 'open', hosts: log.authority.hosts, domains, settlesInBatches: domains.filter(domain => laneSegmentsOf(log, domain) !== null) }
    })
  }

  /** Content that a log names and that this host doesn't have. */
  lacksOf(logId: string): Promise<readonly string[]> {
    return this.#calls.run_(async () => { const log = await this.#parts.logs.held_(logId); return log === null || log.state === 'deleted' ? [] : this.#parts.names.lacking_(log) })
  }

  heardFrom(logId: string, host: PrincipalId): number | null { return this.#heard.get(`${logId}/${host}`) ?? null }

  hearHost_({ genesis, authority }: Pick<HostLogState, 'genesis' | 'authority'>, by: PrincipalId): void {
    if (isLogHost(authority.hosts, by)) this.#heard.set(`${genesis.logId}/${by}`, this.#parts.now())
  }

  /** How far this host has read the lockboxes, here and at another host of the log. */
  boxesRead(logId: string, host: PrincipalId): Promise<readonly [here: string, there: string]> {
    return this.#calls.run_(async () => await this.#calls.get_<readonly [string, string]>(LogStoreKeys.boxesRead(logId, host)) ?? ['', ''])
  }

  noteBoxesRead(logId: string, host: PrincipalId, read: readonly [here: string, there: string]): Promise<void> {
    return this.#calls.run_(async () => {
      const before = await this.#calls.get_<readonly [string, string]>(LogStoreKeys.boxesRead(logId, host))
      if ((before === null || before[0] !== read[0] || before[1] !== read[1]) && (await this.#parts.logs.meta_(logId))?.state === 'open') this.#calls.put_(LogStoreKeys.boxesRead(logId, host), read)
    })
  }
}

/** What of it is called on a `LogService`. */
export type ServiceHostsCalls = Pick<ServiceHosts, 'hostsListener' | 'copiedLogs' | 'hostsOf' | 'lacksOf' | 'heardFrom' | 'boxesRead' | 'noteBoxesRead'>
