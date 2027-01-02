import type { DomainFoldEngine } from '@chronolog/kernel'
import { CasMissingNodeError, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { AUTHORITY_DOMAIN, type AuthorityRegisters } from './datalog-authority.js'
import { domainLabel, domainsOf, hasOrder } from './domain-records.js'
import { keysChanged } from './layered-map.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionContent } from './log-session-content.js'
import type { SessionFolding } from './log-session-folding.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionKeyring } from './log-session-keyring.js'
import type { SessionBatchLanes } from './log-session-lanes.js'
import type { SessionLiveFolds } from './log-session-live-folds.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionRefolding } from './log-session-refolding.js'
import { DomainStates } from './log-session-states.js'
import type { DomainPrivacy, DomainRecord } from './log-session-types.js'

/** What `SessionDomains` uses of the session. */
export interface SessionDomainsParts extends Pick<SessionBase, 'entries' | 'genesis' | 'logId' | 'modulePrograms' | 'rulesAlone' | 'store'> {
  readonly host: Pick<SessionHost, 'at'>
  readonly content: Pick<SessionContent, 'fetchContent' | 'fetchOpen'>
  readonly programs: Pick<SessionPrograms, 'freshEngine'>
  readonly keyring: Pick<SessionKeyring, 'getGroupKey'>
  readonly authority: Pick<SessionAuthority, 'view'>
  readonly lanes: Pick<SessionBatchLanes, 'epochNumbered' | 'ordersCode' | 'readyOrders'>
  readonly folding: Pick<SessionFolding, 'settledFactIds' | 'settledHistory'>
  readonly live: Pick<SessionLiveFolds, 'dropFolds' | 'epochAt'>
  readonly refolding: Pick<SessionRefolding, 'scheduleDeferredFold'>
}

/** The domains this session holds. */
export class SessionDomains {
  readonly #parts: SessionDomainsParts

  constructor(parts: SessionDomainsParts) {
    this.#parts = parts
  }

  /**
   * The privacy in force for `domain` at author time `position`: the rules' register
   * (the genesis seeds it), or the domain's record while the authority is not read yet.
   */
  privacyAt(domain: string, position: number): DomainPrivacy | undefined {
    return this.#parts.authority.view?.privacyAt(domain, position) ?? this.specOf(domain)?.privacy
  }

  readonly specs = new Map<string, DomainRecord>()
  readonly engines = new Map<string, DomainFoldEngine>()

  readonly #domainListeners = new Set<(domain: string) => void>()
  /** Call `listener` with each domain that this session holds from now on: the rules named it after the log began (docs/ONE_TREE.md). */
  onDomain(listener: (domain: string) => void): () => void {
    this.#domainListeners.add(listener)
    return () => { this.#domainListeners.delete(listener) }
  }

  /** Holds each of these domains that isn't here yet, empty. One stays from then on, also when the change that began it comes to nothing: what was written there reads as refused. */
  holdDomains(records: Iterable<DomainRecord>): void {
    if (this.#parts.rulesAlone) return
    for (const spec of records) {
      const { domain, privacy } = spec, was = this.specs.get(domain)
      // Somebody else's word may have begun it, and said otherwise who reads it
      const other = was !== undefined && (domainLabel(was) !== domainLabel(spec) || was.privacy.authorTime !== privacy.authorTime)
      if (was !== undefined && !other) continue
      this.specs.set(domain, spec)
      if (this.#parts.lanes.ordersCode === null && hasOrder([{ verifier: spec.finality }])) this.#parts.lanes.readyOrders().catch(() => undefined)
      this.engines.set(domain, this.#parts.programs.freshEngine(domain))
      if (other) { this.#parts.live.dropFolds(domain); this.#parts.refolding.scheduleDeferredFold(domain); continue }
      this.#parts.entries.start(domain)
      this.#parts.folding.settledHistory.set(domain, [])
      this.#parts.folding.settledFactIds.set(domain, new Set())
      if (domainsOf(this.#parts.genesis).get(domain) === undefined) this.#parts.store?.putDomain(domain)
      for (const listener of this.#domainListeners) listener(domain)
    }
  }

  /** Holds the domains that the rules have named since this was asked last. */
  heedDomains(): void {
    const { domainFinality, began } = this.#parts.authority.view!.latest().registers, names = keysChanged(this.#heeded, domainFinality)
    this.#heeded = domainFinality
    this.holdDomains(began.among(names))
  }
  #heeded: AuthorityRegisters['domainFinality'] | undefined

  /** The domain that `name` is in, whether or not there is such a topic: the nearest name at or above it that begins one, else the root (docs/ONE_TREE.md). */
  domainOf(name: string): string { return this.#parts.authority.view?.domainOf(name) ?? domainsOf(this.#parts.genesis).of(name) }

  /** The one domain of a write to all these topics. */
  domainOfAll(topics: readonly string[]): string {
    const domain = this.domainOf(topics[0]!), other = topics.find(topic => this.domainOf(topic) !== domain)
    if (other !== undefined) throw new Error(`CROSS_DOMAIN_WRITE:${topics[0]!},${other}`)
    return domain
  }

  /** Whether this device has read the log's rules, as far as it knows: before that, a name that it doesn't know may well be a topic. */
  get readRules(): boolean { return (this.#parts.authority.view?.size ?? 0) > 0 }

  /** Every domain this device follows, that of the rules first. */
  allDomains(): string[] { return [AUTHORITY_DOMAIN, ...this.specs.keys()] }

  /** The log's domains but that of its rules, each as it began, with their labels. */
  get domains(): readonly DomainRecord[] {
    const began = this.#parts.authority.view?.latest().registers.began
    return [...this.specs.values()].filter(({ domain }) => began === undefined || began.get(domain) !== undefined)
  }

  /** A domain as it began: who reads it, and whether it has an order of its own, stays. */
  specOf(domain: string): DomainRecord | undefined { return this.specs.get(domain) ?? this.#parts.authority.view?.latest().registers.began.get(domain) ?? domainsOf(this.#parts.genesis).get(domain) }

  makeStates(): DomainStates {
    return new DomainStates({
      logId: () => this.#parts.logId,
      domains: () => this.specs.keys(),
      keptParts: domain => this.#parts.store?.keptParts(domain),
      epochAt: (domain, atMs) => this.#parts.live.epochAt(domain, atMs),
      epochs: domain => {
        const label = domainLabel(this.specs.get(domain))
        return label === undefined || label === 'public' ? null : this.#parts.authority.view?.latest().registers.groups.get(label)?.epochs ?? new Map()
      },
      epochKey: (domain, number) => {
        const label = domainLabel(this.specs.get(domain)) ?? 'public', epoch = this.#parts.lanes.epochNumbered(label, number)
        return epoch === undefined ? undefined : this.#parts.keyring.getGroupKey(label, epoch)?.key
      },
      cas: () => this.#parts.modulePrograms?.options.cas,
      hostHolds: hash => this.#parts.host.at.holds.has(hash),
      fetchContent: hashes => this.#parts.content.fetchContent(hashes),
      entries: () => this.#parts.entries.known,
      labelOf: domain => domain === AUTHORITY_DOMAIN ? 'public' : domainLabel(this.specs.get(domain)),
      bindings: () => [...this.#parts.authority.view?.bindings(Number.MAX_SAFE_INTEGER).values() ?? []],
      openStates: () => [...this.engines.values()].filter(({ label }) => label === 'public').map(engine => engine.topicStates()),
      fetchOpen: (...asked) => this.#parts.content.fetchOpen(...asked),
      fetchNodes: async hashes => {
        // Into a store of its own: the parts are kept with the domain's others
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        let cause: unknown
        await this.#parts.content.fetchOpen(cas, hashes, false).catch((error: unknown) => { cause = error })
        return Promise.all(hashes.map(async hash => {
          const node = await cas.get(hash, 'public')
          // Also where the connection failed: a fold that needs it waits for this node
          if (node === null) throw Object.assign(new CasMissingNodeError(hash, 'public'), { cause })
          return node
        }))
      },
    })
  }
}

/** What `LogSession` hands on to `SessionDomains`. */
export type SessionDomainsCalls = Pick<SessionDomains, 'privacyAt' | 'onDomain' | 'domainOf' | 'domainOfAll' | 'readRules' | 'domains'>
