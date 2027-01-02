import type { DomainFoldEngine } from '@chronolog/kernel'
import { CasMissingNodeError, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { AuthorityRegisters } from './authority-registers.js'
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
  readonly host: Pick<SessionHost, 'at_'>
  readonly content: Pick<SessionContent, 'fetchContent' | 'fetchOpen_'>
  readonly programs: Pick<SessionPrograms, 'freshEngine_'>
  readonly keyring: Pick<SessionKeyring, 'getGroupKey'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly lanes: Pick<SessionBatchLanes, 'epochNumbered_' | 'ordersCode_' | 'readyOrders_'>
  readonly folding: Pick<SessionFolding, 'settledFactIds_' | 'settledHistory_'>
  readonly live: Pick<SessionLiveFolds, 'dropFolds_' | 'epochAt_'>
  readonly refolding: Pick<SessionRefolding, 'scheduleDeferredFold_'>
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
    return this.#parts.authority.view_?.privacyAt(domain, position) ?? this.specOf_(domain)?.privacy
  }

  readonly specs_ = new Map<string, DomainRecord>()
  readonly engines_ = new Map<string, DomainFoldEngine>()

  readonly #domainListeners = new Set<(domain: string) => void>()
  /** Call `listener` with each domain that this session holds from now on: the rules named it after the log began (docs/ONE_TREE.md). */
  onDomain(listener: (domain: string) => void): () => void {
    this.#domainListeners.add(listener)
    return () => { this.#domainListeners.delete(listener) }
  }

  /** Holds each of these domains that isn't here yet, empty. One stays from then on, also when the change that began it comes to nothing: what was written there reads as refused. */
  holdDomains_(records: Iterable<DomainRecord>): void {
    if (this.#parts.rulesAlone) return
    for (const spec of records) {
      const { domain, privacy } = spec, was = this.specs_.get(domain)
      // Somebody else's word may have begun it, and said otherwise who reads it
      const other = was !== undefined && (domainLabel(was) !== domainLabel(spec) || was.privacy.authorTime !== privacy.authorTime)
      if (was !== undefined && !other) continue
      this.specs_.set(domain, spec)
      if (this.#parts.lanes.ordersCode_ === null && hasOrder([{ verifier: spec.finality }])) this.#parts.lanes.readyOrders_().catch(() => undefined)
      this.engines_.set(domain, this.#parts.programs.freshEngine_(domain))
      if (other) { this.#parts.live.dropFolds_(domain); this.#parts.refolding.scheduleDeferredFold_(domain); continue }
      this.#parts.entries.start(domain)
      this.#parts.folding.settledHistory_.set(domain, [])
      this.#parts.folding.settledFactIds_.set(domain, new Set())
      if (domainsOf(this.#parts.genesis).get(domain) === undefined) this.#parts.store?.putDomain(domain)
      for (const listener of this.#domainListeners) listener(domain)
    }
  }

  /** Holds the domains that the rules have named since this was asked last. */
  heedDomains_(): void {
    const { domainFinality, began } = this.#parts.authority.view_!.latest().registers, names = keysChanged(this.#heeded, domainFinality)
    this.#heeded = domainFinality
    this.holdDomains_(began.among(names))
  }
  #heeded: AuthorityRegisters['domainFinality'] | undefined

  /** The domain that `name` is in, whether or not there is such a topic: the nearest name at or above it that begins one, else the root (docs/ONE_TREE.md). */
  domainOf(name: string): string { return this.#parts.authority.view_?.domainOf(name) ?? domainsOf(this.#parts.genesis).of(name) }

  /** The one domain of a write to all these topics. */
  domainOfAll(topics: readonly string[]): string {
    const domain = this.domainOf(topics[0]!), other = topics.find(topic => this.domainOf(topic) !== domain)
    if (other !== undefined) throw new Error(`CROSS_DOMAIN_WRITE:${topics[0]!},${other}`)
    return domain
  }

  /** Whether this device has read the log's rules, as far as it knows: before that, a name that it doesn't know may well be a topic. */
  get readRules(): boolean { return (this.#parts.authority.view_?.size ?? 0) > 0 }

  /** Every domain this device follows, that of the rules first. */
  allDomains_(): string[] { return [AUTHORITY_DOMAIN, ...this.specs_.keys()] }

  /** The log's domains but that of its rules, each as it began, with their labels. */
  get domains(): readonly DomainRecord[] {
    const began = this.#parts.authority.view_?.latest().registers.began
    return [...this.specs_.values()].filter(({ domain }) => began === undefined || began.get(domain) !== undefined)
  }

  /** A domain as it began: who reads it, and whether it has an order of its own, stays. */
  specOf_(domain: string): DomainRecord | undefined { return this.specs_.get(domain) ?? this.#parts.authority.view_?.latest().registers.began.get(domain) ?? domainsOf(this.#parts.genesis).get(domain) }

  makeStates_(): DomainStates {
    return new DomainStates({
      logId: () => this.#parts.logId,
      domains: () => this.specs_.keys(),
      keptParts: domain => this.#parts.store?.keptParts(domain),
      epochAt: (domain, atMs) => this.#parts.live.epochAt_(domain, atMs),
      epochs: domain => {
        const label = domainLabel(this.specs_.get(domain))
        return label === undefined || label === 'public' ? null : this.#parts.authority.view_?.latest().registers.groups.get(label)?.epochs ?? new Map()
      },
      epochKey: (domain, number) => {
        const label = domainLabel(this.specs_.get(domain)) ?? 'public', epoch = this.#parts.lanes.epochNumbered_(label, number)
        return epoch === undefined ? undefined : this.#parts.keyring.getGroupKey(label, epoch)?.key
      },
      cas: () => this.#parts.modulePrograms?.options.cas,
      hostHolds: hash => this.#parts.host.at_.holds.has(hash),
      fetchContent: hashes => this.#parts.content.fetchContent(hashes),
      entries: () => this.#parts.entries.known,
      labelOf: domain => domain === AUTHORITY_DOMAIN ? 'public' : domainLabel(this.specs_.get(domain)),
      bindings: () => [...this.#parts.authority.view_?.bindings(Number.MAX_SAFE_INTEGER).values() ?? []],
      openStates: () => [...this.engines_.values()].filter(({ label }) => label === 'public').map(engine => engine.topicStates()),
      fetchOpen: (...asked) => this.#parts.content.fetchOpen_(...asked),
      fetchNodes: async hashes => {
        // Into a store of its own: the parts are kept with the domain's others
        const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
        let cause: unknown
        await this.#parts.content.fetchOpen_(cas, hashes, false).catch((error: unknown) => { cause = error })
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
