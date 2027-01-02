import { ROOT_TOPIC } from '@chronolog/canonical'
import { type CommandOutcomeRecord, type DomainFoldEngine, type FoldInterruptedError, type FoldInterruption, type FoldRow, type PendingStep, TopicPageMiss } from '@chronolog/kernel'
import { type ContentAddressedStore, contentResourceHashes } from '@chronolog/records'
import { CONTENT_TREE_FETCH_LIMITS } from './content-limits.js'
import { FoldRetries } from './fold-retries.js'
import { pageVisible } from './idle-prefetch.js'
import { ContentReadProgress } from './log-content-progress.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { SessionClaims } from './log-session-claims.js'
import type { SessionContent } from './log-session-content.js'
import { commandTopics, stepsOf } from './log-session-derivations.js'
import type { SessionDomains } from './log-session-domains.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionIdle } from './log-session-idle.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionPrograms } from './log-session-programs.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { FoldScratch } from './log-session-types.js'
import { bindingProgramHash } from './named-bytes.js'
import { publicNames } from './public-name.js'

/** An answer a kept fold's step used (`KeptFactSteps`). */
/** The fold's topics a read may be about besides those it is known to read, for the content read ahead of it. */
const READ_AHEAD_TOPICS = 64

export interface ReadSource {
  readonly label: string
  topicStates(): ReadonlyMap<string, unknown>
}

/** Where the nodes of a domain's states are on this device: those of a private one may name open content too. */
export const partitionOf = ({ label }: Pick<ReadSource, 'label'>): 'public' | 'any' => label === 'public' ? 'public' : 'any'

/** Read-ahead on a content fault of a fold: requests per fold, nodes per request, nodes per fault. */
const READ_AHEAD_WINDOWS = 256

export const READ_AHEAD_REQUEST_NODES = 24

const READ_AHEAD_NODES = 64

/** What `SessionFoldWork` uses of the session. */
export interface SessionFoldWorkParts extends Pick<SessionBase, 'entries' | 'meter' | 'modulePrograms' | 'options' | 'states'> {
  readonly host: Pick<SessionHost, 'at_' | 'host'>
  readonly claims: Pick<SessionClaims, 'claimsDue_'>
  readonly idle: Pick<SessionIdle, 'idleRecent_'>
  readonly content: Pick<SessionContent, 'askContent_' | 'contentHeard_' | 'contentProgress_' | 'fetchContent' | 'fetchContentInto_' | 'fetchNodesInto_' | 'fetchPacks_' | 'hasContentFallback_' | 'unnamed_'>
  readonly programs: Pick<SessionPrograms, 'bindingsAt_'>
  readonly refolding: Pick<SessionRefolding, 'refold_' | 'whileRunning_'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'engines_' | 'readRules'>
  readonly life: Pick<SessionLife, 'assertOpen_' | 'whileOpen_'>
}

/** Running one fold, with the content it asks for, and the folds that stopped. */
export class SessionFoldWork {
  readonly #parts: SessionFoldWorkParts

  constructor(parts: SessionFoldWorkParts) {
    this.#parts = parts
    const idle = parts.options.idlePrefetch
    this.#visible = (idle === false ? undefined : idle?.visible) ?? pageVisible
  }

 // domain -> O(1) settled factId set
  readonly #warmFoldTopics = new Set<string>()

  readonly interrupted_ = new Map<string, FoldInterruption>()
  /** The steps each stopped fold waits for: that of the entry it stopped at, and of those behind it that rest on nothing unfinished. */
  readonly pendingSteps_ = new Map<string, readonly PendingStep[]>()

  /**
   * Domains whose fold stopped before an entry on a fault of this device rather than of the log
   * (`FoldInterruptedError`): a content node the entry's program reads that could not be fetched
   * (`reason: 'missing-content'`, `missing` names it), or a host fault (a crashed sandbox, a failed
   * fetch), or a derivation nobody has claimed yet that this replica leaves unexecuted
   * (`reason: 'derivation-pending'`, `derivation` names it), or a
   * private group epoch key this device does not hold yet (`reason: 'key-missing'`, `key` names it
   * when known: show it as waiting for access, not as an error). The
   * entry has no outcome here and nothing after it is folded; the domain shows what came before it.
   * It goes on by itself once the content, the key or the claim is there or the fault is over, also without a sync (`FoldRetries`).
   * Never a refusal of the entry: a device that lacks something never decides an entry differently
   * from one that does not.
   */
  get interruptedFolds(): ReadonlyMap<string, FoldInterruption> {
    return this.interrupted_
  }

  /** Note what the fold of `domain` stopped at, or that it did not. Whether that is another thing than before. */
  setInterruption_(domain: string, err: FoldInterruptedError | null): boolean {
    const steps = err === null ? [] : stepsOf(err)
    if (steps.length > 0) this.pendingSteps_.set(domain, steps)
    else this.pendingSteps_.delete(domain)
    this.retries_.ended(domain, err)
    if (err === null) {
      const went = this.interrupted_.delete(domain)
      if (went) this.#tellInterrupted()
      return went
    }
    const before = this.interrupted_.get(domain), now: FoldInterruption = {
      reason: err.reason,
      missing: err.missing,
      ...(err.factId !== undefined ? { factId: err.factId } : {}),
      ...(err.derivation !== undefined ? { derivation: err.derivation } : {}),
      ...(err.key !== undefined ? { key: err.key } : {}),
      ...(this.retries_.rests(err.factId) ? { resting: true as const } : {}),
      message: err.reason === 'missing-content' && err.detail?.startsWith('BIND_CONTENT_MISSING:')
        ? err.detail + ' ' + err.message : err.message,
    }
    this.interrupted_.set(domain, now)
    const moved = JSON.stringify(now) !== JSON.stringify(before)
    if (moved) this.#tellInterrupted()
    return moved
  }

  readonly #interruptionListeners = new Set<() => void>()

  /** `interruptedFolds` says another thing than before. */
  onInterrupted(listener: () => void): () => void {
    this.#interruptionListeners.add(listener)
    return () => { this.#interruptionListeners.delete(listener) }
  }

  /** After the step that noted it, so a listener finds the fold and what it stopped at together. */
  #tellInterrupted(): void {
    queueMicrotask(() => {
      for (const listener of [...this.#interruptionListeners]) {
        try { listener() } catch { /* A listener's failure is its own */ }
      }
    })
  }

  /** When the folds that stopped are tried again (`FoldRetries`). */
  readonly retries_: FoldRetries = new FoldRetries({
    visible: () => this.#visible(),
    whenWritten: (hashes, came) => this.#parts.modulePrograms?.options.cas.whenWritten(hashes, came) ?? (() => undefined),
    goOn: domains => this.#parts.life.whileOpen_(() => this.#parts.refolding.whileRunning_(() => this.#parts.refolding.refold_(domains))),
  })
  /** Whether somebody looks at the page (`idlePrefetch.visible`). */
  readonly #visible: () => boolean

  /** The programs an entry at `position` runs, by their hashes, and which of them this device lacks; or that it hasn't read which there are. */
  programsAt_(domain: string, position: number): string {
    if (!this.#parts.domains.readRules) return 'unread'
    return [...this.#parts.programs.bindingsAt_(position).values()].flatMap(b => (b.domain === domain ? [`${bindingProgramHash(b)}${this.#parts.domains.engines_.get(domain)?.hasProgram(bindingProgramHash(b)) === true ? '' : '?'}`] : [])).sort().join()
  }

  /** Fold `domain` on, also where a step rests after it ended in a fault (`FoldInterruption.resting`): for somebody who asks for it. */
  async retryFold(name = ROOT_TOPIC): Promise<void> {
    const domain = this.#parts.domains.domainOf(name)
    this.#parts.life.assertOpen_()
    this.retries_.lift(domain)
    const at = this.interrupted_.get(domain)
    if (at?.resting === true) {
      const { resting: _, ...again } = at
      this.interrupted_.set(domain, again)
      this.#tellInterrupted()
    }
    if (this.interrupted_.has(domain)) await this.#parts.refolding.whileRunning_(() => this.#parts.refolding.refold_([domain]))
  }

  /** The private domains of this log whose content this device may have. */
  privateDomains(): readonly string[] { return this.#parts.states.privateDomains() }

  /** Fetches a window of nodes without what they link. In a private domain they lie sealed, and those that came before say where. */
  fetchBeside_({ label }: Pick<ReadSource, 'label'>, cas: ContentAddressedStore, host: LogServiceApi, hashes: readonly string[], signal?: AbortSignal): Promise<number> {
    const stop = signal === undefined ? {} : { signal }
    return label === 'public' ? this.#parts.content.fetchNodesInto_(cas, host, publicNames(hashes), null, { links: false, bestEffort: true, ...stop }) : this.#parts.content.fetchContentInto_(cas, hashes, { links: false, ...stop }).then(() => hashes.length)
  }

  // Read only a window around the fault. The enclosing tree can span a
  // whole filesystem. Its cached bytes and unrelated branches do not count
  // towards the window or make a small scan fall back to serial faults.
  // `cousins`: after the missing node's own siblings, those below the nodes beside its parent, for a reader that goes through all of them.
  readAheadWindow_(engine: ReadSource, cas: ContentAddressedStore, missing: string, limit: number, topics: Iterable<string>, cousins = false): readonly string[] {
    const partition = partitionOf(engine)
    const queue = new Set<string>()
    const seen = new Set<string>()
    const above = new Map<string, string>()
    const add = (hash: string, parent?: string) => {
      if (seen.has(hash) || queue.size >= 4096) return
      seen.add(hash)
      const node = cas.getSyncView(hash, partition)
      if (node === null || node.links.length === 0) return
      queue.add(hash)
      if (parent !== undefined) above.set(hash, parent)
    }
    // Lookahead must never fault unrelated fold pages into memory. Seed the
    // faulting topics first so deep process/RAM trees are visited before unrelated VFS trees, then a few others.
    const states = engine.topicStates()
    const names = new Set(topics), most = names.size + READ_AHEAD_TOPICS
    for (const name of states.keys()) { if (names.size >= most) break; names.add(name) }
    const known: unknown[] = []
    for (const name of names) {
      try { known.push(states.get(name)) } catch (error) {
        if (!(error instanceof TopicPageMiss)) throw error
      }
    }
    for (const hash of contentResourceHashes(known)) add(hash)
    for (const hash of queue) {
      const node = cas.getSyncView(hash, partition)
      if (!node) continue
      const start = node.links.indexOf(missing)
      if (start >= 0) {
        const batch = new Set([missing])
        const take = (links: readonly string[], from: number): void => {
          for (let i = 0; i < links.length && batch.size < limit; i++) {
            const child = links[(from + i) % links.length]!
            // Only what somebody said lies sealed, or in the clear: a hash that nobody spoke of stays here
            if (!cas.getSyncView(child, partition) && (partition === 'public' || this.#parts.states.knows(child))) batch.add(child)
          }
        }
        take(node.links, start + 1)
        const parent = above.get(hash)
        const beside = cousins && parent !== undefined ? cas.getSyncView(parent, partition)?.links ?? [] : [], own = beside.indexOf(hash)
        for (let i = 1; i < beside.length && batch.size < limit; i++) take(cas.getSyncView(beside[(own + i) % beside.length]!, partition)?.links ?? [], 0)
        return [...batch]
      }
      for (const child of node.links) add(child, hash)
    }
    return []
  }

  /**
   * `engine.fold`, fetching from the log's content what an entry's program needs as the fold asks for
   * it (an interruption naming `missing` content) while other entries fold on. Rejects with the
   * interruption on a host fault, or when the content cannot be fetched: a hash in `tried` (already
   * fetched for in this pass) is not asked for again. `live`: the domain whose own fold it is.
   */
  fold_(engine: DomainFoldEngine, rows: readonly FoldRow[], tried = new Set<string>(), scratch?: FoldScratch, live?: string): Promise<readonly CommandOutcomeRecord[]> {
    this.#parts.meter.add('foldedFacts', rows.filter(r => r.folded === undefined && r.withdrawn !== true).length)
    if (engine.label === 'public' && scratch === undefined) this.#parts.idle.idleRecent_(rows.map(r => r.entry))
    // A scratchpad reads its parent's content, but every fill (read-ahead included) goes into its
    // own disposable overlay; closing it cancels the requests still out.
    const cas = scratch?.cas ?? this.#parts.modulePrograms?.options.cas
    const isPublic = engine.label === 'public', into = { isPublic, ...(scratch ? { signal: scratch.signal } : {}) }
    const fetch = (hashes: readonly string[], adaptive: boolean) => cas ? this.#parts.content.fetchContentInto_(cas, hashes, { ...into, ...(adaptive ? { closure: 'adaptive' as const } : {}) }) : Promise.resolve(0)
    let windows = READ_AHEAD_WINDOWS
    const facts = new Map(rows.map(r => [r.entry.id, r.entry]))
    let aborted: unknown, named = false
    /** Beside the first fetch: what the entries' programs need of the maps of content. */
    const nameable = (to: ContentAddressedStore): void => {
      named = true
      const states = engine.topicStates()
      void import('./content-map.js').then(({ readyToName }) => readyToName(to, states, rows.map(r => r.entry), engine.label === 'public' ? 'public' : 'private', nodes =>
        this.#parts.content.fetchContentInto_(to, nodes, { links: false, ...into }))).catch(() => { /* Whoever needs it asks again */ })
    }
    /** Whether what `err` lacked is here now. */
    const recover = async (err: FoldInterruptedError): Promise<boolean> => {
      if (!named && err.reason === 'missing-content' && cas !== undefined) nameable(cas)
      // An entry of the log names what it names in the clear. A trial's may have it from a private domain
      if (isPublic && this.#parts.entries.known.get(engine.domain)?.has(err.factId ?? '') !== true) await this.#parts.states.refuseForeign([...err.missing, ...err.nodes, ...err.trees])
      if (live !== undefined && err.reason === 'host-fault') this.retries_.failed(live, err, this.programsAt_(live, rows.find(r => r.entry.id === err.factId)!.entry.head.at!))
      const fresh = err.reason === 'missing-content' ? err.missing.filter(h => !tried.has(h)) : []
      // Nodes their reader reads alone (a run's package roots): all of them in one round trip,
      // without what they link, through the requests in flight (an idle prefetch of one is
      // joined, not repeated). Past a failure the missing node is fetched as any other. Tried
      // under their own keys: a later read of such a package whole still fetches its tree.
      const alone = fresh.length > 0 ? err.nodes.filter(h => !tried.has(`alone:${h}`)) : []
      if (alone.length > 0) {
        for (const h of alone) tried.add(`alone:${h}`)
        scratch?.signal.throwIfAborted()
        const loaded = await (scratch
          ? this.#parts.content.fetchContentInto_(scratch.cas, alone, { ...into, links: false })
          : this.#parts.content.fetchContent(alone, undefined, { links: false, isPublic })).then(() => true, () => false)
        if (loaded) return true
      }
      // A node of a tree its reader reads whole: fetch the whole tree in as few answers as its
      // bytes allow, bounded and checked node by node, instead of one restart per node. A
      // scratchpad's tree goes into its own overlay (`cas` is the overlay), stopping at its abort.
      let trees: readonly string[] = fresh.length > 0 ? err.trees.filter(h => !tried.has(h)) : []
      for (const h of trees) tried.add(h)
      if (trees.length > 0 && cas && engine.label !== 'public') {
        // What lies sealed is asked for by where it lies: the service never hears what it is called
        const open = await this.#parts.states.openInto(cas, trees, true).catch(() => null)
        scratch?.signal.throwIfAborted()
        if (open?.length === 0) return true
        // Whatever nobody says is public is left to those that follow, which ask only who may hear of it
        trees = open === null ? [] : await this.#parts.states.askable(open)
      }
      if (trees.length > 0) {
        const host = this.#parts.host.host
        // One tree a run reads whole (a package): pages can show it streaming in
        const shown = trees.length === 1 && this.#parts.content.contentProgress_.active ? new ContentReadProgress(this.#parts.content.contentProgress_, trees) : null
        let loaded = false
        const remainingTrees: string[] = []
        if (cas && host && host.fetchBlob !== undefined && trees.length <= 4) {
          const began = cas.readCacheIdentity, packs = await this.#parts.content.fetchPacks_(cas, host, trees, shown, scratch ? { signal: scratch.signal } : undefined)
          for (const [at, treeRoot] of trees.entries()) {
            if (packs[at]?.complete === true) {
              cas.noteWhole([treeRoot], began)
              continue
            }
            // Streamed partial packs already persisted their verified prefix into `cas`;
            // `fetchBoundedContent` skips cached nodes and finishes only the missing frontier.
            remainingTrees.push(treeRoot)
          }
          loaded = remainingTrees.length === 0
        } else {
          remainingTrees.push(...trees)
        }
        if (!loaded && cas && host && remainingTrees.length > 0) {
          loaded = await import('./content-fetch.js').then(({ fetchBoundedContent }) => fetchBoundedContent(cas, remainingTrees, CONTENT_TREE_FETCH_LIMITS, async hashes => {
            scratch?.signal.throwIfAborted()
            const answer = await this.#parts.content.askContent_(host, publicNames(hashes), { encodings: ['deflate-raw'], closure: true })
            this.#parts.content.contentHeard_(answer)
            scratch?.signal.throwIfAborted()
            return answer
          }, 'tree', {
            closure: true,
            onNode: (h: string, bytes: number, links: readonly string[], fetched: boolean) => {
              if (fetched) this.#parts.host.at_.holds.add(h)
              this.#parts.content.unnamed_.learn(h, links)
              shown?.node(h, bytes, links, fetched)
            },
            ...(shown !== null ? { onAnswer: () => shown.flush() } : {}),
          })).then(() => true, () => false)
        }
        if (!loaded && cas && host && this.#parts.content.hasContentFallback_()) {
          loaded = await this.#parts.content.fetchNodesInto_(cas, host, publicNames(remainingTrees), shown, scratch ? { signal: scratch.signal } : undefined).then(() => true, () => false)
        }
        shown?.flush(true, loaded)
        scratch?.signal.throwIfAborted()
        if (loaded) return true
      }
      if (fresh.length > 0) {
        for (const h of fresh) tried.add(h)
        scratch?.signal.throwIfAborted()
        // A node its reader reads alone is never fetched with what it links, even past a failed
        // fetch of the nodes named with it: it is asked for by itself once more (a package root
        // whose fellow root the host lacks must not bring its whole package).
        const named = new Set(err.nodes)
        if (fresh.every(h => named.has(h))) {
          if (await (scratch
            ? this.#parts.content.fetchContentInto_(scratch.cas, fresh, { ...into, links: false })
            : this.#parts.content.fetchContent(fresh, undefined, { links: false, isPublic })).then(() => true, () => false)) return true
          fresh.length = 0
        }
      }
      if (fresh.length > 0) {
        const faultFact = facts.get(err.factId!)
        const faultTopics = faultFact
          ? [...new Set(commandTopics(faultFact))]
          : []
        if (cas && windows > 0 && fresh.length === 1) {
          // The siblings after the missing node, up to READ_AHEAD_NODES, asked for in parallel
          // requests of READ_AHEAD_REQUEST_NODES each. Each request is charged to the fold's
          // window budget, whether it succeeds or not.
          const batch = this.readAheadWindow_(engine, cas, fresh[0]!, Math.min(READ_AHEAD_NODES, windows * READ_AHEAD_REQUEST_NODES), faultTopics)
          windows -= Math.max(1, Math.ceil(batch.length / READ_AHEAD_REQUEST_NODES))
          const host = this.#parts.host.host
          if (batch.length > 1 && host) {
            // Fetch the missing node plus its sibling read-ahead window via host + peer fallback
            // in parallel requests of READ_AHEAD_REQUEST_NODES each. Best-effort keeps every valid
            // node that arrives even if an unrelated neighbour is absent, so a peer's in-flight R2
            // upload never disables read-ahead (`windows = 0`) for the fold.
            const loads: Promise<number>[] = []
            for (let offset = 0; offset < batch.length; offset += READ_AHEAD_REQUEST_NODES) {
              loads.push(this.fetchBeside_(engine, cas, host, batch.slice(offset, offset + READ_AHEAD_REQUEST_NODES), scratch?.signal).catch(() => 0))
            }
            const counts = await Promise.all(loads)
            if (counts.every(n => n === 0)) windows = 0
            scratch?.signal.throwIfAborted()
            if (await cas.getRaw(fresh[0]!, partitionOf(engine)) !== null) return true
          }
        }
        const topicKeys = faultTopics.length > 0 ? faultTopics : [engine.label]
        const adaptive = topicKeys.some(k => this.#warmFoldTopics.has(k))
        if (await fetch(fresh, adaptive).then(() => true, () => false)) {
          if (scratch === undefined) for (const k of topicKeys) this.#warmFoldTopics.add(k)
          return true
        }
      }
      return false
    }
    // Entries that lack the same content at once wait for one fetch of it, and each runs again once
    const fetched = new Map<string, Promise<boolean>>(), again = new Set<string>()
    return engine.fold(rows, err => {
      const shared = err.missing.map(h => fetched.get(h)).find(p => p !== undefined)
      const key = `${err.factId}:${err.missing.join()}`
      if (shared !== undefined && !again.has(key)) {
        again.add(key)
        return shared
      }
      // A scratchpad closed meanwhile ends the fold with its reason
      const run = recover(err).catch((error: unknown) => { aborted ??= error; return false })
      for (const h of err.missing) fetched.set(h, run)
      return run
    }).catch((err: unknown) => { throw aborted ?? err }).finally(() => { this.#parts.claims.claimsDue_() })
  }
}

/** What `LogSession` hands on to `SessionFoldWork`. */
export type SessionFoldWorkCalls = Pick<SessionFoldWork, 'interruptedFolds' | 'onInterrupted' | 'retryFold' | 'privateDomains'>
