import { principalOf, ROOT_TOPIC, templateOf } from '@chronolog/canonical'
import { ACK_OUTBOX, type DomainFoldEngine, type DomainFoldHeads, flowRulePermitsRead, RESULTS_MAX, SET_REDUCER, TopicPageMiss, type WriteResult } from '@chronolog/kernel'
import type { DomainReadSnapshot } from '@chronolog/materializer'
import type { JsonValue } from '@chronolog/protocol'
import { type BatchQuery, isBatch } from './batch-config.js'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { domainLabel, domainWith } from './domain-records.js'
import { type LogPreview, type PreviewAttachment, previewsOf, readPreview } from './log-previews.js'
import { type LogProgram, type ProgramQueryOptions, queryTopics } from './log-programs.js'
import type { SessionAuthority } from './log-session-authority-state.js'
import type { SessionBases } from './log-session-bases.js'
import type { SessionBatchReads } from './log-session-batch-reads.js'
import type { SessionContent } from './log-session-content.js'
import type { SessionDomains } from './log-session-domains.js'
import { partitionOf, READ_AHEAD_REQUEST_NODES, type ReadSource, type SessionFoldWork } from './log-session-fold-work.js'
import { NOTHING_FOLDED, type SessionFolding } from './log-session-folding.js'
import type { SessionHost } from './log-session-host.js'
import type { SessionIdle } from './log-session-idle.js'
import type { SessionJudging } from './log-session-judging.js'
import type { SessionLife } from './log-session-life.js'
import type { SessionBase } from './log-session-parts.js'
import type { SessionRefolding } from './log-session-refolding.js'
import type { SessionRoots } from './log-session-roots.js'
import { domainCut } from './log-session-states.js'
import type { SessionStatus } from './log-session-status.js'
import type { FoldedCut, LogSessionSnapshot, StateSnapshot } from './log-session-types.js'
import { topicNotQueryable, unknownTopic } from './operation-error.js'

/** A query that lacked nodes more often than this gets more and more with each request, and so many at most. */
const READ_AHEAD_LOOKUPS = 4

const READ_AHEAD_SCAN_NODES = 512

/** What `SessionReads` uses of the session. */
export interface SessionReadsParts extends Pick<SessionBase, 'entries' | 'modulePrograms' | 'now' | 'states' | 'votes'> {
  readonly host: Pick<SessionHost, 'host'>
  readonly idle: Pick<SessionIdle, 'requested_'>
  readonly content: Pick<SessionContent, 'fetchContent'>
  readonly batches: Pick<SessionBatchReads, 'batchCalls_'>
  readonly authority: Pick<SessionAuthority, 'view_'>
  readonly bases: Pick<SessionBases, 'arrived' | 'arriving_'>
  readonly roots: Pick<SessionRoots, 'computeCommitmentParts_'>
  readonly judging: Pick<SessionJudging, 'contentGone'>
  readonly status: Pick<SessionStatus, 'factStatus' | 'readEvidence'>
  readonly work: Pick<SessionFoldWork, 'fetchBeside_' | 'readAheadWindow_'>
  readonly folding: Pick<SessionFolding, 'settledEngines_' | 'shownFolds_'>
  readonly refolding: Pick<SessionRefolding, 'deferredFoldDomains_' | 'flushDeferredFolds'>
  readonly domains: Pick<SessionDomains, 'domainOf' | 'engines_' | 'specs_'>
  readonly life: Pick<SessionLife, 'assertOpen_'>
}

/** Reading the current state: topics, snapshots, queries and results. */
export class SessionReads {
  readonly #parts: SessionReadsParts

  constructor(parts: SessionReadsParts) {
    this.#parts = parts
  }

  /**
   * The previews the held entries of a domain (or all) carry, oldest first: on `topic`, by `authorHex`.
   * Entries the log refused or withdrew show none. Nothing is fetched (`readPreview` reads one).
   */
  previews(filter: { readonly domain?: string; readonly topic?: string; readonly authorHex?: string } = {}): readonly LogPreview[] {
    const out: LogPreview[] = [], asked = filter.domain === undefined ? undefined : this.#parts.domains.domainOf(filter.domain)
    for (const [domain, facts] of this.#parts.entries.known) {
      if (domain === AUTHORITY_DOMAIN || (asked !== undefined && domain !== asked)) continue
      if (domainLabel(this.#parts.domains.specs_.get(domain)) !== 'public') continue
      const shown = (factId: string) => this.#parts.status.factStatus(domain, factId) !== 'refused' && !this.#parts.judging.contentGone(domain, factId)
      const listed = new Set<string>()
      for (const [factId, entry] of facts) {
        const authorHex = entry.by
        if (filter.authorHex !== undefined && authorHex !== principalOf(filter.authorHex)) continue
        const previews = previewsOf(entry)
        if (previews.length === 0 || !shown(factId)) continue
        for (const p of previews) {
          if ((filter.topic === undefined || p.topic === filter.topic) && !listed.has(`${factId}:${p.topic}`)) {
            listed.add(`${factId}:${p.topic}`)
            out.push({ ...p, domain, factId, authorHex, authorTimeMs: entry.head.at })
          }
        }
      }
    }
    return out.sort((a, b) => (a.authorTimeMs ?? 0) - (b.authorTimeMs ?? 0) || (a.factId < b.factId ? -1 : a.factId > b.factId ? 1 : 0))
  }

  /**
   * A preview's bytes, its one node fetched alone if this device lacks it: call it when the preview
   * shows (a visible summary), never ahead. Null when it is not a leaf of its declared size.
   */
  readPreview(preview: PreviewAttachment): Promise<Uint8Array | null> {
    const cas = this.#parts.modulePrograms?.options.cas
    if (cas === undefined) return Promise.resolve(null)
    return readPreview(cas, preview, hash => this.#parts.content.fetchContent([hash], undefined, { links: false }))
  }

  /** Enumerate active bindings without allocating or pinning a snapshot. */
  topicNames(): string[] {
    return [...this.#parts.domains.engines_.values()].flatMap(engine => [...engine.topics])
  }

  /** The domain that the topic `name` is read in: `domainOf`, but for one that stayed in the domain it was made in (`domainWith`). Undefined: there is no such topic. */
  readDomainOf(name: string): string | undefined {
    return this.hasTopic(name) ? this.#parts.domains.domainOf(name) : domainWith(name, d => this.#parts.domains.engines_.get(d)?.hasTopic(name) === true)
  }

  /** Whether there is a topic `name`: one that is bound or introduced, or that a bound template (`account/*`) makes. */
  hasTopic(name: string): boolean {
    const registers = this.#parts.authority.view_?.latest().registers, domain = this.#parts.domains.domainOf(name), engine = this.#parts.domains.engines_.get(domain), template = templateOf(name, domain)
    return registers?.bindingOf(name) !== undefined || (template !== undefined && registers?.bindingOf(template)?.domain === domain)
      || engine?.hasTopic(name) === true || engine?.instanceTemplate(name) !== undefined
  }

  getEngine(name = ROOT_TOPIC): DomainFoldEngine {
    const domain = this.#parts.domains.domainOf(name)
    this.#parts.life.assertOpen_()
    const eng = this.#parts.domains.engines_.get(domain)
    if (!eng) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    return eng
  }

  /** Settled fold engine of `domain` (or undefined before the domain has settled entries). */
  settledEngine(name = ROOT_TOPIC): DomainFoldEngine | undefined {
    const domain = this.#parts.domains.domainOf(name)
    this.#parts.life.assertOpen_()
    return this.#parts.folding.settledEngines_.get(domain)?.engine
  }

  /**
   * Capture an immutable point-in-time snapshot of all active domains, dynamic + genesis topics,
   * topic bindings, authority grants, and registered local Prolly view roots.
   */
  captureSnapshot(): LogSessionSnapshot {
    this.#parts.life.assertOpen_()
    const domains = new Map<string, LogSessionSnapshot['domains'] extends ReadonlyMap<string, infer D> ? D : never>()
    for (const [domain, live] of [...this.#parts.domains.engines_.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))) {
      const engine = live.whole, modules = this.#parts.modulePrograms
      // What this state folded: references to records never changed in place
      const folded: FoldedCut = { ...(this.#parts.folding.shownFolds_.get(domain) ?? NOTHING_FOLDED), engine }
      domains.set(domain, { ...domainCut(this.#parts.states, engine, hash => modules?.get(hash, domain)), folded, evidence: this.#parts.status.readEvidence(domain) })
    }
    const parts = this.#parts.roots.computeCommitmentParts_()
    return {
      stateRoot: parts.stateRoot,
      authorityRoot: parts.authorityRoot,
      bindingsRoot: parts.bindingsRoot,
      domains,
      whoMay: this.#parts.authority.view_?.whoMay(Number.MAX_SAFE_INTEGER),
    }
  }

  /** Execute a topic's `query(state, input, ctx)` strictly against a captured snapshot. */
  async queryAtSnapshot(snapshot: StateSnapshot, topic: string, input: unknown): Promise<unknown> {
    this.#parts.life.assertOpen_()
    const domain = domainWith(topic, d => snapshot.domains.get(d)?.states.has(topic) === true) ?? this.#parts.domains.domainOf(topic), captured = snapshot.domains.get(domain)
    if (!captured) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    const program = captured.programOf(topic)
    if (isBatch(program)) return (await this.#parts.batches.batchCalls_()).ask(program, input as BatchQuery, captured.states, topic, this.#parts.now())
    if (program === undefined) throw topicNotQueryable(topic)
    const read = new Set([topic])
    // Retry a cold read against the pinned cut. Even read-ahead must use
    // this cut's roots and label, never the current domain's replacements.
    const source = { label: captured.label, topicStates: () => captured.states }
    const domains = this.#queryDomains(captured.label, snapshot.domains)
    return this.#parts.idle.requested_(() => this.faultingIn_(source, () => program.query(captured.states.get(topic), input, {
      topic,
      topics: queryTopics(captured.states, name => read.add(name)),
      // Those of the capture, so nested reads run the programs bound then
      topicPrograms: captured.topicPrograms,
      label: captured.label,
      whoMay: snapshot.whoMay,
      foldHeads: captured.foldHeads,
      results: captured.results(topic),
      ...(domains === undefined ? {} : { domains }),
    }), read))
  }

  /** The word that `command` of `topic` needs besides `write`, as the program says that runs it now. Null: none, and always so for a batch program, whose entries no right of the log decides. */
  async needOf(topic: string, command: string): Promise<string | null> {
    this.#parts.life.assertOpen_()
    const domain = this.readDomainOf(topic) ?? this.#parts.domains.domainOf(topic)
    if (this.#parts.bases.arriving_.has(domain)) await this.#parts.bases.arrived([domain])
    if (this.#parts.refolding.deferredFoldDomains_.has(domain)) await this.#parts.refolding.flushDeferredFolds(domain)
    const engine = this.#parts.domains.engines_.get(domain)?.ahead
    if (engine === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    const hash = engine.programAt(topic)
    return this.#needIn(hash === undefined ? undefined : this.#parts.modulePrograms?.get(hash, domain), topic, command, { label: engine.label, topicStates: () => engine.topicStates() })
  }

  /** `needOf`, of the program that runs `topic` in a captured snapshot. */
  async needAtSnapshot(snapshot: StateSnapshot, topic: string, command: string): Promise<string | null> {
    this.#parts.life.assertOpen_()
    const domain = domainWith(topic, d => snapshot.domains.get(d)?.states.has(topic) === true) ?? this.#parts.domains.domainOf(topic), captured = snapshot.domains.get(domain)
    if (captured === undefined) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    return this.#needIn(captured.programOf(topic), topic, command, { label: captured.label, topicStates: () => captured.states })
  }

  async #needIn(program: LogProgram | undefined, topic: string, command: string, source: ReadSource): Promise<string | null> {
    // The fold does these itself: no program of the topic runs
    if (command === SET_REDUCER || command === ACK_OUTBOX) return null
    if (program === undefined) throw topicNotQueryable(topic)
    if (isBatch(program)) return null
    return this.#parts.idle.requested_(() => this.faultingIn_(source, async () => (await program.needsOf?.(command, null, source.label) ?? [])[0] ?? null, new Set([topic])))
  }

  /** Read a topic through its program's `query(state, input, ctx)`. A batch program is asked a `BatchQuery`, and `topic` may be a name with a `*` that it is bound to. */
  async query(topic: string, input: unknown): Promise<unknown> {
    this.#parts.life.assertOpen_()
    const domain = this.readDomainOf(topic) ?? this.#parts.domains.domainOf(topic)
    if (this.#parts.bases.arriving_.has(domain)) await this.#parts.bases.arrived([domain])
    if (this.#parts.refolding.deferredFoldDomains_.has(domain)) await this.#parts.refolding.flushDeferredFolds(domain)
    const engine = this.#parts.domains.engines_.get(domain)?.ahead
    if (!engine) throw new Error(`SESSION_UNKNOWN_DOMAIN:${domain}`)
    return this.#parts.idle.requested_(() => this.queryEngine_(engine, topic, input))
  }

  /** A topic's `query(state, input, ctx)` against `engine`'s state, through the program the engine binds. */
  async queryEngine_(engine: DomainFoldEngine, topic: string, input: unknown, programs = this.#parts.modulePrograms): Promise<unknown> {
    const hash = engine.programAt(topic)
    const program = hash === undefined ? undefined : programs?.get(hash, engine.domain)
    if (isBatch(program)) return program.ask(input, name => engine.batchTopic(name), topic, this.#parts.now())
    if (program === undefined || engine.getBinding(topic) === undefined) throw topicNotQueryable(topic)
    const read = this.programReadContext_(engine, topic)
    return this.faultingIn_(read.source, () => program.query(engine.getTopicState(topic), input, read), read.read)
  }

  /**
   * Run a read, fetching from the log the content it reaches for and does not hold (a checkpoint
   * carries content by reference), then reading again: the node it missed, with a window of its
   * siblings, never what they link. A node the log does not hold fails the read. `topics`: those the read has asked for so far.
   */
  async faultingIn_<T>(source: ReadSource, read: () => Promise<T>, topics: ReadonlySet<string>): Promise<T> {
    const tried = new Set<string>()
    let windows = 0
    for (;;) {
      try { return await read() } catch (err) {
        if (err instanceof TopicPageMiss) { await err.page.hydrate(); continue }
        const rec = err !== null && typeof err === 'object' ? err as { readonly code?: unknown; readonly hash?: unknown; readonly kind?: unknown; readonly parent?: unknown; readonly nodes?: unknown } : {}
        const hash = (rec.code === 'MISSING_DEPENDENCY' || rec.code === 'CAS_MISSING_NODE') && typeof rec.hash === 'string' ? rec.hash : null
        const cas = this.#parts.modulePrograms?.options.cas
        const host = this.#parts.host.host
        if (hash === null || tried.has(hash) || cas === undefined || host === null || tried.size >= 4096) throw err
        tried.add(hash)
        if (source.label === 'public') await this.#parts.states.refuseForeign([hash, ...Array.isArray(rec.nodes) ? rec.nodes as readonly string[] : []])
        // Nodes read alone with it (a run's package roots), in one round trip
        if (Array.isArray(rec.nodes) && rec.nodes.length > 1) {
          const alone = (rec.nodes as readonly string[]).filter(h => h === hash || !tried.has(`alone:${h}`))
          for (const h of alone) tried.add(`alone:${h}`)
          if (await this.#parts.content.fetchContent(alone, undefined, { links: false, isPublic: source.label === 'public' }).then(() => true, () => false)) continue
        }
        // One that goes on and on goes through a whole table, whose pages lie in any order: it gets twice as many each time
        const window = Math.min(READ_AHEAD_REQUEST_NODES * 2 ** Math.max(0, ++windows - READ_AHEAD_LOOKUPS), READ_AHEAD_SCAN_NODES)
        const batch = this.#parts.work.readAheadWindow_(source, cas, hash, window, topics, window > READ_AHEAD_REQUEST_NODES)
        if (batch.length > 1) {
          await this.#parts.work.fetchBeside_(source, cas, host, batch).catch(() => 0)
          if (await cas.getRaw(hash, partitionOf(source)) !== null) continue
        }
        // Cold SQLite root fault (manifest -> interior -> leaves): expand one bounded closure
        // (up to 128 KiB) in a single RTT instead of 3 serial RTTs for small databases while
        // never over-fetching multi-megabyte tables.
        if (rec.kind === 'sqlite' && rec.parent === undefined && windows === 1) {
          await this.#parts.content.fetchContent([hash], undefined, { isPublic: source.label === 'public', maxBytes: 131_072 })
        } else {
          await this.#parts.content.fetchContent([hash], undefined, { links: false, isPublic: source.label === 'public' })
        }
      }
    }
  }

  /** Build read-only sibling domain snapshots gated by `flowRulePermitsRead` (omitted for single-domain logs). */
  #queryDomains(
    readerLabel: string,
    entries: Iterable<readonly [string, { readonly label: string; readonly states: ReadonlyMap<string, unknown>; readonly topicPrograms: ReadonlyMap<string, string>; readonly foldHeads: DomainFoldHeads }]>,
  ): Readonly<Record<string, DomainReadSnapshot>> | undefined {
    const list = [...entries]
    if (list.length <= 1) return undefined
    const out: Record<string, DomainReadSnapshot> = {}
    for (const [domain, info] of list) {
      if (!flowRulePermitsRead(readerLabel, info.label)) {
        out[domain] = { label: info.label, casPartition: 'private', forbidden: true, topics: {} }
        continue
      }
      const topicBindings = this.#parts.modulePrograms?.bindingsFor(domain, info.topicPrograms)
      out[domain] = {
        label: info.label,
        casPartition: info.label === 'public' ? 'public' : 'private',
        topics: queryTopics(info.states) as Readonly<Record<string, JsonValue>>,
        ...(topicBindings === undefined ? {} : { topicBindings }),
        foldHeads: info.foldHeads,
      }
    }
    return out
  }

  /**
   * What a read hands a topic's program besides its state: the topic's results, the domain's topics, the program each
   * topic runs and the latest grants, the surfaces a write's fold context hands it
   * (`ProgramReadContext`), so nested reads and SQL `chronolog_*` functions answer alike.
   */
  programReadContext_(engine: DomainFoldEngine, topic: string, { states = engine.topicStates(), topicPrograms = engine.topicPrograms(), authorityTimeMs = Number.MAX_SAFE_INTEGER, finalOnly = false }: {
    readonly states?: ReadonlyMap<string, unknown>; readonly topicPrograms?: ReadonlyMap<string, string>; readonly authorityTimeMs?: number; readonly finalOnly?: boolean
  } = {}): ProgramQueryOptions & { readonly source: ReadSource; readonly read: ReadonlySet<string> } {
    const read = new Set([topic])
    const siblingList: Array<readonly [string, { readonly label: string; readonly states: ReadonlyMap<string, unknown>; readonly topicPrograms: ReadonlyMap<string, string>; readonly foldHeads: DomainFoldHeads }]> = []
    if (this.#parts.domains.specs_.size > 1) {
      for (const [d, spec] of this.#parts.domains.specs_) {
        if (d === engine.domain) {
          siblingList.push([d, { label: engine.label, states, topicPrograms, foldHeads: engine.foldHeads() }])
          continue
        }
        const label = domainLabel(spec)
        const sib = finalOnly ? this.#parts.folding.settledEngines_.get(d)?.engine : this.#parts.domains.engines_.get(d)
        if (sib !== undefined) {
          siblingList.push([d, { label: sib.label, states: sib.topicStates(), topicPrograms: sib.topicPrograms(), foldHeads: sib.foldHeads() }])
        } else if (!flowRulePermitsRead(engine.label, label)) {
          siblingList.push([d, { label, states: new Map(), topicPrograms: new Map(), foldHeads: { known: false, topics: new Map(), authors: new Map() } }])
        }
      }
    }
    const domains = this.#queryDomains(engine.label, siblingList)
    return {
      source: { label: engine.label, topicStates: () => states },
      read,
      topic,
      label: engine.label,
      topics: queryTopics(states, name => read.add(name)),
      topicPrograms,
      whoMay: this.#parts.authority.view_?.whoMay(authorityTimeMs),
      foldHeads: engine.foldHeads(),
      results: engine.getTopicResults(topic),
      ...(domains === undefined ? {} : { domains }),
    }
  }

  /**
   * What `topic`'s newest commands returned as their `result`, oldest first (the last `limit`): as
   * many as its program keeps (`config.results`), in the local state.
   */
  async results(topic: string, options: { readonly limit?: number } = {}): Promise<readonly WriteResult[]> {
    this.#parts.life.assertOpen_()
    const domain = this.readDomainOf(topic)
    if (domain === undefined) throw unknownTopic(topic)
    if (options.limit !== undefined && (!Number.isSafeInteger(options.limit) || options.limit < 1)) throw new Error('RESULTS_LIMIT_INVALID')
    await this.#parts.bases.arrived([domain])
    if (this.#parts.refolding.deferredFoldDomains_.has(domain)) await this.#parts.refolding.flushDeferredFolds(domain)
    return structuredClone(this.#parts.domains.engines_.get(domain)!.ahead.getTopicResults(topic).slice(-(options.limit ?? RESULTS_MAX)))
  }

  /** The entry id of `topic`'s last accepted write in the local state; `null` while none changed it. */
  topicLastOp(topic: string): string | null {
    return this.#parts.domains.engines_.get(this.#parts.domains.domainOf(topic))?.ahead.getTopicLastOp(topic) ?? null
  }

  /** Grows with each vote this session took that can change a decision, from any source (the service, a link, a file). */
  get votesTaken(): number { return this.#parts.votes.taken_ }
}

/** What `LogSession` hands on to `SessionReads`. */
export type SessionReadsCalls = Pick<SessionReads, 'previews' | 'readPreview' | 'topicNames' | 'readDomainOf' | 'hasTopic' | 'getEngine' | 'settledEngine' | 'captureSnapshot' | 'queryAtSnapshot' | 'needOf' | 'needAtSnapshot' | 'query' | 'results' | 'topicLastOp' | 'votesTaken'>
