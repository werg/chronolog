import { askedRight, mayBy, mayWithout, rightsBehind, type AskingRight } from './asked-right.js'
import { domainLabel, domainWith } from './domain-records.js'
import type { LogLife } from './log-application-life.js'
import type { LogChange, LogEvent, LogEvents, LogMomentView, LogPlaceView, LogReadEventsOptions, LogReadView, LogReadViewQuery, LogReadViewQueryResult, LogRevision, ReadTopicSource, ReadViewOptions } from './log-application-view-types.js'
import type { DomainReadEvidence, LogMomentTarget, LogSessionSnapshot, StateSnapshot } from './log-session-types.js'
import type { DomainLogGenesis, FoldedCommand, LogChangeSource, LogPrincipalIdentity, LogSession } from './log-session.js'
import { errorDetails, unknownTopic } from './operation-error.js'
import { MAX_READ_VIEW_QUERY_MANY } from './read-view-limits.js'
import type { SqlJoinCache, SqlJoinCacheStats, SqlJoinResult, SqlJoinSources } from './sql-join.js'
import { ROOT_TOPIC, bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainRows } from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'
import type { ContentAddressedStore } from '@chronolog/records'

/** A revision's `evidence`: a digest of each domain's read evidence, in domain order. */
export function readEvidenceDigest(evidence: Iterable<DomainReadEvidence>): string {
  return bytesToHex(sha256Sync(utf8(JSON.stringify([...evidence])))).slice(0, 32)
}

/**
 * The events of folded commands across domains: final writes in authored order (author time, then
 * domain, as `history` pages them), then provisional ones by author time; one event per update.
 */
function foldedEvents(commands: readonly FoldedCommand[]): readonly LogEvent[] {
  const order = (c: FoldedCommand): readonly [number, number, number, number] => [c.final ? 0 : 1, c.authorTimeMs ?? 0, 0, 0]
  const sorted = commands.map((c, i) => ({ c, i, k: order(c) })).sort((a, b) =>
    a.k[0] - b.k[0] || a.k[1] - b.k[1] || (a.c.domain < b.c.domain ? -1 : a.c.domain > b.c.domain ? 1 : 0) || a.k[2] - b.k[2] || a.k[3] - b.k[3] || a.i - b.i)
  const out: LogEvent[] = []
  for (const { c } of sorted) {
    c.parts.forEach((part, partIndex) => {
      if (part.outcome === undefined) return
      out.push(Object.freeze({
        id: `${c.factId}:${partIndex}`,
        opId: c.factId,
        operationId: c.operationId,
        partIndex,
        author: c.authorHex,
        authorTimeMs: c.authorTimeMs,
        topic: part.topic,
        command: part.command,
        payload: part.input === undefined ? null : structuredClone(part.input),
        outcome: part.outcome,
        reason: part.reason ?? null,
        ...(part.lacks === undefined ? {} : { lacks: part.lacks }),
        ...(part.at === undefined ? {} : { at: part.at }),
        final: c.final,
      }))
    })
  }
  return Object.freeze(out)
}

/** What `LogViews` works with. */
export interface LogViewsParts {
  readonly session: LogSession
  readonly genesis: DomainLogGenesis
  readonly identity: LogPrincipalIdentity
  readonly cas: ContentAddressedStore
  readonly life: LogLife
}

/** What an application reads: captured views with their revision, queries and joins over them, and who hears of each change. */
export class LogViews {
  readonly #parts: LogViewsParts
  readonly #session: LogSession

  constructor(parts: LogViewsParts) {
    this.#parts = parts
    this.#session = parts.session
    for (const { domain } of parts.session.domains) this.#observe(domain)
  }

  readonly #changeListeners = new Set<(change: LogChange) => void>()

  #revision = 0

  /** Made with the first join. */
  #sqlJoinCache: SqlJoinCache | null = null

  /** The current state's revision. */
  get revision(): LogRevision {
    return this.#revisionAt(this.#revision)
  }

  #revisionAt(counter: number): LogRevision {
    const stateRoot = this.#session.computeStateRoot()
    return {
      digest: `${this.#parts.genesis.logId.slice(0, 16)}:${stateRoot.slice(0, 16)}:${counter}`,
      stateRoot,
      evidence: readEvidenceDigest(this.#session.readEvidenceAll()),
    }
  }

  /**
   * One coherent, immutable snapshot: topic states, queries, and capability checks stay pinned to this cut. It shows what is here now, and lacks the topics of
   * a domain that is still coming (`status.arriving`), except where `topics` names one of them: then it waits for that domain.
   */
  async readView({ topics = [] }: ReadViewOptions = {}): Promise<LogReadView> {
    await this.#session.arrived(topics.flatMap(topic => this.#session.readDomainOf(topic) ?? []))
    await this.#session.flushDeferredFolds()
    const snapshot = this.#session.captureSnapshot()
    return this.#viewOf(snapshot, {
      digest: `${this.#parts.genesis.logId.slice(0, 16)}:${snapshot.stateRoot.slice(0, 16)}:${this.#revision}`,
      stateRoot: snapshot.stateRoot,
      evidence: readEvidenceDigest([...snapshot.domains.values()].map(d => d.evidence)),
    })
  }

  /**
   * The application as it stood at a past moment (`LogSession.snapshotAt`): just after a write
   * (`{ factId }`) in this device's fold order, or at a time (`{ atMs }`). Built from the nearest
   * fold this device kept, its checkpoint or genesis, with the answers it recorded and the claims
   * it trusts: it never runs a guest step, and a step it cannot answer shows as pending
   * (`at.pending`). `cost` counts what it reused and folded again. Refuses with
   * `TIME_TRAVEL_UNKNOWN_FACT`, `TIME_TRAVEL_BEFORE_HISTORY` or `TIME_TRAVEL_NO_ACCESS`.
   */
  async readViewAt(target: LogMomentTarget): Promise<LogMomentView> {
    if (this.#parts.life.closed) throw new Error('SESSION_CLOSED')
    const { snapshot, at, cost } = await this.#session.snapshotAt(target)
    const view = this.#viewOf(snapshot, {
      digest: `${this.#parts.genesis.logId.slice(0, 16)}:${snapshot.stateRoot.slice(0, 16)}:at:${at.authorTimeMs}`,
      stateRoot: snapshot.stateRoot,
      evidence: readEvidenceDigest([...snapshot.domains.values()].map(d => d.evidence)),
    }, at.authorTimeMs)
    return Object.assign(view, { at, cost })
  }

  #viewOf(snapshot: LogSessionSnapshot, revision: LogRevision, atMs?: number): LogReadView {
    const open = { released: false }
    let events: readonly LogEvent[] | null = null
    const eventsOf = (): readonly LogEvent[] => (events ??= foldedEvents([...snapshot.domains.keys()].flatMap(d => this.#session.foldedCommands(snapshot, d))))
    return Object.assign(this.placeView_(snapshot, revision, {
      cas: this.#parts.cas, query: (topic, input) => this.#session.queryAtSnapshot(snapshot, topic, input), needOf: (topic, command) => this.#session.needAtSnapshot(snapshot, topic, command),
      finalThroughMs: domain => snapshot.domains.get(domain)?.evidence.ordering.finalThroughMs ?? null, atMs,
    }, open), {
      evidenceForDomain: (name = ROOT_TOPIC): DomainReadEvidence | undefined => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        return snapshot.domains.get(this.#session.domainOf(name))?.evidence
      },
      readEvents: ({ topics: wanted, cursor, limit = 100 }: LogReadEventsOptions = {}): Promise<LogEvents> => {
        if (open.released) return Promise.reject(new Error('READ_VIEW_RELEASED'))
        const all = eventsOf()
        const max = Math.max(1, Math.min(1000, Math.floor(limit)))
        const from = cursor === undefined ? 0 : Number(cursor)
        if (!Number.isSafeInteger(from) || from < 0 || from > all.length || (cursor !== undefined && String(from) !== cursor)) {
          return Promise.reject(Object.assign(new Error('EVENTS_CURSOR_INVALID'), { code: 'EVENTS_CURSOR_INVALID' }))
        }
        const keep = wanted === undefined || wanted.length === 0 ? null : new Set(wanted)
        const page: LogEvent[] = []
        let at = from
        for (; at < all.length && page.length < max; at++) if (keep === null || keep.has(all[at]!.topic)) page.push(all[at]!)
        // Skip to the next match, so `hasMore` says whether one is left
        while (at < all.length && keep !== null && !keep.has(all[at]!.topic)) at++
        const hasMore = at < all.length
        return Promise.resolve({ revision, events: page, hasMore, cursor: hasMore ? String(at) : null })
      },
    })
  }

  /** `atMs`: the moment of the log's authority that the snapshot goes by, if that isn't the newest. */
  placeView_(snapshot: StateSnapshot, revision: LogRevision, { cas, query, needOf, finalThroughMs, atMs = Number.MAX_SAFE_INTEGER }: {
    readonly cas: ContentAddressedStore
    readonly query: (topic: string, input: unknown) => Promise<unknown>
    readonly needOf: (topic: string, command: string) => Promise<string | null>
    readonly finalThroughMs: (domain: string) => number | null
    readonly atMs?: number | undefined
  }, open = { released: false }): LogPlaceView {
    let topics: readonly string[] | null = null
    const self = this.#parts.identity.id, authority = this.#session.authority, at = authority?.atTime(atMs)
    /** What anybody may: now in the newest state, and else at its moment. Undefined: nobody had read the log's authority here. */
    const may = snapshot.whoMay === undefined || at === undefined ? undefined : authority!.named(at, atMs === Number.MAX_SAFE_INTEGER ? this.#session.nowMs() : at.timeMs)
    /** What the domain of a topic was, where the topic was there. */
    const domainAt = (topic: string) => domainWith(topic, d => snapshot.domains.get(d)?.states.has(topic) === true)
    const capturedAt = (topic: string) => snapshot.domains.get(domainAt(topic) ?? '')
    const view: LogPlaceView = {
      applicationId: this.#parts.genesis.logId,
      revision,
      stateRoot: snapshot.stateRoot,
      authorityRoot: snapshot.authorityRoot,
      bindingsRoot: snapshot.bindingsRoot,
      get topics() { return topics ??= Object.freeze([...new Set([...snapshot.domains.values()].flatMap(d => [...d.states.keys()]))].sort()) },
      topic: <T>(name: string) => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        return capturedAt(name)?.states.get(name) as T | undefined
      },
      query: async <T = unknown>(topic: string, input: unknown = null): Promise<T> => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        if (capturedAt(topic) === undefined) throw unknownTopic(topic)
        return (await query(topic, input)) as T
      },
      queryMany: async (requests: readonly LogReadViewQuery[]): Promise<readonly LogReadViewQueryResult[]> => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        if (requests.length > MAX_READ_VIEW_QUERY_MANY) {
          throw Object.assign(new Error('QUERY_MANY_LIMIT'), { code: 'QUERY_MANY_LIMIT' })
        }
        return Promise.all(requests.map(async ({ topic, input = null }): Promise<LogReadViewQueryResult> => {
          try {
            if (capturedAt(topic) === undefined) throw unknownTopic(topic)
            const value = await query(topic, input)
            return { ok: true, value }
          } catch (err) {
            const code = typeof (err as { code?: unknown } | null)?.code === 'string'
              ? (err as { code: string }).code
              : 'READ_VIEW_QUERY_ERROR'
            const message = err instanceof Error ? err.message : String(err), { lacks } = errorDetails(err)
            return { ok: false, code, message, ...(lacks === undefined ? {} : { lacks }) }
          }
        }))
      },
      sqlJoin: async <T = Record<string, unknown>>(sources: SqlJoinSources, sql: string, params: readonly JsonValue[] = []): Promise<SqlJoinResult<T>> => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        const { executeReadOnlySqlJoin, SqlJoinCache } = await import('./sql-join.js')
        if (open.released || this.#parts.life.closed) throw new Error('READ_VIEW_RELEASED')
        return executeReadOnlySqlJoin<T>(
          cas,
          snapshot,
          topic => domainAt(topic) ?? this.#session.domainOf(topic),
          d => domainLabel(this.#session.peerDomain(d)!) === 'public' ? 'public' : 'private',
          sources,
          sql,
          params,
          this.#sqlJoinCache ??= new SqlJoinCache(),
        )
      },
      topicLastOpId: (topic: string): string | null => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        const here = capturedAt(topic)
        if (here === undefined) throw unknownTopic(topic)
        return here.foldHeads.topics.get(topic) ?? null
      },
      topicSource: (topic: string): ReadTopicSource | null => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        const domain = domainAt(topic), here = domain === undefined ? undefined : snapshot.domains.get(domain)
        if (here === undefined) return null
        return {
          domain: domain!,
          root: here.stateRoot,
          throughMs: finalThroughMs(domain!),
          program: here.programOf(topic)?.hash ?? null,
          stateRoot: here.topicRoots.get(topic) ?? null,
          lastOpId: here.foldHeads.topics.get(topic) ?? null,
        }
      },
      can: (word: string, asking?: AskingRight): boolean => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        const asked = askedRight(asking, self)
        return may === undefined ? mayWithout(true, word) : mayBy(may, word, asked)
      },
      needOf: async (topic: string, command: string): Promise<string | null> => {
        if (open.released) throw new Error('READ_VIEW_RELEASED')
        if (capturedAt(topic) === undefined) throw unknownTopic(topic)
        return needOf(topic, command)
      },
      release: () => { open.released = true },
    }
    if (may !== undefined) rightsBehind.set(view, { may, at: at! })
    return view
  }

  async query<T = unknown>(topic: string, input: unknown): Promise<T> {
    if (this.#session.readDomainOf(topic) === undefined) throw unknownTopic(topic)
    return (await this.#session.query(topic, input)) as T
  }

  /** Ask a topic's program if the topic exists and is queryable, returning `undefined` otherwise. */
  async queryOptional<T = unknown>(topic: string, input: unknown = null): Promise<T | undefined> {
    if (!this.#session.hasTopic(topic)) return undefined
    try {
      return (await this.#session.query(topic, input)) as T
    } catch (error) {
      const code = (error as { readonly code?: unknown } | null)?.code
      if (code === 'UNKNOWN_TOPIC' || code === 'SESSION_TOPIC_NOT_QUERYABLE') return undefined
      throw error
    }
  }

  /**
   * Called on each change of the application's state; with `topics`, only on changes that touch
   * one of them (a feed sharing a domain with other traffic wakes for its own topics alone).
   */
  onChange(listener: (change: LogChange) => void, options: { readonly topics?: readonly string[] } = {}): () => void {
    const topics = options.topics === undefined || options.topics.length === 0 ? null : new Set(options.topics)
    const call = topics === null ? listener : (change: LogChange) => { if (change.changedTopics.some(t => topics.has(t))) listener(change) }
    this.#changeListeners.add(call)
    return () => this.#changeListeners.delete(call)
  }

  /**
   * One-shot read-only SQLite join across committed domains (`docs/CROSS_DOMAIN.md §3.1`),
   * automatically opening and releasing a pinned `readView()` and reusing `SqlJoinCache`.
   */
  async sqlJoin<T = Record<string, unknown>>(
    sources: SqlJoinSources,
    sql: string,
    params: readonly JsonValue[] = [],
  ): Promise<SqlJoinResult<T>> {
    const view = await this.readView({ topics: Object.values(sources) })
    try {
      return await view.sqlJoin<T>(sources, sql, params)
    } finally {
      view.release()
    }
  }

  /** Telemetry counters for the session's `SqlJoinCache` (hits, misses, cached DB handles). */
  sqlJoinCacheStats(): SqlJoinCacheStats {
    return this.#sqlJoinCache?.stats() ?? { hits: 0, misses: 0, size: 0 }
  }

  /** The rows of each domain when it was last looked at. */
  readonly #observed = new Map<string, DomainRows>()

  /**
   * A replay can change a topic under the same last operation. Compare immutable values as well as
   * bindings and last writes, without hashing a domain for listeners that only need invalidations.
   */
  #observe(domain: string, changed?: Set<string>): void {
    const engine = this.#session.getEngine(domain), previous = this.#observed.get(domain)
    if (changed !== undefined) for (const name of previous === undefined ? engine.topics : engine.changedSince(previous)) changed.add(name)
    this.#observed.set(domain, engine.rows())
  }

  /** The state of these domains changed: tell who listens. */
  changed_(domains: readonly string[], source: LogChangeSource): void {
    const topics = new Set<string>()
    for (const d of domains) this.#observe(d, topics)
    this.#revision += 1
    // The revision hashes the whole state: only a listener that reads it pays for it
    const counter = this.#revision
    let revision: LogRevision | undefined
    const revisionAt = () => this.#revisionAt(counter)
    const change: LogChange = { kind: 'materialized', changedTopics: [...topics], source, get revision() { return (revision ??= revisionAt()) } }
    for (const l of this.#changeListeners) {
      try {
        l(change)
      } catch {
        // A listener's failure is its own
      }
    }
  }

  close_(): void { this.#sqlJoinCache?.close() }
}

/** What of it an application calls, through `LogApplicationSession`. */
export type LogViewsCalls = Pick<LogViews, 'revision' | 'readView' | 'readViewAt' | 'query' | 'queryOptional' | 'onChange' | 'sqlJoin' | 'sqlJoinCacheStats'>
