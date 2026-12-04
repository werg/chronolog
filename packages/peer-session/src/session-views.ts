/**
 * Read surface of an `ApplicationSession` over a kernel: coherent read views, event pages with
 * revision-bound cursors, named command/query routing and the reducer-described application
 * surface (`describe()`).
 */
import { check, checkedApplicationInputSchema, validateApplicationDescription, type ApplicationDescription } from '@chronolog/authority'
import { allExecutionView, executionReceipt, executionTopicHead, hydrateExecutionRead, type EmittedKernelEvent, type KernelMaterializeResult, type KernelOperationInput, type SpeculativeKernelView, type TopicKernel } from '@chronolog/materializer'
import {
  isApplicationTopic,
  isControlTopic,
  normalizeJsonValue,
  privatePublicationsGroupOf,
  privateReducersGroupOf,
  privateSealsGroupOf,
  type JsonValue,
} from '@chronolog/protocol'
import {
  APPLICATION_EVENT_CURSOR_LIMIT,
  type ApplicationEvent,
  type ApplicationEventBatch,
  type ApplicationEventOptions,
  type ApplicationReadView,
  type MaterializedRevision,
  type RevisionBasis,
} from './session-types.js'
import { resolveTopicName } from './topic-names.js'

export const REPLAYED_BASIS: RevisionBasis = Object.freeze({ state: 'replayed', control: 'replayed' })
export const PROVISIONAL_BASIS: RevisionBasis = Object.freeze({ state: 'provisional', control: 'replayed' })

/** UI-only projection. Operation outcomes, permissions and external effects use verified reads. */
export function createSpeculativeReadView(applicationId: string, preview: SpeculativeKernelView): ApplicationReadView {
  const revision = toMaterializedRevision(preview.revision, PROVISIONAL_BASIS)
  const events = preview.events.map(toApplicationEvent)
  let released = false
  const live = (): void => { if (released) throw new Error('READ_VIEW_RELEASED') }
  return {
    applicationId, revision,
    topic(plain) { live(); const name = resolveTopicName(preview.topics, plain); return structuredClone(preview.topics[name] ?? null) },
    async query(plain, input = null) { live(); return preview.query(resolveTopicName(preview.topics, plain), input) },
    async opOutcome() { live(); return null },
    async topicLastOpId() { live(); return null },
    readEvents(options = {}) { live(); return sliceEvents(events, revision, options) },
    release() { if (!released) { released = true; preview.release() } },
  }
}

export function toMaterializedRevision(rev: ReturnType<TopicKernel['revision']>, basis: RevisionBasis = REPLAYED_BASIS): MaterializedRevision {
  return Object.freeze({
    digest: rev.digest,
    stateRoot: rev.stateRoot,
    historyDigest: rev.historyDigest,
    view: rev.view,
    orderLength: rev.orderLength,
    eventsFrom: rev.eventsFrom,
    basis,
  })
}

/** Same readable revision: equal digest, event coverage (`eventsFrom`) and `basis`. */
export function sameReadableRevision(a: MaterializedRevision, b: MaterializedRevision): boolean {
  return a.digest === b.digest && a.eventsFrom === b.eventsFrom &&
    a.basis?.state === b.basis?.state && a.basis?.control === b.basis?.control
}

export function toApplicationEvent(ev: EmittedKernelEvent): ApplicationEvent {
  return Object.freeze({
    id: `${ev.opId}:${ev.eventOrdinal}`,
    opId: ev.opId,
    operationId: ev.operationId,
    author: ev.author,
    authorTimestampMs: ev.authorTimestampMs.toString(),
    topic: ev.topic,
    payload: structuredClone(ev.payload),
  })
}

/** Events of every accepted op of a kernel, in canonical order. */
export function kernelEvents(kernel: TopicKernel | null): ApplicationEvent[] {
  const events: ApplicationEvent[] = []
  for (const outcome of kernel?.outcomes ?? []) {
    if (outcome.outcome !== 'accepted') continue
    for (const ev of outcome.events) events.push(toApplicationEvent(ev))
  }
  return events
}

const cursorError = (code: 'EVENT_CURSOR_INVALID' | 'EVENT_CURSOR_STALE'): Error => Object.assign(new Error(code), { code })

/** One page of events; the cursor is bound to the revision, view and topic filter it was issued for. */
export function sliceEvents(
  events: readonly ApplicationEvent[],
  revision: MaterializedRevision,
  options: ApplicationEventOptions,
): ApplicationEventBatch {
  const limit = options.limit ?? 64
  check(Number.isSafeInteger(limit) && limit >= 1 && limit <= 512, 'EVENT_LIMIT_INVALID')
  const normalizedTopics = options.topics === undefined ? null : [...new Set(options.topics)].sort()
  const topicFilter = normalizedTopics === null ? null : new Set(normalizedTopics)
  const filtered = topicFilter === null ? events : events.filter(ev => topicFilter.has(ev.topic))
  let start = 0
  if (options.cursor !== undefined && options.cursor !== '') {
    check(options.cursor.length <= APPLICATION_EVENT_CURSOR_LIMIT, 'EVENT_CURSOR_INVALID')
    let parsed: { readonly revision?: unknown; readonly view?: unknown; readonly topics?: unknown; readonly after?: unknown }
    try {
      parsed = JSON.parse(options.cursor) as typeof parsed
    } catch {
      throw cursorError('EVENT_CURSOR_INVALID')
    }
    if (parsed === null || typeof parsed !== 'object' || typeof parsed.after !== 'number' || !Number.isSafeInteger(parsed.after) || parsed.after < 0) {
      throw cursorError('EVENT_CURSOR_INVALID')
    }
    if (parsed.revision !== revision.digest || parsed.view !== revision.view || JSON.stringify(parsed.topics ?? null) !== JSON.stringify(normalizedTopics)) {
      throw cursorError('EVENT_CURSOR_STALE')
    }
    start = parsed.after
  }
  const page = filtered.slice(start, start + limit)
  const nextAfter = start + page.length
  const cursor = JSON.stringify({ revision: revision.digest, view: revision.view, topics: normalizedTopics, after: nextAfter })
  return { revision, events: page, cursor, hasMore: nextAfter < filtered.length }
}

/** A coherent read view of one kernel at its current revision (or of nothing). */
export function createReadView(applicationId: string, kernel: TopicKernel | null, revision: MaterializedRevision, onRelease?: () => void): ApplicationReadView {
  const topicsSnap = kernel === null ? {} : kernel.topics
  const executionSnap = kernel?.executionState ?? {}
  const executionView = allExecutionView(executionSnap)
  const events = kernelEvents(kernel)
  let released = false
  const checkLive = (): void => { if (released) throw new Error('READ_VIEW_RELEASED') }
  return {
    applicationId,
    revision,
    topic(plain: string): JsonValue | null {
      checkLive()
      const name = resolveTopicName(topicsSnap, plain)
      return Object.hasOwn(topicsSnap, name) ? structuredClone(topicsSnap[name]!) : null
    },
    async query(plain: string, input?: JsonValue): Promise<JsonValue> {
      checkLive()
      const topic = resolveTopicName(topicsSnap, plain)
      if (kernel === null) return Object.hasOwn(topicsSnap, topic) ? structuredClone(topicsSnap[topic]!) : null
      return kernel.query(topic, input ?? null, topicsSnap, executionSnap)
    },
    async opOutcome(opId: string): Promise<'accepted' | 'rejected' | null> {
      checkLive()
      return kernel === null ? null : hydrateExecutionRead(kernel.cas, () => executionReceipt(kernel.cas, executionView, opId)?.outcome ?? null)
    },
    async topicLastOpId(plain: string): Promise<string | null> {
      checkLive()
      const topic = resolveTopicName(topicsSnap, plain)
      return kernel === null ? null : hydrateExecutionRead(kernel.cas, () => executionTopicHead(kernel.cas, executionView, topic))
    },
    readEvents(eventOptions: ApplicationEventOptions = {}): ApplicationEventBatch {
      checkLive()
      return sliceEvents(events, revision, eventOptions)
    },
    release(): void {
      if (released) return
      released = true
      onRelease?.()
    },
  }
}

/**
 * Resolve a command (`key: 'action'`) or query (`key: 'query'`) name to a topic and its input:
 * a topic name, `topic.verb` / `topic:verb`, or a bare verb on a log with one application topic
 * (validated against the described surface when it lists any).
 */
export async function routeNamed(
  kernel: TopicKernel,
  name: string,
  input: unknown,
  key: 'action' | 'query',
  describe: () => Promise<ApplicationDescription | null>,
): Promise<{ readonly topic: string; readonly body: JsonValue } | null> {
  const topics = kernel.allReducerTopics()
  name = resolveTopicName(kernel, name)
  if(key==='query' && name==='$authority' && kernel.genesis.initialTopics.$authority!==undefined)
    return {topic:name,body:normalizeJsonValue(input)}
  if (Object.hasOwn(topics, name) || privateReducersGroupOf(name) !== null || privateSealsGroupOf(name) !== null || privatePublicationsGroupOf(name) !== null) {
    return { topic: name, body: normalizeJsonValue(input) }
  }
  const wrap = (verb: string): JsonValue => (input !== null && typeof input === 'object' && !Array.isArray(input))
    ? { [key]: verb, ...(input as Record<string, JsonValue>) }
    : { [key]: verb, input: normalizeJsonValue(input) }
  const sep = name.includes('.') ? name.indexOf('.') : name.indexOf(':')
  if (sep > 0) {
    // `journal:add` -> `g.<group>.journal` with action `add` (a held group topic's plain name).
    const prefix = resolveTopicName(kernel, name.slice(0, sep))
    if (Object.hasOwn(topics, prefix)) return { topic: prefix, body: wrap(name.slice(sep + 1)) }
  }
  const appTopics = Object.keys(topics).filter(t => isApplicationTopic(t) && (topics[t] as { readonly module?: unknown } | undefined)?.module !== 'chronolog/source')
  if (appTopics.length !== 1) return null
  const topic = appTopics[0]!
  const described = await describe()
  const list = described === null ? [] : key === 'action' ? described.commands : described.queries
  const matches = (n: string): boolean => n === name || n === `${topic}.${name}` || n === `${topic}:${name}`
  if (list.length > 0 && !list.some(c => matches(c.name))) return null
  return { topic, body: wrap(name) }
}

/** The application surface the log's reducers describe (`describe()` exports), validated. */
export async function describeReducers(kernel: TopicKernel, logId: string): Promise<ApplicationDescription> {
  const raw = await kernel.describe()
  type Entry = { readonly name: string; readonly description: string; readonly input: ApplicationDescription['commands'][number]['input'] }
  const commands: Entry[] = []
  const queries: Entry[] = []
  const multiTopic = Object.keys(raw).filter(isApplicationTopic).length > 1
  const collect = (list: unknown, out: Entry[], prefix: string): void => {
    if (!Array.isArray(list)) return
    for (const c of list) {
      if (!c || typeof c !== 'object' || typeof (c as { name?: unknown }).name !== 'string') continue
      const item = c as { name: string; description?: string; input?: Entry['input'] }
      out.push({
        name: `${prefix}${item.name}`,
        description: item.description ?? '',
        input: checkedApplicationInputSchema(item.input ?? { type: 'object', properties: {} }),
      })
    }
  }
  for (const [topic, entry] of Object.entries(raw)) {
    if (isControlTopic(topic) || entry === null || typeof entry !== 'object' || Array.isArray(entry)) continue
    const obj = entry as Record<string, unknown>
    const prefix = multiTopic ? `${topic}.` : ''
    collect(obj.commands, commands, prefix)
    collect(obj.queries, queries, prefix)
  }
  commands.sort((a, b) => a.name.localeCompare(b.name))
  queries.sort((a, b) => a.name.localeCompare(b.name))
  return validateApplicationDescription({ id: `chain-${logId.slice(0, 16)}`, version: '2.0.0', commands, queries })
}

/**
 * What a materialization pass revised: op ids whose outcome changed, and — when no earlier outcome
 * changed (pure appends) — the topics and SQL tables the new accepted ops touched.
 */
export function revisedOutcomes(
  result: KernelMaterializeResult,
  inputs: ReadonlyMap<string, KernelOperationInput>,
  previous: TopicKernel['materializedOutcomes'],
  sameKernel: boolean,
): { readonly revisedOpIds: readonly string[]; readonly changedTopics?: readonly string[]; readonly changedTables?: readonly string[] } {
  const revisedOpIds: string[] = []
  const topics = new Set<string>()
  const tables = new Set<string>()
  let historyRevised = false
  let allSqlWithTables = true
  let sawSql = false
  // Only the replayed suffix can differ; earlier outcomes are the same objects as before.
  const replayedFrom = sameKernel ? (result.replayedFrom ?? 0) : 0
  // A fold moved the previous suffix's first `folded` outcomes to the archive (unchanged).
  const folded = sameKernel ? (result.folded ?? 0) : 0
  const prev = new Map<string, string>()
  // A rewind to a fold checkpoint replayed archived outcomes again: they are earlier outcomes too.
  for (const o of sameKernel ? result.unfolded ?? [] : []) prev.set(o.opId, `${o.outcome}:${o.rejectionCode ?? ''}`)
  for (let i = replayedFrom + folded; i < previous.length; i++) prev.set(previous[i]!.opId, `${previous[i]!.outcome}:${previous[i]!.rejectionCode ?? ''}`)
  for (let i = replayedFrom; i < result.outcomes.length; i++) {
    const o = result.outcomes[i]!
    const prevKey = prev.get(o.opId)
    if (prevKey === `${o.outcome}:${o.rejectionCode ?? ''}`) continue
    revisedOpIds.push(o.opId)
    if (prevKey !== undefined) { historyRevised = true; continue }
    if (o.outcome !== 'accepted') continue
    // Topic hints are only precise for the same kernel, whose revised ops were all replayed (so
    // loaded); a replaced or restored kernel may hold deferred inputs whose cores were never read.
    if (sameKernel) for (const u of inputs.get(o.opId)?.core.updates ?? []) topics.add(u.topic)
    let hadTableEvent = false
    for (const ev of o.events) {
      if (ev.topic !== 'sql.tables_changed' || !ev.payload || typeof ev.payload !== 'object' || Array.isArray(ev.payload)) continue
      const list = (ev.payload as { readonly tables?: unknown }).tables
      if (!Array.isArray(list)) continue
      hadTableEvent = true
      sawSql = true
      for (const t of list) if (typeof t === 'string') tables.add(t)
    }
    if (!hadTableEvent && o.events.some(ev => ev.topic === 'sql.migrated' || ev.topic === 'sql.rls_updated')) allSqlWithTables = false
  }
  // A replaced kernel or restored frontier (snapshot adoption, cache restore, settlement) changed
  // state no outcome describes: no topic/table hint, so filtered live views re-derive too.
  const precise = sameKernel && !historyRevised
  return {
    revisedOpIds,
    ...(precise && topics.size > 0 ? { changedTopics: [...topics].sort() } : {}),
    ...(precise && sawSql && allSqlWithTables && tables.size > 0 ? { changedTables: [...tables].sort() } : {}),
  }
}

/**
 * Resolve once `check()` returns a value, re-checking on every notification `subscribe` delivers;
 * rejects on abort or after `timeoutMs`.
 */
export function waitUntil<T>(
  check: () => T | null | Promise<T | null>,
  subscribe: (listener: () => void) => () => void,
  options: { readonly signal: AbortSignal; readonly timeoutMs: number; readonly timeoutCode: string },
): Promise<T> {
  options.signal.throwIfAborted()
  return new Promise<T>((resolve, reject) => {
    let settled = false
    let running = false
    let dirty = false
    let unsubscribe = (): void => undefined
    const done = (fn: () => void): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      unsubscribe()
      options.signal.removeEventListener('abort', onAbort)
      fn()
    }
    const evaluate = (): void => {
      if (settled) return
      dirty = true
      if (running) return
      running = true
      void (async () => {
        try {
          while (dirty && !settled) {
            dirty = false
            const ready = await check()
            if (ready !== null) done(() => resolve(ready))
          }
        } catch (error) {
          done(() => reject(error))
        } finally {
          running = false
          if (dirty && !settled) evaluate()
        }
      })()
    }
    const onAbort = (): void => done(() => reject(options.signal.reason))
    const timer = setTimeout(() => done(() => reject(new Error(options.timeoutCode))), options.timeoutMs)
    options.signal.addEventListener('abort', onAbort, { once: true })
    const stop = subscribe(evaluate)
    if (settled) stop()
    else unsubscribe = stop
    evaluate()
  })
}
