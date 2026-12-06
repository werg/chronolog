/**
 * Read surface of an `ApplicationSession` over a kernel: coherent read views, event pages with
 * revision-bound cursors, named command/query routing and the reducer-described application
 * surface (`describe()`).
 */
import { hydrateCasRead } from '@chronolog/records'
import type { ContentAddressedStore } from '@chronolog/records'
import type { KernelReadView } from '../../materializer/src/kernel.js'
import { check, checkedApplicationInputSchema, validateApplicationDescription, type ApplicationDescription } from '@chronolog/authority'
import { allExecutionView, executionReceipt, executionTopicHead, type EmittedKernelEvent, type KernelMaterializeResult, type KernelOperationInput, type SpeculativeKernelView, type TopicKernel } from '@chronolog/materializer'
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
import { applicationCommand, applicationQuery } from './definition.js'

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
  return ownedApplicationEvent({ ...ev, payload: structuredClone(ev.payload) })
}
function ownedApplicationEvent(ev: EmittedKernelEvent): ApplicationEvent {
  return Object.freeze({
    id: ev.id,
    opId: ev.opId,
    operationId: ev.operationId,
    author: ev.author,
    authorTimestampMs: ev.authorTimestampMs.toString(),
    topic: ev.topic,
    payload: ev.payload,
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
export function createReadView(applicationId: string, captured: KernelReadView | null, cas: ContentAddressedStore | null, revision: MaterializedRevision, onRelease?: () => void, options: { readonly consensus?: boolean } = {}): ApplicationReadView {
  const topicsSnap = captured?.topics ?? {}
  const executionSnap = captured?.executionState ?? {}
  const executionView = allExecutionView(executionSnap)
  const events = (captured?.readEvents() ?? []).map(ownedApplicationEvent)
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
      if (captured === null) return Object.hasOwn(topicsSnap, topic) ? structuredClone(topicsSnap[topic]!) : null
      return captured.query(topic, input ?? null, options)
    },
    async opOutcome(opId: string): Promise<'accepted' | 'rejected' | null> {
      checkLive()
      return cas === null ? null : hydrateCasRead(cas, () => executionReceipt(cas, executionView, opId)?.outcome ?? null)
    },
    async topicLastOpId(plain: string): Promise<string | null> {
      checkLive()
      const topic = resolveTopicName(topicsSnap, plain)
      return cas === null ? null : hydrateCasRead(cas, () => executionTopicHead(cas, executionView, topic))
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
 * Resolve a command (`key: 'command'`) or query (`key: 'query'`) name to a topic and its input:
 * a topic name, `topic.verb` / `topic:verb`, or a uniquely described bare verb.
 * Described inputs always pass through the shared application compiler.
 */
export async function routeNamed(
  kernel: TopicKernel,
  name: string,
  input: unknown,
  key: 'command' | 'query',
  describe: () => Promise<ApplicationDescription | null>,
): Promise<{ readonly topic: string; readonly body: JsonValue } | null> {
  const topics = kernel.allReducerTopics()
  name = resolveTopicName(kernel, name)
  if (Object.hasOwn(topics, name) || privateReducersGroupOf(name) !== null || privateSealsGroupOf(name) !== null || privatePublicationsGroupOf(name) !== null) {
    return { topic: name, body: normalizeJsonValue(input) }
  }
  const appTopics = applicationReducerTopics(kernel)
  const described = await describe()
  const entries = described === null ? [] : key === 'command' ? described.commands : described.queries
  type Entry = (typeof entries)[number]
  const descriptor = (topic: string, verb: string): Entry | undefined => entries.find(entry =>
    entry.name === `${topic}.${verb}` || entry.name === `${topic}:${verb}` || (appTopics.length === 1 && entry.name === verb))
  const route = (topic: string, verb: string, entry?: Entry): { readonly topic: string; readonly body: JsonValue } => {
    if (entry === undefined) return { topic, body: { [key]: verb, arguments: normalizeJsonValue(input) } }
    const invocation = key === 'command'
      ? applicationCommand({ ...entry, topic, command: verb }, input)
      : applicationQuery({ ...entry, topic, query: verb }, input)
    return { topic, body: invocation.input }
  }
  // Longest topic prefix wins, including held private topics whose canonical names contain dots.
  for (let separator = name.length - 1; separator > 0; separator--) {
    if (name[separator] !== '.' && name[separator] !== ':') continue
    const topic = resolveTopicName(kernel, name.slice(0, separator))
    if (!Object.hasOwn(topics, topic)) continue
    const verb = name.slice(separator + 1), entry = descriptor(topic, verb)
    return entries.length > 0 && entry === undefined ? null : route(topic, verb, entry)
  }
  const matches = appTopics.flatMap(topic => {
    const entry = descriptor(topic, name)
    return entry === undefined ? [] : [{ topic, entry }]
  })
  if (matches.length === 1) return route(matches[0]!.topic, name, matches[0]!.entry)
  if (matches.length > 1 || appTopics.length !== 1 || entries.length > 0) return null
  return route(appTopics[0]!, name)

}

function applicationReducerTopics(kernel: TopicKernel): string[] {
  return Object.entries(kernel.allReducerTopics()).filter(([topic, binding]) =>
    isApplicationTopic(topic) && binding.module !== 'chronolog/source').map(([topic]) => topic)
}

/** The application surface the log's reducers describe (`describe()` exports), validated. */
export async function describeReducers(kernel: TopicKernel, logId: string): Promise<ApplicationDescription> {
  const raw = await kernel.describe()
  type Entry = { readonly name: string; readonly description: string; readonly input: ApplicationDescription['commands'][number]['input'] }
  const commands: Entry[] = []
  const queries: Entry[] = []
  const multiTopic = applicationReducerTopics(kernel).length > 1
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
  commands.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)
  queries.sort((a, b) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0)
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
  for (const o of sameKernel ? result.unfolded ?? [] : []) prev.set(o.opId, `${o.outcome}:${o.rejectionCode ?? ''}:${o.conflictRecorded === true}`)
  for (let i = replayedFrom + folded; i < previous.length; i++) prev.set(previous[i]!.opId, `${previous[i]!.outcome}:${previous[i]!.rejectionCode ?? ''}:${previous[i]!.conflictRecorded === true}`)
  for (let i = replayedFrom; i < result.outcomes.length; i++) {
    const o = result.outcomes[i]!
    const prevKey = prev.get(o.opId)
    if (prevKey === `${o.outcome}:${o.rejectionCode ?? ''}:${o.conflictRecorded === true}`) continue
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
