/**
 * Pictures: the answers a page draws from before its log is open. A picture holds answers to some
 * queries, all from one state of one domain, and says which. The page's own `derive` runs on it as
 * it runs on a read view (`pictureView`), so a page has one way to draw.
 *
 * "Not in the picture" is never "empty": whatever a picture does not answer throws
 * `PICTURE_ANSWER_MISSING`, and then nothing is drawn early (`pictureView().missed`, also when the
 * page caught the error). A picture is for drawing only: `queryFinal`, exports and signatures
 * never read one.
 */
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import type { AskingRight } from './asked-right.js'
import type { LogReadEventsOptions, LogReadView, LogReadViewQuery, LogReadViewQueryResult, ReadTopicSource } from './log-application.js'
import { MAX_READ_VIEW_QUERY_MANY } from './read-view-limits.js'
import { profilePictures, type PictureStore } from './browser-profile.js'
import type { PagePictures } from './live-view.js'

export const PICTURE_FORMAT = 'chronolog-picture/v1'
/** Largest picture, in canonical JSON bytes. One above it is left out whole, never cut short. */
export const PICTURE_MAX_BYTES = 32 * 1024

/** What a page asks: a query of `topic`, or its whole state when there is no `input`. */
export interface PictureQuestion {
  readonly topic: string
  /** The program that is to answer, by its binding's hash (`bindingProgramHash`): with another there is no picture. */
  readonly program?: string
  readonly input?: JsonValue
}

export interface PictureAnswer extends PictureQuestion {
  /** The one that answered. */
  readonly program: string
  readonly value: JsonValue
  /** The topic's last accepted write in this state: what a write from the picture `expects`. */
  readonly lastOpId: string | null
}

export interface Picture {
  readonly format: typeof PICTURE_FORMAT
  readonly logId: string
  readonly domain: string
  /** The domain's state root all answers come from. */
  readonly root: string
  /** Everything final up to here is in the state: which of two pictures is newer. A time of the log, no device's clock. */
  readonly throughMs: number | null
  readonly answers: readonly PictureAnswer[]
  /** Topics the page asked for that the log does not have. */
  readonly without: readonly string[]
}

/** Why a domain has no picture. */
export interface PictureGap {
  readonly topic: string
  readonly code: string
  /** The picture's size, when that is the reason (`PICTURE_TOO_LARGE`; `topic` has the largest answer). */
  readonly bytes?: number
}

const bytesOf = (value: unknown): number => new TextEncoder().encode(canonicalJson(value as JsonValue)).byteLength
const questionKey = (topic: string, input: unknown): string => canonicalJson(input === undefined ? [topic] : [topic, input as JsonValue])

/**
 * Ask `questions` on `view`: one picture per domain, and what kept a domain from having one. The
 * same call makes the picture beside a published root and the one a device keeps for itself.
 */
export async function takePictures(
  view: Pick<LogReadView, 'applicationId' | 'topic' | 'topicSource' | 'queryMany'>,
  questions: readonly PictureQuestion[],
  without: readonly string[] = [],
): Promise<{ readonly pictures: readonly Picture[]; readonly gaps: readonly PictureGap[] }> {
  const gaps: PictureGap[] = [], failed = new Set<string>()
  const asked: { readonly question: PictureQuestion & { readonly program: string }; readonly source: ReadTopicSource }[] = []
  const fail = (topic: string, code: string, domain?: string, bytes?: number): void => {
    gaps.push({ topic, code, ...(bytes === undefined ? {} : { bytes }) })
    if (domain !== undefined) failed.add(domain)
  }
  for (const question of questions) {
    const source = view.topicSource(question.topic)
    if (source === null) fail(question.topic, 'PICTURE_TOPIC_UNKNOWN')
    else if (source.program === null || (question.program ?? source.program) !== source.program) fail(question.topic, 'PICTURE_PROGRAM_CHANGED', source.domain)
    else asked.push({ question: { ...question, program: source.program }, source })
  }
  const domains = new Map<string, { readonly source: ReadTopicSource; readonly answers: PictureAnswer[] }>()
  for (let at = 0; at < asked.length; at += MAX_READ_VIEW_QUERY_MANY) {
    const part = asked.slice(at, at + MAX_READ_VIEW_QUERY_MANY)
    const queries = part.filter(({ question }) => question.input !== undefined)
    const results = queries.length === 0 ? [] : await view.queryMany(queries.map(({ question: { topic, input } }) => ({ topic, input })))
    let next = 0
    for (const { question, source } of part) {
      const result: LogReadViewQueryResult = question.input === undefined ? { ok: true, value: view.topic(question.topic) } : results[next++]!
      if (!result.ok) { fail(question.topic, result.code, source.domain); continue }
      let domain = domains.get(source.domain)
      if (domain === undefined) domains.set(source.domain, domain = { source, answers: [] })
      domain.answers.push({ ...question, value: (result.value ?? null) as JsonValue, lastOpId: source.lastOpId })
    }
  }
  const pictures: Picture[] = []
  for (const [domain, { source, answers }] of domains) {
    if (failed.has(domain)) continue
    const picture: Picture = { format: PICTURE_FORMAT, logId: view.applicationId, domain, root: source.root, throughMs: source.throughMs, answers, without }
    let bytes: number
    try { bytes = bytesOf(picture) } catch { fail(answers[0]!.topic, 'PICTURE_ANSWER_NOT_JSON', domain); continue }
    if (bytes <= PICTURE_MAX_BYTES) { pictures.push(picture); continue }
    const largest = answers.reduce((a, b) => bytesOf(b.value) > bytesOf(a.value) ? b : a)
    fail(largest.topic, 'PICTURE_TOO_LARGE', domain, bytes)
  }
  return { pictures, gaps }
}

const missing = (what: string): Error => Object.assign(new Error(`PICTURE_ANSWER_MISSING:${what}`), { code: 'PICTURE_ANSWER_MISSING' })

/**
 * A read view that knows only what `pictures` answer. `missed()` names the first thing it was asked
 * and could not answer: what was derived from it then is not to be drawn.
 */
export function pictureView(pictures: readonly Picture[]): { readonly view: LogReadView; readonly missed: () => string | null } {
  let first: string | null = null
  const miss = (what: string): never => { first ??= what; throw missing(what) }
  const answers = new Map<string, PictureAnswer>(), sources = new Map<string, ReadTopicSource>(), without = new Set<string>()
  for (const { domain, root, throughMs, answers: list, without: absent } of pictures) {
    for (const answer of list) {
      answers.set(questionKey(answer.topic, answer.input), answer)
      sources.set(answer.topic, { domain, root, throughMs, program: answer.program, stateRoot: null, lastOpId: answer.lastOpId })
    }
    for (const topic of absent) without.add(topic)
  }
  const value = (topic: string, input: unknown): unknown => {
    if (without.has(topic)) return undefined
    const answer = answers.get(questionKey(topic, input))
    return answer === undefined ? miss(topic) : structuredClone(answer.value)
  }
  const ask = (topic: string, input: unknown): LogReadViewQueryResult => {
    if (without.has(topic)) return { ok: false, code: 'UNKNOWN_TOPIC', message: `UNKNOWN_TOPIC:${topic}` }
    try { return { ok: true, value: value(topic, input) } } catch (error) {
      return { ok: false, code: 'PICTURE_ANSWER_MISSING', message: (error as Error).message }
    }
  }
  const source = (topic: string): ReadTopicSource | null => without.has(topic) ? null : sources.get(topic) ?? miss(topic)
  // Of this state and no other: a cache that is keyed by a root never takes an answer over
  const root = `picture:${pictures.map(p => `${p.domain}=${p.root}`).join(',')}`
  const view: LogReadView = {
    applicationId: pictures[0]?.logId ?? '',
    revision: { digest: root, evidence: 'picture' },
    stateRoot: root,
    authorityRoot: null,
    bindingsRoot: root,
    get topics() { return miss('topics') },
    topic: <T>(topic: string) => value(topic, undefined) as T | undefined,
    query: async <T>(topic: string, input: unknown = null): Promise<T> => {
      const result = ask(topic, input)
      if (!result.ok) throw Object.assign(new Error(result.message), { code: result.code })
      return result.value as T
    },
    queryMany: requests => Promise.resolve(requests.map(({ topic, input = null }: LogReadViewQuery) => ask(topic, input))),
    sqlJoin: () => Promise.resolve().then(() => miss('sqlJoin')),
    topicSource: source,
    topicLastOpId: topic => source(topic)?.lastOpId ?? null,
    readEvents: () => Promise.resolve().then(() => miss('readEvents')),
    evidenceForDomain: () => miss('evidenceForDomain'),
    can: () => miss('can'),
    needOf: () => Promise.resolve().then(() => miss('needOf')),
    release: () => {},
  }
  return { view, missed: () => first }
}

/** What a page asked a read view, for `takePictures` to ask again: `null` when a picture cannot answer some of it. */
export function askedOf<View extends LogReadView>(live: View): {
  readonly view: View
  readonly asked: () => { readonly questions: readonly PictureQuestion[]; readonly without: readonly string[] } | null
  readonly missing?: () => readonly string[]
} {
  const questions = new Map<string, PictureQuestion>(), without = new Set<string>()
  let answerable = true
  const note = (topic: string, input: unknown): void => {
    const source = live.topicSource(topic)
    if (source === null) without.add(topic)
    else if (source.program === null) answerable = false
    else {
      try { questions.set(questionKey(topic, input), { topic, program: source.program, ...(input === undefined ? {} : { input: input as JsonValue }) }) }
      catch { answerable = false }
    }
  }
  const view = {
    ...live,
    get topics() { answerable = false; return live.topics },
    topic: <T>(topic: string) => { note(topic, undefined); return live.topic<T>(topic) },
    query: <T>(topic: string, input: unknown = null) => { note(topic, input); return live.query<T>(topic, input) },
    queryMany: (requests: readonly LogReadViewQuery[]) => {
      for (const { topic, input = null } of requests) note(topic, input)
      return live.queryMany(requests)
    },
    sqlJoin: (...args: Parameters<LogReadView['sqlJoin']>) => { answerable = false; return live.sqlJoin(...args) },
    topicSource: (topic: string) => { const source = live.topicSource(topic); if (source === null) without.add(topic); return source },
    topicLastOpId: (topic: string) => { note(topic, undefined); return live.topicLastOpId(topic) },
    readEvents: (options?: LogReadEventsOptions) => { answerable = false; return live.readEvents(options) },
    evidenceForDomain: (name?: string) => { answerable = false; return live.evidenceForDomain(name) },
    can: (word: string, asking?: AskingRight) => { answerable = false; return live.can(word, asking) },
    needOf: (topic: string, command: string) => { answerable = false; return live.needOf(topic, command) },
  }
  return {
    view,
    asked: () => answerable && questions.size > 0 ? { questions: [...questions.values()], without: [...without] } : null,
    missing: () => [...without],
  }
}

/** Pictures of one moment that are drawn together, and whose word they are. */
export interface PictureSet {
  /** `device`: this device's own last state. `page`: published beside the checkpoints, by a signer of the page. */
  readonly by: 'device' | 'page'
  readonly pictures: readonly Picture[]
  /** The device had writes of its own in this state that the log did not have yet. */
  readonly unsent?: boolean
}

/** Whether `a` lacks something final that `b` has. */
const older = (a: PictureSet, b: PictureSet): boolean => b.pictures.some(({ domain, throughMs }) => {
  const own = a.pictures.find(p => p.domain === domain)
  return own !== undefined && (own.throughMs ?? Number.NEGATIVE_INFINITY) < (throughMs ?? Number.NEGATIVE_INFINITY)
})

/** The sets to try, best first: never one that lacks this device's unsent writes, else the newest. */
export function picturesInOrder(own: PictureSet | null, published: PictureSet | null): readonly PictureSet[] {
  if (own === null) return published === null ? [] : [published]
  if (published === null || own.unsent === true) return [own]
  return older(own, published) ? [published, own] : [own, published]
}

/** Whether a set may be drawn: of this log, whole, and answered by the programs the page names. */
const usable = (set: PictureSet, logId: string | undefined, programs: ReadonlyMap<string, string>): boolean =>
  set.pictures.length > 0 && set.pictures.every(p => p.format === PICTURE_FORMAT && (logId === undefined || p.logId === logId) &&
    p.answers.every(({ topic, program }) => (programs.get(topic) ?? program) === program))

/**
 * What a page draws from before its log is open (`createLiveView({ pictures })`): this device's own
 * last pictures, and those published beside the log's roots.
 *
 * The device's own are kept per account, so another person who signs in on the same profile never
 * sees them, and go with `wipeBrowserProfile`.
 */
export function openPictures(options: {
  readonly profileId: string
  /**
   * The log, and who looks (the account, or the device key without one). A page knows neither before its log is open;
   * one whose profile holds one log's data alone may leave them out, and draws what that profile last drew.
   */
  readonly logId?: string
  readonly account?: string
  /** The programs the page's definition names, by topic: a picture another one answered is not drawn. */
  readonly programs?: ReadonlyMap<string, string>
  /** Those from beside the checkpoints: what the host put into the page (`LogService.publishedPictures`), or what the log's first answer brings (`onPictures`). */
  readonly published?: PictureSet | null | Promise<PictureSet | null>
  readonly store?: PictureStore
}): PagePictures {
  const { logId, account, programs = new Map<string, string>() } = options
  const store = options.store ?? profilePictures(options.profileId), key = JSON.stringify([logId ?? null, account ?? null])
  const own = store.get(key).then((stored): PictureSet | null => {
    const set = stored === null ? null : { ...JSON.parse(stored) as Pick<PictureSet, 'pictures' | 'unsent'>, by: 'device' as const }
    return set !== null && usable(set, logId, programs) ? set : null
  }).catch(() => null)
  let publishedReady = false, publishedValue: PictureSet | null = null
  const published = Promise.resolve(options.published ?? null).then(
    set => {
      publishedValue = set !== null && usable(set, logId, programs) ? set : null
      publishedReady = true
      return publishedValue
    },
    () => { publishedReady = true; return null },
  )
  return {
    view: pictureView, asked: askedOf, take: takePictures,
    // With pictures of its own a device waits for nobody's: published ones may come late, or never. Only one without waits.
    // Flush one microtask so an already-resolved published promise still participates without scheduling a macrotask timer.
    sets: own.then(async set => {
      if (set === null) return picturesInOrder(null, await published)
      if (set.unsent === true) return [set]
      if (!publishedReady) await Promise.resolve()
      return picturesInOrder(set, publishedReady ? publishedValue : null)
    }),
    keep: ({ pictures, unsent }) => store.put(key, JSON.stringify({ pictures, unsent })),
  }
}
