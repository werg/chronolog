/**
 * A log service for hosting: one `LogService` whose accepted calls are journaled, so a host that
 * restarts (a Durable Object woken from storage, a Node process) replays them through the same
 * rules and comes back to the same state; an HTTP handler that exposes `LOG_SERVICE_METHODS`;
 * and a client that speaks to it. There is no second implementation of any rule: a remote caller,
 * a replay and an in-process caller all run `LogService`.
 */
import type { BytesStore, BytesStoreEntry } from '@chronolog/records'
import {
  LOG_SERVICE_METHODS,
  LogService,
  type LogPrincipalIdentity,
  type LogServiceApi,
  type LogServiceMethod,
} from './log-session.js'

export {
  LOG_SERVICE_METHODS,
  LogService,
  activateForeignImport,
  addGroupPseudonyms,
  admitPrincipal,
  confirmBadNotice,
  createLog,
  createLogIdentity,
  publishCheckpointClaim,
  removeMemberAndRotateGroup,
  reportBadNotice,
  rotateGroupEpoch,
  // What a page needs beside the service: sessions, keys, groups and thin-client checks
  LogSession,
  createPseudonym,
  generateEpochKey,
  groupEpoch,
  sealGroupLockbox,
  verifyAuthorityBinding,
  verifyGroupEpochProof,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
  type LogServiceApi,
  type LogServiceMethod,
} from './log-session.js'
export { signHostRequest, type SignedHostRequest } from './datalog-authority.js'

// ---------------------------------------------------------------------------
// Wire codec: JSON with tagged bytes, maps, sets, bigints and undefined
// ---------------------------------------------------------------------------

const TAGS = new Set(['$b', '$m', '$s', '$n', '$u'])

function bytesToBase64(bytes: Uint8Array): string {
  let out = ''
  for (let i = 0; i < bytes.length; i += 0x8000) {
    out += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  }
  return btoa(out)
}

function base64ToBytes(text: string): Uint8Array {
  const raw = atob(text)
  const out = new Uint8Array(raw.length)
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i)
  return out
}

function toWire(value: unknown): unknown {
  if (value === undefined) return { $u: 1 }
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return value
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('LOG_WIRE_UNENCODABLE: non-finite number')
    return value
  }
  if (typeof value === 'bigint') return { $n: value.toString() }
  if (value instanceof Uint8Array) return { $b: bytesToBase64(value) }
  if (Array.isArray(value)) return value.map(toWire)
  if (value instanceof Map) return { $m: [...value.entries()].map(([k, v]) => [toWire(k), toWire(v)]) }
  if (value instanceof Set) return { $s: [...value].map(toWire) }
  if (typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v !== undefined) out[k] = toWire(v)
    }
    return out
  }
  throw new Error(`LOG_WIRE_UNENCODABLE: ${typeof value}`)
}

function fromWire(value: unknown): unknown {
  if (value === null || typeof value !== 'object') return value
  if (Array.isArray(value)) return value.map(fromWire)
  const obj = value as Record<string, unknown>
  const keys = Object.keys(obj)
  if (keys.length === 1 && TAGS.has(keys[0]!)) {
    const tag = keys[0]!
    const v = obj[tag]
    if (tag === '$u') return undefined
    if (tag === '$n' && typeof v === 'string') return BigInt(v)
    if (tag === '$b' && typeof v === 'string') return base64ToBytes(v)
    if (tag === '$s' && Array.isArray(v)) return new Set(v.map(fromWire))
    if (tag === '$m' && Array.isArray(v)) {
      return new Map(v.map(pair => {
        if (!Array.isArray(pair) || pair.length !== 2) throw new Error('LOG_WIRE_MALFORMED: map entry')
        return [fromWire(pair[0]), fromWire(pair[1])] as const
      }))
    }
    throw new Error(`LOG_WIRE_MALFORMED: tag ${tag}`)
  }
  const out: Record<string, unknown> = {}
  for (const k of keys) out[k] = fromWire(obj[k])
  return out
}

/** Encode a value (bytes, maps, sets, bigints and undefined included) as wire JSON. */
export function encodeLogWire(value: unknown): string {
  return JSON.stringify(toWire(value))
}

/** Decode wire JSON written by `encodeLogWire`. */
export function decodeLogWire(text: string): unknown {
  return fromWire(JSON.parse(text))
}

// ---------------------------------------------------------------------------
// Journal and host
// ---------------------------------------------------------------------------

/** Where a host keeps the calls its service accepted, oldest first. */
export interface LogJournal {
  load(): Promise<readonly string[]>
  append(record: string): Promise<void>
}

export class MemoryLogJournal implements LogJournal {
  readonly records: string[] = []
  load(): Promise<readonly string[]> {
    return Promise.resolve([...this.records])
  }
  append(record: string): Promise<void> {
    this.records.push(record)
    return Promise.resolve()
  }
}

interface JournalRecord {
  /** The method. */
  readonly m: LogServiceMethod
  /** Its arguments. */
  readonly a: readonly unknown[]
  /** Every reading of the service clock the call made, in order. */
  readonly t: readonly number[]
}

type AnyResult = { readonly ok?: unknown } | null | undefined

/**
 * Which calls change state, so the journal keeps them: those the service accepted. A call that
 * reads, or that the service turned down, is not kept.
 */
const JOURNALED: { readonly [K in LogServiceMethod]?: (args: readonly unknown[], result: AnyResult) => boolean } = {
  openLog: () => true,
  boot: args => (args[0] as { readonly authProof?: unknown }).authProof !== undefined,
  submitAuthorityFact: (_a, r) => r?.ok === true,
  selfAdmit: (_a, r) => r?.ok === true,
  storeLockboxes: (_a, r) => r?.ok === true,
  submitEntry: (_a, r) => r?.ok === true,
  publishCheckpoint: () => true,
  registerSubscription: () => true,
  updateSubscriptionTags: () => true,
  deliverNotices: args => (args[0] as { readonly body?: { readonly consume?: boolean } }).body?.consume === true,
  publishExportedView: () => true,
  deleteLog: () => true,
}

export interface LogServiceHost extends LogServiceApi {
  /** The service, for reads outside `LOG_SERVICE_METHODS` (say, `issueJoinAttestation`). Change it only through the host. */
  readonly service: LogService
  /** Calls the journal held when the host opened. */
  readonly replayed: number
  /** Run one method: calls run one at a time, and accepted changes are journaled before the result returns. */
  call(method: LogServiceMethod, args: readonly unknown[]): Promise<unknown>
}

/**
 * Open a hosted log service: build a `LogService` on `store`, replay `journal` through it at the
 * clock readings each call made, then serve calls one at a time, journaling each accepted change.
 * The replay runs every rule again, so a journal edited by hand cannot make the service accept
 * what it would refuse; a recorded call the service now refuses stops the open.
 */
export async function openLogServiceHost(options: {
  readonly identity: LogPrincipalIdentity
  readonly journal: LogJournal
  readonly store?: BytesStore
  readonly now?: () => number
}): Promise<LogServiceHost> {
  const wall = options.now ?? Date.now
  let replayClock: { readonly readings: readonly number[]; next: number } | null = null
  let recording: number[] | null = null
  let last = 0
  const now = (): number => {
    let t: number
    if (replayClock !== null) {
      t = replayClock.next < replayClock.readings.length ? replayClock.readings[replayClock.next++]! : last
    } else {
      t = wall()
    }
    last = t
    recording?.push(t)
    return t
  }
  const service = new LogService({ identity: options.identity, now, ...(options.store !== undefined ? { store: options.store } : {}) })
  const invoke = async (method: LogServiceMethod, args: readonly unknown[]): Promise<unknown> => {
    const fn = service[method] as (...a: unknown[]) => unknown
    return await fn.apply(service, [...args])
  }

  const records = await options.journal.load()
  for (let i = 0; i < records.length; i++) {
    const record = decodeLogWire(records[i]!) as JournalRecord
    if (!LOG_SERVICE_METHODS.includes(record.m)) throw new Error(`LOG_JOURNAL_CORRUPT: record ${i} names ${String(record.m)}`)
    replayClock = { readings: record.t, next: 0 }
    try {
      const result = (await invoke(record.m, record.a)) as AnyResult
      if (result !== null && typeof result === 'object' && 'ok' in result && result.ok !== true) {
        throw new Error(JSON.stringify(result))
      }
    } catch (err) {
      throw new Error(`LOG_JOURNAL_DIVERGED: record ${i} (${record.m}) is refused on replay`, { cause: err })
    } finally {
      replayClock = null
    }
  }

  let tail: Promise<unknown> = Promise.resolve()
  const call = (method: LogServiceMethod, args: readonly unknown[]): Promise<unknown> => {
    if (!LOG_SERVICE_METHODS.includes(method)) return Promise.reject(new Error(`LOG_METHOD_UNKNOWN: ${String(method)}`))
    const run = async (): Promise<unknown> => {
      recording = []
      try {
        const result = await invoke(method, args)
        const keep = JOURNALED[method]
        if (keep !== undefined && keep(args, result as AnyResult)) {
          await options.journal.append(encodeLogWire({ m: method, a: args, t: recording } satisfies JournalRecord))
        }
        return result
      } finally {
        recording = null
      }
    }
    const next = tail.then(run, run)
    tail = next.catch(() => undefined)
    return next
  }

  const api = Object.fromEntries(
    LOG_SERVICE_METHODS.map(method => [method, (...args: unknown[]) => call(method, args)]),
  ) as unknown as LogServiceApi
  return Object.assign(api, { service, replayed: records.length, call })
}

// ---------------------------------------------------------------------------
// SQL storage: one byte store and one journal over any SQLite
// ---------------------------------------------------------------------------

/** The tables `createSqlLogStorage` uses; a host creates them with its own schema. */
export const LOG_STORAGE_SCHEMA_SQL = `CREATE TABLE IF NOT EXISTS log_store (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS log_journal (seq INTEGER PRIMARY KEY, record TEXT NOT NULL);`

export type LogSqlValue = string | number | Uint8Array | null

/** The SQL a host lends the storage: synchronous, as in Durable Objects and `node:sqlite`. */
export interface LogSqlRunner {
  run(sql: string, params: readonly LogSqlValue[]): void
  all(sql: string, params: readonly LogSqlValue[]): readonly Readonly<Record<string, unknown>>[]
}

function sqlBytes(value: unknown): Uint8Array {
  if (value instanceof Uint8Array) return value
  if (value instanceof ArrayBuffer) return new Uint8Array(value)
  throw new Error('LOG_STORAGE_CORRUPT: a stored value is not bytes')
}

function prefixEnd(prefix: string): string {
  return `${prefix}\uffff`
}

/**
 * A `BytesStore` and a `LogJournal` in the tables of `LOG_STORAGE_SCHEMA_SQL`. Every call is one
 * synchronous statement (or a few, with nothing awaited between them), so a single-threaded host
 * applies each atomically.
 */
export function createSqlLogStorage(sql: LogSqlRunner): { readonly store: BytesStore; readonly journal: LogJournal } {
  const get = (key: string): Uint8Array | null => {
    const row = sql.all('SELECT v FROM log_store WHERE k = ?', [key])[0]
    return row === undefined ? null : sqlBytes(row['v'])
  }
  const put = (key: string, bytes: Uint8Array): void => {
    sql.run('INSERT OR REPLACE INTO log_store (k, v) VALUES (?, ?)', [key, Uint8Array.from(bytes)])
  }
  const del = (key: string): void => {
    sql.run('DELETE FROM log_store WHERE k = ?', [key])
  }
  const same = (a: Uint8Array | null, b: Uint8Array | null): boolean =>
    a === null || b === null ? a === b : a.length === b.length && a.every((x, i) => x === b[i])
  const scan = (prefix: string): BytesStoreEntry[] =>
    sql
      .all('SELECT k, v FROM log_store WHERE k >= ? AND k < ? ORDER BY k', [prefix, prefixEnd(prefix)])
      .map(row => ({ key: String(row['k']), value: sqlBytes(row['v']) }))
  const store: BytesStore = {
    get: key => Promise.resolve(get(key)),
    getMany: keys => Promise.resolve(keys.map(get)),
    put: (key, bytes) => Promise.resolve(put(key, bytes)),
    putMany: entries => {
      for (const e of entries) put(e.key, e.value)
      return Promise.resolve()
    },
    delete: key => Promise.resolve(del(key)),
    deleteMany: keys => {
      for (const k of keys) del(k)
      return Promise.resolve()
    },
    compareAndSwap: (key, expected, next) => {
      if (!same(get(key), expected)) return Promise.resolve(false)
      put(key, next)
      return Promise.resolve(true)
    },
    conditionalBatch: (condition, changes) => {
      if (!same(get(condition.key), condition.expected)) return Promise.resolve(false)
      for (const c of changes) {
        if (c.value === null) del(c.key)
        else put(c.key, c.value)
      }
      return Promise.resolve(true)
    },
    keys: (prefix = '') =>
      Promise.resolve(
        sql.all('SELECT k FROM log_store WHERE k >= ? AND k < ? ORDER BY k', [prefix, prefixEnd(prefix)]).map(r => String(r['k'])),
      ),
    entries: () => Promise.resolve(scan('')),
    async *iterateEntries() {
      yield* scan('')
    },
    async *iteratePrefix(prefix: string) {
      yield* scan(prefix)
    },
  }
  const journal: LogJournal = {
    load: () => Promise.resolve(sql.all('SELECT record FROM log_journal ORDER BY seq', []).map(r => String(r['record']))),
    append: record => Promise.resolve(sql.run('INSERT INTO log_journal (record) VALUES (?)', [record])),
  }
  return { store, journal }
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

/** Largest request body the handler reads (4 MiB). */
export const LOG_SERVICE_MAX_BODY_BYTES = 4 * 1024 * 1024

/**
 * Serve `POST {prefix}/{method}` for each allowed method: the body is the argument list in wire
 * JSON, the answer `{ result }` or `{ error }`. Anything else under the prefix answers 404; a
 * request outside it answers `null`, for the caller to route.
 */
export function createLogServiceHandler(
  host: { call(method: LogServiceMethod, args: readonly unknown[]): Promise<unknown> },
  options?: {
    readonly prefix?: string
    /** The methods to serve (default `LOG_SERVICE_METHODS`); a host may withhold `openLog`, say. */
    readonly methods?: readonly LogServiceMethod[]
    readonly maxBodyBytes?: number
  },
): (request: Request) => Promise<Response | null> {
  const prefix = (options?.prefix ?? '/log').replace(/\/$/u, '')
  const allowed = new Set<string>(options?.methods ?? LOG_SERVICE_METHODS)
  const maxBody = options?.maxBodyBytes ?? LOG_SERVICE_MAX_BODY_BYTES
  const reply = (status: number, body: unknown): Response =>
    new Response(encodeLogWire(body), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } })
  return async request => {
    const path = new URL(request.url).pathname
    if (path !== prefix && !path.startsWith(`${prefix}/`)) return null
    const method = path.slice(prefix.length + 1)
    if (!allowed.has(method)) return reply(404, { error: `LOG_METHOD_UNKNOWN: ${method}` })
    if (request.method !== 'POST') return reply(405, { error: 'LOG_METHOD_NOT_ALLOWED: use POST' })
    const declared = Number(request.headers.get('content-length') ?? '0')
    if (declared > maxBody) return reply(413, { error: 'LOG_BODY_TOO_LARGE' })
    const text = await request.text()
    if (text.length > maxBody) return reply(413, { error: 'LOG_BODY_TOO_LARGE' })
    let args: unknown
    try {
      args = text === '' ? [] : decodeLogWire(text)
    } catch {
      return reply(400, { error: 'LOG_WIRE_MALFORMED: the body is not wire JSON' })
    }
    if (!Array.isArray(args)) return reply(400, { error: 'LOG_WIRE_MALFORMED: the body must be an argument list' })
    try {
      return reply(200, { result: await host.call(method as LogServiceMethod, args) })
    } catch (err) {
      return reply(400, { error: err instanceof Error ? err.message : String(err) })
    }
  }
}

/** A `LogServiceApi` over HTTP, against a `createLogServiceHandler` at `baseUrl` (say, `https://host/log`). */
export function connectLogService(
  baseUrl: string,
  options?: { readonly fetch?: (input: string, init: RequestInit) => Promise<Response> },
): LogServiceApi {
  const base = baseUrl.replace(/\/$/u, '')
  const doFetch = options?.fetch ?? ((input: string, init: RequestInit) => fetch(input, init))
  const call = async (method: LogServiceMethod, args: readonly unknown[]): Promise<unknown> => {
    let trimmed = args.length
    while (trimmed > 0 && args[trimmed - 1] === undefined) trimmed--
    const response = await doFetch(`${base}/${method}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: encodeLogWire(args.slice(0, trimmed)),
    })
    const text = await response.text()
    let body: { readonly result?: unknown; readonly error?: string }
    try {
      body = decodeLogWire(text) as typeof body
    } catch {
      throw new Error(`LOG_SERVICE_UNREACHABLE: ${response.status} ${text.slice(0, 200)}`)
    }
    if (!response.ok || body.error !== undefined) throw new Error(body.error ?? `LOG_SERVICE_ERROR: ${response.status}`)
    return body.result
  }
  return Object.fromEntries(
    LOG_SERVICE_METHODS.map(method => [method, (...args: unknown[]) => call(method, args)]),
  ) as unknown as LogServiceApi
}
