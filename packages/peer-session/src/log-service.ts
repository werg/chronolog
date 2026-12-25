/**
 * A log service for hosting: one `LogService` over a `BytesStore` (SQLite in a Durable Object or
 * `node:sqlite` with `createSqlLogStorage`), which a restarted host opens and goes on with; an HTTP
 * handler that exposes `LOG_SERVICE_METHODS`; and a client that speaks to it. There is no second
 * implementation of any rule: a remote caller and an in-process caller both run `LogService`.
 */
import { HostCopies } from './log-host-copies.js'
import type { ContentHost } from './content-host.js'
import type { WholeKey } from './log-keys.js'
import { assertKnownOptions, optionKeys } from '@chronolog/canonical'
import type { BytesStore, BytesStoreEntry } from '@chronolog/records'
import { checksGiven } from './entry-log.js'
import { signatureHolds, type SignatureCheck } from '@chronolog/kernel'
import type { GivenEntry } from './log-session-types.js'
import { CHRONOLOG_PROTOCOL, PROTOCOL_MISMATCH_CLOSE } from '@chronolog/protocol'
import { acceptMLDSA65Receipts, collectMLDSA65Receipts } from '@chronolog/protocol/primitives'
import { hostFaultIn } from '@chronolog/crypto'
import {
  LOG_CHANGED_SIGNAL,
  LOG_SERVICE_METHODS,
  LogService,
  type LogAuthorityCache,
  type LogPrincipalIdentity,
  type RelayedSignal,
  type LogServiceApi,
  type LogServiceMethod,
  type LogServiceOptions,
} from './log-session.js'

export type { ShownWithKeys } from './log-session-types.js'
// Serving a log's calls over HTTP, in a file of its own: a page only asks
export { BOOT_CACHE_PUBLIC_SECONDS, CONTENT_CACHE_IMMUTABLE_SECONDS, createLogServiceHandler, LOG_SERVICE_MAX_BODY_BYTES, PULL_CACHE_SETTLED_SECONDS, PULL_CACHE_TAIL_SECONDS, type LogServiceHandlerOptions } from './log-service-handler.js'
import { CONTENT_GET_MAX_HASHES, encodeCompactBlobQuery, encodeCompactContentQuery, LOG_WIRE_TYPE } from './log-service-requests.js'
export { CONTENT_GET_MAX_HASHES, decodeCompactBlobQuery, decodeCompactContentQuery, encodeCompactBlobQuery, encodeCompactContentQuery, LOG_WIRE_TYPE, type CompactBlobEncoding, type CompactBlobMediaType } from './log-service-requests.js'
export {
  OBJECT_STORE_INLINE_BYTES,
  OBJECT_STORE_STAGE_WRITE_PARALLEL,
  OBJECT_STORE_TAIL_BYTES,
  OBJECT_STORE_PAGE_READ_PARALLEL,
  clearObjectStoreCaches,
  ObjectLog,
  type ObjectStorageObject,
  type ObjectStorageListedObject,
  type ObjectStorageListResult,
  type ObjectStorageGetOptions,
  type ObjectStoragePutOptions,
  type ObjectStorageBucket,
  type ObjectStoreTransactStats,
  type ObjectLogOptions,
  type ObjectLogSweep,
  type ObjectLogSnapshot,
} from './object-bytes-store.js'

/** Chronolog's process-wide work counters (QuickJS, SQLite, CBOR, hashing), for diagnostics. */
export { perfCounters, resetPerfCounters, type KeyHex, type PrincipalId } from '@chronolog/canonical'
export {
  createTopicGroup,
  createOrderedSignalLane,
  topicPresenceViewers,
  type CreateTopicGroupOptions,
  type OrderedSignalLane,
  type OrderedSignalLaneOptions,
  type TopicGroup,
  type TopicGroupSession,
  type TopicGroupSignals,
} from './log-topic-group.js'
export type { LogTopicInterestsApi, TopicAffinityMode, TopicAffinityOptions } from './log-topic-affinity.js'

export type { LogAuthorityCache, LogServiceOptions }
export {
  LOG_SERVICE_METHODS,
  LogService,
  contentOfLog,
  createLogAuthorityCache,
  addGroupPseudonyms,
  admitPrincipal,
  createLog,
  createLogIdentity,
  deriveLogPrincipal,
  familyRootOf,
  buildLogGenesis,
  // Checkpoints: a domain's settled state, so readers start from it instead of the genesis
  encodeCheckpointBundle,
  checkpointPartsOf,
  decodeCheckpointBundle,
  LOG_CHECKPOINT_FORMAT,
  type CheckpointHints,
  type LogCheckpointBundle,
  type LogCheckpointBase,
  removeDeviceAndRotateGroup,
  rotateGroupEpoch,
  // What a page needs beside the service: sessions, keys, groups and thin-client checks
  LogSession,
  createPseudonym,
  generateEpochKey,
  groupEpoch,
  sealGroupLockbox,
  // Topics bound on-log to pinned modules, and the authority a participant folds itself
  LOG_SERVICE_CONTENT_BATCH_BYTES,
  // Giving a service that lost a log its history back
  COPY_PAGE_ENTRIES,
  type CopyPage,
  type CopyStep,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
  type LogServiceApi,
  type LogServiceMethod,
  type RelayedSignal,
  LOG_CHANGED_SIGNAL,
  type TransferredCasNode,
  type SettledCommand,
} from './log-session.js'
export { restoreLog, type LogHistorySource } from './log-restore.js'
export type { CopyState, HostCopies } from './log-host-copies.js'
export { contentAt, contentInStore, contentWhile, type ContentHost } from './content-host.js'
export type { LogHost } from './log-hosts.js'
export { ModulePrograms, createModuleProgram, DEFAULT_PROGRAM_BUILTINS, isDeterministicSandboxCode, startPrograms, type ModuleProgram, type NamedProgram } from './log-programs.js'
export { type GuestLimits, FoldInterruptedError, ProgramRejectedError, type FoldInterruption, type FoldInterruptionReason } from '@chronolog/kernel'
export { LogAuthorityView, type AuthorityAt } from './log-authority-view.js'
export { LogSessionStore } from './log-session-store.js'
export { LogApplicationSession, DEFAULT_CHECKPOINT_EVERY, DEFAULT_RECOVERY_DELAY_MS, type LogGuardians, type LogGuardiansSetup, type LogRecoveryRequest, type LogApplicationStatus, type LogHistoryCommand, type LogHistoryPage, type LogSimulation, type LogTrial, type LogContent, type LogContentGetOptions, type LogInvitation, type LogMember, type KeyringEnrollment, type LogOperation, type LogSubmission, type OpenLogApplicationOptions } from './log-application.js'
export {
  // Grants: what a principal holds where (docs/AUTHORITY_MODEL.md)
  capable,
  membersOf,
  isMember,
  deviceSubjectOf,
  opensWrites,
  groupAdmits,
  parseBranchPolicy,
  type BranchPolicy,
  type AuthorityAssertion,
  // Writes without joining, bans and withdrawals
  DEFAULT_GUEST_LIMITS,
  canDecideDerivation,
  credentialOf,
  guestLimitsOf,
  guestStanding,
  parseGuestLimits,
  // How much settled history the service keeps
  DEFAULT_HISTORY_RETENTION,
  historyRetentionOf,
  parseHistoryRetention,
  type HistoryRetention,
  signHostRequest,
  type SignedHostRequest,
} from './datalog-authority.js'
export { decodeLogValue, decodeLogWire, encodeLogValue, encodeLogWire } from './log-wire.js'
import { decodeLogValue, decodeLogWire, encodeLogValue, encodeLogWire } from './log-wire.js'
import { retryAfterMs } from './retry-after.js'

// ---------------------------------------------------------------------------
// Host
// ---------------------------------------------------------------------------

/** A hosted log service: the service, and one entry point for remote calls (`createLogServiceHandler`). */
export interface LogServiceHost extends LogServiceApi {
  /** The service itself, for its operator methods (`issueJoinAttestation`, `exportLog`, `adoptLog`, retention). */
  readonly service: LogService
  /**
   * Run one of `LOG_SERVICE_METHODS`, or `relaySignalFrame` (a host serving signal streams relays
   * the frames its streams carry). `caller`: a name for whom the call comes from, such as its network address, to limit what
   * the service hands on for each of them (`HANDED_ON`); nobody else learns it.
   */
  call(method: LogServiceMethod | 'relaySignalFrame', args: readonly unknown[], caller?: string): Promise<unknown>
  readonly relaySignalFrame: NonNullable<LogServiceApi['relaySignalFrame']>
  /** In process: the service's own signal stream (`LogService.watchSignals`). */
  readonly watchSignals: NonNullable<LogServiceApi['watchSignals']>
  /** Where it keeps copies equal with the other hosts of its logs (`copies`). */
  readonly copies: HostCopies | null
}

const OPEN_LOG_SERVICE_HOST_OPTIONS = optionKeys<Parameters<typeof openLogServiceHost>[0]>()([
  'identity', 'store', 'now', 'origins', 'suspendedAccount', 'batchWindowMs', 'prefetch', 'autoVote', 'content', 'authorityCache', 'copies',
])

/** The calls that hand in entries, each with a log and what goes there. */
const HANDS_IN: ReadonlySet<string> = new Set(['submitEntries', 'submitTogether'])

/**
 * Host a log service over `store`. A host
 * opened again over the same store (a Durable Object woken from storage or a
 * restarted process) goes on at once: each log's head records load when it is first used.
 */
export function openLogServiceHost(options: {
  readonly identity: LogPrincipalIdentity
  readonly store: BytesStore
  readonly now?: () => number
  /** The web origins this service is reached at (see `LogService`'s `origins`): without them it takes no signed request over a network. */
  readonly origins?: LogServiceOptions['origins']
  /** Accounts the service no longer serves on a log (see `LogService`'s `suspendedAccount`). */
  readonly suspendedAccount?: (logId: string, accountId: string) => boolean
  /** Storage batch window; does not change what is stored or its order. */
  readonly batchWindowMs?: number
  /** The heavy builtins a log's page uses, sent in its boot answer (see `LogService`'s `prefetch`). */
  readonly prefetch?: (logId: string) => readonly string[] | undefined
  /** Vote in logs whose settlement policy names this service's key, as they change (default true). */
  readonly autoVote?: boolean
  /** Public content that belongs to no log here (`LogServiceOptions.content`). */
  readonly content?: readonly ContentHost[]
  /** Optional isolate-scoped cache of immutable `(logId, authorityVersion)` authority snapshots. */
  readonly authorityCache?: LogAuthorityCache
  /**
   * Go to the other hosts of each log that lists this one (`hosts`), and keep both copies equal (`HostCopies`): for a process that
   * runs on. One of two hosts is enough, so one that others can't reach does it. `reach`: how it gets to an address; by default over HTTP.
   */
  readonly copies?: { readonly reach?: (address: string) => LogServiceApi }
}): LogServiceHost {
  assertKnownOptions(options, OPEN_LOG_SERVICE_HOST_OPTIONS, 'openLogServiceHost')
  const service = new LogService({
    identity: options.identity,
    store: options.store,
    ...(options.now ? { now: options.now } : {}),
    ...(options.origins !== undefined ? { origins: options.origins } : {}),
    ...(options.batchWindowMs !== undefined ? { batchWindowMs: options.batchWindowMs } : {}),
    ...(options.suspendedAccount ? { suspendedAccount: options.suspendedAccount } : {}),
    ...(options.prefetch ? { prefetch: options.prefetch } : {}),
    ...(options.autoVote !== undefined ? { autoVote: options.autoVote } : {}),
    ...(options.content !== undefined ? { content: options.content } : {}),
    ...(options.authorityCache !== undefined ? { authorityCache: options.authorityCache } : {}),
  })
  const call = async (method: LogServiceMethod | 'relaySignalFrame', args: readonly unknown[], caller?: string): Promise<unknown> => {
    if (method !== 'relaySignalFrame' && !LOG_SERVICE_METHODS.includes(method)) throw new Error(`LOG_METHOD_UNKNOWN: ${String(method)}`)
    const fn = service[method] as (...a: unknown[]) => unknown
    // Who calls is the host's to say, never the caller's
    return await fn.apply(service, HANDS_IN.has(method) ? [args[0], args[1], caller] : [...args])
  }
  const api = Object.fromEntries(LOG_SERVICE_METHODS.map(method => [method, (...args: unknown[]) => call(method, args)])) as unknown as LogServiceApi
  // In process, the service's own stream (a host serving sockets pushes from `service.signalListener`)
  const watchSignals: LogServiceHost['watchSignals'] = (request, onSignals, signal) => service.watchSignals(request, onSignals, signal)
  const relaySignalFrame: LogServiceHost['relaySignalFrame'] = (logId, frame, to, keys) => service.relaySignalFrame(logId, frame, to, keys)
  const here = Object.assign(api, { address: service.address, service, call, relaySignalFrame, watchSignals })
  return Object.assign(here, { copies: options.copies === undefined ? null : new HostCopies({ service, here, reach: options.copies.reach ?? (address => connectLogService(address)), now: options.now ?? Date.now }) })
}

// ---------------------------------------------------------------------------
// Edge checks: signatures checked by a stateless tier in front of the service
// ---------------------------------------------------------------------------

/**
 * Check the signatures of a call's entries ahead of the service, in a stateless tier in front of it
 * (an edge Worker before a page's Durable Object), and return receipts for the ones that verified.
 * The service's tier takes them (`acceptLogCallReceipts`) and does not check those signatures again;
 * every other rule it still checks itself. Only calls that carry entries are looked at
 * (`submitEntries`, `submitTogether`, `selfAdmit`), and nothing at all when the call carries
 * more than `maxSignatures` signatures (default 1: one ML-DSA-65 check is about 4 ms of CPU, and an
 * edge tier may have a small CPU budget per request), so a large batch goes to the service unchecked.
 */
export function edgeCheckLogCall(method: string, args: readonly unknown[], options?: { readonly maxSignatures?: number }): readonly string[] {
  const max = options?.maxSignatures ?? 1
  const given: GivenEntry[] = []
  const item = (x: unknown) => { if ((x as GivenEntry | null)?.entry instanceof Uint8Array && Array.isArray((x as GivenEntry).keys)) given.push(x as GivenEntry) }
  if (method === 'selfAdmit') item(args[1])
  else if (method === 'submitEntries' || method === 'submitTogether') {
    const items = (args[1] as Record<string, unknown> | undefined)?.[method === 'submitEntries' ? 'items' : 'entries']
    if (!Array.isArray(items)) return []
    for (const x of items) item(x)
  } else return []
  let checks: readonly SignatureCheck[]
  // What can't be read is refused by the service
  try { checks = given.flatMap(checksGiven) } catch { return [] }
  if (checks.length === 0 || checks.length > max) return []
  return collectMLDSA65Receipts(() => {
    try {
      checks.forEach(signatureHolds)
    } catch (error) {
      // This tier could not check them all: the service does
      if (hostFaultIn(error) === null) throw error
    }
  }).receipts
}

/** Take receipts from the tier in front of the service (`edgeCheckLogCall`): only from one the host controls. */
export function acceptLogCallReceipts(receipts: readonly string[]): number {
  return acceptMLDSA65Receipts(receipts)
}

// ---------------------------------------------------------------------------
// SQL storage: one byte store over any SQLite
// ---------------------------------------------------------------------------

/** The table `createSqlLogStorage` uses; a host creates it with its own schema. */
export const LOG_STORAGE_SCHEMA_SQL = 'CREATE TABLE IF NOT EXISTS log_store (k TEXT PRIMARY KEY, v BLOB NOT NULL);'

/** Rows `createSqlLogStorage` reads at a time while iterating a prefix. */
const ITERATE_PAGE = 256

export type LogSqlValue = string | number | Uint8Array | null

/** The SQL a host lends the storage: synchronous, as in Durable Objects and `node:sqlite`. */
export interface LogSqlRunner {
  run(sql: string, params: readonly LogSqlValue[]): void
  all(sql: string, params: readonly LogSqlValue[]): readonly Readonly<Record<string, unknown>>[]
  /**
   * Run `fn`'s statements as one transaction. Omit it where the host already commits a turn's
   * synchronous writes together (a Durable Object does); `node:sqlite` needs it.
   */
  transaction?<T>(fn: () => T): T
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
 * A `BytesStore` in the table of `LOG_STORAGE_SCHEMA_SQL`. Each call runs its statements with
 * nothing awaited between them, in one transaction (`LogSqlRunner.transaction`), so a batch the
 * service commits lands whole or not at all.
 */
export function createSqlLogStorage(sql: LogSqlRunner): BytesStore {
  const atomically = <T>(fn: () => T): T => (sql.transaction ? sql.transaction(fn) : fn())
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
    (prefix === ''
      ? sql.all('SELECT k, v FROM log_store ORDER BY k', [])
      : sql.all('SELECT k, v FROM log_store WHERE k >= ? AND k < ? ORDER BY k', [prefix, prefixEnd(prefix)])
    ).map(row => ({ key: String(row['k']), value: sqlBytes(row['v']) }))
  const store: BytesStore = {
    get: key => Promise.resolve(get(key)),
    getMany: keys => Promise.resolve(keys.map(get)),
    put: (key, bytes) => Promise.resolve(put(key, bytes)),
    putMany: entries => {
      atomically(() => {
        for (const e of entries) put(e.key, e.value)
      })
      return Promise.resolve()
    },
    delete: key => Promise.resolve(del(key)),
    deleteMany: keys => {
      atomically(() => {
        for (const k of keys) del(k)
      })
      return Promise.resolve()
    },
    compareAndSwap: (key, expected, next) =>
      Promise.resolve(
        atomically(() => {
          if (!same(get(key), expected)) return false
          put(key, next)
          return true
        }),
      ),
    conditionalBatch: (condition, changes) =>
      Promise.resolve(
        atomically(() => {
          if (condition && !same(get(condition.key), condition.expected)) return false
          for (const c of changes) {
            if (c.value === null) del(c.key)
            else put(c.key, c.value)
          }
          return true
        }),
      ),
    keys: (prefix = '') =>
      Promise.resolve(
        (prefix === ''
          ? sql.all('SELECT k FROM log_store ORDER BY k', [])
          : sql.all('SELECT k FROM log_store WHERE k >= ? AND k < ? ORDER BY k', [prefix, prefixEnd(prefix)])
        ).map(r => String(r['k'])),
      ),
    entries: () => Promise.resolve(scan('')),
    async *iterateEntries() {
      yield* scan('')
    },
    // A page of rows at a time, so a reader that stops early (the nonce sweep) reads only what it uses
    async *iteratePrefix(prefix, options) {
      let end = prefix === '' ? null : prefixEnd(prefix)
      if (options?.before !== undefined && (end === null || options.before < end)) end = options.before
      let remaining = Math.floor(options?.limit ?? Infinity)
      let after: string | null = options?.after ?? null
      while (remaining > 0) {
        const limit = Math.min(ITERATE_PAGE, remaining)
        const rows = sql.all(
          `SELECT k, v FROM log_store WHERE k >= ?${after === null ? '' : ' AND k > ?'}${end === null ? '' : ' AND k < ?'} ORDER BY k LIMIT ?`,
          [prefix, ...(after === null ? [] : [after]), ...(end === null ? [] : [end]), limit],
        )
        for (const row of rows) yield { key: String(row['k']), value: sqlBytes(row['v']) }
        if (rows.length < limit) return
        remaining -= rows.length
        after = String(rows[rows.length - 1]!['k'])
      }
    },
  }
  return store
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

/** A response body, calling `alive` as each part arrives (the call's deadline counts silence, not size). */
async function readBody(response: Response, alive: () => void): Promise<Uint8Array> {
  if (response.body === null) return new Uint8Array(await response.arrayBuffer())
  const reader = response.body.getReader()
  const parts: Uint8Array[] = []
  let length = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    alive()
    parts.push(value)
    length += value.length
  }
  if (parts.length === 1) return parts[0]!
  const out = new Uint8Array(length)
  let at = 0
  for (const part of parts) { out.set(part, at); at += part.length }
  return out
}

/** `connectLogService(baseUrl, options)`. An unknown key is refused (`OPTION_UNKNOWN:<key>`). */
export interface ConnectLogServiceOptions {
  readonly fetch?: (input: string, init: RequestInit) => Promise<Response>
  /**
   * Signals: a stream at `<base>/signals` (a WebSocket: the realm's, or this constructor) that a
   * session hears its signals on and sends its frames over. `false`, or a realm without
   * WebSockets: no signals at all, a session that syncs facts only (no stream, no relay).
   */
  readonly signals?: false | (new (url: string, protocols?: string | string[]) => WebSocket)
  /**
   * How long one call may wait in silence (for the answer to start, then between parts of its
   * body) before it fails with `LOG_SERVICE_TIMEOUT` (default 60 s). A dropped connection then
   * fails the sync that made it, and the next sync tries again, instead of stalling every later
   * one behind it; a large answer on a slow link finishes while it keeps arriving.
   */
  readonly timeoutMs?: number
}

const CONNECT_LOG_SERVICE_OPTIONS = optionKeys<ConnectLogServiceOptions>()(['fetch', 'signals', 'timeoutMs'])

/**
 * What a service's `error` says. The log service answers a string (`CODE: words`); a host in front of
 * it may answer `{ code, message }` (a page it disabled, say), whose `code` stays readable on the error.
 */
function serviceError(error: unknown, status?: number): Error {
  if (typeof error === 'string') return new Error(error)
  const { code, message } = (error ?? {}) as { readonly code?: unknown; readonly message?: unknown }
  const words = [...new Set([code, message].filter((part): part is string => typeof part === 'string' && part !== ''))].join(': ')
  return Object.assign(new Error(words || `LOG_SERVICE_ERROR: ${status ?? 'unreadable answer'}`), typeof code === 'string' ? { code } : {})
}

/** What an answer says. A host in front of the service may answer JSON (a page it disabled, say); anything else never came from it. */
function answerOf(response: Response, payload: Uint8Array): { readonly result?: unknown; readonly error?: unknown } {
  const type = response.headers.get('content-type') ?? '', text = () => new TextDecoder().decode(payload)
  try {
    const body = type === LOG_WIRE_TYPE ? decodeLogValue(payload) : !response.ok ? JSON.parse(text()) as unknown : null
    if (body !== null && typeof body === 'object') return body
  } catch { /* told below */ }
  throw new Error(`LOG_SERVICE_UNREACHABLE: ${response.status} ${type === LOG_WIRE_TYPE ? 'an answer nobody can read' : text().slice(0, 200)}`)
}

/** A `LogServiceApi` over HTTP, against a `createLogServiceHandler` at `baseUrl` (say, `https://host/log`). */
export function connectLogService(
  baseUrl: string,
  options?: ConnectLogServiceOptions,
): LogServiceApi {
  assertKnownOptions(options, CONNECT_LOG_SERVICE_OPTIONS, 'connectLogService')
  const base = baseUrl.replace(/\/$/u, '')
  const doFetch = options?.fetch ?? ((input: string, init: RequestInit) => fetch(input, init))
  const timeoutMs = options?.timeoutMs ?? 60_000
  // The last notice this connection heard (signal ring and cursor, and the settlement mark of the
  // last `$log` notice, which does not move the cursor) and how many writes it sent: a public pull
  // names them, so a cache in front of the service answers it with a page made after them
  let notice: string | null = null
  let mark = '0'
  let writes = 0
  const heard = (frame: { readonly ring?: unknown; readonly cursor?: unknown; readonly signals?: unknown } | undefined) => {
    if (Array.isArray(frame?.signals)) {
      for (const s of frame.signals as readonly { readonly topic?: unknown; readonly payload?: { readonly mark?: unknown } | null }[]) {
        const m = s?.topic === LOG_CHANGED_SIGNAL ? s.payload?.mark : undefined
        if (typeof m === 'string' && /^[0-9a-f]{24}$/u.test(m)) mark = m
      }
    }
    if (typeof frame?.ring === 'string' && typeof frame.cursor === 'number') notice = `${frame.ring}.${frame.cursor}.${mark}`
  }
  const call = async (method: LogServiceMethod, args: readonly unknown[]): Promise<unknown> => {
    let trimmed = args.length
    while (trimmed > 0 && args[trimmed - 1] === undefined) trimmed--
    if (method === 'submitEntries' || method === 'submitTogether' || method === 'selfAdmit') writes += 1
    const options3 = args[3] as { reader?: unknown; have?: unknown } | undefined
    const unsigned = options3 === undefined || (options3 !== null && typeof options3 === 'object' && options3.reader === undefined)
    // One that names what its asker has is for nobody else: no cache keeps it
    const publicPull = method === 'pullAfter' && unsigned && options3?.have === undefined
    const bootArg = method === 'boot' && trimmed === 1 ? args[0] as { reader?: unknown; cursors?: unknown } | null : null
    const publicColdBoot = bootArg !== null && typeof bootArg === 'object' && !Array.isArray(bootArg)
      && bootArg.reader === undefined
      && (bootArg.cursors === undefined || (typeof bootArg.cursors === 'object' && bootArg.cursors !== null && !Array.isArray(bootArg.cursors) && Object.keys(bootArg.cursors).length === 0))
    let callerSignal: AbortSignal | undefined
    const wireArgs = args.slice(0, trimmed)
    if (method === 'getContent') {
      const logId = wireArgs[0] as string
      const hashes = (wireArgs[1] ?? []) as readonly string[]
      const rawOpts = wireArgs[2] as { readonly signal?: AbortSignal; readonly encodings?: readonly string[]; readonly closure?: boolean } | undefined
      if (rawOpts?.signal !== undefined) callerSignal = rawOpts.signal
      const contentOpts = rawOpts !== undefined
        ? { ...(rawOpts.encodings !== undefined ? { encodings: rawOpts.encodings } : {}), ...(rawOpts.closure !== undefined ? { closure: rawOpts.closure } : {}) }
        : undefined
      // Large batches fan out into compact GET chunks (`<= 64` hashes, < 3 KiB URL each) so every
      // public CAS fetch stays 100% browser- and CDN-cacheable with zero POST fallback.
      if (Array.isArray(hashes) && hashes.length > CONTENT_GET_MAX_HASHES) {
        const chunks: Promise<{ readonly nodes: readonly unknown[]; readonly absent: readonly string[] }>[] = []
        for (let i = 0; i < hashes.length; i += CONTENT_GET_MAX_HASHES) {
          const slice = hashes.slice(i, i + CONTENT_GET_MAX_HASHES)
          chunks.push(call('getContent', rawOpts !== undefined ? [logId, slice, rawOpts] : [logId, slice]) as Promise<{ readonly nodes: readonly unknown[]; readonly absent: readonly string[] }>)
        }
        const parts = await Promise.all(chunks)
        const seen = new Set<string>()
        const nodes: unknown[] = []
        const absent = new Set<string>()
        for (const part of parts) {
          for (const n of part.nodes) {
            const h = (n as { hash?: string }).hash
            if (typeof h === 'string' && !seen.has(h)) { seen.add(h); nodes.push(n) }
          }
          for (const a of part.absent) absent.add(a)
        }
        for (const h of seen) absent.delete(h)
        return { nodes, absent: [...absent] }
      }
      if (callerSignal?.aborted) {
        throw callerSignal.reason ?? new DOMException('The operation was aborted.', 'AbortError')
      }
      const controller = new AbortController()
      const onCallerAbort = (): void => { controller.abort(callerSignal?.reason) }
      callerSignal?.addEventListener('abort', onCallerAbort, { once: true })
      let timer = setTimeout(() => controller.abort(), timeoutMs)
      const alive = (): void => { clearTimeout(timer); timer = setTimeout(() => controller.abort(), timeoutMs) }
      let response: Response
      let payload: Uint8Array
      try {
        const query = encodeCompactContentQuery(logId, Array.isArray(hashes) ? hashes : [], contentOpts)
        // Cloudflare Workers' Request constructor rejects `cache: 'default'` (omitting `cache` uses default).
        const isWorkersRuntime = typeof navigator !== 'undefined' && navigator.userAgent === 'Cloudflare-Workers'
        response = await doFetch(`${base}/getContent?protocol=${CHRONOLOG_PROTOCOL}&${query}`, {
          method: 'GET',
          ...(isWorkersRuntime ? {} : { cache: 'default' }),
          signal: controller.signal,
        })
        alive()
        payload = await readBody(response, alive)
      } catch (err) {
        if (callerSignal?.aborted) throw callerSignal.reason ?? err
        if (controller.signal.aborted) throw new Error(`LOG_SERVICE_TIMEOUT: getContent was silent for over ${timeoutMs} ms`, { cause: err })
        throw err
      } finally {
        clearTimeout(timer)
        callerSignal?.removeEventListener('abort', onCallerAbort)
      }
      if (response.status === 429) {
        throw Object.assign(new Error('LOG_SERVICE_RATE_LIMITED: 429'), { status: 429, retryAfterMs: retryAfterMs(response.headers.get('retry-after')) ?? 0 })
      }
      const body = answerOf(response, payload)
      if (!response.ok || body.error !== undefined) throw serviceError(body.error, response.status)
      return body.result
    }
    const controller = new AbortController()
    let timer = setTimeout(() => controller.abort(), timeoutMs)
    const alive = (): void => { clearTimeout(timer); timer = setTimeout(() => controller.abort(), timeoutMs) }
    let response: Response
    let payload: Uint8Array
    try {
      const query = publicPull || publicColdBoot ? encodeLogWire(wireArgs) : ''
      const byGet = query !== '' && query.length <= 2048
      response = byGet
        ? await doFetch(`${base}/${method}?protocol=${CHRONOLOG_PROTOCOL}&a=${encodeURIComponent(query)}${publicPull && notice !== null ? `&s=${encodeURIComponent(`${notice}.${writes}`)}` : ''}`, { method: 'GET', cache: 'no-store', signal: controller.signal })
        : await doFetch(`${base}/${method}?protocol=${CHRONOLOG_PROTOCOL}`, {
          method: 'POST', cache: 'no-store',
          headers: { 'content-type': LOG_WIRE_TYPE },
          body: encodeLogValue(wireArgs) as BodyInit,
          signal: controller.signal,
        })
      alive()
      payload = await readBody(response, alive)
    } catch (err) {
      if (controller.signal.aborted) throw new Error(`LOG_SERVICE_TIMEOUT: ${method} was silent for over ${timeoutMs} ms`, { cause: err })
      throw err
    } finally {
      clearTimeout(timer)
    }
    if (response.status === 429) {
      // Capped: the wait holds every sync and signal of the session (`#retryAt`)
      throw Object.assign(new Error('LOG_SERVICE_RATE_LIMITED: 429'), { status: 429, retryAfterMs: retryAfterMs(response.headers.get('retry-after')) ?? 0 })
    }
    const body = answerOf(response, payload)
    if (!response.ok || body.error !== undefined) throw serviceError(body.error, response.status)
    return body.result
  }
  const methods = Object.fromEntries(LOG_SERVICE_METHODS.map(method => [method, (...args: unknown[]) => call(method, args)]))
  const fetchBlob: NonNullable<LogServiceApi['fetchBlob']> = async (logId, rootHash, blobOptions) => {
    const signal = blobOptions?.signal
    if (signal?.aborted) throw signal.reason ?? new DOMException('The operation was aborted.', 'AbortError')
    const query = encodeCompactBlobQuery(logId, rootHash, blobOptions)
    const isWorkersRuntime = typeof navigator !== 'undefined' && navigator.userAgent === 'Cloudflare-Workers'
    const response = await doFetch(`${base}/getBlob?protocol=${CHRONOLOG_PROTOCOL}&${query}`, {
      method: 'GET',
      ...(isWorkersRuntime ? {} : { cache: 'default' }),
      ...(signal !== undefined ? { signal } : {}),
    })
    if (response.status === 404 || response.status === 405 || response.status === 406) {
      await response.body?.cancel().catch(() => undefined)
      return null
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined)
      return null
    }
    return response
  }
  const at = new URL(base, globalThis.location?.href)
  const baseClient = { ...methods, address: at.origin, url: at.href, at: (url: string) => connectLogService(url, options), fetchBlob }
  const Socket = options?.signals === false ? undefined : (options?.signals ?? (globalThis as { WebSocket?: new (url: string, protocols?: string | string[]) => WebSocket }).WebSocket)
  if (Socket === undefined || !/^https?:/u.test(base)) return baseClient as unknown as LogServiceApi
  // The open signal streams. One the service answered (its first batch) carries this connection's
  // frames too (`{ relay, args }`, answered `{ relayed, result | error }`). There is no other way
  // to send one: a frame waits briefly for a stream (opening, or reopening after a drop), else fails
  const streams = new Set<SignalStream>()
  const answeredWaiters = new Set<() => void>()
  let relays = 0
  /** An answered stream of `logId`, waited for up to `SIGNAL_STREAM_WAIT_MS` (null: none came). */
  const streamFor = (logId: string): Promise<SignalStream | null> => {
    const find = () => [...streams].find(s => s.logId === logId && s.answered && s.ws.readyState === SOCKET_OPEN)
    const now = find()
    if (now !== undefined) return Promise.resolve(now)
    return new Promise(resolve => {
      const check = () => {
        const got = find()
        if (got === undefined) return
        clearTimeout(timer)
        answeredWaiters.delete(check)
        resolve(got)
      }
      const timer = setTimeout(() => { answeredWaiters.delete(check); resolve(null) }, Math.min(timeoutMs, SIGNAL_STREAM_WAIT_MS))
      answeredWaiters.add(check)
    })
  }
  const relaySignalFrame = async (logId: string, frame: Uint8Array, to: string | null = null, keys: readonly WholeKey[] = []): Promise<RelayReceipt> => {
    const args = [logId, frame, to, ...(keys.length === 0 ? [] : [keys])] as const
    const stream = await streamFor(logId)
    if (stream === null) throw new Error('SIGNAL_STREAM_UNAVAILABLE: no signal stream is open to send the frame on')
    return new Promise<RelayReceipt>((resolve, reject) => {
      const id = ++relays
      const timer = setTimeout(() => {
        stream.pending.delete(id)
        reject(new Error(`LOG_SERVICE_TIMEOUT: relaySignalFrame took over ${timeoutMs} ms`))
      }, timeoutMs)
      const done = (settle: () => void) => {
        clearTimeout(timer)
        stream.pending.delete(id)
        settle()
      }
      stream.pending.set(id, {
        answer: body => done(() => body.error !== undefined ? reject(serviceError(body.error)) : resolve(body.result as RelayReceipt)),
        // The stream closed before it answered: the frame may or may not have gone
        lost: () => done(() => reject(new Error('SIGNAL_STREAM_CLOSED: the signal stream closed before it answered the frame'))),
      })
      try {
        stream.ws.send(encodeLogWire({ relay: id, args }))
      } catch {
        stream.pending.get(id)?.lost()
      }
    })
  }
  const watchSignals: NonNullable<LogServiceApi['watchSignals']> = (request, onSignals, signal) =>
    new Promise<void>((resolve, reject) => {
      if (signal.aborted) return resolve()
      const ws = new Socket(`${base.replace(/^http/u, 'ws')}/signals?protocol=${CHRONOLOG_PROTOCOL}`, LOG_SIGNAL_PROTOCOL)
      let opened = false
      const stream: SignalStream = { logId: request.logId, ws, answered: false, pending: new Map() }
      streams.add(stream)
      const ended = () => {
        streams.delete(stream)
        for (const relay of [...stream.pending.values()]) relay.lost()
      }
      const stop = () => {
        ended()
        try {
          ws.close(1000, 'done')
        } catch {
          // Already closed
        }
        resolve()
      }
      signal.addEventListener('abort', stop, { once: true })
      ws.addEventListener('open', () => {
        opened = true
        ws.send(encodeLogWire(request))
      })
      ws.addEventListener('message', event => {
        try {
          const frame = decodeLogWire(String(event.data)) as { readonly error?: string; readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[]; readonly relayed?: unknown; readonly result?: unknown }
          if (typeof frame.relayed === 'number') {
            stream.pending.get(frame.relayed)?.answer(frame)
            return
          }
          if (frame.error !== undefined) {
            signal.removeEventListener('abort', stop)
            ended()
            ws.close(1000, 'refused')
            reject(new Error(frame.error))
            return
          }
          stream.answered = true
          for (const waiter of [...answeredWaiters]) waiter()
          heard(frame)
          onSignals(frame)
        } catch {
          // A malformed frame is skipped
        }
      })
      ws.addEventListener('close', event => {
        signal.removeEventListener('abort', stop)
        ended()
        if (event.code === PROTOCOL_MISMATCH_CLOSE) reject(Object.assign(new Error(`PROTOCOL_MISMATCH: this build speaks protocol ${CHRONOLOG_PROTOCOL} and no other`), { code: 'PROTOCOL_MISMATCH' }))
        else if (opened) resolve()
        else reject(new Error('SIGNAL_WATCH_UNAVAILABLE'))
      })
      ws.addEventListener('error', () => {
        // `close` follows
      })
    })
  return { ...baseClient, relaySignalFrame, watchSignals } as unknown as LogServiceApi
}

type RelayReceipt = { readonly ring: string; readonly seq: number }
interface SignalStream {
  readonly logId: string
  readonly ws: WebSocket
  /** The service answered the stream's signed request: it carries frames. */
  answered: boolean
  /** Frames sent on the stream and not answered yet, by relay id. */
  readonly pending: Map<number, { readonly answer: (body: { readonly result?: unknown; readonly error?: string }) => void; readonly lost: () => void }>
}
const SOCKET_OPEN = 1
/** How long a frame waits for an answered stream (one opening, as on a reload, or reopening after a drop) before it fails. */
const SIGNAL_STREAM_WAIT_MS = 5_000

/** The WebSocket subprotocol of a log service's pushed signal stream (`<base>/signals`). */
export const LOG_SIGNAL_PROTOCOL = 'chronolog-log-signals.v1'
export { LOG_OWNER_PROTOCOL, connectLogApplication, serveLogApplication, type ConnectLogApplicationOptions, type LogOwnerAccess, type LogOwnerPort, type RemoteLogApplication, type RemoteLogBranch, type RemoteLogOperation } from './log-owner.js'
// What a page's Worker or a native owner needs to open a log application session
export { preloadProcesses } from './log-session-derivations.js'
export { seedStandardModules, STANDARD_MODULE_IMPORTS, standardModulesIn, standardProgramStanding, type StandardProgramHost, type StandardProgramStanding } from '@chronolog/materializer/std-modules'
export { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
export { IndexedDbBytesStore } from '@chronolog/records/indexeddb-browser'
export { createBuiltinRuntime, fetchWasmModule, sqliteProvider, SQLITE_PROVIDER_ID, type CreateBuiltinRuntimeOptions, type SqliteProviderSource } from './builtin-providers.js'
export { machineProvider, machineImageContent, type MachineProviderOptions } from './machine-provider.js'
export { BuiltinRuntime, PROVIDED_BUILTINS, isProvidedBuiltin, type BuiltinProvider, type BuiltinProgress, type BuiltinLoadContext, type BuiltinContent, type BuiltinUse, type BuiltinTopicUse, type RuntimeLoadState, type RuntimeLoadPhase, type RuntimeLoadReason, type ProvidedBuiltin, type MachineBuiltinDriver } from '@chronolog/materializer/builtin-runtime'

export { evaluateLogAuthority } from './log-entries.js'
export { DEFAULT_SETTLEMENT, notaryPolicy, sharedPolicy, committeePolicy, type SettlementPolicy } from './log-anchors.js'
export { installStateTree } from '@chronolog/state-tree'
