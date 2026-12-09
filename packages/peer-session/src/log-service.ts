/**
 * A log service for hosting: one `LogService` over a `BytesStore` (SQLite in a Durable Object or
 * `node:sqlite` with `createSqlLogStorage`), which a restarted host opens and goes on with; an HTTP
 * handler that exposes `LOG_SERVICE_METHODS`; and a client that speaks to it. There is no second
 * implementation of any rule: a remote caller and an in-process caller both run `LogService`.
 */
import type { BytesStore, BytesStoreEntry } from '@chronolog/records'
import {
  LOG_SERVICE_METHODS,
  LogService,
  type LogPrincipalIdentity,
  type RelayedSignal,
  type LogServiceApi,
  type LogServiceMethod,
} from './log-session.js'

/** Chronolog's process-wide work counters (QuickJS, SQLite, CBOR, hashing), for diagnostics. */
export { perfCounters, resetPerfCounters } from '@chronolog/canonical'

export {
  LOG_SERVICE_METHODS,
  LogService,
  activateForeignImport,
  addGroupPseudonyms,
  admitPrincipal,
  confirmBadNotice,
  createLog,
  createLogIdentity,
  deriveLogPrincipal,
  familyRootOf,
  publishCheckpointClaim,
  // Checkpoints: a domain's settled state, so readers start from it instead of the genesis
  checkpointStateRoot,
  encodeCheckpointBundle,
  decodeCheckpointBundle,
  encodeCheckpointHeader,
  LOG_CHECKPOINT_FORMAT,
  type LogCheckpointHeader,
  type LogCheckpointBundle,
  type LogCheckpointBase,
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
  // Topics bound on-log to pinned modules, and the authority a participant folds itself
  LOG_SERVICE_CONTENT_BATCH_BYTES,
  // Handing a log to another sequencer
  createTakeover,
  signTakeover,
  transferLog,
  HANDOVER_FREEZE_MS,
  HANDOVER_PAGE_BYTES,
  // Giving a service that lost a log its history back
  restoreLog,
  RESTORE_PAGE_ENTRIES,
  RESTORE_PAGE_STATEMENTS,
  type LogHistorySource,
  type RestorePage,
  type RestoreProgress,
  type RestoreStep,
  type DomainLogGenesis,
  type LogPrincipalIdentity,
  type LogServiceApi,
  type LogServiceMethod,
  type RelayedSignal,
  LOG_CHANGED_SIGNAL,
  type LogExportPage,
  type TransferredCasNode,
  type SettledCommand,
} from './log-session.js'
export { ModulePrograms, createModuleProgram, DEFAULT_PROGRAM_BUILTINS, ProgramRejectedError, type ModuleProgram } from './log-programs.js'
export { LogAuthorityView, authorityGenesisAtEpoch, type AuthorityAt } from './log-authority-view.js'
export { LogSessionStore } from './log-session-store.js'
export { deriveRecoveryKeyring, recoveryMatchCode, RECOVERY_KEYRING_INFO, type RecoveryGuardianSpec } from './log-recovery.js'
export { LogApplicationSession, DEFAULT_CHECKPOINT_EVERY, DEFAULT_RECOVERY_DELAY_MS, type LogGuardians, type LogGuardiansSetup, type LogRecoveryRequest, type LogApplicationStatus, type LogHistoryPage, type LogSimulation, type LogContent, type LogInvitation, type LogJoin, type LogMember, type LogOperation, type LogSubmission, type OpenLogApplicationOptions } from './log-application.js'
export {
  effectiveRole,
  defaultJoinRoleOf,
  // Delegated roles: a Home's delegation view, and who it gives a role on a log
  delegationViewEntries,
  delegationViewRoot,
  parseDelegationViewEntries,
  delegatedMembers,
  type DelegatedMember,
  type DelegationGrant,
  groupAdmits,
  keyFingerprint,
  parseGroupPolicy,
  parseBranchPolicy,
  type GroupPolicy,
  type BranchPolicy,
  type AuthorityAssertion,
  // Writes without joining, bans and withdrawals
  DEFAULT_GUEST_LIMITS,
  MAX_WITHDRAW_FACTS,
  accountBanSubject,
  credentialOf,
  credentialPart,
  guestLimitsOf,
  guestStanding,
  parseGuestWrites,
  type GuestLimits,
  type GuestWritesRegister,
  // How much settled history the service keeps
  DEFAULT_HISTORY_RETENTION,
  historyRetentionOf,
  parseHistoryRetention,
  type HistoryRetention,
  sequencerChainOf,
  signHostRequest,
  statementInChain,
  type SequencerChain,
  type SequencerTakeover,
  type SequencerTakeoverClause,
  type SignedHostRequest,
} from './datalog-authority.js'
export { decodeLogWire, encodeLogWire } from './log-wire.js'
import { decodeLogWire, encodeLogWire } from './log-wire.js'

// ---------------------------------------------------------------------------
// Host
// ---------------------------------------------------------------------------

/** A hosted log service: the service, and one entry point for remote calls (`createLogServiceHandler`). */
export interface LogServiceHost extends LogServiceApi {
  /** The service itself, for its operator methods (`issueJoinAttestation`, `exportLog`, `adoptLog`, retention). */
  readonly service: LogService
  /** Run one of `LOG_SERVICE_METHODS`. */
  call(method: LogServiceMethod, args: readonly unknown[]): Promise<unknown>
}

/**
 * Host a log service over `store`. Everything the service knows is in the store, written as each
 * call commits, so a host opened again over the same store (a Durable Object woken from storage, a
 * restarted process) goes on at once: each log's head records load when it is first used.
 */
export function openLogServiceHost(options: {
  readonly identity: LogPrincipalIdentity
  readonly store: BytesStore
  readonly now?: () => number
  /** Accounts the service no longer serves on a log (see `LogService`'s `suspendedAccount`). */
  readonly suspendedAccount?: (logId: string, accountId: string) => boolean
}): LogServiceHost {
  const service = new LogService({
    identity: options.identity,
    store: options.store,
    ...(options.now ? { now: options.now } : {}),
    ...(options.suspendedAccount ? { suspendedAccount: options.suspendedAccount } : {}),
  })
  const call = async (method: LogServiceMethod, args: readonly unknown[]): Promise<unknown> => {
    if (!LOG_SERVICE_METHODS.includes(method)) throw new Error(`LOG_METHOD_UNKNOWN: ${String(method)}`)
    const fn = service[method] as (...a: unknown[]) => unknown
    return await fn.apply(service, [...args])
  }
  const api = Object.fromEntries(LOG_SERVICE_METHODS.map(method => [method, (...args: unknown[]) => call(method, args)])) as unknown as LogServiceApi
  return Object.assign(api, { service, call })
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
          if (!same(get(condition.key), condition.expected)) return false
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
    async *iteratePrefix(prefix: string, options?: { readonly after?: string }) {
      const end = prefix === '' ? null : prefixEnd(prefix)
      let after: string | null = options?.after ?? null
      for (;;) {
        const rows = sql.all(
          `SELECT k, v FROM log_store WHERE k >= ?${after === null ? '' : ' AND k > ?'}${end === null ? '' : ' AND k < ?'} ORDER BY k LIMIT ${ITERATE_PAGE}`,
          [prefix, ...(after === null ? [] : [after]), ...(end === null ? [] : [end])],
        )
        for (const row of rows) yield { key: String(row['k']), value: sqlBytes(row['v']) }
        if (rows.length < ITERATE_PAGE) return
        after = String(rows[rows.length - 1]!['k'])
      }
    },
  }
  return store
}

// ---------------------------------------------------------------------------
// HTTP
// ---------------------------------------------------------------------------

/** Largest request body the handler reads (4 MiB). */
export const LOG_SERVICE_MAX_BODY_BYTES = 4 * 1024 * 1024


async function readBoundedText(request: Request, maxBytes: number): Promise<string | null> {
  const body = request.body
  if (body === null) return ''
  const reader = body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      total += value.byteLength
      if (total > maxBytes) {
        try {
          await reader.cancel()
        } catch {
          // ignore stream cancel errors after rejecting oversize body
        }
        return null
      }
      chunks.push(value)
    }
  } finally {
    reader.releaseLock()
  }
  const merged = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    merged.set(chunk, offset)
    offset += chunk.byteLength
  }
  return new TextDecoder().decode(merged)
}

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
  const defaultMaxBody = options?.maxBodyBytes ?? LOG_SERVICE_MAX_BODY_BYTES
  const reply = (status: number, body: unknown): Response =>
    new Response(encodeLogWire(body), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' } })
  return async request => {
    const path = new URL(request.url).pathname
    if (path !== prefix && !path.startsWith(`${prefix}/`)) return null
    const method = path.slice(prefix.length + 1)
    if (!allowed.has(method)) return reply(404, { error: `LOG_METHOD_UNKNOWN: ${method}` })
    if (request.method !== 'POST') return reply(405, { error: 'LOG_METHOD_NOT_ALLOWED: use POST' })
    const maxBody = defaultMaxBody
    const declaredHeader = request.headers.get('content-length')
    if (declaredHeader !== null) {
      const declared = Number(declaredHeader)
      if (!Number.isFinite(declared) || declared < 0 || declared > maxBody) return reply(413, { error: 'LOG_BODY_TOO_LARGE' })
    }
    const text = await readBoundedText(request, maxBody)
    if (text === null) return reply(413, { error: 'LOG_BODY_TOO_LARGE' })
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
  options?: {
    readonly fetch?: (input: string, init: RequestInit) => Promise<Response>
    /**
     * Open pushed signal streams at `<base>/signals` (a WebSocket; the default when the realm has
     * one). `false`: sessions long-poll `pollSignals` instead.
     */
    readonly webSocket?: false | (new (url: string, protocols?: string | string[]) => WebSocket)
    /**
     * How long one call may take before it fails with `LOG_SERVICE_TIMEOUT` (default 60 s; a
     * long poll gets its wait on top). A dropped connection then fails the sync that made it,
     * and the next sync tries again, instead of stalling every later one behind it.
     */
    readonly timeoutMs?: number
  },
): LogServiceApi {
  const base = baseUrl.replace(/\/$/u, '')
  const doFetch = options?.fetch ?? ((input: string, init: RequestInit) => fetch(input, init))
  const timeoutMs = options?.timeoutMs ?? 60_000
  const call = async (method: LogServiceMethod, args: readonly unknown[]): Promise<unknown> => {
    let trimmed = args.length
    while (trimmed > 0 && args[trimmed - 1] === undefined) trimmed--
    const waitMs = method === 'pollSignals' ? Number((args[0] as { body?: { waitMs?: unknown } } | undefined)?.body?.waitMs ?? 0) : 0
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), timeoutMs + (Number.isFinite(waitMs) && waitMs > 0 ? waitMs : 0))
    let response: Response
    let text: string
    try {
      response = await doFetch(`${base}/${method}`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: encodeLogWire(args.slice(0, trimmed)),
        signal: controller.signal,
      })
      text = await response.text()
    } catch (err) {
      if (controller.signal.aborted) throw new Error(`LOG_SERVICE_TIMEOUT: ${method} took over ${timeoutMs} ms`, { cause: err })
      throw err
    } finally {
      clearTimeout(timer)
    }
    let body: { readonly result?: unknown; readonly error?: string }
    try {
      body = decodeLogWire(text) as typeof body
    } catch {
      throw new Error(`LOG_SERVICE_UNREACHABLE: ${response.status} ${text.slice(0, 200)}`)
    }
    if (!response.ok || body.error !== undefined) throw new Error(body.error ?? `LOG_SERVICE_ERROR: ${response.status}`)
    return body.result
  }
  const methods = Object.fromEntries(LOG_SERVICE_METHODS.map(method => [method, (...args: unknown[]) => call(method, args)]))
  const Socket = options?.webSocket === false ? undefined : (options?.webSocket ?? (globalThis as { WebSocket?: new (url: string, protocols?: string | string[]) => WebSocket }).WebSocket)
  if (Socket === undefined || !/^https?:/u.test(base)) return methods as unknown as LogServiceApi
  const watchSignals: NonNullable<LogServiceApi['watchSignals']> = (request, onSignals, signal) =>
    new Promise<void>((resolve, reject) => {
      if (signal.aborted) return resolve()
      const ws = new Socket(`${base.replace(/^http/u, 'ws')}/signals`, LOG_SIGNAL_PROTOCOL)
      let opened = false
      const stop = () => {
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
          const frame = decodeLogWire(String(event.data)) as { readonly error?: string; readonly ring: string; readonly cursor: number; readonly signals: readonly RelayedSignal[] }
          if (frame.error !== undefined) {
            signal.removeEventListener('abort', stop)
            ws.close(1000, 'refused')
            reject(new Error(frame.error))
            return
          }
          onSignals(frame)
        } catch {
          // A malformed frame is skipped
        }
      })
      ws.addEventListener('close', () => {
        signal.removeEventListener('abort', stop)
        if (opened) resolve()
        else reject(new Error('SIGNAL_WATCH_UNAVAILABLE'))
      })
      ws.addEventListener('error', () => {
        // `close` follows
      })
    })
  return { ...methods, watchSignals } as unknown as LogServiceApi
}

/** The WebSocket subprotocol of a log service's pushed signal stream (`<base>/signals`). */
export const LOG_SIGNAL_PROTOCOL = 'chronolog-log-signals.v1'
export { LOG_OWNER_PROTOCOL, connectLogApplication, serveLogApplication, type LogOwnerAccess, type LogOwnerPort, type RemoteLogApplication, type RemoteLogOperation } from './log-owner.js'
// What a page's Worker or a native owner needs to open a log application session
export { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
export { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
export { IndexedDbBytesStore } from '@chronolog/records/indexeddb-browser'
export { createSqliteCasDriver } from 'chronolog-db'
