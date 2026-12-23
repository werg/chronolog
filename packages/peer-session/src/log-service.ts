/**
 * A log service for hosting: one `LogService` over a `BytesStore` (SQLite in a Durable Object or
 * `node:sqlite` with `createSqlLogStorage`), which a restarted host opens and goes on with; an HTTP
 * handler that exposes `LOG_SERVICE_METHODS`; and a client that speaks to it. There is no second
 * implementation of any rule: a remote caller and an in-process caller both run `LogService`.
 */
import { assertKnownOptions, bytesToBase64, bytesToHex, hexToBytes, optionKeys } from '@chronolog/canonical'
import {
  CAS_BLOB_ENCODING_HEADER,
  CAS_PACK_MAGIC,
  CAS_PACK_MEDIA_TYPE,
  decodeCasNode,
  encodeCasPackEnd,
  encodeCasPackFrame,
  MERKLE_FANOUT,
  plainCasTransferBody,
  tryDecodeBlobTreeNode,
  tryDecodeMerklePageManifest,
  type BytesStore,
  type BytesStoreEntry,
} from '@chronolog/records'
import { decodeKernelCbor, encodeKernelCbor, verifyEnvelopeOuter, verifySignedFact, type EncryptedFactEnvelope, type SignedFact } from '@chronolog/kernel'
import { CHRONOLOG_PROTOCOL, PROTOCOL_MISMATCH_CLOSE, protocolMismatch } from '@chronolog/protocol'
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
  type SharedContentSource,
} from './log-session.js'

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
export { perfCounters, resetPerfCounters } from '@chronolog/canonical'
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
  composeSharedContentSources,
  parentLogSharedContentSource,
  createLogAuthorityCache,
  activateForeignImport,
  addGroupPseudonyms,
  admitPrincipal,
  createLog,
  createLogIdentity,
  deriveLogPrincipal,
  familyRootOf,
  publishCheckpointClaim,
  publishExportedView,
  buildLogGenesis,
  // Checkpoints: a domain's settled state, so readers start from it instead of the genesis
  checkpointStateRoot,
  encodeCheckpointBundle,
  decodeCheckpointBundle,
  encodeCheckpointHeader,
  LOG_CHECKPOINT_FORMAT,
  type LogCheckpointHeader,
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
  restoreLog,
  RESTORE_PAGE_ENTRIES,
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
  type TransferredCasNode,
  type SettledCommand,
} from './log-session.js'
export { ModulePrograms, createModuleProgram, DEFAULT_PROGRAM_BUILTINS, isDeterministicSandboxCode, startPrograms, type ModuleProgram, type NamedProgram } from './log-programs.js'
export { FoldInterruptedError, ProgramRejectedError, type FoldInterruption, type FoldInterruptionReason } from '@chronolog/kernel'
export { LogAuthorityView, type AuthorityAt } from './log-authority-view.js'
export { LogSessionStore } from './log-session-store.js'
export { deriveRecoveryKeyring, recoveryMatchCode, RECOVERY_KEYRING_INFO, type RecoveryGuardianSpec } from './log-recovery.js'
export { LogApplicationSession, DEFAULT_CHECKPOINT_EVERY, DEFAULT_RECOVERY_DELAY_MS, type LogGuardians, type LogGuardiansSetup, type LogRecoveryRequest, type LogApplicationStatus, type LogHistoryCommand, type LogHistoryPage, type LogSimulation, type LogContent, type LogContentGetOptions, type LogInvitation, type LogMember, type KeyringEnrollment, type LogOperation, type LogSubmission, type OpenLogApplicationOptions } from './log-application.js'
export {
  // Grants: what a principal holds where (docs/AUTHORITY_MODEL.md)
  capable,
  membersOf,
  isMember,
  deviceSubjectOf,
  opensWrites,
  // Delegated grants: a Home's delegation view, and what it gives on a log
  delegationViewEntries,
  delegationViewRoot,
  parseDelegationViewEntries,
  delegatedGrants,
  type DelegationGrant,
  groupAdmits,
  keyFingerprint,
  parseBranchPolicy,
  type BranchPolicy,
  type AuthorityAssertion,
  // Writes without joining, bans and withdrawals
  DEFAULT_GUEST_LIMITS,
  MAX_WITHDRAW_FACTS,
  accountBanSubject,
  canDecideDerivation,
  credentialOf,
  credentialPart,
  guestLimitsOf,
  guestStanding,
  parseGuestLimits,
  type GuestLimits,
  // How much settled history the service keeps
  DEFAULT_HISTORY_RETENTION,
  historyRetentionOf,
  parseHistoryRetention,
  type HistoryRetention,
  signHostRequest,
  type SignedHostRequest,
} from './datalog-authority.js'
export { decodeLogWire, encodeLogWire } from './log-wire.js'
import { decodeLogWire, encodeLogWire } from './log-wire.js'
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
   * the frames its streams carry).
   */
  call(method: LogServiceMethod | 'relaySignalFrame', args: readonly unknown[]): Promise<unknown>
  readonly relaySignalFrame: NonNullable<LogServiceApi['relaySignalFrame']>
  /** In process: the service's own signal stream (`LogService.watchSignals`). */
  readonly watchSignals: NonNullable<LogServiceApi['watchSignals']>
}

const OPEN_LOG_SERVICE_HOST_OPTIONS = optionKeys<Parameters<typeof openLogServiceHost>[0]>()([
  'identity', 'store', 'now', 'origins', 'suspendedAccount', 'batchWindowMs', 'prefetch', 'autoAnchor', 'sharedContent', 'authorityCache',
])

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
  /** Sign anchors for logs whose settlement policy names this service's key, as they change (default true). */
  readonly autoAnchor?: boolean
  /** Public content shared by the logs of this host, read through (see `LogService`'s `sharedContent`). */
  readonly sharedContent?: SharedContentSource
  /** Optional isolate-scoped cache of immutable `(logId, authorityVersion)` authority snapshots. */
  readonly authorityCache?: LogAuthorityCache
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
    ...(options.autoAnchor !== undefined ? { autoAnchor: options.autoAnchor } : {}),
    ...(options.sharedContent !== undefined ? { sharedContent: options.sharedContent } : {}),
    ...(options.authorityCache !== undefined ? { authorityCache: options.authorityCache } : {}),
  })
  const call = async (method: LogServiceMethod | 'relaySignalFrame', args: readonly unknown[]): Promise<unknown> => {
    if (method !== 'relaySignalFrame' && !LOG_SERVICE_METHODS.includes(method)) throw new Error(`LOG_METHOD_UNKNOWN: ${String(method)}`)
    const fn = service[method] as (...a: unknown[]) => unknown
    return await fn.apply(service, [...args])
  }
  const api = Object.fromEntries(LOG_SERVICE_METHODS.map(method => [method, (...args: unknown[]) => call(method, args)])) as unknown as LogServiceApi
  // In process, the service's own stream (a host serving sockets pushes from `service.signalListener`)
  const watchSignals: LogServiceHost['watchSignals'] = (request, onSignals, signal) => service.watchSignals(request, onSignals, signal)
  const relaySignalFrame: LogServiceHost['relaySignalFrame'] = (logId, frame, to = null) => service.relaySignalFrame(logId, frame, to)
  return Object.assign(api, { address: service.address, service, call, relaySignalFrame, watchSignals })
}

// ---------------------------------------------------------------------------
// Edge checks: signatures checked by a stateless tier in front of the service
// ---------------------------------------------------------------------------

/**
 * Check the signatures of a call's facts ahead of the service, in a stateless tier in front of it
 * (an edge Worker before a page's Durable Object), and return receipts for the ones that verified.
 * The service's tier takes them (`acceptLogCallReceipts`) and does not check those signatures again;
 * every other rule it still checks itself. Only calls that carry facts are looked at
 * (`submitEntry`, `submitEntries`, `submitTogether`, `submitAuthorityFact`), and nothing at all when the call carries
 * more than `maxSignatures` signatures (default 1: one ML-DSA-65 check is about 4 ms of CPU, and an
 * edge tier may have a small CPU budget per request), so a large batch goes to the service unchecked.
 */
export function edgeCheckLogCall(method: string, args: readonly unknown[], options?: { readonly maxSignatures?: number }): readonly string[] {
  const max = options?.maxSignatures ?? 1
  const facts: SignedFact[] = []
  const envelopes: EncryptedFactEnvelope[] = []
  const item = (x: unknown) => {
    if (x === null || typeof x !== 'object') return
    const { publicFact, encryptedEnvelope } = x as { publicFact?: SignedFact; encryptedEnvelope?: EncryptedFactEnvelope }
    if (publicFact !== undefined) facts.push(publicFact)
    if (encryptedEnvelope !== undefined) envelopes.push(encryptedEnvelope)
  }
  if (method === 'submitEntry') item(args[1])
  else if (method === 'submitEntries' || method === 'submitTogether') {
    const items = (args[1] as Record<string, unknown> | undefined)?.[method === 'submitEntries' ? 'items' : 'entries']
    if (!Array.isArray(items)) return []
    for (const x of items) item(x)
  } else if (method === 'submitAuthorityFact') {
    if (args[1] !== null && typeof args[1] === 'object') facts.push(args[1] as SignedFact)
  } else return []
  const count = facts.length + envelopes.length
  if (count === 0 || count > max) return []
  return collectMLDSA65Receipts(() => {
    try {
      for (const f of facts) verifySignedFact(f)
      // The service decides which mailbox keys it lists; a receipt only says the tag verified
      for (const e of envelopes) verifyEnvelopeOuter(e, () => true)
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

/** Default request limit, except for individually bounded CAS uploads. */
export const LOG_SERVICE_MAX_BODY_BYTES = 4 * 1024 * 1024


async function readBoundedBytes(request: Request, maxBytes: number): Promise<Uint8Array | null> {
  const body = request.body
  if (body === null) return new Uint8Array(0)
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
  if (chunks.length === 1) return chunks[0]!
  const merged = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    merged.set(chunk, offset)
    offset += chunk.byteLength
  }
  return merged
}

/** Max SHA-256 hashes per compact GET `/getContent` request (~2.9 KiB URL, 100% cacheable at edge & browser). */
export const CONTENT_GET_MAX_HASHES = 64
const HEX32_RE = /^[0-9a-f]{64}$/u
const B64U32_RE = /^[A-Za-z0-9_-]{43}$/u

function hexToB64u(hex: string): string {
  return bytesToBase64(hexToBytes(hex)).replace(/\+/gu, '-').replace(/\//gu, '_').replace(/=+$/u, '')
}

function b64uToHex(b64u: string): string | null {
  if (!B64U32_RE.test(b64u)) return null
  const raw = atob(`${b64u.replace(/-/gu, '+').replace(/_/gu, '/')}=`)
  if (raw.length !== 32) return null
  const bytes = new Uint8Array(32)
  for (let i = 0; i < 32; i++) bytes[i] = raw.charCodeAt(i)
  return bytesToHex(bytes)
}

/**
 * Encode compact `GET /getContent` query string (`l=<logId>&h=<b64u1>,<b64u2>[&e=deflate-raw][&c=1]`).
 * Base64url 43-char hashes fit ~64 hashes in < 3 KiB, staying 100% GET-cacheable at browser + CDN.
 */
export function encodeCompactContentQuery(
  logId: string,
  hashes: readonly string[],
  options?: { readonly encodings?: readonly string[]; readonly closure?: boolean },
): string {
  const params = new URLSearchParams()
  params.set('l', logId)
  if (hashes.length > 0) {
    params.set('h', hashes.map(h => (HEX32_RE.test(h) ? hexToB64u(h) : h)).join(','))
  }
  if (options?.encodings !== undefined && options.encodings.length > 0) {
    params.set('e', options.encodings.join(','))
  }
  if (options?.closure === true) params.set('c', '1')
  return params.toString()
}

/** Decode compact `GET /getContent` query string into `getContent(logId, hashes, options?)` arguments. */
export function decodeCompactContentQuery(
  url: URL,
): [string, string[]] | [string, string[], { readonly encodings?: string[]; readonly closure?: boolean }] | null {
  for (const key of url.searchParams.keys()) {
    if (key !== 'l' && key !== 'h' && key !== 'e' && key !== 'c' && key !== 'protocol') return null
  }
  const logId = url.searchParams.get('l')
  if (logId === null || logId.length === 0 || logId.length > 256) return null
  const rawH = url.searchParams.get('h')
  const hashes: string[] = []
  if (rawH !== null && rawH.length > 0) {
    const parts = rawH.split(',')
    if (parts.length > 256) return null
    for (const part of parts) {
      const hex = b64uToHex(part)
      if (hex !== null) hashes.push(hex)
      else if (part.length > 0 && part.length <= 128) hashes.push(part)
      else return null
    }
  }
  const rawE = url.searchParams.get('e')
  const rawC = url.searchParams.get('c')
  if (rawC !== null && rawC !== '1' && rawC !== '0') return null
  const options: { encodings?: string[]; closure?: boolean } = {}
  if (rawE !== null && rawE.length > 0) options.encodings = rawE.split(',')
  if (rawC === '1') options.closure = true
  return Object.keys(options).length > 0 ? [logId, hashes, options] : [logId, hashes]
}

export type CompactBlobMediaType = 'wasm' | 'octet-stream' | 'pack'
export type CompactBlobEncoding = 'gzip'

/**
 * Encode compact `GET /getBlob` query string (`l=<logId>&h=<b64uRootHash>[&t=wasm|pack][&e=gzip]`).
 * Streams a public CAS leaf, `chronolog-blob/v1` DAG, `MerklePageFile` image, or `CLPK` v1 CAS
 * subgraph pack as one immutable HTTP response.
 */
export function encodeCompactBlobQuery(
  logId: string,
  rootHash: string,
  options?: { readonly mediaType?: CompactBlobMediaType; readonly encoding?: CompactBlobEncoding },
): string {
  const params = new URLSearchParams()
  params.set('l', logId)
  params.set('h', HEX32_RE.test(rootHash) ? hexToB64u(rootHash) : rootHash)
  if (options?.mediaType === 'wasm' || options?.mediaType === 'pack') params.set('t', options.mediaType)
  if (options?.encoding === 'gzip') params.set('e', 'gzip')
  return params.toString()
}

/** Decode compact `GET /getBlob` query string into `{ logId, hash, mediaType, encoding }`. */
export function decodeCompactBlobQuery(
  url: URL,
): {
  readonly logId: string
  readonly hash: string
  readonly mediaType: CompactBlobMediaType
  readonly encoding?: CompactBlobEncoding
} | null {
  for (const key of url.searchParams.keys()) {
    if (key !== 'l' && key !== 'h' && key !== 't' && key !== 'e' && key !== 'protocol') return null
  }
  const logId = url.searchParams.get('l')
  if (logId === null || logId.length === 0 || logId.length > 256) return null
  const rawH = url.searchParams.get('h')
  if (rawH === null || rawH.length === 0) return null
  const hash = b64uToHex(rawH) ?? (HEX32_RE.test(rawH) ? rawH : null)
  if (hash === null) return null
  const rawT = url.searchParams.get('t')
  if (rawT !== null && rawT !== 'wasm' && rawT !== 'octet-stream' && rawT !== 'pack') return null
  const rawE = url.searchParams.get('e')
  if (rawE !== null && rawE !== 'gzip') return null
  const mediaType: CompactBlobMediaType = rawT === 'wasm' ? 'wasm' : rawT === 'pack' ? 'pack' : 'octet-stream'
  return rawE === 'gzip' ? { logId, hash, mediaType, encoding: 'gzip' } : { logId, hash, mediaType }
}

function reply(status: number, body: unknown, cache = 'no-store'): Response {
  return new Response(encodeLogWire(body), { status, headers: { 'content-type': 'application/json', 'cache-control': cache } })
}

/** `createLogServiceHandler(host, options)`. An unknown key is refused (`OPTION_UNKNOWN:<key>`). */
export interface LogServiceHandlerOptions {
  readonly prefix?: string
  /** The methods to serve (default `LOG_SERVICE_METHODS`); a host may withhold `openLog`, say. */
  readonly methods?: readonly LogServiceMethod[]
  readonly maxBodyBytes?: number
  /** Maximum uncompressed bytes emitted in one `GET /getBlob?...&t=pack` stream before `PACK_PARTIAL` (default 64 MiB). */
  readonly maxStreamPackBytes?: number
  /** Maximum CAS nodes emitted in one `GET /getBlob?...&t=pack` stream before `PACK_PARTIAL` (default 32,768). */
  readonly maxStreamPackNodes?: number
}

/** Calls sent as CBOR, since they may carry content. */
const CARRIES_CONTENT: ReadonlySet<string> = new Set(['putContent', 'submitEntries', 'submitTogether'])

const LOG_SERVICE_HANDLER_OPTIONS = optionKeys<LogServiceHandlerOptions>()(['prefix', 'methods', 'maxBodyBytes', 'maxStreamPackBytes', 'maxStreamPackNodes'])

/**
 * Serve `POST {prefix}/{method}` for each allowed method: CBOR binary (`application/cbor`) for
 * `putContent` (required), `submitEntries` and `submitTogether`, wire JSON otherwise. `getContent` is compact `GET`-only
 * (`Accept: application/cbor`, immutable edge/browser cacheable); public `pullAfter` also accepts `GET`.
 * Every request names its protocol (`?protocol=<CHRONOLOG_PROTOCOL>`); another one is answered 409 `PROTOCOL_MISMATCH`.
 * Unmatched paths return `null`.
 */
export function createLogServiceHandler(
  host: { call(method: LogServiceMethod, args: readonly unknown[]): Promise<unknown> },
  options?: LogServiceHandlerOptions,
): (request: Request) => Promise<Response | null> {
  assertKnownOptions(options, LOG_SERVICE_HANDLER_OPTIONS, 'createLogServiceHandler')
  const prefix = (options?.prefix ?? '/log').replace(/\/$/u, '')
  const allowed = new Set<string>(options?.methods ?? LOG_SERVICE_METHODS)
  return async request => {
    const { pathname: path, searchParams } = new URL(request.url)
    if (path !== prefix && !path.startsWith(`${prefix}/`)) return null
    // Before anything is read: what another protocol means by its bytes nobody here knows
    const mismatch = protocolMismatch(searchParams.get('protocol'))
    if (mismatch !== null) return reply(409, { error: mismatch.message })
    const method = path.slice(prefix.length + 1)
    if (method === 'getBlob' && allowed.has('getContent')) {
      if (request.method !== 'GET') return reply(405, { error: 'LOG_METHOD_NOT_ALLOWED: getBlob uses GET' })
      return blobByGet(host, request, options)
    }
    if (!allowed.has(method)) return reply(404, { error: `LOG_METHOD_UNKNOWN: ${method}` })
    if (method === 'getContent') {
      if (request.method !== 'GET') return reply(405, { error: 'LOG_METHOD_NOT_ALLOWED: getContent uses GET' })
      if (!request.headers.get('accept')?.includes('application/cbor')) {
        return reply(406, { error: 'LOG_CONTENT_CBOR_REQUIRED: getContent answers in CBOR only; send Accept: application/cbor' })
      }
      return contentByGet(host, request)
    }
    if (request.method === 'GET' && method === 'pullAfter') return pullByGet(host, new URL(request.url))
    if (request.method === 'GET' && method === 'boot') return bootByGet(host, new URL(request.url))
    if (request.method !== 'POST') return reply(405, { error: 'LOG_METHOD_NOT_ALLOWED: use POST' })
    const contentType = request.headers.get('content-type') ?? ''
    const isCbor = contentType.toLowerCase().includes('application/cbor')
    if (method === 'putContent' && !isCbor) {
      return reply(415, { error: 'LOG_CONTENT_CBOR_REQUIRED: putContent requires Content-Type: application/cbor' })
    }
    // Allow one 4 MiB node, its link envelope, and signed root list (or the content sent with entries).
    // Explicit deployment limits still take precedence for every method.
    const maxBody = options?.maxBodyBytes ?? (CARRIES_CONTENT.has(method) || method === 'openLog' ? 6 * 1024 * 1024 : LOG_SERVICE_MAX_BODY_BYTES)
    const declaredHeader = request.headers.get('content-length')
    if (declaredHeader !== null) {
      const declared = Number(declaredHeader)
      if (!Number.isFinite(declared) || declared < 0 || declared > maxBody) return reply(413, { error: 'LOG_BODY_TOO_LARGE' })
    }
    const bytes = await readBoundedBytes(request, maxBody)
    if (bytes === null) return reply(413, { error: 'LOG_BODY_TOO_LARGE' })
    let args: unknown
    try {
      if (isCbor) {
        args = bytes.byteLength === 0 ? [] : decodeKernelCbor(bytes, { maxBytes: maxBody, maxBlobBytes: maxBody })
      } else {
        const text = bytes.byteLength === 0 ? '' : new TextDecoder().decode(bytes)
        args = text === '' ? [] : decodeLogWire(text)
      }
    } catch {
      return reply(400, { error: isCbor ? 'LOG_WIRE_MALFORMED: the body is not valid CBOR' : 'LOG_WIRE_MALFORMED: the body is not wire JSON' })
    }
    if (!Array.isArray(args)) return reply(400, { error: 'LOG_WIRE_MALFORMED: the body must be an argument list' })
    try {
      const result = await host.call(method as LogServiceMethod, args)
      return reply(200, { result })
    } catch (err) {
      return reply(400, { error: err instanceof Error ? err.message : String(err) })
    }
  }
}

/** How long a cache may keep an unsigned public cold-start `boot` answer (writes invalidate at edge; clients pull tail after boot). */
export const BOOT_CACHE_PUBLIC_SECONDS = 300
/** How long a cache may keep a public pull's page whose entries are all settled (`more`). */
export const PULL_CACHE_SETTLED_SECONDS = 300
/** How long a cache may keep a public pull's last page, when the pull names the notice it follows. */
export const PULL_CACHE_TAIL_SECONDS = 30
/** Public content is addressed by hash; a missing node can still be published later. */
export const CONTENT_CACHE_IMMUTABLE_SECONDS = 31_536_000
const IMMUTABLE_CACHE = `public, max-age=${CONTENT_CACHE_IMMUTABLE_SECONDS}, immutable`

function getArguments(url: URL): unknown {
  try {
    const a = url.searchParams.get('a')
    return a === null || a.length > 4096 ? null : decodeLogWire(a)
  } catch {
    return null
  }
}

/** A `getContent` answer: CBOR, the only encoding it has (a request without `Accept: application/cbor` is refused first). */
function contentReply(result: unknown, cache = 'no-store'): Response {
  return new Response(encodeKernelCbor({ result }) as BodyInit, {
    headers: { 'content-type': 'application/cbor', 'cache-control': cache, vary: 'Accept' },
  })
}

async function contentByGet(host: Pick<LogServiceHost, 'call'>, request: Request): Promise<Response> {
  const args = decodeCompactContentQuery(new URL(request.url))
  if (args === null) return reply(400, { error: 'LOG_WIRE_MALFORMED: GET getContent requires compact query parameters l and h' })
  try {
    const result = await host.call('getContent', args) as Awaited<ReturnType<LogServiceApi['getContent']>>
    // A byte-limited prefix is immutable too: omitted hashes are requested separately, not absent.
    const cache = Array.isArray(result.absent) && result.absent.length === 0 && Array.isArray(result.nodes) && result.nodes.length > 0
      ? IMMUTABLE_CACHE : 'no-store'
    return contentReply(result, cache)
  } catch (err) {
    return reply(400, { error: err instanceof Error ? err.message : String(err) })
  }
}

const MAX_STREAM_BLOB_BYTES = 128 * 1024 * 1024
const DEFAULT_MAX_STREAM_PACK_BYTES = 64 * 1024 * 1024
const DEFAULT_MAX_STREAM_PACK_NODES = 32_768
const PACK_BFS_BATCH = 64
const BLOB_LEAF_BATCH = 8
const MERKLE_LEAF_BATCH = 256
const MERKLE_INTERIOR_BATCH = 16
const MERKLE_ZERO_HASH = '0'.repeat(64)
const MERKLE_ZERO_CHUNK = new Uint8Array(65_536)

type MerkleStackItem =
  | { readonly kind: 'node'; readonly hash: string; readonly depth: number; readonly pageCount: number }
  | { readonly kind: 'zero'; readonly pages: number }

function blobStreamResponse(
  stream: ReadableStream<Uint8Array>,
  contentType: string,
  wantGzip: boolean,
  rawContentLength?: number,
): Response {
  if (wantGzip && typeof CompressionStream === 'function') {
    const compressed = stream.pipeThrough(new CompressionStream('gzip') as unknown as TransformStream<Uint8Array, Uint8Array>)
    return new Response(compressed, {
      status: 200,
      headers: {
        'content-type': contentType,
        [CAS_BLOB_ENCODING_HEADER]: 'gzip',
        'cache-control': IMMUTABLE_CACHE,
      },
    })
  }
  return new Response(stream, {
    status: 200,
    headers: {
      'content-type': contentType,
      ...(rawContentLength !== undefined ? { 'content-length': String(rawContentLength) } : {}),
      'cache-control': IMMUTABLE_CACHE,
    },
  })
}

async function blobByGet(
  host: Pick<LogServiceHost, 'call'>,
  request: Request,
  handlerOptions?: Pick<LogServiceHandlerOptions, 'maxStreamPackBytes' | 'maxStreamPackNodes'>,
): Promise<Response> {
  const parsed = decodeCompactBlobQuery(new URL(request.url))
  if (parsed === null) return reply(400, { error: 'LOG_WIRE_MALFORMED: GET getBlob requires compact query parameters l and h' })
  const { logId, hash, mediaType, encoding } = parsed
  const wantGzip = encoding === 'gzip'
  const contentType = mediaType === 'wasm'
    ? 'application/wasm'
    : mediaType === 'pack'
      ? CAS_PACK_MEDIA_TYPE
      : 'application/octet-stream'
  const loadNodes = async (hashes: readonly string[]): Promise<Map<string, { readonly bytes: Uint8Array; readonly links: readonly string[]; readonly encoded: Uint8Array }>> => {
    const unique = [...new Set(hashes)]
    const out = new Map<string, { readonly bytes: Uint8Array; readonly links: readonly string[]; readonly encoded: Uint8Array }>()
    let remaining = unique
    while (remaining.length > 0) {
      const res = await host.call('getContent', [logId, remaining, { closure: false, maxBytes: 2 * 1024 * 1024 }]) as Awaited<ReturnType<LogServiceApi['getContent']>>
      let added = 0
      for (const entry of res.nodes ?? []) {
        if (out.has(entry.hash)) continue
        const plain = plainCasTransferBody(entry.hash, entry.encoded, MAX_STREAM_BLOB_BYTES)
        const decoded = decodeCasNode(plain)
        out.set(entry.hash, { bytes: decoded.bytes, links: decoded.links, encoded: plain })
        added++
      }
      if (added === 0) break
      remaining = remaining.filter(h => !out.has(h))
    }
    return out
  }
  try {
    const rootMap = await loadNodes([hash])
    const root = rootMap.get(hash)
    if (root === undefined) return reply(404, { error: 'LOG_BLOB_NOT_FOUND' })
    if (mediaType === 'pack') {
      const maxPackBytes = handlerOptions?.maxStreamPackBytes ?? DEFAULT_MAX_STREAM_PACK_BYTES
      const maxPackNodes = handlerOptions?.maxStreamPackNodes ?? DEFAULT_MAX_STREAM_PACK_NODES
      const prefetched = new Map<string, { readonly encoded: Uint8Array; readonly links: readonly string[] }>([
        [hash, { encoded: root.encoded, links: root.links }],
      ])
      const queue: string[] = [hash]
      const enqueued = new Set<string>([hash])
      const emitted = new Set<string>()
      const stream = new ReadableStream<Uint8Array>({
        async start(controller) {
          try {
            controller.enqueue(CAS_PACK_MAGIC)
            let emittedBytes = 0
            let emittedNodes = 0
            let partial = false
            while (queue.length > 0 && !partial) {
              const batch = queue.splice(0, PACK_BFS_BATCH)
              let missing = batch.filter(h => !prefetched.has(h))
              while (missing.length > 0) {
                const res = await host.call('getContent', [logId, missing, { closure: true, maxBytes: 2 * 1024 * 1024 }]) as Awaited<ReturnType<LogServiceApi['getContent']>>
                let added = 0
                for (const entry of res.nodes ?? []) {
                  if (prefetched.has(entry.hash) || emitted.has(entry.hash)) continue
                  const plain = plainCasTransferBody(entry.hash, entry.encoded, MAX_STREAM_BLOB_BYTES)
                  const decoded = decodeCasNode(plain)
                  prefetched.set(entry.hash, { encoded: plain, links: decoded.links })
                  added++
                }
                if (added === 0) break
                missing = missing.filter(h => !prefetched.has(h))
              }
              for (const h of batch) {
                const entry = prefetched.get(h)
                prefetched.delete(h)
                if (entry === undefined) throw new Error(`LOG_BLOB_NODE_MISSING:${h}`)
                if (emittedNodes > 0 && (emittedNodes + 1 > maxPackNodes || emittedBytes + entry.encoded.byteLength > maxPackBytes)) {
                  partial = true
                  break
                }
                controller.enqueue(encodeCasPackFrame(entry.encoded))
                emitted.add(h)
                emittedNodes++
                emittedBytes += entry.encoded.byteLength
                for (const link of entry.links) {
                  if (!enqueued.has(link)) {
                    enqueued.add(link)
                    queue.push(link)
                  }
                }
              }
            }
            controller.enqueue(encodeCasPackEnd(!partial))
            controller.close()
          } catch (err) {
            controller.error(err)
          }
        },
      })
      return blobStreamResponse(stream, contentType, wantGzip)
    }
    const tree = tryDecodeBlobTreeNode(root.bytes, root.links)
    if (tree === null) {
      const merkle = tryDecodeMerklePageManifest(root.bytes, root.links)
      if (merkle !== null) {
        if (merkle.byteLength > MAX_STREAM_BLOB_BYTES) return reply(413, { error: 'LOG_BLOB_TOO_LARGE' })
        if (merkle.byteLength === 0) {
          return new Response(new Uint8Array(0), {
            status: 200,
            headers: {
              'content-type': contentType,
              'content-length': '0',
              'cache-control': IMMUTABLE_CACHE,
            },
          })
        }
        const totalBytes = merkle.byteLength
        const pageSize = merkle.pageSize
        const totalPages = Math.ceil(totalBytes / pageSize)
        const stack: MerkleStackItem[] = merkle.treeRoot === null
          ? [{ kind: 'zero', pages: totalPages }]
          : [{ kind: 'node', hash: merkle.treeRoot, depth: merkle.depth, pageCount: totalPages }]
        const pushZero = (pages: number): void => {
          if (pages <= 0) return
          const top = stack[stack.length - 1]
          if (top !== undefined && top.kind === 'zero') {
            stack[stack.length - 1] = { kind: 'zero', pages: top.pages + pages }
          } else {
            stack.push({ kind: 'zero', pages })
          }
        }
        const stream = new ReadableStream<Uint8Array>({
          async start(controller) {
            try {
              let emitted = 0
              const emitZeros = (countBytes: number): void => {
                let left = Math.min(countBytes, totalBytes - emitted)
                while (left > 0) {
                  const n = Math.min(left, MERKLE_ZERO_CHUNK.byteLength)
                  controller.enqueue(n === MERKLE_ZERO_CHUNK.byteLength ? MERKLE_ZERO_CHUNK : MERKLE_ZERO_CHUNK.subarray(0, n))
                  emitted += n
                  left -= n
                }
              }
              while (stack.length > 0) {
                const head = stack[stack.length - 1]!
                if (head.kind === 'zero') {
                  stack.pop()
                  emitZeros(head.pages * pageSize)
                  continue
                }
                if (head.depth > 0) {
                  const targetDepth = head.depth
                  const interiors: Extract<MerkleStackItem, { kind: 'node' }>[] = []
                  while (stack.length > 0 && interiors.length < MERKLE_INTERIOR_BATCH) {
                    const top = stack[stack.length - 1]!
                    if (top.kind !== 'node' || top.depth !== targetDepth) break
                    interiors.push(stack.pop() as Extract<MerkleStackItem, { kind: 'node' }>)
                  }
                  const loaded = await loadNodes(interiors.map(item => item.hash))
                  const stride = MERKLE_FANOUT ** (targetDepth - 1)
                  // Expand in reverse so `interiors[0]`'s children end up on top of `stack` in exact order.
                  for (let idx = interiors.length - 1; idx >= 0; idx--) {
                    const item = interiors[idx]!
                    const node = loaded.get(item.hash)
                    if (node === undefined) throw new Error(`LOG_BLOB_NODE_MISSING:${item.hash}`)
                    if (node.bytes.byteLength !== MERKLE_FANOUT * 32) throw new Error('LOG_BLOB_MERKLE_INTERIOR_INVALID')
                    const slotCount = Math.ceil(item.pageCount / stride)
                    for (let slot = slotCount - 1; slot >= 0; slot--) {
                      const slotPages = Math.min(stride, item.pageCount - slot * stride)
                      const childHex = bytesToHex(node.bytes.subarray(slot * 32, (slot + 1) * 32))
                      if (childHex === MERKLE_ZERO_HASH) {
                        pushZero(slotPages)
                      } else {
                        stack.push({ kind: 'node', hash: childHex, depth: targetDepth - 1, pageCount: slotPages })
                      }
                    }
                  }
                  continue
                }
                // Leaf run: batch up to MERKLE_LEAF_BATCH non-zero leaves in one getContent call.
                const items: MerkleStackItem[] = []
                const leafHashes: string[] = []
                while (stack.length > 0 && leafHashes.length < MERKLE_LEAF_BATCH) {
                  const top = stack[stack.length - 1]!
                  if (top.kind === 'node' && top.depth > 0) break
                  stack.pop()
                  items.push(top)
                  if (top.kind === 'node') leafHashes.push(top.hash)
                }
                const loaded = leafHashes.length > 0 ? await loadNodes(leafHashes) : new Map<string, { readonly bytes: Uint8Array; readonly links: readonly string[] }>()
                for (const item of items) {
                  if (item.kind === 'zero') {
                    emitZeros(item.pages * pageSize)
                  } else {
                    const node = loaded.get(item.hash)
                    if (node === undefined) throw new Error(`LOG_BLOB_NODE_MISSING:${item.hash}`)
                    if (node.bytes.byteLength !== pageSize) throw new Error('LOG_BLOB_MERKLE_LEAF_INVALID')
                    const take = Math.min(pageSize, totalBytes - emitted)
                    if (take > 0) {
                      controller.enqueue(take === pageSize ? node.bytes : node.bytes.subarray(0, take))
                      emitted += take
                    }
                  }
                }
              }
              if (emitted !== totalBytes) throw new Error('LOG_BLOB_SIZE_MISMATCH')
              controller.close()
            } catch (err) {
              controller.error(err)
            }
          },
        })
        return blobStreamResponse(stream, contentType, wantGzip, totalBytes)
      }
      if (root.bytes.byteLength > MAX_STREAM_BLOB_BYTES) return reply(413, { error: 'LOG_BLOB_TOO_LARGE' })
      if (wantGzip && typeof CompressionStream === 'function') {
        const leafStream = new ReadableStream<Uint8Array>({
          start(controller) {
            controller.enqueue(root.bytes)
            controller.close()
          },
        })
        return blobStreamResponse(leafStream, contentType, true, root.bytes.byteLength)
      }
      return new Response(root.bytes as BodyInit, {
        status: 200,
        headers: {
          'content-type': contentType,
          'content-length': String(root.bytes.byteLength),
          'cache-control': IMMUTABLE_CACHE,
        },
      })
    }
    if (tree.bytes > MAX_STREAM_BLOB_BYTES) return reply(413, { error: 'LOG_BLOB_TOO_LARGE' })
    // Stream interior/leaf `chronolog-blob/v1` nodes in exact order without holding the full blob in RAM.
    const stack: { readonly hash: string; readonly depth: number }[] = tree.children.map(c => ({ hash: c.hash, depth: 1 })).reverse()
    const stream = new ReadableStream<Uint8Array>({
      async start(controller) {
        try {
          let emitted = 0
          while (stack.length > 0) {
            const batchItems: { readonly hash: string; readonly depth: number }[] = []
            while (stack.length > 0 && batchItems.length < BLOB_LEAF_BATCH) {
              batchItems.push(stack.pop()!)
            }
            const loaded = await loadNodes(batchItems.map(item => item.hash))
            for (let i = 0; i < batchItems.length; i++) {
              const item = batchItems[i]!
              const node = loaded.get(item.hash)
              if (node === undefined) throw new Error(`LOG_BLOB_NODE_MISSING:${item.hash}`)
              const sub = tryDecodeBlobTreeNode(node.bytes, node.links)
              if (sub !== null) {
                if (item.depth > 8) throw new Error('LOG_BLOB_DEPTH_EXCEEDED')
                // Push remaining batch items back first, then sub's children on top so order is exact.
                for (let j = batchItems.length - 1; j > i; j--) stack.push(batchItems[j]!)
                for (let j = sub.children.length - 1; j >= 0; j--) {
                  stack.push({ hash: sub.children[j]!.hash, depth: item.depth + 1 })
                }
                break
              }
              emitted += node.bytes.byteLength
              if (emitted > tree.bytes) throw new Error('LOG_BLOB_SIZE_MISMATCH')
              controller.enqueue(node.bytes)
            }
          }
          if (emitted !== tree.bytes) throw new Error('LOG_BLOB_SIZE_MISMATCH')
          controller.close()
        } catch (err) {
          controller.error(err)
        }
      },
    })
    return blobStreamResponse(stream, contentType, wantGzip, tree.bytes)
  } catch (err) {
    return reply(400, { error: err instanceof Error ? err.message : String(err) })
  }
}

/**
 * A public domain's pull as a GET (`<prefix>/pullAfter?a=<wire args>&s=<notice>`), which caches in
 * front of the service (an edge cache, the browser's) may keep: a page with more after it never
 * changes (the service appends after it), kept `PULL_CACHE_SETTLED_SECONDS`; the last page is kept `PULL_CACHE_TAIL_SECONDS`
 * only when the pull names the notice it follows (`s`: the client's last signal and the settlement
 * mark of the last `$log` notice it heard), so a pull after a notice gets a page made after it. A
 * withdrawn entry's body may stay in such a cache that long.
 * A signed (non-public) pull is a POST.
 */
async function pullByGet(host: { call(method: LogServiceMethod, args: readonly unknown[]): Promise<unknown> }, url: URL): Promise<Response> {
  const args = getArguments(url)
  if (!Array.isArray(args) || args.length < 3 || args.length > 4) return reply(400, { error: 'LOG_WIRE_MALFORMED: a GET pull carries its arguments in a' })
  const options = args[3] as { reader?: unknown; limit?: unknown } | undefined
  if (options !== undefined && (options === null || typeof options !== 'object' || options.reader !== undefined || Object.keys(options).some(k => k !== 'limit' && k !== 'anchorsAfter' && k !== 'anchorsFrom' && k !== 'votesAfter'))) {
    return reply(400, { error: 'LOG_WIRE_MALFORMED: a signed pull is a POST' })
  }
  try {
    const result = (await host.call('pullAfter', args)) as { readonly more?: boolean }
    const cache = result.more === true ? `public, max-age=${PULL_CACHE_SETTLED_SECONDS}`
      : url.searchParams.has('s') ? `public, max-age=${PULL_CACHE_TAIL_SECONDS}` : 'no-store'
    return reply(200, { result }, cache)
  } catch (err) {
    return reply(400, { error: err instanceof Error ? err.message : String(err) })
  }
}

/**
 * An unsigned cold-start `boot` (`<prefix>/boot?a=<wire args>`) carries only public authority,
 * public domain checkpoints, and public entries, so an edge cache can absorb anonymous landing
 * bursts in a single edge hit without scanning R2 per visitor. Signed or cursor-resuming boots
 * stay `POST` (`no-store`).
 */
async function bootByGet(host: { call(method: LogServiceMethod, args: readonly unknown[]): Promise<unknown> }, url: URL): Promise<Response> {
  const args = getArguments(url)
  if (!Array.isArray(args) || args.length !== 1) return reply(400, { error: 'LOG_WIRE_MALFORMED: a GET boot carries its arguments in a' })
  const req = args[0] as { reader?: unknown; cursors?: unknown } | null
  if (req === null || typeof req !== 'object' || Array.isArray(req)) {
    return reply(400, { error: 'LOG_WIRE_MALFORMED: a GET boot requires a boot request object' })
  }
  if (req.reader !== undefined) {
    return reply(400, { error: 'LOG_WIRE_MALFORMED: a signed boot is a POST' })
  }
  if (req.cursors !== undefined && (typeof req.cursors !== 'object' || req.cursors === null || Array.isArray(req.cursors) || Object.keys(req.cursors).length > 0)) {
    return reply(400, { error: 'LOG_WIRE_MALFORMED: a cursor boot is a POST' })
  }
  try {
    const result = await host.call('boot', args)
    return reply(200, { result }, `public, max-age=${BOOT_CACHE_PUBLIC_SECONDS}`)
  } catch (err) {
    return reply(400, { error: err instanceof Error ? err.message : String(err) })
  }
}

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
    if (method === 'submitEntry' || method === 'submitEntries' || method === 'submitTogether' || method === 'submitAuthorityFact') writes += 1
    const options3 = args[3] as { reader?: unknown } | undefined
    const unsigned = options3 === undefined || (options3 !== null && typeof options3 === 'object' && options3.reader === undefined)
    const publicPull = method === 'pullAfter' && unsigned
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
      let payload: string | Uint8Array
      try {
        const query = encodeCompactContentQuery(logId, Array.isArray(hashes) ? hashes : [], contentOpts)
        // Cloudflare Workers' Request constructor rejects `cache: 'default'` (omitting `cache` uses default).
        const isWorkersRuntime = typeof navigator !== 'undefined' && navigator.userAgent === 'Cloudflare-Workers'
        response = await doFetch(`${base}/getContent?protocol=${CHRONOLOG_PROTOCOL}&${query}`, {
          method: 'GET',
          ...(isWorkersRuntime ? {} : { cache: 'default' }),
          headers: { accept: 'application/cbor' },
          signal: controller.signal,
        })
        alive()
        const bytes = await readBody(response, alive)
        payload = response.headers.get('content-type')?.startsWith('application/cbor') ? bytes : new TextDecoder().decode(bytes)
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
      let body: { readonly result?: unknown; readonly error?: unknown }
      try {
        body = (typeof payload === 'string' ? decodeLogWire(payload)
          : decodeKernelCbor(payload, { maxBytes: 64 * 1024 * 1024, maxBlobBytes: 64 * 1024 * 1024 })) as typeof body
      } catch {
        throw new Error(`LOG_SERVICE_UNREACHABLE: ${response.status} ${typeof payload === 'string' ? payload.slice(0, 200) : 'invalid CBOR'}`)
      }
      if (!response.ok || body.error !== undefined) throw serviceError(body.error, response.status)
      return body.result
    }
    const controller = new AbortController()
    let timer = setTimeout(() => controller.abort(), timeoutMs)
    const alive = (): void => { clearTimeout(timer); timer = setTimeout(() => controller.abort(), timeoutMs) }
    let response: Response
    let payload: string | Uint8Array
    try {
      const cborPost = CARRIES_CONTENT.has(method)
      if (cborPost) {
        response = await doFetch(`${base}/${method}?protocol=${CHRONOLOG_PROTOCOL}`, {
          method: 'POST', cache: 'no-store',
          headers: { 'content-type': 'application/cbor' },
          body: encodeKernelCbor(wireArgs) as BodyInit,
          signal: controller.signal,
        })
      } else {
        const encoded = encodeLogWire(wireArgs)
        response = publicPull && encoded.length <= 2048
          ? await doFetch(`${base}/${method}?protocol=${CHRONOLOG_PROTOCOL}&a=${encodeURIComponent(encoded)}${notice !== null ? `&s=${encodeURIComponent(`${notice}.${writes}`)}` : ''}`, { method: 'GET', cache: 'no-store', signal: controller.signal })
          : publicColdBoot && encoded.length <= 2048
            ? await doFetch(`${base}/${method}?protocol=${CHRONOLOG_PROTOCOL}&a=${encodeURIComponent(encoded)}`, { method: 'GET', cache: 'no-store', signal: controller.signal })
            : await doFetch(`${base}/${method}?protocol=${CHRONOLOG_PROTOCOL}`, {
              method: 'POST', cache: 'no-store',
              headers: { 'content-type': 'application/json' },
              body: encoded,
              signal: controller.signal,
            })
      }
      alive()
      const bytes = await readBody(response, alive)
      payload = response.headers.get('content-type')?.startsWith('application/cbor') ? bytes : new TextDecoder().decode(bytes)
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
    let body: { readonly result?: unknown; readonly error?: unknown }
    try {
      body = (typeof payload === 'string' ? decodeLogWire(payload)
        : decodeKernelCbor(payload, { maxBytes: 64 * 1024 * 1024, maxBlobBytes: 64 * 1024 * 1024 })) as typeof body
    } catch {
      throw new Error(`LOG_SERVICE_UNREACHABLE: ${response.status} ${typeof payload === 'string' ? payload.slice(0, 200) : 'invalid CBOR'}`)
    }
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
  const baseClient = { ...methods, address: new URL(base, globalThis.location?.href).origin, fetchBlob }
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
  const relaySignalFrame = async (logId: string, frame: Uint8Array, to: string | null = null): Promise<RelayReceipt> => {
    const args = [logId, frame, to] as const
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
export { QuickJsSandbox } from '@chronolog/materializer/quickjs-sandbox'
export { seedStandardModules, STANDARD_MODULE_IMPORTS, standardModulesIn, standardProgramStanding, type StandardProgramHost, type StandardProgramStanding } from '@chronolog/materializer/std-modules'
export { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
export { IndexedDbBytesStore } from '@chronolog/records/indexeddb-browser'
export { createBuiltinRuntime, fetchWasmModule, sqliteProvider, SQLITE_PROVIDER_ID, type CreateBuiltinRuntimeOptions, type SqliteProviderSource } from './builtin-providers.js'
export { machineProvider, machineImageContent, type MachineProviderOptions } from './machine-provider.js'
export { BuiltinRuntime, PROVIDED_BUILTINS, isProvidedBuiltin, type BuiltinProvider, type BuiltinProgress, type BuiltinLoadContext, type BuiltinContent, type BuiltinUse, type BuiltinTopicUse, type RuntimeLoadState, type RuntimeLoadPhase, type RuntimeLoadReason, type ProvidedBuiltin, type MachineBuiltinDriver } from '@chronolog/materializer/builtin-runtime'

export { type LogCheckpointClaim, signCheckpointClaim, verifyCheckpointClaim, type ExportedViewCut, signExportedViewCut, verifyExportedViewCut, evaluateLogAuthority } from './log-entries.js'
export { type AnchorStatement, signAnchorStatement, verifyAnchorStatement, type AnchorHeader, anchorHeader, verifyAnchorHeader, proveAnchorCover, anchorCoverAt, DEFAULT_SETTLEMENT, notaryPolicy, sharedPolicy, committeePolicy, type SettlementPolicy } from './log-anchors.js'
export { installStateTree } from '@chronolog/state-tree'
export { PageObservations, PageOutbox, PageFollower, PAGE_OUTBOX_TOPIC, PAGE_OUTBOX_PROGRAM, pageConsentProjection, type PageExport, type PageConnection, type PageObservationState } from './log-observations.js'
export { verifyPageObservation, createPageObservation, createPageProofObservation, createPageSequenceReplayObservation, createPageAttestedObservation, attestPageSequence, pageAttestationStatement, holdersAt, pageProofWitnesses, decodePageProofBundle, pageExportDigest, encodePageObservationPacket, decodePageObservationPacket, normalizePageCertificate, normalizePageProjection, normalizeExportProjection, pageObservationId, pageCoverageStatus, pageKnowledgeKey,
  type PageObservationPacket, type PageObservationVerdict, type PageObservationCertificate, type PageReplayCertificate, type PageProofCertificate, type PageSequenceReplayCertificate, type PageAttestedCertificate, type PageAttestationStatement, type PageObservationProjection, type PageExportProjection, type PageSequenceProjection, type PageConsent, type PageProofWitnesses, type VerifyPageObservationOptions } from './page-observation.js'
