/**
 * A log service for hosting: one `LogService` over a `BytesStore` (SQLite in a Durable Object or
 * `node:sqlite` with `createSqlLogStorage`), which a restarted host opens and goes on with; an HTTP
 * handler that exposes `LOG_SERVICE_METHODS`; and a client that speaks to it. There is no second
 * implementation of any rule: a remote caller and an in-process caller both run `LogService`.
 */
import { HostCopies } from './log-host-copies.js'
import type { ContentHost } from './content-host.js'
import { assertKnownOptions, optionKeys } from '@chronolog/canonical'
import type { BytesStore, BytesStoreEntry } from '@chronolog/records'
import { checksGiven } from './entry-log.js'
import { signatureHolds, type SignatureCheck } from '@chronolog/kernel'
import type { GivenEntry } from './log-session-types.js'
import { acceptMLDSA65Receipts, collectMLDSA65Receipts } from '@chronolog/protocol/primitives'
import { hostFaultIn } from '@chronolog/crypto'
import {
  LOG_SERVICE_METHODS,
  type LogAuthorityCache,
  type LogPrincipalIdentity,
  type LogServiceApi,
  type LogServiceMethod,
  type LogServiceOptions,
} from './log-session.js'
import { LogService, contentOfLog, createLogAuthorityCache } from './log-service-runtime.js'
import { connectLogService } from './log-service-client.js'
export { connectLogService, LOG_SIGNAL_PROTOCOL, type ConnectLogServiceOptions } from './log-service-client.js'

export type { ShownWithKeys } from './log-session-types.js'
// Serving a log's calls over HTTP, in a file of its own: a page only asks
export { BOOT_CACHE_PUBLIC_SECONDS, CONTENT_CACHE_IMMUTABLE_SECONDS, createLogServiceHandler, LOG_SERVICE_MAX_BODY_BYTES, PULL_CACHE_SETTLED_SECONDS, PULL_CACHE_TAIL_SECONDS, type LogServiceHandlerOptions } from './log-service-handler.js'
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
export { LogService, contentOfLog, createLogAuthorityCache }
export { restoreLog, type LogHistorySource } from './log-restore.js'
export type { CopyState, HostCopies } from './log-host-copies.js'
export { contentAt, contentInStore, contentWhile, type ContentHost } from './content-host.js'
export type { HostCheckResult, HostFault, HostFaultKind, LogHost } from './log-hosts.js'
export type { LogHostsOptions } from './log-host-choice.js'
export { ModulePrograms, createModuleProgram, DEFAULT_PROGRAM_BUILTINS, isDeterministicSandboxCode, startPrograms, type ModuleProgram, type NamedProgram } from './log-programs.js'
export { type GuestLimits, FoldInterruptedError, ProgramRejectedError, type FoldInterruption, type FoldInterruptionReason } from '@chronolog/kernel'
export { LogAuthorityView, type AuthorityAt } from './log-authority-view.js'
export { LogSessionStore } from './log-session-store.js'
export { LogApplicationSession, DEFAULT_CHECKPOINT_EVERY, DEFAULT_RECOVERY_DELAY_MS, type LogGuardians, type LogGuardiansSetup, type LogRecoveryRequest, type LogApplicationStatus, type LogHistoryCommand, type LogHistoryPage, type LogSimulation, type LogTrial, type LogAnswer, type LogAsking, type LogContent, type LogContentGetOptions, type LogInvitation, type LogMember, type KeyringEnrollment, type LogOperation, type LogSubmission, type OpenLogApplicationOptions, type AskingRight, asksRules, type RuleAsksError, type LogRuled, type DecidedOptions, type ProposeOptions, type LogProposal, type LogProposalResult, type AskingWhy, type Fix, type Missing, type WhoCan, type Why, type WhyLine } from './log-application.js'
export { InlineGroups, type Filling, type SaidEnough, type SaidRule, type SaidWay, type SaidWho } from './inline-groups.js'
export { agree, approvedFirst, onlyHere, ruleStatement, ruleStatements, ruleWarnings, type DecidingWay, type PeopleThere, type RuleParams, type WhoDecides } from './log-session-rules.js'
export type { AskedFirst } from './session-approvals.js'
/** A right that was missing (`LogMaterialized.lacks`), and how a refusal says it. */
export { AUTHORITY_ASK, askReason, lacksIn, type Lacks, type WhoMay } from '@chronolog/kernel'
export { capable, membersOf, isMember, opensWrites, groupAdmits, guestLimitsOf, historyRetentionOf } from './authority-asked.js'
export { canDecideDerivation, credentialOf, guestStanding } from './authority-credentials.js'
export { signHostRequest, type SignedHostRequest } from './authority-fold.js'
export { type AuthorityAssertion, DEFAULT_HISTORY_RETENTION, type HistoryRetention } from './authority-statements.js'
export { deviceSubjectOf, DEFAULT_GUEST_LIMITS, parseGuestLimits, parseHistoryRetention } from './authority-values.js'
export { decodeLogValue, decodeLogWire, encodeLogValue, encodeLogWire } from './log-wire.js'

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
  'identity', 'store', 'now', 'origins', 'suspendedAccount', 'prefetch', 'autoVote', 'content', 'authorityCache', 'copies',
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

export { LOG_OWNER_PROTOCOL, connectLogApplication, serveLogApplication, type ConnectLogApplicationOptions, type LogOwnerAccess, type LogOwnerPort, type RemoteLogApplication, type RemoteLogBranch, type RemoteLogOperation } from './log-owner.js'
// What a page's Worker or a native owner needs to open a log application session
export { preloadProcesses } from './log-session-derivations.js'
export { seedStandardModules, STANDARD_MODULE_IMPORTS, standardModulesIn, standardProgramStanding, type StandardProgramHost, type StandardProgramStanding } from '@chronolog/materializer/std-modules'
export { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
export { IndexedDbBytesStore } from '@chronolog/records/indexeddb-browser'
export { createBuiltinRuntime, fetchWasmModule, sqliteProvider, SQLITE_PROVIDER_ID, type CreateBuiltinRuntimeOptions, type SqliteProviderSource } from './builtin-providers.js'
export { BuiltinRuntime, PROVIDED_BUILTINS, isProvidedBuiltin, type BuiltinProvider, type BuiltinProgress, type BuiltinLoadContext, type RuntimeLoadState, type RuntimeLoadPhase, type RuntimeLoadReason, type ProvidedBuiltin } from '@chronolog/materializer/builtin-runtime'

export { evaluateLogAuthority } from './log-entries.js'
export { DEFAULT_SETTLEMENT, notaryPolicy, sharedPolicy, committeePolicy, type SettlementPolicy } from './log-anchors.js'
export {
  LAW_CHECKER_FORMAT,
  MAX_BIND_LAWS,
  MAX_LAW_ARG_BYTES,
  MAX_LAW_ARGS,
  MAX_LAW_ASK_BYTES,
  MAX_LAW_CHECKER_STEPS,
  MAX_LAW_CHECKERS,
  MAX_LAW_REASON_BYTES,
  isLaw,
  isLawChecker,
  isLawShown,
  lawClaimMessage,
  lawCommit,
  lawId,
  lawProofKey,
  lawRefuteMessage,
  lemmaProgramId,
  putLawChecker,
  readLawChecker,
  shownId,
  signLawClaim,
  signLawRefutation,
  verifyLawClaim,
  verifyLawRefutation,
  type Law,
  type LawChecker,
  type LawCheckerStep,
  type LawClaim,
  type LawConviction,
  type LawPolicy,
  type LawProofCheck,
  type LawProofCheckInput,
  type LawProofCheckResult,
  type ShownRecord,
} from './laws.js'
export { installStateTree } from '@chronolog/state-tree'
export { installRights } from '@chronolog/authority/rights'
