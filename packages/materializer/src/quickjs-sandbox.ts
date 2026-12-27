import { REDUCER_REJECTION_PRELUDE } from './reducer-rejection.js'
import type { verifyP256Sync } from '@chronolog/crypto/standards'
import { isSigningPublicKeyHex, isSignatureHex } from '@chronolog/protocol'
import {
  newQuickJSWASMModuleFromVariant,
  newVariant,
  type QuickJSContext,
  type QuickJSHandle,
  type QuickJSRuntime,
  type QuickJSSyncVariant,
  type QuickJSWASMModule,
} from 'quickjs-emscripten-core'
import baseVariant from '@jitl/quickjs-ng-wasmfile-release-sync'
import { base64ToBytes, bytesToBase64, bytesToHex, decodeUtf8, getOwn, hexToBytes, perfCount, setOwn, sha256Sync, utf8 } from '@chronolog/canonical'
import { hmacSha256Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import { effectId } from '@chronolog/kernel'
import { isCircle, LOG_PROGRAM_CAPABILITY_NAMES } from '@chronolog/protocol'
import {
  checkRuntimeManifestCompatibility,
  canonicalEventPayload,
  canonicalJson,
  DEFAULT_RUNTIME_MANIFEST,
  JSON_VALUE_LIMITS,
  normalizeJsonValue,
  type JsonValue,
} from '@chronolog/protocol'
import { prollyValueLinks, type ProllyKeyMode, type ProllyMutation, type ProllyRangeEntry } from '@chronolog/prolly'
import { createEmptyProllyTreeSync, getProllyEntrySync, prollyValueHashesSync, rangeProllyKeysSync, getProllyRootInfoSync, missingBesideSync, missingRangeValuesSync, mutateProllyTreeSync, prollyChangedKeysSync, rangeProllyEntriesSync, type ProllySyncRangeOptions } from '@chronolog/prolly/sync'
import {
  casRef,
  openBlobDagSync,
  openContentList,
  parseCasRef,
  readBlobDagSync,
  resolvePackageRelativePath,
  tryDecodePackageNode,
  tryParseCasRef,
  type CasPartition,
  type ChronologBuiltinName,
  type ChronologPackageNode,
  type ContentAddressedStore,
  type ContentList,
} from '@chronolog/records'
import type * as MerklePagesModule from '@chronolog/records/merkle-pages'
import type { MerklePageFile, MerklePageSize } from '@chronolog/records/merkle-pages'

let merklePagesModule: typeof MerklePagesModule | null = null
async function loadMerklePages(): Promise<typeof MerklePagesModule> {
  return merklePagesModule ??= await import('@chronolog/records/merkle-pages')
}
import {
  FuelExhaustedError,
  FuelMeter,
  type FuelRecording,
  UNMETERED_FUEL,
  HOST_CALL_FUEL,
  hostBytesFuel,
} from './fuel.js'
import type { WasmSandbox } from './wasm-sandbox.js'
import type { ComputePriority, CostSchedule, Deadlines, DomainFoldHeads, JetRegistry, UsageCounterKind, UsageVector } from '@chronolog/kernel'
import { TopicPageMiss, authorHeadKey, readSoFar } from '@chronolog/kernel'
import { CommandDeadlines } from './command-deadlines.js'
import { JsonBridge, VIEW_PRELUDE } from './vm-json-bridge.js'
import { contentResourceHashes } from '@chronolog/records'
import { meteredCasOf, PAGES_MODULE_SHIM, PROLLY_MODULE_SHIM, type CasNodeMeter } from './pages-bridge.js'
import type * as Machines from './machine-bridge.js'
import type { MachineCallLog, MachineCallOutcome, MachineCharge, MachineGrant, MachineInstance, MachineWorkingSet, PendingMachineCall } from './machine-bridge.js'
import { MACHINE_BUILTIN_ID, MACHINE_CYCLES_PER_FUEL, MACHINE_MODULE_SHIM, MACHINE_PAGE_SIZE } from './machine-name.js'
import { PROVIDED_BUILTINS, type BuiltinRuntime, type ProvidedBuiltin } from './builtin-runtime.js'
import { moduleBuiltins } from './builtin-need.js'
import { DERIVE_MODULE_SHIM, DerivationPendingError, type DeriveHost, type DeriveRequest, type DeriveView } from './derive-bridge.js'
import { jsonDigest } from './json-tree.js'
import { ensureVmImageSlot, hasVmImageSlot, retainVmImage, retireVmImageSlot, touchVmImage, vmImageSlot } from './quickjs-images.js'
import { HostFaultError, MachineReplayDivergedError, MissingContentNodesError, MissingDependencyError, MissingPageFileError, OperationalTimeoutError, PendingWasmCompileError, programError, programErrorText, UnsupportedReducerRuntimeError, isHostStackOverflow, ReducerStuckError } from './sandbox-errors.js'
import { guardedCasOf, hostFaultOf } from './cas-fault-guard.js'
export { HostFaultError, MissingDependencyError, OperationalTimeoutError, UnsupportedReducerRuntimeError, UnsupportedInterpretationScopeError } from './sandbox-errors.js'

export const QUICKJS_RUNTIME_ID = DEFAULT_RUNTIME_MANIFEST.js
export const CRYPTO_BUILTIN_ID = 'crypto@6'

/** Verified P-256 results the `chronolog:crypto` builtin remembers (ML-DSA-65 results live in `verifyMLDSA65Sync`). */
const VERIFY_MEMO_ENTRIES = 8192
const verifyMemo = new Map<string, boolean>()

/**
 * A signature check is a pure function of (algorithm, public key, signature, message), so its
 * result is remembered across calls, invocations and replays: one signature verified in a
 * reduce and every nested query costs one verification. The caller charges fuel
 * before asking, so fuel and results never depend on a hit. Keyed by the message's SHA-256.
 */

function memoVerify(key: string, message: Uint8Array, verify: () => boolean): boolean {
  const full = `${key}:${bytesToHex(sha256Sync(message))}`
  const known = verifyMemo.get(full)
  if (known !== undefined) {
    verifyMemo.delete(full)
    verifyMemo.set(full, known)
    perfCount('vm.verify.memo')
    return known
  }
  const ok = verify()
  perfCount('vm.verify.run')
  verifyMemo.set(full, ok)
  if (verifyMemo.size > VERIFY_MEMO_ENTRIES) verifyMemo.delete(verifyMemo.keys().next().value!)
  return ok
}
export const CAS_BUILTIN_ID = 'cas@1'

/** Interrupt ticks between heap measurements once past the first 64 (see `heapUsedBytes`). */
const MEMORY_CHECK_TICKS = 64

/**
 * Bytes the runtime's heap holds, as QuickJS itself computes them (`JS_ComputeMemoryUsage`:
 * objects, shapes, atoms, strings, array elements, bytecode). This wasm build has no
 * `malloc_usable_size` ("malloc_usable_size unavailable"), so the engine's malloc counter grows by
 * only 8 bytes per live allocation and `setMemoryLimit` bounds the allocation count, not bytes: a
 * loop of large arrays or strings runs until the wasm heap itself is exhausted (gigabytes,
 * seconds). This walk is exact and deterministic (a function of the heap graph), and it writes to
 * a C string, never to the JS heap, so measuring does not change what it measures.
 */
function heapUsedBytes(runtime: QuickJSRuntime): number {
  const match = /^memory used\s+\d+\s+(\d+)/mu.exec(runtime.dumpMemoryUsage())
  return match === null ? 0 : Number(match[1])
}

/** The QuickJS build's linear-memory maximum (`maximum: 32768` pages): the same on every host. */
const QUICKJS_MEMORY_MAX_BYTES = 2 ** 31

/** Growth of a QuickJS instance's memory that the host refused (`watchGrowth`). */
interface GrowthWatch { refused: number }
const growthWatches = new WeakMap<WebAssembly.Memory, GrowthWatch>()

/**
 * Count the times the host refuses to grow `qjs`'s linear memory below the build's own maximum. The
 * engine's allocator asks for memory through `memory.grow` and turns a refusal into an out-of-memory
 * error the program could catch; the sandbox reads the count around each invocation instead, so a
 * refusal ends the invocation as a host fault or, at the program's measured limit, as `vm:limit`.
 */
function watchGrowth(qjs: QuickJSWASMModule): GrowthWatch {
  const memory = qjs.getWasmMemory()
  let watch = growthWatches.get(memory)
  if (watch === undefined) {
    const w: GrowthWatch = { refused: 0 }
    Object.defineProperty(memory, 'grow', {
      configurable: true,
      value: (delta: number): number => {
        try {
          return WebAssembly.Memory.prototype.grow.call(memory, delta)
        } catch (err) {
          if (memory.buffer.byteLength + delta * 65_536 <= QUICKJS_MEMORY_MAX_BYTES) w.refused++
          throw err
        }
      },
    })
    growthWatches.set(memory, (watch = w))
  }
  return watch
}

/** `JSRuntime` words of this QuickJS-NG build (wasm32): `malloc_state` and `malloc_gc_threshold`. */
const RT_MALLOC_COUNT = 5
const RT_MALLOC_SIZE = 6
const RT_MALLOC_LIMIT = 7
const RT_GC_THRESHOLD = 29

/**
 * Run QuickJS's full cycle collection now, so a measurement over the limit is decided by live data
 * alone, not by cyclic garbage the next automatic GC would free. QuickJS-NG exposes no `JS_RunGC`
 * through this FFI, so this zeroes `malloc_gc_threshold` and allocates one object: object
 * allocation calls `js_trigger_gc`, which collects and resets the threshold from the (deterministic)
 * allocation counter, exactly as an automatic GC does. The layout is checked first: the limit word
 * must be the one this call set and, with no `malloc_usable_size`, `malloc_size` is exactly 8 bytes
 * per live allocation. False (nothing written) when the layout does not match.
 */
function collectGarbage(runtime: QuickJSRuntime, ctx: QuickJSContext, limit: number): boolean {
  const internals = runtime as unknown as { readonly module: { readonly HEAPU8: Uint8Array }; readonly rt: { readonly value: number } }
  const words = new Uint32Array(internals.module.HEAPU8.buffer)
  const base = internals.rt.value >>> 2
  if (words[base + RT_MALLOC_LIMIT] !== limit || words[base + RT_MALLOC_SIZE] !== 8 * words[base + RT_MALLOC_COUNT]!) return false
  words[base + RT_GC_THRESHOLD] = 0
  ctx.newObject().dispose()
  return words[base + RT_GC_THRESHOLD] !== 0
}
/** Fuel per ML-DSA-65 verification (P-256 costs twice this), on top of the per-call/byte cost. */
export const SIGNATURE_VERIFY_FUEL = 20
export const WASM_BUILTIN_ID = 'wasm@1'

/** Demand-page faults on nodes already loaded once in the same invocation (cache thrash) before it gives up. */
const MAX_REPEAT_FAULTS = 256
/** Bytes one fault that names several nodes loads: little beside a page on a phone. The rest comes with the next run. */
const FAULT_BYTES = 8 * 1024 * 1024
/** A call that reads more than this device keeps in memory. The bound is the device's, so the failure is too. */
const workingSetFault = (cas: ContentAddressedStore, cause: unknown): HostFaultError =>
  new HostFaultError(`one call reads more content than this device keeps in memory at once (maxCacheBytes ${cas.maxCacheBytes})`, { cause })
/** Distinct derivations one invocation may wait on (each resolved once, then answered from its host). */
const MAX_DERIVATIONS_PER_INVOCATION = 64
/**
 * Large modules an invocation may stop to compile asynchronously (each is cached once compiled).
 * Past it, a large module compiles synchronously (counted, `wasm.compile.sync-large`) before the
 * call runs again: the outcome is the same, only this thread blocks.
 */
export const MAX_COMPILES_PER_INVOCATION = 16
/** Host reads one invocation may wait on (`HostReadPendingError`: each fetched once, then answered from the worker). */
const MAX_HOST_READS_PER_INVOCATION = 1024

/**
 * Deterministic QuickJS stack budget (bytes) of a top-level invocation, and of each nested
 * `ctx.query()` runtime (at most 4 deep).
 *
 * QuickJS checks this limit against the Emscripten shadow stack inside its own linear memory, whose
 * consumption is a pure function of the pinned `quickjs-ng` binary and the executed code (176 bytes
 * per plain JS frame), so the resulting `RangeError: Maximum call stack size exceeded` is thrown at
 * exactly the same point on every engine, even when a reducer catches it. What is *not*
 * deterministic is the host engine's native stack, which the same frames also consume, by an
 * engine-dependent amount. The budget must therefore stay below the shadow-stack size at which the
 * first host overflows natively, on every host and for every recursion path, across the whole
 * nested chain (`QUICKJS_CHAIN_STACK_BYTES`, 48 KiB + 4 x 8 KiB = 80 KiB). Measured safe single-runtime budgets (largest shadow
 * budget that still ends in QuickJS's own error; Node 22 / Chromium, Firefox, WebKit):
 *
 *   plain JS recursion   412 KiB | 878 KiB | 630 KiB   (2044 frames would need 352 KiB)
 *   JSON.stringify        89 KiB | 154 KiB | 230 KiB   <- binding limit (V8)
 *   JSON.parse           134 KiB | 309 KiB | 125 KiB
 *   Array#flat / #join   182 / 238 KiB on V8, more elsewhere
 *   eval / Function       65 KiB |  107 KiB |  45 KiB   (dynamic code is disabled, see the prelude)
 *
 * C-recursive builtins spend 5-15x more native stack per shadow byte than plain frames, so the
 * stock binary cannot offer ~2000 deterministic JS frames (352 KiB) portably: deep JSON.stringify
 * would overflow natively first on V8, and which error a reducer can catch would differ between
 * hosts. The budget is the highest value with a 20% margin under the V8 JSON.stringify limit:
 * ~272 plain JS frames at the top level. Should a host still overflow natively, the invocation
 * ends uncatchably as `vm:stack_exhausted` and the (then corrupted) QuickJS instance is discarded.
 */
export const QUICKJS_STACK_BYTES = 48 * 1024
/** A nested runtime's least stack: what a module of up to 64 KiB of source gets. */
export const QUICKJS_NESTED_STACK_BYTES = 8 * 1024
/**
 * The whole chain's stack: the top-level runtime's and four nested ones at the floor (80 KiB, under
 * the V8 `JSON.stringify` limit above). A nested runtime never takes more than the chain has left.
 */
export const QUICKJS_CHAIN_STACK_BYTES = QUICKJS_STACK_BYTES + 4 * QUICKJS_NESTED_STACK_BYTES
/** A nested runtime's most stack: all the room the chain has under the top-level runtime. */
export const QUICKJS_NESTED_STACK_MAX_BYTES = QUICKJS_CHAIN_STACK_BYTES - QUICKJS_STACK_BYTES
/** Characters of entry-module source per byte of nested stack (a module's initialisers grow with it). */
export const QUICKJS_SOURCE_CHARS_PER_STACK_BYTE = 8

/**
 * The stack of a nested `ctx.query()` runtime whose entry module has
 * `sourceChars` characters, under runtimes holding `enclosingBytes` of stack: one stack byte per
 * `QUICKJS_SOURCE_CHARS_PER_STACK_BYTE` source characters, at least `QUICKJS_NESTED_STACK_BYTES`
 * and at most `QUICKJS_NESTED_STACK_MAX_BYTES`, within what the chain has left. A function of the
 * module and the chain alone, so every host gives the same stack. Below the floor the nested query
 * is refused (`TOPIC_QUERY_STACK_EXCEEDED`).
 */
export function quickjsNestedStackBytes(sourceChars: number, enclosingBytes: number): number {
  const wanted = Math.min(QUICKJS_NESTED_STACK_MAX_BYTES, Math.max(QUICKJS_NESTED_STACK_BYTES, Math.floor(sourceChars / QUICKJS_SOURCE_CHARS_PER_STACK_BYTE)))
  return Math.max(0, Math.min(wanted, QUICKJS_CHAIN_STACK_BYTES - enclosingBytes))
}

/** Matches QuickJS's own stack-limit errors (call recursion, parser, regexp compiler). */
const QUICKJS_STACK_ERROR = /^(?:Maximum call stack size exceeded|stack overflow)$/u

import type { SqliteBuiltinDriver, SqliteDbHandle, SqliteExecOptions, SqliteIntrospectionHooks } from './sqlite-driver.js'
export type {
  SqliteBuiltinDriver, SqliteDbHandle, SqliteDdlAllowlist, SqliteExecOptions, SqliteExecResult, SqliteIntrospectionHooks, SqliteQueryResult,
} from './sqlite-driver.js'

export interface QuickJsSandboxOptions {
  /** Optional static pre-compiled WebAssembly.Module (required on Cloudflare Workers). */
  readonly wasmModule?: WebAssembly.Module
  /** A loaded SQLite-CAS driver (eager). Without one, `builtins` can provide it when a program first needs it. */
  readonly sqliteDriver?: SqliteBuiltinDriver
  /**
   * Heavy builtins loaded on demand (`builtin-runtime.ts`): an invocation that imports a provided
   * builtin this sandbox has not loaded is interrupted, the builtin is loaded once, and the
   * invocation runs again from the start (same result, fuel and usage as with it preloaded).
   */
  readonly builtins?: BuiltinRuntime
  /** Wall-clock budget for `local: true` invocations only (default 2000 ms). */
  readonly watchdogMs?: number
  /** LOCAL wall-clock watchdog of unmetered consensus invocations (default 30 s); see `ReducerStuckError`. */
  readonly unmeteredWatchdogMs?: number
  /**
   * Run invocations from warm QuickJS memory images (default true; see `quickjs-images.ts`). Results,
   * fuel and errors are identical either way; false always builds phase 1 afresh.
   */
  readonly vmImages?: boolean
  /**
   * Replay recorded results and fuel of pure nested queries (`ctx.query()` / `ctx.can()`; default
   * true). Outcomes and fuel are identical either way; `false` is the reference for differential tests.
   */
  readonly nestedQueryMemo?: boolean
  /** Local accelerator registry (`JetRegistry`) for `chronolog:wasm` and `chronolog:machine` jets. */
  readonly jetRegistry?: JetRegistry
  /** When true, bypass all registered jets and execute canonical WebAssembly modules directly. */
  readonly auditMode?: boolean
}

/** A domain fold's topic and author heads; authors by the ids of their keys. */
export type InvocationFoldHeads = DomainFoldHeads

/** A history lookup a page-log fold cannot answer: the program gets it as an ordinary error. */
class FoldHistoryUnavailableError extends Error {}

const HOST_READ_PENDING_BRAND = Symbol.for('chronolog.host-read-pending')

/**
 * A synchronous read the invocation's host answers asynchronously is not held yet (on a reducer
 * worker: a topic state page, answered by the session, see `HOST_READS` in `reducer-host.ts`).
 * Like a pending derivation it is uncatchable: the attempt ends, `load()` fetches what it needs,
 * and the invocation runs again from the start. Only the final attempt's meter and result are
 * reported, so outcome and fuel are those of a host that answered at once.
 */
export class HostReadPendingError extends Error {
  readonly code = 'HOST_READ_PENDING' as const
  readonly [HOST_READ_PENDING_BRAND] = true
  constructor(readonly what: string, readonly load: () => Promise<void>) {
    super(`HOST_READ_PENDING:${what}`)
    this.name = 'HostReadPendingError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (HOST_READ_PENDING_BRAND in value || Object.prototype.isPrototypeOf.call(HostReadPendingError.prototype, value))
  }
}

/** The check of P-256 signatures, once a program has asked for one: the call that did runs again. */
let checksP256: typeof verifyP256Sync | undefined
function p256(): typeof verifyP256Sync {
  if (checksP256 === undefined) throw new HostReadPendingError('verifyP256', async () => { checksP256 = (await import('@chronolog/crypto/standards')).verifyP256Sync })
  return checksP256
}

function unknownFoldHead(kind: 'topic' | 'author', key: string): string {
  return `fold_heads:unknown: this fold keeps no history, so it does not know the last write of ${kind} ${key.slice(0, 16)}`
}

/** Read-only view of a sibling domain exposed to `query()` via `ctx.domain(name)` (never `reduce()`). */
export interface DomainReadSnapshot {
  readonly label: string
  readonly casPartition: CasPartition
  /** True when the caller's domain label cannot read this domain (`flowRulePermitsRead`). */
  readonly forbidden?: boolean
  readonly topics: Readonly<Record<string, JsonValue>>
  readonly topicBindings?: ReducerInvocationInput['topicBindings']
  readonly foldHeads?: ReducerInvocationInput['foldHeads']
}

export interface ReducerInvocationInput {
  /** Calling domain's privacy label (`'public'` or key group name), used for read-only cross-domain flow checks. */
  readonly domainLabel?: string
  /** Sibling domains readable during read-only `query()` invocations via `ctx.domain(name)`. Ignored outside `query`. */
  readonly domains?: Readonly<Record<string, DomainReadSnapshot>>
  /** Told when the query asks for one of `domains`: a worker isn't given them, so its answer doesn't count then (`WorkerReducerHost`). */
  readonly onDomainRead?: () => void
  /**
   * The log's authority as data: each principal's capabilities at the command's authority height.
   * `ctx.can(capability, actor)` and SQL `chronolog_can()` answer from it; without it no principal
   * holds any capability.
   */
  readonly authorityGrants?: Readonly<Record<string, readonly string[]>> | undefined
  /** The capabilities the log declares (`capability` facts), sorted: programs may ask for these besides the standard words. */
  readonly declaredCapabilities?: readonly string[] | undefined
  /**
   * The domain fold's last writes as data (`DomainFoldHeads` of `@chronolog/kernel`):
   * `ctx.topicLastOpId` / SQL `chronolog_topic_last_op` and `ctx.authorLastOpId` /
   * `ctx.authorLastOpTime` / SQL `chronolog_author_last_op` answer from them. A fold that keeps
   * none (`known` false: an ephemeral topic) throws (`fold_heads:unknown`) rather than answering
   * null; without a fold they are null.
   */
  readonly foldHeads?: InvocationFoldHeads | undefined
  /**
   * `ctx.results()`: the newest results of the queried topic's commands, oldest first. Only a query
   * an application asks has them: for a command, and what a program queries, they are null.
   */
  readonly results?: JsonValue | undefined
  /** `ctx.resultOf(i)`: what the updates before this one in its write answered, by their place. */
  readonly earlierResults?: readonly JsonValue[]
  readonly imports: Readonly<Record<string, string>>
  readonly builtins: Readonly<Record<string, string>>
  /**
   * `chronolog:machine`: the emulators this invocation may open. Only a derivation runner sets it, from
   * the descriptor it runs; a binding's `builtins` never grants it, and nested invocations never inherit it.
   */
  readonly machine?: MachineGrant | undefined
  /**
   * Told, once the invocation ends, the RAM pages each machine it checkpointed touched
   * (`MachineWorkingSet`): a hint for prefetching a later resume, never part of its result.
   */
  readonly onMachineWorkingSets?: ((sets: readonly MachineWorkingSet[]) => void) | undefined
  /**
   * `chronolog:derive`: the host that answers this invocation's derivation requests (see
   * `DerivationTable`). Set by the fold for bindings granted derivations; never by `builtins`, and
   * nested invocations never inherit it.
   */
  readonly derive?: DeriveHost | undefined
  readonly topicBindings?: Readonly<Record<string, { readonly module: string; readonly export?: string; readonly config?: JsonValue; readonly closedImports?: boolean; readonly imports?: Readonly<Record<string, string>> }>>
  readonly moduleSpecifier: string
  /** When true, module resolution forbids fallback to ambient `$reducers.imports`. */
  readonly closedImports?: boolean
  readonly exportName: string
  readonly method: 'reduce' | 'query' | 'describe' | 'derive'
  /**
   * Lowercase-hex log id exposed read-only as `ctx.logId` on every reduce/query/describe
   * invocation. `null` only for log-independent derivations (`derive`).
   */
  readonly logId: string | null
  readonly state: JsonValue
  /** The topic `state` is, if the caller knows: a worker that holds it isn't sent it again. */
  readonly stateTopic?: string
  readonly payload: JsonValue
  readonly tx?: {
    readonly logId?: string
    readonly intent?: string
    readonly updateIndex?: number
    /** The command's own id (kernel `commandIdOf`). */
    readonly opId: string
    /** Which topic's program sent the commands of an `applyFrom`, and with which command. */
    readonly from?: { readonly topic: string; readonly program: string; readonly opId: string }
    /**
     * Page log: the fact id of the write being folded (every part of a multi-part write shares
     * it), the id `ctx.topicLastOpId` / `ctx.authorLastOpId` name once it is accepted.
     */
    readonly factId?: string
    readonly author: string
    readonly authorTimestampMs: number
    /** What the author's clock said when this ran for them. Left out: the date. */
    readonly clockMs?: number
    readonly operationId: string
    readonly visibility?: 'public' | 'encrypted'
    readonly updates?: readonly { readonly topic: string; readonly input: JsonValue }[]
    /** What the write shows of other logs, checked. */
    readonly shown?: readonly JsonValue[]
  }
  /** Visible topic states; read lazily by `ctx.topic()` / `ctx.query()` through host calls. */
  readonly topics: Readonly<Record<string, JsonValue>>
  /** Those the entry names. A WASM program is handed the states of these and no others, since it can't ask for one. */
  readonly named?: readonly string[]
  /**
   * What content the invocation may read, so that what it reads is a function of its inputs and not
   * of what this device happens to hold. Given, every content root it opens (`chronolog:cas` reads,
   * page, prolly and SQLite roots, `chronolog:wasm` modules) and every link it writes must be
   * `declared`, referenced from its state, a readable topic or its binding's `config`
   * (`contentResourceHashes`), produced by the invocation, linked from a node it read, or named in a
   * `chronolog:derive` answer; anything else ends it as `content:undeclared` before any read, and so
   * does a returned value, or a derivation request, that references such content. Nested queries
   * inherit it. The page-log fold passes the content a fact declares (its references), which the
   * service holds before it settles the fact, so a fold never waits on content nobody publishes.
   * A derivation run gets the content its request and descriptor name (see `DerivationTable`).
   */
  readonly contentReads?: { readonly declared: readonly string[] }
  /** The topic binding's `config`, exposed deep-frozen as `ctx.config`. */
  readonly config?: JsonValue
  readonly cas: ContentAddressedStore
  readonly casPartition: CasPartition
  /** Optional observer for CAS inputs: `chronolog:cas.get()` reads and page/prolly roots not derived from the state (for GC/replay pinning). */
  readonly onCasRead?: (hash: string) => void
  readonly readOnly: boolean
  readonly maxMemoryBytes: number
  /** Deterministic fuel budget (genesis `limits.maxFuel`), shared by nested calls and host bridges. */
  readonly maxFuel: number
  /** Optional sovereign on-log CostSchedule parameterizing the native FuelMeter jet directly. */
  readonly costSchedule?: CostSchedule
  /** Include deterministic `UsageVector` on `ReducerInvocationResult` (always enabled when `costSchedule` is set). */
  readonly reportUsage?: boolean
  /**
   * Run unmetered: `maxFuel` is ignored, the invocation keeps the deterministic
   * memory and stack limits, and a LOCAL wall-clock watchdog (`unmeteredWatchdogMs`) stops a
   * consensus call that hangs with `ReducerStuckError` (never an outcome).
   */
  readonly unmetered?: boolean
  /** `perfCounters()` label of the invoked binding (`reducer.<tier>.<label>.{calls,fuel,ms}`). */
  readonly perfLabel?: string
  /**
   * True only for local, non-consensus reads (UI `query()`/`describe()`): enables the wall-clock
   * watchdog (`OperationalTimeoutError`) and runtime pooling. Consensus calls (reduce,
   * nested queries) leave it unset: they are bounded by fuel alone
   * and run in a fresh QuickJS runtime so GC/memory-limit behaviour is history-independent.
   */
  readonly local?: boolean
  /**
   * True for a query whose answer only this device goes by: it may hear that content is not here (`changedKeys` of `chronolog:prolly`). Unset for a command, a
   * query that a program makes, and an answer that others compare with their own.
   */
  readonly ownRead?: boolean
  /**
   * Who waits for this call, for a pooled host's scheduling (`WorkerReducerHost`): default `own`
   * for a local call, else `ingest`. Scheduling only: never posted to a worker, never part of a
   * key, memo or result.
   */
  readonly priority?: ComputePriority
  /**
   * The call that made this one waits on it (a log query a derivation run asks while its reducer
   * call waits): a pooled host never queues it behind other work. Scheduling only, as `priority`.
   */
  readonly nested?: boolean
  /**
   * Start the program and call nothing (`programStart`): its module graph is loaded, compiled and
   * evaluated, what it imports is loaded, and the next call with the same program finds that done
   * (`quickjs-images.ts`). The answer is null; whatever it is, it is no outcome of the program.
   */
  readonly startOnly?: true
}

export type ReducerInvocationResult =
  | { readonly ok: true; readonly value: JsonValue; readonly usage?: UsageVector; /** What a command asked `ctx.before` and `ctx.deadline`. */ readonly deadlines?: Deadlines }
  | { readonly ok: false; readonly code: string; readonly detail?: string; readonly usage?: UsageVector }

const CRYPTO_MODULE_SHIM = `
const _h = globalThis.__chronologHost;
const _sha256 = _h.sha256, _hmacSha256 = _h.hmacSha256, _verifyMLDSA65 = _h.verifyMLDSA65, _verifyP256 = _h.verifyP256, _canonicalJson = _h.canonicalJson, _Str = String;
delete _h.sha256; delete _h.hmacSha256; delete _h.verifyMLDSA65; delete _h.verifyP256; delete _h.canonicalJson;
export function sha256(input) { return input instanceof Uint8Array ? _sha256(Array.from(input), true) : _sha256(input); }
export function hmacSha256(keyHex, message) { return message instanceof Uint8Array ? _hmacSha256(keyHex, Array.from(message), true) : _hmacSha256(keyHex, message); }
export function verifyMLDSA65(pubKeyHex, message, sigHex) { return message instanceof Uint8Array ? _verifyMLDSA65(pubKeyHex, Array.from(message), sigHex, true) : _verifyMLDSA65(pubKeyHex, message, sigHex); }
export function verifyP256(pubKeyHex, message, sigHex, format) { return message instanceof Uint8Array ? _verifyP256(pubKeyHex, Array.from(message), sigHex, _Str(format), true) : _verifyP256(pubKeyHex, message, sigHex, _Str(format)); }
export function canonicalJson(value, limits) { return limits === undefined ? _canonicalJson(value) : _canonicalJson(value, limits); }
`

const CAS_MODULE_SHIM = `
const _h = globalThis.__chronologHost;
const _casPut = _h.casPut, _casGet = _h.casGet;
delete _h.casPut; delete _h.casGet;
export function put(bytes, links = []) { return _casPut(bytes instanceof Uint8Array ? Array.from(bytes) : bytes, links); }
export function get(hash) { return _casGet(hash); }
`


/** `blob@2`: a blob's size, and a range of its bytes. */
const BLOB_MODULE_SHIM = `
const _h = globalThis.__chronologHost;
const _size = _h.blobSize, _read = _h.blobRead, _U8 = Uint8Array, _Num = Number;
delete _h.blobSize; delete _h.blobRead;
export function size(ref) { return _size(ref); }
export function read(ref, offset, length) { return new _U8(_read(ref, _Num(offset), _Num(length))); }
`

const WASM_MODULE_SHIM = `
const _h = globalThis.__chronologHost;
const _wasmInvoke = _h.wasmInvoke, _wasmInvokeJson = _h.wasmInvokeJson, _parse = JSON.parse, _stringify = JSON.stringify, _Str = String;
delete _h.wasmInvoke; delete _h.wasmInvokeJson;
export function invoke(wasmHashOrRef, exportName, args = []) {
  return _parse(_wasmInvoke(_Str(wasmHashOrRef), _Str(exportName), _stringify(args ?? [])));
}
export function invokeJson(wasmHashOrRef, exportName, input = null) {
  return _parse(_wasmInvokeJson(_Str(wasmHashOrRef), _Str(exportName), _stringify(input === undefined ? null : input)));
}
`

const SQLITE_MODULE_SHIM = `
const _h = globalThis.__chronologHost;
const _sqlOpen = _h.sqlOpen, _sqlExec = _h.sqlExec, _sqlQuery = _h.sqlQuery, _sqlValidateExpr = _h.sqlValidateExpr, _sqlCommit = _h.sqlCommit, _sqlClose = _h.sqlClose;
const _parse = JSON.parse, _stringify = JSON.stringify, _Str = String;
delete _h.sqlOpen; delete _h.sqlExec; delete _h.sqlQuery; delete _h.sqlValidateExpr; delete _h.sqlCommit; delete _h.sqlClose;
export function openDb(dbRoot = null) {
  const handleId = _sqlOpen(dbRoot);
  return {
    exec(sql, params = [], options = {}) {
      return _parse(_sqlExec(handleId, _Str(sql), _stringify(params ?? []), _stringify(options ?? {})));
    },
    query(sql, params = []) {
      return _parse(_sqlQuery(handleId, _Str(sql), _stringify(params ?? [])));
    },
    validateExpr(table, sqlOp, expr) {
      _sqlValidateExpr(handleId, _Str(table), _Str(sqlOp), _Str(expr));
    },
    commit() {
      return _sqlCommit(handleId);
    },
    close() {
      _sqlClose(handleId);
    },
  };
}
`

/**
 * Determinism prelude, evaluated first in every fresh context (before any module body). Its
 * completion value hands the host the intrinsics and two tiny helpers it needs, so the per-call
 * `ctx` object is assembled from host functions without compiling a JS stub per invocation:
 * `[JSON, JSON.parse, JSON.stringify, String, Object.is, makeCtx, __viewExport, __viewRoot, __viewBind]`
 * (the JSON view bridge of `vm-json-bridge.ts`).
 */
const DETERMINISM_PRELUDE = `
// A key called __proto__ is data like any other: without this accessor, \`copy[key] = value\` and Object.assign
// set it as the copy's own property, not its prototype. Object.getPrototypeOf and { __proto__: … } work as ever.
delete Object.prototype.__proto__;
Object.defineProperty(globalThis, 'Date', { value: undefined, writable: false, configurable: false });
// No dynamic code: reducers are hash-pinned modules, and the parser behind eval / Function spends the
// most native stack per deterministic stack byte of any path (see QUICKJS_STACK_BYTES). The
// constructors stay in place for \`instanceof\` / \`typeof\` checks but throw when called.
const __noDynamicCode = (C) => {
  const D = function () { throw new EvalError('DYNAMIC_CODE_DISABLED'); };
  Object.defineProperty(D, 'prototype', { value: C.prototype, writable: false, configurable: false });
  Object.defineProperty(D, 'name', { value: C.name });
  Object.defineProperty(C.prototype, 'constructor', { value: D, writable: false, configurable: false });
  return D;
};
Object.defineProperty(globalThis, 'Function', { value: __noDynamicCode(Function), writable: false, configurable: false });
for (const C of [(function* () {}).constructor, (async function () {}).constructor, (async function* () {}).constructor]) __noDynamicCode(C);
Object.defineProperty(globalThis, 'eval', { value: function eval() { throw new EvalError('DYNAMIC_CODE_DISABLED'); }, writable: false, configurable: false });
Object.defineProperty(Math, 'random', { value: () => { throw new Error('NONDETERMINISTIC_MATH_RANDOM'); }, writable: false, configurable: false });
for (const k of ['Intl', 'performance', 'WeakRef', 'FinalizationRegistry']) {
  if (typeof globalThis[k] !== 'undefined') {
    Object.defineProperty(globalThis, k, { value: undefined, writable: false, configurable: false });
  }
}
const _freeze = Object.freeze;
const _isFrozen = Object.isFrozen;
const _keys = Object.keys;
const _getProto = Object.getPrototypeOf;
const _isArray = Array.isArray;
const _isFinite = Number.isFinite;
const _objProto = Object.prototype;
const __deepFreeze = (val) => {
  if (val === null || typeof val !== 'object') return val;
  if (_isFrozen(val)) return val;
  _freeze(val);
  if (_isArray(val)) {
    for (let i = 0; i < val.length; i++) __deepFreeze(val[i]);
  } else {
    for (const k of _keys(val)) __deepFreeze(val[k]);
  }
  return val;
};
${REDUCER_REJECTION_PRELUDE}
const _stringify = JSON.stringify;
${VIEW_PRELUDE}
[JSON, JSON.parse, _stringify, String, Object.is,
  (topic, query, can, topicLastOpId, authorLastOpId, authorLastOpTime, effectId, results, resultOf, before, deadline, domainTopic, domainQuery, config, logId, hasDomain, txShown) => {
    const _ofMatch = (of, f) => {
      if (!f) return true;
      if (f.source !== undefined) return of === f.source;
      if (f.logId !== undefined && f.domain !== undefined) return _isArray(of) && of.length === 2 && of[0] === f.logId && of[1] === f.domain;
      if (f.domain !== undefined) return _isArray(of) && of.length === 2 && (of[0] === 'self' || f.logId === undefined) && of[1] === f.domain;
      return true;
    };
    const _pathEq = (a, b) => {
      if (!_isArray(a) || !_isArray(b) || a.length !== b.length) return false;
      for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
      return true;
    };
    const _pathStarts = (p, prefix) => {
      if (!_isArray(p) || !_isArray(prefix) || p.length < prefix.length) return false;
      for (let i = 0; i < prefix.length; i++) if (p[i] !== prefix[i]) return false;
      return true;
    };
    const shownRow = (filter) => {
      if (!_isArray(txShown) || !filter || !_isArray(filter.prefix)) return null;
      const prefix = filter.prefix;
      for (let i = 0; i < txShown.length; i++) {
        const entry = txShown[i];
        if (!entry || !_ofMatch(entry.of, filter) || !_isArray(entry.rows)) continue;
        let exact = null;
        let hasExact = false;
        let hasTaken = false;
        const fields = {};
        let fieldCount = 0;
        for (let j = 0; j < entry.rows.length; j++) {
          const r = entry.rows[j];
          if (!r || !_pathStarts(r.path, prefix)) continue;
          if (r.taken !== null && r.taken !== undefined) hasTaken = true;
          if (r.path.length === prefix.length) {
            if (r.found === 'value') { exact = r.value; hasExact = true; }
          } else if (r.path.length === prefix.length + 1 && r.found === 'value') {
            fields[String(r.path[prefix.length])] = r.value;
            fieldCount++;
          }
        }
        if (filter.taken === true && !hasTaken) continue;
        if (fieldCount > 0) return __deepFreeze(fields);
        if (hasExact) return __deepFreeze(exact);
      }
      return null;
    };
    const shownZk = (filter) => {
      if (!_isArray(txShown)) return null;
      for (let i = 0; i < txShown.length; i++) {
        const entry = txShown[i];
        if (!entry || !entry.zk || !_ofMatch(entry.of, filter)) continue;
        const z = entry.zk;
        if (filter) {
          if (filter.verifier !== undefined && z.verifier !== filter.verifier) continue;
          if (filter.shape !== undefined && z.shape !== filter.shape) continue;
          if (filter.anchorPath !== undefined && !_pathEq(z.anchorPath, filter.anchorPath)) continue;
        }
        return z;
      }
      return null;
    };
    return _freeze({ logId, topic, query, can, before, deadline, reject: __reject, topicLastOpId, authorLastOpId, authorLastOpTime, results, resultOf, shownRow, shownZk, config,
      ...(hasDomain ? { domain: (name) => _freeze({ topic: (t) => domainTopic(name, t), query: (t, q) => domainQuery(name, t, q) }) } : {}),
      effectId(slot) {
        const result = effectId(slot);
        if (result.code) __reject(result.code);
        return result.id;
      }
    });
  },
  __viewExport, __viewRoot, __viewBind];
`

/**
 * Whether `actor` holds `capability` on the log: what `ctx.can` and SQL `chronolog_can()` answer. A
 * name that is neither a standard word (`LOG_PROGRAM_CAPABILITY_NAMES`), nor one the log declares, nor a circle's is a
 * program error, not a no.
 */
/** The states of the topics `names` lists that are there. Only these are read. */
function statesOf(topics: Readonly<Record<string, JsonValue>>, names: readonly string[] = []): Record<string, JsonValue> {
  const out: Record<string, JsonValue> = {}
  for (const name of names) if (Object.hasOwn(topics, name)) setOwn(out, name, topics[name]!)
  return out
}

function programCan(input: ReducerInvocationInput, capability: string, actor: string): boolean {
  const { authorityGrants: grants, declaredCapabilities: declared = [] } = input
  if (!LOG_PROGRAM_CAPABILITY_NAMES.has(capability) && !declared.includes(capability) && !isCircle(capability)) {
    throw new Error(`capability:unknown: ${JSON.stringify(capability)} is not a program capability on this log (one of ${[...LOG_PROGRAM_CAPABILITY_NAMES, ...declared].join(', ')})`)
  }
  return grants !== undefined && Object.hasOwn(grants, actor) && grants[actor]!.includes(capability)
}

/** Carries a VM exception out of a host-side coercion so a host `ctx` method can rethrow it unchanged. */
class VmThrow extends Error {
  constructor(readonly error: QuickJSHandle) { super('VM_EXCEPTION') }
}

/** Set when an invocation reads anything beyond its arguments (ctx members, stateful builtins). */
interface PurityProbe { touched: boolean }

const NESTED_QUERY_MEMO_MAX = 512

/**
 * JSON of a config value (`imports`, `builtins`, binding `config`), memoized per object: like topic
 * states (`jsonDigest`), config containers are immutable once built, and the same objects come with
 * every call of a pass, so the memo keys below serialize the import map once.
 */
const configJsonMemo = new WeakMap<object, string>()
function configJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value ?? null)
  let json = configJsonMemo.get(value)
  if (json === undefined) { json = JSON.stringify(value); configJsonMemo.set(value, json) }
  return json
}

const referencesJsonMemo = new WeakMap<object, string>()
/** An import map (or the builtins) whatever order its names were written in: an app names its modules in one, the log keeps them in another. */
function referencesJson(value: Readonly<Record<string, string>>): string {
  let json = referencesJsonMemo.get(value)
  if (json === undefined) { json = JSON.stringify(Object.entries(value).sort(([a], [b]) => a < b ? -1 : 1)); referencesJsonMemo.set(value, json) }
  return json
}

const deriveViews = new WeakMap<ReducerInvocationInput, DeriveView>()

/** An invocation's view of the log for `chronolog:derive`: one object per invocation, every attempt. */
function deriveView(input: ReducerInvocationInput): DeriveView {
  let view = deriveViews.get(input)
  if (view === undefined) {
    view = { topics: input.topics, topicBindings: input.topicBindings, imports: input.imports }
    deriveViews.set(input, view)
  }
  return view
}

function nestedQueryMemoKey(input: ReducerInvocationInput, depth: number, payloadJson: string, enclosingStackBytes: number): string {
  // The state enters by its (memoized) Merkle hash, so building the key costs O(1) in its size.
  // The enclosing runtimes' stack decides the nested one's (`quickjsNestedStackBytes`).
  // What `ctx.can()` answers from isn't in it: a query that asked is not remembered (`PurityProbe`).
  return JSON.stringify([
    depth, enclosingStackBytes, input.local === true, input.closedImports === true, input.moduleSpecifier, input.exportName, input.logId, input.casPartition,
    input.maxMemoryBytes, jsonDigest(input.state).hash,
  ]) + '\u0000' + configJson(input.imports) + '\u0000' + configJson(input.builtins) + '\u0000' + configJson(input.config) +
    '\u0000' + payloadJson
}

/** Per-invocation entry module name (also what a reducer resolves `__chronolog_entry__` to). */
const ENTRY_MODULE_NAME = '__chronolog_entry__'
const VALID_EXPORT_ID = /^[A-Za-z_$][A-Za-z0-9_$]*$/u

/** Entry module: imports the target export and re-exports it as `default` for the host to read. */
function entryModuleSource(moduleSpecifier: string, exportName: string): string {
  if (!VALID_EXPORT_ID.test(exportName)) throw new Error(`INVALID_EXPORT_NAME:${exportName}`)
  return exportName === 'default'
    ? `import __target from ${JSON.stringify(moduleSpecifier)};\nexport default __target;`
    : `import { ${exportName} as __target } from ${JSON.stringify(moduleSpecifier)};\nexport default __target;`
}

type HostBuiltin = 'chronolog:crypto' | 'chronolog:cas' | 'chronolog:blob' | 'chronolog:wasm' | 'chronolog:sqlite' | 'chronolog:pages' | 'chronolog:prolly' | 'chronolog:machine' | 'chronolog:derive'

/** `ctx` members implemented by host functions, in the prelude's `makeCtx` argument order. */
const CTX_MEMBER_NAMES = ['topic', 'query', 'can', 'topicLastOpId', 'authorLastOpId', 'authorLastOpTime', 'effectId', 'results', 'resultOf', 'before', 'deadline', 'domainTopic', 'domainQuery'] as const
type CtxMemberName = typeof CTX_MEMBER_NAMES[number]

/** The per-invocation host side every VM callback of a (possibly restored) phase 1 goes through. */
interface VmCall {
  interrupt(): boolean
  load(moduleName: string): string | { error: Error }
  normalize(baseModuleName: string, requestedName: string): string | { error: Error }
  host(name: string, args: QuickJSHandle[]): QuickJSHandle | void
  member(name: string, args: QuickJSHandle[]): QuickJSHandle | { error: QuickJSHandle } | { value: QuickJSHandle }
  /** Fill (or, with a key, one-key lookup) message of a lazy JSON view (`vm-json-bridge.ts`). */
  view(idH: QuickJSHandle, keyH: QuickJSHandle | undefined): QuickJSHandle
}

const UNBOUND_CALL: VmCall = {
  interrupt: () => true,
  load: () => ({ error: new Error('VM_CALL_UNBOUND') }),
  normalize: () => ({ error: new Error('VM_CALL_UNBOUND') }),
  host: () => { throw new Error('VM_CALL_UNBOUND') },
  member: () => { throw new Error('VM_CALL_UNBOUND') },
  view: () => { throw new Error('VM_CALL_UNBOUND') },
}

/** Phase-1 handles of a captured image (they live in the image's memory). */
interface VmShell {
  readonly cell: { call: VmCall }
  readonly hostObj: QuickJSHandle
  readonly intrinsics: readonly QuickJSHandle[]
  readonly members: readonly QuickJSHandle[]
  readonly viewNode: QuickJSHandle
  readonly entry: QuickJSHandle
  readonly installed: readonly HostBuiltin[]
  /** Module CAS hashes phase 1 resolved. */
  readonly modules: readonly string[]
  /** The meter charges phase 1 made, replayed on every restore. */
  readonly charges: FuelRecording
  /** Interrupt ticks phase 1 counted (where phase 2's memory checks fall). */
  readonly ticks: number
}

/**
 * The result with the meter's usage when the caller asked for it (`reportUsage` / `costSchedule`),
 * on every outcome: one that ends in phase 1 (module load, fuel, memory) reports what it charged.
 */
function withUsage(input: ReducerInvocationInput, result: ReducerInvocationResult, fuel: FuelMeter): ReducerInvocationResult {
  if (result.usage !== undefined || (input.costSchedule === undefined && input.reportUsage !== true)) return result
  return { ...result, usage: fuel.usage() }
}

/** Everything phase 1 depends on. */
function vmImageKey(input: ReducerInvocationInput, depth: number, sqliteBuiltinId: string | null, enclosingStackBytes: number): string {
  return JSON.stringify([
    depth, enclosingStackBytes, input.maxMemoryBytes, input.casPartition === 'public' ? 'public' : 'any', sqliteBuiltinId,
    input.closedImports === true, input.moduleSpecifier, input.exportName, input.machine ?? null, input.derive !== undefined,
  ]) + '\u0000' + referencesJson(input.builtins) + '\u0000' + referencesJson(input.imports)
}

/** Drivers that opened a database already: the first one costs tens of milliseconds, whatever it holds. */
const startedSqlite = new WeakSet<SqliteBuiltinDriver>()

/** Open an empty database once, read-only, and forget it. */
function startSqlite(driver: SqliteBuiltinDriver, cas: ContentAddressedStore): void {
  if (startedSqlite.has(driver)) return
  startedSqlite.add(driver)
  const db = driver.openDb({ dbRoot: null, cas, partition: 'private', actor: '0'.repeat(3904), opId: '0'.repeat(64), opTimeMs: 0n, readOnly: true, onMissingCas: hash => { throw new Error(hash) } })
  try { db.query('SELECT count(*) FROM sqlite_master') } finally { db.close() }
}

/** `globalThis.__chronologHost` methods installed when the corresponding builtin shim is loaded. */
const HOST_BUILTIN_FUNCTIONS: Readonly<Record<HostBuiltin, readonly string[]>> = {
  'chronolog:crypto': ['sha256', 'hmacSha256', 'verifyMLDSA65', 'verifyP256', 'canonicalJson'],
  'chronolog:cas': ['casPut', 'casGet'],
  'chronolog:blob': ['blobSize', 'blobRead'],
  'chronolog:wasm': ['wasmInvoke', 'wasmInvokeJson'],
  'chronolog:sqlite': ['sqlOpen', 'sqlExec', 'sqlQuery', 'sqlValidateExpr', 'sqlCommit', 'sqlClose'],
  'chronolog:pages': ['pagesOpen', 'pagesSize', 'pagesPageSize', 'pagesRead', 'pagesWrite', 'pagesTruncate', 'pagesCommit', 'pagesClose', 'pagesDiff'],
  'chronolog:prolly': ['prollyEmpty', 'prollyGet', 'prollyMutate', 'prollyRange', 'prollyCount', 'prollySpliceTree', 'prollyChangedKeys'],
  'chronolog:machine': ['machineOpen', 'machineStep', 'machineRead9p', 'machineComplete9p', 'machineVsockPush', 'machineVsockDrain', 'machineUart', 'machineCheckpoint', 'machineClose'],
  'chronolog:derive': ['deriveRun'],
}

/** The `tx` argument as the reducer sees it (`payload` included), or null. */
function txJson(input: ReducerInvocationInput): JsonValue {
  return input.tx === undefined ? null : { ...input.tx, clockMs: input.tx.clockMs ?? input.tx.authorTimestampMs, factFuel: input.maxFuel, payload: input.payload }
}

/**
 * Note: `@jitl/quickjs-ng-wasmfile-release-sync@0.32.0` omits `BigInt` whenever custom `intrinsics`
 * flags are passed to `runtime.newContext(...)` (because `QTS_NewContext` switches to `JS_NewContextRaw`
 * without `JS_AddIntrinsicBigInt`). We therefore use `runtime.newContext()` so deterministic `BigInt`
 * remains available to reducers, and lock out `Date`, `performance`, `Intl`, `WeakRef`, and
 * `FinalizationRegistry` in `DETERMINISM_PRELUDE`.
 */


let defaultQuickJsPromise: Promise<QuickJSWASMModule> | null = null
let defaultQuickJsResolved: QuickJSWASMModule | null = null
/**
 * One QuickJS WASM instance per compiled module (e.g. a Cloudflare Worker's static import), shared by
 * every sandbox. Each invocation still gets a fresh context, so sharing the instance cannot leak state;
 * it removes a per-kernel instantiation and its 16 MiB initial heap.
 */
const sharedQuickJs = new WeakMap<WebAssembly.Module, Promise<QuickJSWASMModule>>()
const sharedQuickJsResolved = new WeakMap<WebAssembly.Module, QuickJSWASMModule>()
/** Instances whose state a host-native stack overflow may have corrupted; never handed out again. */
const retiredQuickJs = new WeakSet<QuickJSWASMModule>()

function getLoadedQuickJsModule(wasmModule?: WebAssembly.Module): QuickJSWASMModule | null {
  const resolved = wasmModule !== undefined ? sharedQuickJsResolved.get(wasmModule) ?? null : defaultQuickJsResolved
  if (resolved !== null && !retiredQuickJs.has(resolved)) return resolved
  return null
}

export async function loadQuickJsModule(wasmModule?: WebAssembly.Module): Promise<QuickJSWASMModule> {
  const syncBase = baseVariant as unknown as QuickJSSyncVariant
  if (wasmModule !== undefined) {
    let shared = sharedQuickJs.get(wasmModule)
    if (shared === undefined) {
      shared = newQuickJSWASMModuleFromVariant(newVariant(syncBase, { wasmModule }))
      sharedQuickJs.set(wasmModule, shared)
      shared.catch(() => sharedQuickJs.delete(wasmModule))
    }
    const qjs = await shared
    if (!retiredQuickJs.has(qjs)) {
      sharedQuickJsResolved.set(wasmModule, qjs)
      return qjs
    }
    if (sharedQuickJsResolved.get(wasmModule) === qjs) sharedQuickJsResolved.delete(wasmModule)
    if (sharedQuickJs.get(wasmModule) === shared) sharedQuickJs.delete(wasmModule)
    return loadQuickJsModule(wasmModule)
  }
  if (defaultQuickJsPromise === null) {
    defaultQuickJsPromise = newQuickJSWASMModuleFromVariant(syncBase).catch(err => {
      defaultQuickJsPromise = null
      throw err
    })
  }
  const current = defaultQuickJsPromise
  const qjs = await current
  if (!retiredQuickJs.has(qjs)) {
    defaultQuickJsResolved = qjs
    return qjs
  }
  if (defaultQuickJsResolved === qjs) defaultQuickJsResolved = null
  if (defaultQuickJsPromise === current) defaultQuickJsPromise = null
  return loadQuickJsModule()
}

/**
 * Per-invocation-tree stack state shared with nested queries. `exhausted` latches any stack
 * exhaustion that must end the whole invocation; `corrupted` marks a host-native overflow that
 * unwound through QuickJS's WASM frames (its runtime state can no longer be trusted or freed).
 */
interface StackLatch {
  exhausted: boolean
  corrupted: boolean
  /**
   * The device failed under the invocation (storage, memory growth, a host allocation): latched by
   * every host bridge and by the guarded CAS at the fault's source, shared with nested queries, and
   * thrown out of the invocation whatever the program did with the error it saw.
   */
  hostFault: HostFaultError | null
  /** Content outside the invocation's `contentReads` it reached for: the call ends `content:undeclared`. */
  undeclaredContent: string | undefined
  /** Stack budgets of the runtimes running now, outermost first summed (`quickjsNestedStackBytes`). */
  stackBytes: number
}

function newStackLatch(): StackLatch {
  return { exhausted: false, corrupted: false, hostFault: null, undeclaredContent: undefined, stackBytes: 0 }
}

/** Uncatchable host-level signal that the invocation's stack is exhausted (see `QUICKJS_STACK_BYTES`). */
class StackExhaustedSignal extends Error {
  constructor() {
    super('STACK_EXHAUSTED')
    this.name = 'StackExhaustedSignal'
  }
}

/** Split a bare specifier (e.g. '@scope/pkg/sub' or 'pkg/sub') into package name + export subpath. */
function splitBareSpecifier(spec: string): { readonly pkgName: string; readonly subpath: string } {
  if (spec.startsWith('@')) {
    const parts = spec.split('/')
    if (parts.length >= 2) {
      const pkgName = `${parts[0]!}/${parts[1]!}`
      const rest = parts.slice(2).join('/')
      return { pkgName, subpath: rest.length === 0 ? '.' : `./${rest}` }
    }
  }
  const slash = spec.indexOf('/')
  if (slash < 0) return { pkgName: spec, subpath: '.' }
  return { pkgName: spec.slice(0, slash), subpath: `./${spec.slice(slash + 1)}` }
}

type DecodedCasModule =
  | { readonly kind: 'package'; readonly pkg: ChronologPackageNode }
  | { readonly kind: 'source'; readonly text: string }

export class QuickJsSandbox {
  readonly #wasmModule: WebAssembly.Module | undefined
  #sqliteDriver: SqliteBuiltinDriver | undefined
  readonly #builtins: BuiltinRuntime | undefined
  readonly #watchdogMs: number
  readonly #unmeteredWatchdogMs: number
  readonly #runtimePool: ({ readonly qjs: QuickJSWASMModule; readonly runtime: QuickJSRuntime } | undefined)[] = []
  /**
   * Results of pure nested queries: key -> result JSON and the fuel the call consumed. Only
   * successful calls that touched no ctx member or stateful builtin are recorded, so the result is
   * a function of the key alone. Each runtime has its own deterministic stack budget
   * (`quickjsNestedStackBytes`: of its module and the enclosing runtimes' budgets, in the key) and a
   * fresh runtime per consensus call, so a hit charges exactly the fuel a cold run would and ends
   * the same way.
   */
  readonly #nestedQueryMemo = new Map<string, { readonly value: JsonValue; readonly charges: FuelRecording }>()
  /** Content-addressed immutable cache: casHash -> parsed chronolog-pkg/v1 manifest or decoded UTF-8 JS source. */
  readonly #moduleCache = new Map<string, DecodedCasModule>()
  /** Runs the WebAssembly of programs. Few have any, so its code comes with the first call that does. */
  #wasmSandbox: WasmSandbox | null = null
  readonly #jetRegistry: JetRegistry | undefined
  readonly #auditMode: boolean
  /** Each running top-level invocation's machine calls, across its attempts (`MachineCallLog`). */
  readonly #machineLogs = new WeakMap<ReducerInvocationInput, MachineCallLog>()
  /** What runs machines: loaded before the first invocation that may open one. */
  #machines: typeof Machines | undefined
  /** The invocation tree running now: where the guarded CAS reports a host fault (`#guardCas`). */
  #faultLatch: StackLatch | null = null
  readonly #faultSink = { fault: (err: HostFaultError): void => { if (this.#faultLatch !== null) this.#faultLatch.hostFault ??= err } }

  /** `cas` as the program's builtins see it: every storage failure a host fault (`guardedCasOf`). */
  #guardCas(cas: ContentAddressedStore): ContentAddressedStore {
    return guardedCasOf(this, cas, () => this.#faultSink)
  }

  constructor(options: QuickJsSandboxOptions = {}) {
    this.#wasmModule = options.wasmModule
    // Warm the shared instance; invocations resolve it again (a retired instance is replaced).
    loadQuickJsModule(options.wasmModule).catch(() => { /* surfaced by the first invocation */ })
    this.#sqliteDriver = options.sqliteDriver
    this.#builtins = options.builtins
    this.#watchdogMs = options.watchdogMs ?? 2_000
    this.#unmeteredWatchdogMs = options.unmeteredWatchdogMs ?? 30_000
    this.#vmImages = options.vmImages !== false
    this.#nestedMemo = options.nestedQueryMemo !== false
    this.#jetRegistry = options.jetRegistry
    this.#auditMode = options.auditMode === true
  }

  readonly #vmImages: boolean
  readonly #nestedMemo: boolean

  /** Whether this sandbox can read every module an image compiled (as a fresh phase 1 would). */
  #imageModulesAvailable(modules: readonly string[], cas: ContentAddressedStore, readPartition: CasPartition | 'any'): boolean {
    try {
      for (const hash of modules) this.#inspectCasModuleSync(hash, cas, readPartition, h => { throw new MissingDependencyError(h, 'module') })
      return true
    } catch (err) {
      if (err instanceof MissingDependencyError) return false
      throw err
    }
  }

  /**
   * Whether this sandbox may run an image whose phase 1 imported `installed`, as a fresh phase 1
   * would let it: images are shared per engine module, so another sandbox (another session, another
   * runtime) may have built it. The import of a provided builtin goes through this sandbox's
   * runtime: `chronolog:machine` must be loaded there (else a fresh phase 1 interrupts and loads it,
   * so its state and progress show), and every use is noted (prefetch hints read it).
   */
  #imageBuiltinsProvided(installed: readonly HostBuiltin[], logId: string | null): boolean {
    const builtins = this.#builtins
    if (builtins === undefined) return true
    for (const name of installed) {
      if (name === 'chronolog:machine' && builtins.provider('chronolog:machine') !== undefined && builtins.ready('chronolog:machine') === undefined) return false
    }
    for (const name of installed) if (name === 'chronolog:machine' || name === 'chronolog:sqlite') builtins.noteUse(name, logId)
    return true
  }

  get sqliteBuiltinId(): string | null {
    return this.#sqliteDriver?.builtinId ?? null
  }

  /** The heavy builtins this sandbox loads on demand. */
  get builtins(): BuiltinRuntime | undefined {
    return this.#builtins
  }

  /** Local accelerator registry configured on this sandbox, if any. */
  get jetRegistry(): JetRegistry | undefined {
    return this.#jetRegistry
  }

  /** Whether jets are bypassed in favor of canonical WebAssembly execution. */
  get auditMode(): boolean {
    return this.#auditMode
  }

  /** Take drivers a prefetch already loaded (so an invocation needs no interrupted first attempt). */
  #adoptReady(): void {
    if (this.#sqliteDriver === undefined) this.#sqliteDriver = this.#builtins?.ready('chronolog:sqlite')
  }

  /** Programs (module and import map) seen to import no provided builtin that is still missing here. */
  readonly #needNothing = new Set<string>()

  /**
   * Before the first run of a program that imports a provided builtin this sandbox has not loaded:
   * load it, so that no run is interrupted and thrown away for it. What the program imports is read
   * from its module graph as far as this store holds it, and decides nothing: a run that needs more
   * is interrupted as ever (`#provide`). False when a load failed (that run ends as unsupported).
   */
  async #provideAhead(input: ReducerInvocationInput): Promise<boolean> {
    const builtins = this.#builtins
    if (builtins === undefined) return true
    const missing: ProvidedBuiltin[] = []
    if (this.#sqliteDriver === undefined && Object.hasOwn(input.builtins, 'chronolog:sqlite') && builtins.provides('chronolog:sqlite', input.builtins['chronolog:sqlite']!)) missing.push('chronolog:sqlite')
    if (input.machine !== undefined && builtins.provides('chronolog:machine', MACHINE_BUILTIN_ID) && builtins.ready('chronolog:machine') === undefined) missing.push('chronolog:machine')
    if (missing.length === 0) return true
    const program = `${missing.join()}\u0000${input.moduleSpecifier}\u0000${configJson(input.imports)}`
    if (this.#needNothing.has(program)) return true
    const need = await moduleBuiltins(input.cas, input.moduleSpecifier, input.imports, missing)
    if (need.builtins.size === 0) {
      if (!need.incomplete) this.#needNothing.add(program)
      return true
    }
    const logId = input.logId ?? null
    try {
      for (const name of need.builtins) {
        const reason = input.startOnly === true ? 'declared' : 'required'
        if (name === 'chronolog:sqlite') this.#sqliteDriver = await builtins.load(name, { logId, reason })
        else await builtins.load(name, { logId, reason })
      }
      return true
    } catch { return false }
  }

  /**
   * Load the provided builtins an interrupted invocation required; true when the sandbox now has
   * every one of them (the caller runs the invocation again from the start). A failed load leaves
   * the interruption as it was: a fault of this host, never an outcome of the program.
   */
  async #provide(error: UnsupportedReducerRuntimeError, logId: string | null): Promise<boolean> {
    const builtins = this.#builtins
    if (builtins === undefined) return false
    const required = Object.entries(error.required.builtins ?? {})
    if (required.length === 0 || error.required.js !== QUICKJS_RUNTIME_ID) return false
    for (const [name, id] of required) {
      if (!builtins.provides(name, id)) return false
    }
    for (const [name] of required) {
      if (name === 'chronolog:sqlite') {
        if (this.#sqliteDriver !== undefined && this.#sqliteDriver.builtinId !== error.required.builtins?.[name]) return false
        this.#sqliteDriver = await builtins.load('chronolog:sqlite', { logId })
      } else if (name === 'chronolog:machine') {
        await builtins.load('chronolog:machine', { logId })
      }
    }
    return true
  }

  /** Null until a program had some to run. */
  get wasmSandbox(): WasmSandbox | null {
    return this.#wasmSandbox
  }

  /** Where it isn't here yet, the call waits for it and runs again, as for a module that has to be compiled. */
  #wasm(): WasmSandbox {
    if (this.#wasmSandbox !== null) return this.#wasmSandbox
    throw new PendingWasmCompileError(async () => {
      const { WasmSandbox } = await import('./wasm-sandbox.js').catch((cause: unknown) => { throw new HostFaultError('wasm: its runtime did not load', { cause }) })
      this.#wasmSandbox ??= new WasmSandbox({ ...(this.#jetRegistry === undefined ? {} : { jetRegistry: this.#jetRegistry }), auditMode: this.#auditMode })
    }, () => { throw new HostFaultError('wasm: its runtime is not loaded') })
  }

  #disposed = false

  get disposed(): boolean { return this.#disposed }

  /** Release pooled runtimes and caches. Idempotent; later invocations throw SANDBOX_DISPOSED. */
  dispose(): void {
    this.#disposed = true
    for (let i = 0; i < this.#runtimePool.length; i++) {
      try { this.#runtimePool[i]?.runtime.dispose() } catch { /* ignore */ }
      this.#runtimePool[i] = undefined
    }
    this.#moduleCache.clear()
    this.#nestedQueryMemo.clear()
    this.#wasmSandbox?.clearCache()
  }

  /**
   * Inspect a module CAS node (demand-paging if needed) to check whether it is a pure-WASM package.
   */
  #rememberNestedQuery(key: string, value: JsonValue, charges: FuelRecording): void {
    if (this.#nestedQueryMemo.size >= NESTED_QUERY_MEMO_MAX) this.#nestedQueryMemo.delete(this.#nestedQueryMemo.keys().next().value!)
    this.#nestedQueryMemo.set(key, { value, charges })
  }

  #inspectCasModuleSync(
    hash: string,
    cas: ContentAddressedStore,
    readPartition: CasPartition | 'any',
    onMissing: (h: string) => never,
  ): DecodedCasModule {
    const cached = this.#moduleCache.get(hash)
    if (cached !== undefined) {
      // Still verify partition visibility on public-only reads!
      if (readPartition === 'public' && !cas.hasSync(hash, 'public')) {
        onMissing(hash)
      }
      return cached
    }
    const node = cas.getSync(hash, readPartition)
    if (node === null) onMissing(hash)
    const pkg = tryDecodePackageNode(node.bytes, node.links)
    let entry: DecodedCasModule
    if (pkg !== null) {
      entry = { kind: 'package', pkg }
    } else {
      const fullBytes = node.links.length === 0
        ? node.bytes
        : readBlobDagSync(cas, hash, readPartition, onMissing)
      entry = { kind: 'source', text: decodeUtf8(fullBytes) }
    }
    this.#moduleCache.set(hash, entry)
    if (this.#moduleCache.size > 1024) {
      const oldest = this.#moduleCache.keys().next().value
      if (oldest !== undefined) this.#moduleCache.delete(oldest)
    }
    return entry
  }

  /**
   * Execute one deterministic reduce/query/describe/derive call.
   * Automatically dispatches runtime === 'wasm-pure' packages to WasmSandbox and
   * JS/hybrid packages to a fresh isolated QuickJSContext with 2-arg scoped resolution.
   */
  async invoke(input: ReducerInvocationInput): Promise<ReducerInvocationResult> {
    if (input.unmetered !== true && input.perfLabel === undefined) return this.#invokeTop(input)
    const tier = input.unmetered === true ? 'unmetered' : 'metered'
    const label = `reducer.${tier}.${input.perfLabel ?? input.moduleSpecifier}`
    const start = performance.now()
    const meters: FuelMeter[] = []
    try {
      return await this.#invokeTop(input, meters)
    } finally {
      perfCount(`${label}.ms`, performance.now() - start)
      perfCount(`${label}.calls`)
      const used = meters.at(-1)?.used ?? 0
      if (used > 0) perfCount(`${label}.fuel`, used)
    }
  }

  /** The invocation's meter: its budget, or unmetered with the local watchdog (consensus calls). */
  #meterFor(input: ReducerInvocationInput): FuelMeter {
    if (input.unmetered !== true) {
      return new FuelMeter(input.maxFuel, input.costSchedule ? { costSchedule: input.costSchedule } : {})
    }
    return new FuelMeter(
      UNMETERED_FUEL,
      input.local === true
        ? (input.costSchedule ? { costSchedule: input.costSchedule } : {})
        : { deadlineMs: Date.now() + this.#unmeteredWatchdogMs, ...(input.costSchedule ? { costSchedule: input.costSchedule } : {}) },
    )
  }

  async #invokeTop(input: ReducerInvocationInput, meters: FuelMeter[] = []): Promise<ReducerInvocationResult> {
    if (this.#disposed) throw new Error('SANDBOX_DISPOSED')
    const readPartition: CasPartition | 'any' = input.casPartition === 'public' ? 'public' : 'any'

    // Demand-page loop for both pure-WASM and QuickJS invocations (each attempt starts a fresh
    // budget, so the outcome never depends on how many attempts a replica needed). A fault on a
    // node this store holds loads it (with its siblings and descendants) and retries: a node faulted
    // the first time is free, since each such fault loads a distinct node of a finite graph. Only
    // a node faulted again (dropped meanwhile: a working set beyond the retained bound) counts against
    // MAX_REPEAT_FAULTS. A node the store does not hold ends the invocation (MISSING_DEPENDENCY).
    // Nodes faulted in stay readable until the invocation ends (`retainReads`), even when the
    // working set exceeds the LRU cache.
    const faulted = new Set<string>()
    /** Bytes loaded that `retainReads` had no room for: only the read cache holds them. */
    let passing = 0
    let derivations = 0
    let hostReads = 0
    let provisions = 0
    // One count per call, however many attempts it took
    perfCount(input.startOnly === true ? 'vm.start' : `vm.${input.method}`)
    this.#adoptReady()
    if (!await this.#provideAhead(input)) provisions = PROVIDED_BUILTINS.length
    if (input.machine !== undefined) {
      this.#machines ??= await import('./machine-bridge.js').catch((cause: unknown) => { throw new HostFaultError('machine: its bridge did not load', { cause }) })
      // Machine calls across the attempts: a missing node costs the reducer's JS again, never the guest's cycles
      this.#machineLogs.set(input, new this.#machines.MachineCallLog())
    }
    const release = input.cas.retainReads()
    let diverged = 0
    let compiles = 0
    try {
      for (let repeats = 0; repeats < MAX_REPEAT_FAULTS;) {
        const fuel = this.#meterFor(input)
        meters.push(fuel)
        try {
          // Check if target module is a standalone pure-WASM package (chronolog-pkg/v1 with runtime: 'wasm-pure')
          const targetRef = tryParseCasRef(input.moduleSpecifier) !== null
            ? input.moduleSpecifier
            : getOwn(input.imports, input.moduleSpecifier)
          const targetHash = targetRef !== undefined ? tryParseCasRef(targetRef) : null
          if (targetHash !== null && input.method !== 'derive') {
            const onMissing = (h: string): never => { throw new MissingDependencyError(h, 'module') }
            const inspected = this.#inspectCasModuleSync(targetHash, input.cas, readPartition, onMissing)
            if (inspected.kind === 'package' && inspected.pkg.runtime === 'wasm-pure' && inspected.pkg.wasm !== undefined) {
              if (input.startOnly === true) return { ok: true, value: null }
              const wasmFileRef = getOwn(inspected.pkg.files, inspected.pkg.wasm.entry)
              if (wasmFileRef === undefined) return { ok: false, code: 'vm:module_load_error', detail: 'WASM_ENTRY_MISSING' }
              const wasmHash = parseCasRef(wasmFileRef)
              const wasmResult = this.#wasm().invokeReducer({
                wasmHash,
                method: input.method,
                logId: input.logId ?? '',
                state: input.state,
                payload: input.payload,
                ...(input.tx === undefined ? {} : { tx: input.tx }),
                topics: statesOf(input.topics, input.named),
                ...(input.config === undefined ? {} : { config: input.config }),
                host: {
                  cas: this.#guardCas(input.cas),
                  readPartition,
                  writePartition: input.casPartition,
                  readOnly: input.readOnly,
                  maxMemoryBytes: input.maxMemoryBytes,
                  fuel,
                  onMissingCas: (h) => { throw new MissingDependencyError(h, 'cas') },
                },
              })
              if (fuel.stuck) throw new ReducerStuckError()
              return wasmResult
            }
          }
          const qjs = getLoadedQuickJsModule(this.#wasmModule) ?? await loadQuickJsModule(this.#wasmModule)
          if (Object.hasOwn(input.builtins, 'chronolog:pages') && merklePagesModule === null) {
            await loadMerklePages()
          }
          if (this.#vmImages && (!hasVmImageSlot(this.#wasmModule, 0) || !hasVmImageSlot(this.#wasmModule, 1))) {
            await Promise.all([ensureVmImageSlot(this.#wasmModule, 0), ensureVmImageSlot(this.#wasmModule, 1)])
          }
          const result = this.#invokeSync(qjs, input, 0, fuel, newStackLatch())
          if (fuel.stuck) throw new ReducerStuckError()
          return withUsage(input, result, fuel)
        } catch (err) {
          if (err instanceof MissingPageFileError) {
            const readPartitions: readonly CasPartition[] = readPartition === 'public' ? ['public'] : [input.casPartition, 'public']
            const { readMerklePageFile } = await loadMerklePages()
            const loaded = await readMerklePageFile(input.cas, err.pageFileRoot, readPartitions, err.pageSize)
            if (loaded !== null) {
              this.#machineLogs.get(input)?.preloadedFiles.set(err.pageFileRoot, loaded)
              continue
            }
            // Absent from local disk: ask the session to fetch the page file's whole closure in one pass
            throw new MissingDependencyError(err.pageFileRoot, 'cas')
          }
          if (err instanceof MissingDependencyError && await (err instanceof MissingContentNodesError
            ? input.cas.ensureLoadedMany([err.hash, ...err.nodes], readPartition, { maxBytes: Math.min(FAULT_BYTES, input.cas.maxCacheBytes / 4) }).then(held => held[0] === true)
            : input.cas.ensureLoaded(err.hash, readPartition, err.parent === undefined ? {} : { siblingsOf: err.parent }))) {
            if (faulted.has(err.hash)) {
              repeats++
              // More than the cache holds has passed through it: no further run holds all of it
              if (passing > input.cas.maxCacheBytes) throw workingSetFault(input.cas, err)
            }
            for (const hash of err instanceof MissingContentNodesError ? err.nodes : [err.hash]) {
              if (faulted.has(hash)) continue
              const node = input.cas.getSyncView(hash, readPartition)
              if (node === null && hash !== err.hash) continue
              faulted.add(hash)
              // Gone right after it was loaded: larger than the cache
              if (!input.cas.retains(hash)) passing += node === null ? Infinity : node.bytes.byteLength
            }
            continue
          }
          if (err instanceof UnsupportedReducerRuntimeError && provisions < PROVIDED_BUILTINS.length) {
            // A provided builtin this sandbox has not loaded: load it and run the call again from
            // the start. The interrupted attempt left nothing behind but unreachable CAS nodes,
            // and only the final attempt's meter and result are reported.
            provisions++
            // A failed (or aborted) load leaves the call interrupted: a fault of this host
            if (await this.#provide(err, input.logId ?? null).catch(() => false)) continue
            throw err
          }
          if (err instanceof MachineReplayDivergedError && ++diverged <= 1) continue
          if (err instanceof PendingWasmCompileError) {
            // A large module (an emulator) this thread never compiled: compile it asynchronously and
            // run the call again from the start, as after a missing node (only the final attempt
            // counts). Past the cap it compiles synchronously (counted) and the call runs again.
            perfCount('vm.compile-restart')
            if (++compiles <= MAX_COMPILES_PER_INVOCATION) await err.compile()
            else err.compileSync()
            continue
          }
          if (err instanceof DerivationPendingError && input.derive !== undefined) {
            // The derivation's output is not known yet: resolve it (a valid claim, or execution), then
            // run again. A resolution that leaves it unknown is a host fault, never a guest outcome;
            // one this replica leaves pending (no claim yet) interrupts the fold before this fact.
            if (++derivations > MAX_DERIVATIONS_PER_INVOCATION) throw new Error('DERIVATION_LIMIT', { cause: err })
            await input.derive.resolve(err.request, deriveView(input), input.tx?.factId, { priority: input.priority ?? (input.local === true ? 'own' : 'ingest'), nested: true })
            if (input.derive.answer(err.request, deriveView(input)) === undefined) throw new Error(`DERIVATION_UNRESOLVED:${err.request.fn}`, { cause: err })
            continue
          }
          if (err instanceof HostReadPendingError || err instanceof TopicPageMiss) {
            // A read its host answers asynchronously (a reducer worker asking the session, a topic
            // still in storage): fetch it and run again, as for a pending derivation
            if (++hostReads > MAX_HOST_READS_PER_INVOCATION) throw new Error('HOST_READ_LIMIT', { cause: err })
            await (err instanceof TopicPageMiss ? err.page.hydrate() : err.load())
            continue
          }
          throw err
        }
      }
      const qjs = await loadQuickJsModule(this.#wasmModule)
      const fuel = this.#meterFor(input)
      meters.push(fuel)
      let result: ReducerInvocationResult
      try { result = this.#invokeSync(qjs, input, 0, fuel) } catch (err) {
        // A node that was loaded and is gone again is no missing content
        throw err instanceof MissingDependencyError && faulted.has(err.hash) ? workingSetFault(input.cas, err) : err
      }
      if (fuel.stuck) throw new ReducerStuckError()
      return withUsage(input, result, fuel)
    } finally {
      const log = this.#machineLogs.get(input)
      if (log !== undefined && log.workingSets.size > 0) input.onMachineWorkingSets?.([...log.workingSets.values()])
      log?.reset()
      this.#machineLogs.delete(input)
      release()
    }
  }

  /**
   * A nested `query()` on a visible topic from an invocation at `depth` (VM `ctx.query()` /
   * `ctx.can()`); the result is a host value (shared, immutable).
   */
  #nestedQuery(qjs: QuickJSWASMModule, input: ReducerInvocationInput, depth: number, fuel: FuelMeter, stack: StackLatch, topicName: string, inputJson: string): JsonValue {
    const rawQueryInput = JSON.parse(inputJson) as unknown
    const local = input.local === true
    if (depth >= 4) throw new Error('TOPIC_QUERY_DEPTH_EXCEEDED')
    const topicState: JsonValue = Object.hasOwn(input.topics, topicName) ? input.topics[topicName]! : null
    const binding = getOwn(input.topicBindings, topicName)
    if (binding === undefined) {
      return topicState
    }
    const nestedInput: ReducerInvocationInput = {
      imports: binding.imports ?? input.imports,
      builtins: input.builtins,
      ...(input.topicBindings === undefined ? {} : { topicBindings: input.topicBindings }),
      moduleSpecifier: binding.module,
      ...(binding.closedImports === true ? { closedImports: true } : {}),
      exportName: binding.export ?? 'default',
      method: 'query',
      logId: input.logId,
      ...(input.authorityGrants === undefined ? {} : { authorityGrants: input.authorityGrants }),
      ...(input.declaredCapabilities === undefined ? {} : { declaredCapabilities: input.declaredCapabilities }),
      ...(input.foldHeads === undefined ? {} : { foldHeads: input.foldHeads }),
      ...(input.contentReads === undefined ? {} : { contentReads: input.contentReads }),
      state: topicState,
      payload: normalizeJsonValue(rawQueryInput),
      topics: input.topics,
      ...(input.domainLabel === undefined ? {} : { domainLabel: input.domainLabel }),
      ...(input.domains === undefined ? {} : { domains: input.domains }),
      ...(input.onDomainRead === undefined ? {} : { onDomainRead: input.onDomainRead }),
      ...(binding.config === undefined ? {} : { config: binding.config }),
      cas: input.cas,
      casPartition: input.casPartition,
      readOnly: true,
      maxMemoryBytes: input.maxMemoryBytes,
      maxFuel: input.maxFuel,
      ...(local ? { local } : {}),
    }
    // A nested query that read nothing beyond its own arguments is a pure function of them:
    // replay its recorded result and fuel instead of compiling and running the module again.
    const memoKey = nestedQueryMemoKey(nestedInput, depth + 1, inputJson, stack.stackBytes)
    const memo = this.#nestedMemo ? this.#nestedQueryMemo.get(memoKey) : undefined
    if (memo !== undefined) {
      perfCount('vm.query.memo')
      // Its charges as running it again makes them (counters, units, exhaustion on the same charge)
      fuel.replay(memo.charges)
      return memo.value
    }
    const purity: PurityProbe = { touched: false }
    const charges = this.#nestedMemo ? fuel.record() : null
    let nestedRes: ReducerInvocationResult
    try {
      nestedRes = this.#invokeSync(qjs, nestedInput, depth + 1, fuel, stack, purity)
    } finally {
      if (charges !== null) fuel.stopRecording(charges)
    }
    if (fuel.exhausted) throw new FuelExhaustedError()
    if (!nestedRes.ok) {
      if (nestedRes.code === 'vm:missing_method:query') {
        return topicState
      }
      throw new Error(`TOPIC_QUERY_FAILED:${nestedRes.code}:${nestedRes.detail ?? ''}`)
    }
    if (charges !== null && !purity.touched && !stack.exhausted) this.#rememberNestedQuery(memoKey, nestedRes.value, charges)
    return nestedRes.value
  }

  /** Pooled runtime for local reads; a fresh runtime for consensus calls (history-independent GC/limits). */
  #acquireRuntime(qjs: QuickJSWASMModule, depth: number, local: boolean): QuickJSRuntime {
    const existing = local ? this.#runtimePool[depth] : undefined
    if (existing !== undefined) {
      this.#runtimePool[depth] = undefined
      if (existing.qjs === qjs) return existing.runtime
    }
    return qjs.newRuntime()
  }

  #releaseRuntime(qjs: QuickJSWASMModule, runtime: QuickJSRuntime, depth: number, healthy: boolean, local: boolean): void {
    if (local && healthy && this.#runtimePool[depth] === undefined) {
      this.#runtimePool[depth] = { qjs, runtime }
      return
    }
    try { runtime.dispose() } catch { /* ignore */ }
  }

  #invokeSync(
    qjs: QuickJSWASMModule,
    input: ReducerInvocationInput,
    depth: number,
    fuel: FuelMeter,
    stack: StackLatch = newStackLatch(),
    purity?: PurityProbe,
  ): ReducerInvocationResult {
    const outerLatch = this.#faultLatch
    // The runtime adds its stack to the chain's while it runs (`#invokeContext`)
    const enclosingStackBytes = stack.stackBytes
    this.#faultLatch = stack
    try {
      const result = this.#invokeContext(qjs, input, depth, fuel, stack, purity)
      // A host fault decides the invocation whatever the program made of the error it saw
      if (stack.hostFault !== null) throw stack.hostFault
      if (!stack.exhausted) return result
      // A nested query or host bridge exhausted the stack; the reducer may have caught the error.
      if (depth > 0) throw new StackExhaustedSignal()
      return { ok: false, code: 'vm:stack_exhausted' }
    } catch (err) {
      if (stack.hostFault !== null) throw stack.hostFault
      const fault = hostFaultOf(err)
      if (fault !== null) throw (stack.hostFault = fault)
      if (!(err instanceof StackExhaustedSignal) && !isHostStackOverflow(err)) throw err
      stack.exhausted = true
      if (depth > 0) throw err instanceof StackExhaustedSignal ? err : new StackExhaustedSignal()
      return { ok: false, code: 'vm:stack_exhausted' }
    } finally {
      this.#faultLatch = outerLatch
      stack.stackBytes = enclosingStackBytes
      // A native overflow unwound through QuickJS's WASM frames: never reuse this instance.
      if (depth === 0 && stack.corrupted) retiredQuickJs.add(qjs)
    }
  }

  /**
   * One invocation in two phases. Phase 1 (runtime limits, context, prelude, `__chronologHost`, the
   * `ctx` member functions, entry module graph compiled and evaluated) depends only on the image
   * key; phase 2 (config, `ctx`, arguments, method call) on the call. With an idle image slot for
   * this depth, phase 1 is either restored from its warm memory image or built in that slot and
   * captured; otherwise it runs in a pooled (local) or fresh runtime of the shared instance. Every
   * VM callback goes through `cell.call`, rebound per invocation, so a restored image runs this
   * call's host state exactly as a freshly built phase 1 would.
   */
  #invokeContext(qjs: QuickJSWASMModule, input: ReducerInvocationInput, depth: number, fuel: FuelMeter, stack: StackLatch, purity?: PurityProbe): ReducerInvocationResult {
    const local = input.local === true
    const imageKey = this.#vmImages ? vmImageKey(input, depth, this.#sqliteDriver?.builtinId ?? null, stack.stackBytes) : null
    const slot = imageKey === null ? undefined : vmImageSlot(this.#wasmModule, depth)
    let image = slot === undefined ? undefined : touchVmImage<VmShell>(slot, imageKey!)
    if (image !== undefined && !this.#imageModulesAvailable(image.shell.modules, input.cas, input.casPartition === 'public' ? 'public' : 'any')) image = undefined
    if (image !== undefined && !this.#imageBuiltinsProvided(image.shell.installed, input.logId ?? null)) image = undefined
    if (slot !== undefined) {
      slot.busy = true
      if (image !== undefined) {
        perfCount('vm.image.restore')
        slot.restore(image)
      } else {
        slot.resetToPristine()
      }
    }
    const runtime = image !== undefined ? image.runtime : slot !== undefined ? slot.qjs.newRuntime() : this.#acquireRuntime(qjs, depth, local)
    const cell: { call: VmCall } = image !== undefined ? image.shell.cell : { call: UNBOUND_CALL }
    /** Module CAS nodes phase 1 resolved (an image is reused only where they are all readable). */
    const modules = image === undefined ? new Set<string>() : null
    let phase1 = image === undefined
    /** Interrupt ticks this context counted (phase 1's included, restored with an image). */
    let ticks = image !== undefined ? image.shell.ticks : 0
    /** A host function ran during phase 1: its effects are per call, so phase 1 is not captured. */
    let phase1Dirty = false
    let openDbs: Map<number, SqliteDbHandle> | null = null
    let nextDbId = 1
    let openPageFiles: Map<number, { readonly file: MerklePageFile; readonly readOnly: boolean }> | null = null
    let nextPageFileId = 1
    let openMachines: Map<number, MachineInstance> | null = null
    let interruption: MissingDependencyError | UnsupportedReducerRuntimeError | DerivationPendingError | HostReadPendingError | MachineReplayDivergedError | PendingWasmCompileError | null = null
    /**
     * Every host bridge (`callHost`, `callMember`, `callView`, nested queries, the module loader and
     * normalizer, SQL's host functions) passes what it caught through here: a missing node, an
     * unsupported runtime or a pending derivation interrupts, a host fault (`hostFaultOf`) latches
     * `stack.hostFault`, and either ends the invocation at the next interrupt check, so the program
     * cannot catch it.
     */
    const latchInterruption = (error: unknown): void => {
      if (error instanceof TopicPageMiss) interruption ??= new HostReadPendingError('topicState', () => error.page.hydrate())
      else if (error instanceof MissingDependencyError || error instanceof UnsupportedReducerRuntimeError || error instanceof DerivationPendingError || error instanceof HostReadPendingError || error instanceof MachineReplayDivergedError || error instanceof PendingWasmCompileError) interruption ??= error
      else {
        const fault = hostFaultOf(error)
        if (fault !== null) stack.hostFault ??= fault
      }
    }
    /** The content store every builtin reads and writes: its failures are host faults. */
    const cas = this.#guardCas(input.cas)
    const moduleLoadState: { error: Error | null } = { error: null }
    let timedOut = false
    /** The heap outgrew `maxMemoryBytes` (see `heapUsedBytes`); the call ends `vm:limit`. */
    let memoryExceeded = false
    const growth = watchGrowth(slot !== undefined ? slot.qjs : qjs)
    const refusedBefore = growth.refused
    /**
     * The host refused to grow memory during this invocation (the program may have caught the
     * out-of-memory error it raised). Measured against the program's own limit: at or over it, the
     * program ran out (`vm:limit`); under it, the device did (`stack.hostFault`).
     */
    const settleGrowth = (): void => {
      if (growth.refused === refusedBefore || memoryExceeded || stack.hostFault !== null) return
      let heap = -1
      try { heap = heapUsedBytes(runtime) } catch { /* unmeasurable: decided as the device's */ }
      if (heap >= input.maxMemoryBytes) memoryExceeded = true
      else stack.hostFault = new HostFaultError(`memory: the host refused to grow the heap at ${heap < 0 ? 'unmeasured' : heap} of ${input.maxMemoryBytes} bytes`)
    }
    let healthy = true
    const deadline = local ? Date.now() + this.#watchdogMs : Infinity
    /** Charge a host bridge; a thrown FuelExhaustedError latches the meter (interrupt follows). */
    const chargeBytes = (bytes: number): void => { fuel.chargeResource('casBytes', bytes, hostBytesFuel(bytes)) }

    const readPartition: CasPartition | 'any' = input.casPartition === 'public' ? 'public' : 'any'
    const writePartition: CasPartition = input.casPartition

    const tripMissing = (hash: string, kind: 'cas' | 'module' | 'sqlite', parent?: string): never => {
      const err = new MissingDependencyError(hash, kind, parent)
      interruption ??= err
      throw err
    }
    const tripMissingPageFile = (root: string, hash: string, pageSize: MerklePageSize, parent?: string): never => {
      const err = new MissingPageFileError(hash, root, pageSize, parent)
      interruption ??= err
      throw err
    }
    /** `chronolog:pages` / `chronolog:prolly` walks: every CAS node they touch is charged as it is visited. */
    const metered = meteredCasOf(cas)
    const meterNodes: CasNodeMeter = (kind, bytes) => {
      fuel.chargeResource(kind === 'read' ? 'pageReads' : 'pageWrites', 1, hostBytesFuel(bytes))
    }
    /**
     * The entries of a range. Each miss runs the whole call again, so one names everything the range is
     * going to read next: a leaf its siblings, a value the other values the store has to load. With a
     * limit the siblings may be past the end, so a leaf is loaded without them.
     */
    const rangeEntries = (root: string, range: Omit<ProllySyncRangeOptions, 'onMissingCas'>): readonly ProllyRangeEntry[] =>
      metered.run(meterNodes, () => rangeProllyEntriesSync(metered.cas, root, {
        ...range,
        onMissingCas: (hash, parent) => {
          const values = parent === undefined ? missingRangeValuesSync(cas, root, range) : []
          if (!values.includes(hash)) return tripMissing(hash, 'cas', range.limit === undefined ? parent : undefined)
          const absent = new MissingContentNodesError(hash, values)
          interruption ??= absent
          throw absent
        },
      }))
    /** A read or write of single keys lacks a node of the tree: with it come those beside it, and nothing that its values name. */
    const tripBeside = (hash: string, parent?: string): never => {
      const absent = new MissingContentNodesError(hash, missingBesideSync(cas, hash, parent, readPartition))
      interruption ??= absent
      throw absent
    }
    /** Roots this invocation produced or read out of a tree: reachable from its output or state, never an input. */
    const producedRoots = new Set<string>()
    let stateRoots: ReadonlySet<string> | null = null
    /**
     * A page or prolly root the reducer opened. A root reachable from the invocation's own state (or
     * produced by it) is state, which GC already follows; any other root came from the operation (its
     * payload or a foreign source), so it is a replay input and reported like `chronolog:cas` reads.
     */
    /** Content an invocation under `contentReads` may open: see `ReducerInvocationInput.contentReads`. */
    const contentScope = input.contentReads
    let declaredContent: ReadonlySet<string> | null = null
    let stateContent: ReadonlySet<string> | null = null
    let topicContent: ReadonlySet<string> | null = null, topicsScanned = 0
    const readContent = new Set<string>()
    let configContent: ReadonlySet<string> | null = null
    /** Links of nodes this invocation read: reachable from content it was allowed to open. */
    const linkedContent = new Set<string>()
    /** What cells and answers of queries name. It may be read, but nobody made sure that it is there: a row can hold any text. */
    const toldContent = new Set<string>()
    const contentAdmitted = (hash: string): boolean => toldContent.has(hash) || contentThere(hash)
    /** Content that everybody can get: the service has what a write declares, and what a state leads to. */
    const contentThere = (hash: string): boolean => {
      if (contentScope === undefined || producedRoots.has(hash) || linkedContent.has(hash)) return true
      if ((declaredContent ??= new Set(contentScope.declared)).has(hash)) return true
      if ((stateContent ??= new Set(contentResourceHashes([input.state]))).has(hash)) return true
      if ((configContent ??= new Set(contentResourceHashes([input.config ?? null]))).has(hash)) return true
      // What the invocation read of the topics names it, nearly always: only then are all of them gone through
      const read = [...readSoFar(input.topics)?.values() ?? []]
      for (; topicsScanned < read.length; topicsScanned++) for (const h of contentResourceHashes([read[topicsScanned]])) readContent.add(h)
      return readContent.has(hash) || (topicContent ??= new Set(contentResourceHashes([input.topics]))).has(hash)
    }
    /** Before any read: content outside the scope ends the call, whatever this device holds. */
    const admitContent = (hash: string, admitted = contentAdmitted): void => {
      if (admitted(hash)) return
      stack.undeclaredContent ??= hash
      throw new Error(`CONTENT_UNDECLARED:${hash}`)
    }
    const reportRootRead = (hash: string): void => {
      admitContent(hash)
      if (input.onCasRead === undefined || producedRoots.has(hash)) return
      stateRoots ??= new Set(contentResourceHashes([input.state]))
      if (!stateRoots.has(hash)) input.onCasRead(hash)
    }
    // One lookup per question for SQL and `ctx` alike: the fold's heads
    const foldHeads = input.foldHeads
    const authorHead = (author: string) => {
      if (foldHeads === undefined) return null
      const key = authorHeadKey(author)
      if (key === null) return null
      const head = foldHeads.authors.get(key)
      if (head !== undefined) return head
      if (!foldHeads.known) throw new FoldHistoryUnavailableError(unknownFoldHead('author', author))
      return null
    }
    const topicLastOpId = (topic: string): string | null => {
      if (foldHeads === undefined) return null
      const head = foldHeads.topics.get(topic)
      if (head !== undefined) return head
      if (!foldHeads.known) throw new FoldHistoryUnavailableError(unknownFoldHead('topic', topic))
      return null
    }
    const authorLastOpId = (author: string): string | null => authorHead(author)?.opId ?? null
    const authorLastOpTime = (author: string): number | null => authorHead(author)?.authorTimestampMs ?? null
    const inspectModule = (hash: string): DecodedCasModule => {
      modules?.add(hash)
      return this.#inspectCasModuleSync(hash, cas, readPartition, h => tripMissing(h, 'module'))
    }

    const resolveCasTargetToCanonical = (ref: string, subpath: string): string | { error: Error } => {
      const hash = tryParseCasRef(ref)
      if (hash === null) return { error: new Error(`MODULE_REF_INVALID:${ref}`) }
      try {
        const inspected = inspectModule(hash)
        if (inspected.kind === 'package') {
          const exported = getOwn(inspected.pkg.exports, subpath)
          if (exported !== undefined) return `pkg:${hash}/${exported}`
          // Allow direct file path fallback when subpath starts with './'
          const direct = subpath.startsWith('./') ? subpath.slice(2) : subpath
          if (Object.hasOwn(inspected.pkg.files, direct)) return `pkg:${hash}/${direct}`
          return { error: new Error(`PACKAGE_EXPORT_NOT_FOUND:${casRef(hash)}:${subpath}`) }
        }
        if (subpath !== '.') return { error: new Error(`LEAF_MODULE_NO_SUBPATH:${ref}:${subpath}`) }
        return `cas:${hash}`
      } catch (err) {
        latchInterruption(err)
        if (err instanceof MissingDependencyError) return { error: err }
        return { error: err instanceof Error ? err : new Error(String(err)) }
      }
    }

    // Assigned once the context exists; the module loader only runs inside that context's evals.
    let installHost: (builtin: HostBuiltin) => void = () => { throw new Error('HOST_NOT_READY') }

    try {
      // Deterministic fuel metering: one `jsTicks` per interrupt tick. QuickJS's interrupt counter
      // lives in the fresh (or restored) context, so tick positions are identical on every replica;
      // the heap is measured at fixed tick counts of this context (`ticks`), never at positions of
      // the shared meter, so the checks fall alike whatever the caller or cost schedule charged
      // before. Wall clock only for local reads.
      const interrupt = (): boolean => {
          settleGrowth()
          if (interruption !== null || stack.hostFault !== null || fuel.exhausted || stack.exhausted || memoryExceeded || stack.undeclaredContent !== undefined) return true
          try { fuel.chargeResource('jsTicks', 1, 1) } catch { return true }
          const n = ++ticks
          if ((n <= MEMORY_CHECK_TICKS ? (n & (n - 1)) === 0 : n % MEMORY_CHECK_TICKS === 0) &&
              heapUsedBytes(runtime) > input.maxMemoryBytes &&
              !(collectGarbage(runtime, ctx, input.maxMemoryBytes) && heapUsedBytes(runtime) <= input.maxMemoryBytes)) {
            memoryExceeded = true
            return true
          }
          if (local && Date.now() > deadline) {
            timedOut = true
            return true
          }
          return false
        }

      // Scoped 2-argument Module Normalizer + Hash-Pinned Package/Module Loader
      const [load, normalize] = [
        (moduleName: string): string | { error: Error } => {
          if (moduleName === 'chronolog:crypto') {
            if (!Object.hasOwn(input.builtins, 'chronolog:crypto')) return { error: new Error('BUILTIN_NOT_ENABLED:chronolog:crypto') }
            installHost('chronolog:crypto')
            return CRYPTO_MODULE_SHIM
          }
          if (moduleName === 'chronolog:cas') {
            if (!Object.hasOwn(input.builtins, 'chronolog:cas')) return { error: new Error('BUILTIN_NOT_ENABLED:chronolog:cas') }
            installHost('chronolog:cas')
            return CAS_MODULE_SHIM
          }
          if (moduleName === 'chronolog:blob') {
            const blobId = input.builtins['chronolog:blob']
            if (blobId !== DEFAULT_RUNTIME_MANIFEST.builtins['chronolog:blob']) return { error: new Error('BUILTIN_NOT_ENABLED:chronolog:blob') }
            installHost('chronolog:blob')
            return BLOB_MODULE_SHIM
          }
          if (moduleName === 'chronolog:wasm') {
            if (!Object.hasOwn(input.builtins, 'chronolog:wasm')) return { error: new Error('BUILTIN_NOT_ENABLED:chronolog:wasm') }
            installHost('chronolog:wasm')
            return WASM_MODULE_SHIM
          }
          if (moduleName === 'chronolog:sqlite') {
            if (!Object.hasOwn(input.builtins, 'chronolog:sqlite')) {
              return { error: new Error('BUILTIN_NOT_ENABLED:chronolog:sqlite') }
            }
            // A declared capability that this host cannot provide is unavailable execution,
            // not a reproducible program failure. Latch it outside the VM so nested queries
            // and reducer catch blocks cannot turn it into a complete alternative result.
            const compatibility = checkRuntimeManifestCompatibility(
              { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:sqlite': input.builtins['chronolog:sqlite']! } },
              { js: QUICKJS_RUNTIME_ID, builtins: this.#sqliteDriver === undefined ? {} : { 'chronolog:sqlite': this.#sqliteDriver.builtinId } },
            )
            if (!compatibility.ok) {
              const error = new UnsupportedReducerRuntimeError(compatibility.reason, compatibility.required, compatibility.supported)
              latchInterruption(error)
              return { error }
            }
            this.#builtins?.noteUse('chronolog:sqlite', input.logId ?? null)
            installHost('chronolog:sqlite')
            return SQLITE_MODULE_SHIM
          }
          if (moduleName === 'chronolog:pages') {
            if (!Object.hasOwn(input.builtins, 'chronolog:pages')) {
              return { error: new Error('BUILTIN_NOT_ENABLED:chronolog:pages') }
            }
            installHost('chronolog:pages')
            return PAGES_MODULE_SHIM
          }
          if (moduleName === 'chronolog:machine') {
            if (input.machine === undefined) return { error: new Error('BUILTIN_NOT_ENABLED:chronolog:machine') }
            // With a machine provider, the machine loads through it (its state and progress show
            // in the runtime): until it has, the import interrupts like an unsupported runtime
            if (this.#builtins?.provider('chronolog:machine') !== undefined && this.#builtins.ready('chronolog:machine') === undefined) {
              const error = new UnsupportedReducerRuntimeError('chronolog:machine not loaded yet',
                { js: QUICKJS_RUNTIME_ID, builtins: { 'chronolog:machine': MACHINE_BUILTIN_ID } }, { js: QUICKJS_RUNTIME_ID, builtins: {} })
              latchInterruption(error)
              return { error }
            }
            this.#builtins?.noteUse('chronolog:machine', input.logId ?? null)
            installHost('chronolog:machine')
            return MACHINE_MODULE_SHIM
          }
          if (moduleName === 'chronolog:derive') {
            if (input.derive === undefined) return { error: new Error('BUILTIN_NOT_ENABLED:chronolog:derive') }
            installHost('chronolog:derive')
            return DERIVE_MODULE_SHIM
          }
          if (moduleName === 'chronolog:prolly') {
            if (!Object.hasOwn(input.builtins, 'chronolog:prolly')) {
              return { error: new Error('BUILTIN_NOT_ENABLED:chronolog:prolly') }
            }
            installHost('chronolog:prolly')
            return PROLLY_MODULE_SHIM
          }
          if (moduleName === ENTRY_MODULE_NAME) return entryModuleSource(input.moduleSpecifier, input.exportName)
          if (moduleName.startsWith('pkg:')) {
            const rest = moduleName.slice(4)
            const slash = rest.indexOf('/')
            if (slash !== 64) return { error: new Error(`PACKAGE_MODULE_ID_INVALID:${moduleName}`) }
            const pkgHash = rest.slice(0, 64)
            const filePath = rest.slice(65)
            try {
              const inspected = inspectModule(pkgHash)
              if (inspected.kind !== 'package') return { error: new Error(`PACKAGE_EXPECTED:${pkgHash}`) }
              const fileRef = getOwn(inspected.pkg.files, filePath)
              if (fileRef === undefined) return { error: new Error(`PACKAGE_FILE_NOT_FOUND:${pkgHash}/${filePath}`) }
              const fileHash = parseCasRef(fileRef)
              const fileEntry = inspectModule(fileHash)
              if (fileEntry.kind !== 'source') return { error: new Error(`PACKAGE_FILE_NOT_SOURCE:${filePath}`) }
              return fileEntry.text
            } catch (err) {
              latchInterruption(err)
              if (err instanceof MissingDependencyError) return { error: err }
              return { error: err instanceof Error ? err : new Error(String(err)) }
            }
          }
          if (moduleName.startsWith('cas:')) {
            const hash = moduleName.slice(4)
            try {
              const entry = inspectModule(hash)
              if (entry.kind !== 'source') return { error: new Error(`MODULE_NOT_SOURCE:${moduleName}`) }
              return entry.text
            } catch (err) {
              latchInterruption(err)
              if (err instanceof MissingDependencyError) return { error: err }
              return { error: err instanceof Error ? err : new Error(String(err)) }
            }
          }
          return { error: new Error(`MODULE_NOT_FOUND:${moduleName}`) }
        },
        (baseModuleName: string, requestedName: string): string | { error: Error } => {
          if (requestedName === ENTRY_MODULE_NAME) return ENTRY_MODULE_NAME

          // 1. Builtin capability check + per-package capability attenuation
          if (requestedName.startsWith('chronolog:')) {
            // `chronolog:machine` and `chronolog:derive` are granted by the invocation, never by `builtins`
            const granted = requestedName === 'chronolog:machine' ? input.machine !== undefined
              : requestedName === 'chronolog:derive' ? input.derive !== undefined
              : Object.hasOwn(input.builtins, requestedName)
            if (!granted) {
              const err = new Error(`BUILTIN_NOT_ENABLED:${requestedName}`)
              moduleLoadState.error ??= err
              return { error: err }
            }
            if (baseModuleName.startsWith('pkg:')) {
              const pkgHash = baseModuleName.slice(4, 68)
              try {
                const inspected = inspectModule(pkgHash)
                if (inspected.kind === 'package') {
                  if (!inspected.pkg.builtins.includes(requestedName as ChronologBuiltinName)) {
                    const err = new Error(`BUILTIN_CAPABILITY_DENIED:${requestedName}`)
                    moduleLoadState.error ??= err
                    return { error: err }
                  }
                }
              } catch (err) {
                latchInterruption(err)
                if (err instanceof MissingDependencyError) return { error: err }
                const wrapped = err instanceof Error ? err : new Error(String(err))
                moduleLoadState.error ??= wrapped
                return { error: wrapped }
              }
            }
            return requestedName
          }

          // 2. Direct hash-addressed import (cas:sha256-<64-hex>)
          if (requestedName.startsWith('cas:sha256-')) {
            return resolveCasTargetToCanonical(requestedName, '.')
          }

          // 3. Relative imports (./ or ../) strictly inside a chronolog-pkg/v1 package
          if (requestedName.startsWith('./') || requestedName.startsWith('../')) {
            if (!baseModuleName.startsWith('pkg:')) {
              return { error: new Error(`RELATIVE_IMPORT_OUTSIDE_PACKAGE:${requestedName}`) }
            }
            const rest = baseModuleName.slice(4)
            const pkgHash = rest.slice(0, 64)
            const currentFile = rest.slice(65)
            try {
              const inspected = inspectModule(pkgHash)
              if (inspected.kind !== 'package') return { error: new Error(`PACKAGE_EXPECTED:${pkgHash}`) }
              const resolved = resolvePackageRelativePath(currentFile, requestedName)
              for (const candidate of [resolved, `${resolved}.js`, `${resolved}.mjs`, `${resolved}/index.js`]) {
                if (Object.hasOwn(inspected.pkg.files, candidate)) {
                  return `pkg:${pkgHash}/${candidate}`
                }
              }
              return { error: new Error(`PACKAGE_FILE_NOT_FOUND:${pkgHash}/${resolved}`) }
            } catch (err) {
              latchInterruption(err)
              if (err instanceof MissingDependencyError) return { error: err }
              return { error: err instanceof Error ? err : new Error(String(err)) }
            }
          }

          // 4. Scoped package dependency resolution (eliminates diamond conflicts!)
          if (baseModuleName.startsWith('pkg:')) {
            const pkgHash = baseModuleName.slice(4, 68)
            try {
              const inspected = inspectModule(pkgHash)
              if (inspected.kind === 'package') {
                const exactDep = getOwn(inspected.pkg.dependencies, requestedName)
                if (exactDep !== undefined) {
                  return resolveCasTargetToCanonical(exactDep, '.')
                }
                const { pkgName, subpath } = splitBareSpecifier(requestedName)
                const scopedDep = getOwn(inspected.pkg.dependencies, pkgName)
                if (scopedDep !== undefined) {
                  return resolveCasTargetToCanonical(scopedDep, subpath)
                }
              }
            } catch (err) {
              latchInterruption(err)
              if (err instanceof MissingDependencyError) return { error: err }
              return { error: err instanceof Error ? err : new Error(String(err)) }
            }
          }

          // 5. Top-level $reducers.imports resolution (forbidden when closedImports is active)
          if (input.closedImports === true) {
            return { error: new Error(`MODULE_CLOSED_IMPORTS:${requestedName}`) }
          }
          const directRef = getOwn(input.imports, requestedName)
          if (directRef !== undefined) {
            return resolveCasTargetToCanonical(directRef, '.')
          }
          const { pkgName, subpath } = splitBareSpecifier(requestedName)
          const pkgRef = getOwn(input.imports, pkgName)
          if (pkgRef !== undefined) {
            return resolveCasTargetToCanonical(pkgRef, subpath)
          }
          return { error: new Error(`MODULE_NOT_FOUND:${requestedName}`) }
        },
      ]
      // A nested runtime's stack follows its entry module's source size, within the chain's room
      // (`quickjsNestedStackBytes`); an image of it was keyed by the same chain (`vmImageKey`)
      let stackBytes = QUICKJS_STACK_BYTES
      if (depth > 0) {
        let sourceChars = 0
        if (!input.moduleSpecifier.startsWith('chronolog:')) {
          const entry = normalize(ENTRY_MODULE_NAME, input.moduleSpecifier)
          const source = typeof entry === 'string' ? load(entry) : null
          if (typeof source === 'string') sourceChars = source.length
        }
        stackBytes = quickjsNestedStackBytes(sourceChars, stack.stackBytes)
        if (stackBytes < QUICKJS_NESTED_STACK_BYTES) throw new Error('TOPIC_QUERY_STACK_EXCEEDED')
      }
      stack.stackBytes += stackBytes
      let ctx: QuickJSContext
      if (image === undefined) {
        runtime.setMemoryLimit(input.maxMemoryBytes)
        runtime.setMaxStackSize(stackBytes)
        runtime.setInterruptHandler(() => cell.call.interrupt())
        runtime.setModuleLoader(name => cell.call.load(name), (base, requested) => cell.call.normalize(base, requested))
        perfCount('vm.newContext')
        ctx = runtime.newContext()
      } else {
        ctx = image.context
      }
      const owned: QuickJSHandle[] = []
      const own = (h: QuickJSHandle): QuickJSHandle => { owned.push(h); return h }
      try {
        const preludeFailure = (): ReducerInvocationResult => {
          if (interruption !== null) throw interruption
          if (timedOut) throw new OperationalTimeoutError()
          if (memoryExceeded) return { ok: false, code: 'vm:limit', detail: 'out of memory' }
          if (fuel.exhausted) return { ok: false, code: 'vm:fuel_exhausted' }
          throw new HostFaultError('vm: the prelude did not start')
        }

        // Builtin host bridges: registered lazily per builtin (only for builtins installed by this
        // image or loaded during phase 1), so pure reducers allocate zero builtin closures.
        type HostFn = (...args: QuickJSHandle[]) => QuickJSHandle | void
        let hostImpls: Map<string, HostFn> | null = null
        const bindFn = (name: string, fn: HostFn): void => {
          hostImpls ??= new Map<string, HostFn>()
          hostImpls.set(name, fn)
        }
        let hostObj: QuickJSHandle
        const installed = image !== undefined && image.shell.installed.length === 0 ? null : new Set<HostBuiltin>(image?.shell.installed)
        let registeredBuiltins = 0
        const callHost = (name: string, args: QuickJSHandle[]): QuickJSHandle | void => {
          if (interruption !== null) throw interruption
          if (stack.exhausted) throw new StackExhaustedSignal()
          if (phase1) phase1Dirty = true
          fuel.charge(HOST_CALL_FUEL)
          try {
            return hostImpls!.get(name)!(...args)
          } catch (err) {
            latchInterruption(err)
            if (isHostStackOverflow(err)) stack.exhausted = true
            throw programError(err)
          }
        }

        /** A nested `query()` on a visible topic; the result is a host value (shared, immutable). */
        const queryTopic = (topicName: string, inputJson: string): JsonValue => {
          try {
            const value = this.#nestedQuery(qjs, input, depth, fuel, stack, topicName, inputJson)
            // Content references returned by a visible topic's query (e.g. chronolog/source treeRefs
            // stored inside SQLite) are reachable from that topic and readable through chronolog:cas.
            if (contentScope !== undefined) for (const hash of contentResourceHashes([value])) toldContent.add(hash)
            return value
          } catch (err) {
            latchInterruption(err)
            throw err
          }
        }

        const registerBuiltin = (builtin: HostBuiltin): void => {
          if (builtin === 'chronolog:crypto') {
            if ((registeredBuiltins & 1) !== 0) return
            registeredBuiltins |= 1
            bindFn('sha256', (dataHandle, binaryHandle) => {
              const raw = exactDump(dataHandle)
              const binary = binaryHandle !== undefined && exactDump(binaryHandle) === true
              if (binary && (!Array.isArray(raw) || raw.some(v => !Number.isInteger(v) || v < 0 || v > 255))) throw new Error('CRYPTO_BYTES_INVALID')
              const bytes = binary ? Uint8Array.from(raw as number[]) : typeof raw === 'string' ? utf8(raw) : utf8(JSON.stringify(raw))
              chargeBytes(bytes.byteLength)
              return ctx.newString(bytesToHex(sha256Sync(bytes)))
            })

            // A message (HMAC, ML-DSA, P-256) is a string (as UTF-8) or a Uint8Array, which the shim
            // hands over as a byte array with `binary` set; anything else is the program's error
            const cryptoMessage = (msgRaw: unknown, binary: boolean): Uint8Array => {
              let msgBytes: Uint8Array
              if (binary && Array.isArray(msgRaw) && msgRaw.every(v => Number.isInteger(v) && v >= 0 && v <= 255)) msgBytes = Uint8Array.from(msgRaw as number[])
              else if (!binary && typeof msgRaw === 'string') msgBytes = utf8(msgRaw)
              else throw new Error('crypto:message_invalid')
              return msgBytes
            }

            bindFn('hmacSha256', (keyH, msgH, binaryH) => {
              const keyHex = exactString(keyH)
              if (!/^(?:[0-9a-f]{2})+$/u.test(keyHex) || keyHex.length > 2048) throw new Error('HMAC_KEY_INVALID')
              const hmacBinary = binaryH !== undefined && exactDump(binaryH) === true
              const msgBytes = cryptoMessage(exactDump(msgH), hmacBinary)
              chargeBytes(msgBytes.byteLength)
              return ctx.newString(bytesToHex(hmacSha256Sync(hexToBytes(keyHex), msgBytes)))
            })

            // A message that is neither text nor bytes is the program's error, never `false`
            bindFn('verifyMLDSA65', (pubH, msgH, sigH, binaryH) => {
              const pubHex = exactString(pubH)
              const sigHex = exactString(sigH)
              const msgBytes = cryptoMessage(exactDump(msgH), binaryH !== undefined && exactDump(binaryH) === true)
              if (!isSigningPublicKeyHex(pubHex) || !isSignatureHex(sigHex)) return ctx.false
              fuel.chargeResource('sigVerifies', 1, SIGNATURE_VERIFY_FUEL)
              chargeBytes(msgBytes.byteLength)
              // The rule remembers results (and the platform pre-verifies a merge batch into them).
              return verifyMLDSA65Sync(hexToBytes(pubHex), msgBytes, hexToBytes(sigHex)) ? ctx.true : ctx.false
            })

            // verifyP256(pubKeyHex, message, sigHex, format): format is 'der' (WebAuthn) or 'compact' (r||s).
            bindFn('verifyP256', (pubH, msgH, sigH, formatH, binaryH) => {
              const pubHex = exactString(pubH)
              const sigHex = exactString(sigH)
              const p256Binary = binaryH !== undefined && exactDump(binaryH) === true
              const msgBytes = cryptoMessage(exactDump(msgH), p256Binary)
              const format = formatH === undefined ? '' : exactString(formatH)
              if (format !== 'der' && format !== 'compact') return ctx.false
              if (!/^(?:[0-9a-f]{66}|[0-9a-f]{130})$/u.test(pubHex) || !/^(?:[0-9a-f]{2}){8,72}$/u.test(sigHex)) return ctx.false
              fuel.chargeResource('sigVerifies', 2, 2 * SIGNATURE_VERIFY_FUEL)
              chargeBytes(msgBytes.byteLength)
              return memoVerify(`p256-${format}:${pubHex}:${sigHex}`, msgBytes, () => p256()(hexToBytes(pubHex), msgBytes, hexToBytes(sigHex), format)) ? ctx.true : ctx.false
            })

            bindFn('canonicalJson', (valH, limitsH) => {
              let text: string
              if (limitsH === undefined || ctx.typeof(limitsH) === 'undefined') text = canonicalEventPayload(normalizeJsonValue(exactDump(valH)))
              else {
                const raw = exactDump(limitsH)
                if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('CANONICAL_JSON_LIMITS_INVALID')
                const limits = raw as Record<string, unknown>
                const bounds = { maxBytes: 2 * 1024 * 1024, maxNodes: 65_536, maxDepth: 32 }
                if (Object.keys(limits).length !== 3 || Object.entries(bounds).some(([key, bound]) =>
                  !Number.isSafeInteger(limits[key]) || (limits[key] as number) < 1 || (limits[key] as number) > bound)) throw new Error('CANONICAL_JSON_LIMITS_INVALID')
                text = canonicalJson(normalizeJsonValue(exactDump(valH)), limits as unknown as typeof bounds)
              }
              chargeBytes(text.length)
              return ctx.newString(text)
            })
            return
          }
          if (builtin === 'chronolog:cas') {
            if ((registeredBuiltins & 2) !== 0) return
            registeredBuiltins |= 2
            bindFn('casPut', (bytesH, linksH) => {
              if (input.readOnly) throw new Error('CAS_READ_ONLY')
              const raw = exactDump(bytesH)
              const bytes = typeof raw === 'string' ? utf8(raw) : raw instanceof Uint8Array ? raw : Array.isArray(raw) ? Uint8Array.from(raw as number[]) : (() => { throw new Error('CAS_PUT_BYTES_INVALID') })()
              const rawLinks = linksH === undefined ? [] : (exactDump(linksH))
              if (!Array.isArray(rawLinks) || !rawLinks.every(l => typeof l === 'string')) throw new Error('CAS_PUT_LINKS_INVALID')
              chargeBytes(bytes.byteLength)
              if (!rawLinks.every(l => /^[0-9a-f]{64}$/u.test(l))) throw new Error('CAS_PUT_LINKS_INVALID')
              for (const link of rawLinks) admitContent(link)
              const hash = cas.putSync(bytes, rawLinks, writePartition)
              producedRoots.add(hash)
              return ctx.newString(hash)
            })

            bindFn('casGet', (hashH) => {
              const rawHash = exactString(hashH)
              const hash = tryParseCasRef(rawHash) ?? rawHash
              if (!/^[0-9a-f]{64}$/u.test(hash)) throw new Error('CAS_HASH_INVALID')
              admitContent(hash)
              const node = cas.getSync(hash, readPartition)
              if (node === null) {
                tripMissing(hash, 'cas')
                return ctx.undefined
              }
              if (contentScope !== undefined) for (const link of node.links) linkedContent.add(link)
              input.onCasRead?.(hash)
              chargeBytes(node.bytes.byteLength)
              return ctx.newString(JSON.stringify({ bytesHex: bytesToHex(node.bytes), links: node.links }))
            })
            return
          }
          if (builtin === 'chronolog:blob') {
            if ((registeredBuiltins & 256) !== 0) return
            registeredBuiltins |= 256
            bindFn('blobSize', (refH) => {
              const hash = parseCasRef(exactString(refH))
              admitContent(hash)
              const node = cas.getSyncView(hash, readPartition)
              if (node === null) {
                tripMissing(hash, 'cas')
                return ctx.undefined
              }
              input.onCasRead?.(hash)
              if (node.links.length === 0) return ctx.newNumber(node.bytes.byteLength)
              chargeBytes(Math.min(node.bytes.byteLength, 8192))
              try {
                // Only canonical blob DAG branches have a meaningful file size.
                return ctx.newNumber(openBlobDagSync(cas, hash, readPartition, () => { throw new Error('CAS_BLOB_ROOT_UNAVAILABLE') }).byteLength)
              } catch (error) {
                if (error instanceof Error && error.message === 'CAS_BLOB_CANONICAL_INVALID') return ctx.null
                throw error
              }
            })
            bindFn('blobRead', (refH, offsetH, lengthH) => {
              const hash = parseCasRef(exactString(refH))
              const offset = ctx.getNumber(offsetH)
              const length = ctx.getNumber(lengthH)
              if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length < 0 || length > 16 * 1024 * 1024) {
                throw new Error('BLOB_READ_RANGE_INVALID')
              }
              admitContent(hash)
              // A missing node interrupts the fold until it is fetched, as for every CAS read.
              const reader = openBlobDagSync(cas, hash, readPartition, h => tripMissing(h, 'cas', hash))
              input.onCasRead?.(hash)
              const start = Math.min(offset, reader.byteLength)
              const out = new Uint8Array(Math.min(length, reader.byteLength - start))
              chargeBytes(out.byteLength)
              reader.readInto(start, out)
              return ctx.newArrayBuffer(out.buffer)
            })
            return
          }
          if (builtin === 'chronolog:wasm') {
            if ((registeredBuiltins & 4) !== 0) return
            registeredBuiltins |= 4
            bindFn('wasmInvoke', (refH, exportH, argsJsonH) => {
              const rawRef = exactString(refH)
              const hash = tryParseCasRef(rawRef) ?? rawRef
              if (!/^[0-9a-f]{64}$/u.test(hash)) throw new Error('WASM_HASH_INVALID')
              admitContent(hash)
              const exportName = exactString(exportH)
              const args = JSON.parse(exactString(argsJsonH)) as number[]
              if (!Array.isArray(args) || !args.every(n => typeof n === 'number' && Number.isFinite(n))) {
                throw new Error('WASM_ARGS_INVALID')
              }
              const result = this.#wasm().invokeNumeric(hash, exportName, args, {
                cas,
                readPartition,
                writePartition,
                readOnly: input.readOnly,
                maxMemoryBytes: input.maxMemoryBytes,
                fuel,
                onMissingCas: (h) => tripMissing(h, 'cas'),
              })
              return ctx.newString(JSON.stringify(result))
            })

            bindFn('wasmInvokeJson', (refH, exportH, inputJsonH) => {
              const rawRef = exactString(refH)
              const hash = tryParseCasRef(rawRef) ?? rawRef
              if (!/^[0-9a-f]{64}$/u.test(hash)) throw new Error('WASM_HASH_INVALID')
              admitContent(hash)
              const exportName = exactString(exportH)
              const parsedInput = normalizeJsonValue(JSON.parse(exactString(inputJsonH)) as unknown)
              const result = this.#wasm().invokeJson(hash, exportName, parsedInput, {
                cas,
                readPartition,
                writePartition,
                readOnly: input.readOnly,
                maxMemoryBytes: input.maxMemoryBytes,
                fuel,
                onMissingCas: (h) => tripMissing(h, 'cas'),
              })
              return ctx.newString(JSON.stringify(result))
            })
            return
          }
          if (builtin === 'chronolog:sqlite') {
            if ((registeredBuiltins & 8) !== 0 || this.#sqliteDriver === undefined) return
            registeredBuiltins |= 8
            const driver = this.#sqliteDriver
            let cachedTopicsList: readonly { readonly topic: string; readonly lastOpId: string | null; readonly stateJson: string }[] | undefined
            const introspection: SqliteIntrospectionHooks = {
              ...(input.tx?.operationId === undefined ? {} : { operationId: input.tx.operationId }),
              ...(input.tx?.visibility === undefined ? {} : { visibility: input.tx.visibility }),
              topicJson: (name: string) => {
                if (!Object.hasOwn(input.topics, name)) return null
                return JSON.stringify(input.topics[name] ?? null)
              },
              topicLastOpId,
              authorLastOpId,
              topicQueryJson: (topic: string, inputJson: string) => {
                try { return JSON.stringify(queryTopic(topic, inputJson)) } catch (err) {
                  latchInterruption(err)
                  if (err instanceof MissingDependencyError || err instanceof UnsupportedReducerRuntimeError || err instanceof HostFaultError) throw err
                  return null
                }
              },
              can: (capability: string, actor: string) => programCan(input, capability, actor),
              get topics() {
                if (cachedTopicsList === undefined) {
                  cachedTopicsList = Object.keys(input.topics).sort().map(name => ({
                    topic: name,
                    get lastOpId() { return topicLastOpId(name) },
                    stateJson: JSON.stringify(input.topics[name] ?? null),
                  }))
                }
                return cachedTopicsList
              },
            }
            bindFn('sqlOpen', (rootH) => {
              const rawRoot = exactDump(rootH)
              if (rawRoot !== null && rawRoot !== undefined && typeof rawRoot !== 'string') throw new Error('SQLITE_ROOT_INVALID')
              const dbRoot = typeof rawRoot === 'string' ? parseCasRef(rawRoot) : null
              if (dbRoot !== null) admitContent(dbRoot)
              const db = driver.openDb({
                dbRoot,
                cas,
                partition: input.casPartition,
                actor: input.tx?.author ?? '0'.repeat(64),
                opId: input.tx?.opId ?? '0'.repeat(64),
                ...(input.tx?.factId === undefined ? {} : { factId: input.tx.factId }),
                opTimeMs: BigInt(input.tx?.authorTimestampMs ?? 0),
                readOnly: input.readOnly,
                onMissingCas: (hash, parent) => tripMissing(hash, 'sqlite', parent),
                introspection,
                fuel,
              })
              const id = nextDbId++
              openDbs ??= new Map<number, SqliteDbHandle>()
              openDbs.set(id, db)
              return ctx.newNumber(id)
            })
            bindFn('sqlExec', (idH, sqlH, paramsH, optsH) => {
              const db = openDbs?.get(ctx.getNumber(idH))
              if (db === undefined) throw new Error('SQLITE_HANDLE_CLOSED')
              const sql = exactString(sqlH)
              const params = JSON.parse(exactString(paramsH)) as JsonValue[]
              const opts = JSON.parse(exactString(optsH)) as SqliteExecOptions
              const res = db.exec(sql, params, opts)
              return ctx.newString(JSON.stringify(res))
            })
            bindFn('sqlQuery', (idH, sqlH, paramsH) => {
              const db = openDbs?.get(ctx.getNumber(idH))
              if (db === undefined) throw new Error('SQLITE_HANDLE_CLOSED')
              const sql = exactString(sqlH)
              const params = JSON.parse(exactString(paramsH)) as JsonValue[]
              const res = db.query(sql, params)
              // Content references stored inside an already-admitted SQLite database (e.g.
              // chronolog/source commit treeRefs) are reachable from that topic's on-log state.
              if (contentScope !== undefined) {
                for (const row of res.rows) {
                  for (const cell of row) {
                    if (typeof cell !== 'string') continue
                    for (const hash of contentResourceHashes([cell])) toldContent.add(hash)
                    if (cell.startsWith('{') || cell.startsWith('[')) {
                      try {
                        for (const hash of contentResourceHashes([JSON.parse(cell) as JsonValue])) toldContent.add(hash)
                      } catch { /* plain text, not JSON */ }
                    }
                  }
                }
              }
              return ctx.newString(JSON.stringify(res))
            })
            bindFn('sqlValidateExpr', (idH, tableH, opH, exprH) => {
              const db = openDbs?.get(ctx.getNumber(idH))
              if (db === undefined) throw new Error('SQLITE_HANDLE_CLOSED')
              db.validateExpr(exactString(tableH), exactString(opH) as 'INSERT' | 'UPDATE' | 'DELETE', exactString(exprH))
            })
            bindFn('sqlCommit', (idH) => {
              const db = openDbs?.get(ctx.getNumber(idH))
              if (db === undefined) throw new Error('SQLITE_HANDLE_CLOSED')
              const root = db.commit()
              producedRoots.add(root)
              return ctx.newString(casRef(root))
            })
            bindFn('sqlClose', (idH) => {
              const id = ctx.getNumber(idH)
              const db = openDbs?.get(id)
              if (db !== undefined) { db.close(); openDbs!.delete(id) }
            })
          }
          if (builtin === 'chronolog:pages') {
            if (merklePagesModule === null) {
              latchInterruption(new HostReadPendingError('merklePages', async () => { await loadMerklePages() }))
              return
            }
            const pagesMod = merklePagesModule
            if ((registeredBuiltins & 16) !== 0) return
            registeredBuiltins |= 16
            const lenientUtf8 = new TextDecoder('utf-8', { ignoreBOM: true })
            const pageFile = (idH: QuickJSHandle): { readonly file: MerklePageFile; readonly readOnly: boolean } => {
              const entry = openPageFiles?.get(ctx.getNumber(idH))
              if (entry === undefined) throw new Error('PAGES_HANDLE_CLOSED')
              return entry
            }
            const rootArg = (h: QuickJSHandle): string | null => {
              const raw = exactDump(h)
              if (raw === null || raw === undefined) return null
              if (typeof raw !== 'string') throw new Error('PAGES_ROOT_INVALID')
              const hash = tryParseCasRef(raw) ?? raw
              if (!/^[0-9a-f]{64}$/u.test(hash)) throw new Error('PAGES_ROOT_INVALID')
              return hash
            }
            bindFn('pagesOpen', (rootH, optsJsonH) => {
              const rootHash = rootArg(rootH)
              const opts = JSON.parse(exactString(optsJsonH)) as { pageSize?: number; readOnly?: boolean }
              const readOnly = input.readOnly || opts.readOnly === true
              if (rootHash !== null) reportRootRead(rootHash)
              const file = metered.run(meterNodes, () => new pagesMod.MerklePageFile({
                dbRoot: rootHash,
                cas: metered.cas,
                partition: writePartition,
                allowedReadPartitions: readPartition === 'public' ? ['public'] : [writePartition, 'public'],
                // A reopened root keeps the page size its manifest records unless one is named.
                ...(opts.pageSize === undefined || opts.pageSize === null ? {} : { pageSize: opts.pageSize as MerklePageSize }),
                onMissingCas: (hash, parent) => tripMissing(hash, 'cas', parent),
              }))
              const id = nextPageFileId++
              openPageFiles ??= new Map<number, { readonly file: MerklePageFile; readonly readOnly: boolean }>()
              openPageFiles.set(id, { file, readOnly })
              return ctx.newNumber(id)
            })
            bindFn('pagesSize', (idH) => ctx.newNumber(pageFile(idH).file.byteLength))
            bindFn('pagesPageSize', (idH) => ctx.newNumber(pageFile(idH).file.pageSize))
            bindFn('pagesRead', (idH, offsetH, lengthH, encodingH) => {
              const entry = pageFile(idH)
              const offset = ctx.getNumber(offsetH)
              const length = ctx.getNumber(lengthH)
              if (!Number.isSafeInteger(offset) || offset < 0 || !Number.isSafeInteger(length) || length < 0) {
                throw new Error('PAGES_READ_RANGE_INVALID')
              }
              const encoding = exactString(encodingH)
              chargeBytes(length)
              const out = metered.run(meterNodes, () => entry.file.readRange(offset, length))
              if (encoding === 'text') return ctx.newString(lenientUtf8.decode(out))
              if (encoding === 'base64') {
                chargeBytes(Math.ceil(length / 3) * 4)
                return ctx.newString(bytesToBase64(out))
              }
              if (encoding !== 'bytes') throw new Error('PAGES_READ_ENCODING_INVALID')
              return ctx.newArrayBuffer(out.byteOffset === 0 && out.byteLength === out.buffer.byteLength ? out.buffer : out.slice().buffer)
            })
            bindFn('pagesWrite', (idH, offsetH, dataH, kindH) => {
              const entry = pageFile(idH)
              if (entry.readOnly) throw new Error('PAGES_READ_ONLY')
              const offset = ctx.getNumber(offsetH)
              const kind = exactString(kindH)
              let bytes: Uint8Array
              if (kind === 'bytes') {
                const view = ctx.getArrayBuffer(dataH)
                try { bytes = view.value.slice() } finally { view.dispose() }
              } else if (kind === 'text') {
                bytes = utf8(exactString(dataH))
              } else if (kind === 'base64') {
                const text = exactString(dataH)
                chargeBytes(text.length)
                try { bytes = base64ToBytes(text) } catch { throw new Error('PAGES_WRITE_BASE64_INVALID') }
              } else {
                throw new Error('PAGES_WRITE_BYTES_INVALID')
              }
              chargeBytes(bytes.byteLength)
              metered.run(meterNodes, () => entry.file.writeFrom(offset, bytes))
            })
            bindFn('pagesTruncate', (idH, sizeH) => {
              const entry = pageFile(idH)
              if (entry.readOnly) throw new Error('PAGES_READ_ONLY')
              metered.run(meterNodes, () => entry.file.truncate(ctx.getNumber(sizeH)))
            })
            bindFn('pagesCommit', (idH) => {
              const entry = pageFile(idH)
              if (entry.readOnly) throw new Error('PAGES_READ_ONLY')
              const root = metered.run(meterNodes, () => entry.file.commit())
              producedRoots.add(root)
              return ctx.newString(casRef(root))
            })
            bindFn('pagesClose', (idH) => {
              openPageFiles?.delete(ctx.getNumber(idH))
            })
            bindFn('pagesDiff', (fromH, toH) => {
              const fromHash = rootArg(fromH)
              const toHash = rootArg(toH)
              if (fromHash !== null) reportRootRead(fromHash)
              if (toHash !== null) reportRootRead(toHash)
              try {
                const diff = metered.run(meterNodes, () => pagesMod.diffMerklePageRoots(metered.cas, fromHash, toHash, readPartition))
                const text = JSON.stringify(diff)
                chargeBytes(text.length)
                return ctx.newString(text)
              } catch (err) {
                if (err instanceof Error && (err.message.startsWith('MERKLE_PAGE_MISSING_ROOT:') || err.message.startsWith('MERKLE_PAGE_MISSING_NODE:'))) {
                  const h = err.message.split(':')[1]!
                  tripMissing(h, 'cas')
                  return ctx.undefined
                }
                throw err
              }
            })
          }
          if (builtin === 'chronolog:prolly') {
            if ((registeredBuiltins & 32) !== 0) return
            registeredBuiltins |= 32
            const rootArg = (h: QuickJSHandle): string => {
              const raw = exactString(h)
              const hash = tryParseCasRef(raw) ?? raw
              if (!/^[0-9a-f]{64}$/u.test(hash)) throw new Error('PROLLY_ROOT_INVALID')
              reportRootRead(hash)
              return hash
            }
            /** References a value names are reachable from the tree that holds it. */
            const noteValueRefs = (value: Uint8Array): void => {
              for (const hash of prollyValueLinks(value)) producedRoots.add(hash)
            }
            const nextPrefixEnd = (prefix: Uint8Array): Uint8Array | undefined => {
              const out = prefix.slice()
              for (let i = out.length - 1; i >= 0; i--) {
                if (out[i]! < 0xff) {
                  out[i] = out[i]! + 1
                  return out.subarray(0, i + 1)
                }
              }
              return undefined
            }
            bindFn('prollyEmpty', (optsJsonH) => {
              if (input.readOnly) throw new Error('PROLLY_READ_ONLY')
              const opts = JSON.parse(exactString(optsJsonH)) as { keyMode?: string; domain?: string }
              const keyMode: ProllyKeyMode = opts.keyMode === 'hash-keyed' ? 'hash-keyed' : 'order-keyed'
              const root = metered.run(meterNodes, () => createEmptyProllyTreeSync(metered.cas, {
                keyMode,
                ...(typeof opts.domain === 'string' ? { domain: opts.domain } : {}),
                partition: writePartition,
              }))
              producedRoots.add(root)
              return ctx.newString(casRef(root))
            })
            bindFn('prollyGet', (rootH, keyH) => {
              const root = rootArg(rootH)
              const keyBytes = utf8(exactString(keyH))
              chargeBytes(keyBytes.byteLength)
              const val = metered.run(meterNodes, () => getProllyEntrySync(metered.cas, root, keyBytes, {
                partition: readPartition,
                onMissingCas: tripBeside,
              }))
              if (val === null) return ctx.newString('')
              chargeBytes(val.byteLength)
              noteValueRefs(val)
              return ctx.newString(JSON.stringify(decodeUtf8(val)))
            })
            bindFn('prollyMutate', (rootH, opsJsonH) => {
              if (input.readOnly) throw new Error('PROLLY_READ_ONLY')
              const root = rootArg(rootH)
              const opsText = exactString(opsJsonH)
              chargeBytes(opsText.length)
              const rawOps = JSON.parse(opsText) as Array<{ type?: string; key?: string; value?: string }>
              if (!Array.isArray(rawOps)) throw new Error('PROLLY_OPS_INVALID')
              const muts: ProllyMutation[] = []
              for (const op of rawOps) {
                if (op === null || typeof op !== 'object' || typeof op.key !== 'string') throw new Error('PROLLY_OP_INVALID')
                const key = utf8(op.key)
                if (op.type === 'delete') {
                  muts.push({ type: 'delete', key })
                } else if (op.type === 'set' && typeof op.value === 'string') {
                  const value = utf8(op.value)
                  // A map leads to what its values name, and no checkpoint comes about without all that a state leads to
                  for (const hash of prollyValueLinks(value)) admitContent(hash, contentThere)
                  muts.push({ type: 'set', key, value })
                } else {
                  throw new Error('PROLLY_OP_INVALID')
                }
              }
              const nextRoot = metered.run(meterNodes, () => mutateProllyTreeSync(metered.cas, root, muts, {
                partition: writePartition,
                readPartition,
                onMissingCas: tripBeside,
              }))
              producedRoots.add(nextRoot)
              return ctx.newString(casRef(nextRoot))
            })
            bindFn('prollyRange', (rootH, optsJsonH) => {
              const root = rootArg(rootH)
              const opts = JSON.parse(exactString(optsJsonH)) as { prefix?: string; start?: string; end?: string; limit?: number }
              const prefixBytes = typeof opts.prefix === 'string' ? utf8(opts.prefix) : undefined
              const start = typeof opts.start === 'string' ? utf8(opts.start) : prefixBytes
              const end = typeof opts.end === 'string'
                ? utf8(opts.end)
                : (prefixBytes !== undefined ? nextPrefixEnd(prefixBytes) : undefined)
              if (opts.limit !== undefined && opts.limit !== null && (!Number.isSafeInteger(opts.limit) || opts.limit < 0)) {
                throw new Error('PROLLY_RANGE_LIMIT_INVALID')
              }
              const limit = typeof opts.limit === 'number' ? opts.limit : undefined
              // Every leaf and value the scan visits is charged as it goes: an unbounded scan stops at the fuel budget.
              const entries = rangeEntries(root, {
                partition: readPartition,
                ...(start !== undefined ? { start } : {}),
                ...(end !== undefined ? { end } : {}),
                ...(limit !== undefined ? { limit } : {}),
              })
              const out = entries.map(e => {
                noteValueRefs(e.value)
                return { key: decodeUtf8(e.key), value: decodeUtf8(e.value), valueHash: e.valueHash }
              })
              const text = JSON.stringify(out)
              chargeBytes(text.length)
              return ctx.newString(text)
            })
            bindFn('prollyCount', (rootH) => {
              const root = rootArg(rootH)
              const info = metered.run(meterNodes, () => getProllyRootInfoSync(metered.cas, root, {
                partition: readPartition,
                onMissingCas: h => tripMissing(h, 'cas'),
              }))
              return ctx.newNumber(info.count)
            })
            bindFn('prollyChangedKeys', (fromH, toH, optsJsonH) => {
              const treeArg = (h: QuickJSHandle): string | null => exactString(h) === '' ? null : rootArg(h)
              const from = treeArg(fromH), to = treeArg(toH), { start, end, limit } = JSON.parse(exactString(optsJsonH)) as { start?: string; end?: string; limit?: number }
              if (limit !== undefined && (!Number.isSafeInteger(limit) || limit < 0)) throw new Error('PROLLY_RANGE_LIMIT_INVALID')
              const gone = new Error('PROLLY_FROM_GONE')
              let keys: readonly Uint8Array[]
              try {
                keys = metered.run(meterNodes, () => prollyChangedKeysSync(metered.cas, from, to, {
                  partition: readPartition, ...(start === undefined ? {} : { start: utf8(start) }), ...(end === undefined ? {} : { end: utf8(end) }), ...(limit === undefined ? {} : { limit }),
                  // An older tree may be nowhere any more. A device may say so to those who ask it, and never to a program whose answer all replicas have to share
                  onMissingCas: (hash, side, parent) => { if (side === 'from' && input.ownRead === true) throw gone; return tripBeside(hash, parent) },
                }))
              } catch (error) {
                if (error === gone) return ctx.newString('')
                throw error
              }
              const text = JSON.stringify(keys.map(key => decodeUtf8(key)))
              chargeBytes(text.length)
              return ctx.newString(text)
            })
            bindFn('prollySpliceTree', (rootH, specJsonH) => {
              if (input.readOnly) throw new Error('PROLLY_READ_ONLY')
              const root = rootArg(rootH)
              const specText = exactString(specJsonH)
              chargeBytes(specText.length)
              const spec = JSON.parse(specText) as {
                path?: string
                tree?: string
                nextIno?: number
                author?: string
                opId?: string
                nowMs?: number
                maxFileBytes?: number
                adminPrefixes?: string[]
                lockedPrefixes?: string[]
                homePrefix?: string | null
                homeUserPrefix?: string | null
              }
              const TREE_REF_RE = /^cas:sha256-[0-9a-f]{64}$/u
              const VALID_CONC = new Set(['conflict-fork', 'strict-cas', 'append-only', 'lww'])
              const basePath = typeof spec.path === 'string' ? spec.path : ''
              if (!basePath.startsWith('/') || (basePath !== '/' && basePath.endsWith('/')) || basePath.includes('\0') || basePath.includes('\\')) {
                return ctx.newString(JSON.stringify({ ok: false, code: 'vfs:invalid_path' }))
              }
              if (typeof spec.tree !== 'string' || !TREE_REF_RE.test(spec.tree)) {
                return ctx.newString(JSON.stringify({ ok: false, code: 'vfs:invalid_ref' }))
              }
              const listHash = parseCasRef(spec.tree)
              admitContent(listHash)
              reportRootRead(listHash)
              let listRaw: Uint8Array, list: ContentList
              try {
                list = metered.run(meterNodes, () => openContentList(listHash, hashes => {
                  const missing = hashes.filter(hash => cas.getSyncView(hash, readPartition) === null)
                  if (missing.length > 0) {
                    const absent = new MissingContentNodesError(missing[0]!, missing)
                    interruption ??= absent
                    throw absent
                  }
                  return hashes.map(hash => {
                    const node = metered.cas.getSyncView(hash, readPartition)!
                    if (contentScope !== undefined) for (const link of node.links) linkedContent.add(link)
                    return node
                  })
                }))
                const textHash = parseCasRef(list.text as string)
                listRaw = metered.run(meterNodes, () => readBlobDagSync(
                  metered.cas,
                  textHash,
                  readPartition,
                  (h, parent) => tripMissing(h, 'cas', parent),
                ))
              } catch (err) {
                if (err instanceof MissingDependencyError) throw err
                return ctx.newString(JSON.stringify({ ok: false, code: 'vfs:invalid_tree' }))
              }
              if (listRaw.byteLength > 8 * 1024 * 1024) {
                return ctx.newString(JSON.stringify({ ok: false, code: 'vfs:invalid_tree' }))
              }
              chargeBytes(listRaw.byteLength)
              for (let i = 0; i < listRaw.byteLength; i++) {
                if (listRaw[i]! >= 0x80) {
                  return ctx.newString(JSON.stringify({ ok: false, code: 'vfs:invalid_tree' }))
                }
              }
              let parsedList: { format?: unknown; files?: unknown }
              try {
                parsedList = JSON.parse(decodeUtf8(listRaw)) as { format?: unknown; files?: unknown }
              } catch {
                return ctx.newString(JSON.stringify({ ok: false, code: 'vfs:invalid_tree' }))
              }
              if (
                !parsedList || typeof parsedList !== 'object' || Array.isArray(parsedList) ||
                Object.keys(parsedList).length !== 2 || parsedList.format !== 'chronolog-file-list/v1' ||
                !Array.isArray(parsedList.files) || parsedList.files.length > 65536
              ) {
                return ctx.newString(JSON.stringify({ ok: false, code: 'vfs:invalid_tree' }))
              }
              const isNormRel = (p: string): boolean => {
                if (p.length === 0 || p.charCodeAt(0) === 47 || p.charCodeAt(p.length - 1) === 47) return false
                if (p.includes('\0') || p.includes('\\')) return false
                let start = 0
                for (let i = 0; i <= p.length; i++) {
                  if (i === p.length || p.charCodeAt(i) === 47) {
                    const len = i - start
                    if (len === 0 || len > 255) return false
                    if (len === 1 && p.charCodeAt(start) === 46) return false
                    if (len === 2 && p.charCodeAt(start) === 46 && p.charCodeAt(start + 1) === 46) return false
                    start = i + 1
                  }
                }
                return true
              }
              const files: Array<readonly [string, string, number, number | undefined, string | undefined]> = []
              let previous: string | null = null
              const relSet = new Set<string>()
              for (const item of parsedList.files) {
                if (!Array.isArray(item) || item.length < 3 || item.length > 5) {
                  return ctx.newString(JSON.stringify({ ok: false, code: 'vfs:invalid_tree' }))
                }
                const [rel, blobRef, size, mode, mtimeNs] = item as [unknown, unknown, unknown, unknown, unknown]
                if ((item.length > 3 && !Number.isSafeInteger(mode)) || (item.length > 4 && (typeof mtimeNs !== 'string' || !/^(?:0|[1-9][0-9]{0,18})$/u.test(mtimeNs)))) {
                  return ctx.newString(JSON.stringify({ ok: false, code: 'vfs:invalid_tree' }))
                }
                if (typeof rel !== 'string' || !isNormRel(rel)) {
                  return ctx.newString(JSON.stringify({ ok: false, code: 'vfs:invalid_tree' }))
                }
                if (previous !== null && !(previous < rel)) {
                  return ctx.newString(JSON.stringify({ ok: false, code: 'vfs:invalid_tree' }))
                }
                if (typeof blobRef !== 'string' || !TREE_REF_RE.test(blobRef) || typeof size !== 'number' || !Number.isSafeInteger(size) || size < 0) {
                  return ctx.newString(JSON.stringify({ ok: false, code: 'vfs:invalid_tree' }))
                }
                for (let at = rel.indexOf('/'); at > 0; at = rel.indexOf('/', at + 1)) {
                  if (relSet.has(rel.slice(0, at))) {
                    return ctx.newString(JSON.stringify({ ok: false, code: 'vfs:invalid_tree' }))
                  }
                }
                relSet.add(rel)
                previous = rel
                files.push([rel, blobRef, size, mode as number | undefined, mtimeNs as string | undefined])
              }
              // A file the list does not link never came with it
              try { list.check(files.map(([, ref]) => parseCasRef(ref))) } catch { return ctx.newString(JSON.stringify({ ok: false, code: 'vfs:invalid_tree' })) }

              const beneath = (p: string, prefix: string): boolean => prefix === '/' || p === prefix || p.startsWith(prefix + '/')
              const adminPrefixes = Array.isArray(spec.adminPrefixes) ? spec.adminPrefixes : []
              const lockedPrefixes = Array.isArray(spec.lockedPrefixes) ? spec.lockedPrefixes : []
              const homePrefix = typeof spec.homePrefix === 'string' ? spec.homePrefix : null
              const homeUserPrefix = typeof spec.homeUserPrefix === 'string' ? spec.homeUserPrefix : null
              const hasSubtreeRule = adminPrefixes.length > 0 || lockedPrefixes.length > 0 || homePrefix !== null
              const checkDenial = (p: string, subtree: boolean): string | null => {
                const touches = (prefix: string) => beneath(p, prefix) || (subtree && beneath(prefix, p))
                if (adminPrefixes.some(touches)) return 'vfs:admin_only'
                if (lockedPrefixes.some(touches)) return 'vfs:path_locked'
                if (homePrefix !== null && touches(homePrefix)) {
                  if (homeUserPrefix === null || !beneath(p, homeUserPrefix)) return 'vfs:home_denied'
                }
                return null
              }
              const maxFileBytes = typeof spec.maxFileBytes === 'number' && Number.isSafeInteger(spec.maxFileBytes) && spec.maxFileBytes >= 0
                ? spec.maxFileBytes
                : undefined
              const statBlobLen = (blobRef: string): number | null => {
                const bh = parseCasRef(blobRef)
                admitContent(bh)
                const node = cas.getSyncView(bh, readPartition)
                if (node === null) {
                  tripMissing(bh, 'cas')
                  return null
                }
                input.onCasRead?.(bh)
                if (node.links.length === 0) return node.bytes.byteLength
                chargeBytes(Math.min(node.bytes.byteLength, 8192))
                try {
                  return openBlobDagSync(cas, bh, readPartition, () => { throw new Error('CAS_BLOB_ROOT_UNAVAILABLE') }).byteLength
                } catch (error) {
                  if (error instanceof Error && error.message === 'CAS_BLOB_CANONICAL_INVALID') return null
                  throw error
                }
              }

              const pathPrefix = basePath === '/' ? '/' : basePath + '/'
              const parentOf = (p: string): string | null => {
                if (p === '/') return null
                const slash = p.lastIndexOf('/')
                return slash <= 0 ? '/' : p.slice(0, slash)
              }
              // The entries at the files' paths and at the directories above them are looked up together:
              // what else a directory holds, however much, is not read.
              const targets = files.map(([rel]) => pathPrefix + rel)
              const paths = new Set(targets)
              for (const p of [basePath, ...targets.map(target => parentOf(target)!)]) {
                for (let dir: string | null = p; dir !== null && !paths.has(dir); dir = parentOf(dir)) paths.add(dir)
              }
              const lacks = (missing: readonly string[]): never => {
                const absent = new MissingContentNodesError(missing[0]!, missing)
                interruption ??= absent
                throw absent
              }
              const valueHashes = metered.run(meterNodes, () => prollyValueHashesSync(metered.cas, root, [...paths].map(utf8), { partition: readPartition, onMissingCas: lacks }))
              const valueHashAt = new Map<string, string>()
              ;[...paths].forEach((p, i) => { const hash = valueHashes[i]; if (typeof hash === 'string') valueHashAt.set(p, hash) })
              {
                const read = new Set(targets.flatMap(target => valueHashAt.get(target) ?? []))
                for (const p of [basePath, ...targets.map(target => parentOf(target)!)]) {
                  let dir: string | null = p
                  while (dir !== null && !valueHashAt.has(dir)) dir = parentOf(dir)
                  if (dir !== null) read.add(valueHashAt.get(dir)!)
                }
                const missing = [...read].filter(hash => cas.getSyncView(hash, readPartition) === null)
                if (missing.length > 0) lacks(missing)
              }
              const getEntry = (p: string): Record<string, unknown> | null => {
                const hash = valueHashAt.get(p)
                if (hash === undefined) return null
                const raw = (metered.run(meterNodes, () => metered.cas.getSyncView(hash, readPartition)) ?? lacks([hash])).bytes
                noteValueRefs(raw)
                return JSON.parse(decodeUtf8(raw)) as Record<string, unknown>
              }
              const keysBelow = (dir: string): readonly Uint8Array[] => {
                const start = utf8(dir + '/'), end = nextPrefixEnd(start)
                return metered.run(meterNodes, () => rangeProllyKeysSync(metered.cas, root, {
                  partition: readPartition, start, ...(end !== undefined ? { end } : {}), onMissingCas: (h, parent) => tripMissing(h, 'cas', parent),
                }))
              }

              let nextIno = typeof spec.nextIno === 'number' && Number.isSafeInteger(spec.nextIno) ? spec.nextIno : 1
              const author = typeof spec.author === 'string' ? spec.author : ''
              const opId = typeof spec.opId === 'string' ? spec.opId : ''
              const nowMs = typeof spec.nowMs === 'number' ? spec.nowMs : 0
              const muts: ProllyMutation[] = []
              const dirs = new Set<string>()
              const dirAt = (dirPath: string): void => {
                const missing: string[] = []
                for (let p: string | null = dirPath; p !== null && !dirs.has(p); p = parentOf(p)) {
                  const existing = getEntry(p)
                  if (existing !== null && existing.kind === 'dir') break
                  missing.push(p)
                }
                for (let i = missing.length - 1; i >= 0; i--) {
                  const dp = missing[i]!
                  dirs.add(dp)
                  muts.push({
                    type: 'set',
                    key: utf8(dp),
                    value: utf8(JSON.stringify({
                      kind: 'dir', ino: nextIno++, path: dp, mode: 0o755, version: 1,
                      createdBy: author, createdAtMs: nowMs, updatedBy: author, updatedAtMs: nowMs,
                    })),
                  })
                }
                dirs.add(dirPath)
              }

              dirAt(basePath)
              for (const [rel, blobRef, size, mode, mtimeNs] of files) {
                const target = pathPrefix + rel
                let existing = getEntry(target)
                if (existing !== null && existing.kind === 'dir') {
                  if (hasSubtreeRule) {
                    const code = checkDenial(target, true)
                    if (code !== null) return ctx.newString(JSON.stringify({ ok: false, code }))
                  }
                  for (const key of keysBelow(target)) muts.push({ type: 'delete', key })
                  existing = null
                } else if (hasSubtreeRule) {
                  const code = checkDenial(target, false)
                  if (code !== null) return ctx.newString(JSON.stringify({ ok: false, code }))
                }
                if (existing !== null && existing.kind !== 'file') existing = null
                if (maxFileBytes !== undefined && (statBlobLen(blobRef) !== size || size > maxFileBytes)) {
                  return ctx.newString(JSON.stringify({ ok: false, code: 'vfs:file_too_large', detail: target }))
                }
                const slash = target.lastIndexOf('/')
                const parent = slash <= 0 ? '/' : target.slice(0, slash)
                if (!dirs.has(parent)) dirAt(parent)
                muts.push({
                  type: 'set',
                  key: utf8(target),
                  value: utf8(JSON.stringify({
                    kind: 'file',
                    ino: existing !== null && typeof existing.ino === 'number' ? existing.ino : nextIno++,
                    path: target,
                    ref: blobRef,
                    pageRoot: null,
                    pageSize: existing !== null && typeof existing.pageSize === 'number' ? existing.pageSize : 4096,
                    size,
                    mode: mode ?? (existing !== null && typeof existing.mode === 'number' ? existing.mode : 0o644),
                    concurrency: existing !== null && typeof existing.concurrency === 'string' && VALID_CONC.has(existing.concurrency) ? existing.concurrency : 'conflict-fork',
                    label: existing !== null && existing.label !== undefined ? existing.label : null,
                    mediaType: existing !== null && typeof existing.mediaType === 'string' ? existing.mediaType : 'application/octet-stream',
                    version: (existing !== null ? Number(existing.version) || 0 : 0) + 1,
                    opId,
                    createdBy: existing !== null && typeof existing.createdBy === 'string' ? existing.createdBy : author,
                    createdAtMs: existing !== null && typeof existing.createdAtMs === 'number' ? existing.createdAtMs : nowMs,
                    updatedBy: author,
                    updatedAtMs: Math.max(nowMs, Number(existing?.updatedAtMs) || 0),
                    ...(mtimeNs === undefined ? {} : { mtimeNs }),
                  })),
                })
              }

              const nextRoot = muts.length > 0
                ? metered.run(meterNodes, () => mutateProllyTreeSync(metered.cas, root, muts, {
                    partition: writePartition,
                    readPartition,
                    onMissingCas: h => tripMissing(h, 'cas'),
                  }))
                : root
              producedRoots.add(nextRoot)
              return ctx.newString(JSON.stringify({
                ok: true,
                treeRoot: casRef(nextRoot),
                nextIno,
                files: files.length,
              }))
            })
          }
          if (builtin === 'chronolog:derive') {
            if ((registeredBuiltins & 128) !== 0) return
            registeredBuiltins |= 128
            const host = input.derive
            if (host === undefined) throw new Error('BUILTIN_NOT_ENABLED:chronolog:derive')
            bindFn('deriveRun', (reqH) => {
              const json = exactString(reqH)
              fuel.charge(HOST_CALL_FUEL)
              chargeBytes(utf8(json).length)
              const request = JSON.parse(json) as DeriveRequest
              // A run reads what its request names: the reducer may name only what it may read
              for (const hash of contentResourceHashes([request])) admitContent(hash)
              const answer = host.answer(request, deriveView(input), input.tx?.factId)
              if (answer === undefined) {
                const err = new DerivationPendingError(request)
                interruption ??= err
                throw err
              }
              if ('error' in answer) throw new Error(answer.error)
              // What the answer names (machine checkpoints) is readable: its claim or its run published it.
              // A read set names content of the request's drive, which the request was admitted to read.
              if (contentScope !== undefined) for (const hash of contentResourceHashes([answer.output, request.reads === true ? answer.reads ?? null : null])) linkedContent.add(hash)
              // The output keeps to its own limits. What the run read comes on top, and names each file with its size and hash
              const out = request.reads === true
                ? canonicalJson({ output: answer.output, reads: (answer.reads ?? null) as JsonValue }, JSON_VALUE_LIMITS)
                : canonicalJson(answer.output)
              chargeBytes(utf8(out).length)
              return ctx.newString(out)
            })
          }
          if (builtin === 'chronolog:machine') {
            if ((registeredBuiltins & 64) !== 0) return
            registeredBuiltins |= 64
            const grant = input.machine, machines = this.#machines
            if (grant === undefined) throw new Error('BUILTIN_NOT_ENABLED:chronolog:machine')
            if (machines === undefined) throw new HostFaultError('machine: its bridge is not loaded')
            // The invocation's machine calls across its attempts (`MachineCallLog`): an attempt replays
            // the calls an earlier one made and continues the one a missing node stopped
            const log = this.#machineLogs.get(input) ?? new machines.MachineCallLog()
            let cursor = 0
            /** Charges that are also written down, so a replay of the call charges exactly them. */
            const charging = (list: MachineCharge[]) => ({
              resource: (kind: UsageCounterKind, delta: number, units?: number): void => {
                list.push([kind, delta, units ?? null])
                if (units === undefined) fuel.chargeResource(kind, delta)
                else fuel.chargeResource(kind, delta, units)
              },
              latch: (): void => {
                list.push(['$latch', 0, null])
                fuel.charge(fuel.remaining + 1)
              },
            })
            type Charging = ReturnType<typeof charging>
            const replayCharges = (list: readonly MachineCharge[]): void => {
              for (const [kind, delta, units] of list) {
                if (kind === '$latch') fuel.charge(fuel.remaining + 1)
                else if (units === null) fuel.chargeResource(kind as UsageCounterKind, delta)
                else fuel.chargeResource(kind as UsageCounterKind, delta, units)
              }
            }
            const nodesOf = (c: Charging): CasNodeMeter => (kind, bytes) => {
              c.resource(kind === 'read' ? 'pageReads' : 'pageWrites', 1, hostBytesFuel(bytes))
            }
            const bytesFee = (c: Charging, n: number): void => { c.resource('casBytes', n, hostBytesFuel(n)) }
            /**
             * One machine call: answered from the log when an earlier attempt finished it; continued
             * (`resume` is its pending record, whose charges are replayed first) when a missing node
             * stopped it; else run. `key` is what it was asked: a replay asking otherwise has diverged.
             */
            const logged = (name: string, key: string, run: (list: MachineCharge[], resume: PendingMachineCall | null, index: number) => unknown): unknown => {
              const index = cursor++
              const done = log.calls[index]
              if (done !== undefined) {
                if (done.name !== name || done.key !== key) {
                  log.reset()
                  throw new MachineReplayDivergedError(`${index}:${name}`)
                }
                replayCharges(done.charges)
                return done.result
              }
              let resume = log.pending
              if (resume !== null && resume.index === index) {
                if (resume.name !== name || resume.key !== key) {
                  log.reset()
                  throw new MachineReplayDivergedError(`${index}:${name}`)
                }
                replayCharges(resume.charges)
              } else {
                resume = null
              }
              const list = resume?.charges ?? []
              log.pending = null
              try {
                const result = run(list, resume, index)
                log.calls.push({ name, key, result, charges: list })
                return result
              } catch (error) {
                // Only a clean stop installs a pending call. A non-resumable reactor (one without
                // `cm_resume`, such as assets/machine/riscv-reactor.wasm) unwinds through Wasm on a
                // missing page and may already have mutated RAM and advanced its clock: replay it all.
                if (error instanceof MissingDependencyError && log.pending === null) log.reset()
                throw error
              }
            }
            /** A host call a missing node refused (it changed nothing): continue it in the next attempt. */
            const refused = (m: MachineInstance, outcome: MachineCallOutcome, pending: PendingMachineCall): void => {
              if (outcome === 'missing') {
                log.pending = pending
                throw m.takeMiss()
              }
              if (outcome === 'lost') {
                log.reset()
                throw m.takeMiss()
              }
            }
            const machine = (id: number): MachineInstance => {
              const m = openMachines?.get(id)
              if (m === undefined) throw new Error('MACHINE_HANDLE_CLOSED')
              return m
            }
            const bytesArg = (h: QuickJSHandle): Uint8Array => {
              const view = ctx.getArrayBuffer(h)
              try { return view.value.slice() } finally { view.dispose() }
            }
            const bufferOf = (b: Uint8Array): QuickJSHandle =>
              ctx.newArrayBuffer(b.byteOffset === 0 && b.byteLength === b.buffer.byteLength ? b.buffer : b.slice().buffer)
            const rootOrNull = (raw: unknown, what: string): string | null => {
              if (raw === null || raw === undefined) return null
              const hash = typeof raw === 'string' ? (tryParseCasRef(raw) ?? raw) : ''
              if (!/^[0-9a-f]{64}$/u.test(hash)) throw new Error(`MACHINE_${what}_INVALID`)
              reportRootRead(hash)
              return hash
            }
            bindFn('machineOpen', (optsH) => {
              const optsJson = exactString(optsH)
              const opts = JSON.parse(optsJson) as { emulator?: unknown; snapshot?: unknown; ramRoot?: unknown; profile?: unknown; ramSize?: unknown; boot?: unknown }
              const emulator = rootOrNull(opts.emulator, 'EMULATOR')
              if (emulator === null || !grant.emulators.includes(emulator)) throw new Error('MACHINE_EMULATOR_NOT_GRANTED')
              const ramSize = opts.ramSize ?? 256 * 1024 * 1024
              if (typeof ramSize !== 'number' || !Number.isSafeInteger(ramSize) || ramSize <= 0 || ramSize > grant.maxRamBytes || ramSize % 65536 !== 0) throw new Error('MACHINE_RAM_SIZE_INVALID')
              const profile = opts.profile ?? 1
              if (profile !== 1 && profile !== 2 && profile !== 3) throw new Error('MACHINE_PROFILE_INVALID')
              const snapshotRoot = rootOrNull(opts.snapshot, 'SNAPSHOT')
              const ramRoot = rootOrNull(opts.ramRoot, 'RAM_ROOT')
              // A fresh machine started from a boot bundle (firmware, kernel, initrd, arguments) instead of a snapshot
              const bootRoot = rootOrNull(opts.boot, 'BOOT')
              if (bootRoot !== null && (snapshotRoot !== null || ramRoot !== null)) throw new Error('MACHINE_BOOT_WITH_STATE')
              // A machine that failed to open is opened afresh (its partial charges were never logged)
              const id = logged('open', optsJson, (list) => {
                const useJet = this.#jetRegistry !== undefined && !this.#auditMode &&
                  this.#jetRegistry.resolve(emulator, { profileId: 'riscv-linux-v1' }) !== null
                // Either engine needs the emulator here, checked the same way, so a call reads the same
                // and trips on the same missing node whichever runs (a module this thread compiled
                // before is no reason to skip it). Loading it charges nothing: no meter runs yet.
                if (!metered.cas.hasSync(emulator, 'any')) tripMissing(emulator, 'cas')
                const module = useJet ? undefined : machines.machineEmulatorModule(metered.cas, emulator, h => tripMissing(h, 'cas'))
                const meter = nodesOf(charging(list))
                const m = metered.run(meter, () => new machines.MachineInstance({
                  cas: metered.cas,
                  partition: writePartition,
                  readPartitions: readPartition === 'public' ? ['public'] : [writePartition, 'public'],
                  ...(module !== undefined ? { module } : {}),
                  emulatorHash: emulator,
                  ...(this.#jetRegistry !== undefined ? { jetRegistry: this.#jetRegistry } : {}),
                  auditMode: this.#auditMode,
                  snapshotRoot,
                  ramRoot,
                  bootRoot,
                  profile,
                  ramSize,
                  preloadedFiles: log.preloadedFiles,
                  onPreloadedRead: bytes => meter('read', bytes),
                  onMissingPageFile: (root, h, parent) => tripMissingPageFile(root, h, MACHINE_PAGE_SIZE, parent),
                  onMissingCas: (h, parent) => tripMissing(h, 'cas', parent),
                }))
                const opened = log.nextId++
                log.live.set(opened, m)
                return opened
              }) as number
              const m = log.live.get(id)
              if (m === undefined) throw new Error('MACHINE_HANDLE_CLOSED')
              openMachines ??= new Map<number, MachineInstance>()
              openMachines.set(id, m)
              return ctx.newNumber(id)
            })
            bindFn('machineStep', (idH, maxH, advanceH) => {
              const id = ctx.getNumber(idH)
              const requested = ctx.getNumber(maxH)
              const advance = ctx.getNumber(advanceH)
              if (!Number.isSafeInteger(requested) || requested < 0 || !Number.isSafeInteger(advance) || advance < 0) throw new Error('MACHINE_STEP_INVALID')
              const key = `${id}:${requested}:${advance}`
              const out = logged('step', key, (list, resume, index) => {
                const m = machine(id)
                const c = charging(list)
                let budget: number
                let before: number
                if (resume === null) {
                  c.resource('wasmOps', 0, HOST_CALL_FUEL)
                  // Never past what the remaining fuel affords: exhaustion lands on the same cycle everywhere
                  const weight = fuel.costSchedule?.weights.wasmOps
                  const affordable = weight !== undefined && weight > 0 ? Math.floor(fuel.remaining / weight) : fuel.remaining * MACHINE_CYCLES_PER_FUEL
                  budget = Math.min(requested, affordable)
                  before = m.cycles
                } else {
                  budget = resume.budget ?? 0
                  before = resume.before ?? 0
                }
                // A step a missing node stopped continues with the cycles it had left: one step, as the guest sees it
                const res = metered.run(nodesOf(c), () => (resume === null ? m.step(budget, advance) : m.resume(budget - (m.cycles - before))))
                if (res.kind === 'pageMissing') refused(m, 'missing', { index, name: 'step', key, id, charges: list, budget, before })
                if (res.kind === 'pageLost') refused(m, 'lost', { index, name: 'step', key, id, charges: list })
                const ran = res.cycles - before
                c.resource('wasmOps', ran, Math.ceil(ran / MACHINE_CYCLES_PER_FUEL))
                // Out of fuel before the step's own stop: latch the meter, so no reducer catch can resume
                if (budget < requested && res.kind === 'cycles') c.latch()
                return JSON.stringify(res)
              }) as string
              return ctx.newString(out)
            })
            bindFn('machineRead9p', (idH) => {
              const id = ctx.getNumber(idH)
              return bufferOf(logged('read9p', `${id}`, (list) => {
                const b = machine(id).read9p()
                bytesFee(charging(list), b.byteLength)
                return b
              }) as Uint8Array)
            })
            const pushBytes = (name: 'complete9p' | 'vsockPush', idH: QuickJSHandle, bytesH: QuickJSHandle): void => {
              const id = ctx.getNumber(idH)
              const b = bytesArg(bytesH)
              const key = `${id}:${b.byteLength}`
              logged(name, key, (list, resume, index) => {
                const c = charging(list)
                if (resume === null) bytesFee(c, b.byteLength)
                const m = machine(id)
                const outcome = metered.run(nodesOf(c), () => (name === 'complete9p' ? m.complete9p(b) : m.vsockPush(b)))
                refused(m, outcome, { index, name, key, id, charges: list })
                return null
              })
            }
            bindFn('machineComplete9p', (idH, bytesH) => { pushBytes('complete9p', idH, bytesH) })
            bindFn('machineVsockPush', (idH, bytesH) => { pushBytes('vsockPush', idH, bytesH) })
            bindFn('machineVsockDrain', (idH) => {
              const id = ctx.getNumber(idH)
              return bufferOf(logged('vsockDrain', `${id}`, (list) => {
                const c = charging(list)
                const b = metered.run(nodesOf(c), () => machine(id).vsockDrain())
                bytesFee(c, b.byteLength)
                return b
              }) as Uint8Array)
            })
            bindFn('machineUart', (idH) => {
              const id = ctx.getNumber(idH)
              return bufferOf(logged('uart', `${id}`, (list) => {
                const b = machine(id).uart()
                bytesFee(charging(list), b.byteLength)
                return b
              }) as Uint8Array)
            })
            bindFn('machineCheckpoint', (idH) => {
              if (input.readOnly) throw new Error('MACHINE_READ_ONLY')
              const id = ctx.getNumber(idH)
              const roots = logged('checkpoint', `${id}`, (list) => {
                try {
                  const m = machine(id)
                  const taken = metered.run(nodesOf(charging(list)), () => m.checkpoint())
                  // Advice for a later resume from either root (docs/LAZY_MEMORY.md, D): never in the output or the reads
                  const before = log.workingSets.get(id)
                  log.workingSets.set(id, { from: m.ramRoot, to: [...(before?.to ?? []), taken.ramRoot], pages: m.hotPages() })
                  return taken
                } catch (err) {
                  // Stopped part way through its writes: the machine is not to be continued
                  log.reset()
                  throw err
                }
              }) as { readonly snapshot: string; readonly ramRoot: string }
              producedRoots.add(roots.snapshot)
              producedRoots.add(roots.ramRoot)
              return ctx.newString(JSON.stringify({ snapshot: casRef(roots.snapshot), ramRoot: casRef(roots.ramRoot) }))
            })
            bindFn('machineClose', (idH) => {
              const id = ctx.getNumber(idH)
              logged('close', `${id}`, () => {
                log.live.get(id)?.close()
                log.live.delete(id)
                return null
              })
              openMachines?.delete(id)
            })
          }
        }
        installHost = (builtin) => {
          if (installed !== null && installed.has(builtin)) return
          installed?.add(builtin)
          registerBuiltin(builtin)
          // chronolog:crypto is a pure function of its arguments; every other builtin reads host state.
          if (purity !== undefined && builtin !== 'chronolog:crypto') purity.touched = true
          for (const name of HOST_BUILTIN_FUNCTIONS[builtin]) {
            if (hostImpls === null || !hostImpls.has(name)) continue
            const handle = ctx.newFunction(name, (...args) => { perfCount('vm.bridge.host'); return cell.call.host(name, args) })
            ctx.setProp(hostObj, name, handle)
            handle.dispose()
          }
        }
        if (image !== undefined) {
          for (let i = 0; i < image.shell.installed.length; i++) registerBuiltin(image.shell.installed[i]!)
        }

        // Intrinsics captured after the prelude and before any reducer module body runs (phase 1).
        let jsonH!: QuickJSHandle, jsonStringifyH!: QuickJSHandle, stringH!: QuickJSHandle
        let objectIsH!: QuickJSHandle, makeCtxH!: QuickJSHandle, exportH!: QuickJSHandle, viewRootH!: QuickJSHandle
        /**
         * The exact host copy of a VM string. `getString` crosses as a NUL-terminated UTF-8 C string,
         * which cuts at U+0000 and replaces each lone surrogate by three U+FFFD; a string it may have
         * altered (its length differs, or it holds U+FFFD) is read again through the VM's
         * well-formed `JSON.stringify` (which escapes both), so every string reads back unit for unit.
         */
        const exactString = (h: QuickJSHandle): string => {
          const text = ctx.getString(h)
          if (!text.includes('\ufffd')) {
            const lengthH = ctx.getProp(h, 'length')
            const length = ctx.getNumber(lengthH)
            lengthH.dispose()
            if (length === text.length) return text
          }
          const res = ctx.callFunction(jsonStringifyH, jsonH, h)
          if (res.error) throw new VmThrow(res.error)
          try { return JSON.parse(ctx.getString(res.value)) as string } finally { res.value.dispose() }
        }
        /** `ctx.dump`, with strings read exactly (objects already cross as well-formed JSON text). */
        const exactDump = (h: QuickJSHandle): unknown => ctx.typeof(h) === 'string' ? exactString(h) : ctx.dump(h)
        /** Host half of the JSON view bridge for this invocation (`vm-json-bridge.ts`). */
        const bridge = new JsonBridge(units => fuel.charge(units))
        /** The VM view of a host JSON value; the result (or the VM exception) is owned by the caller. */
        const vmView = (value: JsonValue) => {
          const textH = ctx.newString(bridge.root(value))
          try { return ctx.callFunction(viewRootH, ctx.undefined, textH) } finally { textH.dispose() }
        }
        /** `String(value)` in the VM, read back as a host string (rethrows the VM exception unchanged). */
        const vmString = (valueH: QuickJSHandle | undefined): string => {
          const res = ctx.callFunction(stringH, ctx.undefined, valueH ?? ctx.undefined)
          if (res.error) throw new VmThrow(res.error)
          try { return exactString(res.value) } finally { res.value.dispose() }
        }
        /** `JSON.stringify(value === undefined ? null : value)` in the VM; `'undefined'` when it yields undefined. */
        const vmStringifyInput = (valueH: QuickJSHandle | undefined): string => {
          const res = valueH === undefined || ctx.typeof(valueH) === 'undefined'
            ? ctx.callFunction(jsonStringifyH, jsonH, ctx.null)
            : ctx.callFunction(jsonStringifyH, jsonH, valueH)
          if (res.error) throw new VmThrow(res.error)
          try { return ctx.getString(res.value) } finally { res.value.dispose() }
        }
        let topicCache: Map<string, QuickJSHandle> | null = null
        const readTopicCached = (key: string): QuickJSHandle => {
          let cached = topicCache?.get(key)
          if (cached === undefined) {
            const res = vmView(Object.hasOwn(input.topics, key) ? input.topics[key]! : null)
            if (res.error) throw new VmThrow(res.error)
            cached = own(res.value)
            topicCache ??= new Map<string, QuickJSHandle>()
            topicCache.set(key, cached)
          }
          return cached
        }

        let domainTopicCache: Map<string, QuickJSHandle> | null = null
        const resolveSiblingDomain = (domainName: string): DomainReadSnapshot => {
          if (input.method !== 'query' || !input.readOnly || input.domains === undefined) {
            throw new VmThrow(ctx.newError('DOMAIN_READ_ONLY_IN_QUERY'))
          }
          input.onDomainRead?.()
          const target = getOwn(input.domains, domainName)
          if (target === undefined) throw new VmThrow(ctx.newError(`UNKNOWN_DOMAIN:${domainName}`))
          const readerLabel = input.domainLabel ?? (input.casPartition === 'public' ? 'public' : 'private')
          if (target.forbidden === true || (target.label !== 'public' && target.label !== readerLabel)) {
            throw new VmThrow(ctx.newError(`DOMAIN_READ_FORBIDDEN:${domainName}`))
          }
          return target
        }

        let deadlines: CommandDeadlines | undefined
        // Host-implemented `ctx` methods dispatched directly without allocating a Map or per-call closures.
        const dispatchMember = (name: string, args: QuickJSHandle[]): QuickJSHandle | { error: QuickJSHandle } | { value: QuickJSHandle } => {
          switch (name as CtxMemberName) {
            case 'effectId': {
              const { factId, updateIndex } = input.tx ?? {}
              if (factId === undefined) return vmView({ code: 'effect:command_required' })
              const slot = args[0] !== undefined && ctx.typeof(args[0]) === 'string' ? exactString(args[0]) : ''
              fuel.charge(hostBytesFuel(utf8(slot).length))
              return vmView(slot.length === 0 || slot.length > 128 ? { code: 'effect:slot_invalid' } : { id: bytesToHex(effectId(hexToBytes(factId), updateIndex ?? 0, slot)) })
            }
            case 'results':
              return input.results === undefined ? ctx.null : vmView(input.results)
            case 'resultOf': {
              const indexH = args[0]
              const index = indexH !== undefined && ctx.typeof(indexH) === 'number' ? ctx.getNumber(indexH) : -1
              return vmView(input.earlierResults?.[index] ?? null)
            }
            case 'topic':
              return readTopicCached(vmString(args[0])).dup()
            case 'query': {
              const qName = vmString(args[0])
              return vmView(queryTopic(qName, vmStringifyInput(args[1])))
            }
            case 'domainTopic': {
              const domainName = vmString(args[0])
              const topicName = vmString(args[1])
              const target = resolveSiblingDomain(domainName)
              const cacheKey = `${domainName}\0${topicName}`
              let cached = domainTopicCache?.get(cacheKey)
              if (cached === undefined) {
                const res = vmView(Object.hasOwn(target.topics, topicName) ? target.topics[topicName]! : null)
                if (res.error) throw new VmThrow(res.error)
                cached = own(res.value)
                domainTopicCache ??= new Map<string, QuickJSHandle>()
                domainTopicCache.set(cacheKey, cached)
              }
              return cached.dup()
            }
            case 'domainQuery': {
              const domainName = vmString(args[0])
              const topicName = vmString(args[1])
              const target = resolveSiblingDomain(domainName)
              const { topicBindings: _omitTopicBindings, ...baseInput } = input
              const domainInput: ReducerInvocationInput = {
                ...baseInput,
                domainLabel: target.label,
                casPartition: target.casPartition,
                topics: target.topics,
                ...(target.topicBindings === undefined ? {} : { topicBindings: target.topicBindings }),
                ...(target.foldHeads === undefined ? {} : { foldHeads: target.foldHeads }),
                readOnly: true,
              }
              return vmView(this.#nestedQuery(qjs, domainInput, depth, fuel, stack, topicName, vmStringifyInput(args[2])))
            }
            case 'can': {
              const capability = vmString(args[0])
              const actorH = args[1]
              const actor = actorH === undefined || ctx.typeof(actorH) === 'undefined'
                ? (input.tx?.author ?? '')
                : vmString(actorH)
              let held: boolean
              try { held = programCan(input, capability, actor) } catch (error) {
                // Only the name is the program's error; an answer the host still has to fetch ends the attempt
                throw error instanceof HostReadPendingError ? error : new VmThrow(ctx.newError((error as Error).message))
              }
              fuel.charge(hostBytesFuel(utf8(capability).length + utf8(actor).length))
              return held ? ctx.true : ctx.false
            }
            case 'before': case 'deadline': {
              const timeH = args[0], t = timeH !== undefined && ctx.typeof(timeH) === 'number' ? ctx.getNumber(timeH) : NaN, date = input.tx?.authorTimestampMs
              try {
                if (date === undefined) throw new Error(`ctx.${name}: only a command has a date`)
                const answer = (deadlines ??= new CommandDeadlines(date, input.payload)).ask(name === 'deadline', t)
                return typeof answer === 'number' ? ctx.newNumber(answer) : answer ? ctx.true : ctx.false
              } catch (error) { throw new VmThrow(ctx.newError((error as Error).message)) }
            }
            case 'topicLastOpId': {
              const opId = topicLastOpId(vmString(args[0]))
              return opId === null ? ctx.null : ctx.newString(opId)
            }
            case 'authorLastOpId': {
              const authorH = args[0]
              const key = authorH === undefined || ctx.typeof(authorH) === 'undefined'
                ? (input.tx?.author ?? '')
                : vmString(authorH)
              const opId = key.length > 0 ? authorLastOpId(key) : null
              return opId === null ? ctx.null : ctx.newString(opId)
            }
            case 'authorLastOpTime': {
              const authorH = args[0]
              const key = authorH === undefined || ctx.typeof(authorH) === 'undefined'
                ? (input.tx?.author ?? '')
                : vmString(authorH)
              const ts = key.length > 0 ? authorLastOpTime(key) : null
              return ts === null ? ctx.null : ctx.newNumber(ts)
            }
          }
        }
        const callMember = (name: string, args: QuickJSHandle[]): QuickJSHandle | { error: QuickJSHandle } | { value: QuickJSHandle } => {
          if (interruption !== null) throw interruption
          if (stack.exhausted) throw new StackExhaustedSignal()
          if (phase1) phase1Dirty = true
          // Every ctx member reads replica state beyond (state, input, config, logId).
          if (purity !== undefined) purity.touched = true
          fuel.charge(HOST_CALL_FUEL)
          try {
            return dispatchMember(name, args)
          } catch (err) {
            latchInterruption(err)
            if (err instanceof VmThrow) return { error: err.error }
            if (err instanceof FoldHistoryUnavailableError) return { error: ctx.newError(err.message) }
            if (err instanceof StackExhaustedSignal || isHostStackOverflow(err)) stack.exhausted = true
            throw programError(err)
          }
        }
        // Lazy view fills read only this invocation's arguments: neither phase-1 dirt nor impurity.
        const callView = (idH: QuickJSHandle, keyH: QuickJSHandle | undefined): QuickJSHandle => {
          if (interruption !== null) throw interruption
          if (stack.exhausted) throw new StackExhaustedSignal()
          try {
            const id = ctx.getNumber(idH)
            return ctx.newString(keyH === undefined ? bridge.node(id) : bridge.key(id, exactString(keyH)))
          } catch (err) {
            latchInterruption(err)
            if (isHostStackOverflow(err)) stack.exhausted = true
            throw err
          }
        }
        cell.call = { interrupt, load, normalize, host: callHost, member: callMember, view: callView }

        // Phase 1: built here (then captured when it ran in an image slot), or restored from `image`.
        let members: readonly QuickJSHandle[]
        let viewNode: QuickJSHandle
        let entry: QuickJSHandle
        if (image === undefined) {
          // Phase 1's charges, kept with its image when one is captured
          const phase1Charges = slot !== undefined ? fuel.record() : null
          try {
            const preludeRes = ctx.evalCode(DETERMINISM_PRELUDE, '__prelude__.js')
            if (preludeRes.error) { preludeRes.error.dispose(); return preludeFailure() }
            const preludeOut = own(preludeRes.value)
            hostObj = own(ctx.newObject())
            ctx.setProp(ctx.global, '__chronologHost', hostObj)
            const intrinsics = Array.from({ length: 9 }, (_, i) => own(ctx.getProp(preludeOut, i)))
            ;[jsonH, , jsonStringifyH, stringH, objectIsH, makeCtxH, exportH, viewRootH] = intrinsics as [QuickJSHandle, QuickJSHandle, QuickJSHandle, QuickJSHandle, QuickJSHandle, QuickJSHandle, QuickJSHandle, QuickJSHandle]
            members = CTX_MEMBER_NAMES.map(name => own(ctx.newFunction(name, (...args) => { perfCount('vm.bridge.member'); return cell.call.member(name, args) })))
            viewNode = own(ctx.newFunction('node', (idH, keyH) => { perfCount('vm.bridge.view'); return cell.call.view(idH, keyH) }))
            const bound = ctx.callFunction(intrinsics[8]!, ctx.undefined, viewNode)
            if (bound.error) { bound.error.dispose(); return preludeFailure() }
            bound.value.dispose()

            // Load entry module (triggers 2-arg scoped normalizer + Import Map loading)
            const loadRes = ctx.evalCode(
              entryModuleSource(input.moduleSpecifier, input.exportName),
              ENTRY_MODULE_NAME,
              { type: 'module' },
            )
            if (loadRes.error) {
              const dumped = ctx.dump(loadRes.error) as unknown
              loadRes.error.dispose()
              settleGrowth()
              if (stack.hostFault !== null) throw stack.hostFault
              if (interruption !== null) throw interruption as Error
              if (memoryExceeded) return { ok: false, code: 'vm:limit', detail: 'out of memory' }
              if (fuel.exhausted) return { ok: false, code: 'vm:fuel_exhausted' }
              if (timedOut) throw new OperationalTimeoutError()
              return { ok: false, code: 'vm:module_load_error', detail: moduleLoadState.error !== null ? programErrorText(moduleLoadState.error) : formatJsError(dumped) }
            }
            entry = own(loadRes.value)
            if (interruption !== null) throw interruption as Error
            if (memoryExceeded) return { ok: false, code: 'vm:limit', detail: 'out of memory' }
            if (fuel.exhausted) return { ok: false, code: 'vm:fuel_exhausted' }
            if (timedOut) throw new OperationalTimeoutError()
            phase1 = false
            if (slot !== undefined && !phase1Dirty && !stack.exhausted && moduleLoadState.error === null) {
              const shell: VmShell = {
                cell,
                hostObj,
                intrinsics,
                members,
                viewNode,
                entry,
                installed: Object.freeze(installed === null ? [] : [...installed]),
                modules: Object.freeze(modules === null ? [] : [...modules]),
                charges: phase1Charges!,
                ticks,
              }
              retainVmImage(slot.capture(imageKey!, shell, runtime, ctx))
            }
          } finally {
            if (phase1Charges !== null) fuel.stopRecording(phase1Charges)
          }
        } else {
          const shell = image.shell
          // Phase 1's charges, exactly as a fresh phase 1 makes them: the same usage counters, the
          // units under this meter's cost schedule, and exhaustion on the same charge.
          try { fuel.replay(shell.charges) } catch (err) {
            if (err instanceof FuelExhaustedError) return { ok: false, code: 'vm:fuel_exhausted' }
            throw err
          }
          if (purity !== undefined && shell.installed.some(b => b !== 'chronolog:crypto')) purity.touched = true
          hostObj = shell.hostObj
          ;[jsonH, , jsonStringifyH, stringH, objectIsH, makeCtxH, exportH, viewRootH] = shell.intrinsics as [QuickJSHandle, QuickJSHandle, QuickJSHandle, QuickJSHandle, QuickJSHandle, QuickJSHandle, QuickJSHandle, QuickJSHandle]
          members = shell.members
          viewNode = shell.viewNode
          entry = shell.entry
        }

        if (input.startOnly === true) {
          if (installed?.has('chronolog:sqlite') === true && this.#sqliteDriver !== undefined) startSqlite(this.#sqliteDriver, input.cas)
          return { ok: true, value: null }
        }

        // Phase 2.
        const configRes = vmView(input.config ?? null)
        if (configRes.error) { configRes.error.dispose(); return preludeFailure() }
        const hasDomain = input.method === 'query' && input.readOnly === true && input.domains !== undefined
        const txShownRes = input.tx?.shown !== undefined ? vmView(input.tx.shown) : { value: ctx.undefined }
        if ('error' in txShownRes && txShownRes.error) { txShownRes.error.dispose(); return preludeFailure() }
        const txShownHandle = input.tx?.shown !== undefined ? own(txShownRes.value) : ctx.undefined
        const ctxMembers: QuickJSHandle[] = [...members, own(configRes.value), input.logId === null ? ctx.null : own(ctx.newString(input.logId)), hasDomain ? ctx.true : ctx.false, txShownHandle]
        const ctxRes = ctx.callFunction(makeCtxH, ctx.undefined, ...ctxMembers)
        if (ctxRes.error) { ctxRes.error.dispose(); return preludeFailure() }
        const ctxObj = own(ctxRes.value)

        // Run: `const fn = target && target[method]; fn(...args)` with every argument a frozen JSON
        // view; the result leaves through `__viewExport` (views cross back as ids).
        const runResult = ((): { kind: 'missing' } | { kind: 'error'; error: QuickJSHandle } | { kind: 'ok'; json: string } => {
          const target = own(ctx.getProp(entry, 'default'))
          const targetType = ctx.typeof(target)
          if (targetType !== 'object' && targetType !== 'function' && !(ctx.dump(target) as unknown)) return { kind: 'missing' }
          if (targetType === 'object') {
            // `null` is the only falsy object; the WASM build exposes no equality, so ask `Object.is`.
            const isNull = ctx.callFunction(objectIsH, ctx.undefined, target, ctx.null)
            if (isNull.error) return { kind: 'error', error: isNull.error }
            const nullTarget = ctx.dump(isNull.value) === true
            isNull.value.dispose()
            if (nullTarget) return { kind: 'missing' }
          }
          const fnRes = ctx.getProp(target, input.method)
          own(fnRes)
          if (ctx.typeof(fnRes) !== 'function') return { kind: 'missing' }
          const argsJson = input.method === 'reduce' ? [input.state, txJson(input)]
            : input.method === 'query' ? [input.state, input.payload]
              : input.method === 'derive' ? [input.payload]
                : [input.state]
          const args: QuickJSHandle[] = []
          for (const value of argsJson) {
            const argRes = vmView(value)
            if (argRes.error) return { kind: 'error', error: argRes.error }
            args.push(own(argRes.value))
          }
          // ctx position: 1 for derive/describe, 2 for reduce/query.
          const ctxIndex = input.method === 'derive' || input.method === 'describe' ? 1 : 2
          args.splice(ctxIndex, 0, ctxObj)
          const callRes = ctx.callFunction(fnRes, ctx.undefined, ...args)
          if (callRes.error) return { kind: 'error', error: callRes.error }
          const out = own(callRes.value)
          const strRes = ctx.callFunction(exportH, ctx.undefined, out)
          if (strRes.error) return { kind: 'error', error: strRes.error }
          const json = ctx.getString(strRes.value)
          strRes.value.dispose()
          return { kind: 'ok', json }
        })()
        if (stack.undeclaredContent !== undefined) {
          if (runResult.kind === 'error') runResult.error.dispose()
          // A node missing before it was reached for, the program may have caught: that decides first
          settleGrowth()
          if (stack.hostFault !== null) throw stack.hostFault
          if (interruption !== null) throw interruption as Error
          return { ok: false, code: 'content:undeclared', detail: stack.undeclaredContent }
        }
        if (runResult.kind === 'error') {
          const dumped = ctx.dump(runResult.error) as unknown
          runResult.error.dispose()
          settleGrowth()
          if (stack.hostFault !== null) throw stack.hostFault
          if (interruption !== null) throw interruption as Error
          if (memoryExceeded) return { ok: false, code: 'vm:limit', detail: 'out of memory' }
          if (fuel.exhausted) return { ok: false, code: 'vm:fuel_exhausted' }
          if (timedOut) throw new OperationalTimeoutError()
          if (
            dumped !== null &&
            typeof dumped === 'object' &&
            (dumped as { readonly __chronologReject?: unknown }).__chronologReject === true
          ) {
            const rej = dumped as { readonly code?: unknown; readonly detail?: unknown }
            const code = typeof rej.code === 'string' && rej.code.length > 0 ? rej.code : 'rejected'
            const detail = typeof rej.detail === 'string' && rej.detail.length > 0 ? rej.detail : undefined
            if (input.method === 'query' || input.method === 'describe' || input.method === 'derive') {
              return { ok: false, code, ...(detail === undefined ? {} : { detail }) }
            }
            return {
              ok: true,
              value: { ok: false, code, ...(detail === undefined ? {} : { detail }) },
            }
          }
          const detail = formatJsError(dumped)
          // Errors QuickJS itself raises, by their class and the pinned engine's exact words (never
          // a pattern, which a host's wording could also match): its allocation limit
          // (`setMemoryLimit`, counted the same on every host, with no growth refused,
          // `settleGrowth`) and its own stack limit. The host's stack overflowing under a bridge
          // latches `stack.exhausted` instead (`#invokeSync`).
          const raised = quickJsRaised(dumped)
          const code = raised === 'out-of-memory'
            ? 'vm:limit'
            : raised === 'stack-overflow' || detail === 'WASM_STACK_EXHAUSTED'
              ? 'vm:stack_exhausted'
              : detail.startsWith('INVALID_STATE:')
                ? 'vm:invalid_output'
                : 'reducer:crash'
          const withUsage = input.costSchedule !== undefined || input.reportUsage === true ? { usage: fuel.usage() } : {}
          return { ok: false, code, detail, ...withUsage }
        }
        const withUsage = input.costSchedule !== undefined || input.reportUsage === true ? { usage: fuel.usage() } : {}
        settleGrowth()
        if (stack.hostFault !== null) throw stack.hostFault
        if (interruption !== null) throw interruption as Error
        if (memoryExceeded) return { ok: false, code: 'vm:limit', detail: 'out of memory', ...withUsage }
        if (fuel.exhausted) return { ok: false, code: 'vm:fuel_exhausted', ...withUsage }
        if (timedOut) throw new OperationalTimeoutError()
        if (runResult.kind === 'missing') {
          return { ok: false, code: `vm:missing_method:${input.method}`, ...withUsage }
        }

        let value: JsonValue
        try {
          value = bridge.import(runResult.json)
        } catch (err) {
          if (err instanceof FuelExhaustedError) return { ok: false, code: 'vm:fuel_exhausted', ...withUsage }
          return { ok: false, code: 'vm:invalid_output', detail: programErrorText(err), ...withUsage }
        }
        // What it returns (a reducer's next state) may reference only content it could have read
        if (contentScope !== undefined) {
          const undeclared = contentResourceHashes([value]).find(hash => !contentAdmitted(hash))
          if (undeclared !== undefined) return { ok: false, code: 'content:undeclared', detail: undeclared, ...withUsage }
        }
        const asked = deadlines?.asked
        return { ok: true, value, ...withUsage, ...(asked === undefined ? {} : { deadlines: asked }) }
      } catch (err) {
        // A host-native overflow escaping a QuickJS call unwound its WASM frames without cleanup.
        if (isHostStackOverflow(err)) stack.corrupted = true
        // The transfer meter ran out while the host exposed an argument (outside any VM callback).
        if (err instanceof FuelExhaustedError && fuel.exhausted) {
          return { ok: false, code: 'vm:fuel_exhausted', ...(input.costSchedule !== undefined || input.reportUsage === true ? { usage: fuel.usage() } : {}) }
        }
        throw err
      } finally {
        const dbs = openDbs as Map<number, SqliteDbHandle> | null
        if (dbs !== null) {
          for (const db of dbs.values()) { try { db.close() } catch { /* ignore */ } }
          dbs.clear()
        }
        const pfs = openPageFiles as Map<number, { readonly file: MerklePageFile; readonly readOnly: boolean }> | null
        if (pfs !== null) pfs.clear()
        // An image slot's memory is overwritten by the next restore; nothing in it is freed.
        if (!stack.corrupted && slot === undefined) {
          for (let i = owned.length - 1; i >= 0; i--) { const h = owned[i]!; if (h.alive) h.dispose() }
          try { ctx.dispose() } catch { healthy = false }
        }
      }
    } catch (err) {
      healthy = false
      throw err
    } finally {
      cell.call = UNBOUND_CALL
      if (timedOut || fuel.exhausted || interruption !== null || stack.hostFault !== null || stack.exhausted || stack.undeclaredContent !== undefined || memoryExceeded) healthy = false
      if (slot !== undefined) {
        slot.busy = false
        if (stack.corrupted) retireVmImageSlot(slot)
      } else if (!stack.corrupted) {
        // A corrupted instance is abandoned whole (freeing into it is unsafe).
        this.#releaseRuntime(qjs, runtime, depth, healthy, local)
      }
    }
  }
}

/** A limit QuickJS raised itself: its own error class and message, as the pinned quickjs-ng words them. */
function quickJsRaised(dumped: unknown): 'out-of-memory' | 'stack-overflow' | null {
  if (dumped === null || typeof dumped !== 'object') return null
  const { name, message } = dumped as { readonly name?: unknown; readonly message?: unknown }
  if (name === 'InternalError' && message === 'out of memory') return 'out-of-memory'
  if ((name === 'RangeError' || name === 'InternalError') && QUICKJS_STACK_ERROR.test(String(message))) return 'stack-overflow'
  return null
}

function formatJsError(dumped: unknown): string {
  if (typeof dumped === 'string') return dumped
  if (dumped !== null && typeof dumped === 'object' && 'message' in dumped) {
    return String((dumped as { readonly message: unknown }).message)
  }
  try { return JSON.stringify(dumped) } catch { return String(dumped) }
}
