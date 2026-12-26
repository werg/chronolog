import { isModuleRejection, WASM_TOO_COMPLEX_REJECTION } from './wasm-compile-budget.js'
import { startsWithFloat } from './wasm-call-types.js'
import { isDynamicMain } from './wasm-dynamic-linking.js'
import { assertKnownOptions, bytesToBase64, bytesToHex, concatBytes, decodeUtf8, hexToBytes, optionKeys, principalOf, setOwn, sha256Sync, utf8, compileAsyncFirst, instantiateWasm, WasmModuleCache } from '@chronolog/canonical'
import { claimNote } from '@chronolog/derivations'
import { JetRegistry, ZERO_USAGE, type EntryStatement } from '@chronolog/kernel'
import { canonicalJson, signClaim, verifyClaim, type JsonValue, type SignedClaim, type SigningPrivateKey } from '@chronolog/protocol'
import {
  CasContentInvalidError, casRef, computeBlobDagHash, contentResourceHashes, deflateRawDeterministic, parseCasRef, putBlobDag, readBlobDag, readMerklePageGraph,
  type CasPartition, type ChronologProgramLimits, type ContentAddressedStore,
} from '@chronolog/records'
import { readProofBlob } from './proof-blobs.js'
import { wasiProcessReceiptVerifier, WASI_PROCESS_MAX_RECEIPT_BYTES, WASI_PROCESS_VERIFIER_MEMORY, type WasiProcessProofProfile } from './wasi-process-verifier.js'
import { WASI_PROCESS_JET_TRANSLATOR, WASI_PROCESS_REFERENCE_IMAGE_ID } from './wasi-process-proof-artifact.js'
import { RECEIPT_VERIFIER_CAS_REF } from './receipt-verifier-artifact.js'
import { SP1_RECEIPT_VERIFIER_CAS_REF } from './sp1-receipt-verifier-artifact.js'
import { WASI_SP1_AGGREGATOR_VK, WASI_SP1_BASE_ELF_SHA256, WASI_SP1_COMPILER_VK, WASI_SP1_REFERENCE_VK } from './sp1-guest-artifacts.js'
import { PendingWasmCompileError } from './sandbox-errors.js'
import {
  executeWasiProcV3,
  isInlineWasiProcV3Output,
  resolveExecutableIdentity,
  wasiProcV3Packages,
  wasiProcV3Stdin,
  WASI_PROC_V3_PROFILE,
  type ExecuteWasiProcV3Options,
  type ProcTopicQueryFn,
  type WasiProcV3Descriptor,
  type WasiProcV3JetInput,
  type WasiProcV3Reads,
} from './wasi-proc-v3.js'
import { wasiProcUsers } from './wasi-proc-v3-users.js'
import { getCommittedVfsChildren, INVALID_READ, wasiDriveRoot, type VfsEntry } from './wasi-proc-v3-vfs.js'
import { WASI_PACKAGE_NAME_RE } from './wasi-ext.js'
import { hasWasmExceptions, lowerWasmExceptions, WASM_EXCEPTION_LOWERING } from './wasm-exception-lowering.js'
import { hasWasmThreads, lowerWasmThreads, WASM_THREADS_LOWERING } from './wasm-threads-lowering.js'
import { WASM_ENGINE_LIMITS } from './wasm-engine-limits.js'
import { FuelExhaustedError, FuelMeter, WASM_FUEL_GLOBAL_EXPORT } from './wasm-sandbox.js'
import { WASM_RULES_VERSION } from './wasm-rules.js'
import { getProllyEntrySync } from '@chronolog/prolly/sync'

/**
 * Statements for `wasi-proc-v3` process proofs (`proofs/wasi`, docs/WASI_PROCESS_PROOFS.md).
 *
 * A receipt proves that the metered module named by `module` ran from `preState` on `input`,
 * observed exactly the read set whose digest is `reads` (drive entries and listings, log and
 * SQL answers, account lookups) and produced the runtime output whose digest is `outputs`, using
 * `fuel.used` of `fuel.limit`. Child processes (`posix_spawn` with pipes, `chronolog_proc.spawn`)
 * run inside the same proof. Both proving engines commit this exact journal; this module
 * recomputes it from an ordinary `executeWasiProcV3` run and records the witness the guest opens.
 */
export const WASI_PROCESS_JOURNAL_FORMAT = 'chronolog-wasi-process-run/v3' as const
/** The provable host profile: drive, `/tmp`, devices, pipes, children, staged writes and recorded reads. */
export const WASI_PROCESS_IO_PROFILE = 'posix/v1' as const
export const WASI_PROCESS_INPUT_FORMAT = 'chronolog-wasi-proof-input/v2' as const

export type WasiProcessOutcome = 'exit' | 'fuel_exhausted' | 'stack_exhausted' | 'trapped' | 'module_rejected' | 'deadlock'

export interface WasiProcessStatement {
  readonly format: typeof WASI_PROCESS_JOURNAL_FORMAT
  readonly profile: typeof WASI_PROC_V3_PROFILE
  readonly io: typeof WASI_PROCESS_IO_PROFILE
  /** `cas:sha256-…` blob DAG root of the executed module bytes (`wasiProcessProofModule`). */
  readonly module: string
  /** Normative Wasm execution rules identifier (`docs/WASM_RULES.md`). */
  readonly rules: typeof WASM_RULES_VERSION
  readonly maxMemoryBytes: number
  readonly preState: string
  readonly input: string
  readonly reads: string
  readonly postState: string
  readonly outputs: string
  readonly outcome: WasiProcessOutcome
  readonly exitCode: number | null
  readonly fuel: { readonly limit: number; readonly used: number }
}

/** What a proof can name as the lowering of a program: of its exceptions, of its threads, or of the first and then the others. */
const LOWERINGS: ReadonlySet<string> = new Set([WASM_EXCEPTION_LOWERING, WASM_THREADS_LOWERING, `${WASM_EXCEPTION_LOWERING}+${WASM_THREADS_LOWERING}`])

/**
 * The module a proof names for a program: the program itself, unless it throws or catches or has threads. The guest
 * runs neither exception nor atomic instructions, and neither does the runtime: both run what the lowerings of these names
 * make of it, plain Wasm, so a proof is about that module. Whoever checks a proof makes it from the program's own bytes
 * again. Throws for exceptions and threads that cannot be lowered (the runtime rejects them).
 */
export function wasiProcessProofModule(bytes: Uint8Array): { readonly bytes: Uint8Array; readonly lowering?: string } {
  let throwsOrCatches = false, threads = false
  try { throwsOrCatches = hasWasmExceptions(bytes); threads = hasWasmThreads(bytes) } catch { /* malformed: rejected as it is, by the guest too */ }
  const lowerings: string[] = []
  const by = (name: string, lower: (bytes: Uint8Array) => Uint8Array, what: string): void => {
    try { bytes = lower(bytes) } catch (error) { throw new Error(`WASI_PROCESS_NOT_PROVABLE:${what}`, { cause: error }) }
    lowerings.push(name)
  }
  if (throwsOrCatches) by(WASM_EXCEPTION_LOWERING, lowerWasmExceptions, 'exceptions')
  if (threads) by(WASM_THREADS_LOWERING, lowerWasmThreads, 'threads')
  return lowerings.length === 0 ? { bytes } : { bytes, lowering: lowerings.join('+') }
}

/** A package program a child may run: `resolveProgram(package, bin)`'s module and tool environment. */
export interface WasiProcessExecutable {
  readonly package: string
  readonly bin: string
  readonly module: string
  /** The lowering that made `module` of the package's program, when that is not the program itself (`wasiProcessProofModule`). */
  readonly lowering?: string
  readonly env: Readonly<Record<string, string>>
  /** The package's `tool.limits`, when it sets any. */
  readonly limits?: ChronologProgramLimits
}

/** `{ maxFuel?, maxMemoryBytes? }` as a statement commits it; undefined when a package sets none. */
function limitsDoc(l: ChronologProgramLimits | undefined): ChronologProgramLimits | undefined {
  if (l === undefined || (l.maxFuel === undefined && l.maxMemoryBytes === undefined)) return undefined
  return { ...(l.maxFuel === undefined ? {} : { maxFuel: l.maxFuel }), ...(l.maxMemoryBytes === undefined ? {} : { maxMemoryBytes: l.maxMemoryBytes }) }
}

/** The normalized invocation `executeWasiProcV3` derives from a descriptor and inputs. */
export interface WasiProcessInvocation {
  readonly args: readonly string[]
  /** Effective environment, after tool defaults. */
  readonly env: Readonly<Record<string, string>>
  readonly cwd: string
  readonly stdin: Uint8Array
  readonly timeMs: number
  readonly intentId: string
  readonly maxFuel: number
  readonly maxMemoryBytes: number
  /** 32 bytes mixed into the pre-state, input and read digests; zero when the inputs are public. */
  readonly salt: Uint8Array
  readonly packageInodes: boolean
  readonly queriesLog: boolean
  /** The descriptor's package map with valid `inputs.packages` overrides. */
  readonly packages: Readonly<Record<string, string>>
  readonly executables: readonly WasiProcessExecutable[]
  /** The limits of the run's first program (its package's `tool.limits`). */
  readonly programLimits?: ChronologProgramLimits
  /** Optional POSIX process profile (`"posix-processes-v1"`). Omitted when unset. */
  readonly processes?: string
  readonly writes: readonly string[]
}

/** Imports the `posix/v1` host refuses; any call makes a run unprovable. */
const UNPROVABLE_IMPORTS: Readonly<Record<string, ReadonlySet<string>>> = {
  chronolog_proc: new Set(['deflate_raw', 'inflate_raw', 'cas_get', 'cas_put', 'zk_verify']),
}

/** Additional deterministic host imports supported natively inside `wasi-sp1-base` (`sp1-rv64-wasi/v1`). */
const SP1_HOST_EXTENSION_IMPORTS: ReadonlySet<string> = new Set(['zk_verify', 'deflate_raw', 'inflate_raw', 'cas_get', 'cas_put'])

interface ImportWatch {
  /** Host calls in progress: a child instance is created inside its parent's call. */
  active: number
  violations: string[]
  allowSp1HostImports?: boolean
  /** The run has POSIX processes: how deep the jobs it starts inside its own calls nest depends on frames that no guest has. */
  posix?: boolean
  usedCasImports?: boolean
}

/** Wrap an import object to track host-call nesting and record calls outside the provable profile. */
function guardImports(imports: WebAssembly.Imports, watch: ImportWatch): WebAssembly.Imports {
  const out: Record<string, Record<string, WebAssembly.ImportValue>> = {}
  for (const [module, fields] of Object.entries(imports)) {
    out[module] = {}
    for (const [field, value] of Object.entries(fields)) {
      if (typeof value !== 'function') { out[module][field] = value; continue }
      const fn = value as (...args: unknown[]) => unknown
      const refused = UNPROVABLE_IMPORTS[module]?.has(field) === true &&
        !(watch.allowSp1HostImports === true && module === 'chronolog_proc' && SP1_HOST_EXTENSION_IMPORTS.has(field)) ||
        watch.posix === true && module === 'chronolog_proc' && field === 'spawn'
      const isCasImport = module === 'chronolog_proc' && (field === 'cas_get' || field === 'cas_put')
      out[module][field] = (...args: unknown[]) => {
        if (refused) watch.violations.push(`${module}.${field}`)
        if (isCasImport) watch.usedCasImports = true
        watch.active++
        try { return fn(...args) } finally { watch.active-- }
      }
    }
  }
  return out
}

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)
const jsCompare = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

/** Stable JSON: sorted keys (UTF-16 order), `JSON.stringify` strings and integers, no size limit. */
export function stableJson(value: JsonValue): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value)
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('WASI_PROCESS_NUMBER_INVALID')
    return JSON.stringify(Object.is(value, -0) ? 0 : value)
  }
  if (Array.isArray(value)) return `[${value.map(stableJson).join(',')}]`
  const keys = Object.keys(value).sort()
  return `{${keys.map(k => `${JSON.stringify(k)}:${stableJson((value as Record<string, JsonValue>)[k]!)}`).join(',')}}`
}

function domainHashBytes(domain: string, ...parts: Uint8Array[]): Uint8Array {
  const name = utf8(domain)
  const prefix = new Uint8Array(4 + name.length + 1)
  new DataView(prefix.buffer).setUint32(0, name.length, false)
  prefix.set(name, 4)
  return sha256Sync(concatBytes(prefix, ...parts))
}

function domainHash(domain: string, ...parts: Uint8Array[]): string {
  return bytesToHex(domainHashBytes(domain, ...parts))
}

const PKG_NAME_RE = WASI_PACKAGE_NAME_RE
const CAS_REF_RE = /^cas:sha256-[0-9a-f]{64}$/u

/** Mirror `executeWasiProcV3`'s input normalization for a run (not a quantum). `stdin` is what `wasiProcV3Stdin` reads for it. */
export function normalizeWasiProcessInvocation(
  descriptor: Pick<WasiProcV3Descriptor, 'maxFuel' | 'maxMemoryBytes' | 'packages' | 'queriesLog' | 'processes'>,
  inputs: JsonValue,
  stdin: Uint8Array | null,
  options: {
    readonly toolEnv?: Readonly<Record<string, string>>; readonly salt?: Uint8Array; readonly executables?: readonly WasiProcessExecutable[]
    readonly programLimits?: ChronologProgramLimits
  } = {},
): WasiProcessInvocation {
  if (!isRecord(inputs) || stdin === null) throw new Error('WASI_PROCESS_INPUT_INVALID')
  if (isRecord(inputs.quantum)) throw new Error('WASI_PROCESS_QUANTUM_UNSUPPORTED')
  const salt = options.salt ?? new Uint8Array(32)
  if (salt.length !== 32) throw new Error('WASI_PROCESS_SALT_INVALID')
  const env: Record<string, string> = isRecord(inputs.env)
    ? Object.fromEntries(Object.entries(inputs.env).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)]))
    : {}
  const packages: Record<string, string> = { ...(descriptor.packages ?? {}) }
  if (isRecord(inputs.packages)) {
    for (const [k, v] of Object.entries(inputs.packages)) {
      if (PKG_NAME_RE.test(k) && typeof v === 'string' && CAS_REF_RE.test(v)) setOwn(packages, k, v)
    }
  }
  return {
    args: Array.isArray(inputs.args) ? inputs.args.map(String) : [],
    env: { ...(options.toolEnv ?? {}), ...env },
    cwd: typeof inputs.cwd === 'string' && inputs.cwd.startsWith('/') ? inputs.cwd : '/mnt',
    stdin,
    timeMs: typeof inputs.timeMs === 'number' && Number.isSafeInteger(inputs.timeMs) ? inputs.timeMs : 0,
    intentId: typeof inputs.intentId === 'string' ? inputs.intentId : '0'.repeat(64),
    maxFuel: typeof inputs.maxFuel === 'number' && Number.isSafeInteger(inputs.maxFuel) && inputs.maxFuel > 0
      ? Math.min(inputs.maxFuel, descriptor.maxFuel)
      : descriptor.maxFuel,
    maxMemoryBytes: descriptor.maxMemoryBytes,
    salt,
    packageInodes: inputs.packageInodes === 'path-v1',
    queriesLog: descriptor.queriesLog === true,
    packages,
    executables: options.executables ?? [],
    ...(limitsDoc(options.programLimits) === undefined ? {} : { programLimits: limitsDoc(options.programLimits)! }),
    ...(descriptor.processes === undefined ? {} : { processes: descriptor.processes }),
    writes: Array.isArray(inputs.writes) ? [...new Set(inputs.writes.filter((w): w is string => typeof w === 'string'))] : [],
  }
}

/** The sorted `K=V` environment the guest receives (`PWD` first set from `cwd`). */
export function wasiProcessEnvList(inv: Pick<WasiProcessInvocation, 'cwd' | 'env'>): string[] {
  return Object.entries({ PWD: inv.cwd, ...inv.env })
    .sort(([a], [b]) => jsCompare(a, b))
    .map(([k, v]) => `${k}=${v}`)
}

export function wasiProcessPreStateDigest(inv: WasiProcessInvocation): string {
  const executables = [...inv.executables]
    .sort((a, b) => jsCompare(a.package, b.package) || jsCompare(a.bin, b.bin))
    .map(e => {
      // Limits enter the pre-state only when a package sets them: other runs commit what they did.
      const limits = limitsDoc(e.limits)
      return { bin: e.bin, env: { ...e.env }, ...(limits === undefined ? {} : { limits: { ...limits } }), module: e.module, package: e.package }
    })
  const programLimits = limitsDoc(inv.programLimits)
  const doc = stableJson({
    args: [...inv.args], cwd: inv.cwd, env: wasiProcessEnvList(inv), executables, intentId: inv.intentId, io: WASI_PROCESS_IO_PROFILE,
    maxFuel: inv.maxFuel, maxMemoryBytes: inv.maxMemoryBytes, packageInodes: inv.packageInodes, packages: { ...inv.packages },
    ...(inv.processes === undefined ? {} : { processes: inv.processes }),
    ...(programLimits === undefined ? {} : { programLimits: { ...programLimits } }),
    queriesLog: inv.queriesLog, timeMs: inv.timeMs, writes: [...new Set(inv.writes)].sort(jsCompare),
  })
  return domainHash('chronolog-wasi-pre-state/v2', inv.salt, utf8(doc))
}

export function wasiProcessInputDigest(inv: Pick<WasiProcessInvocation, 'salt' | 'stdin'>): string {
  return domainHash('chronolog-wasi-input/v1', inv.salt, inv.stdin)
}

/** Digest of the observed read set (`{entries, dirs, log, pure, users?}`), salted like the inputs. */
export function wasiProcessReadsDigest(salt: Uint8Array, reads: WasiProcV3Reads): string {
  return domainHash('chronolog-wasi-reads/v1', salt, utf8(stableJson(readsJson(reads))))
}

function readsJson(reads: WasiProcV3Reads): JsonValue {
  return {
    entries: reads.entries, dirs: reads.dirs, log: reads.log as unknown as JsonValue, pure: reads.pure,
    ...(reads.users === undefined || Object.keys(reads.users).length === 0 ? {} : { users: reads.users }),
  }
}

/** Digest of the runtime output JSON (`{exitCode, stdout, …}` or `{rejected}`). */
export function wasiProcessOutputsDigest(output: JsonValue): string {
  return domainHash('chronolog-wasi-outputs/v1', utf8(stableJson(output)))
}

/** Digest of the durable effects a replica applies: staged drive commands and topic writes. */
export function wasiProcessPostStateDigest(output: JsonValue): string {
  const o = isRecord(output) ? output : {}
  return domainHash('chronolog-wasi-post-state/v1', utf8(stableJson({
    commands: (Array.isArray(o.commands) ? o.commands : []) as JsonValue,
    writes: (isRecord(o.writes) ? o.writes : {}) as JsonValue,
  })))
}

function outcomeOf(output: JsonValue): { readonly outcome: WasiProcessOutcome; readonly exitCode: number | null } {
  if (isRecord(output) && typeof output.rejected === 'string') {
    const name = output.rejected.replace(/^wasi:/u, '')
    if (!['fuel_exhausted', 'stack_exhausted', 'trapped', 'module_rejected', 'deadlock'].includes(name)) throw new Error('WASI_PROCESS_OUTCOME_UNSUPPORTED')
    return { outcome: name as WasiProcessOutcome, exitCode: null }
  }
  if (isRecord(output) && typeof output.exitCode === 'number') return { outcome: 'exit', exitCode: output.exitCode }
  throw new Error('WASI_PROCESS_OUTPUT_INVALID')
}

function journalText(s: Omit<WasiProcessStatement, 'format' | 'profile' | 'io'>): string {
  return `{"format":"${WASI_PROCESS_JOURNAL_FORMAT}","profile":"${WASI_PROC_V3_PROFILE}","io":"${WASI_PROCESS_IO_PROFILE}",` +
    `"module":"${s.module}","rules":"${s.rules}","maxMemoryBytes":${s.maxMemoryBytes},` +
    `"preState":"${s.preState}","input":"${s.input}","reads":"${s.reads}","postState":"${s.postState}","outputs":"${s.outputs}",` +
    `"outcome":"${s.outcome}","exitCode":${s.exitCode === null ? 'null' : s.exitCode},` +
    `"fuel":{"limit":${s.fuel.limit},"used":${s.fuel.used}}}`
}

/** The exact journal bytes (as text) both guests commit for this run. */
export function wasiProcessJournal(input: {
  readonly module: string
  readonly rules?: typeof WASM_RULES_VERSION
  readonly invocation: WasiProcessInvocation
  readonly reads: WasiProcV3Reads
  readonly output: JsonValue
  readonly fuelUsed: number
}): string {
  const { outcome, exitCode } = outcomeOf(input.output)
  return journalText({
    module: input.module, rules: input.rules ?? WASM_RULES_VERSION, maxMemoryBytes: input.invocation.maxMemoryBytes,
    preState: wasiProcessPreStateDigest(input.invocation), input: wasiProcessInputDigest(input.invocation),
    reads: wasiProcessReadsDigest(input.invocation.salt, input.reads),
    postState: wasiProcessPostStateDigest(input.output), outputs: wasiProcessOutputsDigest(input.output),
    outcome, exitCode, fuel: { limit: input.invocation.maxFuel, used: input.fuelUsed },
  })
}

const HEX64 = /^[0-9a-f]{64}$/u

/** Parse and strictly re-serialize a journal; any deviation from the canonical text rejects. */
export function parseWasiProcessJournal(bytes: Uint8Array | string): WasiProcessStatement {
  const text = typeof bytes === 'string' ? bytes : new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  const raw = JSON.parse(text) as Record<string, unknown>
  const fuel = raw.fuel as Record<string, unknown> | undefined
  const ok = raw.format === WASI_PROCESS_JOURNAL_FORMAT && raw.profile === WASI_PROC_V3_PROFILE && raw.io === WASI_PROCESS_IO_PROFILE &&
    typeof raw.module === 'string' && CAS_REF_RE.test(raw.module) &&
    raw.rules === WASM_RULES_VERSION &&
    Number.isSafeInteger(raw.maxMemoryBytes) &&
    ['preState', 'input', 'reads', 'postState', 'outputs'].every(k => typeof raw[k] === 'string' && HEX64.test(raw[k])) &&
    ['exit', 'fuel_exhausted', 'stack_exhausted', 'trapped', 'module_rejected', 'deadlock'].includes(raw.outcome as string) &&
    (raw.outcome === 'exit' ? Number.isSafeInteger(raw.exitCode) : raw.exitCode === null) &&
    isRecord(fuel) && Number.isSafeInteger(fuel.limit) && Number.isSafeInteger(fuel.used)
  if (!ok) throw new Error('WASI_PROCESS_JOURNAL_INVALID')
  const statement = raw as unknown as WasiProcessStatement
  if (journalText(statement) !== text) throw new Error('WASI_PROCESS_JOURNAL_NOT_CANONICAL')
  return statement
}

// --- Running for a proof, and the guest witness -------------------------------------------

/** Everything the guest is given beyond the journal's public part (`chronolog-wasi-proof-input/v2`). */
export interface WasiProcessProofInput {
  readonly format: typeof WASI_PROCESS_INPUT_FORMAT
  /** A module as a path the prover resolves, or `base64:<bytes>`. */
  readonly module: string
  readonly args: readonly string[]
  readonly env: Readonly<Record<string, string>>
  readonly cwd: string
  readonly stdinBase64: string
  readonly timeMs: number
  readonly intentId: string
  readonly maxFuel: number
  readonly maxMemoryBytes: number
  readonly saltHex: string
  readonly packageInodes: boolean
  readonly queriesLog: boolean
  readonly packages: Readonly<Record<string, string>>
  readonly executables: readonly {
    readonly package: string; readonly bin: string; readonly module: string; readonly env: Readonly<Record<string, string>>
    readonly limits?: ChronologProgramLimits
  }[]
  readonly programLimits?: ChronologProgramLimits
  readonly processes?: string
  readonly writes: readonly string[]
  readonly drive: {
    readonly mounted: boolean
    readonly entries: Readonly<Record<string, JsonValue>>
    readonly dirs: Readonly<Record<string, readonly string[]>>
    readonly nodes: readonly { readonly bytesBase64: string; readonly links: readonly string[] }[]
  }
  /** Recorded answers by `canonicalJson([topic, query])`, as their exact JSON text. */
  readonly answers: readonly { readonly key: string; readonly answerJson: string }[]
  readonly users: readonly { readonly key: string; readonly value: JsonValue }[]
  /** Initial admitted CAS nodes (captured when `allowSp1HostImports: true` and `cas_get`/`cas_put` was used). */
  readonly admittedCas?: readonly { readonly hash: string; readonly bytesBase64: string; readonly links: readonly string[] }[]
}

export interface WasiProcessRun {
  /** The runtime's own result; a guest trap surfaces as `{ rejected: 'wasi:trapped' }`. */
  readonly output: JsonValue
  /** The read set the runtime reports (empty for a rejection). */
  readonly reads: WasiProcV3Reads
  /** The read set the run observed, for every outcome: what the journal commits. */
  readonly observed: WasiProcV3Reads
  readonly statement: WasiProcessStatement
  readonly journal: string
  readonly invocation: WasiProcessInvocation
  /** The guest witness. Modules are named by `moduleName` (default: inline base64). */
  readonly input: WasiProcessProofInput
}

const EMPTY_READS: WasiProcV3Reads = { entries: {}, dirs: {}, log: [], pure: true }

function entryWitness(raw: Uint8Array): JsonValue {
  const e = JSON.parse(decodeUtf8(raw)) as VfsEntry & Record<string, unknown>
  if (!isRecord(e) || !['file', 'dir', 'symlink'].includes(e.kind)) throw new Error('WASI_PROCESS_NOT_PROVABLE:drive_entry')
  // The proof core knows only the operation's time
  if (e.mtimeNs !== undefined) throw new Error('WASI_PROCESS_NOT_PROVABLE:drive_entry')
  if (typeof e.ref === 'string' && !e.pageRoot) throw new Error('WASI_PROCESS_NOT_PROVABLE:file_by_reference')
  const out: Record<string, JsonValue> = { kind: e.kind }
  for (const k of ['ino', 'version', 'mode', 'size', 'pageSize', 'updatedAtMs'] as const) {
    const v = e[k]
    if (v === undefined || v === null) continue
    if (!Number.isSafeInteger(v)) throw new Error('WASI_PROCESS_NOT_PROVABLE:drive_entry')
    out[k] = v
  }
  for (const k of ['pageRoot', 'target'] as const) {
    const v = e[k]
    if (v === undefined || v === null) continue
    if (typeof v !== 'string') throw new Error('WASI_PROCESS_NOT_PROVABLE:drive_entry')
    out[k] = v
  }
  return out
}

/**
 * Run a process with the ordinary runtime and compute the statement a proof of this run must
 * commit, with the witness the guest opens. Throws `WASI_PROCESS_NOT_PROVABLE` when the run used
 * the runtime outside the `posix/v1` profile.
 */
/** Modules the proof runs instantiate, by metered-module hash (compiled once per process). */
const PROOF_MODULES = new WasmModuleCache('wasi-process-proof')

/** Tests: forget the compiled proof modules. */
export function clearWasiProcessProofModules(): void { PROOF_MODULES.clear() }

/** A compiled module for `bytes`; a large one not compiled yet stops the run to compile it asynchronously. */
function proofModule(bytes: Uint8Array, wasmHash: string): WebAssembly.Module {
  const ready = PROOF_MODULES.get(wasmHash)
  if (ready !== undefined) return ready
  const own = bytes.slice()
  if (compileAsyncFirst(own)) throw new PendingWasmCompileError(async () => { await PROOF_MODULES.compile(wasmHash, () => own) }, () => { PROOF_MODULES.compileSync(wasmHash, () => own) })
  return PROOF_MODULES.compileSync(wasmHash, () => own)
}

export async function runWasiProcessForProof(
  options: Omit<ExecuteWasiProcV3Options, 'jetRegistry' | 'auditMode' | 'drvHash' | 'observer'> & {
    readonly salt?: Uint8Array
    /** How the witness names a module (default `base64:`). */
    readonly moduleName?: (ref: string, bytes: Uint8Array) => string
    /** Allow SP1-native host extensions (`chronolog_proc.zk_verify`, `chronolog_proc.deflate_raw`, `chronolog_proc.inflate_raw`, `chronolog_proc.cas_get`, `chronolog_proc.cas_put`). */
    readonly allowSp1HostImports?: boolean
  },
): Promise<WasiProcessRun> {
  const { descriptor, inputs, cas, context } = options
  const partition: CasPartition = options.partition
  if (descriptor.processes !== undefined && descriptor.processes !== 'posix-processes-v1') throw new Error('WASI_PROCESS_NOT_PROVABLE:processes')
  const name = options.moduleName ?? ((_ref: string, bytes: Uint8Array) => `base64:${bytesToBase64(bytes)}`)
  const captured: { bytes: Uint8Array | undefined; fuel: WebAssembly.Global | undefined; fuelRemaining: number | undefined } & ImportWatch = {
    bytes: undefined, fuel: undefined, fuelRemaining: undefined, active: 0, violations: [], usedCasImports: false,
    ...(options.allowSp1HostImports === true ? { allowSp1HostImports: true } : {}),
    posix: descriptor.processes !== undefined,
  }
  const programs = new Map<string, {
    ref: string; bin: string; wasmHash: string; bytes: Uint8Array; toolEnv: Readonly<Record<string, string>>; limits?: ChronologProgramLimits
  }>()
  let observed: WasiProcV3Reads = EMPTY_READS
  const answers = new Map<string, JsonValue>()
  const queryTopic: ProcTopicQueryFn | undefined = options.queryTopic === undefined ? undefined : async (topic, query) => {
    const ans = await options.queryTopic!(topic, query)
    answers.set(canonicalJson([topic, query]), ans)
    return ans
  }
  const registry = new JetRegistry({ auditSampleRate: 0 })
  registry.register<WasiProcV3JetInput, undefined, unknown>({
    jetId: 'wasi-process-proof-capture',
    version: '2.0.0',
    programHash: parseCasRef(descriptor.program),
    profileId: WASI_PROC_V3_PROFILE,
    async invoke(input) {
      const value = await input.runWithEngine((bytes, imports, wasmHash) => {
        // A root instance is created outside any host call. The runtime restarts the whole run
        // after fetching a missing node or topic answer; the last root's fuel global is the meter.
        const root = captured.active === 0
        if (root) {
          captured.violations.length = 0
          captured.usedCasImports = false
        }
        const instance = instantiateWasm(proofModule(bytes, wasmHash), guardImports(imports, captured))
        if (root) {
          captured.bytes = bytes
          captured.fuel = instance.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
        }
        return instance
      })
      return { value, usage: ZERO_USAGE, maxCallDepth: 0 }
    },
  })
  let result: { readonly output: JsonValue; readonly reads: WasiProcV3Reads }
  const attempt = async () => {
    captured.bytes = undefined
    captured.fuel = undefined
    captured.fuelRemaining = undefined
    captured.active = 0
    captured.violations.length = 0
    captured.usedCasImports = false
    return executeWasiProcV3({
      ...options, ...(queryTopic === undefined ? {} : { queryTopic }), jetRegistry: registry,
      observer: {
        reads: reads => { observed = reads },
        program: p => { programs.set(`${p.ref}\0${p.bin}`, p) },
        wrapImports: (imports, isRoot) => {
          if (isRoot) {
            captured.violations.length = 0
            captured.usedCasImports = false
          }
          return guardImports(imports, captured)
        },
        fuelRemaining: rem => { captured.fuelRemaining = rem },
      },
    })
  }
  try {
    result = await attempt()
  } catch (error) {
    // The default profile surfaces a guest trap as the engine's RuntimeError.
    if (!(error instanceof WebAssembly.RuntimeError) || captured.fuel === undefined) throw error
    result = { output: { rejected: 'wasi:trapped' }, reads: { entries: {}, dirs: {}, log: [], pure: false } }
  }
  if (captured.violations.length > 0) throw new Error(`WASI_PROCESS_NOT_PROVABLE:${captured.violations[0]!}`)
  if ([...programs.values()].some(p => isDynamicMain(p.bytes))) throw new Error('WASI_PROCESS_NOT_PROVABLE:dynamic_linking')
  if ([...programs.values()].some(p => startsWithFloat(p.bytes))) throw new Error('WASI_PROCESS_NOT_PROVABLE:start_float')
  // posix/v1 records every write inline: a run whose output the runtime records otherwise
  // (files by reference, or refused as too large) is not provable under it.
  if ((result.output as { rejected?: string }).rejected === 'wasi:output_too_large' ||
      ((result.output as { rejected?: string }).rejected === undefined && !isInlineWasiProcV3Output(result.output))) {
    throw new Error('WASI_PROCESS_NOT_PROVABLE:large_output')
  }
  for (const [key, ans] of answers) {
    let encoded: string
    try { encoded = canonicalJson(ans) } catch { throw new Error(`WASI_PROCESS_NOT_PROVABLE:large_answer:${key}`) }
    if (JSON.stringify(ans) !== encoded) throw new Error(`WASI_PROCESS_NOT_PROVABLE:answer_order:${key}`)
  }
  const out = result.output as { rejected?: string }
  if (out.rejected?.startsWith(`${WASM_TOO_COMPLEX_REJECTION}:`) === true) throw new Error('WASI_PROCESS_NOT_PROVABLE:module_too_complex')
  const modules = new Map([...programs].map(([key, p]) => {
    const made = wasiProcessProofModule(p.bytes)
    return [key, { ...made, ref: casRef(made.lowering === undefined ? p.wasmHash : computeBlobDagHash(made.bytes)) }] as const
  }))
  const executables: WasiProcessExecutable[] = [...programs].map(([key, p]) => {
    const { ref, lowering } = modules.get(key)!
    return {
      package: p.ref, bin: p.bin, module: ref, ...(lowering === undefined ? {} : { lowering }), env: { ...p.toolEnv },
      ...(p.limits === undefined ? {} : { limits: p.limits }),
    }
  })
  const args0 = isRecord(inputs) && Array.isArray(inputs.args) && inputs.args.length > 0 ? String(inputs.args[0]) : ''
  const rootKey = `${descriptor.program}\0${args0}`
  const root = programs.get(rootKey)
  // The packages the run mounted: an image's under the descriptor's own (`wasiProcV3Packages`)
  const mounted = { ...descriptor, packages: await wasiProcV3Packages(cas, descriptor, partition) }
  const invocation = normalizeWasiProcessInvocation(mounted, inputs, await wasiProcV3Stdin(cas, isRecord(inputs) ? inputs : {}, partition), {
    executables, ...(root === undefined ? {} : { toolEnv: root.toolEnv }), ...(options.salt === undefined ? {} : { salt: options.salt }),
    ...(root?.limits === undefined ? {} : { programLimits: root.limits }),
  })
  // The statement names the executed wasm blob, also when the descriptor names a package.
  const rootModule = modules.get(rootKey)
  const moduleRef = rootModule?.ref ?? descriptor.program
  // The root's counter holds what is left of its budget, above the fuel its package's budget keeps back.
  const rootMaxFuel = invocation.programLimits?.maxFuel
  const rootFloor = rootMaxFuel !== undefined && rootMaxFuel < invocation.maxFuel ? invocation.maxFuel - rootMaxFuel : 0
  const fuelUsed = out.rejected === 'wasi:fuel_exhausted' ? invocation.maxFuel
    : isModuleRejection(out.rejected) ? 0
      : captured.fuelRemaining !== undefined ? invocation.maxFuel - captured.fuelRemaining
        : captured.fuel === undefined ? 0
          : invocation.maxFuel - (Number(captured.fuel.value as bigint) + rootFloor)
  const journal = wasiProcessJournal({ module: moduleRef, rules: WASM_RULES_VERSION, invocation, reads: observed, output: result.output, fuelUsed })

  // The witness: committed entries, listings and page files the run opened, answers and accounts.
  const treeRoot = wasiDriveRoot(context)
  const onMissing = (hash: string): never => { throw new Error(`WASI_PROCESS_WITNESS_MISSING:${hash}`) }
  const entries: Record<string, JsonValue> = {}
  const dirs: Record<string, readonly string[]> = {}
  const nodes = new Map<string, { bytesBase64: string; links: readonly string[] }>()
  if ([...Object.values(observed.entries), ...Object.values(observed.dirs)].includes(INVALID_READ)) throw new Error('WASI_PROCESS_NOT_PROVABLE:broken_drive')
  if (treeRoot !== null) {
    for (const path of Object.keys(observed.entries).sort(jsCompare)) {
      const raw = getProllyEntrySync(cas, treeRoot, utf8(path), { partition, onMissingCas: onMissing })
      entries[path] = raw === null ? null : entryWitness(raw)
      const e = entries[path]
      if (isRecord(e) && e.kind === 'file' && typeof e.pageRoot === 'string' && e.pageRoot !== '' && typeof e.size === 'number' && e.size > 0) {
        const graph = await readMerklePageGraph(cas, parseCasRef(e.pageRoot), partition, { maxBytes: 512 * 1024 * 1024 }).catch((error: unknown) => {
          throw error instanceof CasContentInvalidError ? new Error('WASI_PROCESS_NOT_PROVABLE:broken_file', { cause: error }) : error
        })
        for (const n of graph.nodes) nodes.set(n.hash, { bytesBase64: bytesToBase64(n.bytes), links: n.links })
      }
    }
    for (const dir of Object.keys(observed.dirs).sort(jsCompare)) dirs[dir] = getCommittedVfsChildren(cas, treeRoot, dir, partition, onMissing)
  }
  const lookup = wasiProcUsers(context)
  const users = Object.keys(observed.users ?? {}).sort(jsCompare).map(key => ({ key, value: lookup(key) ?? null }))
  const observedAnswers = [...answers].filter(([key]) => observed.log.some(l => canonicalJson([l.topic, l.query]) === key))
  let admittedCas: { readonly hash: string; readonly bytesBase64: string; readonly links: readonly string[] }[] | undefined
  if (options.allowSp1HostImports === true && captured.usedCasImports === true) {
    const readPart: CasPartition | 'any' = partition === 'public' ? 'public' : 'any'
    const admittedMap = new Map<string, { readonly hash: string; readonly bytesBase64: string; readonly links: readonly string[] }>()
    const queue: string[] = [...contentResourceHashes([inputs, context, descriptor, ...observedAnswers.map(([, ans]) => ans)])]
    const visited = new Set<string>()
    let totalBytes = 0
    const MAX_ADMITTED_NODES = 4096
    const MAX_ADMITTED_BYTES = 32 * 1024 * 1024
    while (queue.length > 0 && admittedMap.size < MAX_ADMITTED_NODES) {
      const hash = queue.shift()!
      if (visited.has(hash)) continue
      visited.add(hash)
      const node = await cas.get(hash, readPart)
      if (node === null) continue
      if (totalBytes + node.bytes.byteLength > MAX_ADMITTED_BYTES) continue
      totalBytes += node.bytes.byteLength
      admittedMap.set(hash, { hash, bytesBase64: bytesToBase64(node.bytes), links: [...node.links] })
      for (const link of node.links) if (!visited.has(link)) queue.push(link)
    }
    if (admittedMap.size > 0) {
      admittedCas = [...admittedMap.keys()].sort(jsCompare).map(h => admittedMap.get(h)!)
    }
  }
  const input: WasiProcessProofInput = {
    format: WASI_PROCESS_INPUT_FORMAT,
    module: name(moduleRef, rootModule?.bytes ?? new Uint8Array(0)),
    args: invocation.args, env: invocation.env, cwd: invocation.cwd, stdinBase64: bytesToBase64(invocation.stdin),
    timeMs: invocation.timeMs, intentId: invocation.intentId, maxFuel: invocation.maxFuel, maxMemoryBytes: invocation.maxMemoryBytes,
    saltHex: bytesToHex(invocation.salt), packageInodes: invocation.packageInodes, queriesLog: invocation.queriesLog,
    packages: invocation.packages,
    executables: [...programs].map(([key, p]) => ({
      package: p.ref, bin: p.bin, module: name(modules.get(key)!.ref, modules.get(key)!.bytes), env: p.toolEnv, ...(limitsDoc(p.limits) === undefined ? {} : { limits: limitsDoc(p.limits)! }),
    })),
    ...(invocation.programLimits === undefined ? {} : { programLimits: invocation.programLimits }),
    ...(invocation.processes === undefined ? {} : { processes: invocation.processes }),
    writes: invocation.writes,
    drive: { mounted: treeRoot !== null, entries, dirs, nodes: [...nodes.keys()].sort().map(h => nodes.get(h)!) },
    answers: observedAnswers.map(([key, answer]) => ({ key, answerJson: JSON.stringify(answer) })),
    users,
    ...(admittedCas === undefined ? {} : { admittedCas }),
  }
  return { output: result.output, reads: result.reads, observed, statement: parseWasiProcessJournal(journal), journal, invocation, input }
}

export const wasiProcessSaltFromHex = (hex: string): Uint8Array => {
  if (!HEX64.test(hex)) throw new Error('WASI_PROCESS_SALT_INVALID')
  return hexToBytes(hex)
}

// --- Certificates -------------------------------------------------------------------------

/**
 * A process proof certificate. Receipts and journals are public blob DAGs named by reference, the
 * form page-observation certificates use (`receiptRef`/`journalRef`); a packet carries the nodes.
 */
export const WASI_PROCESS_PROOF_FORMAT = 'chronolog-wasi-process-proof/v2' as const

export interface WasiProcessJetBuild {
  readonly format: 'chronolog-wasi-jet-build/v2'
  /** Every module the jet runs (root and children), as blob DAG roots, sorted. */
  readonly modules: readonly string[]
  readonly maxMemoryBytes: number
  /** `sha256:` digest of the translator inputs (wasm2c, clang, runtime, flags). */
  readonly translator: string
  readonly imageId: string
}

export interface WasiProcessSp1Build {
  readonly format: 'chronolog-wasi-sp1-build/v1'
  /** Every module stamped into the Mode B RV64IM ELF (root and children), as blob DAG roots, sorted. */
  readonly modules: readonly string[]
  readonly maxMemoryBytes: number
  /** Identifier of the `#![no_std]` single-pass compiler (`chronolog-wasm-compiler/...`). */
  readonly compiler: string
  /** `sha256:` digest of the pinned `wasi-sp1-base` host ELF. */
  readonly baseHost: string
  /** 64-hex KoalaBear verifying key hash (`bincode::serialize(&vk.hash_koalabear())`). */
  readonly vkHash: string
  /** Optional 64-hex SHA-256 of the stamped Mode B RV64IM ELF (binds a `WasiSp1CompileProof` to `vkHash`). */
  readonly stampedElfSha256?: string
}

export const WASI_SP1_VK_ATTESTATION_FORMAT = 'chronolog-wasi-sp1-vk/v1' as const

/** Canonical build derivation ref for a Mode B SP1 build record (binds baseHost, compiler, modules, maxMemoryBytes). */
export function wasiSp1BuildDrvRef(sp1: Omit<WasiProcessSp1Build, 'vkHash'>): string {
  const doc = canonicalJson({
    format: sp1.format,
    baseHost: sp1.baseHost,
    compiler: sp1.compiler,
    maxMemoryBytes: sp1.maxMemoryBytes,
    modules: [...sp1.modules],
  })
  return casRef(bytesToHex(sha256Sync(utf8(`chronolog-wasi-sp1-build-drv/v1:${doc}`))))
}

function isValidSp1Build(sp1: unknown): sp1 is WasiProcessSp1Build {
  return isRecord(sp1) &&
    sp1.format === 'chronolog-wasi-sp1-build/v1' &&
    typeof sp1.compiler === 'string' && sp1.compiler.length > 0 &&
    typeof sp1.baseHost === 'string' && sp1.baseHost.startsWith('sha256:') &&
    Number.isSafeInteger(sp1.maxMemoryBytes) && (sp1.maxMemoryBytes as number) > 0 &&
    typeof sp1.vkHash === 'string' && HEX64.test(sp1.vkHash) &&
    (sp1.stampedElfSha256 === undefined || (typeof sp1.stampedElfSha256 === 'string' && HEX64.test(sp1.stampedElfSha256))) &&
    Array.isArray(sp1.modules) && sp1.modules.length > 0 &&
    sp1.modules.every(m => typeof m === 'string' && CAS_REF_RE.test(m))
}

function sp1BuildsEqual(a: WasiProcessSp1Build, b: WasiProcessSp1Build): boolean {
  return a.format === b.format &&
    a.compiler === b.compiler &&
    a.baseHost === b.baseHost &&
    a.maxMemoryBytes === b.maxMemoryBytes &&
    a.vkHash === b.vkHash &&
    a.stampedElfSha256 === b.stampedElfSha256 &&
    a.modules.length === b.modules.length &&
    a.modules.every((m, i) => m === b.modules[i])
}

/**
 * Sign an on-log `chronolog-attestation/v1` (`kind: 'build'`) claim binding a Mode B SP1 build
 * `(baseHost, compiler, modules, maxMemoryBytes)` to its verifying key `vkHash`. Replicas that
 * trust the signer's authority accept Mode B proofs for this VK without a manual `trustedJetImages`
 * list, and any replica can challenge a dishonest claim by re-stamping in ~1 ms.
 */
export async function signWasiSp1VkAttestation(
  sp1: WasiProcessSp1Build,
  signerPublicKeyHex: string,
  privateKey: SigningPrivateKey,
): Promise<SignedClaim<'build'>> {
  if (!isValidSp1Build(sp1)) throw new Error('WASI_PROCESS_JET_MISMATCH')
  return signClaim({
    kind: 'build',
    drvRef: wasiSp1BuildDrvRef(sp1),
    outputRef: casRef(sp1.vkHash),
    runtime: WASI_SP1_VK_ATTESTATION_FORMAT,
    context: { format: WASI_SP1_VK_ATTESTATION_FORMAT, sp1: sp1 as unknown as JsonValue },
  }, signerPublicKeyHex, privateKey)
}

/** Verify one on-log SP1 VK attestation against `trustedSigners` (by 64-hex principal ID or `'*'`). */
export function verifyWasiSp1VkAttestation(
  claim: SignedClaim,
  trustedSigners: ReadonlySet<string> | '*',
  options: { readonly expectedBaseHost?: string } = {},
): { readonly signerId: string; readonly sp1: WasiProcessSp1Build } | null {
  if (!verifyClaim(claim, 'build')) return null
  if (claim.payload.runtime !== WASI_SP1_VK_ATTESTATION_FORMAT) return null
  const ctx = claim.payload.context
  if (!isRecord(ctx) || ctx.format !== WASI_SP1_VK_ATTESTATION_FORMAT || !isValidSp1Build(ctx.sp1)) return null
  const sp1 = ctx.sp1
  if (claim.payload.drvRef !== wasiSp1BuildDrvRef(sp1) || claim.payload.outputRef !== casRef(sp1.vkHash)) return null
  if (options.expectedBaseHost !== undefined && sp1.baseHost !== options.expectedBaseHost) return null
  const signerId = principalOf(claim.signer)
  if (trustedSigners !== '*' && !trustedSigners.has(signerId)) return null
  return { signerId, sp1 }
}

/** Check whether a Mode B SP1 build is trusted via `trustedJetImages` or on-log `vkAttestations`. */
export function isTrustedSp1Build(
  sp1: WasiProcessSp1Build,
  options: {
    readonly trustedJetImages?: ReadonlySet<string>
    readonly vkAttestations?: readonly SignedClaim[]
    readonly trustedVkSigners?: ReadonlySet<string> | '*'
    readonly vkThreshold?: number
  },
): boolean {
  if (options.trustedJetImages?.has(sp1.vkHash) === true) return true
  if (options.vkAttestations === undefined || options.vkAttestations.length === 0 || options.trustedVkSigners === undefined) return false
  const threshold = options.vkThreshold ?? 1
  if (!Number.isSafeInteger(threshold) || threshold < 1) return false
  const validSigners = new Set<string>()
  for (const claim of options.vkAttestations) {
    const verified = verifyWasiSp1VkAttestation(claim, options.trustedVkSigners)
    if (verified !== null && sp1BuildsEqual(verified.sp1, sp1)) {
      validSigners.add(verified.signerId)
      if (validSigners.size >= threshold) return true
    }
  }
  return false
}

export type WasiProcessProofInner =
  | {
      readonly profile: 'risc0-wasi/v1'
      readonly engine: 'reference' | 'jet'
      /** The pinned verifier (a receiver uses its own copy; packets never carry it). */
      readonly verifierRef: string
      /** RISC Zero image id (hex digest). A claim: verifiers check it against what they trust. */
      readonly image: string
      readonly receiptRef: string
      readonly journalRef: string
      readonly jet?: WasiProcessJetBuild
    }
  | {
      readonly profile: 'sp1-rv64-wasi/v1'
      readonly engine: 'reference'
      /** The pinned SP1 Hypercube v6.10.0 verifier. */
      readonly verifierRef: string
      /** Pinned universal SP1 reference guest VK (`WASI_SP1_REFERENCE_VK`); zero allowlist needed. */
      readonly image: string
      readonly receiptRef: string
      readonly journalRef: string
      readonly sp1?: undefined
    }
  | {
      readonly profile: 'sp1-rv64-wasi/v1'
      readonly engine: 'aot'
      /** The pinned SP1 Hypercube v6.10.0 verifier. */
      readonly verifierRef: string
      /** 64-hex KoalaBear verifying key hash (`vk.hash_koalabear()`). */
      readonly image: string
      readonly receiptRef: string
      readonly journalRef: string
      readonly sp1: WasiProcessSp1Build
    }

export interface WasiProcessProof {
  readonly format: typeof WASI_PROCESS_PROOF_FORMAT
  readonly proof: WasiProcessProofInner
  /** The package programs the pre-state commits (public: module roots and tool environments). */
  readonly executables: readonly WasiProcessExecutable[]
  /** The disclosed output (stable JSON text blob), whose digest is the journal's `outputs`. */
  readonly outputRef?: string
  /** The disclosed read set (stable JSON text blob), whose salted digest is the journal's `reads`. */
  readonly readsRef?: string
}

/**
 * A self-contained form of a certificate for `zk verify`: each blob it names, by reference
 * (base64). The command checks every blob against its blob DAG reference.
 */
export async function wasiProcessProofBundle(cas: ContentAddressedStore, certificate: WasiProcessProof): Promise<{ readonly certificate: WasiProcessProof; readonly blobs: Readonly<Record<string, string>> }> {
  const blobs: Record<string, string> = {}
  for (const ref of [certificate.proof.receiptRef, certificate.proof.journalRef, certificate.outputRef, certificate.readsRef]) {
    if (ref === undefined) continue
    blobs[ref] = bytesToBase64(await readProofBlob(cas, ref, 8 * 1024 * 1024 + 65536, new FuelMeter(1_000_000_000)))
  }
  return { certificate, blobs }
}

/** Put a proof's blobs and build its certificate. */
export async function putWasiProcessProof(cas: ContentAddressedStore, input: (
  | {
      readonly profile?: 'risc0-wasi/v1'
      readonly engine: 'reference' | 'jet'
      readonly jet?: WasiProcessJetBuild
      readonly sp1?: undefined
    }
  | {
      readonly profile: 'sp1-rv64-wasi/v1'
      readonly engine: 'reference'
      readonly sp1?: undefined
      readonly jet?: undefined
    }
  | {
      readonly profile: 'sp1-rv64-wasi/v1'
      readonly engine: 'aot'
      readonly sp1: WasiProcessSp1Build
      readonly jet?: undefined
    }
) & {
  readonly image: string
  readonly receipt: Uint8Array
  readonly journal: string
  readonly executables: readonly WasiProcessExecutable[]
  readonly output?: JsonValue
  readonly reads?: WasiProcV3Reads
}): Promise<WasiProcessProof> {
  const blob = async (bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash)
  const receiptRef = await blob(input.receipt), journalRef = await blob(utf8(input.journal))
  const inner: WasiProcessProofInner = input.profile === 'sp1-rv64-wasi/v1'
    ? input.engine === 'reference'
      ? {
          profile: 'sp1-rv64-wasi/v1', engine: 'reference', verifierRef: SP1_RECEIPT_VERIFIER_CAS_REF, image: input.image,
          receiptRef, journalRef,
        }
      : {
          profile: 'sp1-rv64-wasi/v1', engine: 'aot', verifierRef: SP1_RECEIPT_VERIFIER_CAS_REF, image: input.image,
          receiptRef, journalRef, sp1: input.sp1,
        }
    : {
        profile: 'risc0-wasi/v1', engine: input.engine, verifierRef: RECEIPT_VERIFIER_CAS_REF, image: input.image,
        receiptRef, journalRef, ...(input.jet === undefined ? {} : { jet: input.jet }),
      }
  return {
    format: WASI_PROCESS_PROOF_FORMAT,
    proof: inner,
    executables: input.executables,
    ...(input.output === undefined ? {} : { outputRef: await blob(utf8(stableJson(input.output))) }),
    ...(input.reads === undefined ? {} : { readsRef: await blob(utf8(stableJson(readsJson(input.reads)))) }),
  }
}

export interface WasiProcessExpectation {
  readonly module?: string
  readonly invocation?: WasiProcessInvocation
  readonly output?: JsonValue
}

export interface VerifyWasiProcessReceiptOptions {
  readonly fuel?: FuelMeter
  readonly profile?: WasiProcessProofProfile
}
export interface VerifyWasiProcessProofOptions extends Omit<VerifyWasiProcessReceiptOptions, 'profile'> {
  readonly trustedJetImages?: ReadonlySet<string>
  /** Signed `chronolog-wasi-sp1-vk/v1` claims from log authority (eliminates manual `trustedJetImages`). */
  readonly vkAttestations?: readonly SignedClaim[]
  /** 64-hex principal IDs (or `'*'`) trusted to attest SP1 Mode B VKs. */
  readonly trustedVkSigners?: ReadonlySet<string> | '*'
  /** Distinct trusted VK signers required per Mode B build (default `1`). */
  readonly vkThreshold?: number
  /** Proof-carrying Mode B compilation certificates (`wasi-sp1-compiler`), used with `trustedVkBindings`. */
  readonly compileProofs?: readonly WasiSp1CompileProof[]
  /** Trusted `stampedElfSha256 -> vkHash` bindings (e.g., from local `wasi-sp1-prover vk` or verified VK setup). */
  readonly trustedVkBindings?: ReadonlyMap<string, string>
  readonly expect?: WasiProcessExpectation
  /** The salt of the expected invocation, to check disclosed reads (zero when public). */
  readonly salt?: Uint8Array
}
const VERIFY_WASI_PROCESS_RECEIPT_OPTIONS = optionKeys<VerifyWasiProcessReceiptOptions>()(['fuel', 'profile'])
const VERIFY_WASI_PROCESS_PROOF_OPTIONS = optionKeys<VerifyWasiProcessProofOptions>()([
  'fuel', 'trustedJetImages', 'vkAttestations', 'trustedVkSigners', 'vkThreshold',
  'compileProofs', 'trustedVkBindings', 'expect', 'salt',
])
const WASI_PROCESS_EXPECTATION = optionKeys<WasiProcessExpectation>()(['module', 'invocation', 'output'])

export interface WasiProcessVerdict {
  readonly statement: WasiProcessStatement
  readonly output?: JsonValue
  readonly reads?: WasiProcV3Reads
}

/**
 * Accept a process proof in place of a replay. The receipt is checked by the pinned verifier
 * (Wasm, metered by `fuel`): against the pinned reference image, or against a jet image the
 * caller trusts (`trustedJetImages`, data such as a registry of reproduced jet builds) whose build
 * record names this statement's module and the pinned translator. The statement must name the
 * expected module, pre-state, input and output; disclosed output and reads must match it.
 */
export async function verifyWasiProcessProof(
  cas: ContentAddressedStore,
  proof: WasiProcessProof,
  options: VerifyWasiProcessProofOptions = {},
): Promise<WasiProcessVerdict> {
  assertKnownOptions(options, VERIFY_WASI_PROCESS_PROOF_OPTIONS, 'verifyWasiProcessProof')
  assertKnownOptions(options.expect, WASI_PROCESS_EXPECTATION, 'verifyWasiProcessProof expect')
  if (proof.format !== WASI_PROCESS_PROOF_FORMAT || proof.proof === undefined) throw new Error('WASI_PROCESS_PROOF_FORMAT')
  const profile: WasiProcessProofProfile = proof.proof.profile
  if (profile === 'risc0-wasi/v1') {
    if (proof.proof.verifierRef !== RECEIPT_VERIFIER_CAS_REF) throw new Error('WASI_PROCESS_PROOF_FORMAT')
  } else if (profile === 'sp1-rv64-wasi/v1') {
    if (proof.proof.verifierRef !== SP1_RECEIPT_VERIFIER_CAS_REF) throw new Error('WASI_PROCESS_PROOF_FORMAT')
  } else throw new Error('WASI_PROCESS_PROOF_FORMAT')
  const fuel = options.fuel ?? new FuelMeter(8_000_000)
  const journalBytes = await readProofBlob(cas, proof.proof.journalRef, 32768, fuel)
  const receipt = await readProofBlob(cas, proof.proof.receiptRef, WASI_PROCESS_MAX_RECEIPT_BYTES[profile], fuel)
  const statement = parseWasiProcessJournal(journalBytes)
  let image: Uint8Array | undefined
  if (proof.proof.profile === 'risc0-wasi/v1') {
    if (proof.proof.engine === 'reference') {
      if (proof.proof.image !== WASI_PROCESS_REFERENCE_IMAGE_ID) throw new Error('WASI_PROCESS_IMAGE_MISMATCH')
    } else if (proof.proof.engine === 'jet') {
      const jet = proof.proof.jet
      if (jet === undefined || options.trustedJetImages?.has(proof.proof.image) !== true) throw new Error('WASI_PROCESS_JET_UNTRUSTED')
      if (jet.format !== 'chronolog-wasi-jet-build/v2' || jet.translator !== WASI_PROCESS_JET_TRANSLATOR || !jet.modules.includes(statement.module) ||
        jet.maxMemoryBytes !== statement.maxMemoryBytes || jet.imageId !== proof.proof.image || !HEX64.test(jet.imageId)) throw new Error('WASI_PROCESS_JET_MISMATCH')
      image = hexToBytes(jet.imageId)
    } else throw new Error('WASI_PROCESS_PROOF_FORMAT')
  } else if (proof.proof.engine === 'reference') {
    if (proof.proof.image !== WASI_SP1_REFERENCE_VK || !HEX64.test(WASI_SP1_REFERENCE_VK)) {
      throw new Error('WASI_PROCESS_IMAGE_MISMATCH')
    }
    image = hexToBytes(WASI_SP1_REFERENCE_VK)
  } else if (proof.proof.engine === 'aot') {
    const sp1 = proof.proof.sp1
    if (sp1 === undefined || sp1.vkHash !== proof.proof.image) {
      throw new Error('WASI_PROCESS_JET_UNTRUSTED')
    }
    const trusted = isTrustedSp1Build(sp1, options)
    if (!trusted) {
      if (!isValidSp1Build(sp1) || !sp1.modules.includes(statement.module) || sp1.maxMemoryBytes !== statement.maxMemoryBytes) {
        throw new Error('WASI_PROCESS_JET_UNTRUSTED')
      }
      if (!(await verifySp1BuildViaCompileProof(cas, sp1, options, fuel))) {
        throw new Error('WASI_PROCESS_JET_UNTRUSTED')
      }
    } else if (!isValidSp1Build(sp1) || !sp1.modules.includes(statement.module) || sp1.maxMemoryBytes !== statement.maxMemoryBytes) {
      throw new Error('WASI_PROCESS_JET_MISMATCH')
    }
    image = hexToBytes(sp1.vkHash)
  } else throw new Error('WASI_PROCESS_PROOF_FORMAT')
  const expect = options.expect ?? {}
  if (expect.module !== undefined && expect.module !== statement.module) throw new Error('WASI_PROCESS_MODULE_MISMATCH')
  if (expect.invocation !== undefined) {
    // The pre-state must name the caller's invocation, executables included, and the
    // certificate's executables must be the ones it commits: neither stands in for the other.
    const inv = expect.invocation
    if (statement.preState !== wasiProcessPreStateDigest(inv) || statement.preState !== wasiProcessPreStateDigest({ ...inv, executables: proof.executables }) ||
      statement.input !== wasiProcessInputDigest(inv) ||
      statement.fuel.limit !== inv.maxFuel || statement.maxMemoryBytes !== inv.maxMemoryBytes) throw new Error('WASI_PROCESS_INVOCATION_MISMATCH')
  }
  let output: JsonValue | undefined
  if (proof.outputRef !== undefined) {
    const text = decodeUtf8(await readProofBlob(cas, proof.outputRef, 8 * 1024 * 1024 + 65536, fuel))
    if (domainHash('chronolog-wasi-outputs/v1', utf8(text)) !== statement.outputs) throw new Error('WASI_PROCESS_OUTPUT_MISMATCH')
    output = JSON.parse(text) as JsonValue
    if (wasiProcessPostStateDigest(output) !== statement.postState) throw new Error('WASI_PROCESS_OUTPUT_MISMATCH')
  }
  if (expect.output !== undefined && (wasiProcessOutputsDigest(expect.output) !== statement.outputs || wasiProcessPostStateDigest(expect.output) !== statement.postState)) {
    throw new Error('WASI_PROCESS_OUTPUT_MISMATCH')
  }
  let reads: WasiProcV3Reads | undefined
  if (proof.readsRef !== undefined) {
    const text = decodeUtf8(await readProofBlob(cas, proof.readsRef, 4 * 1024 * 1024, fuel))
    const salt = options.salt ?? expect.invocation?.salt ?? new Uint8Array(32)
    if (domainHash('chronolog-wasi-reads/v1', salt, utf8(text)) !== statement.reads) throw new Error('WASI_PROCESS_READS_MISMATCH')
    reads = JSON.parse(text) as WasiProcV3Reads
  }
  // Bindings first (cheap); the metered receipt check last.
  const {
    trustedJetImages: _jets, vkAttestations: _vks, trustedVkSigners: _vkSigners, vkThreshold: _vkThreshold,
    compileProofs: _compileProofs, trustedVkBindings: _trustedVkBindings,
    expect: _expect, salt: _salt, ...verifier
  } = options
  await verifyWasiProcessReceipt({ receipt, journal: journalBytes, ...(image === undefined ? {} : { image }) }, { ...verifier, profile, fuel })
  return { statement, ...(output === undefined ? {} : { output }), ...(reads === undefined ? {} : { reads }) }
}

/**
 * Check a receipt with the pinned verifier for `options.profile` (default `'risc0-wasi/v1'`),
 * metered by `fuel`: against the compiled-in reference image (RISC Zero), or against an explicit
 * (already trusted) jet / SP1 Mode B verifying key image.
 */
export async function verifyWasiProcessReceipt(
  input: { readonly receipt: Uint8Array; readonly journal: Uint8Array; readonly image?: Uint8Array },
  options: VerifyWasiProcessReceiptOptions = {},
): Promise<void> {
  assertKnownOptions(options, VERIFY_WASI_PROCESS_RECEIPT_OPTIONS, 'verifyWasiProcessReceipt')
  const profile = options.profile ?? 'risc0-wasi/v1'
  const verifier = await wasiProcessReceiptVerifier(profile)
  verifier.verify(input, {
    ...(options.fuel === undefined ? {} : { fuel: options.fuel }),
    maxMemoryBytes: WASI_PROCESS_VERIFIER_MEMORY,
    maxReceiptBytes: WASI_PROCESS_MAX_RECEIPT_BYTES[profile],
  })
}

/** Magic prefix (`CGZ1`) for deterministic RFC 1951 deflate-compressed SP1 receipts (`~1.21 MiB -> ~803 KiB`). */
export const SP1_COMPRESSED_RECEIPT_MAGIC = new Uint8Array([0x43, 0x47, 0x5a, 0x31])

function adler32(bytes: Uint8Array): number {
  let s1 = 1, s2 = 0
  for (let i = 0; i < bytes.length; ) {
    const end = Math.min(i + 5552, bytes.length)
    for (; i < end; i++) {
      s1 += bytes[i]!
      s2 += s1
    }
    s1 %= 65521
    s2 %= 65521
  }
  return ((s2 << 16) | s1) >>> 0
}

/**
 * Wrap a raw SP1 compressed receipt (`[1, 0, 0, 0]...`) in deterministic
 * `CGZ1 || u32_le(rawLen) || raw_deflate || u32_le(adler32)` framing accepted directly by
 * `sp1-receipt-verifier.wasm` and in-OS `chronolog_proc.zk_verify`.
 */
export function compressSp1Receipt(raw: Uint8Array): Uint8Array {
  if (raw.length < 4 || raw.length > WASI_PROCESS_MAX_RECEIPT_BYTES['sp1-rv64-wasi/v1']) {
    throw new Error('WASI_PROCESS_PROOF_BYTES_INVALID')
  }
  if (raw[0] === 0x43 && raw[1] === 0x47 && raw[2] === 0x5a && raw[3] === 0x31) return Uint8Array.from(raw)
  const deflated = deflateRawDeterministic(raw)
  const header = new Uint8Array(8)
  header.set(SP1_COMPRESSED_RECEIPT_MAGIC, 0)
  new DataView(header.buffer).setUint32(4, raw.length, true)
  const trailer = new Uint8Array(4)
  new DataView(trailer.buffer).setUint32(0, adler32(raw), true)
  return concatBytes(header, deflated, trailer)
}

export const WASI_PROCESS_BATCH_JOURNAL_FORMAT = 'chronolog-wasi-process-batch/v1' as const

export interface WasiProcessBatchRun {
  readonly vk: string
  readonly journalSha256: string
}

export interface WasiProcessBatchStatement {
  readonly format: typeof WASI_PROCESS_BATCH_JOURNAL_FORMAT
  readonly runs: readonly WasiProcessBatchRun[]
}

/** Parse and canonically validate a recursive SP1 batch aggregator journal (`chronolog-wasi-process-batch/v1`). */
export function parseWasiProcessBatchJournal(bytes: Uint8Array): WasiProcessBatchStatement {
  if (bytes.length === 0 || bytes.length > 32768) throw new Error('WASI_PROCESS_JOURNAL_INVALID')
  let text: string, parsed: unknown
  try { text = decodeUtf8(bytes); parsed = JSON.parse(text) } catch { throw new Error('WASI_PROCESS_JOURNAL_INVALID') }
  if (!isRecord(parsed) || parsed.format !== WASI_PROCESS_BATCH_JOURNAL_FORMAT || !Array.isArray(parsed.runs) ||
    parsed.runs.length === 0 || parsed.runs.length > 64) {
    throw new Error('WASI_PROCESS_JOURNAL_INVALID')
  }
  const runs: WasiProcessBatchRun[] = []
  for (const item of parsed.runs) {
    if (!isRecord(item) || typeof item.vk !== 'string' || !HEX64.test(item.vk) ||
      typeof item.journalSha256 !== 'string' || !HEX64.test(item.journalSha256)) {
      throw new Error('WASI_PROCESS_JOURNAL_INVALID')
    }
    runs.push({ vk: item.vk, journalSha256: item.journalSha256 })
  }
  const canonical = `{"format":"${WASI_PROCESS_BATCH_JOURNAL_FORMAT}","runs":[${runs.map(r => `{"journalSha256":"${r.journalSha256}","vk":"${r.vk}"}`).join(',')}]}`
  if (text !== canonical) throw new Error('WASI_PROCESS_JOURNAL_NON_CANONICAL')
  return { format: WASI_PROCESS_BATCH_JOURNAL_FORMAT, runs }
}

/**
 * Verify ONE recursive SP1 batch proof (`wasi-sp1-aggregator`) that folds `N` individual SP1
 * process proofs into a single constant-size receipt (`~803 KiB` compressed, `~222k` verifier fuel).
 * If `input.runs` is provided, every supplied `(vk, journal)` pair must match the batch journal in order.
 */
export async function verifyWasiProcessBatchProof(
  input: {
    readonly receipt: Uint8Array
    readonly journal: Uint8Array
    readonly aggregatorVk: string
    readonly runs?: readonly { readonly vk: string; readonly journal: Uint8Array | string }[]
  },
  options: { readonly fuel?: FuelMeter } = {},
): Promise<WasiProcessBatchStatement> {
  if (!HEX64.test(input.aggregatorVk)) throw new Error('WASI_PROCESS_PROOF_IMAGE_INVALID')
  const statement = parseWasiProcessBatchJournal(input.journal)
  if (input.runs !== undefined) {
    if (input.runs.length !== statement.runs.length) throw new Error('WASI_PROCESS_BATCH_MISMATCH')
    for (let i = 0; i < input.runs.length; i++) {
      const expected = input.runs[i]!
      const actual = statement.runs[i]!
      const jBytes = typeof expected.journal === 'string' ? utf8(expected.journal) : expected.journal
      if (expected.vk !== actual.vk || bytesToHex(sha256Sync(jBytes)) !== actual.journalSha256) {
        throw new Error('WASI_PROCESS_BATCH_MISMATCH')
      }
    }
  }
  await verifyWasiProcessReceipt(
    { receipt: input.receipt, journal: input.journal, image: hexToBytes(input.aggregatorVk) },
    { profile: 'sp1-rv64-wasi/v1', ...(options.fuel === undefined ? {} : { fuel: options.fuel }) },
  )
  return statement
}

export const WASI_PROCESS_BATCH_PROOF_FORMAT = 'chronolog-wasi-process-batch-proof/v1' as const

export interface WasiProcessBatchEntry {
  readonly engine: 'reference' | 'aot'
  /** 64-hex KoalaBear verifying key (`WASI_SP1_REFERENCE_VK` for reference, or `sp1.vkHash` for aot). */
  readonly image: string
  readonly journalRef: string
  readonly executables: readonly WasiProcessExecutable[]
  readonly outputRef?: string
  readonly readsRef?: string
  readonly sp1?: WasiProcessSp1Build
}

/**
 * A single recursive SP1 batch proof settling `N` (`1..=64`) WASI process derivations with one
 * `~795 KiB` compressed receipt (`wasi-sp1-aggregator`) and one `~222k` fuel verifier invocation.
 */
export interface WasiProcessBatchProof {
  readonly format: typeof WASI_PROCESS_BATCH_PROOF_FORMAT
  readonly profile: 'sp1-rv64-wasi/v1'
  readonly verifierRef: string
  /** Pinned `wasi-sp1-aggregator` VK (`WASI_SP1_AGGREGATOR_VK` by default). */
  readonly aggregatorVk: string
  readonly receiptRef: string
  readonly batchJournalRef: string
  readonly entries: readonly WasiProcessBatchEntry[]
}

export type WasiProcessProofOrBatch = WasiProcessProof | WasiProcessBatchProof

export const isWasiProcessBatchProof = (proof: WasiProcessProofOrBatch): proof is WasiProcessBatchProof =>
  proof.format === WASI_PROCESS_BATCH_PROOF_FORMAT

/** Put a recursive batch proof's blobs and build its certificate. */
export async function putWasiProcessBatchProof(
  cas: ContentAddressedStore,
  input: {
    readonly receipt: Uint8Array
    readonly batchJournal: string
    readonly aggregatorVk?: string
    readonly entries: readonly {
      readonly engine: 'reference' | 'aot'
      readonly image: string
      readonly journal: string
      readonly executables: readonly WasiProcessExecutable[]
      readonly output?: JsonValue
      readonly reads?: WasiProcV3Reads
      readonly sp1?: WasiProcessSp1Build
    }[]
  },
): Promise<WasiProcessBatchProof> {
  const blob = async (bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash)
  const receiptRef = await blob(input.receipt)
  const batchJournalRef = await blob(utf8(input.batchJournal))
  const entries: WasiProcessBatchEntry[] = []
  for (const e of input.entries) {
    entries.push({
      engine: e.engine,
      image: e.image,
      journalRef: await blob(utf8(e.journal)),
      executables: e.executables,
      ...(e.output === undefined ? {} : { outputRef: await blob(utf8(stableJson(e.output))) }),
      ...(e.reads === undefined ? {} : { readsRef: await blob(utf8(stableJson(readsJson(e.reads)))) }),
      ...(e.sp1 === undefined ? {} : { sp1: e.sp1 }),
    })
  }
  return {
    format: WASI_PROCESS_BATCH_PROOF_FORMAT,
    profile: 'sp1-rv64-wasi/v1',
    verifierRef: SP1_RECEIPT_VERIFIER_CAS_REF,
    aggregatorVk: input.aggregatorVk ?? WASI_SP1_AGGREGATOR_VK,
    receiptRef,
    batchJournalRef,
    entries,
  }
}

/** Self-contained bundle of a recursive batch proof for in-OS `zk verify`. */
export async function wasiProcessBatchProofBundle(
  cas: ContentAddressedStore,
  certificate: WasiProcessBatchProof,
): Promise<{ readonly certificate: WasiProcessBatchProof; readonly blobs: Readonly<Record<string, string>> }> {
  const blobs: Record<string, string> = {}
  const refs = new Set<string>([certificate.receiptRef, certificate.batchJournalRef])
  for (const e of certificate.entries) {
    refs.add(e.journalRef)
    if (e.outputRef !== undefined) refs.add(e.outputRef)
    if (e.readsRef !== undefined) refs.add(e.readsRef)
  }
  for (const ref of refs) {
    blobs[ref] = bytesToBase64(await readProofBlob(cas, ref, 8 * 1024 * 1024 + 65536, new FuelMeter(1_000_000_000)))
  }
  return { certificate, blobs }
}

export interface WasiProcessProofOptions {
  /** Jet images / SP1 VKs this replica reproduced or otherwise trusts (data, never a callback). */
  readonly trustedJetImages?: ReadonlySet<string>
  /** Signed `chronolog-wasi-sp1-vk/v1` claims from log authority (eliminates manual `trustedJetImages`). */
  readonly vkAttestations?: readonly SignedClaim[]
  /** 64-hex principal IDs (or `'*'`) trusted to attest SP1 Mode B VKs. */
  readonly trustedVkSigners?: ReadonlySet<string> | '*'
  /** Distinct trusted VK signers required per Mode B build (default `1`). */
  readonly vkThreshold?: number
  /** Proof-carrying Mode B compilation certificates (`wasi-sp1-compiler`), used with `trustedVkBindings`. */
  readonly compileProofs?: readonly WasiSp1CompileProof[]
  /** Trusted `stampedElfSha256 -> vkHash` bindings (e.g., from local `wasi-sp1-prover vk` or verified VK setup). */
  readonly trustedVkBindings?: ReadonlyMap<string, string>
  readonly fuel?: FuelMeter
  /** Optional per-table cache of already-verified recursive batch STARK receipts (`receiptRef:batchJournalRef:aggregatorVk -> statement`). */
  readonly verifiedBatches?: Map<string, WasiProcessBatchStatement>
}

/**
 * Adopt one derivation from a recursive `WasiProcessBatchProof`. Verifies the shared `~795 KiB`
 * SP1 recursive receipt ONCE per `(receiptRef, batchJournalRef, aggregatorVk)` (when `verifiedBatches`
 * is provided) so settling `N` derivations in `DerivationTable` pays only 1 STARK verification.
 */
export async function adoptWasiProcessBatchProof(
  cas: ContentAddressedStore,
  partition: CasPartition | 'any',
  descriptor: WasiProcV3Descriptor,
  inputs: JsonValue,
  batch: WasiProcessBatchProof,
  options: WasiProcessProofOptions = {},
): Promise<AdoptedWasiProcess> {
  if (descriptor.processes !== undefined && descriptor.processes !== 'posix-processes-v1') throw new Error('WASI_PROCESS_NOT_PROVABLE:processes')
  if (batch.format !== WASI_PROCESS_BATCH_PROOF_FORMAT || batch.profile !== 'sp1-rv64-wasi/v1' ||
    batch.verifierRef !== SP1_RECEIPT_VERIFIER_CAS_REF || !Array.isArray(batch.entries) ||
    batch.entries.length === 0 || batch.entries.length > 64) {
    throw new Error('WASI_PROCESS_PROOF_FORMAT')
  }
  if (batch.aggregatorVk !== WASI_SP1_AGGREGATOR_VK && options.trustedJetImages?.has(batch.aggregatorVk) !== true) {
    throw new Error('WASI_PROCESS_JET_UNTRUSTED')
  }
  const fuel = options.fuel ?? new FuelMeter(8_000_000)
  const mounted = { ...descriptor, packages: await wasiProcV3Packages(cas, descriptor, partition) }
  const stdin = await wasiProcV3Stdin(cas, isRecord(inputs) ? inputs : {}, partition)
  const args0 = isRecord(inputs) && Array.isArray(inputs.args) && inputs.args.length > 0 ? String(inputs.args[0]) : ''

  // Find the entry whose preState + input + module bind to this derivation (cheap local checks before STARK verification).
  let matchedIdx = -1
  let matchedEntry: WasiProcessBatchEntry | undefined
  let matchedStatement: WasiProcessStatement | undefined
  let matchedJournalBytes: Uint8Array | undefined
  let matchedExecutables: WasiProcessExecutable[] | undefined
  const entries: readonly WasiProcessBatchEntry[] = batch.entries
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i]!
    if (entry.outputRef === undefined || entry.readsRef === undefined) continue
    let executables: WasiProcessExecutable[]
    try { executables = parseExecutables(entry.executables) } catch { continue }
    const root = executables.find(e => e.package === descriptor.program && e.bin === args0)
    if (root === undefined) continue
    let ok = true
    for (const e of executables) {
      if (e.lowering !== undefined && !LOWERINGS.has(e.lowering)) { ok = false; break }
      try {
        const exec = resolveExecutableIdentity(cas, e.package, partition, e.bin === '' ? undefined : e.bin)
        if ((e.lowering === undefined && casRef(exec.wasmHash) !== e.module) ||
          stableJson({ ...(exec.toolEnv ?? {}) }) !== stableJson({ ...e.env }) ||
          stableJson((limitsDoc(exec.limits) ?? null) as JsonValue) !== stableJson((limitsDoc(e.limits) ?? null) as JsonValue)) {
          ok = false; break
        }
      } catch { ok = false; break }
    }
    if (!ok) continue
    const invocation = normalizeWasiProcessInvocation(mounted, inputs, stdin, {
      toolEnv: root.env, executables, ...(root.limits === undefined ? {} : { programLimits: root.limits }),
    })
    const jBytes = await readProofBlob(cas, entry.journalRef, 32768, fuel)
    const stmt = parseWasiProcessJournal(jBytes)
    if (stmt.module !== root.module ||
      stmt.preState !== wasiProcessPreStateDigest(invocation) ||
      stmt.preState !== wasiProcessPreStateDigest({ ...invocation, executables }) ||
      stmt.input !== wasiProcessInputDigest(invocation) ||
      stmt.fuel.limit !== invocation.maxFuel ||
      stmt.maxMemoryBytes !== invocation.maxMemoryBytes) {
      continue
    }
    matchedIdx = i
    matchedEntry = entry
    matchedStatement = stmt
    matchedJournalBytes = jBytes
    matchedExecutables = executables
    break
  }
  if (matchedIdx < 0 || matchedEntry === undefined || matchedStatement === undefined || matchedJournalBytes === undefined || matchedExecutables === undefined) {
    throw new Error('WASI_PROCESS_INVOCATION_MISMATCH')
  }

  // Verify entry engine & VK trust.
  if (matchedEntry.engine === 'reference') {
    if (matchedEntry.image !== WASI_SP1_REFERENCE_VK || !HEX64.test(WASI_SP1_REFERENCE_VK)) {
      throw new Error('WASI_PROCESS_IMAGE_MISMATCH')
    }
  } else if (matchedEntry.engine === 'aot') {
    const sp1 = matchedEntry.sp1
    if (sp1 === undefined || sp1.vkHash !== matchedEntry.image) {
      throw new Error('WASI_PROCESS_JET_UNTRUSTED')
    }
    const trusted = isTrustedSp1Build(sp1, options)
    if (!trusted) {
      if (!isValidSp1Build(sp1) || !sp1.modules.includes(matchedStatement.module) || sp1.maxMemoryBytes !== matchedStatement.maxMemoryBytes) {
        throw new Error('WASI_PROCESS_JET_UNTRUSTED')
      }
      if (!(await verifySp1BuildViaCompileProof(cas, sp1, options, fuel))) {
        throw new Error('WASI_PROCESS_JET_UNTRUSTED')
      }
    } else if (!isValidSp1Build(sp1) || !sp1.modules.includes(matchedStatement.module) || sp1.maxMemoryBytes !== matchedStatement.maxMemoryBytes) {
      throw new Error('WASI_PROCESS_JET_MISMATCH')
    }
  } else {
    throw new Error('WASI_PROCESS_PROOF_FORMAT')
  }

  // Verify disclosed output and reads before checking the batch STARK receipt.
  const outText = decodeUtf8(await readProofBlob(cas, matchedEntry.outputRef!, 8 * 1024 * 1024 + 65536, fuel))
  if (domainHash('chronolog-wasi-outputs/v1', utf8(outText)) !== matchedStatement.outputs) throw new Error('WASI_PROCESS_OUTPUT_MISMATCH')
  const output = JSON.parse(outText) as JsonValue
  if (wasiProcessPostStateDigest(output) !== matchedStatement.postState) throw new Error('WASI_PROCESS_OUTPUT_MISMATCH')
  const readsText = decodeUtf8(await readProofBlob(cas, matchedEntry.readsRef!, 4 * 1024 * 1024, fuel))
  if (domainHash('chronolog-wasi-reads/v1', new Uint8Array(32), utf8(readsText)) !== matchedStatement.reads) throw new Error('WASI_PROCESS_READS_MISMATCH')
  const observed = JSON.parse(readsText) as WasiProcV3Reads
  if (!isRecord(observed) || !isRecord(observed.entries) || !isRecord(observed.dirs) || !Array.isArray(observed.log) || typeof observed.pure !== 'boolean') {
    throw new Error('WASI_PROCESS_READS_INVALID')
  }

  // Verify (or reuse cached verified) recursive batch STARK receipt.
  const cacheKey = `${batch.receiptRef}:${batch.batchJournalRef}:${batch.aggregatorVk}`
  let batchStmt = options.verifiedBatches?.get(cacheKey)
  if (batchStmt === undefined) {
    const batchJournalBytes = await readProofBlob(cas, batch.batchJournalRef, 32768, fuel)
    const receiptBytes = await readProofBlob(cas, batch.receiptRef, WASI_PROCESS_MAX_RECEIPT_BYTES['sp1-rv64-wasi/v1'], fuel)
    batchStmt = await verifyWasiProcessBatchProof(
      { receipt: receiptBytes, journal: batchJournalBytes, aggregatorVk: batch.aggregatorVk },
      { fuel },
    )
    if (options.verifiedBatches !== undefined) {
      if (options.verifiedBatches.size >= 256) options.verifiedBatches.clear()
      options.verifiedBatches.set(cacheKey, batchStmt)
    }
  }
  const run = batchStmt.runs[matchedIdx]
  if (run === undefined || run.vk !== matchedEntry.image || run.journalSha256 !== bytesToHex(sha256Sync(matchedJournalBytes))) {
    throw new Error('WASI_PROCESS_BATCH_MISMATCH')
  }

  await checkProvedPrograms(cas, partition, matchedExecutables)
  if (matchedStatement.outcome === 'exit' && !isInlineWasiProcV3Output(output)) throw new Error('WASI_PROCESS_PROOF_OUTPUT_NOT_INLINE')
  return { statement: matchedStatement, output, observed, reads: observed }
}

/** Reference helper for the pinned `wasi-sp1-base` host digest string (`sha256:...`). */
export const WASI_SP1_BASE_HOST_REF = `sha256:${WASI_SP1_BASE_ELF_SHA256}` as const

// --- On-log claim notes for automatic LogSession / DerivationClaimIndex ingestion ---------

/** Build a log entry `claim` note carrying a signed `chronolog-wasi-sp1-vk/v1` VK attestation. */
export function wasiSp1VkClaimNote(claim: SignedClaim<'build'>): { readonly relation: 'claim'; readonly value: Record<string, unknown> } {
  if (claim.payload.runtime !== WASI_SP1_VK_ATTESTATION_FORMAT || claim.payload.drvRef === undefined) {
    throw new Error('WASI_SP1_VK_CLAIM_INVALID')
  }
  return {
    relation: 'claim',
    value: {
      kind: 'build',
      derivationHash: claim.payload.drvRef,
      outputRoot: claim.payload.outputRef,
      runtime: WASI_SP1_VK_ATTESTATION_FORMAT,
      context: { signedClaim: claim },
    },
  }
}

/** Build a log entry `claim` note carrying a single `WasiProcessProof` for `drvHash`. */
export function wasiProcessProofClaimNote(
  drvHash: string,
  proof: WasiProcessProof,
): { readonly relation: 'claim'; readonly value: Record<string, unknown> } {
  return {
    relation: 'claim',
    value: {
      kind: 'execution',
      derivationHash: drvHash,
      outputRoot: proof.proof.receiptRef,
      runtime: WASI_PROCESS_PROOF_FORMAT,
      context: { proof },
    },
  }
}

/** Build a log entry `claim` note carrying a recursive N-to-1 `WasiProcessBatchProof` for `drvHashes`. */
export function wasiProcessBatchProofClaimNote(
  drvHashes: readonly string[],
  batchProof: WasiProcessBatchProof,
): { readonly relation: 'claim'; readonly value: Record<string, unknown> } {
  if (drvHashes.length === 0) throw new Error('WASI_PROCESS_BATCH_MISMATCH')
  return {
    relation: 'claim',
    value: {
      kind: 'execution',
      derivationHash: drvHashes[0]!,
      outputRoot: batchProof.receiptRef,
      runtime: WASI_PROCESS_BATCH_PROOF_FORMAT,
      context: { drvHashes: [...drvHashes], batchProof },
    },
  }
}

/** Build a log entry `claim` note carrying a proof-carrying Mode B `WasiSp1CompileProof`. */
export function wasiSp1CompileProofClaimNote(cert: WasiSp1CompileProof, derivationHash: string): EntryStatement {
  return claimNote({
    kind: 'build',
    derivationHash,
    outputRoot: cert.receiptRef,
    runtime: WASI_SP1_COMPILE_PROOF_FORMAT,
    context: { compileProof: cert as unknown as JsonValue },
  })
}

/** Build a log entry `claim` note carrying a recursive multi-quantum `WasiProcessChainProof`. */
export function wasiProcessChainProofClaimNote(cert: WasiProcessChainProof, derivationHash: string): EntryStatement {
  return claimNote({
    kind: 'execution',
    derivationHash,
    outputRoot: cert.receiptRef,
    runtime: WASI_PROCESS_CHAIN_PROOF_FORMAT,
    context: { chainProof: cert as unknown as JsonValue },
  })
}

// --- Proof-carrying Mode B compilation (`chronolog-wasi-sp1-compile/v1`) ------------------

export const WASI_SP1_COMPILE_JOURNAL_FORMAT = 'chronolog-wasi-sp1-compile/v1' as const
export const WASI_SP1_COMPILE_PROOF_FORMAT = 'chronolog-wasi-sp1-compile-proof/v1' as const

export interface WasiSp1CompileStatement {
  readonly format: typeof WASI_SP1_COMPILE_JOURNAL_FORMAT
  readonly baseHost: string
  readonly compiler: string
  readonly maxMemoryBytes: number
  readonly modules: readonly string[]
  readonly stampedElfSha256: string
}

export interface WasiSp1CompileProof {
  readonly format: typeof WASI_SP1_COMPILE_PROOF_FORMAT
  readonly profile: 'sp1-rv64-wasi/v1'
  readonly verifierRef: string
  readonly compilerVk: string
  readonly receiptRef: string
  readonly journalRef: string
}

/** Parse and canonically validate a `wasi-sp1-compiler` compilation proof journal. */
export function parseWasiSp1CompileJournal(bytes: Uint8Array | string): WasiSp1CompileStatement {
  const text = typeof bytes === 'string' ? bytes : decodeUtf8(bytes)
  if (text.length === 0 || text.length > 32768) throw new Error('WASI_PROCESS_JOURNAL_INVALID')
  let parsed: unknown
  try { parsed = JSON.parse(text) } catch { throw new Error('WASI_PROCESS_JOURNAL_INVALID') }
  if (!isRecord(parsed) || parsed.format !== WASI_SP1_COMPILE_JOURNAL_FORMAT ||
    typeof parsed.baseHost !== 'string' || !parsed.baseHost.startsWith('sha256:') ||
    typeof parsed.compiler !== 'string' || parsed.compiler.length === 0 ||
    !Number.isSafeInteger(parsed.maxMemoryBytes) || (parsed.maxMemoryBytes as number) <= 0 ||
    !Array.isArray(parsed.modules) || parsed.modules.length === 0 ||
    !parsed.modules.every(m => typeof m === 'string' && CAS_REF_RE.test(m)) ||
    typeof parsed.stampedElfSha256 !== 'string' || !HEX64.test(parsed.stampedElfSha256)) {
    throw new Error('WASI_PROCESS_JOURNAL_INVALID')
  }
  const stmt: WasiSp1CompileStatement = {
    format: WASI_SP1_COMPILE_JOURNAL_FORMAT,
    baseHost: parsed.baseHost,
    compiler: parsed.compiler,
    maxMemoryBytes: parsed.maxMemoryBytes as number,
    modules: parsed.modules as string[],
    stampedElfSha256: parsed.stampedElfSha256,
  }
  const canonical = stableJson(stmt as unknown as JsonValue)
  if (text !== canonical) throw new Error('WASI_PROCESS_JOURNAL_NON_CANONICAL')
  return stmt
}

/** Put a proof-carrying compilation receipt + journal into CAS. */
export async function putWasiSp1CompileProof(
  cas: ContentAddressedStore,
  input: { readonly receipt: Uint8Array; readonly journal: string; readonly compilerVk?: string },
): Promise<WasiSp1CompileProof> {
  const blob = async (bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash)
  parseWasiSp1CompileJournal(input.journal)
  return {
    format: WASI_SP1_COMPILE_PROOF_FORMAT,
    profile: 'sp1-rv64-wasi/v1',
    verifierRef: SP1_RECEIPT_VERIFIER_CAS_REF,
    compilerVk: input.compilerVk ?? WASI_SP1_COMPILER_VK,
    receiptRef: await blob(input.receipt),
    journalRef: await blob(utf8(input.journal)),
  }
}

/** Self-contained bundle of a proof-carrying compilation certificate for in-OS `zk verify`. */
export async function wasiSp1CompileProofBundle(
  cas: ContentAddressedStore,
  certificate: WasiSp1CompileProof,
): Promise<{ readonly certificate: WasiSp1CompileProof; readonly blobs: Readonly<Record<string, string>> }> {
  const blobs: Record<string, string> = {}
  for (const ref of new Set([certificate.receiptRef, certificate.journalRef])) {
    blobs[ref] = bytesToBase64(await readProofBlob(cas, ref, 8 * 1024 * 1024 + 65536, new FuelMeter(1_000_000_000)))
  }
  return { certificate, blobs }
}

async function verifySp1BuildViaCompileProof(
  cas: ContentAddressedStore,
  sp1: WasiProcessSp1Build,
  options: {
    readonly compileProofs?: readonly WasiSp1CompileProof[]
    readonly trustedVkBindings?: ReadonlyMap<string, string>
    readonly vkAttestations?: readonly SignedClaim[]
    readonly trustedVkSigners?: ReadonlySet<string> | '*'
    readonly vkThreshold?: number
  },
  fuel: FuelMeter,
): Promise<boolean> {
  if (sp1.stampedElfSha256 === undefined || sp1.baseHost !== WASI_SP1_BASE_HOST_REF) return false
  if (options.compileProofs === undefined || options.compileProofs.length === 0) return false
  let hasVkBinding = options.trustedVkBindings?.get(sp1.stampedElfSha256) === sp1.vkHash
  if (!hasVkBinding && options.vkAttestations !== undefined && options.vkAttestations.length > 0 && options.trustedVkSigners !== undefined) {
    const threshold = options.vkThreshold ?? 1
    if (Number.isSafeInteger(threshold) && threshold >= 1) {
      const validSigners = new Set<string>()
      for (const claim of options.vkAttestations) {
        const verified = verifyWasiSp1VkAttestation(claim, options.trustedVkSigners, { expectedBaseHost: WASI_SP1_BASE_HOST_REF })
        if (verified !== null && verified.sp1.stampedElfSha256 === sp1.stampedElfSha256 && verified.sp1.vkHash === sp1.vkHash) {
          validSigners.add(verified.signerId)
          if (validSigners.size >= threshold) {
            hasVkBinding = true
            break
          }
        }
      }
    }
  }
  if (!hasVkBinding) return false
  for (const cp of options.compileProofs) {
    if (cp.format !== WASI_SP1_COMPILE_PROOF_FORMAT || cp.profile !== 'sp1-rv64-wasi/v1' ||
      cp.verifierRef !== SP1_RECEIPT_VERIFIER_CAS_REF || cp.compilerVk !== WASI_SP1_COMPILER_VK) {
      continue
    }
    let stmt: WasiSp1CompileStatement
    try {
      const jBytes = await readProofBlob(cas, cp.journalRef, 32768, fuel)
      stmt = parseWasiSp1CompileJournal(jBytes)
    } catch (error) {
      if (error instanceof FuelExhaustedError) throw error
      continue
    }
    if (stmt.stampedElfSha256 !== sp1.stampedElfSha256 ||
      stmt.baseHost !== sp1.baseHost ||
      stmt.compiler !== sp1.compiler ||
      stmt.maxMemoryBytes !== sp1.maxMemoryBytes ||
      stmt.modules.length !== sp1.modules.length ||
      !stmt.modules.every((m, i) => m === sp1.modules[i])) {
      continue
    }
    try {
      await verifyWasiSp1CompileProof(cas, cp, { fuel, expectedBaseHost: WASI_SP1_BASE_HOST_REF })
      return true
    } catch (error) {
      if (error instanceof FuelExhaustedError) throw error
    }
  }
  return false
}

/**
 * Verify a proof-carrying Mode B compilation certificate (`wasi-sp1-compiler`), proving without
 * trusting any external compiler that compiling `(modules, maxMemoryBytes)` onto `baseHost` yields
 * the exact Mode B ELF whose digest is `stampedElfSha256`.
 */
export async function verifyWasiSp1CompileProof(
  cas: ContentAddressedStore,
  proof: WasiSp1CompileProof,
  options: { readonly fuel?: FuelMeter; readonly expectedBaseHost?: string; readonly trustedCompilerVks?: ReadonlySet<string> } = {},
): Promise<WasiSp1CompileStatement> {
  if (proof.format !== WASI_SP1_COMPILE_PROOF_FORMAT || proof.profile !== 'sp1-rv64-wasi/v1' ||
    proof.verifierRef !== SP1_RECEIPT_VERIFIER_CAS_REF || !HEX64.test(proof.compilerVk)) {
    throw new Error('WASI_PROCESS_PROOF_FORMAT')
  }
  if (proof.compilerVk !== WASI_SP1_COMPILER_VK && options.trustedCompilerVks?.has(proof.compilerVk) !== true) {
    throw new Error('WASI_PROCESS_JET_UNTRUSTED')
  }
  const fuel = options.fuel ?? new FuelMeter(8_000_000)
  const journalBytes = await readProofBlob(cas, proof.journalRef, 32768, fuel)
  const receipt = await readProofBlob(cas, proof.receiptRef, WASI_PROCESS_MAX_RECEIPT_BYTES['sp1-rv64-wasi/v1'], fuel)
  const stmt = parseWasiSp1CompileJournal(journalBytes)
  if (options.expectedBaseHost !== undefined && stmt.baseHost !== options.expectedBaseHost) {
    throw new Error('WASI_PROCESS_JET_MISMATCH')
  }
  await verifyWasiProcessReceipt(
    { receipt, journal: journalBytes, image: hexToBytes(proof.compilerVk) },
    { profile: 'sp1-rv64-wasi/v1', fuel },
  )
  return stmt
}

// --- Recursive multi-quantum / resident process chain proofs (`ramRoot_0 -> ... -> ramRoot_k`) ---

export const WASI_QUANTUM_STEP_JOURNAL_FORMAT = 'chronolog-wasi-quantum-step/v1' as const
export const WASI_PROCESS_CHAIN_JOURNAL_FORMAT = 'chronolog-wasi-process-chain/v1' as const
export const WASI_PROCESS_CHAIN_PROOF_FORMAT = 'chronolog-wasi-process-chain-proof/v1' as const

export interface WasiQuantumStepStatement {
  readonly format: typeof WASI_QUANTUM_STEP_JOURNAL_FORMAT
  readonly module: string
  readonly maxMemoryBytes: number
  readonly stepIndex: number
  readonly prevRamRoot: string
  readonly nextRamRoot: string
  readonly prevCheckpointRoot: string
  readonly nextCheckpointRoot: string
  readonly inputDigest: string
  readonly outputsDigest: string
  readonly fuelUsed: number
}

export interface WasiProcessChainStatement {
  readonly format: typeof WASI_PROCESS_CHAIN_JOURNAL_FORMAT
  readonly module: string
  readonly maxMemoryBytes: number
  readonly fromStep: number
  readonly toStep: number
  readonly startRamRoot: string
  readonly endRamRoot: string
  readonly startCheckpointRoot: string
  readonly endCheckpointRoot: string
  readonly stepsCount: number
  readonly totalFuelUsed: number
  readonly stepVks: readonly string[]
  readonly stepJournalSha256s: readonly string[]
}

export interface WasiProcessChainProof {
  readonly format: typeof WASI_PROCESS_CHAIN_PROOF_FORMAT
  readonly profile: 'sp1-rv64-wasi/v1'
  readonly verifierRef: string
  readonly aggregatorVk: string
  readonly receiptRef: string
  readonly chainJournalRef: string
}

/** Parse and canonically validate a recursive multi-quantum chain journal (`chronolog-wasi-process-chain/v1`). */
export function parseWasiProcessChainJournal(bytes: Uint8Array | string): WasiProcessChainStatement {
  const text = typeof bytes === 'string' ? bytes : decodeUtf8(bytes)
  if (text.length === 0 || text.length > 32768) throw new Error('WASI_PROCESS_JOURNAL_INVALID')
  let parsed: unknown
  try { parsed = JSON.parse(text) } catch { throw new Error('WASI_PROCESS_JOURNAL_INVALID') }
  if (!isRecord(parsed) || parsed.format !== WASI_PROCESS_CHAIN_JOURNAL_FORMAT ||
    typeof parsed.module !== 'string' || !CAS_REF_RE.test(parsed.module) ||
    !Number.isSafeInteger(parsed.maxMemoryBytes) || (parsed.maxMemoryBytes as number) <= 0 ||
    !Number.isSafeInteger(parsed.fromStep) || (parsed.fromStep as number) < 0 ||
    !Number.isSafeInteger(parsed.toStep) || (parsed.toStep as number) < (parsed.fromStep as number) ||
    typeof parsed.startRamRoot !== 'string' || !HEX64.test(parsed.startRamRoot) ||
    typeof parsed.endRamRoot !== 'string' || !HEX64.test(parsed.endRamRoot) ||
    typeof parsed.startCheckpointRoot !== 'string' || !HEX64.test(parsed.startCheckpointRoot) ||
    typeof parsed.endCheckpointRoot !== 'string' || !HEX64.test(parsed.endCheckpointRoot) ||
    !Number.isSafeInteger(parsed.stepsCount) || (parsed.stepsCount as number) < 1 || (parsed.stepsCount as number) > 64 ||
    (parsed.toStep as number) !== (parsed.fromStep as number) + (parsed.stepsCount as number) - 1 ||
    !Number.isSafeInteger(parsed.totalFuelUsed) || (parsed.totalFuelUsed as number) < 0 ||
    !Array.isArray(parsed.stepVks) || parsed.stepVks.length !== parsed.stepsCount ||
    !parsed.stepVks.every(v => typeof v === 'string' && HEX64.test(v)) ||
    !Array.isArray(parsed.stepJournalSha256s) || parsed.stepJournalSha256s.length !== parsed.stepsCount ||
    !parsed.stepJournalSha256s.every(h => typeof h === 'string' && HEX64.test(h))) {
    throw new Error('WASI_PROCESS_JOURNAL_INVALID')
  }
  const stmt: WasiProcessChainStatement = {
    format: WASI_PROCESS_CHAIN_JOURNAL_FORMAT,
    module: parsed.module,
    maxMemoryBytes: parsed.maxMemoryBytes as number,
    fromStep: parsed.fromStep as number,
    toStep: parsed.toStep as number,
    startRamRoot: parsed.startRamRoot,
    endRamRoot: parsed.endRamRoot,
    startCheckpointRoot: parsed.startCheckpointRoot,
    endCheckpointRoot: parsed.endCheckpointRoot,
    stepsCount: parsed.stepsCount,
    totalFuelUsed: parsed.totalFuelUsed as number,
    stepVks: parsed.stepVks as string[],
    stepJournalSha256s: parsed.stepJournalSha256s as string[],
  }
  const canonical = stableJson(stmt as unknown as JsonValue)
  if (text !== canonical) throw new Error('WASI_PROCESS_JOURNAL_NON_CANONICAL')
  return stmt
}

/** Put a recursive multi-quantum chain proof into CAS. */
export async function putWasiProcessChainProof(
  cas: ContentAddressedStore,
  input: { readonly receipt: Uint8Array; readonly chainJournal: string; readonly aggregatorVk?: string },
): Promise<WasiProcessChainProof> {
  const blob = async (bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash)
  parseWasiProcessChainJournal(input.chainJournal)
  return {
    format: WASI_PROCESS_CHAIN_PROOF_FORMAT,
    profile: 'sp1-rv64-wasi/v1',
    verifierRef: SP1_RECEIPT_VERIFIER_CAS_REF,
    aggregatorVk: input.aggregatorVk ?? WASI_SP1_AGGREGATOR_VK,
    receiptRef: await blob(input.receipt),
    chainJournalRef: await blob(utf8(input.chainJournal)),
  }
}

/** Self-contained bundle of a recursive multi-quantum chain proof for in-OS `zk verify`. */
export async function wasiProcessChainProofBundle(
  cas: ContentAddressedStore,
  certificate: WasiProcessChainProof,
): Promise<{ readonly certificate: WasiProcessChainProof; readonly blobs: Readonly<Record<string, string>> }> {
  const blobs: Record<string, string> = {}
  for (const ref of new Set([certificate.receiptRef, certificate.chainJournalRef])) {
    blobs[ref] = bytesToBase64(await readProofBlob(cas, ref, 8 * 1024 * 1024 + 65536, new FuelMeter(1_000_000_000)))
  }
  return { certificate, blobs }
}

const QUANTUM_RAM_PAGE_BYTES = 4096
const QUANTUM_PAGE_DOMAIN = 'chronolog-wasi-quantum-page/v1'
const QUANTUM_NODE_DOMAIN = 'chronolog-wasi-quantum-node/v1'
/** Precomputed `domainHash('chronolog-wasi-quantum-page/v1', new Uint8Array(4096))`. */
const QUANTUM_EMPTY_PAGE_HASH = new Uint8Array([
  0x17, 0xf9, 0xef, 0xf1, 0xb8, 0xc4, 0x9b, 0xb0, 0x54, 0xe9, 0x77, 0xa5, 0x3c, 0xdc, 0xe8, 0x47,
  0x12, 0x54, 0x28, 0xe6, 0x8d, 0x82, 0x55, 0x05, 0x75, 0x4f, 0x4d, 0x5b, 0x8d, 0x2a, 0xda, 0x43,
])

function isAllZeroBytes(bytes: Uint8Array, start: number, end: number): boolean {
  for (let i = start; i < end; i++) {
    if (bytes[i] !== 0) return false
  }
  return true
}

/**
 * Deterministic sparse binary SHA-256 Merkle root over 4 KiB (`4096`-byte) linear memory pages,
 * padded to the next power-of-two pages (minimum 1 page). Matches
 * `chronolog_wasm_compiler::exec::quantum::merkle_ram_root` byte-for-byte.
 */
export function computeMerkleRamRoot4KiB(bytes: Uint8Array): string {
  const rawPages = Math.max(1, Math.ceil(bytes.length / QUANTUM_RAM_PAGE_BYTES))
  let treePages = 1
  let height = 0
  while (treePages < rawPages) {
    treePages *= 2
    height++
  }
  let level: [number, Uint8Array][] = []
  for (let pageIdx = 0; pageIdx * QUANTUM_RAM_PAGE_BYTES < bytes.length; pageIdx++) {
    const start = pageIdx * QUANTUM_RAM_PAGE_BYTES
    const end = Math.min(start + QUANTUM_RAM_PAGE_BYTES, bytes.length)
    if (isAllZeroBytes(bytes, start, end)) continue
    let leaf: Uint8Array
    if (end - start === QUANTUM_RAM_PAGE_BYTES) {
      leaf = domainHashBytes(QUANTUM_PAGE_DOMAIN, bytes.subarray(start, end))
    } else {
      const padded = new Uint8Array(QUANTUM_RAM_PAGE_BYTES)
      padded.set(bytes.subarray(start, end))
      leaf = domainHashBytes(QUANTUM_PAGE_DOMAIN, padded)
    }
    level.push([pageIdx, leaf])
  }
  let empty: Uint8Array = QUANTUM_EMPTY_PAGE_HASH
  for (let h = 0; h < height; h++) {
    const next: [number, Uint8Array][] = []
    let i = 0
    while (i < level.length) {
      const [idx, hash] = level[i]!
      const parent = Math.floor(idx / 2)
      if ((idx & 1) === 0) {
        let right: Uint8Array
        if (i + 1 < level.length && level[i + 1]![0] === idx + 1) {
          right = level[i + 1]![1]
          i += 2
        } else {
          right = empty
          i += 1
        }
        next.push([parent, domainHashBytes(QUANTUM_NODE_DOMAIN, hash, right)])
      } else {
        i += 1
        next.push([parent, domainHashBytes(QUANTUM_NODE_DOMAIN, empty, hash)])
      }
    }
    level = next
    empty = domainHashBytes(QUANTUM_NODE_DOMAIN, empty, empty)
  }
  return bytesToHex(level.length > 0 ? level[0]![1] : empty)
}

export interface QuantumStepProverInput {
  readonly moduleBase64: string
  readonly maxMemoryBytes: number
  readonly stepIndex: number
  readonly maxStepFuel: number
  readonly prevRamBase64?: string
  readonly prevCheckpointBase64?: string
  readonly stdinBase64?: string
}

export interface QuantumStepProverResponse {
  readonly receipt: Uint8Array
  readonly vkFullHex: string
  readonly journal: string
  readonly nextRamBase64: string
  readonly nextCheckpointBase64: string
  readonly halted: boolean
}

export interface QuantumChainProverClient {
  proveQuantumStep(input: QuantumStepProverInput): Promise<QuantumStepProverResponse>
  proveChain(items: readonly {
    readonly receiptHex: string
    readonly vkFullHex: string
    readonly journal: string
  }[]): Promise<{
    readonly aggregatorVk: string
    readonly journal: string
    readonly receipt: Uint8Array
  }>
}

/**
 * Drive multi-quantum proving (`proveQuantumStep` -> `proveChain` -> `putWasiProcessChainProof`)
 * over a warm SP1 prover client, halting early once the module exits or after `maxSteps`.
 */
export async function proveQuantumChainViaClient(
  client: QuantumChainProverClient,
  cas: ContentAddressedStore,
  input: {
    readonly module: Uint8Array
    readonly maxMemoryBytes: number
    readonly maxStepFuel: number
    readonly maxSteps: number
    readonly stdinChunks?: readonly Uint8Array[]
  },
): Promise<{ readonly certificate: WasiProcessChainProof; readonly steps: number; readonly halted: boolean }> {
  if (!Number.isSafeInteger(input.maxMemoryBytes) || input.maxMemoryBytes <= 0 ||
    !Number.isSafeInteger(input.maxStepFuel) || input.maxStepFuel <= 0 ||
    !Number.isSafeInteger(input.maxSteps) || input.maxSteps < 1 || input.maxSteps > 64) {
    throw new Error('WASI_PROCESS_CHAIN_MISMATCH')
  }
  const moduleBase64 = bytesToBase64(input.module)
  let prevRamBase64: string | undefined
  let prevCheckpointBase64: string | undefined
  let halted = false
  const stepItems: { readonly receiptHex: string; readonly vkFullHex: string; readonly journal: string }[] = []
  for (let stepIndex = 0; stepIndex < input.maxSteps; stepIndex++) {
    const stdinChunk = input.stdinChunks?.[stepIndex]
    const step = await client.proveQuantumStep({
      moduleBase64,
      maxMemoryBytes: input.maxMemoryBytes,
      stepIndex,
      maxStepFuel: input.maxStepFuel,
      ...(prevRamBase64 === undefined ? {} : { prevRamBase64 }),
      ...(prevCheckpointBase64 === undefined ? {} : { prevCheckpointBase64 }),
      ...(stdinChunk === undefined || stdinChunk.length === 0 ? {} : { stdinBase64: bytesToBase64(stdinChunk) }),
    })
    stepItems.push({ receiptHex: bytesToHex(step.receipt), vkFullHex: step.vkFullHex, journal: step.journal })
    prevRamBase64 = step.nextRamBase64
    prevCheckpointBase64 = step.nextCheckpointBase64
    halted = step.halted
    if (halted) break
  }
  const chain = await client.proveChain(stepItems)
  const certificate = await putWasiProcessChainProof(cas, {
    receipt: chain.receipt,
    chainJournal: chain.journal,
    aggregatorVk: chain.aggregatorVk,
  })
  return { certificate, steps: stepItems.length, halted }
}

/**
 * Verify ONE constant-size recursive chain proof (`~806 KiB`) attesting a contiguous sequence of
 * `stepsCount` resident/quantum transitions (`startRamRoot -> endRamRoot`, `startCheckpointRoot -> endCheckpointRoot`).
 */
export async function verifyWasiProcessChainProof(
  cas: ContentAddressedStore,
  proof: WasiProcessChainProof,
  options: {
    readonly fuel?: FuelMeter
    readonly trustedStepVks?: ReadonlySet<string>
    readonly trustedAggregatorVks?: ReadonlySet<string>
    readonly expect?: {
      readonly module?: string
      readonly startRamRoot?: string
      readonly endRamRoot?: string
      readonly startCheckpointRoot?: string
      readonly endCheckpointRoot?: string
      readonly fromStep?: number
      readonly toStep?: number
    }
  } = {},
): Promise<WasiProcessChainStatement> {
  if (proof.format !== WASI_PROCESS_CHAIN_PROOF_FORMAT || proof.profile !== 'sp1-rv64-wasi/v1' ||
    proof.verifierRef !== SP1_RECEIPT_VERIFIER_CAS_REF || !HEX64.test(proof.aggregatorVk)) {
    throw new Error('WASI_PROCESS_PROOF_FORMAT')
  }
  if (proof.aggregatorVk !== WASI_SP1_AGGREGATOR_VK && options.trustedAggregatorVks?.has(proof.aggregatorVk) !== true) {
    throw new Error('WASI_PROCESS_JET_UNTRUSTED')
  }
  const fuel = options.fuel ?? new FuelMeter(8_000_000)
  const journalBytes = await readProofBlob(cas, proof.chainJournalRef, 32768, fuel)
  const receipt = await readProofBlob(cas, proof.receiptRef, WASI_PROCESS_MAX_RECEIPT_BYTES['sp1-rv64-wasi/v1'], fuel)
  const stmt = parseWasiProcessChainJournal(journalBytes)
  if (options.trustedStepVks !== undefined) {
    for (const vk of stmt.stepVks) {
      if (vk !== WASI_SP1_REFERENCE_VK && !options.trustedStepVks.has(vk)) {
        throw new Error('WASI_PROCESS_JET_UNTRUSTED')
      }
    }
  }
  const exp = options.expect
  if (exp !== undefined) {
    if ((exp.module !== undefined && stmt.module !== exp.module) ||
      (exp.startRamRoot !== undefined && stmt.startRamRoot !== exp.startRamRoot) ||
      (exp.endRamRoot !== undefined && stmt.endRamRoot !== exp.endRamRoot) ||
      (exp.startCheckpointRoot !== undefined && stmt.startCheckpointRoot !== exp.startCheckpointRoot) ||
      (exp.endCheckpointRoot !== undefined && stmt.endCheckpointRoot !== exp.endCheckpointRoot) ||
      (exp.fromStep !== undefined && stmt.fromStep !== exp.fromStep) ||
      (exp.toStep !== undefined && stmt.toStep !== exp.toStep)) {
      throw new Error('WASI_PROCESS_CHAIN_MISMATCH')
    }
  }
  await verifyWasiProcessReceipt(
    { receipt, journal: journalBytes, image: hexToBytes(proof.aggregatorVk) },
    { profile: 'sp1-rv64-wasi/v1', fuel },
  )
  return stmt
}

function parseExecutables(raw: unknown): WasiProcessExecutable[] {
  if (!Array.isArray(raw) || raw.length > 256) throw new Error('WASI_PROCESS_PROOF_INCOMPLETE')
  return raw.map((e: unknown) => {
    if (!isRecord(e) || typeof e.package !== 'string' || typeof e.bin !== 'string' || typeof e.module !== 'string' || !isRecord(e.env) ||
      (e.lowering !== undefined && typeof e.lowering !== 'string') ||
      Object.values(e.env).some(v => typeof v !== 'string')) throw new Error('WASI_PROCESS_PROOF_INCOMPLETE')
    let limits: ChronologProgramLimits | undefined
    if (e.limits !== undefined) {
      const l = e.limits
      const int = (v: unknown) => v === undefined || (typeof v === 'number' && Number.isSafeInteger(v) && v > 0)
      if (!isRecord(l) || Object.keys(l).some(k => k !== 'maxFuel' && k !== 'maxMemoryBytes') || !int(l.maxFuel) || !int(l.maxMemoryBytes)) {
        throw new Error('WASI_PROCESS_PROOF_INCOMPLETE')
      }
      limits = limitsDoc(l)
    }
    return { package: e.package, bin: e.bin, module: e.module, ...(e.lowering === undefined ? {} : { lowering: e.lowering }), env: e.env as Record<string, string>, ...(limits === undefined ? {} : { limits }) }
  })
}

export interface AdoptedWasiProcess {
  readonly statement: WasiProcessStatement
  /** The proven runtime output, as executing this derivation returns it. */
  readonly output: JsonValue
  /** The read set the run observed (what the journal commits): validate it against the context. */
  readonly observed: WasiProcV3Reads
  /** The read set executing it reports: the observed one, for every outcome. */
  readonly reads: WasiProcV3Reads
}

/**
 * Refuses programs whose proved module isn't the one this runtime makes of them. Each is read, also
 * one said to be proved as it is: a guest can prove that a program with exceptions is refused, which
 * the runtime, lowering it, runs.
 */
export async function checkProvedPrograms(cas: ContentAddressedStore, partition: CasPartition | 'any', executables: readonly WasiProcessExecutable[]): Promise<void> {
  for (const e of executables) {
    const { wasmHash } = resolveExecutableIdentity(cas, e.package, partition, e.bin === '' ? undefined : e.bin)
    const program = await readBlobDag(cas, wasmHash, partition, { maxBytes: WASM_ENGINE_LIMITS.module_size })
    if (program === null) throw new Error('WASI_PROCESS_PROGRAM_MISSING')
    const made = wasiProcessProofModule(program)
    if (made.lowering !== e.lowering || casRef(made.lowering === undefined ? wasmHash : computeBlobDagHash(made.bytes)) !== e.module) throw new Error('WASI_PROCESS_EXECUTABLE_MISMATCH')
  }
}

/**
 * Bind a process proof to a `wasi-proc-v3` derivation (descriptor, public inputs) on this
 * replica: every package program the pre-state commits must resolve the same way in this CAS,
 * the statement must name this invocation (zero salt) and root module, and the output and read
 * set must be disclosed. The caller then validates `observed` against the request's context, as
 * it validates a claimed read set, before taking `output` in place of a run.
 */
export async function adoptWasiProcessProof(
  cas: ContentAddressedStore,
  partition: CasPartition | 'any',
  descriptor: WasiProcV3Descriptor,
  inputs: JsonValue,
  proof: WasiProcessProof,
  options: WasiProcessProofOptions = {},
): Promise<AdoptedWasiProcess> {
  if (descriptor.processes !== undefined && descriptor.processes !== 'posix-processes-v1') throw new Error('WASI_PROCESS_NOT_PROVABLE:processes')
  if (proof.outputRef === undefined || proof.readsRef === undefined) throw new Error('WASI_PROCESS_PROOF_INCOMPLETE')
  const executables = parseExecutables(proof.executables)
  for (const e of executables) {
    if (e.lowering !== undefined && !LOWERINGS.has(e.lowering)) throw new Error('WASI_PROCESS_LOWERING_UNKNOWN')
    const exec = resolveExecutableIdentity(cas, e.package, partition, e.bin === '' ? undefined : e.bin)
    // The limits a proof ran each program with must be its package's own.
    if ((e.lowering === undefined && casRef(exec.wasmHash) !== e.module) || stableJson({ ...(exec.toolEnv ?? {}) }) !== stableJson({ ...e.env }) ||
        stableJson((limitsDoc(exec.limits) ?? null) as JsonValue) !== stableJson((limitsDoc(e.limits) ?? null) as JsonValue)) {
      throw new Error('WASI_PROCESS_EXECUTABLE_MISMATCH')
    }
  }
  const args0 = isRecord(inputs) && Array.isArray(inputs.args) && inputs.args.length > 0 ? String(inputs.args[0]) : ''
  const root = executables.find(e => e.package === descriptor.program && e.bin === args0)
  if (root === undefined) throw new Error('WASI_PROCESS_EXECUTABLE_MISMATCH')
  const mounted = { ...descriptor, packages: await wasiProcV3Packages(cas, descriptor, partition) }
  const invocation = normalizeWasiProcessInvocation(mounted, inputs, await wasiProcV3Stdin(cas, isRecord(inputs) ? inputs : {}, partition), {
    toolEnv: root.env, executables, ...(root.limits === undefined ? {} : { programLimits: root.limits }),
  })
  // Bound first, then verified: the verifier is loaded only for a proof that names this run
  const verdict = await verifyWasiProcessProof(cas, proof, { ...options, expect: { module: root.module, invocation } })
  // Only now the programs: reading and lowering up to 256 of them is work nobody without a valid proof may ask for
  await checkProvedPrograms(cas, partition, executables)
  // A proven output must be the one this runtime records for the run: posix/v1 writes inline.
  if (verdict.statement.outcome === 'exit' && !isInlineWasiProcV3Output(verdict.output!)) throw new Error('WASI_PROCESS_PROOF_OUTPUT_NOT_INLINE')
  const observed = verdict.reads!
  if (!isRecord(observed) || !isRecord(observed.entries) || !isRecord(observed.dirs) || !Array.isArray(observed.log) || typeof observed.pure !== 'boolean') throw new Error('WASI_PROCESS_READS_INVALID')
  return { statement: verdict.statement, output: verdict.output!, observed, reads: observed }
}
