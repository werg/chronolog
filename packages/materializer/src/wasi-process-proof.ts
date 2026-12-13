import { bytesToHex, concatBytes, hexToBytes, sha256Sync, utf8, base64ToBytes } from '@chronolog/canonical'
import { JetRegistry, ZERO_USAGE } from '@chronolog/kernel'
import type { JsonValue } from '@chronolog/protocol'
import { parseCasRef } from '@chronolog/records'
import {
  executeWasiProcV3,
  WASI_PROC_V3_PROFILE,
  type ExecuteWasiProcV3Options,
  type WasiProcV3Descriptor,
  type WasiProcV3JetInput,
  type WasiProcV3Output,
  type WasiProcV3Reads,
} from './wasi-proc-v3.js'
import { WASM_FUEL_GLOBAL_EXPORT } from './wasm-sandbox.js'

/**
 * Statements for `wasi-proc-v3` process proofs (`proofs/wasi`, docs/WASI_PROCESS_PROOFS.md).
 *
 * A receipt proves that the metered module named by `module` ran from `preState` on `input`
 * and produced the runtime output whose digest is `outputs`, using `fuel.used` of `fuel.limit`.
 * Both proving engines (the wasmi reference guest and the RV32IM jet guest) commit this exact
 * journal; this module recomputes it from an ordinary `executeWasiProcV3` run.
 */
export const WASI_PROCESS_JOURNAL_FORMAT = 'chronolog-wasi-process-run/v1' as const
/** The provable host profile: standard streams and the `/` preopen, no drive, log or CAS. */
export const WASI_PROCESS_IO_PROFILE = 'stdio/v1' as const

export type WasiProcessOutcome = 'exit' | 'fuel_exhausted' | 'stack_exhausted' | 'trapped' | 'module_rejected'

export interface WasiProcessStatement {
  readonly format: typeof WASI_PROCESS_JOURNAL_FORMAT
  readonly profile: typeof WASI_PROC_V3_PROFILE
  readonly io: typeof WASI_PROCESS_IO_PROFILE
  /** `cas:sha256-…` blob DAG root of the executed module bytes. */
  readonly module: string
  /** SHA-256 hex of the metered module every engine ran; null when the rewriter rejected it. */
  readonly metered: string | null
  readonly maxMemoryBytes: number
  readonly preState: string
  readonly input: string
  readonly postState: string
  readonly outputs: string
  readonly outcome: WasiProcessOutcome
  readonly exitCode: number | null
  readonly fuel: { readonly limit: number; readonly used: number }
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
  /** 32 bytes mixed into the pre-state and input digests; zero when the inputs are public. */
  readonly salt: Uint8Array
}

/** Imports the `stdio/v1` host implements; any other runtime import makes a run unprovable. */
const PROVABLE_IMPORTS: Readonly<Record<string, ReadonlySet<string>>> = {
  wasi_snapshot_preview1: new Set([
    'args_sizes_get', 'args_get', 'environ_sizes_get', 'environ_get', 'clock_res_get', 'clock_time_get', 'random_get',
    'fd_prestat_get', 'fd_prestat_dir_name', 'fd_fdstat_get', 'fd_fdstat_set_flags', 'fd_filestat_get', 'fd_tell',
    'fd_allocate', 'fd_filestat_set_size', 'fd_read', 'fd_write', 'fd_pread', 'fd_pwrite', 'fd_seek', 'fd_readdir',
    'fd_close', 'fd_sync', 'fd_datasync', 'fd_advise', 'path_open', 'path_filestat_get', 'path_create_directory',
    'path_remove_directory', 'path_unlink_file', 'path_rename', 'path_readlink', 'path_symlink', 'path_link',
    'path_filestat_set_times', 'fd_filestat_set_times', 'sched_yield', 'sock_accept', 'sock_recv', 'sock_send',
    'sock_shutdown', 'proc_exit', 'proc_raise',
  ]),
  chronolog_proc: new Set(['sha256', 'sha1', 'last_out_len', 'read_last_out']),
  wasi_ext: new Set(['dup2', 'proc_ids', 'sig_next', 'tty_get', 'tty_set']),
}
const ERRNO_BADF = 8
const ERRNO_INVAL = 28
/**
 * Calls whose drive work the provable host refuses: they are provable only when the runtime
 * fails them before touching the drive (`EBADF` for a non-descriptor, `EINVAL` for a non-directory).
 */
const DRIVE_CALLS: Readonly<Record<string, readonly number[]>> = {
  fd_filestat_get: [ERRNO_BADF],
  fd_readdir: [ERRNO_BADF, ERRNO_INVAL],
  path_open: [ERRNO_INVAL], path_filestat_get: [ERRNO_INVAL], path_create_directory: [ERRNO_INVAL],
  path_remove_directory: [ERRNO_INVAL], path_unlink_file: [ERRNO_INVAL], path_readlink: [ERRNO_INVAL], path_rename: [ERRNO_INVAL],
}

/** Wrap an import object so calls outside the provable profile are recorded. */
function guardImports(imports: WebAssembly.Imports, violations: string[]): WebAssembly.Imports {
  const out: Record<string, Record<string, WebAssembly.ImportValue>> = {}
  for (const [module, fields] of Object.entries(imports)) {
    out[module] = {}
    for (const [field, value] of Object.entries(fields)) {
      if (typeof value !== 'function') { out[module][field] = value; continue }
      const fn = value as (...args: unknown[]) => unknown
      const allowed = PROVABLE_IMPORTS[module]?.has(field) === true
      const drive = module === 'wasi_snapshot_preview1' ? DRIVE_CALLS[field] : undefined
      out[module][field] = (...args: unknown[]) => {
        if (!allowed) violations.push(`${module}.${field}`)
        const result = fn(...args)
        if (drive !== undefined && !drive.includes(result as number)) violations.push(`${module}.${field}`)
        return result
      }
    }
  }
  return out
}

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)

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

function domainHash(domain: string, ...parts: Uint8Array[]): string {
  const name = utf8(domain)
  const prefix = new Uint8Array(4 + name.length + 1)
  new DataView(prefix.buffer).setUint32(0, name.length, false)
  prefix.set(name, 4)
  return bytesToHex(sha256Sync(concatBytes(prefix, ...parts)))
}

/** Mirror `executeWasiProcV3`'s input normalization for a run (not a quantum). */
export function normalizeWasiProcessInvocation(
  descriptor: Pick<WasiProcV3Descriptor, 'maxFuel' | 'maxMemoryBytes'>,
  inputs: JsonValue,
  options: { readonly toolEnv?: Readonly<Record<string, string>>; readonly salt?: Uint8Array } = {},
): WasiProcessInvocation {
  if (!isRecord(inputs)) throw new Error('WASI_PROCESS_INPUT_INVALID')
  if (isRecord(inputs.quantum)) throw new Error('WASI_PROCESS_QUANTUM_UNSUPPORTED')
  const salt = options.salt ?? new Uint8Array(32)
  if (salt.length !== 32) throw new Error('WASI_PROCESS_SALT_INVALID')
  const env: Record<string, string> = isRecord(inputs.env)
    ? Object.fromEntries(Object.entries(inputs.env).map(([k, v]) => [k, typeof v === 'string' ? v : JSON.stringify(v)]))
    : {}
  return {
    args: Array.isArray(inputs.args) ? inputs.args.map(String) : [],
    env: { ...(options.toolEnv ?? {}), ...env },
    cwd: typeof inputs.cwd === 'string' && inputs.cwd.startsWith('/') ? inputs.cwd : '/mnt',
    stdin: typeof inputs.stdinBase64 === 'string'
      ? base64ToBytes(inputs.stdinBase64)
      : typeof inputs.stdin === 'string' ? utf8(inputs.stdin) : new Uint8Array(0),
    timeMs: typeof inputs.timeMs === 'number' && Number.isSafeInteger(inputs.timeMs) ? inputs.timeMs : 0,
    intentId: typeof inputs.intentId === 'string' ? inputs.intentId : '0'.repeat(64),
    maxFuel: typeof inputs.maxFuel === 'number' && Number.isSafeInteger(inputs.maxFuel) && inputs.maxFuel > 0
      ? Math.min(inputs.maxFuel, descriptor.maxFuel)
      : descriptor.maxFuel,
    maxMemoryBytes: descriptor.maxMemoryBytes,
    salt,
  }
}

/** The sorted `K=V` environment the guest receives (`PWD` first set from `cwd`). */
export function wasiProcessEnvList(inv: WasiProcessInvocation): string[] {
  return Object.entries({ PWD: inv.cwd, ...inv.env })
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
}

export function wasiProcessPreStateDigest(inv: WasiProcessInvocation): string {
  const doc = stableJson({
    args: [...inv.args], cwd: inv.cwd, env: wasiProcessEnvList(inv), fds: WASI_PROCESS_IO_PROFILE,
    intentId: inv.intentId, maxFuel: inv.maxFuel, maxMemoryBytes: inv.maxMemoryBytes, timeMs: inv.timeMs,
  })
  return domainHash('chronolog-wasi-pre-state/v1', inv.salt, utf8(doc))
}

export function wasiProcessInputDigest(inv: WasiProcessInvocation): string {
  return domainHash('chronolog-wasi-input/v1', inv.salt, inv.stdin)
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
    if (!['fuel_exhausted', 'stack_exhausted', 'trapped', 'module_rejected'].includes(name)) throw new Error('WASI_PROCESS_OUTCOME_UNSUPPORTED')
    return { outcome: name as WasiProcessOutcome, exitCode: null }
  }
  if (isRecord(output) && typeof output.exitCode === 'number') return { outcome: 'exit', exitCode: output.exitCode }
  throw new Error('WASI_PROCESS_OUTPUT_INVALID')
}

/** The exact journal bytes (as text) both guests commit for this run. */
export function wasiProcessJournal(input: {
  readonly module: string
  readonly metered: string | null
  readonly invocation: WasiProcessInvocation
  readonly output: JsonValue
  readonly fuelUsed: number
}): string {
  const { outcome, exitCode } = outcomeOf(input.output)
  return `{"format":"${WASI_PROCESS_JOURNAL_FORMAT}","profile":"${WASI_PROC_V3_PROFILE}","io":"${WASI_PROCESS_IO_PROFILE}",` +
    `"module":"${input.module}","metered":${input.metered === null ? 'null' : `"${input.metered}"`},` +
    `"maxMemoryBytes":${input.invocation.maxMemoryBytes},` +
    `"preState":"${wasiProcessPreStateDigest(input.invocation)}","input":"${wasiProcessInputDigest(input.invocation)}",` +
    `"postState":"${wasiProcessPostStateDigest(input.output)}","outputs":"${wasiProcessOutputsDigest(input.output)}",` +
    `"outcome":"${outcome}","exitCode":${exitCode === null ? 'null' : exitCode},` +
    `"fuel":{"limit":${input.invocation.maxFuel},"used":${input.fuelUsed}}}`
}

const HEX64 = /^[0-9a-f]{64}$/u

/** Parse and strictly re-serialize a journal; any deviation from the canonical text rejects. */
export function parseWasiProcessJournal(bytes: Uint8Array | string): WasiProcessStatement {
  const text = typeof bytes === 'string' ? bytes : new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  const raw = JSON.parse(text) as Record<string, unknown>
  const fuel = raw.fuel as Record<string, unknown> | undefined
  const ok = raw.format === WASI_PROCESS_JOURNAL_FORMAT && raw.profile === WASI_PROC_V3_PROFILE && raw.io === WASI_PROCESS_IO_PROFILE &&
    typeof raw.module === 'string' && /^cas:sha256-[0-9a-f]{64}$/u.test(raw.module) &&
    (raw.metered === null || (typeof raw.metered === 'string' && HEX64.test(raw.metered))) &&
    Number.isSafeInteger(raw.maxMemoryBytes) &&
    ['preState', 'input', 'postState', 'outputs'].every(k => typeof raw[k] === 'string' && HEX64.test(raw[k] as string)) &&
    ['exit', 'fuel_exhausted', 'stack_exhausted', 'trapped', 'module_rejected'].includes(raw.outcome as string) &&
    (raw.outcome === 'exit' ? Number.isSafeInteger(raw.exitCode) : raw.exitCode === null) &&
    isRecord(fuel) && Number.isSafeInteger(fuel.limit) && Number.isSafeInteger(fuel.used)
  if (!ok) throw new Error('WASI_PROCESS_JOURNAL_INVALID')
  const statement = raw as unknown as WasiProcessStatement
  const canonical = `{"format":"${statement.format}","profile":"${statement.profile}","io":"${statement.io}","module":"${statement.module}",` +
    `"metered":${statement.metered === null ? 'null' : `"${statement.metered}"`},"maxMemoryBytes":${statement.maxMemoryBytes},` +
    `"preState":"${statement.preState}","input":"${statement.input}","postState":"${statement.postState}","outputs":"${statement.outputs}",` +
    `"outcome":"${statement.outcome}","exitCode":${statement.exitCode === null ? 'null' : statement.exitCode},` +
    `"fuel":{"limit":${statement.fuel.limit},"used":${statement.fuel.used}}}`
  if (canonical !== text) throw new Error('WASI_PROCESS_JOURNAL_NOT_CANONICAL')
  return statement
}

export interface WasiProcessRun {
  /** The runtime's own result; `null` output when the runtime raised a guest trap. */
  readonly output: JsonValue
  readonly reads: WasiProcV3Reads
  readonly statement: WasiProcessStatement
  readonly journal: string
  readonly invocation: WasiProcessInvocation
}

/**
 * Run a process with the ordinary runtime and compute the statement a proof of this run must
 * commit. `descriptor.program` must name the `.wasm` blob itself (resolve package entries first).
 * Throws `WASI_PROCESS_NOT_PROVABLE` when the run read state outside the `stdio/v1` profile.
 */
export async function runWasiProcessForProof(
  options: Omit<ExecuteWasiProcV3Options, 'jetRegistry' | 'auditMode' | 'drvHash'> & { readonly salt?: Uint8Array },
): Promise<WasiProcessRun> {
  const { descriptor, inputs } = options
  if (descriptor.exceptions !== undefined) throw new Error('WASI_PROCESS_NOT_PROVABLE:exceptions')
  const invocation = normalizeWasiProcessInvocation(descriptor, inputs, options.salt === undefined ? {} : { salt: options.salt })
  const programHash = parseCasRef(descriptor.program)
  const captured: { bytes?: Uint8Array; fuel?: WebAssembly.Global; instances: number; violations: string[] } = { instances: 0, violations: [] }
  const registry = new JetRegistry({ auditSampleRate: 0 })
  registry.register<WasiProcV3JetInput, undefined, unknown>({
    jetId: 'wasi-process-proof-capture',
    version: '1.0.0',
    programHash,
    profileId: WASI_PROC_V3_PROFILE,
    async invoke(input) {
      const value = await input.runWithEngine((bytes, imports) => {
        const instance = new WebAssembly.Instance(new WebAssembly.Module(bytes as Uint8Array<ArrayBuffer>), guardImports(imports, captured.violations))
        captured.instances++
        captured.bytes = bytes
        captured.fuel = instance.exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
        return instance
      })
      return { value, usage: ZERO_USAGE, maxCallDepth: 0 }
    },
  })
  let result: { readonly output: JsonValue; readonly reads: WasiProcV3Reads }
  try {
    result = await executeWasiProcV3({ ...options, jetRegistry: registry })
  } catch (error) {
    // The default profile surfaces a guest trap as the engine's RuntimeError.
    if (!(error instanceof WebAssembly.RuntimeError) || captured.fuel === undefined) throw error
    result = { output: { rejected: 'wasi:trapped' }, reads: { entries: {}, dirs: {}, log: [], pure: false } }
  }
  if (captured.instances > 1) throw new Error('WASI_PROCESS_NOT_PROVABLE:spawn')
  if (captured.violations.length > 0) throw new Error(`WASI_PROCESS_NOT_PROVABLE:${captured.violations[0]!}`)
  const out = result.output as unknown as Partial<WasiProcV3Output> & { rejected?: string }
  if (out.rejected === undefined && (!result.reads.pure || (out.commands?.length ?? 0) > 0 || Object.keys(out.writes ?? {}).length > 0 || out.cwd !== undefined)) {
    throw new Error('WASI_PROCESS_NOT_PROVABLE:state')
  }
  const metered = captured.bytes === undefined ? null : bytesToHex(sha256Sync(captured.bytes))
  const fuelUsed = out.rejected === 'wasi:fuel_exhausted' ? invocation.maxFuel
    : out.rejected === 'wasi:module_rejected' ? 0
      : invocation.maxFuel - Number(captured.fuel!.value as bigint)
  const journal = wasiProcessJournal({ module: descriptor.program, metered, invocation, output: result.output, fuelUsed })
  return { output: result.output, reads: result.reads, statement: parseWasiProcessJournal(journal), journal, invocation }
}

/** `hexToBytes` re-export for callers building salts from hex. */
export const wasiProcessSaltFromHex = (hex: string): Uint8Array => {
  if (!HEX64.test(hex)) throw new Error('WASI_PROCESS_SALT_INVALID')
  return hexToBytes(hex)
}

/** A self-contained process proof: the statement, the receipt and, optionally, the output. */
export const WASI_PROCESS_PROOF_FORMAT = 'chronolog-wasi-process-proof/v1' as const

export interface WasiProcessJetBuild {
  readonly format: 'chronolog-wasi-jet-build/v1'
  readonly module: string
  readonly metered: string
  readonly maxMemoryBytes: number
  /** `sha256:` digest of the translator inputs (wasm2c, clang, runtime, flags). */
  readonly translator: string
  readonly imageId: string
}

export interface WasiProcessProof {
  readonly format: typeof WASI_PROCESS_PROOF_FORMAT
  /** The journal text, byte for byte. */
  readonly journal: string
  readonly proof: {
    readonly profile: 'risc0-wasi/v1'
    readonly engine: 'reference' | 'jet'
    /** RISC Zero image id (hex digest). A claim: verifiers pick the image they trust. */
    readonly image: string
    /** Base64 of the bincode succinct receipt. */
    readonly receipt: string
    readonly jet?: WasiProcessJetBuild
  }
  /** The disclosed runtime output, as the exact stable JSON text the journal's `outputs` digests. */
  readonly outputJson?: string
}

export interface WasiProcessExpectation {
  readonly module?: string
  readonly invocation?: WasiProcessInvocation
  readonly output?: JsonValue
}

/**
 * Accept a process proof in place of a replay: the receipt verifies (reference image through
 * the pinned verifier; a jet only through `verifyJet`, which must check the build record), and
 * the statement names the expected module, pre-state, input and output.
 */
export function verifyWasiProcessProof(
  proof: WasiProcessProof,
  options: {
    readonly verifyReference: (input: { readonly receipt: Uint8Array; readonly journal: Uint8Array }) => void
    readonly verifyJet?: (input: { readonly receipt: Uint8Array; readonly journal: Uint8Array; readonly jet: WasiProcessJetBuild }) => void
    readonly expect?: WasiProcessExpectation
  },
): WasiProcessStatement {
  if (proof.format !== WASI_PROCESS_PROOF_FORMAT || proof.proof?.profile !== 'risc0-wasi/v1') throw new Error('WASI_PROCESS_PROOF_FORMAT')
  const statement = parseWasiProcessJournal(proof.journal)
  const input = { receipt: base64ToBytes(proof.proof.receipt), journal: utf8(proof.journal) }
  if (proof.proof.engine === 'reference') options.verifyReference(input)
  else if (proof.proof.engine === 'jet') {
    const jet = proof.proof.jet
    if (jet === undefined || options.verifyJet === undefined) throw new Error('WASI_PROCESS_JET_UNTRUSTED')
    if (jet.format !== 'chronolog-wasi-jet-build/v1' || jet.module !== statement.module || jet.metered !== statement.metered ||
      jet.maxMemoryBytes !== statement.maxMemoryBytes || jet.imageId !== proof.proof.image) throw new Error('WASI_PROCESS_JET_MISMATCH')
    options.verifyJet({ ...input, jet })
  } else throw new Error('WASI_PROCESS_PROOF_FORMAT')
  const expect = options.expect ?? {}
  if (expect.module !== undefined && expect.module !== statement.module) throw new Error('WASI_PROCESS_MODULE_MISMATCH')
  if (expect.invocation !== undefined) {
    if (statement.preState !== wasiProcessPreStateDigest(expect.invocation) || statement.input !== wasiProcessInputDigest(expect.invocation) ||
      statement.fuel.limit !== expect.invocation.maxFuel || statement.maxMemoryBytes !== expect.invocation.maxMemoryBytes) throw new Error('WASI_PROCESS_INVOCATION_MISMATCH')
  }
  if (proof.outputJson !== undefined) {
    if (domainHash('chronolog-wasi-outputs/v1', utf8(proof.outputJson)) !== statement.outputs) throw new Error('WASI_PROCESS_OUTPUT_MISMATCH')
    if (wasiProcessPostStateDigest(JSON.parse(proof.outputJson) as JsonValue) !== statement.postState) throw new Error('WASI_PROCESS_OUTPUT_MISMATCH')
  }
  if (expect.output !== undefined && (wasiProcessOutputsDigest(expect.output) !== statement.outputs || wasiProcessPostStateDigest(expect.output) !== statement.postState)) {
    throw new Error('WASI_PROCESS_OUTPUT_MISMATCH')
  }
  return statement
}
