import { bytesToHex, concatBytes, setOwn, sha256Sync, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import type { ChronologProgramLimits } from '@chronolog/records'
import { WASI_PROC_V3_PROFILE, type WasiProcV3Descriptor, type WasiProcV3Reads } from './wasi-proc-v3.js'
import { WASI_PACKAGE_NAME_RE } from './wasi-ext.js'
import { WASM_RULES_VERSION } from './wasm-rules.js'

/**
 * Statements for `wasi-proc-v3` process proofs (`proofs/wasi`, docs/WASI_PROCESS_PROOFS.md).
 *
 * A receipt proves that the metered module named by `module` ran from `preState` on `input`,
 * observed exactly the read set whose digest is `reads` (drive entries and listings, log and
 * SQL answers, account lookups) and produced the runtime output whose digest is `outputs`, using
 * `fuel.used` of `fuel.limit`. Child processes (`posix_spawn` with pipes, `chronolog_proc.spawn`)
 * run inside the same proof. Both proving engines commit this exact journal; this module
 * recomputes it from an ordinary `executeWasiProcV3` run. A run with a salt commits a sealed journal
 * instead (`wasi-process-sealed.ts`).
 */
export const WASI_PROCESS_JOURNAL_FORMAT = 'chronolog-wasi-process-run/v3' as const
/** The provable host profile: drive, `/tmp`, devices, pipes, children, staged writes and recorded reads. */
export const WASI_PROCESS_IO_PROFILE = 'posix/v1' as const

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
export function limitsDoc(l: ChronologProgramLimits | undefined): ChronologProgramLimits | undefined {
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
  /** Zero for a public run. Any other 32 bytes make the journal a sealed one; whoever knows them can open all of it. */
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

export const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object' && !Array.isArray(v)
export const jsCompare = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)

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

export function domainHashBytes(domain: string, ...parts: Uint8Array[]): Uint8Array {
  const name = utf8(domain)
  const prefix = new Uint8Array(4 + name.length + 1)
  new DataView(prefix.buffer).setUint32(0, name.length, false)
  prefix.set(name, 4)
  return sha256Sync(concatBytes(prefix, ...parts))
}

export function domainHash(domain: string, ...parts: Uint8Array[]): string {
  return bytesToHex(domainHashBytes(domain, ...parts))
}

const PKG_NAME_RE = WASI_PACKAGE_NAME_RE
export const CAS_REF_RE = /^cas:sha256-[0-9a-f]{64}$/u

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

/** The programs a run may start, as statements name them. */
export function executablesDoc(inv: Pick<WasiProcessInvocation, 'executables'>): JsonValue {
  return [...inv.executables]
    .sort((a, b) => jsCompare(a.package, b.package) || jsCompare(a.bin, b.bin))
    .map(e => {
      // Limits enter the pre-state only when a package sets them: other runs commit what they did.
      const limits = limitsDoc(e.limits)
      return { bin: e.bin, env: { ...e.env }, ...(limits === undefined ? {} : { limits: { ...limits } }), module: e.module, package: e.package }
    })
}

export function wasiProcessPreStateDigest(inv: WasiProcessInvocation): string {
  const programLimits = limitsDoc(inv.programLimits)
  const doc = stableJson({
    args: [...inv.args], cwd: inv.cwd, env: wasiProcessEnvList(inv), executables: executablesDoc(inv), intentId: inv.intentId, io: WASI_PROCESS_IO_PROFILE,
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

export function readsJson(reads: WasiProcV3Reads): JsonValue {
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

export function outcomeOf(output: JsonValue): { readonly outcome: WasiProcessOutcome; readonly exitCode: number | null } {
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

export const HEX64 = /^[0-9a-f]{64}$/u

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
