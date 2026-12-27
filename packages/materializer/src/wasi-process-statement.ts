import { concatBytes, decodeUtf8, hexToBytes, PROCESS_RULES, readOutcome, runArgs, runEnvironment, runFuel, runLimits, runOutcome, setOwn, utf8, type RunField } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, computeBlobDagHash, parseCasRef, type ChronologProgramLimits } from '@chronolog/records'
import type { WasiProcV3Descriptor, WasiProcV3Reads } from './wasi-proc-v3.js'
import { WASI_PACKAGE_NAME_RE } from './wasi-ext.js'

/**
 * How a `wasi-proc-v3` run is stated (docs/RUN_STATEMENT.md, docs/WASI_PROCESS_PROOFS.md): the bytes of its 16 fields, from an ordinary `executeWasiProcV3` run, and the
 * way back from open fields to what the runtime returns. `proofs/system/core/src/statement.rs` has the same for the guests. Child processes run inside the same run.
 */
export type WasiProcessOutcome = 'exit' | 'fuel_exhausted' | 'stack_exhausted' | 'trapped' | 'module_rejected' | 'deadlock'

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
  /** Zero for a public run. Any other 32 bytes hide all fields; whoever knows them can open all of them. */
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

/** A proof that a run took: by which image, and the SHA-256 of its journal. */
export interface GivenProof { readonly image: Uint8Array; readonly journalSha256: Uint8Array }

/** `grants`: stable JSON of what is not as it is without, empty if nothing is. */
function grants(inv: WasiProcessInvocation): Uint8Array {
  // A program of no package that the run has can't be started
  const packages = new Set(Object.values(inv.packages))
  const executables = inv.executables.filter(e => packages.has(e.package))
    .sort((a, b) => jsCompare(a.package, b.package) || jsCompare(a.bin, b.bin))
    .map(e => {
      const limits = limitsDoc(e.limits)
      return { bin: e.bin, env: { ...e.env }, ...(limits === undefined ? {} : { limits: { ...limits } }), module: e.module, package: e.package }
    })
  const programLimits = limitsDoc(inv.programLimits)
  return some({
    ...(executables.length === 0 ? {} : { executables }),
    ...(packages.size === 0 ? {} : { packages: { ...inv.packages } }),
    ...(inv.packageInodes ? { packageInodes: true } : {}),
    ...(inv.processes === undefined ? {} : { processes: inv.processes }),
    ...(programLimits === undefined ? {} : { programLimits: { ...programLimits } }),
    ...(inv.queriesLog ? { queriesLog: true } : {}),
    ...(inv.writes.length === 0 ? {} : { writes: [...new Set(inv.writes)].sort(jsCompare) }),
  })
}
const some = (doc: Record<string, JsonValue>): Uint8Array => Object.keys(doc).length === 0 ? new Uint8Array() : utf8(stableJson(doc))

type QuestionField = 'program' | 'rules' | 'args' | 'input' | 'environment' | 'grants' | 'limits' | 'place'
/** The fields of the question: whoever adopts an answer makes them from what they asked themselves. */
export function wasiProcessQuestion(module: string, inv: WasiProcessInvocation, place: Uint8Array): Record<QuestionField, Uint8Array> {
  const variables = { PWD: inv.cwd, ...inv.env }
  let args: Uint8Array, environment: Uint8Array
  try {
    args = runArgs(inv.args)
    environment = runEnvironment(inv.timeMs, inv.intentId, inv.cwd, variables)
  } catch (error) { throw new Error('WASI_PROCESS_NOT_PROVABLE:unstated', { cause: error }) }
  return { program: hexToBytes(parseCasRef(module)), rules: utf8(PROCESS_RULES), args, input: inv.stdin, environment, grants: grants(inv), limits: runLimits(inv.maxFuel, inv.maxMemoryBytes), place }
}

const STREAMS = ['stdout', 'stderr'] as const
export type WasiProcessStreams = Partial<Readonly<Record<typeof STREAMS[number], Uint8Array>>>

/** All fields of a run. One that did not exit has no streams and no effects. */
export function wasiProcessFields(run: {
  readonly module: string
  readonly invocation: WasiProcessInvocation
  readonly place?: Uint8Array
  readonly reads: WasiProcV3Reads
  readonly output: JsonValue
  readonly fuelUsed: number
  readonly given?: readonly GivenProof[]
  /** What the output names by reference of these. */
  readonly streams?: WasiProcessStreams
}): Readonly<Record<RunField, Uint8Array>> {
  const { outcome, exitCode } = outcomeOf(run.output)
  const out = outcome === 'exit' && isRecord(run.output) ? run.output as Record<string, JsonValue> : {}
  const signal = typeof out.signal === 'number' ? out.signal : 0, usage = isRecord(out.usage) ? out.usage.wasmOps : 0
  const byReference = STREAMS.filter(name => out[`${name}Ref`] !== undefined)
  const stream = (name: typeof STREAMS[number]): Uint8Array => {
    if (!byReference.includes(name)) return utf8(typeof out[name] === 'string' ? out[name] : '')
    const bytes = run.streams?.[name]
    if (bytes === undefined || casRef(computeBlobDagHash(bytes)) !== out[`${name}Ref`]) throw new Error('WASI_PROCESS_OUTPUT_INVALID')
    return bytes
  }
  return {
    ...wasiProcessQuestion(run.module, run.invocation, run.place ?? new Uint8Array()),
    outcome: runOutcome(signal === 0 ? outcome : 'signal', exitCode ?? 0, signal),
    stdout: stream('stdout'),
    stderr: stream('stderr'),
    effects: some({
      ...(byReference.length > 0 ? { byReference } : {}),
      ...(Array.isArray(out.commands) && out.commands.length > 0 ? { commands: out.commands } : {}),
      ...(typeof out.cwd === 'string' ? { cwd: out.cwd } : {}),
      ...(isRecord(out.writes) && Object.keys(out.writes).length > 0 ? { writes: out.writes } : {}),
    }),
    reads: run.reads.pure ? new Uint8Array() : utf8(stableJson({
      entries: run.reads.entries, dirs: run.reads.dirs, log: run.reads.log as unknown as JsonValue,
      ...(run.reads.users === undefined || Object.keys(run.reads.users).length === 0 ? {} : { users: run.reads.users }),
      ...(run.reads.mountedDrive === undefined ? {} : { mountedDrive: run.reads.mountedDrive }),
    })),
    state: new Uint8Array(),
    fuel: runFuel(run.fuelUsed, typeof usage === 'number' ? usage : 0),
    given: concatBytes(...(run.given ?? []).flatMap(g => [g.image, g.journalSha256])),
  }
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

export type OpenFields = Readonly<Partial<Record<RunField, Uint8Array>>>
const shown = (open: OpenFields, field: RunField): Uint8Array => {
  const bytes = open[field]
  if (bytes === undefined) throw new Error(`WASI_PROCESS_FIELD_CLOSED:${field}`)
  return bytes
}
const u64At = (bytes: Uint8Array, at: number): number => Number(new DataView(bytes.buffer, bytes.byteOffset, bytes.length).getBigUint64(at, true))
const record = (bytes: Uint8Array): Record<string, JsonValue> => bytes.length === 0 ? {} : JSON.parse(decodeUtf8(bytes)) as Record<string, JsonValue>

/** What a run took, from its open `fuel`. */
export function wasiProcessFuel(open: OpenFields): { readonly used: number; readonly instructions: number } {
  const fuel = shown(open, 'fuel')
  return { used: u64At(fuel, 0), instructions: u64At(fuel, 8) }
}
/** The runtime's output of a run whose answer is open, as the run itself returned it. */
export function wasiProcessOutput(open: OpenFields): JsonValue {
  const read = readOutcome(shown(open, 'outcome'))
  if (read === null) throw new Error('WASI_PROCESS_OUTCOME_INVALID')
  const { slice, end, code, signal } = read
  // It says how a part of a job ended, from whatever state that part began. Even a refusal would be an answer
  if (slice) throw new Error(`WASI_PROCESS_SLICE:${end}`)
  if (end !== 'exit' && end !== 'signal') return { rejected: `wasi:${end}` }
  const effects = record(shown(open, 'effects')), byReference = Array.isArray(effects.byReference) ? effects.byReference : []
  const stream = (name: typeof STREAMS[number]): Record<string, JsonValue> => byReference.includes(name)
    ? { [name]: '', [`${name}Ref`]: casRef(computeBlobDagHash(shown(open, name))) } : { [name]: decodeUtf8(shown(open, name)) }
  return {
<<<<<<< ours
    exitCode: new DataView(outcome.buffer, outcome.byteOffset, outcome.length).getInt32(1, true), ...(end === 'signal' ? { signal: outcome[5]! } : {}),
    ...stream('stdout'), ...stream('stderr'), ...(effects.cwd === undefined ? {} : { cwd: effects.cwd }),
=======
    exitCode: code, ...(end === 'signal' ? { signal } : {}),
    stdout: decodeUtf8(shown(open, 'stdout')), stderr: decodeUtf8(shown(open, 'stderr')), ...(effects.cwd === undefined ? {} : { cwd: effects.cwd }),
>>>>>>> theirs
    commands: effects.commands ?? [], writes: effects.writes ?? {},
    usage: { wasmOps: wasiProcessFuel(open).instructions, jsTicks: 0, sqlSteps: 0, pageReads: 0, pageWrites: 0, casBytes: 0, bytesHashed: 0, sigVerifies: 0 },
  }
}
/** The streams that the output of an open run names by reference: they stand in the run. */
export function wasiProcessStreams(open: OpenFields): WasiProcessStreams {
  const { byReference } = record(shown(open, 'effects'))
  return Object.fromEntries(STREAMS.filter(name => Array.isArray(byReference) && byReference.includes(name)).map(name => [name, shown(open, name)]))
}
/** The content that an output's drive commands name, which is not in the run: whoever applies them has to get it. */
export function wasiProcessContent(output: JsonValue): readonly string[] {
  const refs = new Set<string>()
  for (const c of isRecord(output) && Array.isArray(output.commands) ? output.commands : []) {
    if (!isRecord(c) || !isRecord(c.arguments)) continue
    for (const name of ['casRef', 'pageRoot', 'tree', 'paths', 'list']) if (typeof c.arguments[name] === 'string') refs.add(c.arguments[name])
  }
  return [...refs]
}
/** The read set of a run whose `reads` is open. */
export function wasiProcessReads(open: OpenFields): WasiProcV3Reads {
  const bytes = shown(open, 'reads')
  return bytes.length === 0 ? { entries: {}, dirs: {}, log: [], pure: true } : { ...record(bytes), pure: false } as unknown as WasiProcV3Reads
}

export const HEX64 = /^[0-9a-f]{64}$/u
