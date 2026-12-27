import { isModuleRejection, WASM_TOO_COMPLEX_REJECTION } from './wasm-compile-budget.js'
import { startsWithFloat } from './wasm-call-types.js'
import { isDynamicMain } from './wasm-dynamic-linking.js'
import { bytesToBase64, bytesToHex, compileAsyncFirst, decodeUtf8, hexToBytes, instantiateWasm, runJournal, sha256Sync, stateRun, utf8, WasmModuleCache, type RunField, type StatedRun } from '@chronolog/canonical'
import { JetRegistry, ZERO_USAGE } from '@chronolog/kernel'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { getProllyEntrySync } from '@chronolog/prolly/sync'
import { casRef, computeBlobDagHash, contentResourceHashes, parseCasRef, readBlobDag, type CasNode, type CasPartition, type ChronologProgramLimits, type ContentAddressedStore } from '@chronolog/records'
import { WASI_PROCESS_REFERENCE_IMAGE_ID } from './wasi-process-proof-artifact.js'
import { PendingWasmCompileError } from './sandbox-errors.js'
import {
  executeWasiProcV3, wasiProcV3Packages, wasiProcV3Stdin, WASI_PROC_V3_PROFILE,
  type ExecuteWasiProcV3Options, type ProcTopicQueryFn, type WasiProcV3JetInput, type WasiProcV3Reads,
} from './wasi-proc-v3.js'
import { wasiProcUsers } from './wasi-proc-v3-users.js'
import { getCommittedVfsChildren, INVALID_READ, TOPIC_ANSWER_LIMITS, topicQueryKey, wasiDriveRoot, type VfsEntry } from './wasi-proc-v3-vfs.js'
import { hasWasmExceptions, lowerWasmExceptions, WASM_EXCEPTION_LOWERING } from './wasm-exception-lowering.js'
import { hasWasmThreads, lowerWasmThreads, WASM_THREADS_LOWERING } from './wasm-threads-lowering.js'
import { WASM_FUEL_GLOBAL_EXPORT } from './wasm-sandbox.js'
import { HEX64, isRecord, jsCompare, limitsDoc, normalizeWasiProcessInvocation, wasiProcessContent, wasiProcessFields, type WasiProcessExecutable, type WasiProcessInvocation, type WasiProcessStreams } from './wasi-process-statement.js'

/** Runs a process as a proof of it has to: the statement of the run, and the witness for the guest. */

export const WASI_PROCESS_INPUT_FORMAT = 'chronolog-wasi-proof-input/v4' as const

/** What a proof can name as the lowering of a program: of its exceptions, of its threads, or of the first and then the others. */
export const LOWERINGS: ReadonlySet<string> = new Set([WASM_EXCEPTION_LOWERING, WASM_THREADS_LOWERING, `${WASM_EXCEPTION_LOWERING}+${WASM_THREADS_LOWERING}`])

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
  const dynamic = isDynamicMain(bytes)
  if (throwsOrCatches || dynamic) by(WASM_EXCEPTION_LOWERING, b => lowerWasmExceptions(b, dynamic ? 'main' : 'static'), 'exceptions')
  if (threads) by(WASM_THREADS_LOWERING, lowerWasmThreads, 'threads')
  return lowerings.length === 0 ? { bytes } : { bytes, lowering: lowerings.join('+') }
}

/** Imports the `posix/v1` host refuses; any call makes a run unprovable. `zk_verify` has rules of its own (`proofChecked`). */
const UNPROVABLE_IMPORTS: Readonly<Record<string, ReadonlySet<string>>> = {
  chronolog_proc: new Set(['deflate_raw', 'inflate_raw']),
}

interface ImportWatch {
  /** Host calls in progress: a child instance is created inside its parent's call. */
  active: number
  violations: string[]
  /** The run has POSIX processes: how deep the jobs it starts inside its own calls nest depends on frames that no guest has. */
  posix?: boolean
  /** The other proofs that the run found to hold, once each, in the order of first use. */
  readonly proofs: Map<string, WasiProcessInnerProof>
}

/** Wrap an import object to track host-call nesting and record calls outside the provable profile. */
function guardImports(imports: WebAssembly.Imports, watch: ImportWatch): WebAssembly.Imports {
  const out: Record<string, Record<string, WebAssembly.ImportValue>> = {}
  for (const [module, fields] of Object.entries(imports)) {
    out[module] = {}
    for (const [field, value] of Object.entries(fields)) {
      if (typeof value !== 'function') { out[module][field] = value; continue }
      const fn = value as (...args: unknown[]) => unknown
      const refused = UNPROVABLE_IMPORTS[module]?.has(field) === true || watch.posix === true && module === 'chronolog_proc' && field === 'spawn'
      out[module][field] = (...args: unknown[]) => {
        if (refused) watch.violations.push(`${module}.${field}`)
        watch.active++
        try { return fn(...args) } finally { watch.active-- }
      }
    }
  }
  return out
}

// --- Running for a proof, and the guest witness -------------------------------------------

/** A proof that a run took. The prover makes it a part of the run's own, so nobody else needs it. */
export interface WasiProcessInnerProof {
  readonly receiptBase64: string
  readonly journalHex: string
  readonly imageHex: string
}

/** Everything the guest is given (`chronolog-wasi-proof-input/v4`). */
export interface WasiProcessProofInput {
  readonly format: typeof WASI_PROCESS_INPUT_FORMAT
  /** A module as a path the prover resolves, or `base64:<bytes>`. */
  readonly module: string
  readonly args: readonly string[]
  readonly env: Readonly<Record<string, string>>
  readonly stdinBase64: string
  readonly timeMs: number
  readonly intentId: string
  readonly maxFuel: number
  readonly maxMemoryBytes: number
  readonly saltHex: string
  /** What the run is for: the bytes of `place`. */
  readonly placeHex: string
  /** The reference image, by which the run takes other proofs. Zero for a public run that took none. */
  readonly byHex: string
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
  /** The other proofs that the run took, in the order it did, once each. The guest isn't given them: the prover resolves its assumptions with them. */
  readonly proofs?: readonly WasiProcessInnerProof[]
}

export interface WasiProcessRun {
  /** The runtime's own result; a guest trap surfaces as `{ rejected: 'wasi:trapped' }`. */
  readonly output: JsonValue
  /** What stdout and stderr hold where the output names them by reference. */
  readonly streams: WasiProcessStreams
  /** The content that the run made and its output names, but for stdout and stderr. The run doesn't show it: whoever takes the output needs it too. */
  readonly made: readonly string[]
  /** The read set the runtime reports (empty for a rejection). */
  readonly reads: WasiProcV3Reads
  /** The read set the run observed, for every outcome: what is stated. */
  readonly observed: WasiProcV3Reads
  /** What the run took in all. */
  readonly fuelUsed: number
  /** The module that a proof is about (`wasiProcessProofModule`), as a blob DAG root. */
  readonly module: string
  /** The bytes of every field, and the run's name over them. Of a hidden run only its owner has these. */
  readonly fields: Readonly<Record<RunField, Uint8Array>>
  readonly stated: StatedRun
  /** What a proof of the run shows. */
  readonly journal: Uint8Array
  readonly invocation: WasiProcessInvocation
  /** The guest witness. Modules are named by `moduleName` (default: inline base64). */
  readonly input: WasiProcessProofInput
}

const EMPTY_READS: WasiProcV3Reads = { entries: {}, dirs: {}, log: [], pure: true }

function entryWitness(raw: Uint8Array): JsonValue {
  const e = JSON.parse(decodeUtf8(raw)) as VfsEntry & Record<string, unknown>
  if (!isRecord(e) || !['file', 'dir', 'symlink'].includes(e.kind)) throw new Error('WASI_PROCESS_NOT_PROVABLE:drive_entry')
  if (e.mtimeNs !== undefined && typeof e.mtimeNs !== 'string') throw new Error('WASI_PROCESS_NOT_PROVABLE:drive_entry')
  const out: Record<string, JsonValue> = { kind: e.kind }
  for (const k of ['ino', 'version', 'mode', 'size', 'pageSize', 'updatedAtMs'] as const) {
    const v = e[k]
    if (v === undefined || v === null) continue
    if (!Number.isSafeInteger(v)) throw new Error('WASI_PROCESS_NOT_PROVABLE:drive_entry')
    out[k] = v
  }
  for (const k of ['pageRoot', ...(e.pageRoot ? [] : ['ref'] as const), 'target', 'mtimeNs'] as const) {
    const v = e[k]
    if (v === undefined || v === null) continue
    if (typeof v !== 'string') throw new Error('WASI_PROCESS_NOT_PROVABLE:drive_entry')
    out[k] = v
  }
  return out
}

/**
 * Run a process with the ordinary runtime and state it as a proof of this run must, with the
 * witness the guest opens. Throws `WASI_PROCESS_NOT_PROVABLE` when the run used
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

/** `cas` as a run reads from it, which notes in `seen` each node that it gives, and in `made` the hash of each that the run puts there. */
function noting(cas: ContentAddressedStore, seen: Map<string, CasNode>, made?: Set<string>): ContentAddressedStore {
  const calls = new Map<PropertyKey, unknown>()
  return new Proxy(cas, {
    get(target, key) {
      const value: unknown = Reflect.get(target, key, target)
      if (typeof value !== 'function') return value
      let call = calls.get(key)
      if (call === undefined) {
        const own = (...args: unknown[]): unknown => Reflect.apply(value, target, args)
        call = key === 'putSync' ? (...args: unknown[]) => { const hash = own(...args) as string; made?.add(hash); return hash }
          : key !== 'getSync' && key !== 'getSyncView' ? own : (hash: string, ...rest: unknown[]) => {
          const node = own(hash, ...rest) as CasNode | null
          if (node !== null) seen.set(hash, node)
          return node
        }
        calls.set(key, call)
      }
      return call
    },
  })
}

export async function runWasiProcessForProof(
  options: Omit<ExecuteWasiProcV3Options, 'jetRegistry' | 'auditMode' | 'drvHash' | 'observer'> & {
    /** 32 random bytes, new for each run, to hide it. */
    readonly salt?: Uint8Array
    /** What the run is for, in the bytes that whoever checks a proof of it expects. Default: nothing. */
    readonly place?: Uint8Array
    /** The image by which the run takes other proofs (default: the pinned one). Only fixtures name another, so that they outlive it. */
    readonly by?: Uint8Array
    /** How the witness names a module (default `base64:`). */
    readonly moduleName?: (ref: string, bytes: Uint8Array) => string
    /** The run is for an SP1 guest: the other proofs that it takes are SP1's, and not RISC Zero's. */
    readonly allowSp1HostImports?: boolean
  },
): Promise<WasiProcessRun> {
  const { descriptor, inputs, cas, context } = options
  const partition: CasPartition = options.partition
  if (descriptor.processes !== undefined && descriptor.processes !== 'posix-processes-v1') throw new Error('WASI_PROCESS_NOT_PROVABLE:processes')
  const hidden = options.salt !== undefined && options.salt.some(b => b !== 0), place = options.place ?? new Uint8Array()
  const reference = options.by ?? hexToBytes(WASI_PROCESS_REFERENCE_IMAGE_ID)
  if (reference.length !== 32) throw new Error('WASI_PROCESS_REFERENCE_INVALID')
  // SP1 proofs do not hide.
  if (hidden && options.allowSp1HostImports === true) throw new Error('WASI_PROCESS_NOT_PROVABLE:hidden_sp1')
  const name = options.moduleName ?? ((_ref: string, bytes: Uint8Array) => `base64:${bytesToBase64(bytes)}`)
  const captured: { bytes: Uint8Array | undefined; fuel: WebAssembly.Global | undefined; fuelRemaining: number | undefined } & ImportWatch = {
    bytes: undefined, fuel: undefined, fuelRemaining: undefined, active: 0, violations: [],
    proofs: new Map<string, WasiProcessInnerProof>(),
    posix: descriptor.processes !== undefined,
  }
  const programs = new Map<string, {
    ref: string; bin: string; wasmHash: string; bytes: Uint8Array; toolEnv: Readonly<Record<string, string>>; limits?: ChronologProgramLimits
  }>()
  const args0 = isRecord(inputs) && Array.isArray(inputs.args) && inputs.args.length > 0 ? String(inputs.args[0]) : ''
  let rootKey = `${descriptor.program}\0${args0}`, asked = inputs
  /** What the run started or wanted to start after its own program. */
  const started = new Set<string>()
  let observed: WasiProcV3Reads = EMPTY_READS
  const opened = new Map<string, CasNode>(), got = new Map<string, CasNode>(), made = new Set<string>()
  const answers = new Map<string, JsonValue>()
  const queryTopic: ProcTopicQueryFn | undefined = options.queryTopic === undefined ? undefined : async (topic, query) => {
    const ans = await options.queryTopic!(topic, query)
    answers.set(topicQueryKey(topic, query), ans)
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
        if (root) captured.violations.length = 0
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
    captured.proofs.clear()
    opened.clear()
    got.clear()
    made.clear()
    return executeWasiProcV3({
      ...options, ...(queryTopic === undefined ? {} : { queryTopic }), jetRegistry: registry,
      observer: {
        reads: reads => { observed = reads },
        filesFrom: files => noting(files, opened),
        contentFrom: content => noting(content, got, made),
        command: ({ ref, bin, args }) => {
          programs.delete(rootKey)
          rootKey = `${ref}\0${bin ?? ''}`
          asked = { ...inputs as Record<string, JsonValue>, args: [...args] }
        },
        noProgram: ref => {
          started.add(ref)
          const hash = parseCasRef(ref), node = cas.getSyncView(hash, partition)
          if (node !== null) opened.set(hash, node)
        },
        program: p => { const key = `${p.ref}\0${p.bin}`; if (key !== rootKey) started.add(p.ref); programs.set(key, p) },
        wrapImports: (imports, isRoot) => {
          if (isRoot) captured.violations.length = 0
          return guardImports(imports, captured)
        },
        fuelRemaining: rem => { captured.fuelRemaining = rem },
        proofChecked: ({ profile, receipt, journal, image }, told) => {
          // A guest can show that a proof holds and not that one doesn't, and only of its own proof system. What was told of a Wasm-native proof has no place in a name yet
          if (told !== 1 || profile !== (options.allowSp1HostImports === true ? 'sp1-rv64-wasi/v1' : 'risc0-wasi/v1')) { captured.violations.push('chronolog_proc.zk_verify'); return }
          const imageHex = bytesToHex(image ?? reference), journalHex = bytesToHex(journal), key = `${imageHex} ${journalHex}`
          if (!captured.proofs.has(key)) captured.proofs.set(key, { receiptBase64: bytesToBase64(receipt), journalHex, imageHex })
        },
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
  if ([...programs.values()].some(p => startsWithFloat(p.bytes))) throw new Error('WASI_PROCESS_NOT_PROVABLE:start_float')
  const out = result.output as { rejected?: string; stdoutRef?: string; stderrRef?: string }
  // Too large with everything by reference: such a run has no output, and no end that a statement has a name for
  if (out.rejected === 'wasi:output_too_large') throw new Error('WASI_PROCESS_NOT_PROVABLE:large_output')
  const streams: { stdout?: Uint8Array; stderr?: Uint8Array } = {}
  for (const name of ['stdout', 'stderr'] as const) {
    const ref = out[`${name}Ref`]
    if (ref !== undefined) streams[name] = (await readBlobDag(cas, parseCasRef(ref), partition))!
  }
  for (const [key, ans] of answers) {
    let encoded: string
    try { encoded = canonicalJson(ans, TOPIC_ANSWER_LIMITS) } catch { throw new Error(`WASI_PROCESS_NOT_PROVABLE:large_answer:${key}`) }
    // The order a statement stands for: canonical, but for names that are numbers, which objects list first
    if (JSON.stringify(ans) !== JSON.stringify(JSON.parse(encoded))) throw new Error(`WASI_PROCESS_NOT_PROVABLE:answer_order:${key}`)
  }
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
  const root = programs.get(rootKey)
  // The packages the run mounted: an image's under the descriptor's own (`wasiProcV3Packages`)
  const mounted = { ...descriptor, packages: await wasiProcV3Packages(cas, descriptor, partition) }
  // A statement says what the programs of the run's packages are. One that the run knows by its reference alone would be started without a word
  const refs = new Set(Object.values(isRecord(inputs) && isRecord(inputs.packages) ? { ...mounted.packages, ...inputs.packages } : mounted.packages ?? {}))
  if ([...started].some(ref => !refs.has(ref))) throw new Error('WASI_PROCESS_NOT_PROVABLE:program_by_reference')
  const invocation = normalizeWasiProcessInvocation(mounted, asked, await wasiProcV3Stdin(cas, isRecord(inputs) ? inputs : {}, partition), {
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
  // A hidden run always names the image, or everybody would see which one took proofs. A program names an SP1 proof's image itself, so that the run rests on none.
  const proofs = [...captured.proofs.values()], by = options.allowSp1HostImports !== true && (hidden || proofs.length > 0) ? reference : new Uint8Array(32)
  const given = proofs.map(p => ({ image: hexToBytes(p.imageHex), journalSha256: sha256Sync(hexToBytes(p.journalHex)) }))
  const fields = wasiProcessFields({ module: moduleRef, invocation, place, reads: observed, output: result.output, fuelUsed, given, streams })
  const stated = stateRun(invocation.salt, fields)

  // The witness: committed entries and listings, answers and accounts, and of the packages and files only the nodes that the run opened.
  const treeRoot = wasiDriveRoot(context)
  const onMissing = (hash: string): never => { throw new Error(`WASI_PROCESS_WITNESS_MISSING:${hash}`) }
  const entries: Record<string, JsonValue> = {}
  const dirs: Record<string, readonly string[]> = {}
  const contents = Object.values(invocation.packages)
  if ([...Object.values(observed.entries), ...Object.values(observed.dirs)].includes(INVALID_READ)) throw new Error('WASI_PROCESS_NOT_PROVABLE:broken_drive')
  if (treeRoot !== null) {
    for (const path of Object.keys(observed.entries).sort(jsCompare)) {
      const raw = getProllyEntrySync(cas, treeRoot, utf8(path), { partition, onMissingCas: onMissing })
      entries[path] = raw === null ? null : entryWitness(raw)
      const e = entries[path]
      if (isRecord(e) && e.kind === 'file' && typeof e.size === 'number' && e.size > 0) {
        const root = e.pageRoot || e.ref
        if (typeof root === 'string') contents.push(root)
      }
    }
    for (const dir of Object.keys(observed.dirs).sort(jsCompare)) dirs[dir] = getCommittedVfsChildren(cas, treeRoot, dir, partition, onMissing)
  }
  const nodes = new Map([...got].map(([hash, node]) => [hash, { bytesBase64: bytesToBase64(node.bytes), links: node.links }] as const))
  const seen = new Set<string>()
  for (const from = contents.map(ref => parseCasRef(ref)); from.length > 0;) {
    const hash = from.pop()!, node = seen.has(hash) ? undefined : opened.get(hash)
    if (node === undefined) continue
    seen.add(hash)
    nodes.set(hash, { bytesBase64: bytesToBase64(node.bytes), links: node.links })
    from.push(...node.links)
  }
  const lookup = wasiProcUsers(context)
  const users = Object.keys(observed.users ?? {}).sort(jsCompare).map(key => ({ key, value: lookup(key) ?? null }))
  const questions = new Set(observed.log.map(l => topicQueryKey(l.topic, l.query))), observedAnswers = [...answers].filter(([key]) => questions.has(key))
  const input: WasiProcessProofInput = {
    format: WASI_PROCESS_INPUT_FORMAT,
    module: name(moduleRef, rootModule?.bytes ?? new Uint8Array(0)),
    args: invocation.args, env: invocation.env, stdinBase64: bytesToBase64(invocation.stdin),
    timeMs: invocation.timeMs, intentId: invocation.intentId, maxFuel: invocation.maxFuel, maxMemoryBytes: invocation.maxMemoryBytes,
    saltHex: bytesToHex(invocation.salt), placeHex: bytesToHex(place), byHex: bytesToHex(by), packageInodes: invocation.packageInodes, queriesLog: invocation.queriesLog,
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
    // An SP1 prover gets them with their verifying keys, not from here
    ...(proofs.length === 0 || options.allowSp1HostImports === true ? {} : { proofs }),
  }
  const named = contentResourceHashes(isRecord(result.output) ? [result.output.writes] : []).filter(hash => made.has(hash)).map(hash => casRef(hash))
  return { output: result.output, streams, made: [...new Set([...wasiProcessContent(result.output), ...named])], reads: result.reads, observed, fuelUsed, module: moduleRef, fields, stated, journal: runJournal(stated.run, by), invocation, input }
}

export const wasiProcessSaltFromHex = (hex: string): Uint8Array => {
  if (!HEX64.test(hex)) throw new Error('WASI_PROCESS_SALT_INVALID')
  return hexToBytes(hex)
}
