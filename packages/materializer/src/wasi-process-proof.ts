import { assertKnownOptions, base64ToBytes, bytesToBase64, bytesToHex, decodeUtf8, handOverRun, hexToBytes, optionKeys, PUBLIC_RUN, runKey, PROCESS_RULES, RUN_FIELDS, stateRun, takeRun, throwHostFault, utf8, type HandedRun, type OpenField, type RunField } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, computeBlobDagHash, putBlobDag, readBlobDag, type CasPartition, type ChronologProgramLimits, type ContentAddressedStore } from '@chronolog/records'
import { readProofBlob } from './proof-blobs.js'
import { moduleKnownBy, type ModuleRoots, moduleRoots, type RunModule } from './module-roots.js'
import { batchLists, besideOfProof, MAX_PROCESS_PROOF_BYTES, processProofVerifier, type ProcessProofVerifier, WASM_NATIVE_MAX_MODULE_BYTES } from './process-proof-verifier.js'
import { WASM_NATIVE_CHECKER_CAS_REF } from './wasm-native-checker-artifact.js'
import { fitsWasiProcV3Output, resolveExecutableIdentity, wasiProcV3Packages, wasiProcV3Stdin, wasiRunCommand, type WasiProcV3Descriptor, type WasiProcV3Reads } from './wasi-proc-v3.js'
import { WASM_ENGINE_LIMITS } from './wasm-engine-limits.js'
import { FuelExhaustedError, FuelMeter } from './fuel.js'
import {
  CAS_REF_RE, HEX64, isRecord, limitsDoc, normalizeWasiProcessInvocation, wasiProcessFuel, wasiProcessOutput, wasiProcessQuestion, wasiProcessReads, wasiProcessStreams, type OpenFields, type WasiProcessExecutable, type WasiProcessStreams,
} from './wasi-process-statement.js'
import { wasiProcessProofModule, type WasiProcessRun } from './wasi-process-run.js'

export * from './wasi-process-run.js'
export {
  normalizeWasiProcessInvocation, stableJson, wasiProcessEnvList, wasiProcessContent, wasiProcessFields, wasiProcessFuel, wasiProcessOutput, wasiProcessQuestion, wasiProcessReads,
  type GivenProof, type OpenFields, type WasiProcessExecutable, type WasiProcessInvocation, type WasiProcessOutcome,
} from './wasi-process-statement.js'

// --- Certificates -------------------------------------------------------------------------

/**
 * A process proof certificate, of a public run and of a hidden one alike. The proof shows the run's name and nothing else, so the certificate has the run beside it: its
 * leaves, and the fields that are open (`handOverRun`). Both are public blob DAGs named by reference; a packet carries the nodes.
 */
export const WASI_PROCESS_PROOF_FORMAT = 'chronolog-wasi-process-proof/v3' as const

export interface WasiProcessProof {
  readonly format: typeof WASI_PROCESS_PROOF_FORMAT
  readonly proof: {
    /** The proof system (docs/WASM_NATIVE_PROOFS.md). */
    readonly profile: 'wasm-native/v1'
    readonly engine: 'program' | 'hidden-program'
    /**
     * Of a program that all may know, its hash, which the run has to open. The verifier goes by the program's root, which it makes itself or has from a list (`moduleRoots`).
     * Of one that stays hidden, what it is known by. That this is of a real module, and of the one that the run names, is another proof (`chronolog_zk_verify_translation`), so whoever checks the
     * run has to have checked that already (`hiddenPrograms`).
     */
    readonly image: string
    /**
     * Of a run with files or other programs, those that it knows beside the program, in the order of their places in the proof. One too many changes nothing, and with one missing there is no proof.
     * A folded proof is for just this list.
     */
    readonly modules?: readonly RunModule[]
    /** The pinned verifier (a receiver uses its own copy; packets never carry it). */
    readonly verifierRef: string
    readonly receiptRef: string
    /** One proof for many runs: the list of all that it is for (`write_list` in proofs/wasm-native/checker/src/wire.rs), this run among them. */
    readonly batchRef?: string
  }
  /** The run with the fields that are open (`takeRun`). */
  readonly runRef: string
}

const MAX_RUN_BYTES = 16 * 1024 * 1024
const MAX_BATCH_BYTES = 1024 * 1024

/** A run as one shows it: with `open`, or all fields but `input`, which whoever asked has themselves and which may be large. `place` and `rules` are open always: without them a proof is of no use. */
export function showWasiProcessRun(run: Pick<WasiProcessRun, 'fields' | 'stated' | 'invocation'>, open: readonly RunField[] = RUN_FIELDS.filter(f => f !== 'input')): Uint8Array {
  const shown: Partial<Record<RunField, OpenField>> = {}
  for (const field of new Set<RunField>(['place', 'rules', ...open])) shown[field] = { key: runKey(run.invocation.salt, field), bytes: run.fields[field] }
  return handOverRun(run.stated.leaves, shown)
}
/**
 * What a device spends on one certificate at most, some 20 seconds. The check itself takes under a million. The rest is for the roots of modules that the device sees for the first time: up to 10 million for the largest that
 * it makes itself, one million for 100 KB. Those on its list cost nothing.
 */
const CHECK_FUEL = 40_000_000

/** The run that a certificate shows. */
async function shownRun(cas: ContentAddressedStore, runRef: string, fuel: FuelMeter): Promise<{ readonly run: HandedRun; readonly open: OpenFields }> {
  const run = takeRun(await readProofBlob(cas, runRef, MAX_RUN_BYTES, fuel))
  if (run === null) throw new Error('WASI_PROCESS_RUN_INVALID')
  return { run, open: Object.fromEntries(Object.entries(run.open).map(([field, { bytes }]) => [field, bytes])) }
}
/** Whether a run has these bytes in these fields: in the open, or as a public run has them. */
function has(run: HandedRun, expected: OpenFields): boolean {
  const leaves = stateRun(PUBLIC_RUN, expected).leaves
  return RUN_FIELDS.every((field, i) => {
    const bytes = expected[field], open = run.open[field]?.bytes
    return bytes === undefined || equal(run.leaves[i]!, leaves[i]!) || (open !== undefined && equal(open, bytes))
  })
}
const equal = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((byte, i) => byte === b[i])

/** A certificate with the blobs it names (base64), for `zk verify`, which checks every blob against its reference. */
export async function wasiProcessProofBundle(cas: ContentAddressedStore, certificate: WasiProcessProof): Promise<{ readonly certificate: WasiProcessProof; readonly blobs: Readonly<Record<string, string>> }> {
  const { engine, image, modules = [], receiptRef, batchRef } = certificate.proof, blobs: Record<string, string> = {}
  for (const ref of new Set([receiptRef, certificate.runRef, ...(batchRef === undefined ? [] : [batchRef]), ...(engine === 'program' ? [casRef(image), ...modules.map(m => m.module)] : [])])) {
    blobs[ref] = bytesToBase64(await readProofBlob(cas, ref, MAX_RUN_BYTES, new FuelMeter(1_000_000_000)))
  }
  return { certificate, blobs }
}

export interface PutWasiProcessProof {
  readonly proof: Uint8Array
  /** The run, or what somebody showed of theirs (`showWasiProcessRun`). */
  readonly run: Pick<WasiProcessRun, 'fields' | 'stated' | 'invocation'> | Uint8Array
  /** What the certificate shows of the run: see `showWasiProcessRun`. The owner of a hidden run says which. */
  readonly open?: readonly RunField[]
  /** What the program is known by, for a proof that hides it. */
  readonly hiddenProgram?: Uint8Array
  /** See `WasiProcessProof`. */
  readonly modules?: readonly RunModule[]
  /** The list of a proof for many runs. */
  readonly batch?: Uint8Array
}
/** Put a proof's blobs and build its certificate. */
export async function putWasiProcessProof(cas: ContentAddressedStore, { proof, run, open, hiddenProgram, modules, batch }: PutWasiProcessProof): Promise<WasiProcessProof> {
  if (!(run instanceof Uint8Array) && open === undefined && run.invocation.salt.some(byte => byte !== 0)) throw new Error('WASI_PROCESS_OPEN_FIELDS_MISSING')
  const shown = run instanceof Uint8Array ? run : showWasiProcessRun(run, open), taken = takeRun(shown), program = taken?.open.program?.bytes
  if (taken === null) throw new Error('WASI_PROCESS_RUN_INVALID')
  const image = hiddenProgram ?? program
  if (image?.length !== 32) throw new Error('WASI_PROCESS_IMAGE_MISMATCH')
  const blob = async (bytes: Uint8Array) => casRef((await putBlobDag(cas, bytes, 'public')).hash)
  return {
    format: WASI_PROCESS_PROOF_FORMAT,
    proof: {
      profile: 'wasm-native/v1', engine: hiddenProgram === undefined ? 'program' : 'hidden-program', image: bytesToHex(image), ...(modules === undefined ? {} : { modules }),
      verifierRef: WASM_NATIVE_CHECKER_CAS_REF, receiptRef: await blob(proof), ...(batch === undefined ? {} : { batchRef: await blob(batch) }),
    },
    runRef: await blob(shown),
  }
}

/** So many modules a run can know (`MOST_MODULES` in proofs/wasm-native). */
const MOST_RUN_MODULES = 510
/** What a proof of a program that all may know is checked against: roots, or the program itself for one that is folded. Which it is stands behind the form's name (`With` in proofs/wasm-native/checker/src/wire.rs). */
async function byModules(cas: ContentAddressedStore, proof: Uint8Array, modules: readonly RunModule[], roots: ModuleRoots | undefined, fuel: FuelMeter): Promise<{ readonly module: Uint8Array } | { readonly roots: Uint8Array }> {
  const [first, ...others] = modules, beside = besideOfProof(proof)
  // Only beside the system there are others
  if ((beside === undefined || beside === 1) && others.length > 0) throw new Error('WASI_PROCESS_PROOF_FORMAT')
  if (beside === undefined) return { module: await readProofBlob(cas, first!.module, WASM_NATIVE_MAX_MODULE_BYTES, fuel) }
  return { roots: await moduleRoots(cas, modules, beside, { ...(roots === undefined ? {} : { roots }), fuel }) }
}
/** What a proof is checked against, once the caller trusts it for this run. */
function provedPrograms({ engine, image, modules = [] }: WasiProcessProof['proof'], run: HandedRun, hiddenPrograms: ReadonlySet<string> | undefined): { readonly image: Uint8Array } | { readonly modules: readonly RunModule[] } {
  if (engine === 'hidden-program') {
    if (hiddenPrograms?.has(image) !== true || !HEX64.test(image)) throw new Error('WASI_PROCESS_PROGRAM_UNTRUSTED')
    return { image: hexToBytes(image) }
  }
  const program = run.open.program?.bytes, others: unknown = modules
  if (engine !== 'program' || !Array.isArray(others) || others.length >= MOST_RUN_MODULES ||
    !others.every(m => isRecord(m) && typeof m.module === 'string' && CAS_REF_RE.test(m.module) && ['undefined', 'boolean'].includes(typeof m.exceptions))) throw new Error('WASI_PROCESS_PROOF_FORMAT')
  if (program === undefined || !HEX64.test(image) || bytesToHex(program) !== image) throw new Error('WASI_PROCESS_IMAGE_MISMATCH')
  return { modules: [{ module: casRef(image) }, ...others as readonly RunModule[]] }
}
export interface WasiProcessProofOptions {
  /** What the hidden programs are known by that this device takes proofs of: it checked the proof that each is of a module, or trusts whoever did. */
  readonly hiddenPrograms?: ReadonlySet<string>
  /** Roots of modules (`parseModuleRoots`): of those that the verifier has no room to lower itself. Trusted like the verifier. */
  readonly moduleRoots?: ModuleRoots
  readonly fuel?: FuelMeter
  /** Which batches this device has checked, for whoever keeps it between calls. A proof for many runs is checked once. */
  readonly verifiedBatches?: Set<string>
}
const MOST_VERIFIED_BATCHES = 256
export interface VerifyWasiProcessProofOptions extends WasiProcessProofOptions {
  /** What the checker takes the proof for, in the bytes of `place`. Default: nothing. A proof for anything else is refused. */
  readonly place?: Uint8Array
  /** Fields as the checker expects them. A public run has to have them, also where the certificate keeps them closed; a hidden one has to open them. */
  readonly expect?: OpenFields
}
const VERIFY_WASI_PROCESS_PROOF_OPTIONS = optionKeys<VerifyWasiProcessProofOptions>()(['fuel', 'hiddenPrograms', 'moduleRoots', 'verifiedBatches', 'expect', 'place'])

export interface WasiProcessVerdict {
  /** The run that was proved, by its names. */
  readonly run: HandedRun
  /** What the certificate opens, checked. A field that is missing here is hidden: a checker that needs it refuses. */
  readonly open: OpenFields
}

/**
 * Check a process proof: that the certificate's fields are those of its run, that the run is for `place`, went by this device's rules and has what the caller expects, that the program is the run's or a hidden one
 * that the caller trusts, and at last the proof itself, with the pinned verifier (Wasm, metered by `fuel`).
 */
export async function verifyWasiProcessProof(cas: ContentAddressedStore, certificate: WasiProcessProof, options: VerifyWasiProcessProofOptions = {}): Promise<WasiProcessVerdict> {
  assertKnownOptions(options, VERIFY_WASI_PROCESS_PROOF_OPTIONS, 'verifyWasiProcessProof')
  const { format, proof: said, runRef } = certificate
  if (format !== WASI_PROCESS_PROOF_FORMAT || !isRecord(said) || said.profile !== 'wasm-native/v1' || said.verifierRef !== WASM_NATIVE_CHECKER_CAS_REF) throw new Error('WASI_PROCESS_PROOF_FORMAT')
  const fuel = options.fuel ?? new FuelMeter(CHECK_FUEL), { run, open } = await shownRun(cas, runRef, fuel)
  if (open.place === undefined || !equal(open.place, options.place ?? new Uint8Array())) throw new Error('WASI_PROCESS_PLACE_MISMATCH')
  // By other rules the same program does something else
  if (!has(run, { rules: utf8(PROCESS_RULES) })) throw new Error('WASI_PROCESS_RULES_MISMATCH')
  // A name that no run has, or one without its bytes, would compare nothing
  if (options.expect !== undefined && !Object.entries(options.expect).every(([field, bytes]) => (RUN_FIELDS as readonly string[]).includes(field) && bytes instanceof Uint8Array)) throw new Error('WASI_PROCESS_EXPECT_INVALID')
  if (options.expect !== undefined && !has(run, options.expect)) throw new Error('WASI_PROCESS_RUN_MISMATCH')
  const by = provedPrograms(said, run, options.hiddenPrograms)
  // Bindings first (cheap); the metered check of the proof last
  const proof = () => readProofBlob(cas, said.receiptRef, MAX_PROCESS_PROOF_BYTES, fuel)
  if (said.batchRef === undefined) {
    const bytes = await proof(), against = 'image' in by ? by : await byModules(cas, bytes, by.modules, options.moduleRoots, fuel)
    ;(await processProofVerifier()).verify({ proof: bytes, run: run.run, ...against }, fuel)
    return { run, open }
  }
  // What a run with other modules is known by in a list, the verifier doesn't say yet
  if ('modules' in by && by.modules.length > 1) throw new Error('WASI_PROCESS_PROOF_FORMAT')
  const list = await readProofBlob(cas, said.batchRef, MAX_BATCH_BYTES, fuel), knownBy = 'image' in by ? by.image : await moduleKnownBy(cas, by.modules[0]!.module, fuel)
  if (!batchLists(list, run.run, knownBy)) throw new Error('WASI_PROCESS_BATCH_MISMATCH')
  const batch = `${said.receiptRef} ${said.batchRef}`, verified = options.verifiedBatches
  if (verified?.has(batch) !== true) {
    (await processProofVerifier()).verifyBatch(await proof(), list, fuel)
    if (verified !== undefined && verified.size >= MOST_VERIFIED_BATCHES) verified.clear()
    verified?.add(batch)
  }
  return { run, open }
}

/** Verified summary returned by synchronous on-chain `verifyHandedWasiProcessProofSync`. */
export interface VerifiedHandedRun {
  readonly run: Uint8Array
  readonly program: Uint8Array
  readonly place: Uint8Array
  readonly exitCode: number
  readonly fuelUsed: bigint
  readonly stdout: Uint8Array
  readonly stderr: Uint8Array
}

const ZERO_BYTES = new Uint8Array()
/** The proof, the run, the program and the list: one that needs more, such as the modules of other programs, isn't checked in one piece. */
const MOST_BUNDLED_BLOBS = 4
/**
 * Synchronously verifies a self-contained `HandedProof` JSON bundle (`{ certificate, blobs }`, as produced by `wasiProcessProofBundle`)
 * using a preloaded `ProcessProofVerifier`, checking every blob against its exact CAS SHA-256 reference.
 * Designed for deterministic synchronous execution inside batch programs (`state.zk_verify`). Null: the bundle shows no such run, on any device.
 * A fault of this device and the end of `options.fuel` are thrown, since they say nothing of the proof.
 */
export function verifyHandedWasiProcessProofSync(
  verifier: ProcessProofVerifier,
  bundleBytes: Uint8Array,
  options: { readonly place: Uint8Array; readonly program?: Uint8Array; readonly allowNonZeroExit?: boolean; /** Pays for the verifier's work. Whoever gives it has paid for the bundle's bytes. */ readonly fuel?: FuelMeter },
): VerifiedHandedRun | null {
  try {
    const parsed: unknown = JSON.parse(decodeUtf8(bundleBytes))
    if (!isRecord(parsed) || !isRecord(parsed.certificate) || !isRecord(parsed.blobs)) return null
    const certificate = parsed.certificate as unknown as WasiProcessProof
    const { format, proof: said, runRef } = certificate
    if (format !== WASI_PROCESS_PROOF_FORMAT || !isRecord(said) || said.profile !== 'wasm-native/v1' || said.verifierRef !== WASM_NATIVE_CHECKER_CAS_REF) return null
    const blobMap = new Map<string, Uint8Array>()
    const blobs = Object.entries(parsed.blobs)
    if (blobs.length > MOST_BUNDLED_BLOBS) return null
    for (const [ref, b64] of blobs) {
      if (typeof b64 !== 'string' || !CAS_REF_RE.test(ref)) return null
      const bytes = base64ToBytes(b64)
      if (casRef(computeBlobDagHash(bytes)) !== ref) return null
      blobMap.set(ref, bytes)
    }
    const readBlob = (ref: string, max: number): Uint8Array => {
      const bytes = blobMap.get(ref)
      if (bytes === undefined || bytes.length > max) throw new Error('WASI_PROCESS_PROOF_BLOB_MISSING')
      return bytes
    }
    const run = takeRun(readBlob(runRef, MAX_RUN_BYTES))
    if (run === null) return null
    const open: OpenFields = Object.fromEntries(Object.entries(run.open).map(([field, { bytes }]) => [field, bytes]))
    if (open.place === undefined || !equal(open.place, options.place)) return null
    if (!has(run, { rules: utf8(PROCESS_RULES) })) return null
    const expect: OpenFields = {
      grants: ZERO_BYTES,
      reads: ZERO_BYTES,
      // A run that went by other proofs says so here, and nobody has checked those
      given: ZERO_BYTES,
      ...(options.program !== undefined ? { program: options.program } : {}),
    }
    if (!has(run, expect)) return null
    const by = provedPrograms(said, run, undefined)
    if (!('modules' in by) || by.modules.length !== 1) return null
    const fuel = options.fuel ?? new FuelMeter(CHECK_FUEL)
    const proofBytes = readBlob(said.receiptRef, MAX_PROCESS_PROOF_BYTES)
    const moduleBytes = readBlob(by.modules[0]!.module, WASM_NATIVE_MAX_MODULE_BYTES)
    if (said.batchRef === undefined) {
      const beside = besideOfProof(proofBytes)
      if (beside === undefined) {
        verifier.verify({ proof: proofBytes, run: run.run, module: moduleBytes }, fuel)
      } else {
        const roots = verifier.root({ module: moduleBytes, beside }, fuel)
        verifier.verify({ proof: proofBytes, run: run.run, roots }, fuel)
      }
    } else {
      const list = readBlob(said.batchRef, MAX_BATCH_BYTES)
      const knownBy = verifier.knownBy(moduleBytes, fuel)
      if (!batchLists(list, run.run, knownBy)) return null
      verifier.verifyBatch(proofBytes, list, fuel)
    }
    const { exitCode, stdout, stderr } = wasiProcessOutput(open) as { readonly exitCode?: number; readonly stdout?: string; readonly stderr?: string }
    if (exitCode === undefined || stdout === undefined || (!options.allowNonZeroExit && exitCode !== 0)) return null
    const program = open.program
    if (program === undefined || program.length !== 32) return null
    return {
      run: run.run,
      program,
      place: open.place,
      exitCode,
      fuelUsed: BigInt(wasiProcessFuel(open).used),
      stdout: utf8(stdout),
      stderr: utf8(stderr ?? ''),
    }
  } catch (error) {
    throwHostFault(error)
    if (options.fuel !== undefined && error instanceof FuelExhaustedError) throw error
    return null
  }
}

/** The note of a log entry that gives a proof for the derivation `drvHash`. */
export function wasiProcessProofClaimNote(drvHash: string, proof: WasiProcessProof): { readonly relation: 'claim'; readonly value: Record<string, unknown> } {
  return { relation: 'claim', value: { kind: 'execution', derivationHash: drvHash, outputRoot: proof.proof.receiptRef, runtime: WASI_PROCESS_PROOF_FORMAT, context: { proof } } }
}

// --- Adopting a proved answer -------------------------------------------------------------

function parseExecutables(raw: unknown): WasiProcessExecutable[] {
  if (!Array.isArray(raw) || raw.length > 256) throw new Error('WASI_PROCESS_PROOF_INCOMPLETE')
  return raw.map((e: unknown) => {
    if (!isRecord(e) || typeof e.package !== 'string' || typeof e.bin !== 'string' || typeof e.module !== 'string' || !isRecord(e.env) ||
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
    return { package: e.package, bin: e.bin, module: e.module, env: e.env as Record<string, string>, ...(limits === undefined ? {} : { limits }) }
  })
}

export interface AdoptedWasiProcess {
  /** The proven runtime output, as executing this derivation returns it. */
  readonly output: JsonValue
  /** What the output names by reference of stdout and stderr: to be stored with it. The content of files (`wasiProcessContent`) is not in a run. */
  readonly streams: WasiProcessStreams
  /** The read set the run observed: validate it against the context. */
  readonly observed: WasiProcV3Reads
  /** The read set executing it reports: the observed one, for every outcome. */
  readonly reads: WasiProcV3Reads
}

/** The packages whose programs the run says it could start. A claim: `askedPrograms` compares them. */
export async function wasiProcessProofPrograms(cas: ContentAddressedStore, runRef: string): Promise<readonly string[]> {
  const { open } = await shownRun(cas, runRef, new FuelMeter(1_000_000_000))
  return startable(open).map(e => e.package)
}
const startable = ({ grants }: OpenFields): WasiProcessExecutable[] => {
  const said: unknown = grants === undefined || grants.length === 0 ? {} : JSON.parse(decodeUtf8(grants))
  return parseExecutables(isRecord(said) ? said.executables ?? [] : undefined)
}

/** What a proof says of the run, as this runtime would record it. */
function adoptedRun(open: OpenFields): AdoptedWasiProcess {
  // Whoever takes this answer checked none of the proofs that the run went by
  if (open.given?.length !== 0) throw new Error('WASI_PROCESS_TAKES_PROOFS')
  const output = wasiProcessOutput(open), observed = wasiProcessReads(open)
  if (!fitsWasiProcV3Output(output)) throw new Error('WASI_PROCESS_OUTPUT_INVALID')
  if (!isRecord(observed.entries) || !isRecord(observed.dirs) || !Array.isArray(observed.log)) throw new Error('WASI_PROCESS_READS_INVALID')
  return { output, streams: wasiProcessStreams(open), observed, reads: observed }
}

/**
 * What this device asks when it derives: its own descriptor and inputs, stated as a run without a place. The run says only which modules its programs were proved as, and
 * the answer is these programs, for `checkProvedPrograms`. Undefined: the run answers another question.
 */
async function askedPrograms(
  cas: ContentAddressedStore, partition: CasPartition | 'any', descriptor: WasiProcV3Descriptor, inputs: JsonValue, run: HandedRun, open: OpenFields,
): Promise<readonly WasiProcessExecutable[] | undefined> {
  if (descriptor.processes !== undefined && descriptor.processes !== 'posix-processes-v1') throw new Error('WASI_PROCESS_NOT_PROVABLE:processes')
  const command = await wasiRunCommand(cas, descriptor, inputs, partition), asked = isRecord(inputs) ? { ...inputs, args: [...command.args] } : inputs
  const mounted = { ...descriptor, packages: await wasiProcV3Packages(cas, descriptor, partition) }
  const stdin = await wasiProcV3Stdin(cas, isRecord(inputs) ? inputs : {}, partition)
  // The environment and the limits of a program are its package's own, whatever a proof ran it with
  const own = (program: string, bin: string, module: string): WasiProcessExecutable => {
    const { toolEnv, limits } = resolveExecutableIdentity(cas, program, partition, bin === '' ? undefined : bin)
    return { package: program, bin, module, env: { ...(toolEnv ?? {}) }, ...(limits === undefined ? {} : { limits }) }
  }
  if (open.program?.length !== 32 || open.grants === undefined) return undefined
  const module = casRef(bytesToHex(open.program))
  let root: WasiProcessExecutable, started: WasiProcessExecutable[]
  try {
    root = own(command.ref, command.bin ?? '', module)
    started = startable(open).map(e => own(e.package, e.bin, e.module))
  } catch { return undefined }
  const invocation = normalizeWasiProcessInvocation(mounted, asked, stdin, { toolEnv: root.env, executables: started, ...(root.limits === undefined ? {} : { programLimits: root.limits }) })
  return has(run, wasiProcessQuestion(module, invocation, new Uint8Array())) ? [root, ...started] : undefined
}

/**
 * Refuses programs whose proved module isn't the one this runtime makes of them. Each is read, also
 * one that needs no lowering: a prover can show that a program with exceptions is refused, which
 * the runtime, lowering it, runs.
 */
export async function checkProvedPrograms(cas: ContentAddressedStore, partition: CasPartition | 'any', executables: readonly Pick<WasiProcessExecutable, 'package' | 'bin' | 'module'>[]): Promise<void> {
  for (const e of executables) {
    const { wasmHash } = resolveExecutableIdentity(cas, e.package, partition, e.bin === '' ? undefined : e.bin)
    const program = await readBlobDag(cas, wasmHash, partition, { maxBytes: WASM_ENGINE_LIMITS.module_size })
    if (program === null) throw new Error('WASI_PROCESS_PROGRAM_MISSING')
    const made = wasiProcessProofModule(program)
    if (casRef(made.lowering === undefined ? wasmHash : computeBlobDagHash(made.bytes)) !== e.module) throw new Error('WASI_PROCESS_EXECUTABLE_MISMATCH')
  }
}

/** Adopt a derivation's answer from a process proof: `AdoptedWasiProcess` once the proof is one of exactly this descriptor and these inputs. */
export async function adoptWasiProcessProof(
  cas: ContentAddressedStore,
  partition: CasPartition | 'any',
  descriptor: WasiProcV3Descriptor,
  inputs: JsonValue,
  proof: WasiProcessProof,
  options: WasiProcessProofOptions = {},
): Promise<AdoptedWasiProcess> {
  const fuel = options.fuel ?? new FuelMeter(CHECK_FUEL)
  const { run, open } = await shownRun(cas, proof.runRef, fuel), programs = await askedPrograms(cas, partition, descriptor, inputs, run, open)
  // Bound first, then verified: the verifier is loaded only for a proof that names this run
  if (programs === undefined) throw new Error('WASI_PROCESS_INVOCATION_MISMATCH')
  const adopted = adoptedRun(open)
  await verifyWasiProcessProof(cas, proof, { ...options, fuel })
  // Only now the programs: reading and lowering up to 256 of them is work nobody without a valid proof may ask for
  await checkProvedPrograms(cas, partition, programs)
  return adopted
}
