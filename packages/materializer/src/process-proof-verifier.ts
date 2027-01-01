import { bytesToHex, compileWasm, instantiateShipped, sha256Sync, throwHostFault, unpackAhead } from '@chronolog/canonical'
import { WASM_INSTRUCTIONS_PER_FUEL } from '@chronolog/kernel'
import { FuelExhaustedError, FuelMeter, hostBytesFuel } from './fuel.js'
import { HostFaultError, PendingWasmCompileError, WasmStackExhaustedError } from './sandbox-errors.js'
import { WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT, WASM_MAX_CALL_DEPTH } from './wasm-instrumentation.js'
import { WASM_NATIVE_CHECKER_METERED_SHA256 } from './wasm-native-checker-artifact.js'

/** A proof of a run, and what the run's program is known by: exactly one of the last three. */
export interface ProvedRun {
  readonly proof: Uint8Array
  /** The run's name. */
  readonly run: Uint8Array
  /** What a hidden program is known by, 32 bytes. */
  readonly image?: Uint8Array
  /** The program itself. */
  readonly module?: Uint8Array
  /** The roots of all modules that the run knows, the program first, as `root` gives them or as they are on a list that the caller trusts like the verifier. */
  readonly roots?: Uint8Array
}
/** What a run has beside its modules (`Beside` in proofs/wasm-native/src/listed.rs): nothing, the system, the system of one slice, the system in a folded run, or a folded slice. */
export type RunBeside = 1 | 2 | 3 | 4 | 5
export interface RootOf { readonly module: Uint8Array; readonly beside: RunBeside; /** Of a library: whether it's for programs with exceptions. */ readonly exceptions?: boolean }
/** Bytes of a module's root, with the sizes of its tables and what it runs beside. */
export const MODULE_ROOT_BYTES = 35
/** The largest proof there is (`MAX_BYTES` in proofs/wasm-native/checker/src/wire.rs). */
export const MAX_PROCESS_PROOF_BYTES = 2 * 1024 * 1024
/** The largest program that the verifier takes (`MAX_MODULE_BYTES` in proofs/wasm-native/checker). */
export const WASM_NATIVE_MAX_MODULE_BYTES = 1_000_000

/** One proof for the steps of a job, in their order. */
export interface ProvedSliceChain {
  readonly proof: Uint8Array
  /** 128 bytes: `[job(32), from_state(32), to_state(32), gave(32)]`. */
  readonly statement: Uint8Array
  readonly stepCount: number
  readonly size: number
  /** Concatenated `Beside::FoldedSlice` (5) module roots. */
  readonly roots: Uint8Array
}

/**
 * The verifier of process proofs (docs/WASI_PROCESS_PROOFS.md): the pinned checker of proofs/wasm-native, metered. It says that a program had a run of this name; what the name says is the caller's to check.
 * What it takes is charged to `fuel`, and one that runs out is no verdict.
 */
export interface ProcessProofVerifier {
  verify(input: ProvedRun, fuel?: FuelMeter): void
  /** That everything in a list holds (`write_list` in proofs/wasm-native/checker/src/wire.rs). */
  verifyBatch(proof: Uint8Array, list: Uint8Array, fuel?: FuelMeter): void
  /** Verifies a `SliceChain` proof committing to `[job, from_state, to_state, gave]`, `stepCount`, and `roots`. */
  verifySliceChain(input: ProvedSliceChain, fuel?: FuelMeter): void
  /** What a program that isn't hidden is known by in such a list. It only depends on the module. */
  knownBy(module: Uint8Array, fuel?: FuelMeter): Uint8Array
  /** A module's root, for `roots`. It only depends on what is given here, so whoever keeps it needs neither the module nor this again. */
  root(input: RootOf, fuel?: FuelMeter): Uint8Array
}

interface VerifierExports extends WebAssembly.Exports {
  readonly memory: WebAssembly.Memory
  readonly chronolog_zk_alloc: (size: number) => number
  readonly chronolog_zk_verify_image: (proof: number, proofLength: number, run: number, runLength: number, image: number) => number
  readonly chronolog_zk_verify_module: (proof: number, proofLength: number, run: number, runLength: number, module: number, moduleLength: number) => number
  readonly chronolog_zk_verify_roots: (proof: number, proofLength: number, run: number, runLength: number, roots: number, rootsLength: number) => number
  readonly chronolog_zk_verify_batch: (proof: number, proofLength: number, list: number, listLength: number) => number
  readonly chronolog_zk_verify_slice_chain: (proof: number, proofLength: number, statement: number, statementLength: number, stepCount: number, size: number, roots: number, rootsLength: number) => number
  readonly chronolog_zk_known_by: (module: number, moduleLength: number, to: number) => number
  readonly chronolog_zk_root: (module: number, moduleLength: number, beside: number, exceptions: number, to: number) => number
}
const REQUIRED_EXPORTS: Readonly<Record<string, WebAssembly.ImportExportKind>> = {
  memory: 'memory', chronolog_zk_alloc: 'function', chronolog_zk_verify_image: 'function', chronolog_zk_verify_module: 'function', chronolog_zk_verify_roots: 'function',
  chronolog_zk_verify_batch: 'function', chronolog_zk_verify_slice_chain: 'function', chronolog_zk_known_by: 'function', chronolog_zk_root: 'function',
  [WASM_FUEL_GLOBAL_EXPORT]: 'global', [WASM_DEPTH_GLOBAL_EXPORT]: 'global', [WASM_GROW_REFUSED_GLOBAL_EXPORT]: 'global',
}
const DEFAULT_FUEL = 2_000_000

/**
 * What a run's modules run beside, by what a proof says of itself (its byte after the form's name: `With` and the folded kinds in proofs/wasm-native/checker/src/wire.rs). Undefined: the proof is checked by
 * its one module itself. Beside anything else it goes by the roots of all modules.
 */
export const besideOfProof = (proof: Uint8Array): RunBeside | undefined => ({ 0: 1, 1: 2, 7: 4 } as const)[proof[15]!]

/** What stands in the list of a batch: how long each kind of entry is, by its first byte. */
const BATCH_ENTRIES: Readonly<Record<number, number>> = { 1: 65, 2: 33, 3: 65 }
const equalFrom = (list: Uint8Array, at: number, bytes: Uint8Array): boolean => bytes.every((byte, i) => list[at + i] === byte)
/** Whether a batch's list says that the program known by `knownBy` had the run `run`. */
export function batchLists(list: Uint8Array, run: Uint8Array, knownBy: Uint8Array): boolean {
  let at = 0, found = false
  while (at < list.length) {
    const length = BATCH_ENTRIES[list[at]!]
    if (length === undefined || at + length > list.length) throw new Error('WASI_PROCESS_PROOF_FORMAT')
    found ||= list[at] === 1 && run.length === 32 && equalFrom(list, at + 1, run) && equalFrom(list, at + 33, knownBy)
    at += length
  }
  return found
}

function createProcessProofVerifier(module: WebAssembly.Module): ProcessProofVerifier {
  const actual = new Map(WebAssembly.Module.exports(module).map(item => [item.name, item.kind]))
  if (Object.entries(REQUIRED_EXPORTS).some(([name, kind]) => actual.get(name) !== kind)) throw new Error('WASI_PROCESS_PROOF_ABI_INVALID')
  if (WebAssembly.Module.imports(module).length !== 0) throw new Error('WASI_PROCESS_PROOF_AMBIENT_IMPORTS')
  /** Each use gets a memory of its own, which the module bounds; a trap cannot poison the next one. */
  const once = <T>(fuel: FuelMeter, bytes: number, use: (exports: VerifierExports, put: (bytes: Uint8Array) => number) => T): T => {
    const exports = instantiateShipped(module, 'wasm-native-checker').exports as unknown as VerifierExports
    const counter = exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
    const depth = exports[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global
    fuel.charge(hostBytesFuel(bytes))
    const perFuel = BigInt(WASM_INSTRUCTIONS_PER_FUEL), budget = BigInt(fuel.remaining) * perFuel
    counter.value = budget
    depth.value = 0
    let failure: unknown, result: T | undefined
    try {
      result = use(exports, bytes => {
        const at = exports.chronolog_zk_alloc(bytes.length)
        if (at === 0) throw new Error('WASI_PROCESS_PROOF_ALLOCATION_FAILED')
        new Uint8Array(exports.memory.buffer, at, bytes.length).set(bytes)
        return at
      })
    } catch (error) { failure = error }
    // The entire fresh instance is discarded, including allocations after a trap.
    const left = counter.value as bigint
    if (left < 0n) {
      try { fuel.charge(fuel.remaining + 1) } catch { /* latch exhaustion */ }
      throw new FuelExhaustedError()
    }
    fuel.charge(Number((budget - left + perFuel - 1n) / perFuel))
    if ((depth.value as number) > WASM_MAX_CALL_DEPTH) throw new WasmStackExhaustedError()
    // The host, not the verifier, ran out of memory: never a verdict on the proof
    if (((exports[WASM_GROW_REFUSED_GLOBAL_EXPORT] as WebAssembly.Global).value as number) !== 0) throw new HostFaultError('WASI_PROCESS_PROOF: the host refused to grow memory')
    throwHostFault(failure)
    if (failure !== undefined) throw failure instanceof Error ? failure : new Error('WASI_PROCESS_PROOF_TRAP', { cause: failure })
    return result as T
  }
  const proofBytes = (proof: Uint8Array): void => { if (!(proof instanceof Uint8Array) || proof.length === 0 || proof.length > MAX_PROCESS_PROOF_BYTES) throw new Error('WASI_PROCESS_PROOF_BYTES_INVALID') }
  return {
    verify({ proof, run, image, module: program, roots }, fuel = new FuelMeter(DEFAULT_FUEL)) {
      proofBytes(proof)
      // A run's name, or what a slice shows (`slices::SHOWS`)
      if (!(run instanceof Uint8Array) || (run.length !== 32 && run.length !== 160)) throw new Error('WASI_PROCESS_PROOF_BYTES_INVALID')
      const by = image ?? program ?? roots
      if ([image, program, roots].filter(given => given !== undefined).length !== 1 || !(by instanceof Uint8Array) || (image !== undefined && image.length !== 32)) throw new Error('WASI_PROCESS_PROOF_IMAGE_INVALID')
      once(fuel, proof.length + run.length + by.length, (exports, put) => {
        // What is parsed and checked is one copy, even if a caller uses a shared buffer that another worker can change meanwhile. Its own allocation refuses a module that is larger than it takes
        const given = [put(proof), proof.length, put(run), run.length, put(by)] as const
        const verdict = image !== undefined ? exports.chronolog_zk_verify_image(...given)
          : program !== undefined ? exports.chronolog_zk_verify_module(...given, by.length) : exports.chronolog_zk_verify_roots(...given, by.length)
        if (verdict !== 1) throw new Error('WASI_PROCESS_PROOF_INVALID')
      })
    },
    verifyBatch(proof, list, fuel = new FuelMeter(DEFAULT_FUEL)) {
      proofBytes(proof)
      once(fuel, proof.length + list.length, (exports, put) => {
        if (exports.chronolog_zk_verify_batch(put(proof), proof.length, put(list), list.length) !== 1) throw new Error('WASI_PROCESS_PROOF_INVALID')
      })
    },
    verifySliceChain({ proof, statement, stepCount, size, roots }, fuel = new FuelMeter(DEFAULT_FUEL)) {
      proofBytes(proof)
      if (!(statement instanceof Uint8Array) || statement.length !== 128 || !(roots instanceof Uint8Array) || roots.length === 0 || !Number.isInteger(stepCount) || stepCount <= 0) {
        throw new Error('WASI_PROCESS_PROOF_BYTES_INVALID')
      }
      once(fuel, proof.length + statement.length + roots.length, (exports, put) => {
        if (exports.chronolog_zk_verify_slice_chain(put(proof), proof.length, put(statement), statement.length, stepCount, size, put(roots), roots.length) !== 1) {
          throw new Error('WASI_PROCESS_PROOF_INVALID')
        }
      })
    },
    knownBy(program, fuel = new FuelMeter(DEFAULT_FUEL)) {
      return once(fuel, program.length, (exports, put) => {
        const at = put(program), to = put(new Uint8Array(32))
        if (exports.chronolog_zk_known_by(at, program.length, to) !== 1) throw new Error('WASI_PROCESS_PROOF_MODULE_REFUSED')
        return new Uint8Array(exports.memory.buffer, to, 32).slice()
      })
    },
    root({ module: program, beside, exceptions = false }, fuel = new FuelMeter(DEFAULT_FUEL)) {
      return once(fuel, program.length, (exports, put) => {
        const at = put(program), to = put(new Uint8Array(MODULE_ROOT_BYTES))
        if (exports.chronolog_zk_root(at, program.length, beside, exceptions ? 1 : 0, to) !== 1) throw new Error('WASI_PROCESS_PROOF_MODULE_REFUSED')
        return new Uint8Array(exports.memory.buffer, to, MODULE_ROOT_BYTES).slice()
      })
    },
  }
}

let ready: ProcessProofVerifier | undefined, loading: Promise<ProcessProofVerifier> | undefined

/** For a runtime that compiles no WebAssembly by itself (workerd): pass the statically imported `wasm-native-checker-metered.wasm`. */
export function installProcessProofVerifier(module: WebAssembly.Module): void { ready = createProcessProofVerifier(module) }

/** The verifier, loaded and compiled by the first call in a thread. What failed is tried again by the next caller. */
export function processProofVerifier(): Promise<ProcessProofVerifier> {
  if (ready !== undefined) return Promise.resolve(ready)
  const load = async (): Promise<ProcessProofVerifier> => {
    try {
      const bytes = await unpackAhead((await import(/*! @chronolog-lazy */ './wasm-native-checker-wasm.js')).WASM_NATIVE_CHECKER_WASM)
      if (bytesToHex(sha256Sync(bytes)) !== WASM_NATIVE_CHECKER_METERED_SHA256) throw new Error('its bytes are not the pinned ones')
      return ready ??= createProcessProofVerifier(await compileWasm(bytes, 'wasm-native-checker', { cacheCode: true }))
    } catch (cause) {
      throw new HostFaultError('the verifier of process proofs did not load', { cause })
    } finally {
      loading = undefined
    }
  }
  return loading ??= load()
}

/** The same in the middle of a run. Not loaded yet, the run stops, and starts again once it is. */
export function loadedProcessProofVerifier(): ProcessProofVerifier {
  if (ready !== undefined) return ready
  throw new PendingWasmCompileError(
    async () => { await processProofVerifier() },
    () => { throw new HostFaultError('the verifier of process proofs is not loaded') },
  )
}

/**
 * Fuel that `chronolog_proc.zk_verify` gives the verifier for one proof, in sandbox units. Fixed, so whether a proof
 * verifies within it is a property of its bytes, the same on every replica.
 */
export const ZK_VERIFY_BUDGET = 4_000_000

/**
 * What `chronolog_proc.zk_verify` charges a process, in its own fuel units, beside the per-byte
 * host charge: fixed, independent of the proof, and a small part of the default 500 M budget.
 */
export const ZK_VERIFY_FUEL = 20_000_000
