import { instantiateWasm } from '@chronolog/canonical'
import { HostFaultError } from './sandbox-errors.js'
import { FuelMeter, FuelExhaustedError, hostBytesFuel, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT, WASM_INSTRUCTIONS_PER_FUEL, WASM_MAX_CALL_DEPTH, WasmStackExhaustedError } from './wasm-sandbox.js'
export interface ReceiptProof {
  readonly receipt: Uint8Array
  readonly journal: Uint8Array
  /** An explicit image (32 bytes, RISC Zero digest order): a jet's. Default: the reference image. */
  readonly image?: Uint8Array
  /** The program itself, for a checker that takes programs and no images. */
  readonly module?: Uint8Array
  /** Instead of the program: the roots of all modules that the run knows, the program first, as `root` gives them or as they are on a list that the caller trusts like the checker. */
  readonly roots?: Uint8Array
}
/** What a run has beside its modules (`Beside` in proofs/wasm-native/src/listed.rs): nothing, the system, the system of one slice, or the system in a run whose proof is folded. */
export type RunBeside = 1 | 2 | 3 | 4
export interface RootOf { readonly module: Uint8Array; readonly beside: RunBeside; /** Of a library: whether it's for programs with exceptions. */ readonly exceptions?: boolean }
/** Bytes of a module's root, with the sizes of its tables and what it runs beside. */
export const MODULE_ROOT_BYTES = 35
export interface ReceiptLimits { readonly fuel?: FuelMeter; readonly maxMemoryBytes?: number; readonly maxReceiptBytes?: number }

interface VerifierExports extends WebAssembly.Exports {
  readonly memory: WebAssembly.Memory
  readonly chronolog_zk_alloc: (size: number) => number
  readonly chronolog_zk_free: (ptr: number, size: number) => void
  readonly chronolog_zk_verify: (receipt: number, receiptLength: number, journal: number, journalLength: number) => number
  readonly chronolog_zk_verify_image: (receipt: number, receiptLength: number, journal: number, journalLength: number, image: number) => number
  readonly chronolog_zk_verify_module?: (receipt: number, receiptLength: number, journal: number, journalLength: number, module: number, moduleLength: number) => number
  readonly chronolog_zk_verify_roots?: (receipt: number, receiptLength: number, journal: number, journalLength: number, roots: number, rootsLength: number) => number
  readonly chronolog_zk_root?: (module: number, moduleLength: number, beside: number, exceptions: number, to: number) => number
}

/** The pinned receipt checker, metered (`wasi-process-verifier.ts` loads it). It says that the journal is an image's; what the journal states is the caller's to check. */
export function createReceiptVerifier(module: WebAssembly.Module): {
  verify(input: ReceiptProof, limits?: ReceiptLimits): void
  /** A module's root, for `roots`. It only depends on what is given here, so whoever keeps it needs neither the module nor this again. */
  root(input: RootOf, limits?: Omit<ReceiptLimits, 'maxReceiptBytes'>): Uint8Array
} {
  const requiredExports = { memory: 'memory', chronolog_zk_alloc: 'function', chronolog_zk_free: 'function', chronolog_zk_verify: 'function', chronolog_zk_verify_image: 'function', [WASM_FUEL_GLOBAL_EXPORT]: 'global', [WASM_DEPTH_GLOBAL_EXPORT]: 'global', [WASM_GROW_REFUSED_GLOBAL_EXPORT]: 'global' }
  const actualExports = new Map(WebAssembly.Module.exports(module).map(item => [item.name, item.kind]))
  if (Object.entries(requiredExports).some(([name, kind]) => actualExports.get(name) !== kind)) throw new Error('WASI_PROCESS_PROOF_ABI_INVALID')
  if (WebAssembly.Module.imports(module).length !== 0) throw new Error('WASI_PROCESS_PROOF_AMBIENT_IMPORTS')
  /** Each use gets isolated bounded memory; a trap cannot poison the next one. */
  const once = <T>(limits: ReceiptLimits, bytes: number, use: (exports: VerifierExports, put: (bytes: Uint8Array) => number) => T): T => {
    if (!Number.isSafeInteger(limits.maxMemoryBytes ?? 16 * 1024 * 1024) || (limits.maxMemoryBytes ?? 16 * 1024 * 1024) < 16 * 1024 * 1024) throw new Error('WASI_PROCESS_PROOF_MEMORY_LIMIT')
    const fuel = limits.fuel ?? new FuelMeter(2_000_000)
    const exports = instantiateWasm(module).exports as unknown as VerifierExports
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
    if (failure !== undefined) throw failure instanceof Error ? failure : new Error('WASI_PROCESS_PROOF_TRAP', { cause: failure })
    return result as T
  }
  return {
    verify(input, limits = {}) {
      const maxReceiptBytes = limits.maxReceiptBytes ?? 1024 * 1024
      if (!Number.isSafeInteger(maxReceiptBytes) || maxReceiptBytes <= 0 || maxReceiptBytes > 2 * 1024 * 1024) throw new Error('WASI_PROCESS_PROOF_BYTES_INVALID')
      const { receipt, journal, image, module: program, roots } = input
      if (!(receipt instanceof Uint8Array) || receipt.length === 0 || receipt.length > maxReceiptBytes || !(journal instanceof Uint8Array) || journal.length > 32768) throw new Error('WASI_PROCESS_PROOF_BYTES_INVALID')
      once(limits, receipt.length + journal.length + (program?.length ?? 0) + (roots?.length ?? 0), (exports, put) => {
        // What is parsed and checked is one copy, even if a caller uses a shared buffer that another worker can change meanwhile
        const proof = [put(receipt), receipt.length, put(journal), journal.length] as const
        let verdict: number
        if ([image, program, roots].filter(by => by !== undefined).length > 1) throw new Error('WASI_PROCESS_PROOF_IMAGE_INVALID')
        if (program !== undefined || roots !== undefined) {
          const by = program ?? roots, check = program === undefined ? exports.chronolog_zk_verify_roots : exports.chronolog_zk_verify_module
          // Its own allocation refuses a module that is larger than it takes
          if (!(by instanceof Uint8Array) || check === undefined) throw new Error('WASI_PROCESS_PROOF_IMAGE_INVALID')
          verdict = check(...proof, put(by), by.length)
        } else if (image === undefined) verdict = exports.chronolog_zk_verify(...proof)
        else {
          if (!(image instanceof Uint8Array) || image.length !== 32) throw new Error('WASI_PROCESS_PROOF_IMAGE_INVALID')
          verdict = exports.chronolog_zk_verify_image(...proof, put(image))
        }
        if (verdict !== 1) throw new Error('WASI_PROCESS_PROOF_INVALID')
      })
    },
    root({ module: program, beside, exceptions = false }, limits = {}) {
      return once(limits, program.length, (exports, put) => {
        const at = put(program), to = put(new Uint8Array(MODULE_ROOT_BYTES))
        if (exports.chronolog_zk_root?.(at, program.length, beside, exceptions ? 1 : 0, to) !== 1) throw new Error('WASI_PROCESS_PROOF_MODULE_REFUSED')
        return new Uint8Array(exports.memory.buffer, to, MODULE_ROOT_BYTES).slice()
      })
    },
  }
}
