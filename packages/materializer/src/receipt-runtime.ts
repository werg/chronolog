import { bytesToHex, sha256Sync, compileWasm, instantiateWasm } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST } from '@chronolog/protocol'
import { HostFaultError, UnsupportedReducerRuntimeError } from './sandbox-errors.js'
import { FuelMeter, FuelExhaustedError, hostBytesFuel, instrumentWasmModule, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_GROW_REFUSED_GLOBAL_EXPORT, WASM_INSTRUCTIONS_PER_FUEL, WASM_MAX_CALL_DEPTH, WasmStackExhaustedError } from './wasm-sandbox.js'
export interface ReceiptProof {
  readonly receipt: Uint8Array
  readonly journal: Uint8Array
  /** An explicit image (32 bytes, RISC Zero digest order) for verifiers that export `chronolog_zk_verify_image`. */
  readonly image?: Uint8Array
}
export interface ReceiptLimits { readonly fuel?: FuelMeter; readonly maxMemoryBytes?: number }
export interface ReceiptVerifierProfile {
  readonly verifierSha256: string
  readonly meteredSha256: string
  readonly builtin: string
  readonly errorPrefix: string
}

interface VerifierExports extends WebAssembly.Exports {
  readonly memory: WebAssembly.Memory
  readonly chronolog_zk_alloc: (size: number) => number
  readonly chronolog_zk_free: (ptr: number, size: number) => void
  readonly chronolog_zk_verify: (receipt: number, receiptLength: number, journal: number, journalLength: number) => number
  readonly chronolog_zk_verify_image?: (receipt: number, receiptLength: number, journal: number, journalLength: number, image: number) => number
}

/** Internal receipt verifier; callers must additionally bind source/program/coverage and every batch. */
export async function createPinnedReceiptVerifier(wasm: Uint8Array | undefined, profile: ReceiptVerifierProfile, options: {
  readonly precompiledModules?: Readonly<Record<string, WebAssembly.Module>>
} = {}): Promise<{ verify(input: ReceiptProof, limits?: ReceiptLimits): void }> {
  let module = options.precompiledModules?.[profile.meteredSha256]
  if (module === undefined) {
    if (wasm === undefined || profile.verifierSha256.length !== 64 || bytesToHex(sha256Sync(wasm)) !== profile.verifierSha256) throw new Error(`${profile.errorPrefix}_VERIFIER_MISMATCH`)
    try {
      const instrumented = instrumentWasmModule(wasm)
      if (bytesToHex(sha256Sync(instrumented.bytes)) !== profile.meteredSha256) throw new Error(`${profile.errorPrefix}_INSTRUMENTATION_MISMATCH`)
      module = await compileWasm(instrumented.bytes, 'receipt-verifier')
    } catch (error) {
      const failure = new UnsupportedReducerRuntimeError(`${profile.builtin} verifier compilation unavailable`, {
        ...DEFAULT_RUNTIME_MANIFEST,
        builtins: { ...DEFAULT_RUNTIME_MANIFEST.builtins, [profile.builtin]: `sha256-${profile.meteredSha256}` },
      }, DEFAULT_RUNTIME_MANIFEST)
      failure.cause = error
      throw failure
    }
  }
  const compiled = module
  const requiredExports = { memory: 'memory', chronolog_zk_alloc: 'function', chronolog_zk_free: 'function', chronolog_zk_verify: 'function', [WASM_FUEL_GLOBAL_EXPORT]: 'global', [WASM_DEPTH_GLOBAL_EXPORT]: 'global', [WASM_GROW_REFUSED_GLOBAL_EXPORT]: 'global' }
  const actualExports = new Map(WebAssembly.Module.exports(module).map(item => [item.name, item.kind]))
  if (Object.entries(requiredExports).some(([name, kind]) => actualExports.get(name) !== kind)) throw new Error(`${profile.errorPrefix}_ABI_INVALID`)
  if (WebAssembly.Module.imports(module).length !== 0) throw new Error(`${profile.errorPrefix}_AMBIENT_IMPORTS`)
  return {
    verify(input, limits = {}) {
      if (!Number.isSafeInteger(limits.maxMemoryBytes ?? 16 * 1024 * 1024) || (limits.maxMemoryBytes ?? 16 * 1024 * 1024) < 16 * 1024 * 1024) throw new Error(`${profile.errorPrefix}_MEMORY_LIMIT`)
      const fuel = limits.fuel ?? new FuelMeter(2_000_000)
      const receiptInput = input.receipt, journalInput = input.journal
      if (!(receiptInput instanceof Uint8Array) || receiptInput.length === 0 || receiptInput.length > 1024 * 1024 || !(journalInput instanceof Uint8Array) || journalInput.length > 32768) throw new Error(`${profile.errorPrefix}_BYTES_INVALID`)
      // Parse and verify the same owned bytes, even if a caller uses a shared
      // buffer that another worker can change during verification.
      const proof = { receipt: Uint8Array.from(receiptInput), journal: Uint8Array.from(journalInput) }
      // Each verification gets isolated bounded memory; a trap cannot poison the next verification.
      const exports = instantiateWasm(compiled).exports as unknown as VerifierExports
      const counter = exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
      const depth = exports[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global
      fuel.charge(hostBytesFuel(proof.receipt.length + proof.journal.length))
      const perFuel = BigInt(WASM_INSTRUCTIONS_PER_FUEL), budget = BigInt(fuel.remaining) * perFuel
      counter.value = budget
      depth.value = 0
      let failure: unknown
      try {
        const receipt = exports.chronolog_zk_alloc(proof.receipt.length), journal = exports.chronolog_zk_alloc(proof.journal.length)
        if (receipt === 0 || journal === 0) throw new Error(`${profile.errorPrefix}_ALLOCATION_FAILED`)
        new Uint8Array(exports.memory.buffer, receipt, proof.receipt.length).set(proof.receipt)
        new Uint8Array(exports.memory.buffer, journal, proof.journal.length).set(proof.journal)
        let verdict: number
        if (input.image === undefined) verdict = exports.chronolog_zk_verify(receipt, proof.receipt.length, journal, proof.journal.length)
        else {
          if (!(input.image instanceof Uint8Array) || input.image.length !== 32 || typeof exports.chronolog_zk_verify_image !== 'function') throw new Error(`${profile.errorPrefix}_IMAGE_INVALID`)
          const image = exports.chronolog_zk_alloc(32)
          if (image === 0) throw new Error(`${profile.errorPrefix}_ALLOCATION_FAILED`)
          new Uint8Array(exports.memory.buffer, image, 32).set(input.image)
          verdict = exports.chronolog_zk_verify_image(receipt, proof.receipt.length, journal, proof.journal.length, image)
        }
        if (verdict !== 1) throw new Error(`${profile.errorPrefix}_INVALID`)
      } catch (error) { failure = error }
      {
        // The entire fresh instance is discarded, including allocations after a trap.
        const left = counter.value as bigint
        if (left < 0n) {
          try { fuel.charge(fuel.remaining + 1) } catch { /* latch exhaustion */ }
          throw new FuelExhaustedError()
        }
        fuel.charge(Number((budget - left + perFuel - 1n) / perFuel))
        if ((depth.value as number) > WASM_MAX_CALL_DEPTH) throw new WasmStackExhaustedError()
        // The host, not the verifier, ran out of memory: never a verdict on the proof
        if (((exports[WASM_GROW_REFUSED_GLOBAL_EXPORT] as WebAssembly.Global).value as number) !== 0) throw new HostFaultError(`${profile.errorPrefix}: the host refused to grow memory`)
      }
      if (failure !== undefined) throw failure instanceof Error ? failure : new Error(`${profile.errorPrefix}_TRAP`, { cause: failure })
    },
  }
}
