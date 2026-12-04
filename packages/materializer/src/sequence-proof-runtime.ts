import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST } from '@chronolog/protocol'
import { UnsupportedReducerRuntimeError } from './sandbox-errors.js'
import { SEQUENCE_VERIFIER_SHA256, SEQUENCE_METERED_VERIFIER_SHA256 } from './sequence-proof-artifact.js'
import { FuelMeter, FuelExhaustedError, hostBytesFuel, instrumentWasmModule, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_INSTRUCTIONS_PER_FUEL, WASM_MAX_CALL_DEPTH, WasmStackExhaustedError } from './wasm-sandbox.js'
import type { SequenceProof, SequenceProofLimits } from './sequence-proof.js'

interface VerifierExports extends WebAssembly.Exports {
  readonly memory: WebAssembly.Memory
  readonly chronolog_zk_alloc: (size: number) => number
  readonly chronolog_zk_free: (ptr: number, size: number) => void
  readonly chronolog_zk_verify: (receipt: number, receiptLength: number, journal: number, journalLength: number) => number
}

/** Internal receipt verifier; callers must additionally bind source/program/coverage and every batch. */
export async function createSequenceReceiptVerifier(wasm: Uint8Array | undefined, options: {
  readonly precompiledModules?: Readonly<Record<string, WebAssembly.Module>>
} = {}): Promise<{ verify(input: SequenceProof, limits?: SequenceProofLimits): void }> {
  let module = options.precompiledModules?.[SEQUENCE_METERED_VERIFIER_SHA256]
  if (module === undefined) {
    if (wasm === undefined || SEQUENCE_VERIFIER_SHA256.length !== 64 || bytesToHex(sha256Sync(wasm)) !== SEQUENCE_VERIFIER_SHA256) throw new Error('SEQUENCE_PROOF_VERIFIER_MISMATCH')
    try {
      const instrumented = instrumentWasmModule(wasm)
      if (bytesToHex(sha256Sync(instrumented.bytes)) !== SEQUENCE_METERED_VERIFIER_SHA256) throw new Error('SEQUENCE_PROOF_INSTRUMENTATION_MISMATCH')
      module = await WebAssembly.compile(instrumented.bytes)
    } catch (error) {
      const failure = new UnsupportedReducerRuntimeError('sequence-proof verifier compilation unavailable', {
        ...DEFAULT_RUNTIME_MANIFEST,
        builtins: { ...DEFAULT_RUNTIME_MANIFEST.builtins, 'chronolog:sequence-proof': `sha256-${SEQUENCE_METERED_VERIFIER_SHA256}` },
      }, DEFAULT_RUNTIME_MANIFEST)
      failure.cause = error
      throw failure
    }
  }
  const compiled = module
  const requiredExports = { memory: 'memory', chronolog_zk_alloc: 'function', chronolog_zk_free: 'function', chronolog_zk_verify: 'function', [WASM_FUEL_GLOBAL_EXPORT]: 'global', [WASM_DEPTH_GLOBAL_EXPORT]: 'global' }
  const actualExports = new Map(WebAssembly.Module.exports(module).map(item => [item.name, item.kind]))
  if (Object.entries(requiredExports).some(([name, kind]) => actualExports.get(name) !== kind)) throw new Error('SEQUENCE_PROOF_ABI_INVALID')
  if (WebAssembly.Module.imports(module).length !== 0) throw new Error('SEQUENCE_PROOF_AMBIENT_IMPORTS')
  return {
    verify(input, limits = {}) {
      if (!Number.isSafeInteger(limits.maxMemoryBytes ?? 16 * 1024 * 1024) || (limits.maxMemoryBytes ?? 16 * 1024 * 1024) < 16 * 1024 * 1024) throw new Error('SEQUENCE_PROOF_MEMORY_LIMIT')
      const fuel = limits.fuel ?? new FuelMeter(2_000_000)
      const receiptInput = input.receipt, journalInput = input.journal
      if (!(receiptInput instanceof Uint8Array) || receiptInput.length === 0 || receiptInput.length > 1024 * 1024 || !(journalInput instanceof Uint8Array) || journalInput.length > 32768) throw new Error('SEQUENCE_PROOF_BYTES_INVALID')
      // Parse and verify the same owned bytes, even if a caller uses a shared
      // buffer that another worker can change during verification.
      const proof = { receipt: Uint8Array.from(receiptInput), journal: Uint8Array.from(journalInput) }
      // Each verification gets isolated bounded memory; a trap cannot poison the next verification.
      const exports = new WebAssembly.Instance(compiled).exports as VerifierExports
      const counter = exports[WASM_FUEL_GLOBAL_EXPORT] as WebAssembly.Global
      const depth = exports[WASM_DEPTH_GLOBAL_EXPORT] as WebAssembly.Global
      fuel.charge(hostBytesFuel(proof.receipt.length + proof.journal.length))
      const perFuel = BigInt(WASM_INSTRUCTIONS_PER_FUEL), budget = BigInt(fuel.remaining) * perFuel
      counter.value = budget
      depth.value = 0
      let failure: unknown
      try {
        const receipt = exports.chronolog_zk_alloc(proof.receipt.length), journal = exports.chronolog_zk_alloc(proof.journal.length)
        if (receipt === 0 || journal === 0) throw new Error('SEQUENCE_PROOF_ALLOCATION_FAILED')
        new Uint8Array(exports.memory.buffer, receipt, proof.receipt.length).set(proof.receipt)
        new Uint8Array(exports.memory.buffer, journal, proof.journal.length).set(proof.journal)
        if (exports.chronolog_zk_verify(receipt, proof.receipt.length, journal, proof.journal.length) !== 1) throw new Error('SEQUENCE_PROOF_INVALID')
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
      }
      if (failure !== undefined) throw failure instanceof Error ? failure : new Error('SEQUENCE_PROOF_TRAP', { cause: failure })
    },
  }
}
