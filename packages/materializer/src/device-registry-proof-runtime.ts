/** Internal qualification adapter for the pinned ML-DSA guest.
 * Not exported by the package and not an observation authorization entrypoint.
 * The public profile remains disabled until real receipt qualification succeeds. */
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { DEFAULT_RUNTIME_MANIFEST } from '@chronolog/protocol'
import { UnsupportedReducerRuntimeError } from './sandbox-errors.js'
import { DEVICE_REGISTRY_VERIFIER_SHA256, DEVICE_REGISTRY_METERED_VERIFIER_SHA256 } from './device-registry-proof-artifact.js'
import { FuelMeter, FuelExhaustedError, hostBytesFuel, instrumentWasmModule, WASM_DEPTH_GLOBAL_EXPORT, WASM_FUEL_GLOBAL_EXPORT, WASM_INSTRUCTIONS_PER_FUEL, WASM_MAX_CALL_DEPTH, WasmStackExhaustedError } from './wasm-sandbox.js'

import { isSigningPublicKeyHex } from '@chronolog/protocol'
import { XWING_PUBLIC_KEY_BYTES } from '@chronolog/crypto'
import type { DeviceRegistryProjection, DeviceRegistryProjectionProof, DeviceRegistryProjectionRequirement, DeviceRegistryProofLimits, DeviceRegistryProofVerifierOptions } from './device-registry-proof.js'

interface VerifierExports extends WebAssembly.Exports {
  readonly memory: WebAssembly.Memory
  readonly chronolog_zk_alloc: (size: number) => number
  readonly chronolog_zk_free: (ptr: number, size: number) => void
  readonly chronolog_zk_verify: (receipt: number, receiptLength: number, journal: number, journalLength: number) => number
}

function statement(bytes: Uint8Array): DeviceRegistryProjection {
  if (bytes.length > 32768) throw new Error('DEVICE_PROOF_JOURNAL_LIMIT')
  const value: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
  if (value === null || typeof value !== 'object' || Array.isArray(value)) throw new Error('DEVICE_PROOF_STATEMENT_INVALID')
  const s = value as Record<string, unknown>
  const fields = ['format', 'source', 'target', 'publicKey', 'wrapKey', 'coverage', 'valid']
  if (Object.keys(s).length !== fields.length || fields.some(k => !Object.hasOwn(s, k)) ||
      s.format !== 'chronolog-device-registry-projection/v2' || typeof s.valid !== 'boolean' ||
      ['source', 'target'].some(k => typeof s[k] !== 'string' || !/^[0-9a-f]{64}$/.test(s[k])) ||
      !isSigningPublicKeyHex(s.publicKey) || typeof s.wrapKey !== 'string' || !new RegExp(`^[0-9a-f]{${XWING_PUBLIC_KEY_BYTES * 2}}$`, 'u').test(s.wrapKey) ||
      !Array.isArray(s.coverage) || s.coverage.length > 128) throw new Error('DEVICE_PROOF_STATEMENT_INVALID')
  if (s.coverage.some(id => typeof id !== 'string' || !/^[0-9a-f]{64}$/.test(id))) throw new Error('DEVICE_PROOF_COVERAGE_INVALID')
  const coverage = [...new Set(s.coverage as string[])].sort()
  if (coverage.length !== s.coverage.length || coverage.some((id, i) => id !== (s.coverage as unknown[])[i])) throw new Error('DEVICE_PROOF_COVERAGE_INVALID')
  const result: DeviceRegistryProjection = { format: s.format, source: s.source as string, target: s.target as string, publicKey: s.publicKey,
    wrapKey: s.wrapKey, coverage, valid: s.valid }
  // The guest emits one exact struct encoding. Reject duplicate JSON keys,
  // reordered fields and alternate encodings before interpreting the statement.
  if (new TextDecoder().decode(bytes) !== JSON.stringify(result)) throw new Error('DEVICE_PROOF_JOURNAL_ENCODING')
  return result
}

/** The standard verifier code hash and guest image are pinned locally, never chosen by a publisher. */
export async function createPinnedDeviceRegistryProofVerifier(wasm: Uint8Array | undefined, options: DeviceRegistryProofVerifierOptions = {}): Promise<{
  verify(proof: DeviceRegistryProjectionProof, requirement: DeviceRegistryProjectionRequirement, limits?: DeviceRegistryProofLimits): DeviceRegistryProjection
}> {
  let module = options.precompiledModules?.[DEVICE_REGISTRY_METERED_VERIFIER_SHA256]
  if (module === undefined) {
    if (wasm === undefined || DEVICE_REGISTRY_VERIFIER_SHA256.length !== 64 || bytesToHex(sha256Sync(wasm)) !== DEVICE_REGISTRY_VERIFIER_SHA256) throw new Error('DEVICE_PROOF_VERIFIER_MISMATCH')
    try {
      const instrumented = instrumentWasmModule(wasm)
      if (bytesToHex(sha256Sync(instrumented.bytes)) !== DEVICE_REGISTRY_METERED_VERIFIER_SHA256) throw new Error('DEVICE_PROOF_INSTRUMENTATION_MISMATCH')
      module = await WebAssembly.compile(instrumented.bytes)
    } catch (error) {
      const failure = new UnsupportedReducerRuntimeError('device-registry-proof verifier compilation unavailable', {
        ...DEFAULT_RUNTIME_MANIFEST,
        builtins: { ...DEFAULT_RUNTIME_MANIFEST.builtins, 'chronolog:device-registry-proof': `sha256-${DEVICE_REGISTRY_METERED_VERIFIER_SHA256}` },
      }, DEFAULT_RUNTIME_MANIFEST)
      failure.cause = error
      throw failure
    }
  }
  const compiled = module
  const requiredExports = { memory: 'memory', chronolog_zk_alloc: 'function', chronolog_zk_free: 'function', chronolog_zk_verify: 'function', [WASM_FUEL_GLOBAL_EXPORT]: 'global', [WASM_DEPTH_GLOBAL_EXPORT]: 'global' }
  const actualExports = new Map(WebAssembly.Module.exports(module).map(item => [item.name, item.kind]))
  if (Object.entries(requiredExports).some(([name, kind]) => actualExports.get(name) !== kind)) throw new Error('DEVICE_PROOF_ABI_INVALID')
  if (WebAssembly.Module.imports(module).length !== 0) throw new Error('DEVICE_PROOF_AMBIENT_IMPORTS')
  return {
    verify(input, requirement, limits = {}) {
      if (!Number.isSafeInteger(limits.maxMemoryBytes ?? 64 * 1024 * 1024) || (limits.maxMemoryBytes ?? 64 * 1024 * 1024) < 64 * 1024 * 1024) throw new Error('DEVICE_PROOF_MEMORY_LIMIT')
      const fuel = limits.fuel ?? new FuelMeter(8_000_000)
      const receiptInput = input.receipt, journalInput = input.journal
      if (!(receiptInput instanceof Uint8Array) || receiptInput.length === 0 || receiptInput.length > 1024 * 1024 || !(journalInput instanceof Uint8Array) || journalInput.length > 32768) throw new Error('DEVICE_PROOF_BYTES_INVALID')
      // Parse and verify the same owned bytes, even if a caller uses a shared
      // buffer that another worker can change during verification.
      const proof = { receipt: Uint8Array.from(receiptInput), journal: Uint8Array.from(journalInput) }
      const output = statement(proof.journal)
      for (const key of ['source', 'target', 'publicKey', 'wrapKey'] as const) {
        if (output[key] !== requirement[key]) throw new Error('DEVICE_PROOF_QUERY_MISMATCH')
      }
      const covered = new Set(output.coverage)
      if (!Array.isArray(requirement.coverage) || requirement.coverage.length > 128 || requirement.coverage.some((id: unknown) => typeof id !== 'string' || !covered.has(id))) throw new Error('DEVICE_PROOF_COVERAGE_INCOMPLETE')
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
        if (receipt === 0 || journal === 0) throw new Error('DEVICE_PROOF_ALLOCATION_FAILED')
        new Uint8Array(exports.memory.buffer, receipt, proof.receipt.length).set(proof.receipt)
        new Uint8Array(exports.memory.buffer, journal, proof.journal.length).set(proof.journal)
        if (exports.chronolog_zk_verify(receipt, proof.receipt.length, journal, proof.journal.length) !== 1) throw new Error('DEVICE_PROOF_INVALID')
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
      if (failure !== undefined) throw failure instanceof Error ? failure : new Error('DEVICE_PROOF_TRAP', { cause: failure })
      return output
    },
  }
}
