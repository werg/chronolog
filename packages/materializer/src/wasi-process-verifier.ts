import { bytesToHex, compileWasm, sha256Sync, unpackAhead, type PackedBytes } from '@chronolog/canonical'
import { createReceiptVerifier } from './receipt-runtime.js'
import { RECEIPT_VERIFIER_METERED_SHA256 } from './receipt-verifier-artifact.js'
import { SP1_RECEIPT_VERIFIER_METERED_SHA256 } from './sp1-receipt-verifier-artifact.js'
import { WASM_NATIVE_CHECKER_METERED_SHA256 } from './wasm-native-checker-artifact.js'
import { HostFaultError, PendingWasmCompileError } from './sandbox-errors.js'

/**
 * The pinned receipt verifiers for process proofs:
 * - `'risc0-wasi/v1'`: RISC Zero RV32IM STARK verifier (`tools/build-receipt-verifier.mjs`), with the WASI reference image compiled in.
 * - `'sp1-rv64-wasi/v1'`: SP1 Hypercube v6.10.0 RV64IM compressed STARK verifier (`tools/build-sp1-receipt-verifier.mjs`).
 * - `'wasm-native/v1'`: our own proofs of WebAssembly (`docs/WASM_NATIVE_PROOFS.md`, `tools/build-wasm-native-checker.ts`). The number is that of the proof's form (`proofs/wasm-native/checker/src/wire.rs`).
 *
 * Each verifier loads lazily on the first call that needs its profile.
 */
export type WasiProcessProofProfile = 'risc0-wasi/v1' | 'sp1-rv64-wasi/v1' | 'wasm-native/v1'
export type WasiProcessReceiptVerifier = ReturnType<typeof createReceiptVerifier>

export const WASI_PROCESS_MAX_RECEIPT_BYTES: Readonly<Record<WasiProcessProofProfile, number>> = {
  'risc0-wasi/v1': 1024 * 1024,
  'sp1-rv64-wasi/v1': 2 * 1024 * 1024,
  'wasm-native/v1': 2 * 1024 * 1024,
}

/** The largest program that the checker of `'wasm-native/v1'` takes (`MAX_MODULE_BYTES` in proofs/wasm-native/checker). */
export const WASM_NATIVE_MAX_MODULE_BYTES = 2 * 1024 * 1024

const ready: Partial<Record<WasiProcessProofProfile, WasiProcessReceiptVerifier>> = {}
const loading: Partial<Record<WasiProcessProofProfile, Promise<WasiProcessReceiptVerifier>>> = {}

/**
 * For a runtime that compiles no WebAssembly by itself (workerd): pass the statically imported
 * metered verifier module (`receipt-verifier-metered.wasm`, `sp1-receipt-verifier-metered.wasm` or `wasm-native-checker-metered.wasm`).
 */
export function installReceiptVerifierModule(module: WebAssembly.Module, profile: WasiProcessProofProfile = 'risc0-wasi/v1'): void {
  ready[profile] = createReceiptVerifier(module)
}

/** The verifier for `profile`, loaded and compiled once per thread. What failed is tried again by the next caller. */
export function wasiProcessReceiptVerifier(profile: WasiProcessProofProfile = 'risc0-wasi/v1'): Promise<WasiProcessReceiptVerifier> {
  const existing = ready[profile]
  if (existing !== undefined) return Promise.resolve(existing)
  const inflight = loading[profile]
  if (inflight !== undefined) return inflight
  const load = async (): Promise<WasiProcessReceiptVerifier> => {
    try {
      let packed: PackedBytes, expectedSha256: string, label: string
      if (profile === 'risc0-wasi/v1') {
        const mod = await import(/*! @chronolog-lazy */ './receipt-verifier-wasm.js')
        packed = mod.RECEIPT_VERIFIER_WASM
        expectedSha256 = RECEIPT_VERIFIER_METERED_SHA256
        label = 'receipt-verifier'
      } else if (profile === 'wasm-native/v1') {
        const mod = await import(/*! @chronolog-lazy */ './wasm-native-checker-wasm.js')
        packed = mod.WASM_NATIVE_CHECKER_WASM
        expectedSha256 = WASM_NATIVE_CHECKER_METERED_SHA256
        label = 'wasm-native-checker'
      } else {
        const mod = await import(/*! @chronolog-lazy */ './sp1-receipt-verifier-wasm.js')
        packed = mod.SP1_RECEIPT_VERIFIER_WASM
        expectedSha256 = SP1_RECEIPT_VERIFIER_METERED_SHA256
        label = 'sp1-receipt-verifier'
      }
      const bytes = await unpackAhead(packed)
      if (bytesToHex(sha256Sync(bytes)) !== expectedSha256) throw new Error('its bytes are not the pinned ones')
      return ready[profile] ??= createReceiptVerifier(await compileWasm(bytes, label, { cacheCode: true }))
    } catch (cause) {
      throw new HostFaultError('the verifier of process proofs did not load', { cause })
    } finally {
      delete loading[profile]
    }
  }
  return loading[profile] = load()
}

/** The same in the middle of a run. Not loaded yet, the run stops, and starts again once it is. */
export function loadedReceiptVerifier(profile: WasiProcessProofProfile = 'risc0-wasi/v1'): WasiProcessReceiptVerifier {
  const existing = ready[profile]
  if (existing !== undefined) return existing
  throw new PendingWasmCompileError(
    async () => { await wasiProcessReceiptVerifier(profile) },
    () => { throw new HostFaultError('the verifier of process proofs is not loaded') },
  )
}

/** Verifier memory: the pinned build's maximum (16 MiB) with headroom. */
export const WASI_PROCESS_VERIFIER_MEMORY = 32 * 1024 * 1024

/**
 * Fuel the verifier itself may use for one receipt, in sandbox units. Fixed, so whether one
 * receipt verifies within it is a property of the receipt bytes, the same on every replica.
 */
export const ZK_VERIFY_BUDGET = 4_000_000

/**
 * What `chronolog_proc.zk_verify` charges a process, in its own fuel units, beside the per-byte
 * host charge: fixed, independent of the receipt, and a small part of the default 500 M budget
 * (interpreting the same verifier in the process costs about 522 M).
 */
export const ZK_VERIFY_FUEL = 20_000_000
