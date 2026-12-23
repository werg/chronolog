import { createReceiptVerifier, type ReceiptProof } from './receipt-runtime.js'
import type { FuelMeter } from './wasm-sandbox.js'

/**
 * The pinned receipt verifier for process proofs: Chronolog's one checker (`receipt-verifier.wasm`,
 * built by tools/build-receipt-verifier.mjs) with the WASI reference image compiled in, or an
 * explicit jet image the caller already trusts. Only the pinned bytes compile; nothing here is
 * caller code.
 */
export interface WasiProcessVerifierSource {
  /** `assets/receipt-verifier.wasm`; refused unless it hashes to the pinned digest. */
  readonly verifierWasm?: Uint8Array
  readonly precompiledModules?: Readonly<Record<string, WebAssembly.Module>>
}

export type WasiProcessReceiptVerifier = { verify(input: ReceiptProof, limits?: { readonly fuel?: FuelMeter; readonly maxMemoryBytes?: number }): void }

let cached: Promise<WasiProcessReceiptVerifier> | undefined

/** The pinned verifier, compiled once per process (a failed compilation is not cached). */
export function wasiProcessReceiptVerifier(source: WasiProcessVerifierSource = {}): Promise<WasiProcessReceiptVerifier> {
  if (source.precompiledModules === undefined && cached !== undefined) return cached
  const pending = createReceiptVerifier(source.verifierWasm, source.precompiledModules === undefined ? {} : { precompiledModules: source.precompiledModules })
  if (source.precompiledModules === undefined) {
    cached = pending
    pending.catch(() => { if (cached === pending) cached = undefined })
  }
  return pending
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
