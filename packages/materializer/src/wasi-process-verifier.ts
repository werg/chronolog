import { utf8 } from '@chronolog/canonical'
import { createPinnedReceiptVerifier, type ReceiptProof } from './receipt-runtime.js'
import { SEQUENCE_METERED_VERIFIER_SHA256, SEQUENCE_VERIFIER_SHA256 } from './sequence-proof-artifact.js'
import type { FuelMeter } from './wasm-sandbox.js'

/**
 * The pinned receipt verifier for process proofs: Chronolog's one verifier (`chronolog:sequence-proof`,
 * built by tools/build-sequence-proof.mjs) with the WASI reference image compiled in, or an
 * explicit jet image the caller already trusts. Only the pinned bytes compile; nothing here is
 * caller code.
 */
export interface WasiProcessVerifierSource {
  /** `assets/sequence-verifier.wasm`; refused unless it hashes to the pinned digest. */
  readonly verifierWasm?: Uint8Array
  readonly precompiledModules?: Readonly<Record<string, WebAssembly.Module>>
}

export type WasiProcessReceiptVerifier = { verify(input: ReceiptProof, limits?: { readonly fuel?: FuelMeter; readonly maxMemoryBytes?: number }): void }

let cached: Promise<WasiProcessReceiptVerifier> | undefined

/** The pinned verifier, compiled once per process (a failed compilation is not cached). */
export function wasiProcessReceiptVerifier(source: WasiProcessVerifierSource = {}): Promise<WasiProcessReceiptVerifier> {
  if (source.precompiledModules === undefined && cached !== undefined) return cached
  const pending = createPinnedReceiptVerifier(source.verifierWasm, {
    verifierSha256: SEQUENCE_VERIFIER_SHA256, meteredSha256: SEQUENCE_METERED_VERIFIER_SHA256,
    builtin: 'chronolog:sequence-proof', errorPrefix: 'WASI_PROCESS_PROOF',
  }, source.precompiledModules === undefined ? {} : { precompiledModules: source.precompiledModules })
  if (source.precompiledModules === undefined) {
    cached = pending
    pending.catch(() => { if (cached === pending) cached = undefined })
  }
  return pending
}

/** The error a host gets for a process proof, whoever made it. */
export const WASI_PROCESS_PROOFS_OFF = 'WASI_PROCESS_PROOFS_OFF'

const PROCESS_JOURNAL = utf8('{"format":"chronolog-wasi-process-run/')

/**
 * Whether a receipt is about a process run, by its journal, as the verifier picks the image. No such
 * proof is taken: the pinned guest, and each jet of it, follows the rules of an earlier runtime.
 */
export const isWasiProcessJournal = (journal: Uint8Array): boolean => PROCESS_JOURNAL.every((byte, i) => journal[i] === byte)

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
