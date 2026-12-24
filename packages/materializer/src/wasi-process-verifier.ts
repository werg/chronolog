import { bytesToHex, compileWasm, sha256Sync, unpackAhead } from '@chronolog/canonical'
import { createReceiptVerifier } from './receipt-runtime.js'
import { RECEIPT_VERIFIER_METERED_SHA256 } from './receipt-verifier-artifact.js'
import { HostFaultError, PendingWasmCompileError } from './sandbox-errors.js'

/**
 * The pinned receipt verifier for process proofs: Chronolog's one checker (tools/build-receipt-verifier.mjs), with the WASI reference image compiled in. A run
 * may ask for it (`chronolog_proc.zk_verify`), so every device has to have it: it is a part of this package, which loads with the first call that needs it, and
 * no option.
 */
export type WasiProcessReceiptVerifier = ReturnType<typeof createReceiptVerifier>

let ready: WasiProcessReceiptVerifier | undefined, loading: Promise<WasiProcessReceiptVerifier> | undefined

/** For a runtime that compiles no WebAssembly by itself (workerd): the package's `receipt-verifier-metered.wasm`, imported there as a module. */
export function installReceiptVerifierModule(module: WebAssembly.Module): void { ready = createReceiptVerifier(module) }

/** The verifier, loaded and compiled once for each thread. What failed is tried again by the next who asks. */
export function wasiProcessReceiptVerifier(): Promise<WasiProcessReceiptVerifier> {
  if (ready !== undefined) return Promise.resolve(ready)
  if (loading !== undefined) return loading
  const load = async (): Promise<WasiProcessReceiptVerifier> => {
    try {
      const { RECEIPT_VERIFIER_WASM } = await import(/*! @chronolog-lazy */ './receipt-verifier-wasm.js'), bytes = await unpackAhead(RECEIPT_VERIFIER_WASM)
      if (bytesToHex(sha256Sync(bytes)) !== RECEIPT_VERIFIER_METERED_SHA256) throw new Error('its bytes are not the pinned ones')
      return ready ??= createReceiptVerifier(await compileWasm(bytes, 'receipt-verifier'))
    } catch (cause) { throw new HostFaultError('the verifier of process proofs did not load', { cause }) } finally { loading = undefined }
  }
  return loading = load()
}

/** The same in the middle of a run. Not loaded yet, the run stops, and starts again once it is. */
export function loadedReceiptVerifier(): WasiProcessReceiptVerifier {
  if (ready !== undefined) return ready
  throw new PendingWasmCompileError(async () => { await wasiProcessReceiptVerifier() }, () => { throw new HostFaultError('the verifier of process proofs is not loaded') })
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
