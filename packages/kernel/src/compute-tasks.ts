/**
 * Kernel compute tasks (compute-pool.ts), run on the reducer host's pool. The first: signature checks.
 *
 * A worker checks signatures with the one acceptance rule (`verifyMLDSA65Sync`) and answers with a
 * receipt per signature it accepted. The session takes the receipts into its verification memo
 * (`acceptMLDSA65Receipts`); its own unchanged checks then find them there. So a pool never decides
 * what is accepted: a signature without a receipt (a forgery, a part the pool did not get to) is
 * checked on the session thread exactly as before. Workers are threads the session started, the
 * one channel receipts may come from (`collectMLDSA65Receipts`).
 */
import { acceptMLDSA65Receipts, collectMLDSA65Receipts, MLDSA65_VERIFY_MEMO_ENTRIES, verifyMLDSA65Sync } from '@chronolog/crypto'
import { perfCount } from '@chronolog/canonical'
import { verifyEnvelopeOuter, verifySignedFact, type EncryptedFactEnvelope, type SignedFact } from './codec.js'
import type { ComputePriority, ComputeRunner, ComputeTask } from './compute-pool.js'

/** One signature to check: a fact's (with its outer notice), an envelope's outer one, or a bare ML-DSA-65 one. */
export type SignatureCheck =
  | { readonly fact: SignedFact }
  | { readonly envelope: EncryptedFactEnvelope }
  | { readonly mldsa: { readonly publicKey: Uint8Array; readonly message: Uint8Array; readonly signature: Uint8Array } }

export const SIGNATURE_RECEIPTS_TASK = 'signature-receipts'

/** Per check, the receipts of the signatures it accepted (none for a rejected one). */
export const signatureReceiptsTask: ComputeTask<readonly SignatureCheck[], readonly (readonly string[])[]> = {
  kind: SIGNATURE_RECEIPTS_TASK,
  run(checks) {
    return checks.map(check => collectMLDSA65Receipts(() => {
      if ('fact' in check) verifySignedFact(check.fact)
      else if ('envelope' in check) verifyEnvelopeOuter(check.envelope, () => true)
      else verifyMLDSA65Sync(check.mldsa.publicKey, check.mldsa.message, check.mldsa.signature)
    }).receipts)
  },
}

/** Every task the kernel defines (what a compute worker serves). */
export const kernelComputeTasks: readonly ComputeTask[] = [signatureReceiptsTask as ComputeTask]

/**
 * Check `checks` on the pool and take the receipts, so the caller's own checks that follow find
 * them in the memo. A pool with workers that do not listen yet is skipped (the calling thread would
 * only do the same work earlier, while the caller waits); a pool without workers (`cap` 0) runs the
 * same path on its in-process endpoint. At most half the memo's size, so receipts are not forgotten
 * before they are used. Returns how many receipts were taken.
 */
export async function prewarmSignatures(pool: ComputeRunner | null | undefined, checks: readonly SignatureCheck[], priority: ComputePriority = 'ingest'): Promise<number> {
  if (pool === null || pool === undefined || checks.length === 0) return 0
  if (pool.cap > 0 && !pool.parallel) { pool.start(); return 0 }
  const taken = checks.length > MLDSA65_VERIFY_MEMO_ENTRIES / 2 ? checks.slice(0, MLDSA65_VERIFY_MEMO_ENTRIES / 2) : checks
  perfCount('pool.signatures.sent', taken.length)
  const answers = await pool.runBatch<SignatureCheck, readonly string[]>(SIGNATURE_RECEIPTS_TASK, taken, { priority })
  let accepted = 0
  for (const receipts of answers) accepted += acceptMLDSA65Receipts(receipts)
  perfCount('pool.signatures.receipts', accepted)
  return accepted
}
