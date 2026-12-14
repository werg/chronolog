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
import { ComputeSkippedError, type ComputePriority, type ComputeRunner, type ComputeTask } from './compute-pool.js'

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

/** Fewer checks than this are not prewarmed: the caller checks them about as fast as a worker round trip. */
export const PREWARM_MIN_CHECKS = 8

/**
 * Check `checks` on the pool and take the receipts, so the caller's own checks that follow find
 * them in the memo. Opportunistic: each part (one per worker) runs only on a worker free now, never
 * queued behind other work and never on the calling thread, which would only do the same work
 * earlier while the caller waits; a part that finds none is skipped and checked by the caller as
 * usual. One part per worker free when it starts. Skipped too: a pool whose workers do not listen yet, and fewer than `PREWARM_MIN_CHECKS`
 * checks. A pool without workers (`cap` 0) runs the same path on its in-process endpoint. At most
 * half the memo's size, so receipts are not forgotten before they are used. Returns how many
 * receipts were taken.
 */
export async function prewarmSignatures(pool: ComputeRunner | null | undefined, checks: readonly SignatureCheck[], priority: ComputePriority = 'ingest'): Promise<number> {
  if (pool === null || pool === undefined || checks.length < PREWARM_MIN_CHECKS) return 0
  if (pool.cap > 0 && !pool.parallel) { pool.start(); return 0 }
  const taken = checks.length > MLDSA65_VERIFY_MEMO_ENTRIES / 2 ? checks.slice(0, MLDSA65_VERIFY_MEMO_ENTRIES / 2) : checks
  // One part per worker free now (one in process): a part more would only be skipped
  const size = Math.ceil(taken.length / Math.max(1, Math.min(pool.cap, pool.idle)))
  const parts: (readonly SignatureCheck[])[] = []
  for (let i = 0; i < taken.length; i += size) parts.push(taken.slice(i, i + size))
  const answers = await Promise.allSettled(parts.map(part =>
    pool.runTask<readonly (readonly string[])[]>(SIGNATURE_RECEIPTS_TASK, part, { priority, opportunistic: true })))
  let accepted = 0
  answers.forEach((answer, i) => {
    if (answer.status === 'fulfilled') {
      perfCount('pool.signatures.sent', parts[i]!.length)
      for (const receipts of answer.value) accepted += acceptMLDSA65Receipts(receipts)
    } else if (answer.reason instanceof ComputeSkippedError) {
      perfCount('pool.signatures.skipped', parts[i]!.length)
    }
  })
  perfCount('pool.signatures.receipts', accepted)
  return accepted
}
