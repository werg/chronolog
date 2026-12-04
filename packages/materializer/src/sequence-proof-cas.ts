import { casRef, putBlobDag, type ContentAddressedStore } from '@chronolog/records'
import { createSequenceProofVerifier, type SequenceProofBundle, type SequenceProofLimits, type SequenceRequirement } from './sequence-proof.js'
import { readProofBlob } from './proof-blobs.js'
import { FuelMeter } from './wasm-sandbox.js'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { utf8 } from '@chronolog/canonical'
import { MAX_SEQUENCE_SIGNATURE_BYTES, normalizeSequenceSignatures } from './sequence-external-auth.js'

export interface SequenceReceiptRefs { readonly receiptRef: string; readonly journalRef: string }
export interface SequenceAuthenticationRefs extends SequenceReceiptRefs { readonly signaturesRef?: string }
export interface SequenceProofRefs {
  readonly projection: SequenceReceiptRefs
  readonly authentication: readonly SequenceAuthenticationRefs[]
}

/** Only receipts and public journals enter this DAG; witnesses never do. */
export async function putSequenceProof(cas: ContentAddressedStore, bundle: SequenceProofBundle): Promise<SequenceProofRefs> {
  if (!Array.isArray(bundle.authentication) || bundle.authentication.length < 1 || bundle.authentication.length > 16) throw new Error('SEQUENCE_BATCH_LIMIT')
  const put = async (proof: SequenceProofBundle['projection']): Promise<SequenceReceiptRefs> => {
    if (!(proof.receipt instanceof Uint8Array) || proof.receipt.length === 0 || proof.receipt.length > 1048576 ||
        !(proof.journal instanceof Uint8Array) || proof.journal.length > 32768) throw new Error('SEQUENCE_PROOF_BYTES_INVALID')
    const receipt = await putBlobDag(cas, proof.receipt, 'public'), journal = await putBlobDag(cas, proof.journal, 'public')
    return { receiptRef: casRef(receipt.hash), journalRef: casRef(journal.hash) }
  }
  const projection = await put(bundle.projection), authentication: SequenceAuthenticationRefs[] = []
  for (const proof of bundle.authentication as SequenceProofBundle['authentication']) {
    const refs = await put(proof)
    if (proof.signatures === undefined) authentication.push(refs)
    else {
      const bytes = utf8(canonicalJson(normalizeSequenceSignatures(proof.signatures) as unknown as JsonValue))
      if (bytes.length > MAX_SEQUENCE_SIGNATURE_BYTES) throw new Error('SEQUENCE_SIGNATURE_TABLE_INVALID')
      authentication.push({ ...refs, signaturesRef: casRef((await putBlobDag(cas, bytes, 'public')).hash) })
    }
  }
  return { projection, authentication }
}

/** One shared meter covers bounded CAS traversal and every linked receipt. */
export async function createSequenceCasProofVerifier(options: {
  readonly cas: ContentAddressedStore
  readonly wasm?: Uint8Array
  readonly precompiledModules?: Readonly<Record<string, WebAssembly.Module>>
}) {
  const verifier = await createSequenceProofVerifier(options.wasm, options)
  return {
    async verifyEvidence(refs: SequenceProofRefs, requirement: Pick<SequenceRequirement, 'source' | 'program'>, limits: SequenceProofLimits = {}) {
      if (!Array.isArray(refs.authentication) || refs.authentication.length < 1 || refs.authentication.length > 16) throw new Error('SEQUENCE_BATCH_LIMIT')
      const fuel = limits.fuel ?? new FuelMeter(2_000_000)
      const read = async (ref: SequenceReceiptRefs) => ({
        journal: await readProofBlob(options.cas, ref.journalRef, 32768, fuel),
        receipt: await readProofBlob(options.cas, ref.receiptRef, 1048576, fuel),
      })
      const projection = await read(refs.projection), authentication = []
      for (const proof of refs.authentication as readonly SequenceAuthenticationRefs[]) {
        const owned = await read(proof)
        if (proof.signaturesRef === undefined) authentication.push(owned)
        else {
          const bytes = await readProofBlob(options.cas, proof.signaturesRef, MAX_SEQUENCE_SIGNATURE_BYTES, fuel)
          const signatures = normalizeSequenceSignatures(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)))
          authentication.push({ ...owned, signatures })
        }
      }
      return verifier.verifyEvidence({ projection, authentication }, requirement, { ...limits, fuel })
    },
  }
}
