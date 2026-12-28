/**
 * For tests of programs that check the proofs of other runs (docs/HIDDEN_CODE.md): a text stands in for each proof. All but the verifier's own part is as it is. One by no image is there only for
 * `run-axioms`, which can't say yet what the program that it knows nothing of is known by: the real verifier has no such proofs.
 */
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type * as Verifier from '../../materializer/src/process-proof-verifier.js'

export const standInProof = (run: Uint8Array, image?: Uint8Array): Uint8Array => utf8(`wasm-native/ stands in for ${bytesToHex(sha256Sync(run))} by ${image === undefined ? 'no image' : bytesToHex(image)}`)

/** For `vi.mock('../../materializer/src/process-proof-verifier.js', …)`. */
export const standInVerifier = (real: typeof Verifier): typeof Verifier => {
  const verifier: Verifier.ProcessProofVerifier = {
    verify: ({ proof, run, image }) => {
      if (bytesToHex(proof) !== bytesToHex(standInProof(run, image))) throw new Error('WASI_PROCESS_PROOF_INVALID')
    },
    verifyBatch: () => { throw new Error('WASI_PROCESS_PROOF_INVALID') },
    verifySliceChain: () => { throw new Error('WASI_PROCESS_PROOF_INVALID') },
    knownBy: () => { throw new Error('WASI_PROCESS_PROOF_MODULE_REFUSED') },
    root: () => { throw new Error('WASI_PROCESS_PROOF_MODULE_REFUSED') },
  }
  return { ...real, loadedProcessProofVerifier: () => verifier, processProofVerifier: () => Promise.resolve(verifier) }
}
