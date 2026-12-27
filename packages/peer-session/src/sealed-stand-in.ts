/** For tests of programs that check the proofs of other runs (docs/HIDDEN_CODE.md): a text stands in for each receipt. All but the receipt checker's own part is as it is. */
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type * as Verifier from '../../materializer/src/wasi-process-verifier.js'

export const standInReceipt = (journal: Uint8Array, image?: Uint8Array): Uint8Array => utf8(`stands in for ${bytesToHex(sha256Sync(journal))} by ${image === undefined ? 'the reference image' : bytesToHex(image)}`)

/** For `vi.mock('../../materializer/src/wasi-process-verifier.js', …)`. */
export const standInVerifier = (real: typeof Verifier): typeof Verifier => {
  const checker = {
    verify: ({ receipt, journal, image }: { readonly receipt: Uint8Array; readonly journal: Uint8Array; readonly image?: Uint8Array }) => {
      if (bytesToHex(receipt) !== bytesToHex(standInReceipt(journal, image))) throw new Error('WASI_PROCESS_PROOF_INVALID')
    },
    root: (): Uint8Array => { throw new Error('WASI_PROCESS_PROOF_MODULE_REFUSED') },
  }
  return { ...real, loadedReceiptVerifier: () => checker, wasiProcessReceiptVerifier: () => Promise.resolve(checker) }
}
