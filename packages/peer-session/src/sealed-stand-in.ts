/** For tests of programs that check the proofs of other runs (docs/HIDDEN_CODE.md): a text stands in for each receipt. All but the receipt checker's own part is as it is. */
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type * as Verifier from '../../materializer/src/wasi-process-verifier.js'

const receiptOf = (journal: Uint8Array, image?: Uint8Array) => utf8(`stands in for ${bytesToHex(sha256Sync(journal))} by ${image === undefined ? 'the reference image' : bytesToHex(image)}`)
export const standInReceipt = (journal: string, image?: Uint8Array): Uint8Array => receiptOf(utf8(journal), image)

/** For `vi.mock('../../materializer/src/wasi-process-verifier.js', …)`. */
export const standInVerifier = (real: typeof Verifier): typeof Verifier => ({
  ...real,
  loadedReceiptVerifier: () => ({
    verify: ({ receipt, journal, image }: { readonly receipt: Uint8Array; readonly journal: Uint8Array; readonly image?: Uint8Array }) => {
      if (bytesToHex(receipt) !== bytesToHex(receiptOf(journal, image))) throw new Error('WASI_PROCESS_PROOF_INVALID')
    },
  }),
})
