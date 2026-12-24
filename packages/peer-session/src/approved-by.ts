import { bytesToHex, hexToBytes, principalIdSync, sha256Sync, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { copyBySealing, draftParts, encodeKernelCbor, entryId, entryRoot, sealEntries } from '@chronolog/kernel'
import { NO_SEED, type ApprovalObject } from './approval.js'
import { approvalPurpose, entryKind, NotShown, objectHolds, readAuthority, readMerge, type EntryReader, type ObjectReader, type Shown } from './approval-page.js'
import type { ApprovedSigner, Approver } from './log-approver.js'
import type { PasskeySecret } from './passkey.js'

/** Says yes to whatever `from` asks, and signs as `key`. */
export const approvedBy = (key: { readonly publicKey: Uint8Array; readonly signingSeed: Uint8Array }, from: string): Approver => ({
  ask: async ({ log, domain, draft }) => ({
    publicKey: key.publicKey, askedFrom: from,
    seal: async ({ at, seed, sealing }) => {
      const id = entryId({ log: hexToBytes(log), domain, by: principalIdSync(key.publicKey), at }, entryRoot(seed, draftParts({ ...draft, approved: { from } }, seed)))
      return sealEntries([sealing === null ? id : copyBySealing(id, sealing)], key.signingSeed)[0]!
    },
  }),
})

/** A passkey whose secrets are its number. */
export const testPasskey = (number: number): PasskeySecret => ({
  derive: async purpose => sha256Sync(utf8(`${number} ${purpose.join(' ')}`)) as Uint8Array<ArrayBuffer>,
  lock: () => Promise.reject(new Error('NOT_IN_TESTS')), unlock: () => Promise.reject(new Error('NOT_IN_TESTS')),
})

/** What the window's port does with an object that a page hands over. */
export const checkedObjects = (object: (what: ApprovalObject) => Promise<Uint8Array | null>): ObjectReader => async what => {
  const bytes = await object(what)
  if (bytes === null || !objectHolds(what, bytes)) throw new NotShown(`The page has no such ${Object.keys(what).join(' ')}`)
  return bytes
}

export interface TestApprovalWindow {
  readonly approver: Approver
  /** What it showed, the last one last. */
  readonly shown: readonly Shown[]
  /** Its passkey's key in the log that `creator` began. */
  key(creator: string): Promise<{ readonly id: string; readonly publicKey: Uint8Array }>
}
/** The approval window without a browser: it reads and shows what the real one does, says yes to all it can show, and rejects with `NotShown` for the rest. */
export function testApprovalWindow({ origin, object = async () => null, readers = [], passkey = 1 }: { readonly origin: string; readonly object?: (what: ApprovalObject) => Promise<Uint8Array | null>; readonly readers?: readonly EntryReader[]; readonly passkey?: number }): TestApprovalWindow {
  const kind = entryKind([...readers, readMerge, readAuthority]), secret = testPasskey(passkey), shown: Shown[] = []
  return {
    shown,
    async key(creator) {
      const publicKey = mldsa65PublicKeyFromSeedSync(await secret.derive(approvalPurpose(creator)))
      return { id: bytesToHex(principalIdSync(publicKey)), publicKey }
    },
    approver: { ask: async ({ log, creator, domain, draft }) => {
      const asked = await kind.show({ origin, of: [{ log, creator, domain, parts: encodeKernelCbor(draftParts(draft, NO_SEED)) }], object: checkedObjects(object) })
      shown.push(asked.shown)
      const { answer, then } = await asked.yes(secret)
      return { publicKey: answer as Uint8Array, askedFrom: origin, seal: async entry => {
        try { return then!.answer({ which: 0, ...entry }) as Awaited<ReturnType<ApprovedSigner['seal']>> } finally { then!.end() }
      } }
    } },
  }
}
