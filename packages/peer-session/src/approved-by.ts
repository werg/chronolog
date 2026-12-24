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
export function testApprovalWindow({ origin, object = async () => null, readers = [], passkey = 1, now }: { readonly origin: string; readonly object?: (what: ApprovalObject) => Promise<Uint8Array | null>; readonly readers?: readonly EntryReader[]; readonly passkey?: number; readonly now?: () => number }): TestApprovalWindow {
  const kind = entryKind([...readers, readMerge, readAuthority], now), secret = testPasskey(passkey), shown: Shown[] = []
  /** The entries of one call, which are shown together. */
  const begin = () => {
    let agree!: (said: ReturnType<Awaited<ReturnType<typeof kind.show>>['yes']>) => void
    const agreed = new Promise<Awaited<ReturnType<Awaited<ReturnType<typeof kind.show>>['yes']>>>(resolve => { agree = resolve })
    return { of: [] as { log: string; creator: string; domain: string; parts: Uint8Array }[], agreed, agree, sealed: 0 }
  }
  let call = begin()
  return {
    shown,
    async key(creator) {
      const publicKey = mldsa65PublicKeyFromSeedSync(await secret.derive(approvalPurpose(creator)))
      return { id: bytesToHex(principalIdSync(publicKey)), publicKey }
    },
    approver: { ask: async ({ log, creator, domain, draft, more }) => {
      const mine = call, { of, agreed, agree } = mine, which = of.push({ log, creator, domain, parts: encodeKernelCbor(draftParts(draft, NO_SEED)) }) - 1
      if (more !== true) {
        call = begin()
        agree((async () => {
          const asked = await kind.show({ origin, of, object: checkedObjects(object) })
          shown.push(asked.shown)
          return asked.yes(secret)
        })())
      }
      const { answer, then } = await agreed
      return { publicKey: answer as Uint8Array, askedFrom: origin, seal: async entry => {
        try { return then!.answer({ which, ...entry }) as Awaited<ReturnType<ApprovedSigner['seal']>> } finally { if (++mine.sealed === of.length) then!.end() }
      } }
    } },
  }
}
