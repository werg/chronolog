/** The approval window with a kind of a host's own that also changes whose keys count, as a ledger's accounts do. What it signs is text, so that the page can look at all of it. */
import { bytesToHex } from '@chronolog/peer-session/canonical'
import { NotShown, serveApprovals, type ApprovalKind } from '@chronolog/peer-session/approval-window'
import { signMLDSA65Sync } from '../../packages/crypto/src/index.js'

type Ways = NonNullable<ApprovalKind['ways']>
type Keys = Parameters<Awaited<ReturnType<Ways>>['yes']>[0]['held']
const text = (of: unknown) => new TextEncoder().encode(JSON.stringify(of))
const account: ApprovalKind = {
  kind: 'account',
  show: async ({ of }) => ({ shown: { writes: [{ title: 'Pay 5?', facts: [['To', String((of as { to: unknown }).to)]] }], yes: 'Pay 5' }, yes: async () => ({ answer: 'paid' }) }),
  ways: async ({ act, of, held, made }) => {
    const { members, waitMs } = of as { members: readonly string[]; waitMs: number }, id = (key?: { id: Uint8Array }) => (key === undefined ? null : bytesToHex(key.id))
    if (!Array.isArray(members)) throw new NotShown('This account can\'t be read.')
    const says = text({ act, held: [id(held.passkey), id(held.code)], made: [id(made.passkey), id(made.code)], members }), mine = [id(held.passkey), id(held.code)]
    return {
      shown: { title: act === 'stop' ? 'Stop the change of this account?' : 'Change the account?', facts: [] },
      others: members.filter(m => !mine.includes(m)).map(id => ({ id, as: 'passkey' as const })), waitMs: act === 'recover' && held.passkey === undefined ? waitMs : 0,
      yes: async ({ held, made }) => ({ says, signed: [held, made].flatMap(({ passkey, code }: Keys) => [passkey, code]).filter(k => k !== undefined).map(k => ({ publicKey: k.publicKey, signature: signMLDSA65Sync(k.signingSeed, says) })) }),
    }
  },
}
serveApprovals({ root: document.querySelector('main')!, passkey: { rpId: location.hostname, name: 'Approvals' }, kinds: [account] })
