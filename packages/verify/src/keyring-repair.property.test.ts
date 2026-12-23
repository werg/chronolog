/**
 * Layer 3: enrolling a keyring is idempotent and repairing. A keyring's enrollment is interrupted
 * in random ways (its lockbox uploads fail, it is admitted without its wrap key, the host loses its
 * lockboxes, the group rotates), and the admin device enrolls it again. Whatever the sequence:
 *   - an enrollment that returns leaves the host holding the keyring's wrap key and a lockbox of
 *     every epoch, each opening with the keyring's keys to the epoch key the admin holds;
 *   - it reports `created` exactly when the keyring was not a member, and `repaired` exactly when
 *     it was one and the host lacked its wrap key or a lockbox;
 *   - enrolling a complete keyring again changes nothing: no fact, no upload, `{ created: false,
 *     repaired: false }`;
 *   - a lockbox slot is write-once: a box the host holds is never replaced, only a missing one filled.
 */
import { describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  createLog,
  createLogIdentity,
  generateEpochKey,
  groupEpoch,
  openGroupLockbox,
  LogApplicationSession,
  LogService,
  LogSession,
  type GroupLockbox,
  type LogServiceApi,
} from '@chronolog/peer-session'
import { keptLockbox } from '@chronolog/peer-session/testing'

const GROUP = 'e'.repeat(64)

type Step =
  /** Enroll with the host refusing lockbox uploads: the enrollment stops part way. */
  | { readonly kind: 'interrupted' }
  /** Admit the keyring with no wrap key (a tab closed between the admission and the wrap key). */
  | { readonly kind: 'bare-admit' }
  /** The host loses every lockbox it held for the keyring. */
  | { readonly kind: 'lose' }
  /** Admit and remove a member: the group's next epoch. */
  | { readonly kind: 'rotate' }
  /** Enroll with a working host. */
  | { readonly kind: 'enroll' }

const stepArb: fc.Arbitrary<Step> = fc.oneof(
  fc.constant({ kind: 'interrupted' as const }),
  fc.constant({ kind: 'bare-admit' as const }),
  fc.constant({ kind: 'lose' as const }),
  fc.constant({ kind: 'rotate' as const }),
  fc.constant({ kind: 'enroll' as const }),
)

async function keyringLog() {
  const hostStore = new MemoryBytesStore()
  const host = new LogService({ identity: createLogIdentity(), store: hostStore })
  const owner = createLogIdentity()
  const key = generateEpochKey()
  const genesis = await createLog(host, {
    creator: owner, creatorAccountId: 'acct:owner',
    domains: [{ domain: 'notes', privacy: { content: { group: GROUP } }, isDefaultDomain: true, topics: ['notes'] }],
    initialGroups: [groupEpoch(GROUP, key)],
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
  return { host, hostStore, owner, key, genesis }
}

describe('keyring enrollment repair (Layer 3)', () => {
  it('re-enrolling repairs exactly what the host lacks, never replaces a slot, and is a no-op once complete', async () => {
    await fc.assert(fc.asyncProperty(fc.array(stepArb, { minLength: 1, maxLength: 6 }), async steps => {
      const { host, hostStore, owner, key, genesis } = await keyringLog()
      const io = { failLockboxes: false, uploads: 0, facts: 0 }
      const wrapped = new Proxy(host, {
        get(target, prop, receiver) {
          const value = Reflect.get(target, prop, receiver)
          if (prop === 'storeLockboxes') {
            return async (...args: Parameters<LogService['storeLockboxes']>) => {
              io.uploads += 1
              if (io.failLockboxes) throw new Error('NETWORK_DOWN')
              return target.storeLockboxes(...args)
            }
          }
          if (prop === 'submitAuthorityFact') return async (...args: Parameters<LogService['submitAuthorityFact']>) => { io.facts += 1; return target.submitAuthorityFact(...args) }
          return typeof value === 'function' ? value.bind(target) : value
        },
      }) as LogServiceApi
      const a = await LogApplicationSession.open({ genesis, identity: owner, host: wrapped, store: new MemoryBytesStore(), syncIntervalMs: 0 })
      a.session.setGroupKey(GROUP, 1, key)
      await a.sync()
      const keyring = createLogIdentity({ signingSeed: new Uint8Array(32).fill(4), wrapSeed: new Uint8Array(64).fill(6) })
      const pk = keyring.publicKeyHex
      const epochs = () => a.session.authority!.latest().registers.groups.get(GROUP)!.currentEpoch
      const boxes = async () => {
        const out = new Map<number, GroupLockbox>()
        for (let epoch = 1; epoch <= epochs(); epoch++) {
          const lb = await keptLockbox(host, genesis.logId, GROUP, epoch, pk, keyring)
          if (lb !== null) out.set(epoch, lb)
        }
        return out
      }
      const isMember = () => a.members().some(m => m.principalHex === pk)
      const hasWrapKey = () => a.session.authority!.latest().registers.wrapKeys.has(pk)
      // Every box the host holds for the keyring, as first stored: a slot keeps it until the host loses it
      const kept = new Map<number, GroupLockbox>()
      const checkKept = async () => {
        const now = await boxes()
        for (const [epoch, lb] of kept) expect(now.get(epoch)).toEqual(lb)
        for (const [epoch, lb] of now) if (!kept.has(epoch)) kept.set(epoch, lb)
      }
      let filler = 0
      try {
        for (const step of steps) {
          if (step.kind === 'interrupted') {
            io.failLockboxes = true
            try { await a.enrollKeyring(keyring, { scope: 'recovery' }) } catch { /* stopped part way */ }
            io.failLockboxes = false
          } else if (step.kind === 'bare-admit') {
            if (!isMember()) await a.admitMember({ principalHex: pk, role: 'reader', keyringScope: 'recovery' })
          } else if (step.kind === 'lose') {
            for (const { key: k } of await hostStore.entries()) if (/\/lbr?\//u.test(k) && k.includes(pk)) await hostStore.delete(k)
            kept.clear()
          } else if (step.kind === 'rotate') {
            const m = createLogIdentity({ signingSeed: new Uint8Array(32).fill(100 + filler), wrapSeed: new Uint8Array(64).fill(150 + filler++) })
            await a.admitMember({ principalHex: m.publicKeyHex, role: 'reader', wrapKeyHex: bytesToHex(m.wrapPublicKey) })
            await a.removeDevice(m.publicKeyHex)
          } else {
            const wasMember = isMember()
            const lacking = !hasWrapKey() || (await boxes()).size < epochs()
            const res = await a.enrollKeyring(keyring, { scope: 'recovery' })
            expect(res).toEqual({ created: !wasMember, repaired: wasMember && lacking, accountId: 'acct:owner' })
          }
          await checkKept()
        }

        // Enrolling once more completes whatever is left
        await a.enrollKeyring(keyring, { scope: 'recovery' })
        await checkKept()
        expect(a.session.authority!.latest().registers.wrapKeys.get(pk)).toBe(bytesToHex(keyring.wrapPublicKey))
        const held = await boxes()
        expect(held.size).toBe(epochs())
        for (const [epoch, lb] of held) {
          const opened = await openGroupLockbox({ logId: genesis.logId, lockbox: lb, identity: keyring })
          expect(opened.epochKey).toEqual(a.session.getGroupKey(GROUP, epoch)!.key)
        }
        // And then it is a no-op: no fact, no upload, nothing repaired
        const before = { ...io }
        expect(await a.enrollKeyring(keyring, { scope: 'recovery' })).toEqual({ created: false, repaired: false, accountId: 'acct:owner' })
        expect(io).toEqual(before)
        await checkKept()
      } finally {
        await a.close()
      }
    }), {
      numRuns: 12,
      examples: [
        // A closed tab mid-setup, then setup again
        [[{ kind: 'interrupted' }, { kind: 'enroll' }]],
        // Admitted without a wrap key, a rotation, then setup again
        [[{ kind: 'bare-admit' }, { kind: 'rotate' }, { kind: 'enroll' }]],
        // The host lost its copy of a complete enrollment, in the same session that delivered it
        [[{ kind: 'enroll' }, { kind: 'lose' }, { kind: 'enroll' }]],
      ],
    })
  }, 600_000)
})
