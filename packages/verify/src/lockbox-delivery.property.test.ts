/**
 * Layer 3: concurrent key delivery. Two administrator devices deliver group keys while members
 * join, a keyring is enrolled and the devices sync, in random batches run at once (a sync and an
 * admission on one device, and both devices, deliver to the same new member together), with
 * rotations between batches. Whatever the interleaving:
 *   - no admission, enrollment or sync fails, a sync's kept error included (a slot another
 *     delivery filled first is answered as present, per slot, never as a rejected batch);
 *   - a device uploads a lockbox for each slot (group, epoch, recipient) at most once: its
 *     deliveries run one at a time, each from what the one before delivered;
 *   - a slot is written once: the box the service keeps is the first one it accepted, and a later
 *     upload for the slot is answered as present;
 *   - every member and the keyring end up holding every epoch's key, and a removed member none
 *     sealed after its removal.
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
  LogApplicationSession,
  LogService,
  notaryPolicy,
  LogSession,
  type GroupLockbox,
  type LogPrincipalIdentity,
  type LogServiceApi,
} from '@chronolog/peer-session'
import { keptLockbox } from '@chronolog/peer-session/testing'

const GROUP = 'd'.repeat(64)
const MEMBERS = 3

/** An action starts `afterMs` into its batch. */
type Action =
  | { readonly kind: 'admit'; readonly by: 'a' | 'b'; readonly member: number; readonly afterMs: number }
  | { readonly kind: 'enroll'; readonly afterMs: number }
  | { readonly kind: 'sync'; readonly by: 'a' | 'b'; readonly afterMs: number }

/**
 * A batch runs its actions at once; each device's lockbox uploads wait `hold` ms before reaching
 * the service (so the other device checks presence before they land); `rotate` then removes one
 * admitted member (a new epoch).
 */
interface Batch { readonly actions: readonly Action[]; readonly hold: { readonly a: number; readonly b: number }; readonly rotate: boolean }

const afterMs = fc.constantFrom(0, 0, 100)
const actionArb: fc.Arbitrary<Action> = fc.oneof(
  fc.record({ kind: fc.constant('admit' as const), by: fc.constantFrom('a' as const, 'b' as const), member: fc.nat(MEMBERS - 1), afterMs }),
  fc.record({ kind: fc.constant('enroll' as const), afterMs }),
  fc.record({ kind: fc.constant('sync' as const), by: fc.constantFrom('a' as const, 'b' as const), afterMs }),
)
const holdMs = fc.constantFrom(0, 0, 400)
const batchArb: fc.Arbitrary<Batch> = fc.record({
  hold: fc.record({ a: holdMs, b: holdMs }),
  // One admission per member per batch: two admissions of one device in flight are two facts
  actions: fc.array(actionArb, { minLength: 1, maxLength: 5 }).map(actions => {
    const seen = new Set<number>()
    return actions.filter(a => a.kind !== 'admit' || (!seen.has(a.member) && (seen.add(a.member), true)))
  }),
  rotate: fc.boolean(),
})

interface Upload { readonly device: string; readonly lockboxes: readonly GroupLockbox[]; readonly present: readonly number[] }

/** The service as one device reaches it, recording each lockbox upload and the service's answer. */
const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms))

function recording(host: LogService, device: 'a' | 'b', uploads: Upload[], hold: { a: number; b: number }): LogServiceApi {
  return new Proxy(host, {
    get(target, prop, receiver) {
      const value = Reflect.get(target, prop, receiver)
      if (prop === 'storeLockboxes') {
        return async (logId: string, request: { readonly body: { readonly lockboxes: readonly GroupLockbox[] } }) => {
          if (hold[device] > 0) await sleep(hold[device])
          const res = await target.storeLockboxes(logId, request as never)
          if (res.ok) uploads.push({ device, lockboxes: request.body.lockboxes, present: res.present })
          return res
        }
      }
      return typeof value === 'function' ? value.bind(target) : value
    },
  })
}

const slotOf = (lb: GroupLockbox) => `${lb.group}@${lb.epoch}:${lb.recipientHex}`

async function teamLog() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const admin = createLogIdentity()
  const key = generateEpochKey()
  const genesis = await createLog(host, {
    creator: owner, creatorAccountId: 'acct:owner',
    // The service anchors alone with a short window: keys go out once admissions are final
    finality: notaryPolicy(host.info().anchorKeyHex, { slackMs: 300, intervalMs: 0 }),
    domains: [{ domain: 'notes', privacy: { content: { group: GROUP } }, isDefaultDomain: true, topics: ['notes'] }],
    initialGroups: [groupEpoch(GROUP, key)],
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8('export default { reduce(s, tx) { return { ok: true, state: [...(s ?? []), tx.payload] } } }'), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'notes', topic: 'notes', module, initialState: [] })).ok).toBe(true)
  return { host, owner, admin, key, genesis }
}

describe('concurrent key delivery (Layer 3)', () => {
  it('converges without errors, seals each slot once per device and keeps each slot\'s first box', async () => {
    await fc.assert(fc.asyncProperty(fc.array(batchArb, { minLength: 1, maxLength: 4 }), async batches => {
      const { host, owner, admin, key, genesis } = await teamLog()
      const uploads: Upload[] = []
      const hold = { a: 0, b: 0 }
      const open = (identity: LogPrincipalIdentity, device: 'a' | 'b') =>
        LogApplicationSession.open({ genesis, identity, host: recording(host, device, uploads, hold), store: new MemoryBytesStore(), syncIntervalMs: 0 })
      const a = await open(owner, 'a')
      a.session.setGroupKey(GROUP, 1, key)
      await a.sync()
      await a.admitMember({ principalHex: admin.publicKeyHex, role: 'admin', accountId: 'acct:admin' })
      const b = await open(admin, 'b')
      await b.sync()
      const devices = { a, b }
      const members = Array.from({ length: MEMBERS }, () => createLogIdentity())
      const keyring = createLogIdentity()
      const admitted = new Set<number>()
      const removed = new Set<number>()
      let enrolled = false
      try {
        for (const batch of batches) {
          // Admissions of members not yet in; the keyring once
          const run = batch.actions.filter(act => act.kind !== 'admit' || (!admitted.has(act.member) && !removed.has(act.member)))
          const enroll: boolean = run.some(act => act.kind === 'enroll') && !enrolled
          Object.assign(hold, batch.hold)
          await Promise.all(run.map(async act => {
            if (act.afterMs > 0) await sleep(act.afterMs)
            if (act.kind === 'admit') {
              const m = members[act.member]!
              await devices[act.by].sync()
              await devices[act.by].admitMember({ principalHex: m.publicKeyHex, role: 'reader', wrapKeyHex: bytesToHex(m.wrapPublicKey) })
            } else if (act.kind === 'enroll') {
              if (enroll && act === run.find(x => x.kind === 'enroll')) await a.enrollKeyring(keyring, { scope: 'recovery' })
            } else {
              // A sync keeps a failed delivery as its error rather than throwing it
              await devices[act.by].sync()
              expect(devices[act.by].status.syncError).toBeNull()
            }
          }))
          Object.assign(hold, { a: 0, b: 0 })
          for (const act of run) if (act.kind === 'admit') admitted.add(act.member)
          enrolled ||= enroll
          const leaving = [...admitted].find(m => !removed.has(m))
          if (batch.rotate && leaving !== undefined) {
            await a.sync()
            await a.removeDevice(members[leaving]!.publicKeyHex)
            removed.add(leaving)
          }
        }
        // Both devices catch up, wait for the admissions to be final and deliver what is left
        await a.sync()
        await b.sync()
        await a.whenFinal('authority')
        await b.whenFinal('authority')
        await a.sync()
        await b.sync()
        await a.sync()
        expect([a.status.syncError, b.status.syncError]).toEqual([null, null])

        // A device uploads each slot at most once
        for (const device of ['a', 'b']) {
          const slots = uploads.filter(u => u.device === device).flatMap(u => u.lockboxes.map(slotOf))
          expect(new Set(slots).size).toBe(slots.length)
        }
        // A slot keeps the first box the service accepted; every later upload is answered as present
        // (a slot may also have been filled by lockboxes riding a rotation, which are not uploads)
        const first = new Map<string, GroupLockbox>()
        const answeredPresent: GroupLockbox[] = []
        for (const u of uploads) {
          for (const [i, lb] of u.lockboxes.entries()) {
            if (u.present.includes(i)) answeredPresent.push(lb)
            else {
              expect(first.has(slotOf(lb))).toBe(false)
              first.set(slotOf(lb), lb)
            }
          }
        }
        for (const lb of first.values()) {
          const kept = await keptLockbox(host, genesis.logId, lb.group, lb.epoch, lb.recipientHex, owner)
          expect(kept).toEqual(lb)
        }
        for (const lb of answeredPresent) {
          const kept = await keptLockbox(host, genesis.logId, lb.group, lb.epoch, lb.recipientHex, owner)
          expect(kept).not.toBeNull()
          if (first.has(slotOf(lb))) expect(kept).toEqual(first.get(slotOf(lb)))
        }

        // Every current member and the keyring hold every epoch's key; a removed member none after it left
        const epochs = a.session.authority!.latest().registers.groups.get(GROUP)!.currentEpoch
        const holders = [...[...admitted].filter(m => !removed.has(m)).map(m => members[m]!), ...(enrolled ? [keyring] : []), admin]
        for (const holder of holders) {
          for (let epoch = 1; epoch <= epochs; epoch++) {
            expect(await keptLockbox(host, genesis.logId, GROUP, epoch, holder.publicKeyHex, owner)).not.toBeNull()
          }
        }
        for (const m of removed) {
          expect(await keptLockbox(host, genesis.logId, GROUP, epochs, members[m]!.publicKeyHex, owner)).toBeNull()
        }
        // A member device opens with them
        const reader = [...admitted].find(m => !removed.has(m))
        if (reader !== undefined) {
          const r = await LogApplicationSession.open({ genesis, identity: members[reader]!, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
          try {
            await r.sync()
            expect(r.status.awaitingKeys).toBe(false)
            for (let epoch = 1; epoch <= epochs; epoch++) expect(r.session.getGroupKey(GROUP, epoch)).not.toBeNull()
          } finally { await r.close() }
        }
      } finally {
        await a.close()
        await b.close()
      }
    }), {
      numRuns: 10,
      examples: [
        // The Home case: an enrollment and a sync of the same device at once
        [[{ actions: [{ kind: 'enroll', afterMs: 0 }, { kind: 'sync', by: 'a', afterMs: 0 }], hold: { a: 0, b: 0 }, rotate: false }]],
        // Both devices deliver to the same new member at once: A admits it and holds its upload
        // while B syncs, sees the member and delivers first
        [[{ actions: [{ kind: 'admit', by: 'a', member: 0, afterMs: 0 }, { kind: 'sync', by: 'b', afterMs: 100 }], hold: { a: 400, b: 0 }, rotate: true },
          { actions: [{ kind: 'admit', by: 'b', member: 1, afterMs: 0 }, { kind: 'sync', by: 'a', afterMs: 100 }, { kind: 'enroll', afterMs: 0 }], hold: { a: 0, b: 400 }, rotate: false }]],
      ],
    })
  }, 600_000)
})
