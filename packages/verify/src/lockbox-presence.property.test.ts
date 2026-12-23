/**
 * Layer 3: batched lockbox questions. A device that delivers keys asks the service once which
 * recipients already hold a lockbox for each group epoch (`lockboxPresence`, recipients named by
 * digest), and a device adopting a keyring's keys lists all of its lockboxes in one request
 * (`listLockboxes`). Under random stored sets and random questions:
 *   - presence is exactly the stored set restricted to what was asked, epoch by epoch (a recipient
 *     holding a lockbox for one epoch is never reported for another);
 *   - a listing is exactly the recipient's stored lockboxes, and agrees with `fetchLockbox`;
 *   - only devices that deliver keys learn presence, and only the recipient or a key courier lists.
 */
import { beforeAll, describe, expect, it } from 'vitest'
import * as fc from 'fast-check'
import { epochKeyCommitment } from '@chronolog/crypto'
import {
  LogService,
  admitPrincipal,
  createAuthorityFact,
  createLog,
  createLogIdentity,
  generateEpochKey,
  groupEpoch,
  lockboxRecipientDigest,
  sealGroupLockbox,
  signHostRequest,
  type GroupLockbox,
  type HostRequestAction,
  type LogPrincipalIdentity,
} from '@chronolog/peer-session'
import { keptLockbox } from '@chronolog/peer-session/testing'

const GROUPS = ['a'.repeat(64), 'b'.repeat(64)] as const
const owner = createLogIdentity()
const writer = createLogIdentity()
const outsider = createLogIdentity()
const members = Array.from({ length: 4 }, () => createLogIdentity())
const keys = { a1: generateEpochKey(), a2: generateEpochKey(), b1: generateEpochKey() }
/** The group epochs of the log: group a at epochs 1 and 2, group b at epoch 1. */
const EPOCHS = [
  { group: GROUPS[0], epoch: 1, key: keys.a1 },
  { group: GROUPS[0], epoch: 2, key: keys.a2 },
  { group: GROUPS[1], epoch: 1, key: keys.b1 },
] as const
// Every (epoch, member) lockbox, sealed once for every run
const boxes: GroupLockbox[][] = []

beforeAll(async () => {
  for (const e of EPOCHS) {
    boxes.push(await Promise.all(members.map(m => sealGroupLockbox({
      logId: '', group: e.group, epoch: e.epoch, epochKey: e.key, recipientPublicKeyHex: m.publicKeyHex, recipientWrapPublicKey: m.wrapPublicKey,
    }))))
  }
}, 60_000)

async function teamLog() {
  const host = new LogService()
  const genesis = await createLog(host, {
    creator: owner, creatorAccountId: 'acct:owner',
    // Each domain's content is sealed under its own key group, whose epochs the lockboxes carry
    domains: GROUPS.map((group, i) => ({ domain: `d${i}`, privacy: { content: { group } }, isDefaultDomain: i === 0, topics: [`t${i}`] })),
    initialGroups: [groupEpoch(GROUPS[0], keys.a1), groupEpoch(GROUPS[1], keys.b1)],
  })
  expect(genesis.domains.map(d => d.privacy.content)).toEqual(GROUPS.map(group => ({ group })))
  const rotate = createAuthorityFact({
    logId: genesis.logId, author: owner, authorTimeMs: Date.now(),
    assertions: [{ relation: 'group_epoch', group: GROUPS[0], epoch: 2, keyCommitment: epochKeyCommitment(keys.a2), pseudonyms: [] }],
  })
  expect((await host.submitAuthorityFact(genesis.logId, rotate)).ok).toBe(true)
  for (const m of members) await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: m.publicKeyHex, role: 'reader' })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
  const req = <B>(signer: LogPrincipalIdentity, action: HostRequestAction, body: B) =>
    signHostRequest({ to: host.address, action, logId: genesis.logId, body, issuedAtMs: Date.now(), signer })
  return { host, logId: genesis.logId, req }
}

describe('batched lockbox questions (Layer 3)', () => {
  const cell = fc.record({ e: fc.nat({ max: EPOCHS.length - 1 }), m: fc.nat({ max: members.length - 1 }) })
  const cells = fc.uniqueArray(cell, { selector: c => `${c.e}:${c.m}`, maxLength: EPOCHS.length * members.length })

  it('answers presence and listings exactly as the stored lockboxes, and only to who may ask', async () => {
    await fc.assert(fc.asyncProperty(cells, cells, fc.integer({ min: 1, max: 4 }), async (stored, asked, chunk) => {
      const { host, logId, req } = await teamLog()
      // The stored set, uploaded in requests of `chunk` lockboxes (sealed for this log id)
      const lockboxes = stored.map(c => ({ ...boxes[c.e]![c.m]!, logId }))
      for (let i = 0; i < lockboxes.length; i += chunk) {
        expect(await host.storeLockboxes(logId, req(owner, 'store_lockboxes', { lockboxes: lockboxes.slice(i, i + chunk) }))).toEqual({ ok: true, present: [] })
      }
      const has = new Set(stored.map(c => `${c.e}:${c.m}`))

      // Presence: per epoch asked, the digests of those holding one
      const byEpoch = EPOCHS.map((e, i) => ({ group: e.group, epoch: e.epoch, cells: asked.filter(c => c.e === i) })).filter(e => e.cells.length > 0)
      const body = { epochs: byEpoch.map(e => ({ group: e.group, epoch: e.epoch, recipients: e.cells.map(c => lockboxRecipientDigest(members[c.m]!.publicKeyHex)) })) }
      const present = await host.lockboxPresence(logId, req(owner, 'lockbox_presence', body))
      expect(present).toEqual(byEpoch.map(e => e.cells.filter(c => has.has(`${c.e}:${c.m}`)).map(c => lockboxRecipientDigest(members[c.m]!.publicKeyHex))))
      // Only a device that delivers keys learns who holds one. Each group is judged by itself, so who asks of none learns nothing
      if (byEpoch.length > 0) for (const who of [writer, members[0]!, outsider]) {
        await expect(host.lockboxPresence(logId, req(who, 'lockbox_presence', body))).rejects.toThrow(/LOCKBOX_FETCH_UNAUTHORIZED|REQUEST_UNAUTHORIZED/u)
      }

      // Listings: a recipient's own lockboxes, all of them, as fetched one by one
      for (const [m, member] of members.entries()) {
        const listed = await host.listLockboxes(logId, req(member, 'list_lockboxes', { recipientHex: member.publicKeyHex }))
        const want = EPOCHS.flatMap((e, i) => (has.has(`${i}:${m}`) ? [`${e.group}@${e.epoch}`] : []))
        expect(listed.map(lb => `${lb.group}@${lb.epoch}`).sort()).toEqual(want.sort())
        for (const lb of listed) {
          expect(lb.recipientHex).toBe(member.publicKeyHex)
          expect(await keptLockbox(host, logId, lb.group, lb.epoch, member.publicKeyHex, member)).toEqual(lb)
        }
        // Another member (no key courier) is refused; the owner (a key courier) is answered
        await expect(host.listLockboxes(logId, req(members[(m + 1) % members.length]!, 'list_lockboxes', { recipientHex: member.publicKeyHex }))).rejects.toThrow(/LOCKBOX_FETCH_UNAUTHORIZED/u)
        expect((await host.listLockboxes(logId, req(owner, 'list_lockboxes', { recipientHex: member.publicKeyHex }))).length).toBe(want.length)
      }
    }), { numRuns: 12 })
  }, 300_000)
})
