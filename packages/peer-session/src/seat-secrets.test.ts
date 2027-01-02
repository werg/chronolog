import { ACCOUNTS } from '@chronolog/authority'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { memberChanging, memberCommitment, memberLasting, memberTag } from '@chronolog/crypto'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { deviceSubjectOf } from './authority-values.js'
import { seatDevices } from './authority-asked.js'
import { signHostRequest } from './authority-fold.js'
import { LogApplicationSession } from './log-application.js'
import { sealGroupLockbox, type LogPrincipalIdentity } from './log-session-identity.js'
import type { TopicSettings } from './log-session-types.js'
import { checkNamedRight } from './check-named-right.js'
import { signRight } from './shown-rights.js'
import { createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { endGiven } from './authority-page.fixture.js'

/** A page anybody signed in may join, its owner, and people who come with their devices. */
async function page(root: Pick<TopicSettings, 'readers'> = {}) {
  const store = new MemoryBytesStore(), host = new LogService({ identity: createLogIdentity(), store }), owner = createLogIdentity()
  const genesis = await createLog(host, {
    creator: owner, creatorAccountId: 'owner', trustedIssuers: [host.identity.publicKeyHex],
    settings: { '/': root },
    // (whoever signs in gets nothing by it where the log is private)
    initialAuthority: root.readers === undefined ? [] : [{ relation: 'power', who: ACCOUNTS, may: ['role:writer'], at: '/' }],
  })
  const boxes = { sent: 0, asked: 0 }
  const counted = new Proxy(host, { get: (of, key) => {
    const value = Reflect.get(of, key, of) as unknown
    if (typeof value !== 'function') return value
    return (...args: unknown[]) => {
      if (key === 'storeLockboxes') boxes.sent += (args[1] as { body: { lockboxes: unknown[] } }).body.lockboxes.length
      if (key === 'fetchLockbox') boxes.asked++
      return (value as (...a: unknown[]) => unknown).apply(of, args)
    }
  } })
  const open = (identity: LogPrincipalIdentity, device = new MemoryBytesStore()) => LogApplicationSession.open({ genesis, identity, host: counted, store: device, syncIntervalMs: 0 })
  const join = async (identity: LogPrincipalIdentity, accountId: string, device?: MemoryBytesStore) => {
    const app = await open(identity, device)
    await app.join({ accountId, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId, issuedAtMs: Date.now() }) })
    return app
  }
  return { genesis, host, boxes, owner: await open(owner), open, join }
}
const has = (app: LogApplicationSession) => {
  const s = app.session.seatSecrets.current
  return s === null ? null : [bytesToHex(s.secret), s.stays === null ? null : bytesToHex(s.stays)]
}
const commitmentTo = ([secret, stays]: readonly (string | null)[]): string => bytesToHex(memberCommitment(memberChanging(hexToBytes(secret!)), memberLasting(hexToBytes(stays!))))
const seat = (app: LogApplicationSession, who: string) => app.session.authority!.latest().registers.seats.get(who)!

describe('the secrets of a person', () => {
  it('come with the first device, go to the others once, and outlast a reopened page', async () => {
    const p = await page(), [phone, laptop, tablet] = [createLogIdentity(), createLogIdentity(), createLogIdentity()], disk = new MemoryBytesStore()
    const a = await p.join(phone, 'ann', disk), first = has(a)!
    expect(bytesToHex(seat(a, 'acct:ann').who)).toBe(commitmentTo(first))
    const b = await p.join(laptop, 'ann')
    expect([has(b), b.session.seatSecrets.waits]).toEqual([null, true])
    p.boxes.sent = 0
    await a.sync()
    // One box for each secret
    expect(p.boxes.sent).toBe(2)
    // What came is there without anybody looking after the page
    await expect.poll(async () => { await b.sync(); return has(b) }).toEqual(first)
    // The second device hands it on as well as the first, and nobody seals twice, also after a reopening
    await a.close()
    const c = await p.join(tablet, 'ann')
    await b.sync()
    await expect.poll(async () => { await c.sync(); return has(c) }).toEqual(first)
    const again = await p.open(phone, disk)
    expect(has(again)).toEqual(first)
    await again.sync()
    Object.assign(p.boxes, { sent: 0, asked: 0 })
    for (const app of [again, b, c]) for (let i = 0; i < 3; i++) await app.sync()
    expect(p.boxes).toEqual({ sent: 0, asked: 0 })
    for (const app of [again, b, c, p.owner]) await app.close()
  })

  it('are made anew when a device is taken away, but for the one that stays', async () => {
    const p = await page(), [phone, laptop, away] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const a = await p.join(phone, 'ann'), b = await p.join(laptop, 'ann'), late = await p.join(away, 'ann'), first = has(a)!
    await a.sync()
    await expect.poll(async () => { await b.sync(); return has(b) }).toEqual(first)
    await p.owner.sync()
    await p.owner.removeDevice(phone.publicKeyHex)
    await b.sync()
    const second = has(b)!
    expect([second[0] === first[0], second[1]]).toEqual([false, first[1]])
    // The device that was away has the new one, and what was taken away has none that counts
    await expect.poll(async () => { await late.sync(); return has(late) }).toEqual(second)
    await a.sync().catch(() => undefined)
    expect(has(a)).toBe(null)
    for (const app of [a, b, late, p.owner]) await app.close()
  })

  it('are found under the last commitment by a device that saw neither the first nor the removal', async () => {
    const p = await page(), [phone, laptop] = [createLogIdentity(), createLogIdentity()]
    const a = await p.join(phone, 'ann'), first = has(a)!, b = await p.join(laptop, 'ann')
    await a.sync()
    await p.owner.sync()
    await p.owner.removeDevice(phone.publicKeyHex)
    await b.sync()
    expect(has(b)![1]).toBe(first[1])
    expect(has(b)![0]).not.toBe(first[0])
    for (const app of [a, b, p.owner]) await app.close()
  })

  it('go by the service to nobody else, and are not taken from anybody else', async () => {
    const p = await page(), [phone, laptop, eve] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const a = await p.join(phone, 'ann'), b = await p.join(laptop, 'ann'), e = await p.join(eve, 'eve'), group = `seat:${bytesToHex(seat(a, 'acct:ann').changing!)}`
    const box = (to: LogPrincipalIdentity, as = group) => sealGroupLockbox({
      logId: p.genesis.logId, group: as, epochKey: new Uint8Array(32).fill(1), recipientHex: to.id, recipientWrapPublicKey: to.wrapPublicKey,
    })
    const store = async (signer: LogPrincipalIdentity, lockbox: Awaited<ReturnType<typeof box>>) => p.host.storeLockboxes(p.genesis.logId, signHostRequest({ to: p.host.address, action: 'store_lockboxes', logId: p.genesis.logId, body: { lockboxes: [lockbox] }, issuedAtMs: Date.now(), signer }))
    expect(await store(eve, await box(laptop))).toEqual({ ok: false, reason: 'LOCKBOX_SEAT_UNKNOWN' })
    expect(await store(phone, await box(eve))).toEqual({ ok: false, reason: 'LOCKBOX_UNAUTHORIZED_RECIPIENT' })
    expect(await store(phone, await box(laptop, `seat:${'0'.repeat(64)}`))).toEqual({ ok: false, reason: 'LOCKBOX_SEAT_UNKNOWN' })
    // A box that does not hold what the log says stays unopened
    for (const digest of [seat(a, 'acct:ann').changing!, seat(a, 'acct:ann').lasting!]) await expect(b.session.seatSecrets.open(await box(laptop, `seat:${bytesToHex(digest)}`))).rejects.toThrow('SEAT_SECRET_NOT_ON_LOG')
    expect(has(b)).toBe(null)
    for (const app of [a, b, e, p.owner]) await app.close()
  })

  it('are kept by a person\'s keyring, which has no seat of its own', async () => {
    const p = await page(), [phone, laptop, keyring] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const a = await p.join(phone, 'ann')
    await p.owner.sync()
    // Let in by the page and not by the sign-in's word alone: only then is a keyring hers
    expect(await p.owner.session.submitAuthority([{ relation: 'admit', key: phone.id, at: '/', as: { account: 'ann' } }, { relation: 'power', who: 'acct:ann', may: ['role:admin'], at: '/' }])).toMatchObject({ ok: true })
    await a.sync()
    await a.enrollKeyring(keyring, { scope: 'home' })
    await a.sync()
    const regs = a.session.authority!.latest().registers, subject = deviceSubjectOf(keyring.publicKeyHex)
    expect([seatDevices(regs, subject), regs.seats.get(subject)?.since ?? 0]).toEqual([[], 0])
    expect(await a.session.submitAuthorityAs(keyring, [{ relation: 'seat_secret', changingHex: 'a'.repeat(64), lastingHex: null }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // The phone is gone, and the laptop has the changing secret from the keyring at once. The lasting one went to no keyring
    const first = has(a)!, mark = (app: LogApplicationSession) => bytesToHex(memberTag(hexToBytes(has(app)![0]!), new Uint8Array(32).fill(7), seat(app, 'acct:ann').seat)), before = mark(a), row = seat(a, 'acct:ann')
    await a.close()
    const b = await p.join(laptop, 'ann')
    await b.session.adoptGroupKeys(keyring)
    expect(has(b)).toEqual([first[0], null])
    // So one question gets the same mark from both, and no right was lost by the change of device
    expect([mark(b), bytesToHex(seat(b, 'acct:ann').who), seat(b, 'acct:ann').secretSince]).toEqual([before, bytesToHex(row.who), row.secretSince])
    for (const app of [b, p.owner]) await app.close()
  })

  it('wait where nobody can hand them on, and are not made anew unasked', async () => {
    const p = await page(), [phone, laptop] = [createLogIdentity(), createLogIdentity()]
    await p.owner.declareAudience('writers', ['write'])
    const a = await p.join(phone, 'ann'), who = bytesToHex(seat(a, 'acct:ann').who)
    await a.close()
    const b = await p.join(laptop, 'ann'), lost = b.session.authority!.latest().registers.audiences.get('writers')!.lost
    for (let i = 0; i < 3; i++) await b.sync()
    expect([has(b), b.session.seatSecrets.waits, bytesToHex(seat(b, 'acct:ann').who)]).toEqual([null, true, who])
    expect(b.session.authority!.latest().registers.audiences.get('writers')!.lost).toBe(lost)
    // By name the right is shown at once
    const at = Date.now(), use = { asker: 'another-log', question: 'writers', action: null, account: null, channel: null, until: at + 60_000 }
    const { root, right } = b.session.showRight(use)!
    expect(checkNamedRight(root, { log: p.genesis.logId, use, at }, right)).not.toBe(null)
    // On the person's word there is a new one, and the next device has it. The lasting one cannot be made anew
    const lasting = bytesToHex(seat(b, 'acct:ann').lasting!)
    expect(await b.session.seatSecrets.renew()).toBe(true)
    const renewed = has(b)!, tablet = createLogIdentity()
    expect([b.session.seatSecrets.waits, renewed[1], bytesToHex(seat(b, 'acct:ann').lasting!), bytesToHex(seat(b, 'acct:ann').who) === who]).toEqual([false, null, lasting, false])
    expect(b.session.authority!.latest().registers.audiences.get('writers')!.lost).toBe(lost)
    const c = await p.join(tablet, 'ann')
    await b.sync()
    await expect.poll(async () => { await c.sync(); return has(c) }).toEqual(renewed)
    // A new seat, from somebody who lets people in, has both again
    await p.owner.sync()
    await p.owner.newSeat('acct:ann')
    await b.sync()
    const anew = has(b)!
    expect([anew[0] === renewed[0], bytesToHex(seat(b, 'acct:ann').who)]).toEqual([false, commitmentTo(anew)])
    await expect.poll(async () => { await c.sync(); return has(c) }).toEqual(anew)
    for (const app of [b, c, p.owner]) await app.close()
  })

  it('meet again when a device that was away brings the lasting one', async () => {
    const p = await page(), disk = new MemoryBytesStore(), phone = createLogIdentity()
    const a = await p.join(phone, 'ann', disk), first = has(a)!
    await a.close()
    const b = await p.join(createLogIdentity(), 'ann')
    expect(await b.session.seatSecrets.renew()).toBe(true)
    await b.sync()
    const again = await p.open(phone, disk)
    await expect.poll(async () => { await again.sync(); return has(again) }).toEqual([has(b)![0], first[1]])
    await expect.poll(async () => { await b.sync(); return has(b) }).toEqual(has(again))
    for (const app of [again, b, p.owner]) await app.close()
  })

  it('go to a keyring for good only where the person picked it', async () => {
    const p = await page(), [phone, passkey, other, stranger] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const a = await p.join(phone, 'ann'), first = has(a)!
    await p.owner.sync()
    expect(await p.owner.session.submitAuthority([{ relation: 'admit', key: phone.id, at: '/', as: { account: 'ann' } }, { relation: 'power', who: 'acct:ann', may: ['role:admin'], at: '/' }])).toMatchObject({ ok: true })
    await a.sync()
    await a.enrollKeyring(passkey, { scope: 'account' })
    await a.enrollKeyring(other, { scope: 'home' })
    await a.sync()
    await expect(a.session.seatSecrets.keepLastingWith([stranger.id])).rejects.toThrow('SEAT_SECRET_KEYRING')
    await a.session.seatSecrets.keepLastingWith([passkey.publicKeyHex])
    await a.sync()
    await a.close()
    for (const [keyring, stays] of [[other, null], [passkey, first[1]]] as const) {
      const b = await p.join(createLogIdentity(), 'ann')
      await b.session.adoptGroupKeys(keyring)
      expect(has(b)).toEqual([first[0], stays])
      await b.close()
    }
    await p.owner.close()
  })
})

describe('a right shown by name', () => {
  it('holds under the root for this device, this use and this log, and for nobody else', async () => {
    const p = await page(), [phone, eve] = [createLogIdentity(), createLogIdentity()]
    await p.owner.declareAudience('helpers', ['admit'])
    await p.owner.give({ who: 'acct:ann', may: ['role:admin'], at: '/' })
    const a = await p.join(phone, 'ann'), e = await p.join(eve, 'eve'), log = p.genesis.logId, at = Date.now()
    expect(a.audiences().get('helpers')).toEqual({ may: ['admit'], at: '/' })
    const use = { asker: 'another-log', question: 'helpers', action: null, account: null, channel: 'line-1', until: at + 60_000 }
    const { root, right } = a.session.showRight(use)!
    expect(checkNamedRight(root, { log, use, at }, right)).toMatchObject({ until: Number.MAX_SAFE_INTEGER })
    // Neither at another door, nor by another device, nor as a right of another log
    expect(checkNamedRight(root, { log, use: { ...use, channel: 'line-2' }, at }, right)).toBe(null)
    expect(checkNamedRight(root, { log: 'f'.repeat(64), use, at }, right)).toBe(null)
    expect(() => checkNamedRight(root, { log, use, at }, signRight(log, use, right, eve))).toThrow('the seat has not this key')
    expect(e.session.showRight(use)).toBe(null)
    expect(() => a.session.showRight({ asker: 'another-log', question: 'helpers' } as never)).toThrow('USE_FIELDS')
    // Taken away, it is no longer under the new root, and the place of the loss is the act's own time
    await endGiven(p.owner, { who: 'acct:ann', may: ['role:admin'], at: '/' })
    await a.sync()
    expect(a.session.showRight(use)).toBe(null)
    for (const app of [a, e, p.owner]) await app.close()
  })
})

describe('taking somebody off the page', () => {
  it('takes a person with all their devices and the groups\' keys, and one device alone leaves the others', async () => {
    const p = await page({ readers: { group: 'default' } }), [phone, laptop, bob] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const [a, b, other] = [await p.join(phone, 'ann'), await p.join(laptop, 'ann'), await p.join(bob, 'bob')]
    await p.owner.sync()
    const epoch = () => { const g = p.owner.session.authority!.latest().registers.groups.get('default')!; return g.epochs.get(g.currentEpoch)! }, first = epoch()
    await p.owner.removeDevice(phone.publicKeyHex)
    expect([p.owner.isMember(phone.id), p.owner.isMember(laptop.id), epoch()]).toEqual([false, true, first + 1])
    await p.owner.removePerson('ann')
    expect([p.owner.isMember(laptop.id), p.owner.isMember(bob.id), epoch()]).toEqual([false, true, first + 2])
    // The sign-in does not bring her back, a new grant does
    await expect(p.join(createLogIdentity(), 'ann')).rejects.toThrow('AUTHORITY_SELF_ADMISSION_REJECTED')
    await p.owner.give({ who: 'acct:ann', may: ['role:reader'], at: '/' })
    const back = await p.join(createLogIdentity(), 'ann')
    // (with it she has again what every account has here)
    expect([back.can('read'), back.can('write')]).toEqual([true, true])
    for (const app of [a, b, other, back, p.owner]) await app.close()
  })
})
