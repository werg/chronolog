import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { memberCommitment, memberTag } from '@chronolog/crypto'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { deviceSubjectOf, seatDevices, signHostRequest } from './datalog-authority.js'
import { LogApplicationSession } from './log-application.js'
import { sealGroupLockbox, type LogPrincipalIdentity } from './log-session-identity.js'
import type { DomainOptions } from './log-session-types.js'
import { checkNamedRight, signRight } from './shown-rights.js'
import { createLog, createLogIdentity, LogService } from './log-session.js'

/** A page anybody signed in may join, its owner, and people who come with their devices. */
async function page(domain: Pick<DomainOptions, 'privacy'> = {}) {
  const store = new MemoryBytesStore(), host = new LogService({ identity: createLogIdentity(), store }), owner = createLogIdentity()
  const genesis = await createLog(host, {
    creator: owner, creatorAccountId: 'owner', trustedIssuers: [host.identity.publicKeyHex],
    domains: [{ ...domain, domain: 'notes', isDefaultDomain: true, topics: ['notes'] }],
    initialAuthority: [{ relation: 'grant', subject: '@signed-in', role: 'writer', target: 'page' }],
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
  return s === null ? null : [bytesToHex(s.secret), bytesToHex(s.stays)]
}
const seat = (app: LogApplicationSession, who: string) => app.session.authority!.latest().registers.seats.get(who)!

describe('the secrets of a person', () => {
  it('come with the first device, go to the others once, and outlast a reopened page', async () => {
    const p = await page(), [phone, laptop, tablet] = [createLogIdentity(), createLogIdentity(), createLogIdentity()], disk = new MemoryBytesStore()
    const a = await p.join(phone, 'ann', disk), first = has(a)!
    expect(bytesToHex(seat(a, 'acct:ann').who)).toBe(bytesToHex(memberCommitment(hexToBytes(first[0]!), hexToBytes(first[1]!))))
    const b = await p.join(laptop, 'ann')
    expect([has(b), b.session.seatSecrets.waits]).toEqual([null, true])
    p.boxes.sent = 0
    await a.sync()
    expect(p.boxes.sent).toBe(1)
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
    const a = await p.join(phone, 'ann'), b = await p.join(laptop, 'ann'), e = await p.join(eve, 'eve'), group = `seat:${bytesToHex(seat(a, 'acct:ann').who)}`
    const box = (to: LogPrincipalIdentity, as = group) => sealGroupLockbox({
      logId: p.genesis.logId, group: as, epoch: 1, epochKey: new Uint8Array(32).fill(1), pseudonymSeed: new Uint8Array(32).fill(2), recipientPublicKeyHex: to.publicKeyHex, recipientWrapPublicKey: to.wrapPublicKey,
    })
    const store = async (signer: LogPrincipalIdentity, lockbox: Awaited<ReturnType<typeof box>>) => p.host.storeLockboxes(p.genesis.logId, signHostRequest({ action: 'store_lockboxes', logId: p.genesis.logId, body: { lockboxes: [lockbox] }, issuedAtMs: Date.now(), signer }))
    expect(await store(eve, await box(laptop))).toEqual({ ok: false, reason: 'LOCKBOX_SEAT_UNKNOWN' })
    expect(await store(phone, await box(eve))).toEqual({ ok: false, reason: 'LOCKBOX_UNAUTHORIZED_RECIPIENT' })
    expect(await store(phone, await box(laptop, `seat:${'0'.repeat(64)}`))).toEqual({ ok: false, reason: 'LOCKBOX_SEAT_UNKNOWN' })
    // A box that does not hold what the log says stays unopened
    await expect(b.session.seatSecrets.open(await box(laptop))).rejects.toThrow('SEAT_SECRET_NOT_ON_LOG')
    expect(has(b)).toBe(null)
    for (const app of [a, b, e, p.owner]) await app.close()
  })

  it('are kept by a person\'s keyring, which has no seat of its own', async () => {
    const p = await page(), [phone, laptop, keyring] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const a = await p.join(phone, 'ann')
    await p.owner.sync()
    // Let in by the page and not by the sign-in's word alone: only then is a keyring hers
    expect(await p.owner.session.submitAuthority([{ relation: 'admit', principalHex: phone.publicKeyHex, accountId: 'ann' }, { relation: 'grant', subject: 'acct:ann', role: 'admin', target: 'page' }])).toMatchObject({ ok: true })
    await a.sync()
    await a.enrollKeyring(keyring, { scope: 'home' })
    await a.sync()
    const regs = a.session.authority!.latest().registers, subject = deviceSubjectOf(keyring.publicKeyHex)
    expect([seatDevices(regs, subject), regs.seats.get(subject)?.since ?? 0]).toEqual([[], 0])
    expect(await a.session.submitAuthorityAs(keyring, [{ relation: 'seat_secret', commitmentHex: 'a'.repeat(64) }])).toMatchObject({ ok: false, code: 'AUTHORITY_UNAUTHORIZED' })
    // The phone is gone, and the laptop has the secrets from the keyring at once
    const first = has(a), marks = (app: LogApplicationSession) => has(app)!.map(s => bytesToHex(memberTag(hexToBytes(s), new Uint8Array(32).fill(7)))), before = marks(a), row = seat(a, 'acct:ann')
    await a.close()
    const b = await p.join(laptop, 'ann')
    await b.session.adoptGroupKeys(keyring)
    expect(has(b)).toEqual(first)
    // So one question gets the same mark from both, and no right was lost by the change of device
    expect([marks(b), bytesToHex(seat(b, 'acct:ann').who), seat(b, 'acct:ann').secretSince]).toEqual([before, bytesToHex(row.who), row.secretSince])
    for (const app of [b, p.owner]) await app.close()
  })

  it('wait where nobody can hand them on, and are not made anew unasked', async () => {
    const p = await page(), [phone, laptop] = [createLogIdentity(), createLogIdentity()]
    await p.owner.declareAudience('writers', { caps: ['write'], target: 'page' })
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
    // On the person's word there are new ones, and the next device has them
    expect(await b.session.seatSecrets.renew()).toBe(true)
    const renewed = has(b)!, tablet = createLogIdentity()
    expect([b.session.seatSecrets.waits, bytesToHex(seat(b, 'acct:ann').who)]).toEqual([false, bytesToHex(memberCommitment(hexToBytes(renewed[0]!), hexToBytes(renewed[1]!)))])
    expect(b.session.authority!.latest().registers.audiences.get('writers')!.lost).toBe(lost)
    const c = await p.join(tablet, 'ann')
    await b.sync()
    await expect.poll(async () => { await c.sync(); return has(c) }).toEqual(renewed)
    // Renewed where the device has them, the lasting one goes along
    expect(await c.session.seatSecrets.renew()).toBe(true)
    expect([has(c)![0] === renewed[0], has(c)![1]]).toEqual([false, renewed[1]])
    for (const app of [b, c, p.owner]) await app.close()
  })
})

describe('a right shown by name', () => {
  it('holds under the root for this device, this use and this log, and for nobody else', async () => {
    const p = await page(), [phone, eve] = [createLogIdentity(), createLogIdentity()]
    await p.owner.declareAudience('helpers', { caps: ['admit'], target: 'page' })
    await p.owner.grant({ subject: 'acct:ann', role: 'admin' })
    const a = await p.join(phone, 'ann'), e = await p.join(eve, 'eve'), log = p.genesis.logId, at = Date.now()
    expect(a.audiences().get('helpers')).toEqual({ caps: ['admit'], target: 'page' })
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
    await p.owner.revokeGrant({ subject: 'acct:ann', role: 'admin' })
    await a.sync()
    expect(a.session.showRight(use)).toBe(null)
    for (const app of [a, e, p.owner]) await app.close()
  })
})

describe('taking somebody off the page', () => {
  it('takes a person with all their devices and the groups\' keys, and one device alone leaves the others', async () => {
    const p = await page({ privacy: { content: { group: 'default' } } }), [phone, laptop, bob] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const [a, b, other] = [await p.join(phone, 'ann'), await p.join(laptop, 'ann'), await p.join(bob, 'bob')]
    await p.owner.sync()
    const epoch = () => p.owner.session.authority!.latest().registers.groups.get('default')!.currentEpoch, first = epoch()
    await p.owner.removeDevice(phone.publicKeyHex)
    expect([p.owner.isMember(phone.publicKeyHex), p.owner.isMember(laptop.publicKeyHex), epoch()]).toEqual([false, true, first + 1])
    await p.owner.removePerson('ann')
    expect([p.owner.isMember(laptop.publicKeyHex), p.owner.isMember(bob.publicKeyHex), epoch()]).toEqual([false, true, first + 2])
    // The sign-in does not bring her back, a new grant does
    await expect(p.join(createLogIdentity(), 'ann')).rejects.toThrow('AUTHORITY_SELF_ADMISSION_REJECTED')
    await p.owner.grant({ subject: 'acct:ann', role: 'reader' })
    const back = await p.join(createLogIdentity(), 'ann')
    expect([back.can('read'), back.can('write')]).toEqual([true, false])
    for (const app of [a, b, other, back, p.owner]) await app.close()
  })
})
