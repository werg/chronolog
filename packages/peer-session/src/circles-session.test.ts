import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { hexToBytes } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { admitAs } from './datalog-authority.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService, sealGroupLockbox, type LogPrincipalIdentity } from './log-session.js'
import { circlesLeftWithoutKeeper, isSealedCell } from './circles.js'

/** Keeps what it is given and answers with the words it asks for. */
const ROWS = `
export default {
  reduce(state, tx, ctx) {
    if (tx.payload?.circle && !ctx.can(tx.payload.circle)) return { ok: false, code: 'NOT_IN_CIRCLE' };
    return { ok: true, state: { ...(state ?? {}), [tx.payload.row]: tx.payload.cell } };
  },
  query(state, input, ctx) { return input?.can ? ctx.can(input.can, input.who) : state ?? {}; },
};`
const at = (row: string) => ['rows', row, 'salary'] as const

describe('circles on a page', () => {
  const opened: LogApplicationSession[] = []
  let host: LogService
  let refusing = false
  let genesis: Awaited<ReturnType<typeof createLog>>
  let owner: LogApplicationSession, ben: LogApplicationSession, cem: LogApplicationSession
  let ids: Record<'owner' | 'ben' | 'cem', LogPrincipalIdentity>

  const open = async (identity: LogPrincipalIdentity, store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0 })
    opened.push(app)
    await app.sync()
    return app
  }
  /** Twice around: one hears of the others' entries, and hands on what they lack. */
  const settle = async (...apps: LogApplicationSession[]) => { for (let i = 0; i < 3; i++) for (const app of apps) await app.sync() }

  beforeEach(async () => {
    refusing = false
    host = new Proxy(new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() }), {
      get: (service, name) => {
        const value = Reflect.get(service, name) as unknown
        if (typeof value !== 'function') return value
        return (...args: unknown[]) => {
          if (refusing && String(name).startsWith('submit')) throw new TypeError('fetch failed')
          return (value as (...a: unknown[]) => unknown).apply(service, args)
        }
      },
    })
    ids = { owner: createLogIdentity(), ben: createLogIdentity(), cem: createLogIdentity() }
    genesis = await createLog(host, { creator: ids.owner, creatorAccountId: 'ann', domains: [{ domain: 'rows', isDefaultDomain: true, topics: ['rows'] }] })
    owner = await open(ids.owner)
    const { hash } = await owner.content.put(new TextEncoder().encode(ROWS), { visibility: 'public' }) as { hash: string }
    const module = `cas:sha256-${hash}`
    await owner.bindTopic({ domain: 'rows', topic: 'rows', module, imports: { 'app/rows': module } })
    for (const [who, account] of [['ben', 'ben'], ['cem', 'cem']] as const) {
      expect((await owner.session.submitAuthority(admitAs(ids[who].publicKeyHex, 'writer', account))).ok).toBe(true)
    }
    ;[ben, cem] = [await open(ids.ben), await open(ids.cem)]
    await settle(owner, ben, cem)
  })
  afterEach(async () => { await Promise.all(opened.splice(0).map(app => app.close())) })

  const add = async (app: LogApplicationSession, circle: string, row: string, value: number) =>
    expect(await (await app.write('rows', 'put', { row, circle, cell: await app.sealFor(circle, value, at(row)) })).materialized()).toMatchObject({ outcome: 'accepted', rejectionCode: null })
  const cell = async (app: LogApplicationSession, row: string) => (await app.query<Record<string, unknown>>('rows', null))[row]
  /** What is in the row's cell once it has reached `app`. */
  const read = (app: LogApplicationSession, row: string) => vi.waitFor(async () => {
    await app.sync()
    const there = await cell(app, row)
    if (there === undefined) throw new Error(`no ${row} yet`)
    return app.openSealed(there, at(row))
  }, { timeout: 15_000, interval: 50 })

  it('its members read the cell; the owner of the page and the service see that it is there', async () => {
    const id = await ben.startCircle({ members: [ids.cem.publicKeyHex] })
    await settle(cem, owner)
    await add(ben, id, 'ann', 5000)
    await settle(cem, owner)
    expect(await read(ben, 'ann')).toEqual({ ok: true, value: 5000 })
    expect(await read(cem, 'ann')).toEqual({ ok: true, value: 5000 })
    expect(await read(owner, 'ann')).toEqual({ ok: false, reason: 'no-key' })
    expect(isSealedCell(await cell(owner, 'ann'))).toBe(true)
    expect(owner.circles()).toEqual([{ id, keepers: [ids.ben.publicKeyHex], members: [ids.cem.publicKeyHex] }])
    await expect(owner.sealFor(id, 1, at('ann'))).rejects.toThrow(/CIRCLE_NOT_IN/)
    // What a page asks before it removes somebody
    expect(circlesLeftWithoutKeeper(owner.circles(), new Set([ids.ben.publicKeyHex])).map(c => c.id)).toEqual([id])
    // Put in another row, it does not open there
    expect(await cem.openSealed(await cell(cem, 'ann'), at('ben'))).toEqual({ ok: false, reason: 'damaged' })
    // The owner cannot take the place of a box either
    await expect(owner.changeCircle(id, { keepers: [ids.owner.publicKeyHex] })).rejects.toThrow(/AUTHORITY_UNAUTHORIZED/)
    expect(owner.can(id)).toBe(false)
    expect(owner.members().every(m => m.capabilities.every(c => !c.startsWith('circle:')))).toBe(true)
  })

  it('a program asks whether the writer is in it', async () => {
    const id = await ben.startCircle()
    await settle(cem, owner)
    const refused = await (await cem.write('rows', 'put', { row: 'ann', circle: id, cell: { fake: true } })).materialized()
    expect(refused).toMatchObject({ outcome: 'rejected' })
    expect(await cell(cem, 'ann')).toBeUndefined()
    expect([await ben.query('rows', { can: id, who: ids.ben.publicKeyHex }), await ben.query('rows', { can: id, who: ids.cem.publicKeyHex })]).toEqual([true, false])
  })

  it('who comes later reads from then on, and the rest when it is shared', async () => {
    const id = await ben.startCircle()
    await add(ben, id, 'old', 1)
    await ben.changeCircle(id, { members: [ids.cem.publicKeyHex] })
    await add(ben, id, 'new', 2)
    await settle(cem, ben, cem)
    expect(await read(cem, 'new')).toEqual({ ok: true, value: 2 })
    expect(await read(cem, 'old')).toEqual({ ok: false, reason: 'no-key' })
    await ben.shareCircleHistory(id, ids.cem.publicKeyHex)
    await settle(cem)
    expect(await read(cem, 'old')).toEqual({ ok: true, value: 1 })
    await expect(cem.shareCircleHistory(id, ids.owner.publicKeyHex)).rejects.toThrow(/CIRCLE_NOT_IN/)
  })

  it('removed from the page, a member reads nothing sealed later, made new by a plain member alone', async () => {
    const id = await ben.startCircle({ members: [ids.cem.publicKeyHex] })
    await settle(cem, owner)
    await owner.removeDevice(ids.ben.publicKeyHex)
    expect(owner.circles()).toEqual([{ id, keepers: [], members: [ids.cem.publicKeyHex] }])
    await cem.sync()
    // Nothing more is sealed under the key Ben has: Cem's device makes the next one, with nobody else there
    await add(cem, id, 'later', 7)
    const { registers } = cem.session.authority!.latest()
    expect([registers.staleGroups.has(id), registers.groups.get(id)!.currentEpoch]).toEqual([false, 2])
    expect((await cell(cem, 'later') as { epoch: number }).epoch).toBe(2)
    expect(ben.session.getGroupKey(id, 2)).toBeNull()
  })

  it('whoever removes a member makes the new key of the circles both were in, and of no other', async () => {
    const both = await owner.startCircle({ members: [ids.ben.publicKeyHex] }), alone = await owner.startCircle()
    await owner.removeDevice(ids.ben.publicKeyHex)
    const { registers } = owner.session.authority!.latest()
    expect([both, alone].map(id => registers.groups.get(id)!.currentEpoch)).toEqual([2, 1])
    expect(registers.staleGroups.size).toBe(0)
  })

  it('who leaves reads nothing sealed later, and those who stay make the key', async () => {
    const id = await ben.startCircle({ members: [ids.cem.publicKeyHex] })
    await settle(cem)
    await cem.changeCircle(id, { gone: [ids.cem.publicKeyHex] })
    await expect(cem.sealFor(id, 1, at('x'))).rejects.toThrow(/CIRCLE_NOT_IN/)
    await settle(ben)
    await add(ben, id, 'x', 9)
    await settle(cem)
    expect(await read(cem, 'x')).toEqual({ ok: false, reason: 'no-key' })
    expect(await read(ben, 'x')).toEqual({ ok: true, value: 9 })
  })

  it('offline nothing is sealed under a key somebody left with', async () => {
    const id = await ben.startCircle({ members: [ids.cem.publicKeyHex] })
    await settle(cem)
    await cem.changeCircle(id, { gone: [ids.cem.publicKeyHex] })
    // Ben has heard of it and cannot reach the log to say what comes next
    refusing = true
    await ben.sync().catch(() => undefined)
    expect(ben.session.authority!.latest().registers.staleGroups.has(id)).toBe(true)
    await expect(ben.sealFor(id, 1, at('x'))).rejects.toThrow(/CIRCLE_KEY_DUE/)
  })

  it('a member opens the page on a second store with nobody else there', async () => {
    const id = await ben.startCircle({ members: [ids.cem.publicKeyHex] })
    await add(ben, id, 'ann', 3)
    await ben.sync()
    await ben.close()
    await owner.close()
    const again = await open(ids.cem)
    expect(await read(again, 'ann')).toEqual({ ok: true, value: 3 })
  })

  it('the service takes a box of a circle from its members only', async () => {
    const id = await ben.startCircle({ members: [ids.cem.publicKeyHex] })
    await settle(owner)
    const key = ben.session.getGroupKey(id)!
    const box = await sealGroupLockbox({ logId: genesis.logId, group: id, epoch: key.epoch, epochKey: key.key, recipientPublicKeyHex: ids.owner.publicKeyHex, recipientWrapPublicKey: hexToBytes(owner.session.authority!.latest().registers.wrapKeys.get(ids.owner.publicKeyHex)!) })
    await expect(owner.session.storeLockboxes([box])).rejects.toThrow(/LOCKBOX_UNAUTHORIZED/)
  })
})
