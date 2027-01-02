import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { hexToBytes } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, sealGroupLockbox, type LogPrincipalIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { circlesLeftWithoutKeeper, isSealedCell } from './circles.js'
import { epochNo, newestNo, keyNo } from './log-testing.js'
import { admitAs } from './authority-page.fixture.js'

/** Keeps what it is given and answers with the words it asks for. */
const ROWS = `
export default {
  reduce(state, tx, ctx) {
    if (tx.payload?.circle && !ctx.inCircle(tx.payload.circle)) return { ok: false, code: 'NOT_IN_CIRCLE' };
    return { ok: true, state: { ...(state ?? {}), [tx.payload.row]: tx.payload.cell } };
  },
  query(state, input, ctx) { return input?.in ? ctx.inCircle(input.in, input.who) : state ?? {}; },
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
    genesis = await createLog(host, { creator: ids.owner, creatorAccountId: 'ann' })
    owner = await open(ids.owner)
    const { hash } = await owner.content.put(new TextEncoder().encode(ROWS), { visibility: 'public' }) as { hash: string }
    const module = `cas:sha256-${hash}`
    await owner.bindTopic({ topic: 'rows', module, imports: { 'app/rows': module } })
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
    expect(owner.circles()).toEqual([{ id, keepers: [ids.ben.id], members: [ids.cem.id] }])
    await expect(owner.sealFor(id, 1, at('ann'))).rejects.toThrow(/CIRCLE_NOT_IN/)
    // What a page asks before it removes somebody
    expect(circlesLeftWithoutKeeper(owner.circles(), new Set([ids.ben.id])).map(c => c.id)).toEqual([id])
    // Put in another row, it does not open there
    expect(await cem.openSealed(await cell(cem, 'ann'), at('ben'))).toEqual({ ok: false, reason: 'damaged' })
    // The owner cannot take the place of a box either
    await expect(owner.changeCircle(id, { keepers: [ids.owner.publicKeyHex] })).rejects.toThrow(/AUTHORITY_UNAUTHORIZED/)
    expect(await owner.query('rows', { in: id })).toBe(false)
    // A circle is no word: nobody can ask for a right by it
    expect(() => owner.can(id)).toThrow('capability:unknown')
    expect(owner.members().every(m => m.capabilities.every(c => !c.startsWith('circle:')))).toBe(true)
  })

  it('a program asks whether the writer is in it', async () => {
    const id = await ben.startCircle()
    await settle(cem, owner)
    const refused = await (await cem.write('rows', 'put', { row: 'ann', circle: id, cell: { fake: true } })).materialized()
    expect(refused).toMatchObject({ outcome: 'rejected' })
    expect(await cell(cem, 'ann')).toBeUndefined()
    expect([await ben.query('rows', { in: id, who: ids.ben.id }), await ben.query('rows', { in: id, who: ids.cem.id })]).toEqual([true, false])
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
    expect(owner.circles()).toEqual([{ id, keepers: [], members: [ids.cem.id] }])
    await cem.sync()
    // Nothing more is sealed under the key Ben has: Cem's device makes the next one, with nobody else there
    await add(cem, id, 'later', 7)
    const { registers } = cem.session.authority!.latest()
    expect([registers.staleGroups.has(id), newestNo(registers, id)]).toEqual([false, 2])
    expect((await cell(cem, 'later') as { epoch: string }).epoch).toBe(epochNo(cem.session, id, 2))
    expect(keyNo(ben.session, id, 2)).toBeNull()
  })

  it('whoever removes a member makes the new key of the circles both were in, and of no other', async () => {
    const both = await owner.startCircle({ members: [ids.ben.publicKeyHex] }), alone = await owner.startCircle()
    await owner.removeDevice(ids.ben.publicKeyHex)
    const { registers } = owner.session.authority!.latest()
    expect([both, alone].map(id => newestNo(registers, id))).toEqual([2, 1])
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

  it('offline, too, nothing is sealed under a key somebody left with: whoever stays makes the next one there', async () => {
    const id = await ben.startCircle({ members: [ids.cem.publicKeyHex] })
    await settle(cem)
    await cem.changeCircle(id, { gone: [ids.cem.publicKeyHex] })
    // Ben has heard of it, and no service answers him from then on
    refusing = true
    await ben.sync().catch(() => undefined)
    await ben.sealFor(id, 1, at('x'))
    const { registers } = ben.session.authority!.latest()
    expect([registers.staleGroups.has(id), newestNo(registers, id), ben.ownChanges().at(-1)!.state]).toEqual([false, 2, 'here'])
    refusing = false
    await settle(ben, cem, owner)
    expect([newestNo(owner.session, id), keyNo(cem.session, id, 2)]).toEqual([2, null])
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
    const box = await sealGroupLockbox({ logId: genesis.logId, group: id, epochKey: key.key, recipientHex: ids.owner.id, recipientWrapPublicKey: hexToBytes(owner.session.authority!.latest().registers.wrapKeys.get(ids.owner.id)!) })
    await expect(owner.session.storeLockboxes([box])).rejects.toThrow(/LOCKBOX_UNAUTHORIZED/)
  })
})
