/** The only host of a page is gone for good, and who is left started from a signed state: the new host starts there too, and goes back further as soon as somebody can. */
import { MemoryBytesStore } from '@chronolog/records'
import { expect, it } from 'vitest'
import { AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { createAuthorityEntry, signHostRequest } from './authority-fold.js'
import { handIn } from './entries.fixture.js'
import { committeePolicy } from './log-anchors.js'
import { GROUP, pageWithHosts, type TestHost } from './hosts.fixture.js'
import type { LogApplicationSession, OpenLogApplicationOptions } from './log-application.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'

const SOON = { timeout: 20_000, interval: 25 }
const QUIET = 1_000

/** Ada made the page and has all of it. Ben, who governs it too, came after its states were signed, and has read none of what was before: it is more than Ben checks (`checkEntries`). Two of Ada, Ben and Dan decide what is final. */
async function page(copies: readonly string[] = [], checkpoints: OpenLogApplicationOptions['checkpoints'] = { publishEvery: 0 }) {
  const ben = createLogIdentity(), dan = createLogIdentity(), cy = createLogIdentity(), late = createLogIdentity(), passkey = createLogIdentity()
  const p = await pageWithHosts(['one', 'two'], copies, ada => ({
    finality: committeePolicy([ada.id, ben.id, dan.id], 2, { quietMs: QUIET, intervalMs: 0, equivocators: 0 }), signers: { roots: { keys: [ada.id, ben.id], quorum: 1 }, proofs: { [passkey.id]: 'passkey' } },
  })), [one, two] = p.hosts as unknown as readonly [TestHost, TestHost]
  const open = async (who: LogPrincipalIdentity, store = new MemoryBytesStore(), options: Partial<OpenLogApplicationOptions> = {}) => {
    const app = await p.open(who, store, { checkpoints: { publishEvery: 0, checkAfterMs: 0, checkEntries: 1 }, ...options })
    app.session.setGroupKey(GROUP, p.key)
    return app
  }
  const settle = async (...apps: LogApplicationSession[]) => {
    for (let i = 0; i < 4; i++) { for (const app of apps) await app.sync(); p.clock.t += QUIET + 1 }
    for (const app of apps) await app.sync()
  }
  const adas = new MemoryBytesStore(), bens = new MemoryBytesStore()
  const ada = await open(p.owner, adas)
  await ada.caughtUp()
  await ada.admit({ key: ben.id, gives: [{ may: ['role:owner'] }] })
  for (const who of [cy, dan, late]) await ada.admit({ key: who.id, gives: [{ may: ['role:writer'] }] })
  const third = await open(dan)
  for (const n of [1, 2, 3]) { await ada.write('a', 'add', `open ${n}`); await ada.write('b', 'add', `secret ${n}`); p.clock.t++ }
  // Somebody who reads up to here, and then is away
  const lates = new MemoryBytesStore(), early = await open(late, lates)
  await early.caughtUp()
  await early.close()
  for (const n of [4, 5]) { await ada.write('a', 'add', `open ${n}`); await ada.write('b', 'add', `secret ${n}`); p.clock.t++ }
  await settle(ada, third)
  for (const domain of ['/', 'b', AUTHORITY_DOMAIN]) { expect(await ada.publishCheckpoint(domain)).toHaveLength(1); p.clock.t++ }
  await ada.sync()
  const app = await open(ben, bens, { checkpoints: { ...checkpoints, checkAfterMs: 0, checkEntries: 1 } })
  await app.caughtUp()
  expect(app.session.startsAfter('/')).toBeGreaterThan(0)
  await ada.write('a', 'add', 'open 6'); await ada.write('b', 'add', 'secret 6')
  await settle(ada, third, app)
  const { logId } = p.genesis
  const since = async (host: TestHost) => {
    const reader = signHostRequest({ to: host.service.address, action: 'read', logId, body: null, issuedAtMs: p.now(), signer: p.owner })
    return (await host.service.compareCopies(logId, {}, { reader })).since ?? {}
  }
  const upTo = (n: number) => [1, 2, 3, 4, 5, 6, 7, 8].slice(0, n).flatMap(i => [`open ${i}`, `secret ${i}`]).sort()
  const shown = (of: LogApplicationSession) => [...of.topic('a') as string[], ...of.topic('b') as string[]].sort()
  /** The host's store is lost, and Ben gives it back while Ada is away. */
  const lose = async () => {
    await ada.close()
    // It keeps the history of the rights since it governs
    await expect.poll(() => app.status.canRestoreHost, SOON).toBe(true)
    one.restart(new MemoryBytesStore())
    await app.sync().catch(() => undefined)
    expect(app.status.hostMissing).toBe(true)
    await app.addHost()
    expect(app.status.hostMissing).toBe(false)
  }
  return { ...p, one, two, ada, adas, ben: app, dan: third, bens, cy, late, lates, passkey, open, settle, since, upTo, shown, lose, logId }
}

it('a device that started from a signed state gives the page back: new devices start there as well, and all goes on', async () => {
  const p = await page()
  await p.lose()
  const since = await p.since(p.one)
  expect(since).toEqual({ '/': p.ben.session.startsAfter('/'), b: p.ben.session.startsAfter('b') })
  const cy = await p.open(p.cy)
  await cy.caughtUp()
  expect(p.shown(cy)).toEqual(p.upTo(6))
  await cy.write('a', 'add', 'open 7'); await cy.write('b', 'add', 'secret 7')
  await p.settle(cy, p.ben, p.dan)
  expect([p.shown(cy), p.shown(p.ben)]).toEqual([p.upTo(7), p.upTo(7)])
  expect(cy.session.finality().finalThroughMs).toBeGreaterThan(since['/']!)
  expect(await p.ben.hostStates()).toMatchObject([{ whole: true, since }])
}, 90_000)

it('who was away since before that state goes on from it, and what it wrote meanwhile counts', async () => {
  const p = await page()
  const late = await p.open(p.late, p.lates)
  p.one.out = 'refuses'
  await late.write('a', 'add', 'open 7')
  p.one.out = null
  await late.close()
  await p.lose()
  const back = await p.open(p.late, p.lates)
  await expect.poll(async () => { await p.settle(back, p.ben, p.dan); return [p.shown(back), p.shown(p.ben)] }, SOON).toEqual([[...p.upTo(6), 'open 7'].sort(), [...p.upTo(6), 'open 7'].sort()])
  expect(back.status.syncError).toBeNull()
}, 90_000)

it('whoever has the page from its beginning gives the rest, and then anybody can read it from there', async () => {
  const p = await page()
  await p.lose()
  const ada = await p.open(p.owner, p.adas)
  await p.settle(ada, p.ben, p.dan)
  expect(await p.since(p.one)).toEqual({})
  const cy = await p.open(p.cy, new MemoryBytesStore(), { checkpoints: { trust: 'none' } })
  await cy.caughtUp()
  expect(cy.session.startsAfter('/')).toBe(-1)
  expect(p.shown(cy)).toEqual(p.upTo(6))
}, 90_000)

it('a second host of such a page says the same of its copy, and gets the rest when the first has it', async () => {
  const p = await page(['two'])
  await p.lose()
  expect(await p.ben.addHost(p.two.listed.address)).toBeNull()
  const same = async () => [await p.since(p.two).catch(() => null), p.two.service.copies!.of(p.logId)[0]?.error ?? null]
  await expect.poll(same, SOON).toEqual([await p.since(p.one), null])
  // It is enough for a new device
  p.one.out = 'hangs'
  const cy = await p.open(p.cy, new MemoryBytesStore(), { hosts: { also: [p.two.listed.address], patienceMs: 100 } })
  await expect.poll(async () => { await cy.sync().catch(() => undefined); return p.shown(cy) }, SOON).toEqual(p.upTo(6))
  p.one.out = null
  const ada = await p.open(p.owner, p.adas)
  await p.settle(ada)
  expect(await p.since(p.one)).toEqual({})
  p.two.service.copies!.look()
  await expect.poll(same, SOON).toEqual([{}, null])
}, 90_000)

it('where others sign its states now, the old ones start nobody: who signs makes the next at once', async () => {
  const p = await page([], {}), { logId } = p.genesis, step = { number: 0, hash: p.ada.session.authority!.latest().registers.signers.step.hash }
  expect(await p.ada.session.submitAuthority([{ relation: 'signers_ask', changes: [{ admit: p.late.id, lists: { list: 1 } }], step }])).toMatchObject({ ok: true })
  await p.settle(p.ada, p.ben, p.dan)
  const [ask] = [...p.ben.session.authority!.latest().registers.signersAsks.keys()]
  expect(await handIn(p.one.service, logId, { domain: AUTHORITY_DOMAIN, ...createAuthorityEntry({ logId, author: p.passkey, authorTimeMs: p.now(), assertions: [{ relation: 'signers_say', ask: ask!, word: { yes: true }, step }] }) })).toMatchObject({ ok: true })
  await p.settle(p.ada, p.ben, p.dan)
  expect(p.ben.session.authority!.latest().registers.signers.step.number).toBe(1)
  await p.lose()
  const made = async () => (await p.one.service.getLatestCheckpoint(logId, '/', p.ben.session.reader('/')))?.throughMs ?? null
  await p.settle(p.ben, p.dan)
  expect(await made()).toBeGreaterThanOrEqual((await p.since(p.one))['/']!)
  const cy = await p.open(p.cy)
  await cy.caughtUp()
  expect(p.shown(cy)).toEqual(p.upTo(6))
}, 90_000)
