/** When a device claims what its writes came to: together once it is quiet, sooner for those who wait, and nothing lost where that fails or the page closes. */
import { claimsIn } from '@chronolog/derivations'
import { MemoryBytesStore } from '@chronolog/records'
import { expect, it, onTestFinished, vi } from 'vitest'
import { ASKED_MS, CLAIMS_QUIET_MS } from './claims-needed.js'
import { LogApplicationSession } from './log-application.js'
import { page, writes } from './runs.fixture.js'

/** Somebody waits who could run it. */
const ABLE = { runs: true, signers: 1, of: null } as const
/** How many runs are claimed in each entry of claims that `app` holds. A build of a program goes along. */
const claimed = (app: LogApplicationSession) => app.session.heldEntries('/')!.map(({ said }) => said.commands.length === 0 ? claimsIn(said).filter(({ context }) => context !== null).length : 0).filter(n => n > 0)
/** `app` runs a program, and syncs. */
async function run(app: LogApplicationSession, clock: { t: number }, program = 0) {
  clock.t += 1_000
  const op = await app.submit({ updates: [{ topic: 'tool', command: 'run', input: { program, commit: false } }] })
  expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
  await app.sync()
}
const within = (ms: number) => ({ timeout: ms, interval: 20 })

it('what a device ran is claimed in one entry once it is quiet, however often it syncs before that', async () => {
  const p = await page({ policy: { mode: 'execute' } }, ['a', 'b', 'c'].map(name => writes(`/src/${name}`, 'a new file')), false, { open: true })
  const other = await p.open(p.member)
  for (const program of [0, 1, 2]) await run(p.a, p.clock, program)
  p.clock.t += CLAIMS_QUIET_MS - 1_000
  await p.a.sync()
  expect(claimed(p.a)).toEqual([])
  p.clock.t += 1_000
  await p.a.sync()
  await vi.waitFor(() => { expect(claimed(p.a)).toEqual([3]) }, within(10_000))
  // It goes to the service by itself
  await vi.waitFor(async () => { await other.sync(); expect(claimed(other)).toEqual([3]) }, within(10_000))
})

it('where it never gets quiet the claims go out all the same', async () => {
  const p = await page({ policy: { mode: 'execute' } }, [writes('/src/a', 'a')], false, { open: true })
  for (let ran = 0; ran < 24; ran++) { await run(p.a, p.clock); p.clock.t += CLAIMS_QUIET_MS - 2_000 }
  await vi.waitFor(() => { expect(claimed(p.a).length).toBeGreaterThan(0) }, within(10_000))
  expect(claimed(p.a).length).toBeLessThan(3)
}, 60_000)

it('whoever waits gets at once what is owed, and what comes after that together', async () => {
  const p = await page({ policy: { mode: 'execute' } }, ['a', 'b', 'c', 'd'].map(name => writes(`/src/${name}`, 'a new file')), false, { open: true })
  for (const program of [0, 1]) await run(p.a, p.clock, program)
  p.a.session.claimsAsked(p.member.id, ABLE)
  await vi.waitFor(() => { expect(claimed(p.a)).toEqual([2]) }, within(1_000))
  for (const program of [2, 3]) await run(p.a, p.clock, program)
  await vi.waitFor(() => { expect(claimed(p.a).reduce((sum, n) => sum + n, 0)).toBe(4) }, within(10_000))
  // Nobody waits any more
  p.clock.t += ASKED_MS
  await run(p.a, p.clock, 0)
  const before = claimed(p.a)
  await p.a.sync()
  expect(claimed(p.a)).toEqual(before)
})

/** A device of the member's, whose store stays. */
async function kept() {
  const p = await page({ policy: { mode: 'execute' } }, [writes('/src/a', 'a'), writes('/src/b', 'b')], false, { open: true }), store = new MemoryBytesStore()
  const open = async () => {
    const app = await LogApplicationSession.open({ genesis: p.genesis, identity: p.member, host: p.host, store, syncIntervalMs: 0, now: () => p.clock.t, derive: { policy: { mode: 'execute' } } })
    onTestFinished(() => app.close())
    return app
  }
  const app = await open()
  await app.sync()
  return { ...p, app, open }
}

it('claims that fail are owed on', async () => {
  const { a, app, clock } = await kept()
  await run(app, clock)
  // What the run came to can't be read
  const unread = [vi.spyOn(app.cas, 'leafSize').mockReturnValue(null), vi.spyOn(app.cas, 'getMany').mockRejectedValue(new Error('UNREADABLE'))]
  await expect(app.session.publishAttestations()).rejects.toThrow('UNREADABLE')
  for (const call of unread) call.mockRestore()
  clock.t += CLAIMS_QUIET_MS
  await app.sync()
  await vi.waitFor(async () => { await a.sync(); expect(claimed(a)).toEqual([1]) }, within(10_000))
})

it('what a page still owes goes out when the last one there closes it, or without a connection when it is opened again', async () => {
  const { a, app, clock, open } = await kept()
  app.presence.start()
  await run(app, clock)
  await app.close()
  await a.sync()
  expect(claimed(a)).toEqual([1])
  const next = await open()
  await next.sync()
  next.presence.start()
  next.setOnline(false)
  clock.t += 1_000
  const op = await next.submit({ updates: [{ topic: 'tool', command: 'run', input: { program: 1, commit: false } }] })
  expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
  await next.close()
  await a.sync()
  expect(claimed(a)).toEqual([1])
  await (await open()).sync()
  await a.sync()
  expect(claimed(a)).toEqual([1, 1])
})

it('a script that writes something and ends makes one entry: it can not know whether anybody needs a claim', async () => {
  const { a, app, clock } = await kept()
  await run(app, clock)
  await app.close()
  await a.sync()
  expect([claimed(a), a.session.heldEntries('/')!.filter(({ said }) => said.commands.some(({ topic }) => topic === 'tool')).length]).toEqual([[], 1])
})

it('whoever closes while somebody else is there claims nothing', async () => {
  const { a, app, clock } = await kept()
  for (const one of [a, app]) one.presence.start()
  await vi.waitFor(() => { expect(app.presence.online().map(({ device }) => device)).toContain(a.id) }, within(10_000))
  await run(app, clock)
  await app.close()
  await a.sync()
  expect(claimed(a)).toEqual([])
})
