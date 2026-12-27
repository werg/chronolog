/** When a device claims what its writes came to: short runs together, in an entry that no sync sends sooner, and nothing lost where that fails or the page closes. */
import { claimsIn } from '@chronolog/derivations'
import { MemoryBytesStore } from '@chronolog/records'
import { expect, it, onTestFinished, vi } from 'vitest'
import { CLAIMS_TOGETHER_MS } from './announced-runs.js'
import { LogApplicationSession } from './log-application.js'
import { fills, page, writes } from './runs.fixture.js'

const OWN = { policy: { mode: 'execute' }, attest: 'own' } as const
const long = (path: string) => fills(path, 1, 100, 40_000_000)
/** How many claims are in each entry of claims that `app` holds. */
const claimed = (app: LogApplicationSession) => app.session.heldEntries('/')!.map(({ said }) => said.commands.length === 0 ? claimsIn(said).length : 0).filter(n => n > 0)
/** `app` runs a program, and syncs. */
async function run(app: LogApplicationSession, clock: { t: number }, program = 0) {
  clock.t += 1_000
  const op = await app.submit({ updates: [{ topic: 'tool', command: 'run', input: { program, commit: false } }] })
  expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
  await app.sync()
}
const within = (ms: number) => ({ timeout: ms, interval: 20 })

it('short runs are claimed in one entry, however often the device syncs meanwhile', async () => {
  const p = await page(OWN, ['a', 'b', 'c'].map(name => writes(`/src/${name}`, 'a new file')), false, { open: true })
  const other = await p.open(p.member)
  const began = performance.now()
  for (const program of [0, 1, 2]) await run(p.a, p.clock, program)
  await p.a.sync()
  // On a device too slow for it the time was over before
  if (performance.now() - began < CLAIMS_TOGETHER_MS) expect(claimed(p.a)).toEqual([])
  await vi.waitFor(() => { expect(claimed(p.a).reduce((sum, n) => sum + n, 0)).toBe(3) }, within(10_000))
  expect(claimed(p.a).length).toBeLessThan(3)
  // It goes to the service by itself
  await vi.waitFor(async () => { await other.sync(); expect(claimed(other)).toEqual(claimed(p.a)) }, within(10_000))
})

it('a run that others wait for is claimed at once, with what else is owed', async () => {
  const p = await page(OWN, [long('/src/a'), long('/src/b')], false, { open: true, maxFuel: 2_000_000_000 })
  // How long the next one takes is told by the last
  await run(p.a, p.clock, 0)
  await p.a.session.publishAttestations()
  const before = claimed(p.a), later = vi.spyOn(globalThis, 'setTimeout')
  onTestFinished(() => { later.mockRestore() })
  await run(p.a, p.clock, 1)
  await vi.waitFor(() => { expect(claimed(p.a)).toEqual([...before, 1]) }, within(10_000))
  // None waited for the short ones' time
  expect(later.mock.calls.filter(([, ms]) => ms === CLAIMS_TOGETHER_MS)).toEqual([])
}, 60_000)

/** A device of the member's, whose store stays. */
async function kept() {
  const p = await page(OWN, [writes('/src/a', 'a'), writes('/src/b', 'b')], false, { open: true }), store = new MemoryBytesStore()
  const open = async () => {
    const app = await LogApplicationSession.open({ genesis: p.genesis, identity: p.member, host: p.host, store, syncIntervalMs: 0, now: () => p.clock.t, derive: OWN })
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
  await app.sync()
  await vi.waitFor(async () => { await a.sync(); expect(claimed(a)).toEqual([1]) }, within(10_000))
})

it('what a page still owes goes out when it closes, or without a connection when it is opened again', async () => {
  const { a, app, clock, open } = await kept()
  await run(app, clock)
  await app.close()
  await a.sync()
  expect(claimed(a)).toEqual([1])
  const next = await open()
  await next.sync()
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
