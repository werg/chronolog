/** A write goes out before its programs ran, and says that what they come to follows: others wait for that where it saves them something. */
import { putBlobDag } from '@chronolog/records'
import { expect, it, vi } from 'vitest'
import { announcedRuns, isLong, runsNote, waitsForRuns } from './announced-runs.js'
import type { LogApplicationSession } from './log-application.js'
import { fills, page, writes } from './runs.fixture.js'

const OWN = { policy: { mode: 'execute' }, attest: 'own' } as const, TRUST = { policy: { mode: 'trust', trustedSigners: '*', threshold: 1 } } as const
/** About 200 million instructions. */
const long = (path: string) => fills(path, 1, 100, 40_000_000), LONG = { maxFuel: 2_000_000_000 }
const steps = (app: LogApplicationSession) => { const { trustedSteps, executedSteps } = app.session.costs(); return { trustedSteps, executedSteps } }
/** What `app` runs meanwhile it can't claim. */
const silent = (app: LogApplicationSession) => vi.spyOn(app.session, 'publishAttestations').mockResolvedValue(0)

it('a long run is waited for, by a device with the program too', async () => {
  const programs = [long('/src/a'), long('/src/b')], p = await page(OWN, programs, false, LONG)
  await p.run(p.a, { program: 0, commit: false })
  const other = await p.open(p.member, 1, TRUST)
  await other.session.fetchContent([(await putBlobDag(p.a.cas, programs[1]!, 'public')).hash])
  const before = steps(other), quiet = silent(p.a)
  await p.run(p.a, { program: 1, commit: false })
  await other.sync()
  expect(other.session.pendingDerivations()).toHaveLength(1)
  expect(steps(other)).toEqual(before)
  quiet.mockRestore()
  await p.a.session.publishAttestations()
  await p.a.sync()
  await other.sync()
  expect(await other.query('tool', null)).toEqual({ runs: 2 })
  expect(steps(other)).toEqual({ ...before, trustedSteps: before.trustedSteps + 1 })
})

it('a long run whose author went away is made here once its time passed, without a sync', async () => {
  const p = await page(OWN, [long('/src/a'), long('/src/b')], false, LONG)
  await p.run(p.a, { program: 0, commit: false })
  const other = await p.open(p.member, 1, TRUST), before = steps(other)
  silent(p.a)
  await p.run(p.a, { program: 1, commit: false })
  await other.sync()
  expect(other.session.pendingDerivations()).toHaveLength(1)
  p.clock.t += 60_000
  await vi.waitFor(() => { expect(steps(other)).toEqual({ ...before, executedSteps: before.executedSteps + 1 }) }, { timeout: 15_000, interval: 50 })
  await vi.waitFor(async () => { expect(await other.query('tool', null)).toEqual({ runs: 2 }) })
  // Whoever comes later still doesn't wait at all
  expect(await (await p.open(p.member, 1, TRUST)).query('tool', null)).toEqual({ runs: 2 })
}, 30_000)

it('a short run is made at once by a device with the program, and waited for by one that would have to fetch it', async () => {
  const program = writes('/src/new', 'a new file'), p = await page(OWN, [program])
  const cold = await p.open(p.member, 1, TRUST), warm = await p.open(p.member, 1, TRUST), quiet = silent(p.a)
  const { hash } = await putBlobDag(p.a.cas, program, 'public')
  await warm.session.fetchContent([hash])
  await p.run(p.a)
  for (const app of [cold, warm]) await app.sync()
  expect(steps(warm)).toEqual({ trustedSteps: 0, executedSteps: 1 })
  expect(steps(cold)).toEqual({ trustedSteps: 0, executedSteps: 0 })
  quiet.mockRestore()
  await p.a.session.publishAttestations()
  await p.a.sync()
  await cold.sync()
  expect(await cold.query('tool', null)).toEqual({ runs: 1 })
  expect(steps(cold)).toEqual({ trustedSteps: 1, executedSteps: 0 })
  expect(await cold.cas.get(hash, 'public')).toBeNull()
})

it('is waited for only where its word is taken', async () => {
  const p = await page(OWN), other = await p.open(p.member, 1, { policy: { mode: 'trust', trustedSigners: new Set([p.member.id]), threshold: 1 } })
  silent(p.a)
  await p.run(p.a)
  await other.sync()
  expect(steps(other)).toEqual({ trustedSteps: 0, executedSteps: 1 })
})

it('a run that was announced as long is claimed whatever it wrote, one that was not only where that is quicker', async () => {
  for (const [first, claimed] of [[long('/src/a'), 1], [writes('/src/a', 'a'), 0]] as const) {
    const p = await page(OWN, [first, fills('/src/f', 16, 60 * 1024)], false, { ...LONG, open: true })
    await p.run(p.a, { program: 0, commit: false })
    await p.a.sync()
    const claims = () => p.a.session.heldEntries('/')!.filter(({ said }) => said.notes.some(note => note.relation === 'claim')).length, before = claims()
    await p.run(p.a, { program: 1, commit: false })
    await p.a.sync()
    expect(claims() - before).toBe(claimed)
  }
})

it('nobody is told to wait for a claim where the last result was not worth sending, until one is claimed again', async () => {
  const p = await page(OWN, [writes('/src/a', 'a'), fills('/src/f', 16, 60 * 1024), writes('/src/b', 'b')], false, { ...LONG, open: true })
  const announced: boolean[] = []
  for (const program of [0, 1, 2, 0]) {
    const known = new Set(p.a.session.heldEntries('/')!.map(({ said }) => said.id))
    await p.run(p.a, { program, commit: false })
    const written = p.a.session.heldEntries('/')!.find(({ said }) => !known.has(said.id) && said.commands.length > 0)!
    announced.push(written.said.notes.some(note => note.relation === 'runs'))
    await p.a.sync()
  }
  expect(announced).toEqual([true, true, false, true])
})

it('says how long to wait: nothing for a short run whose program is here, and never for ever', () => {
  expect(waitsForRuns(0, false)).toBe(0)
  expect(waitsForRuns(0, true)).toBeGreaterThan(1_500)
  expect(isLong(14_999)).toBe(false)
  expect(waitsForRuns(15_000, false)).toBe(3_000)
  expect(waitsForRuns(1e12, true)).toBe(120_000)
  expect(announcedRuns({ notes: [runsNote(12.4)] })).toBe(12)
  expect(announcedRuns({ notes: [] })).toBeNull()
  for (const value of [-1, 1.5, 'x', null]) expect(announcedRuns({ notes: [{ relation: 'runs', value }] })).toBeNull()
})
