/** Who runs a write's programs, and who waits for a claim: whoever is able runs at once, and only one that is spared something waits, for a while, for an author who is there. */
import { putBlobDag } from '@chronolog/records'
import { expect, it, vi } from 'vitest'
import { claimsDueAt, waitsForClaim } from './claims-needed.js'
import type { LogApplicationSession } from './log-application.js'
import { copies, page, push, writes } from './runs.fixture.js'

const OWN = { policy: { mode: 'execute' }, attest: 'own' } as const, TRUST = { policy: { mode: 'trust', trustedSigners: '*', threshold: 1 } } as const
const PROGRAM = writes('/src/new', 'a new file')
const steps = (app: LogApplicationSession) => { const { trustedSteps, executedSteps } = app.session.costs(); return { trustedSteps, executedSteps } }
const claims = (app: LogApplicationSession) => app.session.heldEntries('/')!.filter(({ said }) => said.notes.some(note => note.relation === 'claim')).length

/** The author, and a member's device. `there`: whether it sees the author, and what it asks reaches them. `cold`: it lacks the program. */
async function pair({ there = true, cold = false }: { readonly there?: boolean; readonly cold?: boolean } = {}) {
  const p = await page(OWN, [PROGRAM]), other = await p.open(p.member, 1, TRUST), ask = vi.fn(() => { p.a.session.claimsAsked() })
  const { hash } = await putBlobDag(p.a.cas, PROGRAM, 'public')
  if (!cold) await other.session.fetchContent([hash])
  other.session.claimPeers = { online: () => there, ask }
  /** The author runs it, and the other hears of it. */
  const write = async () => {
    p.clock.t += 1_000
    expect(await (await p.a.submit({ updates: [{ topic: 'tool', command: 'run', input: { commit: false } }] })).materialized()).toMatchObject({ outcome: 'accepted' })
    await p.a.sync()
    await other.sync()
  }
  return { ...p, other, ask, hash, write }
}

it('a device with the program runs it at once, and nobody asks for a claim or makes one', async () => {
  const { a, other, ask, write } = await pair()
  await write()
  expect(await other.query('tool', null)).toEqual({ runs: 1 })
  expect([steps(other), ask.mock.calls.length, claims(a)]).toEqual([{ trustedSteps: 0, executedSteps: 1 }, 0, 0])
})

it('one without the program asks the author, and takes the claim instead of fetching it', async () => {
  const { a, other, ask, hash, write } = await pair({ cold: true })
  await write()
  await vi.waitFor(async () => { await a.sync(); await other.sync(); expect(await other.query('tool', null)).toEqual({ runs: 1 }) }, { timeout: 10_000, interval: 20 })
  expect([steps(other), ask.mock.calls.length, claims(a)]).toEqual([{ trustedSteps: 1, executedSteps: 0 }, 1, 1])
  expect(await other.cas.get(hash, 'public')).toBeNull()
})

it('nobody waits for an author who is not there', async () => {
  const { other, ask, write } = await pair({ cold: true, there: false })
  await write()
  expect(await other.query('tool', null)).toEqual({ runs: 1 })
  expect([steps(other), ask.mock.calls.length]).toEqual([{ trustedSteps: 0, executedSteps: 1 }, 0])
})

it('where the author leaves without a claim, the one who waits runs it once the time is over', async () => {
  const { a, clock, other, write } = await pair({ cold: true })
  vi.spyOn(a.session, 'publishAttestations').mockResolvedValue(0)
  await write()
  expect([other.session.pendingDerivations().length, steps(other)]).toEqual([1, { trustedSteps: 0, executedSteps: 0 }])
  clock.t += 3_000
  await vi.waitFor(() => { expect(steps(other)).toEqual({ trustedSteps: 0, executedSteps: 1 }) }, { timeout: 15_000, interval: 50 })
  expect(await other.query('tool', null)).toEqual({ runs: 1 })
}, 30_000)

const summary = (app: LogApplicationSession) => app.query<{ readonly head: string | null }>('source', { kind: 'summary' })

it.each([['sealed for its readers', false], ['open to all', true]] as const)('what a run read, whoever folds the topic gets too: with a file only its author had, %s, the others have the result after one sync, and nobody claims it', async (_, open) => {
  const p = await page(OWN, [copies('/src/by-hand', '/src/copy')], false, { open }), other = await p.open(p.member, 1, TRUST), ask = vi.fn()
  const { hash } = await putBlobDag(p.a.cas, copies('/src/by-hand', '/src/copy'), 'public')
  await other.session.fetchContent([hash])
  other.session.claimPeers = { online: () => true, ask }
  expect((await push(p.a, 'by-hand', 'written by hand', null, open)).outcome).toBe('accepted')
  // It is here before the run is: a run begun ahead of a push whose files still come may be made again
  await p.a.sync()
  await other.sync()
  const { head } = await summary(p.a)
  p.clock.t += 1_000
  expect(await (await p.a.submit({ updates: [{ topic: 'tool', command: 'run', input: {} }] })).materialized()).toMatchObject({ outcome: 'accepted' })
  await p.a.sync()
  await other.sync()
  expect((await summary(p.a)).head).not.toBe(head)
  expect(await summary(other)).toEqual(await summary(p.a))
  expect([steps(other), ask.mock.calls.length, claims(p.a)]).toEqual([{ trustedSteps: 0, executedSteps: 1 }, 0, 0])
})

it('a write that names what another\'s run made is taken once this device made it too, and one that names what nobody makes is refused', async () => {
  const p = await page({ policy: { mode: 'execute' } }, [PROGRAM], false, { open: true }), other = await p.open(p.member)
  p.clock.t += 1_000
  expect(await (await p.a.submit({ updates: [{ topic: 'tool', command: 'run', input: {} }] })).materialized()).toMatchObject({ outcome: 'accepted' })
  await p.a.sync()
  const { commits: [last] } = await p.a.query<{ commits: { treeRef: string }[] }>('source', { kind: 'commits', shas: [(await summary(p.a)).head!] }), made = last!.treeRef.slice('cas:sha256-'.length)
  const held = async () => (await p.host.holdsContent(p.genesis.logId, [made])).held
  expect(await held()).toEqual([])
  p.clock.t += 1_000
  // It hasn't heard of that run yet
  const names = (content: string) => other.submit({ updates: [{ topic: 'tool', command: 'run', input: { commit: false } }], content: [content] })
  const taken = await names(made)
  await other.sync()
  expect(await taken.materialized()).toMatchObject({ outcome: 'accepted' })
  expect(other.session.pendingCount).toBe(0)
  expect(await held()).toEqual([made])
  const refused = await names('e'.repeat(64))
  await other.sync()
  expect(await refused.materialized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'CONTENT_UNAVAILABLE' })
})

it('the question reaches those who are there', async () => {
  const p = await page(OWN, [PROGRAM]), other = await p.open(p.member, 1, TRUST), asked = vi.spyOn(p.a.session, 'claimsAsked')
  for (const app of [p.a, other]) app.presence.start()
  await vi.waitFor(() => { expect(other.session.claimPeers!.online(p.owner.id)).toBe(true) }, { timeout: 10_000, interval: 20 })
  expect(other.session.claimPeers!.online('00'.repeat(32) as typeof p.owner.id)).toBe(false)
  other.session.claimPeers!.ask()
  await vi.waitFor(() => { expect(asked).toHaveBeenCalledTimes(1) }, { timeout: 10_000, interval: 20 })
}, 30_000)

it('says how long to wait: not at all on an able device, about as long as it would run on a slow one, and never for ever', () => {
  expect(waitsForClaim(1e9, 200, false)).toBe(0)
  expect(waitsForClaim(1e9, null, false)).toBe(0)
  expect(waitsForClaim(0, null, true)).toBe(2_000)
  expect(waitsForClaim(9_990, 10, false)).toBe(0)
  expect(waitsForClaim(50_000, 10, false)).toBe(7_000)
  expect(waitsForClaim(1e12, 10, false)).toBe(120_000)
  expect(claimsDueAt({ first: 0, last: 5_000, sent: 4_000, asked: true })).toBe(5_500)
  expect(claimsDueAt({ first: 0, last: 5_000, sent: 4_000, asked: false })).toBe(20_000)
  expect(claimsDueAt({ first: 0, last: 299_000, sent: 4_000, asked: false })).toBe(300_000)
})
