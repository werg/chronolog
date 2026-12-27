/** Who runs a write's programs, and who waits for a claim: whoever is able runs at once, and only one that is spared something waits, for a while, for an author who is there. */
import { perfCounters, type PrincipalId } from '@chronolog/canonical'
import { putBlobDag } from '@chronolog/records'
import { expect, it, vi } from 'vitest'
import { claimAsk, CLAIMS_QUIET_MS, readClaimAsk, waitsForClaim, type ClaimAsk } from './claims-needed.js'
import type { LogApplicationSession } from './log-application.js'
import { copies, page, push, writes } from './runs.fixture.js'

const EXECUTE = { policy: { mode: 'execute' } } as const, TRUST = { policy: { mode: 'trust', trustedSigners: '*', threshold: 1 } } as const
const PROGRAM = writes('/src/new', 'a new file')
const steps = (app: LogApplicationSession) => { const { trustedSteps, executedSteps } = app.session.costs(); return { trustedSteps, executedSteps } }
const claims = (app: LogApplicationSession) => app.session.heldEntries('/')!.filter(({ said }) => said.notes.some(note => note.relation === 'claim')).length

/** The author, and a member's device. `there`: whether it sees the author, and what it asks reaches them. `cold`: it lacks the program. */
async function pair({ there = true, cold = false }: { readonly there?: boolean; readonly cold?: boolean } = {}) {
  const p = await page(EXECUTE, [PROGRAM]), other = await p.open(p.member, 1, TRUST), ask = vi.fn((ask: ClaimAsk) => { p.a.session.claimsAsked(p.member.id, ask) })
  const { hash } = await putBlobDag(p.a.cas, PROGRAM, 'public')
  if (!cold) await other.session.fetchContent([hash])
  other.session.claimPeers = { online: () => new Set(there ? [p.owner.id] : []), ask }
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

/** What ten keystrokes into a program cost their author, with the quiet after them: writes and entries of claims in the log, entries signed (nobody votes meanwhile), and requests that hand entries in. */
async function keystrokes(there: boolean) {
  const p = await page(EXECUTE, Array.from({ length: 10 }, (_, key) => writes(`/src/${key}`, 'a new file')), false, { quietMs: 86_400_000 }), others = await p.open(p.member), sees = (id: PrincipalId) => ({ online: () => new Set(there ? [id] : []), ask: () => undefined })
  p.a.session.claimPeers = sees(p.member.id)
  others.session.claimPeers = sees(p.owner.id)
  const handedIn = vi.spyOn(p.host, 'submitEntries'), signed = () => perfCounters()['mldsa65.sign:chronolog/entries/v2'] ?? 0, before = signed()
  const commands = () => p.a.session.heldEntries('/')!.filter(({ said }) => said.commands.some(({ topic }) => topic === 'tool')).length
  for (let key = 0; key < 10; key++) {
    p.clock.t += 200
    expect(await (await p.a.submit({ updates: [{ topic: 'tool', command: 'run', input: { program: key, commit: false } }] })).materialized()).toMatchObject({ outcome: 'accepted' })
    await p.a.sync()
    if (there) await others.sync()
  }
  p.clock.t += 3_600_000
  await p.a.sync()
  if (there) await others.sync()
  // Longer than a claim that is due takes
  if (there) await new Promise(resolve => { setTimeout(resolve, 1_000) })
  else await vi.waitFor(() => { expect([claims(p.a), handedIn.mock.calls.length]).toEqual([1, 11]) }, { timeout: 10_000, interval: 20 })
  return { writes: commands(), claims: claims(p.a), handedIn: handedIn.mock.calls.length, signed: signed() - before, ran: [p.a, others].map(app => steps(app).executedSteps) }
}

it('ten keystrokes into a program cost ten entries and no claim while somebody else runs them too, and one entry of claims more for those who come later where nobody does', async () => {
  expect(await keystrokes(true)).toEqual({ writes: 10, claims: 0, handedIn: 10, signed: 10, ran: [10, 10] })
  expect(await keystrokes(false)).toEqual({ writes: 10, claims: 1, handedIn: 11, signed: 11, ran: [10, 0] })
}, 60_000)

it('where the author leaves without a claim, whoever stays claims it once it is quiet', async () => {
  const { a, clock, member, other, write } = await pair()
  a.session.claimPeers = { online: () => new Set([member.id]), ask: () => undefined }
  await write()
  await a.close()
  clock.t += CLAIMS_QUIET_MS
  await other.sync()
  expect(claims(other)).toBe(0)
  other.session.claimPeers = { online: () => new Set(), ask: () => undefined }
  other.session.claimPeersChanged()
  clock.t += CLAIMS_QUIET_MS
  await other.sync()
  await vi.waitFor(() => { expect(claims(other)).toBe(1) }, { timeout: 10_000, interval: 20 })
})

const summary = (app: LogApplicationSession) => app.query<{ readonly head: string | null }>('source', { kind: 'summary' })

it.each([['sealed for its readers', false], ['open to all', true]] as const)('what a run read, whoever folds the topic gets too: with a file only its author had, %s, the others have the result after one sync, and nobody claims it', async (_, open) => {
  const p = await page(EXECUTE, [copies('/src/by-hand', '/src/copy')], false, { open }), other = await p.open(p.member, 1, TRUST), ask = vi.fn()
  const { hash } = await putBlobDag(p.a.cas, copies('/src/by-hand', '/src/copy'), 'public')
  await other.session.fetchContent([hash])
  other.session.claimPeers = { online: () => new Set([p.owner.id]), ask }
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
  const p = await page(EXECUTE, [PROGRAM], false, { open: true }), other = await p.open(p.member)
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
  const p = await page(EXECUTE, [PROGRAM]), other = await p.open(p.member, 1, TRUST), asked = vi.spyOn(p.a.session, 'claimsAsked')
  for (const app of [p.a, other]) app.presence.start()
  await vi.waitFor(() => { expect(other.session.claimPeers!.online()?.has(p.owner.id)).toBe(true) }, { timeout: 10_000, interval: 20 })
  other.session.claimPeers!.ask({ runs: true, signers: 1, of: null })
  await vi.waitFor(() => { expect(asked).toHaveBeenCalledExactlyOnceWith(p.member.id, { runs: true, signers: 1, of: null }) }, { timeout: 10_000, interval: 20 })
}, 30_000)

it('an ask names those of whom the device takes claims, who are there first, and nonsense is no ask', () => {
  const trusted = new Set(Array.from({ length: 40 }, (_, i) => `d${String(i).padStart(2, '0')}`)), { of, ...rest } = claimAsk(false, 2, trusted, new Set(['d39']))
  expect([rest, of!.length, of![0]]).toEqual([{ runs: false, signers: 2 }, 16, 'd39'])
  expect(claimAsk(true, 1, '*', null)).toEqual({ runs: true, signers: 1, of: null })
  expect(readClaimAsk({ runs: false, signers: 2, of })).toEqual({ runs: false, signers: 2, of })
  for (const wrong of [null, 7, {}, { runs: true, signers: 0, of: null }, { runs: 1, signers: 1, of: null }, { runs: true, signers: 1, of: [7] }, { runs: true, signers: 1, of: [...trusted] }, { runs: true, signers: 1 }]) expect(readClaimAsk(wrong)).toBeNull()
})

it('says how long to wait: not at all on an able device, about as long as it would run on a slow one, and never for ever', () => {
  expect(waitsForClaim(1e9, 200, false)).toBe(0)
  expect(waitsForClaim(1e9, null, false)).toBe(0)
  expect(waitsForClaim(0, null, true)).toBe(2_000)
  expect(waitsForClaim(9_990, 10, false)).toBe(0)
  expect(waitsForClaim(50_000, 10, false)).toBe(7_000)
  expect(waitsForClaim(1e12, 10, false)).toBe(120_000)
})
