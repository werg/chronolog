// A device that has a log's entries compares the roots others signed with its own (docs/FINALITY.md): a false one
// is said loudly (`status.wrongRoots`), on a page with one signer as with several, and a true one never is.
import { bytesToHex } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { expect, it, onTestFinished, vi } from 'vitest'
import { saidBy } from './checkpoint-state-fixture.js'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { committeePolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { encodeCheckpointBundle } from './log-session-checkpoint-format.js'
import { admitPrincipal, createLog, createLogIdentity, LogService, LogSession, type LogPrincipalIdentity } from './log-session.js'
import { SLACK, TALLY, tallyPage } from './tally-page.fixture.js'
import { votesBy } from './votes.fixture.js'

const FALSE = new Uint8Array(32).fill(7)
const compared = (session: LogSession) => vi.waitFor(() => { expect(session.rootsCompared).toBeGreaterThan(0) }, { timeout: 10_000 })

for (const sealed of [false, true]) it(`a false tally signed by the page's only signer is named by any device that has the votes (${sealed ? 'private' : 'public'})`, async () => {
  const p = await tallyPage(sealed), owner = await p.open(p.owner), voter = await p.open(p.voter)
  const heard: string[] = []
  voter.session.onWrongRoot(w => { heard.push(w.domain) })
  await voter.write('tally', 'vote', 'yes')
  await owner.write('tally', 'vote', 'no')
  await p.settle(owner, voter)
  const through = owner.session.finality('app').finalThroughMs!
  expect(await p.sign(owner, 'app', FALSE)).not.toBeNull()
  await owner.sync()
  await voter.sync()
  await vi.waitFor(() => { expect(voter.status.wrongRoots).toHaveLength(1) }, { timeout: 10_000 })
  expect(voter.status.wrongRoots).toEqual([{ domain: 'app', stateRoot: bytesToHex(FALSE), throughMs: through, authorityMs: through, signedBy: [p.owner.id] }])
  expect(heard).toEqual(['app'])
  // Its own state is what the entries say
  expect(await voter.query('tally', null)).toEqual({ yes: 1, no: 1 })
}, 60_000)

it('also one of the past, and one of who has which rights', async () => {
  const p = await tallyPage(), owner = await p.open(p.owner), voter = await p.open(p.voter)
  await voter.write('tally', 'vote', 'yes')
  await p.settle(owner, voter)
  const past = owner.session.finality('app').finalThroughMs!
  for (const domain of ['app', AUTHORITY_DOMAIN]) await p.sign(owner, domain, FALSE)
  // It reaches the other only when that has gone on
  await voter.write('tally', 'vote', 'maybe')
  await p.settle(voter)
  await owner.sync()
  await voter.sync()
  expect(voter.session.finality('app').finalThroughMs).toBeGreaterThan(past)
  await vi.waitFor(() => { expect(voter.status.wrongRoots.map(w => w.domain).sort()).toEqual(['app', AUTHORITY_DOMAIN]) }, { timeout: 10_000 })
}, 60_000)

for (const sealed of [false, true]) it(`says nothing of true ones, now and of the past (${sealed ? 'private' : 'public'})`, async () => {
  const p = await tallyPage(sealed), owner = await p.open(p.owner), voter = await p.open(p.voter)
  for (let i = 0; i < 4; i++) {
    await voter.write('tally', 'vote', i % 2 ? 'yes' : 'no')
    await p.settle(owner, voter)
    expect((await owner.publishCheckpoint()).length).toBeGreaterThan(0)
    // Every other one is compared once more was written
    if (i % 2) { await owner.sync(); await voter.sync(); await compared(voter.session) }
  }
  await owner.sync()
  await voter.sync()
  await vi.waitFor(() => { expect(voter.session.rootsCompared).toBeGreaterThanOrEqual(6) }, { timeout: 20_000 })
  expect(voter.status.wrongRoots).toEqual([])
}, 60_000)

it('a voter that checks the state it started from signs nothing for that: its votes stay one chain', async () => {
  const clock = { t: 1_000_000 }, now = () => clock.t, [ada, ben, dan] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(host, {
    creator: ada, createdAtMs: clock.t, finality: committeePolicy([ada.id, ben.id, dan.id], 2, { quietMs: SLACK, intervalMs: 0, equivocators: 0 }),
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['tally'] }],
  })
  for (const who of [ben, dan]) await admitPrincipal(host, genesis.logId, { admitter: ada, principalHex: who.publicKeyHex, role: 'writer' })
  const store = new MemoryBytesStore(), module = `cas:sha256-${await new ContentAddressedStore({ store }).put(new TextEncoder().encode(TALLY), [], 'public')}`
  const open = async (identity: LogPrincipalIdentity, at = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store: at, now, syncIntervalMs: 0, checkpoints: { publishEvery: 0 } })
    onTestFinished(() => app.close())
    await app.caughtUp()
    return app
  }
  const settle = async (...apps: LogApplicationSession[]) => { for (let i = 0; i < 4; i++) { for (const app of apps) await app.sync(); clock.t += SLACK + 1 } }
  const a = await open(ada, store), d = await open(dan)
  expect((await a.session.bindTopic({ domain: 'app', topic: 'tally', module, initialState: {} })).ok).toBe(true)
  for (const what of ['yes', 'no']) { await a.write('tally', 'vote', what); clock.t++ }
  await settle(a, d)
  expect(await a.publishCheckpoint('app')).toHaveLength(1)
  const made = (await a.session.exportCheckpoint('app'))!, checkpoint = await saidBy(ada, made.base)
  // Ben's key hasn't voted yet, and a vote of it is due: whichever session of it votes begins its chain
  const b = await LogSession.open({ logId: genesis.logId, genesis, identity: ben, host, domains: genesis.domains, now, modules: { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox: new QuickJsSandbox() } })
  onTestFinished(() => b.close())
  await b.bootFromHost({ beforeCatchUp: async () => { expect(await b.installCheckpoints([{ checkpoint, bundle: encodeCheckpointBundle(made) }])).toEqual({ installed: ['app'], refused: [] }) } })
  const bens = async () => { await a.sync(); return [AUTHORITY_DOMAIN, 'app'].flatMap(d => votesBy(a.session, d, ben.publicKeyHex)).length }
  expect([b.startsAfter('app') > 0, b.entriesUnchecked() > 0, b.nextVoteDueAt()! <= clock.t, await bens()]).toEqual([true, true, true, 0])
  await b.checkBases()
  expect([b.entriesUnchecked(), await bens()]).toEqual([0, 0])
  await b.publishVotes()
  await b.syncWithHost()
  expect(await bens()).toBeGreaterThan(0)
  await settle(a, d)
  // Two first votes would have ended it for good
  for (const session of [a.session, d.session, b]) expect([session.finality('app').forks, session.finality(AUTHORITY_DOMAIN).forks]).toEqual([[], []])
  expect(b.votingError).toBeNull()
}, 60_000)

it('a new device that started from a false state on its one signature finds that out by itself, and shows what the entries say', async () => {
  const p = await tallyPage(), owner = await p.open(p.owner)
  for (const what of ['yes', 'no', 'no']) await owner.write('tally', 'vote', what)
  await p.settle(owner)
  const root = await p.publishLie(owner, { yes: 9 })
  // Shown at once: one who signs for the log said so
  const fresh = await p.open(p.voter, 300)
  expect(await fresh.query('tally', null)).toEqual({ yes: 9 })
  await vi.waitFor(() => { expect(fresh.status.wrongRoots).toMatchObject([{ domain: 'app', stateRoot: root, signedBy: [p.owner.id] }]) }, { timeout: 10_000 })
  await fresh.caughtUp()
  await vi.waitFor(async () => { expect(await fresh.query('tally', null)).toEqual({ yes: 1, no: 2 }) }, { timeout: 10_000 })
}, 60_000)

for (const sealed of [false, true]) it(`a true one is this device's own word once it has read the entries, and is not looked at again (${sealed ? 'private' : 'public'})`, async () => {
  const p = await tallyPage(sealed), owner = await p.open(p.owner), store = new MemoryBytesStore()
  for (const what of ['yes', 'no', 'no']) await owner.write('tally', 'vote', what)
  await p.settle(owner)
  p.clock.t++
  await owner.publishCheckpoint(AUTHORITY_DOMAIN)
  p.clock.t++
  expect(await owner.publishCheckpoint('app')).toHaveLength(1)
  const fresh = await p.open(p.voter, 300, store)
  await fresh.sync()
  expect(fresh.session.entriesUnchecked()).toBeGreaterThan(3)
  await vi.waitFor(() => { expect(fresh.session.entriesUnchecked()).toBe(0) }, { timeout: 10_000 })
  expect(fresh.status.wrongRoots).toEqual([])
  // It has all of the log then, and could give it back to the service
  expect([fresh.session.checkpointBaseOf('app'), fresh.session.holdsHistory]).toEqual([undefined, true])
  await fresh.close()
  const again = await p.open(p.voter, 300, store)
  expect([again.session.entriesUnchecked(), again.session.holdsHistory, again.session.finality('app').finalCount]).toEqual([0, true, 3])
}, 60_000)
