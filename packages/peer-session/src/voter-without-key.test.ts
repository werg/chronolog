// A device can vote on a private domain that it can't open (docs/FINALITY.md): it is given the sealed copies, by the service or over links, and
// lists them by what anybody sees of them. So a quorum that needs it doesn't stand still until it gets the group's key.
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { bytesToHex } from '@chronolog/canonical'
import { expect, it, onTestFinished, vi } from 'vitest'
import { give, handIn, sealed, written } from './entries.fixture.js'
import { LogApplicationSession } from './log-application.js'
import { closePagesAfterEach, meshPage, query, SECRET } from './log-peer-mesh-fixture.js'
import { createPseudonym } from './log-session-identity.js'
import { admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService, LogSession, type LogPrincipalIdentity } from './log-session.js'
import { CLOCK_NOISE_MS } from './vote-due.js'
import { said, votesBy } from './votes.fixture.js'

closePagesAfterEach()
const TALLY = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'
const SLACK = 1_000, SKEW = 60_000, GROUP = 'c4'.repeat(32)

/** A private log that its owner and a second device vote on, both needed. Only the owner has the group's key. */
async function pair({ hidden = false } = {}) {
  const clock = { t: 1_000_000 }, now = () => clock.t, owner = createLogIdentity(), voter = createLogIdentity(), key = generateEpochKey(), pseudonym = createPseudonym()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(host, {
    creator: owner, createdAtMs: clock.t, finality: { signers: { keys: [owner.id, voter.id] }, quorum: 2, quietMs: SLACK, intervalMs: 0 },
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['tally'], privacy: { content: { group: GROUP }, ...(hidden ? { authorTime: 'sealed', author: 'pseudonym' } : {}) } }],
    initialAuthority: [{ relation: 'target_policy', target: `keys:${GROUP}`, inherit: false }],
    initialGroups: [groupEpoch(GROUP, key, hidden ? [pseudonym.publicKey] : [])],
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: voter.id, role: 'reader' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  setup.setGroupKey(GROUP, key, ...(hidden ? [pseudonym.seed] : []))
  await setup.bootFromHost()
  expect((await setup.bindTopic({ domain: 'app', topic: 'tally', module: `cas:sha256-${await cas.put(new TextEncoder().encode(TALLY), [], 'public')}`, initialState: [] })).ok).toBe(true)
  await setup.close()
  const open = async (identity: LogPrincipalIdentity, store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store, now, syncIntervalMs: 0, checkpoints: { publishEvery: 0 } })
    onTestFinished(() => app.close())
    if (identity === owner) app.session.setGroupKey(GROUP, key, ...(hidden ? [pseudonym.seed] : []))
    await app.sync()
    return app
  }
  const a = await open(owner), store = new MemoryBytesStore(), b = await open(voter, store)
  /** Both hear of all there is, `ms` go by, and what they owe then is exchanged. */
  const settle = async (ms = SLACK + 10, apps = [a, b]) => {
    for (const wait of [0, ms, ms]) {
      clock.t += wait + 1
      for (let i = 0; i < 2; i++) for (const app of apps) await app.sync()
    }
  }
  const signed = (author: LogPrincipalIdentity, text: string, seal: { key?: Uint8Array; named?: Uint8Array } = {}) =>
    sealed(written(author, { logId: genesis.logId, domain: 'app', at: clock.t, commands: [{ topic: 'tally', command: 'add', input: text }] }), author, { group: GROUP, key, ...seal })
  return { clock, host, genesis, owner, voter, key, a, b, store, open, settle, signed }
}
const listedBy = (app: LogApplicationSession, by: LogPrincipalIdentity) => votesBy(app.session, 'app', by.publicKeyHex).flatMap(v => said(v).list?.map(l => ({ copy: bytesToHex(l.copy), at: l.at })) ?? [])
const rootOf = async (app: LogApplicationSession, throughMs: number) => (await app.session.exportCheckpoint('app', { throughMs }))?.base.stateRoot

it('two of two close a private domain though one of them can\'t open it', async () => {
  const p = await pair()
  for (const text of ['one', 'two']) { p.clock.t++; await p.a.write('tally', 'add', text) }
  await p.settle()
  expect(p.b.session.getGroupKey(GROUP)).toBeNull()
  expect(p.a.session.finality('app').finalCount).toBe(2)
  // It names each copy with the date that everybody sees, and nobody needs a key to read its votes
  const copies = p.a.session.peerItems('app').map(({ id, timestamp }) => ({ copy: id, at: timestamp }))
  expect(copies).toHaveLength(2)
  expect(listedBy(p.a, p.voter)).toEqual(expect.arrayContaining(copies))
  expect(p.b.session.nextVoteDueAt()).toBeNull()
  // The same once it is opened anew: it holds what it was given, and owes nothing
  await p.b.close()
  const again = await p.open(p.voter, p.store), votes = again.session.votesOn('app').length
  await p.settle(SLACK + 10, [p.a, again])
  expect(again.session.votesOn('app')).toHaveLength(votes)
  await p.a.write('tally', 'add', 'three')
  await p.settle(SLACK + 10, [p.a, again])
  expect(p.a.session.finality('app').finalCount).toBe(3)
}, 60_000)

it('where authors hide who and when, it lists the copy without a date until none is possible any more', async () => {
  const p = await pair({ hidden: true })
  await p.a.write('tally', 'add', 'one')
  await p.settle(SLACK + CLOCK_NOISE_MS + 10)
  expect(p.a.session.finality('app').finalCount).toBe(1)
  expect(listedBy(p.a, p.voter).map(l => l.at)).toEqual(expect.arrayContaining([null]))
  expect(p.b.session.nextVoteDueAt()).not.toBeNull()
  await p.settle(SKEW + SLACK + 10)
  expect(p.b.session.nextVoteDueAt()).toBeNull()
}, 60_000)

it('a sealed copy that nobody can open holds nothing up, though it is listed', async () => {
  const p = await pair()
  await p.a.write('tally', 'add', 'one')
  // Sealed under another key than the epoch's: signed by its author and in order for whoever can't open it
  const broken = await p.signed(p.owner, 'no entry', { key: generateEpochKey(), named: p.key })
  expect(await handIn(p.host, p.genesis.logId, { domain: 'app', ...broken })).toMatchObject({ ok: true })
  p.clock.t++
  await p.a.write('tally', 'add', 'two')
  await p.settle()
  expect(listedBy(p.a, p.voter)).toHaveLength(3)
  expect(p.a.session.invalidEntries()).toHaveLength(1)
  expect(p.a.session.finality('app').finalCount).toBe(2)
  // Also for a device that only ever hears of it from the vote
  const { finalThroughMs } = p.a.session.finality('app'), store = new MemoryBytesStore(), third = await p.open(p.owner, store)
  await third.sync()
  expect(third.session.finality('app')).toMatchObject({ finalCount: 2, finalThroughMs })
}, 60_000)

it('its votes from before the key stay, and it comes to the same root with it', async () => {
  const p = await pair()
  await p.a.write('tally', 'add', 'one')
  const broken = await p.signed(p.owner, 'no entry', { key: generateEpochKey(), named: p.key })
  expect(await handIn(p.host, p.genesis.logId, { domain: 'app', ...broken })).toMatchObject({ ok: true })
  p.clock.t++
  await p.a.write('tally', 'add', 'two')
  await p.settle()
  const before = p.b.session.votesOn('app').map(v => v.id), through = p.a.session.finality('app').finalThroughMs!
  expect(p.b.session.finality('app').finalCount).toBe(0)
  p.b.session.setGroupKey(GROUP, p.key)
  await p.b.sync()
  expect(p.b.session.finality('app')).toMatchObject({ finalCount: 2, finalThroughMs: through })
  expect(p.b.session.votesOn('app').map(v => v.id)).toEqual(expect.arrayContaining(before))
  const root = await rootOf(p.a, through)
  expect(root).toBeDefined()
  expect(await rootOf(p.b, through)).toBe(root)
  // It lists nothing twice, and votes on under the group's key
  await p.a.write('tally', 'add', 'three')
  await p.settle()
  const listed = listedBy(p.b, p.voter).map(l => l.copy)
  expect(new Set(listed).size).toBe(listed.length)
  expect([p.a, p.b].map(app => app.session.finality('app').finalCount)).toEqual([3, 3])
}, 60_000)

it('it lists nobody who may not write there, nor under a key the group doesn\'t have', async () => {
  const p = await pair(), stranger = createLogIdentity()
  const unknown = await sealed(written(p.owner, { logId: p.genesis.logId, domain: 'app', at: p.clock.t, commands: [{ topic: 'tally', command: 'add', input: 1 }] }), p.owner, { group: GROUP, key: p.key, named: generateEpochKey() })
  // Over a link, since the service takes none of these
  for (const entry of [await p.signed(stranger, 'x'), await p.signed(p.voter, 'y'), unknown]) await give(p.b.session, 'app', [entry])
  p.clock.t++
  const good = await p.signed(p.owner, 'one')
  await give(p.b.session, 'app', [good])
  await p.b.session.publishVotes()
  // It holds and passes on all of them, as they are for the others to judge
  expect(p.b.session.peerItems('app')).toHaveLength(4)
  expect(listedBy(p.b, p.voter)).toHaveLength(1)
}, 60_000)

it('over links alone, with the service off', async () => {
  // The third device has the secret group's key as little as anybody who only reads the page
  const page = await meshPage(3, { writers: 1, finality: (_, [a, , c]) => ({ signers: { keys: [a!.id, c!.id] }, quorum: 2, quietMs: 1_000, intervalMs: 0 }) })
  const [a, , c] = page.apps as [LogApplicationSession, LogApplicationSession, LogApplicationSession]
  await vi.waitFor(() => { expect(a.peers.list().length).toBe(2) }, { timeout: 30_000, interval: 100 })
  for (const gate of page.gates) gate.off = 'but signals'
  await a.write('notes', 'add', 'sealed')
  await vi.waitFor(async () => {
    for (const app of [a, c]) await app.session.publishVotes()
    expect(a.session.finality('secret').finalCount).toBe(1)
  }, { timeout: 30_000, interval: 200 })
  expect(c.session.getGroupKey(SECRET)).toBeNull()
  expect(await query(a, 'notes')).toEqual(['sealed'])
  // Nothing is given it twice: each side knows what the other holds
  expect(c.session.peerItems('secret')).toEqual(a.session.peerItems('secret'))
}, 120_000)
