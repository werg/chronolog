import { give } from './entries.fixture.js'
import { expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { AUTHORITY_DOMAIN, buildLogGenesis, createLogIdentity, LogSession, notaryPolicy, reconcilePeerSessions, type DomainLogGenesis } from './index.js'
import { admitAs } from './authority-page.fixture.js'

/**
 * Finality while writes never pause: a signer seals what its windows have passed, whatever newer
 * writes came since, and says it owes a statement only when it would sign one.
 */
const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const START = 1_700_000_000_000
type Identity = ReturnType<typeof createLogIdentity>
const open = (genesis: DomainLogGenesis, identity: Identity, clock: { t: number }) => new LogSession({
  logId: genesis.logId, genesis, identity, programs: [LIST], now: () => clock.t,
  initialBindings: ['a', ...Object.keys(genesis.settings).filter(name => /^[bc]$/u.test(name))].map(topic => ({ topic, programHash: LIST.hash, initialState: [] })),
})
const write = async (s: LogSession, name: string, i: number) => (await s.authorCommand({ topic: name, command: 'add', input: i })).factId

it('one key signs domains with different windows: each turns final while writes go on in all of them', async () => {
  const clock = { t: START }, owner = createLogIdentity()
  const notary = (quietMs: number) => notaryPolicy(owner.publicKeyHex, { quietMs, intervalMs: 0 })
  const { genesis, entries: facts } = buildLogGenesis({ creator: owner, createdAtMs: clock.t, finality: notary(1000), settings: { '/': { order: notary(100) }, b: { order: notary(400) } } })
  const s = open(genesis, owner, clock)
  await give(s, AUTHORITY_DOMAIN, facts)
  for (let i = 0; i < 40; i++) {
    clock.t += 50
    await write(s, i % 2 === 0 ? 'a' : 'b', i)
    await s.publishVotes()
  }
  // Final to within the widest window: the authority's bounds them all
  for (const d of [AUTHORITY_DOMAIN, '/', 'b']) expect([d, clock.t - s.finality(d).finalThroughMs! <= 1000 + 100]).toEqual([d, true])
})

it('says a statement is due only when it signs one then, and none once everything is sealed', async () => {
  // A small generator: the runs are the same every time
  let seed = 7
  const random = (n: number) => { seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648; return Math.floor(seed / 65_536) % n }
  for (let run = 0; run < 12; run++) {
    const clock = { t: START }, owner = createLogIdentity(), other = createLogIdentity()
    const own = (quietMs: number, intervalMs: number, key = owner) => notaryPolicy(key.publicKeyHex, { quietMs, intervalMs })
    const windows = [100, 100, 400, 1000], window = () => windows[random(4)]!, interval = () => [0, 30, 250][random(3)]!
    const { genesis, entries: facts } = buildLogGenesis({
      creator: owner, createdAtMs: clock.t, finality: own(window(), interval()),
      // The last one is signed by a key that is not here
      settings: { '/': { order: own(window(), interval()) }, b: { order: own(window(), interval()) }, c: { order: own(window(), interval(), other) } },
      initialAuthority: admitAs(other.publicKeyHex, 'writer'),
    })
    const s = open(genesis, owner, clock)
    await give(s, AUTHORITY_DOMAIN, facts)
    /** Go to the time it names, at the latest `until`; whether it named one. */
    const step = async (until: number) => {
      const due = s.nextVoteDueAt()
      if (due === null || due > until) return false
      clock.t = Math.max(clock.t, due)
      expect([run, due, (await s.publishVotes()).length > 0]).toEqual([run, due, true])
      return true
    }
    for (let i = 0; i < 15; i++) {
      await write(s, ['a', 'b', 'c'][random(3)]!, i)
      if (random(6) === 0) await s.submitAuthority(admitAs(createLogIdentity().publicKeyHex, 'writer'))
      const until = clock.t + random(300)
      while (await step(until));
      clock.t = Math.max(clock.t, until)
    }
    let left = 0
    while (await step(Number.POSITIVE_INFINITY)) expect(left++).toBeLessThan(50)
    expect(s.nextVoteDueAt()).toBeNull()
    expect(await s.publishVotes()).toEqual([])
    for (const d of ['/', 'b']) expect([run, d, s.unfinalFacts(d)]).toEqual([run, d, 0])
  }
}, 120_000)

it('a signer replaced by a rotation is due once more, to close its part, and then never', async () => {
  const clock = { t: START }, owner = createLogIdentity(), next = createLogIdentity()
  const policy = (key: typeof owner) => notaryPolicy(key.publicKeyHex, { quietMs: 200, intervalMs: 0 })
  const { genesis, entries: facts } = buildLogGenesis({ creator: owner, createdAtMs: clock.t, finality: policy(owner), settings: { '/': { order: policy(next) } }, initialAuthority: admitAs(next.publicKeyHex, 'writer') })
  const s = open(genesis, owner, clock), n = open(genesis, next, clock)
  await give(s, AUTHORITY_DOMAIN, facts)
  await reconcilePeerSessions(s, n)
  clock.t += 10
  await write(s, 'a', 1)
  await s.submitAuthority([{ relation: 'settings', topic: '/', order: { verifier: 'anchor-quorum', policy: policy(owner) } }])
  await reconcilePeerSessions(s, n)
  expect(n.nextVoteDueAt()).not.toBeNull()
  let signed = 0
  for (let due = n.nextVoteDueAt(); due !== null; due = n.nextVoteDueAt()) {
    clock.t = Math.max(clock.t, due)
    expect((await n.publishVotes()).length).toBeGreaterThan(0)
    expect(signed++).toBeLessThan(5)
  }
  expect(signed).toBeGreaterThan(0)
})
