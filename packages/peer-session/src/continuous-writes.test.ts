import { give } from './entries.fixture.js'
import { expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import {
  admitAs, AUTHORITY_DOMAIN, buildLogGenesis, createLogIdentity, DEFAULT_GUEST_LIMITS, LogSession, notaryPolicy, reconcilePeerSessions, type DomainLogGenesis, type DomainOptions,
} from './index.js'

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
const domain = (name: string, finality?: DomainOptions['finality']): DomainOptions => ({ domain: name, topics: [name], ...(name === 'a' ? { isDefaultDomain: true } : {}), ...(finality !== undefined ? { finality } : {}) })
const open = (genesis: DomainLogGenesis, identity: Identity, clock: { t: number }) => new LogSession({
  logId: genesis.logId, genesis, identity, domains: genesis.domains, programs: [LIST], now: () => clock.t,
  initialBindings: genesis.domains.map(d => ({ domain: d.domain, topic: d.topics[0]!, programHash: LIST.hash, initialState: [] })),
})
const write = async (s: LogSession, name: string, i: number) => (await s.authorCommand({ domain: name, topic: name, command: 'add', input: i })).factId

it('one key signs domains with different windows: each turns final while writes go on in all of them', async () => {
  const clock = { t: START }, owner = createLogIdentity()
  const notary = (slackMs: number) => notaryPolicy(owner.publicKeyHex, { slackMs, intervalMs: 0 })
  const { genesis, entries: facts } = buildLogGenesis({ creator: owner, createdAtMs: clock.t, finality: notary(1000), domains: [domain('a', notary(100)), domain('b', notary(400))] })
  const s = open(genesis, owner, clock)
  await give(s, AUTHORITY_DOMAIN, facts)
  for (let i = 0; i < 40; i++) {
    clock.t += 50
    await write(s, i % 2 === 0 ? 'a' : 'b', i)
    await s.publishAnchors()
  }
  // Final to within the widest window: the authority's bounds them all
  for (const d of [AUTHORITY_DOMAIN, 'a', 'b']) expect([d, clock.t - s.finality(d).finalThroughMs! <= 1000 + 100]).toEqual([d, true])
})

it('says a statement is due only when it signs one then, and none once everything is sealed', async () => {
  // A small generator: the runs are the same every time
  let seed = 7
  const random = (n: number) => { seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648; return Math.floor(seed / 65_536) % n }
  for (let run = 0; run < 12; run++) {
    const clock = { t: START }, owner = createLogIdentity(), other = createLogIdentity()
    const own = (slackMs: number, intervalMs: number, key = owner) => notaryPolicy(key.publicKeyHex, { slackMs, intervalMs })
    const windows = [100, 100, 400, 1000], window = () => windows[random(4)]!, interval = () => [0, 30, 250][random(3)]!
    const { genesis, entries: facts } = buildLogGenesis({
      creator: owner, createdAtMs: clock.t, finality: own(window(), interval()),
      // The last one is signed by a key that is not here
      domains: [domain('a', own(window(), interval())), domain('b', own(window(), interval())), domain('c', own(window(), interval(), other))],
      initialAuthority: admitAs(other.publicKeyHex, 'writer'),
    })
    const s = open(genesis, owner, clock)
    await give(s, AUTHORITY_DOMAIN, facts)
    /** Go to the time it names, at the latest `until`; whether it named one. */
    const step = async (until: number) => {
      const due = s.nextAnchorDueAt()
      if (due === null || due > until) return false
      clock.t = Math.max(clock.t, due)
      expect([run, due, (await s.publishAnchors()).length > 0]).toEqual([run, due, true])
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
    expect(s.nextAnchorDueAt()).toBeNull()
    expect(await s.publishAnchors()).toEqual([])
    for (const d of ['a', 'b']) expect([run, d, s.unfinalFacts(d)]).toEqual([run, d, 0])
  }
}, 120_000)

it('a signer replaced by a rotation is due once more, to close its part, and then never', async () => {
  const clock = { t: START }, owner = createLogIdentity(), next = createLogIdentity()
  const policy = (key: typeof owner) => notaryPolicy(key.publicKeyHex, { slackMs: 200, intervalMs: 0 })
  const { genesis, entries: facts } = buildLogGenesis({ creator: owner, createdAtMs: clock.t, finality: policy(owner), domains: [domain('a', policy(next))], initialAuthority: admitAs(next.publicKeyHex, 'writer') })
  const s = open(genesis, owner, clock), n = open(genesis, next, clock)
  await give(s, AUTHORITY_DOMAIN, facts)
  await reconcilePeerSessions(s, n)
  clock.t += 10
  await write(s, 'a', 1)
  await s.submitAuthority([{ relation: 'domain_finality', domain: 'a', verifier: { verifier: 'anchor-quorum', policy: policy(owner) } }])
  await reconcilePeerSessions(s, n)
  expect(n.signsAnchors).toBe(true)
  let signed = 0
  for (let due = n.nextAnchorDueAt(); due !== null; due = n.nextAnchorDueAt()) {
    clock.t = Math.max(clock.t, due)
    expect((await n.publishAnchors()).length).toBeGreaterThan(0)
    expect(signed++).toBeLessThan(5)
  }
  expect(signed).toBeGreaterThan(0)
  expect(n.signsAnchors).toBe(false)
})

it('a guest\'s write past the limits is no statement to sign until its window has passed', async () => {
  const clock = { t: START }, owner = createLogIdentity()
  const { genesis, entries: facts } = buildLogGenesis({
    creator: owner, createdAtMs: clock.t, finality: notaryPolicy(owner.publicKeyHex, { slackMs: 400, intervalMs: 0 }), grants: [],
    domains: [domain('a')],
  })
  const s = open(genesis, owner, clock), guest = open(genesis, createLogIdentity(), clock)
  await give(s, AUTHORITY_DOMAIN, facts)
  clock.t += 10
  expect(await s.submitAuthority([
    { relation: 'grant', subject: '@anyone', role: 'writer', target: 'topic:a' },
    { relation: 'guest_limits', limits: { ...DEFAULT_GUEST_LIMITS, windowMs: 60_000, perKey: 1, perNewKey: 1 } },
  ])).toMatchObject({ ok: true })
  await reconcilePeerSessions(s, guest)
  clock.t += 10
  const ids = [await write(guest, 'a', 1), await write(guest, 'a', 2)]
  await reconcilePeerSessions(s, guest)
  expect(ids.map(id => s.quotaRefused(id))).toEqual([false, true])
  for (let due = s.nextAnchorDueAt(), n = 0; due !== null; due = s.nextAnchorDueAt()) {
    clock.t = Math.max(clock.t, due)
    expect((await s.publishAnchors()).length).toBeGreaterThan(0)
    expect(n++).toBeLessThan(5)
  }
  expect(ids.map(id => s.factStatus('a', id))).toEqual(['final', 'refused'])
})
