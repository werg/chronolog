/**
 * Where a log goes on whose voters are too few by now (docs/FINALITY.md "Two signers without a third"): a step names the last votes of those before,
 * and up to which time they decide. Everybody who has the step comes to the same, whatever votes they saw before and see later.
 */
import { wholeKeys } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { describe, expect, it, onTestFinished } from 'vitest'
import { AUTHORITY_DOMAIN, LogApplicationSession, LogService, LogSession, createLog, createLogIdentity, type LogPrincipalIdentity } from './index.js'
import { dice } from '../../authority/src/signers-chains.fixture.js'
import { give, given, held } from './entries.fixture.js'
import type { GivenEntry } from './log-session-types.js'
import { signedVote, votesBy, votesOf } from './votes.fixture.js'

const SLACK = 1_000, T0 = 1_800_000_000_000, ADA = 'acct:ada', DAY = 86_400_000
const PROGRAM = 'export default { reduce(s, tx) { return { ok: true, state: [...(s || []), tx.payload] } }, query(s) { return s } }'
const DOMAINS = [AUTHORITY_DOMAIN, 'app']

/** Ada's page, made on their laptop: whoever has the role of an owner or administrator votes, a majority. Ada has a passkey and a paper code. */
async function page() {
  const clock = { t: T0 }, now = () => clock.t, service = createLogIdentity()
  const host = new LogService({ identity: service, store: new MemoryBytesStore(), now, autoVote: false })
  const [laptop, passkey, code] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const genesis = await createLog(host, {
    creator: laptop, creatorAccountId: ADA, createdAtMs: T0, trustedIssuers: [service.publicKeyHex], finality: { signers: { roles: ['owner', 'admin'] }, quietMs: SLACK, intervalMs: 0 },
    grants: [{ subject: `acct:${ADA}`, role: 'owner', target: 'page' }], domains: [{ domain: 'app', isDefaultDomain: true, topics: ['t'] }], signers: { proofs: { [passkey.id]: 'passkey', [code.id]: 'code' } },
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: laptop, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const root = await cas.put(new TextEncoder().encode(PROGRAM), [], 'public')
  await setup.publishContent([root])
  await setup.bindTopic({ domain: 'app', topic: 't', module: `cas:sha256-${root}`, initialState: [] })
  await setup.close()
  const open = async (identity: LogPrincipalIdentity, store = new MemoryBytesStore()) => {
    const app = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    onTestFinished(() => app.close())
    await app.caughtUp()
    return app
  }
  /** A new device that signs in as Ada. */
  const signIn = async (identity = createLogIdentity()) => {
    const app = await open(identity)
    await app.join({ accountId: ADA, attestation: host.issueJoinAttestation(genesis.logId, { deviceHex: identity.publicKeyHex, accountId: ADA, issuedAtMs: clock.t }) })
    clock.t += 5
    return app
  }
  /** Those who are there vote, over a few windows. */
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (let k = 0; k < 4; k++) {
      for (const app of apps) { await app.caughtUp(); await app.session.publishVotes(); await app.caughtUp() }
      clock.t += SLACK + 50
    }
    for (const app of apps) await app.caughtUp()
  }
  const write = async (app: LogApplicationSession, what: string) => { const { id } = await app.write('t', 'add', what); await app.caughtUp(); clock.t += 5; return id }
  const statusOf = (app: LogApplicationSession, ...ids: readonly string[]) => ids.map(id => app.session.factStatus('app', id))
  /** What `signer` signs with a program of its own, after `after` or after its last vote that `from` has. */
  const votes = (from: LogApplicationSession, signer: LogPrincipalIdentity, domain: string, atMs: number, list: readonly (readonly [string, number])[] = [], after = votesBy(from.session, domain, signer.publicKeyHex).at(-1)?.id) =>
    signedVote(signer, { logId: genesis.logId, domain, at: atMs, after, list, closed: atMs - SLACK })
  return { clock, now, cas, service, host, genesis, laptop, passkey, code, open, signIn, settle, write, statusOf, votes }
}
type Page = Awaited<ReturnType<typeof page>>

/** A vote straight from one device to another. */
const hand = (to: LogApplicationSession, domain: string, vote: GivenEntry) => to.session.ingestPeerVotes(domain, [vote.entry], { keys: vote.keys })
/** What a step said of where the domains go on, by domain. */
const goesOn = (app: LogApplicationSession) => new Map(DOMAINS.map(domain => [domain, app.session.authority!.latest().registers.domainFinality.get(domain)?.flatMap(({ from, goesOn }) => (goesOn === undefined ? [] : [{ throughMs: from - 1, votes: goesOn.votes }])) ?? []]))
const shown = (app: LogApplicationSession) => app.query('t', null)

/** Ada's laptop and Ben, an administrator, both have voted on what is there. */
async function two(p: Page) {
  const ben = createLogIdentity(), A = await p.open(p.laptop)
  await A.admitMember({ principalHex: ben.id, role: 'admin' })
  const B = await p.open(ben)
  await p.settle(A, B)
  const before = await p.write(A, 'before')
  await p.settle(A, B)
  expect(p.statusOf(A, before)).toEqual(['final'])
  return { ben, A, B, before }
}

describe('one of two voters is gone', () => {
  it('and the owner takes them off with two keys: everything turns final again, also at a device that comes new', async () => {
    const p = await page(), { ben, A, B, before } = await two(p)
    B.setOnline(false)
    const alone = await p.write(A, 'alone')
    await p.settle(A)
    expect(p.statusOf(A, alone)).toEqual(['provisional'])
    const cut = DOMAINS.map(d => A.session.finality(d).finalThroughMs!)
    await A.removeDevice(ben.publicKeyHex, { proofs: [p.passkey] })
    p.clock.t += 5
    const later = await p.write(A, 'later')
    await p.settle(A)
    expect(p.statusOf(A, before, alone, later)).toEqual(['final', 'final', 'final'])
    const ends = goesOn(A)
    for (const [i, domain] of DOMAINS.entries()) {
      expect(ends.get(domain)).toHaveLength(1)
      expect(ends.get(domain)![0]!.throughMs).toBeGreaterThanOrEqual(cut[i]!)
      expect(ends.get(domain)![0]!.votes).toHaveLength(2)
      expect(A.session.finality(domain).signers).toEqual([p.laptop.id])
      expect(A.session.finality(domain).finalThroughMs).toBeGreaterThan(p.clock.t - 10 * SLACK)
    }
    // Whoever was away, and whoever comes new
    B.setOnline(true)
    const fresh = await p.open(createLogIdentity())
    await p.settle(A)
    for (const app of [B, fresh]) { await app.caughtUp(); expect(p.statusOf(app, before, alone, later)).toEqual(['final', 'final', 'final']); expect(await shown(app)).toEqual(['before', 'alone', 'later']) }
  }, 120_000)

  it('and was taken off before without two keys: the log waits until the owner says to go on without them', async () => {
    const p = await page(), { ben, A, B } = await two(p)
    B.setOnline(false)
    await A.removeDevice(ben.publicKeyHex)
    p.clock.t += 5
    const later = await p.write(A, 'later')
    await p.settle(A)
    expect(p.statusOf(A, later)).toEqual(['provisional'])
    expect(await A.goOnWithout({ with: [A.session.identity, p.passkey] })).toMatchObject({ step: { number: 1 } })
    await p.settle(A)
    expect(p.statusOf(A, later)).toEqual(['final'])
    expect(await A.goOnWithout({ with: [A.session.identity, p.passkey] })).toBeNull()
  }, 120_000)
})

describe('the only device is lost', () => {
  it('and a new one comes with the passkey and the code: it goes on from the last vote there is', async () => {
    const p = await page(), A = await p.open(p.laptop), before = await p.write(A, 'before')
    await p.settle(A)
    A.setOnline(false)
    const N = await p.signIn(), later = await p.write(N, 'later')
    await p.settle(N)
    expect(p.statusOf(N, before, later)).toEqual(['final', 'provisional'])
    await N.removeDevice(p.laptop.publicKeyHex, { proofs: [p.passkey, p.code] })
    await p.settle(N)
    expect(p.statusOf(N, before, later)).toEqual(['final', 'final'])
    for (const domain of DOMAINS) expect(N.session.finality(domain).signers).toEqual([N.id])
  }, 120_000)

  /** Ben, a writer, is with the laptop, both away from everybody else: the laptop voted for `listed` and is lost before it does for `unlisted`. */
  async function away() {
    const p = await page(), ben = createLogIdentity(), A = await p.open(p.laptop)
    await A.admitMember({ principalHex: ben.id, role: 'writer' })
    const store = new MemoryBytesStore(), W = await p.open(ben, store), before = await p.write(A, 'before')
    await p.settle(A, W)
    A.setOnline(false); W.setOnline(false)
    const listed = await p.write(W, 'listed')
    await give(A.session, 'app', await given(W.session, 'app', [held(W.session, 'app', listed)!.said.copy]))
    for (let k = 0; k < 2; k++) { p.clock.t += SLACK + 50; await A.session.publishVotes() }
    for (const domain of DOMAINS) await W.session.ingestPeerVotes(domain, votesOf(A.session, domain))
    const unlisted = await p.write(W, 'unlisted')
    expect(p.statusOf(W, before, listed, unlisted)).toEqual(['final', 'final', 'provisional'])
    const N = await p.signIn()
    p.clock.t += 5
    await N.removeDevice(p.laptop.publicKeyHex, { proofs: [p.passkey, p.code] })
    const later = await p.write(N, 'later')
    await p.settle(N)
    expect(p.statusOf(N, before, later)).toEqual(['final', 'final'])
    return { p, A, W, N, store, before, listed, unlisted, later }
  }

  it('and what it closed alone afterwards goes back: whoever saw it as final is told, and writes it again', async () => {
    const { p, A, W, N, before, listed, unlisted, later } = await away(), told: string[] = []
    W.session.onGivenUp(entries => { told.push(...entries.map(e => e.factId)) })
    W.setOnline(true)
    await W.caughtUp()
    expect(told).toEqual([listed])
    expect(W.session.givenUp('app')).toMatchObject([{ factId: listed, step: { number: 1 } }])
    await p.settle(N, W)
    await p.settle(N, W)
    // Nobody else ever had the other one: only what was written in its place is there
    expect(p.statusOf(W, before, listed, unlisted, later)).toEqual(['final', 'refused', 'unknown', 'final'])
    expect((await shown(W) as string[]).slice().sort()).toEqual(['before', 'later', 'listed', 'unlisted'])
    expect(await shown(N)).toEqual(await shown(W))
    expect(W.session.givenUp('app')).toMatchObject([{ factId: listed, status: 'final' }])
    // The laptop turns up again: it is off the page, it hangs nowhere, and nothing of its votes changes anything
    A.setOnline(true)
    await A.caughtUp().catch(() => undefined)
    await p.settle(N, W)
    expect(p.statusOf(A, before, listed, later)).toEqual(['final', 'refused', 'final'])
    expect(p.statusOf(N, before, later)).toEqual(['final', 'final'])
    expect(A.session.nextVoteDueAt()).toBeNull()
  }, 120_000)

  it('and a device that was closed when the step was made goes on the same way when it opens', async () => {
    const { p, W, N, store, listed } = await away(), ben = W.session.identity
    await W.close()
    const again = await p.open(ben, store)
    await p.settle(N, again)
    await p.settle(N, again)
    expect(p.statusOf(again, listed)).toEqual(['refused'])
    expect(await shown(again)).toEqual(await shown(N))
    expect(again.session.givenUp('app')).toMatchObject([{ factId: listed, status: 'final' }])
    await again.close()
    const once = await p.open(ben, store)
    expect([await shown(once), once.session.givenUp('app').length]).toEqual([await shown(N), 1])
  }, 120_000)

  it('and whoever has its key closes on in its name: the step counts at a device that had those votes first, and both come to the same', async () => {
    const p = await page(), A = await p.open(p.laptop), before = await p.write(A, 'before')
    await p.settle(A)
    A.setOnline(false)
    const early = await p.open(createLogIdentity()), late = await p.open(createLogIdentity()), N = await p.signIn(), own = await p.write(N, 'own')
    for (const app of [early, late]) await app.caughtUp()
    early.setOnline(false); late.setOnline(false)
    // Without the write, and past the step to come
    p.clock.t += 10 * SLACK
    const stolen = await Promise.all(DOMAINS.map(async domain => [domain, await p.votes(early, p.laptop, domain, p.clock.t)] as const))
    for (const [domain, vote] of stolen) await hand(early, domain, vote)
    expect(p.statusOf(early, before, own)).toEqual(['final', 'refused'])
    p.clock.t -= 9 * SLACK
    await N.removeDevice(p.laptop.publicKeyHex, { proofs: [p.passkey, p.code] })
    await p.settle(N)
    p.clock.t += 9 * SLACK
    const after = await p.write(N, 'after')
    await p.settle(N)
    for (const app of [early, late]) { app.setOnline(true); await app.caughtUp() }
    for (const [domain, vote] of stolen) for (const app of [late, N]) await hand(app, domain, vote)
    for (const app of [N, early, late]) {
      expect(app.whoSigns().step.number).toBe(1)
      expect(p.statusOf(app, before, own, after)).toEqual(['final', 'final', 'final'])
      expect(await shown(app)).toEqual(['before', 'own', 'after'])
    }
  }, 120_000)

  it('and a vote of its that nobody had seen turns up, from before that time: it is shown as a second history and changes nothing', async () => {
    const p = await page(), A = await p.open(p.laptop), before = await p.write(A, 'before')
    await p.settle(A)
    A.setOnline(false)
    const N = await p.signIn(), chain = votesBy(N.session, 'app', p.laptop.publicKeyHex), at = chain.at(-1)!.head.at! - 1
    expect(chain.length).toBeGreaterThan(1)
    await N.removeDevice(p.laptop.publicKeyHex, { proofs: [p.passkey, p.code] })
    const later = await p.write(N, 'later')
    await p.settle(N)
    const fresh = await p.open(createLogIdentity()), other = await p.votes(N, p.laptop, 'app', at, [], chain.at(-2)!.id), cut = N.session.finality('app').finalThroughMs
    await hand(fresh, 'app', other)
    await hand(N, 'app', other)
    for (const app of [N, fresh]) {
      expect(p.statusOf(app, before, later)).toEqual(['final', 'final'])
      expect(app.session.finality('app').finalThroughMs).toBe(cut)
    }
  }, 120_000)

  it('and all votes and entries come in another order at each device: they end the same', async () => {
    const p = await page(), A = await p.open(p.laptop)
    await p.write(A, 'before')
    await p.settle(A)
    A.setOnline(false)
    const N = await p.signIn(), own = await p.write(N, 'own'), from = N.session, chains = DOMAINS.map(d => [d, votesBy(from, d, p.laptop.publicKeyHex)] as const)
    // Three histories by the stolen key: beside its last vote, after it with the write, and after it without
    p.clock.t += 4 * SLACK
    const stolen = new Map(await Promise.all(chains.map(async ([d, votes]) => [d, [
      await p.votes(N, p.laptop, d, votes.at(-1)!.head.at! + 1, [], votes.at(-2)?.id), await p.votes(N, p.laptop, d, p.clock.t - SLACK, d === 'app' ? [[own, from.knownFact('app', own)!.head.at!]] : []), await p.votes(N, p.laptop, d, p.clock.t),
    ]] as const)))
    p.clock.t -= 3 * SLACK
    await N.removeDevice(p.laptop.publicKeyHex, { proofs: [p.passkey, p.code] })
    await p.write(N, 'after')
    await p.settle(N)
    p.clock.t += 5 * SLACK
    const items = [...DOMAINS.flatMap(d => from.heldEntries(d)!.map(e => (s: LogSession) => give(s, d, [e]))), ...DOMAINS.flatMap(d => [...from.votesOn(d).map(v => ({ entry: votesOf(from, d, x => x.id === v.id)[0]!, keys: wholeKeys([v.head.by], from.keyOf) })), ...stolen.get(d)!].map(v => (s: LogSession) => s.ingestPeerVotes(d, [v.entry], { keys: v.keys })))]
    const stands = (s: LogSession) => DOMAINS.map(d => [s.heldEntries(d)!.map(e => [e.said.id, s.factStatus(d, e.said.id)].join()).sort(), s.finality(d).finalThroughMs])
    const right = stands(from)
    expect(right[1]![0]).toHaveLength(3)
    for (let seed = 1; seed <= 12; seed++) {
      const next = dice(seed), order = items.map(give => [next(), give] as const).sort(([a], [b]) => a - b), s = new LogSession({ logId: p.genesis.logId, genesis: p.genesis, identity: createLogIdentity(), domains: p.genesis.domains, modules: { cas: p.cas, sandbox: new QuickJsSandbox() }, now: p.now })
      for (const [, one] of order) await one(s)
      expect([seed, s.authority!.latest().registers.signers.step.number, stands(s)]).toEqual([seed, 1, right])
      await s.close()
    }
  }, 180_000)

  it('and is only away: what one key asks for names no votes while the laptop votes, and nothing final goes back', async () => {
    const p = await page(), A = await p.open(p.laptop)
    await p.settle(A)
    const N = await p.signIn()
    await p.settle(A, N)
    const asked = await A.changeSigners([{ remove: [p.laptop.id] }, { admit: N.id, lists: { roots: 1, closings: 1, list: 1 } }], { with: [p.passkey] })
    await N.sync()
    expect([asked.step, N.signersWaiting().length]).toEqual([null, 1])
    expect(N.signersWaiting()[0]!.changes.some(c => 'goesOn' in c)).toBe(false)
    await p.host.vote()
    const one = await p.write(A, 'one')
    await p.settle(A, N)
    p.clock.t += 7 * DAY
    await p.host.vote()
    await p.settle(A, N)
    expect(N.whoSigns().step.number).toBe(1)
    expect([p.statusOf(A, one), p.statusOf(N, one)]).toEqual([['final'], ['final']])
    expect(N.session.givenUp('app')).toEqual([])
  }, 120_000)
})
