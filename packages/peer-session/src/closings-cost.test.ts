import { handIn, give, given, written } from './entries.fixture.js'
import { afterEach, expect, it, vi } from 'vitest'
import { bytesToHex, perfCounters, resetPerfCounters, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import {
  admitAs, AUTHORITY_DOMAIN, buildLogGenesis, createLog, createLogIdentity, LogService, LogSession, notaryPolicy, reconcilePeerSessions,
} from './index.js'

/**
 * What an entry costs does not grow with the closings the signers made before it: counted, not timed.
 */
const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/count/v1'))),
  reduce(state, _command, _input) { return { state: (typeof state === 'number' ? state : 0) + 1 } },
}
const START = 1_700_000_000_000
type Identity = ReturnType<typeof createLogIdentity>
const DOMAIN = { domain: 'd', topics: ['d'], isDefaultDomain: true } as const

afterEach(() => resetPerfCounters())

/** Signatures checked, votes read and policies checked while `run` goes. */
async function counted(run: () => Promise<unknown>): Promise<readonly [signatures: number, votes: number, policies: number]> {
  resetPerfCounters()
  await run()
  const n = perfCounters()
  return [n['mldsa65.verify'] ?? 0, n['vote.read'] ?? 0, n['anchor.policy.checked'] ?? 0]
}

it('on a device: an entry has as many signatures checked, votes read and policies checked after 1,000 closings as after 10', async () => {
  const clock = { t: START }, owner = createLogIdentity(), reader = createLogIdentity()
  const { genesis, entries: facts } = buildLogGenesis({
    creator: owner, createdAtMs: clock.t, finality: notaryPolicy(owner.publicKeyHex, { quietMs: 10, intervalMs: 0 }), domains: [DOMAIN],
    initialAuthority: admitAs(reader.publicKeyHex, 'reader'),
  })
  const open = (identity: Identity) => new LogSession({
    logId: genesis.logId, genesis, identity, domains: genesis.domains, programs: [LIST], now: () => clock.t,
    initialBindings: [{ domain: 'd', topic: 'd', programHash: LIST.hash, initialState: 0 }],
  })
  const signer = open(owner), other = open(reader)
  for (const s of [signer, other]) await give(s, AUTHORITY_DOMAIN, facts)
  const had = new Set<string>()
  /** As a link does: what is new since the last push goes over. */
  const push = async () => {
    for (const domain of [AUTHORITY_DOMAIN, 'd']) {
      const copies = signer.votesOn(domain).map(v => v.copy).filter(copy => !had.has(copy))
      for (const copy of copies) had.add(copy)
      if (copies.length > 0) await other.ingestPeerVotes(domain, signer.peerVotes(domain, copies))
    }
  }
  const close = async () => { clock.t += 20; await signer.publishVotes(); await push() }
  const entry = async () => {
    clock.t += 20
    const { factId } = await signer.authorCommand({ domain: 'd', topic: 'd', command: 'add', input: 1 })
    await give(other, 'd', (await given(signer, 'd', [factId])))
    for (let i = 0; i < 3; i++) await close()
  }
  const held = () => signer.votesOn(AUTHORITY_DOMAIN).length + signer.votesOn('d').length
  const until = async (n: number) => { while (held() < n) await entry() }
  await until(10)
  const few = await counted(entry)
  await until(1_000)
  const many = await counted(entry)
  expect(many).toEqual(few)
  // Each vote on the device that gives it and on the one that takes it, no policy again
  expect(few[0]).toBeGreaterThan(0)
  expect(few[1]).toBeGreaterThan(0)
  expect(few[2]).toBe(0)
  expect(other.finality('d').finalThroughMs).toBe(signer.finality('d').finalThroughMs)
}, 240_000)

it('on a service that signs: an entry has the same rows read, signatures checked and votes read after 1,000 closings as after 100, also the first one after it woke', async () => {
  const clock = { t: START }, identity = createLogIdentity(), owner = createLogIdentity(), store = new MemoryBytesStore()
  let reads = 0
  const counting = new Proxy(store, { get(target, key) {
    const value = Reflect.get(target, key) as unknown
    if (typeof value !== 'function') return value
    const call = (value as (...a: unknown[]) => unknown).bind(target)
    if (key === 'get') return (...a: unknown[]) => { reads++; return call(...a) }
    if (key === 'getMany') return (keys: readonly string[]) => { reads += keys.length; return call(keys) }
    if (key === 'iteratePrefix') return async function* (...a: unknown[]) { for await (const row of call(...a) as AsyncIterable<unknown>) { reads++; yield row } }
    return call
  } })
  const wake = () => new LogService({ identity, store: counting, now: () => clock.t, autoVote: false })
  let host = wake()
  const genesis = await createLog(host, { creator: owner, createdAtMs: clock.t, finality: notaryPolicy(identity.publicKeyHex, { quietMs: 10, intervalMs: 0 }), domains: [DOMAIN] })
  let closings = 0
  const entry = async () => {
    clock.t += 20
    const publicFact = written(owner, { logId: genesis.logId, domain: 'd', at: clock.t, commands: [{ topic: 'd', command: 'add', input: 1 }] })
    expect(await handIn(host, genesis.logId, { domain: 'd', ...publicFact })).toMatchObject({ ok: true })
    for (let i = 0; i < 3; i++) { closings += (await host.vote(genesis.logId)).length; clock.t += 20 }
  }
  const cost = async () => { reads = 0; const [signatures, votes, policies] = await counted(entry); return { reads, signatures, votes, policies } }
  const measure = async () => { const awake = await cost(); host = wake(); return { awake, woken: await cost() } }
  while (closings < 100) await entry()
  const few = await measure()
  while (closings < 1_000) await entry()
  const many = await measure()
  for (const when of ['awake', 'woken'] as const) {
    for (const of of ['signatures', 'votes', 'policies'] as const) expect([when, of, many[when][of]]).toEqual([when, of, few[when][of]])
    // A row more where a page of rows ends, and not one for each closing
    expect(Math.abs(many[when].reads - few[when].reads)).toBeLessThanOrEqual(3)
  }
}, 240_000)

it('new signers count from their rotation on, and the old ones no more, though the old policy was remembered', async () => {
  const clock = { t: START }, first = createLogIdentity(), second = createLogIdentity()
  const policy = (key: Identity) => notaryPolicy(key.publicKeyHex, { quietMs: 10, intervalMs: 0 })
  const { genesis, entries: facts } = buildLogGenesis({ creator: first, createdAtMs: clock.t, finality: policy(first), domains: [DOMAIN], initialAuthority: admitAs(second.publicKeyHex, 'writer') })
  const open = (identity: Identity) => new LogSession({
    logId: genesis.logId, genesis, identity, domains: genesis.domains, programs: [LIST], now: () => clock.t,
    initialBindings: [{ domain: 'd', topic: 'd', programHash: LIST.hash, initialState: 0 }],
  })
  const a = open(first), b = open(second)
  for (const s of [a, b]) await give(s, AUTHORITY_DOMAIN, facts)
  const round = async (...signing: LogSession[]) => { for (let i = 0; i < 3; i++) { clock.t += 20; for (const s of signing) await s.publishVotes(); await reconcilePeerSessions(a, b) } }
  const write = async () => { clock.t += 20; return (await a.authorCommand({ domain: 'd', topic: 'd', command: 'add', input: 1 })).factId }
  const before = await write()
  await round(a, b)
  expect([a.factStatus('d', before), b.factStatus('d', before)]).toEqual(['final', 'final'])
  expect(await a.submitAuthority([{ relation: 'domain_finality', domain: 'd', verifier: { verifier: 'anchor-quorum', policy: policy(second) } }])).toMatchObject({ ok: true })
  await round(a, b)
  const after = await write()
  await reconcilePeerSessions(a, b)
  // The old signer alone makes it final no more
  await round(a)
  expect([a.factStatus('d', after), b.factStatus('d', after)]).not.toContain('final')
  await round(a, b)
  expect([a.factStatus('d', after), b.factStatus('d', after)]).toEqual(['final', 'final'])
  // A device that hears of all this only now comes to the same
  const late = open(createLogIdentity())
  await give(late, AUTHORITY_DOMAIN, facts)
  await reconcilePeerSessions(a, late)
  expect([before, after].map(id => late.factStatus('d', id))).toEqual(['final', 'final'])
}, 60_000)

it('a service that signs looks once what it owes for all writes of half a second', async () => {
  vi.useFakeTimers({ now: START, toFake: ['setTimeout', 'clearTimeout', 'Date'] })
  try {
    const identity = createLogIdentity(), owner = createLogIdentity(), store = new MemoryBytesStore(), looks: number[] = [], get = store.get.bind(store)
    store.get = key => { if (key.endsWith('/d/d/duty')) looks.push(Date.now()); return get(key) }
    const host = new LogService({ identity, store, now: () => Date.now() })
    const genesis = await createLog(host, { creator: owner, createdAtMs: START, finality: notaryPolicy(identity.publicKeyHex, { quietMs: 500, intervalMs: 10_000 }), domains: [DOMAIN] })
    await vi.advanceTimersByTimeAsync(30_000)
    const write = async () => {
      expect(await handIn(host, genesis.logId, { domain: 'd', ...written(owner, { logId: genesis.logId, domain: 'd', at: Date.now(), commands: [{ topic: 'd', command: 'add', input: 1 }] }) })).toMatchObject({ ok: true })
    }
    looks.length = 0
    await write()
    await vi.advanceTimersByTimeAsync(30_000)
    // One write, one look, half a second after it: the vote is given then
    expect(looks).toEqual([START + 30_500])
    looks.length = 0
    const from = Date.now()
    for (let i = 0; i < 10; i++) { await write(); await vi.advanceTimersByTimeAsync(40) }
    await vi.advanceTimersByTimeAsync(30_000)
    // More came meanwhile: once more, half a second after the last of them
    expect(looks).toEqual([from + 500, from + 860])
    expect(await host.nextVoteAt(genesis.logId)).toBeNull()
  } finally { vi.useRealTimers() }
}, 60_000)
