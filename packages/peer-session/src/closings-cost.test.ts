import { afterEach, expect, it } from 'vitest'
import { bytesToHex, perfCounters, resetPerfCounters, sha256Sync, utf8 } from '@chronolog/canonical'
import { signFact, type DomainProgram } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { settlementOf } from './log-anchors.js'
import {
  admitAs, AUTHORITY_DOMAIN, buildLogGenesis, createLog, createLogIdentity, LogService, LogSession, notaryPolicy, reconcilePeerSessions, type SettlementPolicy,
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
  const { genesis, facts } = buildLogGenesis({
    creator: owner, createdAtMs: clock.t, finality: notaryPolicy(owner.publicKeyHex, { slackMs: 10, intervalMs: 0 }), domains: [DOMAIN],
    initialAuthority: admitAs(reader.publicKeyHex, 'reader'),
  })
  const open = (identity: Identity) => new LogSession({
    logId: genesis.logId, genesis, identity, domains: genesis.domains, programs: [LIST], now: () => clock.t,
    initialBindings: [{ domain: 'd', topic: 'd', programHash: LIST.hash, initialState: 0 }],
  })
  const signer = open(owner), other = open(reader)
  for (const s of [signer, other]) await s.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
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
    await other.ingestPeerFacts('d', (await signer.peerFacts('d', [factId])).facts)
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
  const genesis = await createLog(host, { creator: owner, createdAtMs: clock.t, finality: notaryPolicy(identity.publicKeyHex, { slackMs: 10, intervalMs: 0 }), domains: [DOMAIN] })
  let closings = 0
  const entry = async () => {
    clock.t += 20
    const publicFact = signFact({ v: 1, author: owner.publicKey, authorTime: clock.t, target: { kind: 'log', logId: genesis.logId }, label: 'public',
      parts: [{ kind: 'command', topic: 'd', command: 'add', input: 1 }] }, owner.signingSeed)
    expect(await host.submitEntry(genesis.logId, { domain: 'd', publicFact })).toMatchObject({ ok: true })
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

it('other signers are another policy, and a policy in use cannot be changed in place', async () => {
  const signers = [createLogIdentity(), createLogIdentity()], [a, b] = signers.map(i => i.publicKeyHex as string) as [string, string]
  const mine: SettlementPolicy = { signers: { keys: [a] }, quorum: 'any', slackMs: 10 }
  const { genesis } = buildLogGenesis({ creator: createLogIdentity(), createdAtMs: START, finality: mine, domains: [DOMAIN] })
  const binding = genesis.domains[0]!.finality
  const first = settlementOf(binding)!
  expect(first.keys).toEqual([signers[0]!.id])
  expect(settlementOf(binding)).toBe(first)
  // What the caller does with its own object changes nothing here
  ;(mine.signers.keys as string[])[0] = b
  expect(settlementOf(binding)!.keys).toEqual([signers[0]!.id])
  const used = binding.policy as unknown as { signers: { keys: string[] }; slackMs: number }
  expect(() => { used.signers.keys[0] = b }).toThrow(TypeError)
  expect(() => { used.signers.keys = [b] }).toThrow(TypeError)
  expect(() => { used.slackMs = 0 }).toThrow(TypeError)
  expect(settlementOf({ policy: { signers: { keys: [b] }, quorum: 'any' } })!.keys).toEqual([signers[1]!.id])
})

it('new signers count from their rotation on, and the old ones no more, though the old policy was remembered', async () => {
  const clock = { t: START }, first = createLogIdentity(), second = createLogIdentity()
  const policy = (key: Identity) => notaryPolicy(key.publicKeyHex, { slackMs: 10, intervalMs: 0 })
  const { genesis, facts } = buildLogGenesis({ creator: first, createdAtMs: clock.t, finality: policy(first), domains: [DOMAIN], initialAuthority: admitAs(second.publicKeyHex, 'writer') })
  const open = (identity: Identity) => new LogSession({
    logId: genesis.logId, genesis, identity, domains: genesis.domains, programs: [LIST], now: () => clock.t,
    initialBindings: [{ domain: 'd', topic: 'd', programHash: LIST.hash, initialState: 0 }],
  })
  const a = open(first), b = open(second)
  for (const s of [a, b]) await s.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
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
  await late.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
  await reconcilePeerSessions(a, late)
  expect([before, after].map(id => late.factStatus('d', id))).toEqual(['final', 'final'])
}, 60_000)
