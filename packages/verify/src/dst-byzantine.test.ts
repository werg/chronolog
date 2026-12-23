import { give } from '../../peer-session/src/entries.fixture.js'
import { afterEach, describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { ProgramRejectedError, type DomainProgram } from '@chronolog/kernel'
import { admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService, stateRootOf } from '@chronolog/peer-session'
import { DstCluster } from './dst.js'
import { runTlaTraceValidation } from './tla.js'

const clusters: DstCluster[] = []
afterEach(async () => {
  for (const c of clusters.splice(0).reverse()) {
    try { await c.close() } catch { /* ignore */ }
  }
})

/** A counter that refuses to go below zero, so authored order decides which writes take effect. */
const COUNTER: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('dst/counter/v1'))),
  reduce(state, command, input) {
    const cur = typeof state === 'number' ? state : 0
    const delta = (input as { readonly delta?: unknown } | null)?.delta
    const d = typeof delta === 'number' ? Math.trunc(delta) : 0
    if (command !== 'add') throw new ProgramRejectedError('UNKNOWN_COMMAND')
    if (cur + d < 0) throw new ProgramRejectedError('negative')
    return { state: cur + d }
  },
}

const MINI_DST_TRACE_SPEC = `---- MODULE DstSessionTrace ----
EXTENDS Naturals
VARIABLE partitioned, crashed, converged
Init == partitioned = FALSE /\\ crashed = FALSE /\\ converged = TRUE
Partition == partitioned' = TRUE /\\ converged' = FALSE /\\ UNCHANGED crashed
Crash == crashed' = TRUE /\\ converged' = FALSE /\\ UNCHANGED partitioned
Restart == crashed /\\ crashed' = FALSE /\\ UNCHANGED <<partitioned, converged>>
HealAndConverge == ~crashed /\\ partitioned' = FALSE /\\ converged' = TRUE /\\ UNCHANGED crashed
Next == Partition \\/ Crash \\/ Restart \\/ HealAndConverge
====
`

describe('multi-replica DST over page logs and closed-loop TLA+ trace validation', () => {
  it.each([101, 2026])(
    'converges bit-for-bit across partitions, drops, duplicates, skewed clocks, a crash and cold reopen, with a peer blind to the private domain (seed=%i)',
    async seed => {
      const cluster = new DstCluster(seed, { network: { dropRate: 0.15, duplicateRate: 0.2, maxDelayTicks: 2 } })
      clusters.push(cluster)
      const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => cluster.virtualTimeMs })
      const [admin, peerB, peerC, blind] = Array.from({ length: 4 }, () => createLogIdentity())
      const group = 'ab'.repeat(32), key = generateEpochKey()
      const skews = { admin: -250, peerB: 0, peerC: 350, blind: 0 } as const
      // The log is created no later than the slowest clock reads, so no peer writes before its genesis
      const genesis = await createLog(host, {
        creator: admin!, creatorAccountId: 'acct:dst-admin',
        createdAtMs: cluster.virtualTimeMs + Math.min(...Object.values(skews)),
        initialGroups: [groupEpoch(group, key)],
        domains: [{ domain: 'app', privacy: { content: { group } }, isDefaultDomain: true, topics: ['counter'] }],
      })
      for (const id of [peerB!, peerC!]) await admitPrincipal(host, genesis.logId, { admitter: admin!, principalHex: id.id, role: 'writer' })
      const base = { host, genesis, programs: [COUNTER], initialBindings: [{ domain: 'app', topic: 'counter', programHash: COUNTER.hash, initialState: 10 }] }
      const keys = [[group, 1, key]] as const
      await cluster.addPeer({ ...base, id: 'admin', identity: admin!, groupKeys: keys, clockSkewMs: skews.admin })
      await cluster.addPeer({ ...base, id: 'peerB', identity: peerB!, groupKeys: keys, clockSkewMs: skews.peerB })
      await cluster.addPeer({ ...base, id: 'peerC', identity: peerC!, groupKeys: keys, clockSkewMs: skews.peerC })
      await cluster.addPeer({ ...base, id: 'blind', identity: blind!, clockSkewMs: skews.blind })
      // Every peer learns the authority (admissions) from the service once, then works offline
      for (const peer of cluster.peers.values()) await peer.session.syncWithHost()
      cluster.setOnline(false)

      const trace = cluster.createTrace('DstSessionTrace/v1', { partitioned: false, crashed: false, converged: true })
      cluster.network.partition('admin', 'peerB')
      cluster.network.partition('admin', 'peerC')
      cluster.network.partition('blind', 'peerB')
      trace.record('Partition', { cut: 'admin-vs-B,C' }, { partitioned: true, crashed: false, converged: false })

      const write = async (peerId: string, delta: number, skewMs = 0) => {
        await cluster.peers.get(peerId)!.session.authorCommand({ domain: 'app', topic: 'counter', command: 'add', input: { delta }, authorTimeMs: cluster.peerTime(peerId) + skewMs })
      }
      for (let i = 0; i < 6; i++) {
        const peerId = cluster.rng.pick(['admin', 'peerB', 'peerC'] as const)
        cluster.advanceTime(100)
        await write(peerId, cluster.rng.int(-3, 8))
        await cluster.gossip(peerId, cluster.rng.pick(['admin', 'peerB', 'peerC', 'blind'] as const))
        await cluster.stepNetwork()
      }

      // peerC flushes what it has, crashes, and reopens cold from its store while the admin writes on
      await cluster.peers.get('peerC')!.session.flush()
      cluster.crashPeer('peerC')
      trace.record('Crash', { peer: 'peerC' }, { partitioned: true, crashed: true, converged: false })
      cluster.advanceTime(100)
      await write('admin', 5, 500)
      await cluster.restartPeer('peerC')
      trace.record('Restart', { peer: 'peerC' }, { partitioned: true, crashed: false, converged: false })

      await cluster.healAndConverge(4)
      cluster.assertPartitionParity()
      trace.record('HealAndConverge', {}, { partitioned: false, crashed: false, converged: true })

      const values = ['admin', 'peerB', 'peerC'].map(id => cluster.peers.get(id)!.session.getEngine('app').getTopicState('counter'))
      expect(new Set(values).size).toBe(1)
      expect(typeof values[0] === 'number' && values[0] >= 0).toBe(true)
      // Peers send a private domain only to readers: the blind peer holds the authority, and nothing of the app
      const held = (await cluster.factsOf('peerB')).find(d => d.domain === 'app')!
      expect(held.facts.length + held.envelopes.length).toBeGreaterThan(0)
      const blindHeld = (await cluster.factsOf('blind')).find(d => d.domain === 'app')
      expect((blindHeld?.facts.length ?? 0) + (blindHeld?.envelopes.length ?? 0)).toBe(0)
      const authority = (await cluster.factsOf('blind')).find(d => d.domain === 'authority')!
      expect(authority.facts.length).toBe((await cluster.factsOf('admin')).find(d => d.domain === 'authority')!.facts.length)

      const validated = await runTlaTraceValidation({
        specModuleName: 'DstSessionTrace',
        specSource: MINI_DST_TRACE_SPEC,
        trace: trace.build(),
        stateVars: ['partitioned', 'crashed', 'converged'],
      })
      expect(validated.verdict).toBe('proved')
    },
    120_000,
  )

  it('closes a crashed peer\'s session, reopens it from its store with the same state, and converges', async () => {
    const cluster = new DstCluster(11, { network: { dropRate: 0, duplicateRate: 0, maxDelayTicks: 0 } })
    clusters.push(cluster)
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => cluster.virtualTimeMs })
    const [a, b] = [createLogIdentity(), createLogIdentity()]
    const genesis = await createLog(host, { creator: a, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }] })
    await admitPrincipal(host, genesis.logId, { admitter: a, principalHex: b.id, role: 'writer' })
    const base = { host, genesis, programs: [COUNTER], initialBindings: [{ domain: 'app', topic: 'counter', programHash: COUNTER.hash, initialState: 0 }] }
    await cluster.addPeer({ ...base, id: 'a', identity: a })
    await cluster.addPeer({ ...base, id: 'b', identity: b })
    for (const peer of cluster.peers.values()) await peer.session.syncWithHost()
    cluster.setOnline(false)
    const add = (id: string, delta: number) => cluster.peers.get(id)!.session.authorCommand({ domain: 'app', topic: 'counter', command: 'add', input: { delta }, authorTimeMs: cluster.peerTime(id) })
    await add('a', 3)
    cluster.advanceTime(100)
    await add('b', 4)
    await cluster.healAndConverge(1)
    const old = cluster.peers.get('b')!.session
    const root = stateRootOf(old.getEngine('app'))
    expect(old.getEngine('app').getTopicState('counter')).toBe(7)

    cluster.crashPeer('b')
    expect(old.closed).toBe(true)
    // The crashed session takes nothing more: not a peer's facts, not a write
    expect(() => old.getEngine('app')).toThrow('SESSION_CLOSED')
    await expect(give(old, 'app', [])).rejects.toThrow('SESSION_CLOSED')
    cluster.advanceTime(100)
    await add('a', 5)
    const restarted = await cluster.restartPeer('b')
    expect(restarted.session).not.toBe(old)
    expect(stateRootOf(restarted.session.getEngine('app'))).toBe(root)
    await cluster.healAndConverge(1)
    cluster.assertPartitionParity()
    expect(restarted.session.getEngine('app').getTopicState('counter')).toBe(12)
    // A restart without a crash closes the running session too
    const live = cluster.peers.get('a')!.session
    await cluster.restartPeer('a')
    expect(live.closed).toBe(true)
    expect(cluster.peers.get('a')!.session.getEngine('app').getTopicState('counter')).toBe(12)
  })

  it('detects divergence: a peer cut off for good keeps a different root and parity fails', async () => {
    const cluster = new DstCluster(7, { network: { dropRate: 0, duplicateRate: 0, maxDelayTicks: 0 } })
    clusters.push(cluster)
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => cluster.virtualTimeMs })
    const [a, b] = [createLogIdentity(), createLogIdentity()]
    const genesis = await createLog(host, { creator: a, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }] })
    await admitPrincipal(host, genesis.logId, { admitter: a, principalHex: b.id, role: 'writer' })
    const base = { host, genesis, programs: [COUNTER], initialBindings: [{ domain: 'app', topic: 'counter', programHash: COUNTER.hash, initialState: 0 }] }
    await cluster.addPeer({ ...base, id: 'a', identity: a })
    await cluster.addPeer({ ...base, id: 'b', identity: b })
    for (const peer of cluster.peers.values()) await peer.session.syncWithHost()
    cluster.setOnline(false)
    await cluster.peers.get('a')!.session.authorCommand({ domain: 'app', topic: 'counter', command: 'add', input: { delta: 3 }, authorTimeMs: cluster.peerTime('a') })
    cluster.network.partition('a', 'b')
    await cluster.gossip('a', 'b')
    await cluster.stepNetwork()
    expect(() => cluster.assertPartitionParity()).toThrow('DST_DOMAIN_DIVERGENCE:app')
    await cluster.healAndConverge(1)
    cluster.assertPartitionParity()
    expect(cluster.peers.get('b')!.session.getEngine('app').getTopicState('counter')).toBe(3)
  })
})
