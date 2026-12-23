import { afterEach, describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { ProgramRejectedError, type DomainProgram } from '@chronolog/kernel'
import { admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, LogService } from '@chronolog/peer-session'
import { DstCluster } from './dst.js'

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

describe('multi-replica DST over page logs', () => {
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
      for (const id of [peerB!, peerC!]) await admitPrincipal(host, genesis.logId, { admitter: admin!, principalHex: id.publicKeyHex, role: 'writer' })
      const base = { host, genesis, programs: [COUNTER], initialBindings: [{ domain: 'app', topic: 'counter', programHash: COUNTER.hash, initialState: 10 }] }
      const keys = [[group, 1, key]] as const
      await cluster.addPeer({ ...base, id: 'admin', identity: admin!, groupKeys: keys, clockSkewMs: skews.admin })
      await cluster.addPeer({ ...base, id: 'peerB', identity: peerB!, groupKeys: keys, clockSkewMs: skews.peerB })
      await cluster.addPeer({ ...base, id: 'peerC', identity: peerC!, groupKeys: keys, clockSkewMs: skews.peerC })
      await cluster.addPeer({ ...base, id: 'blind', identity: blind!, clockSkewMs: skews.blind })
      // Every peer learns the authority (admissions) from the service once, then works offline
      for (const peer of cluster.peers.values()) await peer.session.syncWithHost()
      cluster.setOnline(false)

      cluster.network.partition('admin', 'peerB')
      cluster.network.partition('admin', 'peerC')
      cluster.network.partition('blind', 'peerB')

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
      cluster.advanceTime(100)
      await write('admin', 5, 500)
      await cluster.restartPeer('peerC')

      await cluster.healAndConverge(4)
      cluster.assertPartitionParity()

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

    },
    120_000,
  )
})
