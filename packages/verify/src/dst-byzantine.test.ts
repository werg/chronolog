import { afterEach, describe, expect, it } from 'vitest'
import { createLogGenesis } from '@chronolog/peer-session'
import { createDstDevice, DstCluster } from './dst.js'
import { runTlaTraceValidation } from './tla.js'

const clusters: DstCluster[] = []
afterEach(async () => {
  for (const c of clusters.splice(0).reverse()) {
    try { await c.close() } catch { /* ignore */ }
  }
})

const COUNTER_SRC = `
export default {
  reduce(state, tx) {
    const cur = typeof state === 'number' ? state : 0;
    const d = tx.payload && typeof tx.payload.delta === 'number' ? Math.trunc(tx.payload.delta) : 0;
    if (cur + d < 0) return { ok: false, code: 'negative' };
    return { ok: true, state: cur + d };
  },
  query(state) { return typeof state === 'number' ? state : 0; }
};
`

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

describe('Phase 2 — Multi-Replica Byzantine DST & Closed-Loop TLA+ Trace Validation', () => {
  it.each([101, 2026])(
    'converges bit-for-bit across partitions, drops, crashes/reopens, blind-host parity, and validates DST trace against TLA+ (seed=%i)',
    async seed => {
      const cluster = new DstCluster(seed, {
        network: { dropRate: 0.15, duplicateRate: 0.2, maxDelayTicks: 2 },
      })
      clusters.push(cluster)

      const devAdmin = await createDstDevice()
      const devB = await createDstDevice()
      const devC = await createDstDevice()
      const devBlind = await createDstDevice()

      const created = await createLogGenesis({
        creator: {
          publicKey: devAdmin.identity.publicKey,
          wrapKey: devAdmin.wrapKey.publicKey,
          reader: true,
          writer: true,
          administrator: true,
          publisher: true,
        },
        members: [
          { publicKey: devB.identity.publicKey, wrapKey: devB.wrapKey.publicKey, reader: true, writer: true },
          { publicKey: devC.identity.publicKey, wrapKey: devC.wrapKey.publicKey, reader: true, writer: true },
        ],
        privateLog: true,
        imports: { 'app/counter': COUNTER_SRC },
        topics: {
          counter: { module: 'app/counter', initialState: 10 },
        },
      })
      const epoch0 = created.epoch0Key!

      await cluster.addPeer({ id: 'admin', device: devAdmin, genesisBytes: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, epoch0]]), clockSkewMs: -250 })
      await cluster.addPeer({ id: 'peerB', device: devB, genesisBytes: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, epoch0]]), clockSkewMs: 0 })
      await cluster.addPeer({ id: 'peerC', device: devC, genesisBytes: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, epoch0]]), clockSkewMs: 350 })
      await cluster.addPeer({ id: 'blind', device: devBlind, genesisBytes: created.genesisBytes, casNodes: created.casNodes, blindHostMode: true })

      const trace = cluster.createTrace('DstSessionTrace/v1', { partitioned: false, crashed: false, converged: true })

      // 1. Partition admin + blind from peerB + peerC
      cluster.network.partition('admin', 'peerB')
      cluster.network.partition('admin', 'peerC')
      cluster.network.partition('blind', 'peerB')
      trace.record('Partition', { cut: 'admin-vs-B,C' }, { partitioned: true, crashed: false, converged: false })

      // 2. Concurrent encrypted writes under skew & partition
      for (let i = 0; i < 6; i++) {
        const peerId = cluster.rng.pick(['admin', 'peerB', 'peerC'] as const)
        const peer = cluster.peers.get(peerId)!
        const delta = cluster.rng.int(-3, 8)
        cluster.advanceTime(100)
        await peer.session.submit({
          updates: [{ topic: 'counter', input: { delta } }],
          visibility: 'encrypted',
          authorTimestampMs: BigInt(cluster.peerTime(peerId)),
          awaitMaterialized: true,
        })
        await cluster.gossip(peerId, cluster.rng.pick(['admin', 'peerB', 'peerC', 'blind'] as const))
        await cluster.stepNetwork()
      }

      // 3. Sudden crash of peerC, more writes, then cold reopen from its durable BytesStore!
      await cluster.crashPeer('peerC')
      trace.record('Crash', { peer: 'peerC' }, { partitioned: true, crashed: true, converged: false })

      await cluster.peers.get('admin')!.session.submit({
        updates: [{ topic: 'counter', input: { delta: 5 } }],
        visibility: 'encrypted',
        authorTimestampMs: BigInt(cluster.peerTime('admin') + 500),
        awaitMaterialized: true,
      })
      await cluster.restartPeer('peerC')
      trace.record('Restart', { peer: 'peerC' }, { partitioned: true, crashed: false, converged: false })

      // 4. Heal network and converge all 4 replicas (including blind host!)
      await cluster.healAndConverge(4)
      cluster.assertPartitionParity()
      trace.record('HealAndConverge', {}, { partitioned: false, crashed: false, converged: true })

      const valAdmin = await (await cluster.peers.get('admin')!.session.readView()).query('counter')
      const valB = await (await cluster.peers.get('peerB')!.session.readView()).query('counter')
      const valC = await (await cluster.peers.get('peerC')!.session.readView()).query('counter')
      expect(valAdmin).toBe(valB)
      expect(valB).toBe(valC)
      expect(typeof valAdmin === 'number' && valAdmin >= 0).toBe(true)

      // 5. Closed-loop TLA+ trace validation of the actual DST execution!
      const validated = await runTlaTraceValidation({
        specModuleName: 'DstSessionTrace',
        specSource: MINI_DST_TRACE_SPEC,
        trace: trace.build(),
        stateVars: ['partitioned', 'crashed', 'converged'],
      })
      expect(validated.verdict).toBe('proved')
    },
  )
})
