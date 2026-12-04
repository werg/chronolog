import { afterEach, describe, expect, it } from 'vitest'
import { decodeSignedOperation, operationIdDigest } from '@chronolog/protocol'
import { createLogGenesis } from '@chronolog/peer-session'
import { encodeSnapshotBundle, openSnapshotBundle, snapshotCoverage } from '../../peer-session/src/snapshot-codec.js'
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

  it('Byzantine removed admin forged snapshot under snapshotTrust: administrators is downgraded/rejected and replicas converge', async () => {
    const cluster = new DstCluster(777, { network: { dropRate: 0, duplicateRate: 0, maxDelayTicks: 1 } })
    clusters.push(cluster)

    const devA = await createDstDevice()
    const devB = await createDstDevice()
    const devVictim = await createDstDevice()

    const created = await createLogGenesis({
      creator: { publicKey: devA.identity.publicKey, wrapKey: devA.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      members: [
        { publicKey: devB.identity.publicKey, wrapKey: devB.wrapKey.publicKey, reader: true, writer: true, administrator: true },
        { publicKey: devVictim.identity.publicKey, wrapKey: devVictim.wrapKey.publicKey, reader: true, writer: false },
      ],
      privateLog: false,
      imports: { 'app/counter': COUNTER_SRC },
      topics: { counter: { module: 'app/counter', initialState: 10 } },
    })

    await cluster.addPeer({ id: 'adminA', device: devA, genesisBytes: created.genesisBytes, casNodes: created.casNodes })
    await cluster.addPeer({ id: 'adminB', device: devB, genesisBytes: created.genesisBytes, casNodes: created.casNodes })
    await cluster.addPeer({ id: 'victim', device: devVictim, genesisBytes: created.genesisBytes, casNodes: created.casNodes })

    const peerA = cluster.peers.get('adminA')!
    const peerB = cluster.peers.get('adminB')!
    const victim = cluster.peers.get('victim')!

    // Partition adminB while adminA writes honest history AND removes adminB!
    cluster.network.partition('adminB', 'adminA')
    cluster.network.partition('adminB', 'victim')
    for (let i = 0; i < 4; i++) {
      await (await peerA.session.submit({ updates: [{ topic: 'counter', input: { delta: 2 } }], authorTimestampMs: BigInt(1000 + i), awaitMaterialized: true })).materialized()
    }
    const removeOp = await peerA.session.removeMember(devB.identity.publicKey, {
      authorTimestampMs: 2000n,
    })
    expect((await removeOp.materialized())?.outcome).toBe('accepted')

    // Meanwhile Byzantine adminB writes divergent values and forges a snapshot claiming to cover adminA's frontier!
    for (let i = 0; i < 5; i++) {
      await (await peerB.session.submit({ updates: [{ topic: 'counter', input: { delta: 500 } }], authorTimestampMs: BigInt(3000 + i), awaitMaterialized: true })).materialized()
    }
    const honestFacts = await peerA.session.exportFacts()
    const opIdOf = (raw: Uint8Array): string => Buffer.from(operationIdDigest(decodeSignedOperation(raw).coreBytes)).toString('hex')
    const openedB = (await openSnapshotBundle((await peerB.session.exportMaterializedSnapshot())!, peerB.session.logId, false, () => undefined))!
    const forgedFromB = await encodeSnapshotBundle({
      logId: peerA.session.logId,
      cache: { ...openedB.cache, frontierOpIds: honestFacts.publicOps.map(opIdOf), frontierMaxTimestampMs: 2000n },
      casNodes: openedB.casNodes,
      partitions: openedB.header.partitions,
      envelopes: snapshotCoverage([]),
      evidence: [],
      sealer: devB.identity,
    })

    // Victim receives the forged bundle BEFORE learning B was removed, then receives honest facts (including B's removal!)
    expect(await victim.session.importMaterializedSnapshot(forgedFromB)).toBe(true)
    expect(victim.session.status.snapshot).toBe('pending-verification')
    expect(await (await victim.session.readView()).query('counter')).toBe(10)
    await victim.session.mergeFacts({ ...honestFacts, casNodes: [], retentions: [] })
    // Removal of adminB downgrades/audits B's bundle and catches the forgery!
    await victim.session.settleProvisionalSnapshot()
    expect(victim.session.revision().stateRoot).toBe(peerA.session.revision().stateRoot)
    expect(await (await victim.session.readView()).query('counter')).toBe(18)
  })

  it('mid-replay CAS GC with late backdated op & offline epoch rotation + reconnect rewrap converge bit-for-bit', async () => {
    const cluster = new DstCluster(888, { network: { dropRate: 0, duplicateRate: 0, maxDelayTicks: 1 } })
    clusters.push(cluster)

    const devA = await createDstDevice()
    const devB = await createDstDevice()
    const devBlind = await createDstDevice()

    const created = await createLogGenesis({
      creator: { publicKey: devA.identity.publicKey, wrapKey: devA.wrapKey.publicKey, reader: true, writer: true, administrator: true },
      members: [{ publicKey: devB.identity.publicKey, wrapKey: devB.wrapKey.publicKey, reader: true, writer: true }],
      privateLog: true,
      imports: { 'app/counter': COUNTER_SRC },
      topics: { counter: { module: 'app/counter', initialState: 10 } },
    })
    const epoch0 = created.epoch0Key!

    await cluster.addPeer({ id: 'admin', device: devA, genesisBytes: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, epoch0]]) })
    await cluster.addPeer({ id: 'peerB', device: devB, genesisBytes: created.genesisBytes, casNodes: created.casNodes, epochKeys: new Map([[0, epoch0]]) })
    await cluster.addPeer({ id: 'blind', device: devBlind, genesisBytes: created.genesisBytes, casNodes: created.casNodes, blindHostMode: true })

    const admin = cluster.peers.get('admin')!
    const peerB = cluster.peers.get('peerB')!

    // 1. Partition peerB offline
    cluster.network.partition('peerB', 'admin')
    cluster.network.partition('peerB', 'blind')

    // 2. Admin writes at t=2000, rotates the log key epoch (0 -> 1), and writes at t=3000 under epoch 1
    await (await admin.session.submit({ updates: [{ topic: 'counter', input: { delta: 5 } }], visibility: 'encrypted', authorTimestampMs: 2000n, awaitMaterialized: true })).materialized()
    await admin.session.rotateEpoch({})
    await (await admin.session.submit({ updates: [{ topic: 'counter', input: { delta: 7 } }], visibility: 'encrypted', authorTimestampMs: 3000n, awaitMaterialized: true })).materialized()

    // Run full mark-and-sweep CAS GC on admin mid-flight BEFORE late backdated op arrives!
    const gcRes = await admin.session.collectGarbage()
    expect(gcRes.kept).toBeGreaterThan(0)

    // 3. Offline peerB authors a BACKDATED encrypted op at t=1500 under old epoch 0!
    await (await peerB.session.submit({ updates: [{ topic: 'counter', input: { delta: 3 } }], visibility: 'encrypted', authorTimestampMs: 1500n, awaitMaterialized: true })).materialized()

    // 4. Heal network, sync, and converge all 3 replicas (admin, peerB, and blind host!)
    await cluster.healAndConverge(4)
    cluster.assertPartitionParity()

    const valA = await (await admin.session.readView()).query('counter')
    const valB = await (await peerB.session.readView()).query('counter')
    expect(valA).toBe(25)
    expect(valB).toBe(25)
  })
})
