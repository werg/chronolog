import { afterEach, describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { admitPrincipal, createLog, createLogIdentity, LogService, sequenceBatchDigest, sequenceGenesisHead, sequencerPolicy, type LogSession, type SequenceCertificate } from '@chronolog/peer-session'
import { MemoryBytesStore } from '@chronolog/records'
import { DstCluster } from './dst.js'

/**
 * A `settled-sequence` domain under a lossy, reordering network with crashes (docs/SOVEREIGN_DOMAINS.md
 * §2, §3), against an oracle that shares no code with the session: it reads the certificates, the
 * facts' author times and when a writer was removed, and settles the batches by the lane's rule.
 */

const clusters: DstCluster[] = []
afterEach(async () => { for (const c of clusters.splice(0).reverse()) await c.close() })

const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('dst/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const WINDOW = 2_000

/** The settled order the certificates state, given each fact's author time, and which of them count: `removed` says from when on whose do not. */
function oracle(logId: string, certificates: readonly SequenceCertificate[], times: ReadonlyMap<string, number>, removed: { readonly atMs: number; readonly ids: ReadonlySet<string> }): { readonly order: string[]; readonly counts: string[]; readonly head: string; readonly floor: number } {
  const order: string[] = [], counts: string[] = [], done = new Set<string>()
  let head = sequenceGenesisHead(logId, 'app'), floor = Number.NEGATIVE_INFINITY, height = 0, last = Number.NEGATIVE_INFINITY
  for (const { batch } of [...certificates].sort((a, b) => a.batch.height - b.batch.height)) {
    if (batch.height !== ++height || batch.prev !== head) throw new Error(`certificates break at height ${height}`)
    if (batch.atMs <= last) throw new Error(`height ${height} is dated no later than the one before it`)
    last = batch.atMs
    if (batch.ids.length > 0 && batch.authorityMs < batch.atMs - WINDOW) throw new Error(`height ${height} goes by an authority from too long ago`)
    floor = Math.max(floor, batch.atMs - WINDOW)
    for (const id of batch.ids) {
      const t = times.get(id)!
      if (done.has(id) || t < floor || t > batch.atMs) continue
      done.add(id)
      order.push(id)
      // By the place of its batch, whatever its own date says
      if (!removed.ids.has(id) || batch.authorityMs < removed.atMs) counts.push(id)
    }
    head = sequenceBatchDigest(logId, 'app', batch)
  }
  return { order, counts, head, floor }
}
const settled = (s: LogSession): string[] => s.finalCommands('app', { limit: 10_000 }).map(c => c.factId)
const counted = (s: LogSession): string[] => s.finalCommands('app', { limit: 10_000 }).filter(c => c.parts.every(p => p.outcome === 'accepted')).map(c => c.factId)

describe('a sequenced domain over a faulty network', () => {
  it.each([7, 424])('settles one order everywhere, never takes back what it settled, and equals the oracle (seed=%i)', async seed => {
    const cluster = new DstCluster(seed, { network: { dropRate: 0.25, duplicateRate: 0.2, maxDelayTicks: 3 } })
    clusters.push(cluster)
    const { rng } = cluster
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => cluster.virtualTimeMs })
    const owner = createLogIdentity(), sequencer = createLogIdentity(), orderingKey = createLogIdentity(), writers = [createLogIdentity(), createLogIdentity()]
    const genesis = await createLog(service, {
      creator: owner, creatorAccountId: 'acct:owner', createdAtMs: cluster.virtualTimeMs,
      finality: { signers: { roles: ['owner'] }, quietMs: 200, intervalMs: 0 },
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['list'], finality: sequencerPolicy(orderingKey.publicKeyHex, { windowMs: WINDOW, intervalMs: 100 }) }],
    })
    for (const w of [...writers, sequencer]) await admitPrincipal(service, genesis.logId, { admitter: owner, principalHex: w.publicKeyHex, role: 'writer' })
    const base = { host: service, genesis, programs: [LIST], initialBindings: [{ domain: 'app', topic: 'list', programHash: LIST.hash, initialState: [] }] }
    const ids = ['owner', 'sequencer', 'w0', 'w1']
    for (const [i, identity] of [owner, sequencer, ...writers].entries()) await cluster.addPeer({ ...base, id: ids[i]!, identity, ...(identity === sequencer ? { orderingKey } : {}) })
    for (const p of cluster.peers.values()) await p.session.syncWithHost()
    cluster.setOnline(false)

    const removed = { atMs: Number.POSITIVE_INFINITY, ids: new Set<string>() }
    const times = new Map<string, number>(), shown = new Map<string, string[]>()
    const dbg = new Map<string, string>()
    const check = () => {
      for (const p of cluster.peers.values()) {
        if (p.crashed) continue
        const now = settled(p.session)
        { const q = p.session.finality('app').sequence, A = p.session.finality('authority'), line = JSON.stringify({ n: now.length, h: q?.height, w: q?.waiting, a: A.finalThroughMs, certs: p.session.sequenceCertificates('app').length, last: p.session.sequenceCertificates('app').at(-1)?.batch.authorityMs, votes: p.session.peerVoteItems('authority').length, ents: p.session.peerItems('authority').length, now: cluster.virtualTimeMs }); if (now.length < (shown.get(p.id)?.length ?? 0)) console.log('DBG LOST', p.id, dbg.get(p.id), line); dbg.set(p.id, line) }
        // What a replica settled stays settled, in place, across crashes too
        expect(now.slice(0, shown.get(p.id)?.length ?? 0)).toEqual(shown.get(p.id) ?? [])
        shown.set(p.id, now)
      }
    }
    for (let step = 0; step < 30; step++) {
      cluster.advanceTime(rng.int(50, 400))
      if (step >= 12 && removed.atMs === Number.POSITIVE_INFINITY && !cluster.peers.get('owner')!.crashed) {
        // It may hear of that late, and dates some entries back
        const { session } = cluster.peers.get('owner')!, done = await session.submitAuthority([{ relation: 'revoke_device', principalHex: writers[1]!.id }])
        if (!done.ok) throw new Error(done.code)
        removed.atMs = session.authority!.latestTimeMs
      }
      const writer = rng.pick(['owner', 'w0', 'w1'])
      const heard = writer === 'w1' && cluster.peers.get(writer)!.session.authority?.latest().registers.devices.has(writers[1]!.id) === false
      if (!cluster.peers.get(writer)!.crashed && !heard && rng.chance(0.6)) {
        const s = cluster.peers.get(writer)!.session
        // Some writes are dated back, a few behind a window that may have closed
        const authorTimeMs = cluster.virtualTimeMs - (rng.chance(0.3) ? rng.int(0, 3_000) : 0)
        const { factId } = await s.authorCommand({ domain: 'app', topic: 'list', command: 'add', input: `${step}`, authorTimeMs: Math.max(authorTimeMs, genesis.createdAtMs) })
        times.set(factId, Math.max(authorTimeMs, genesis.createdAtMs))
        if (writer === 'w1') removed.ids.add(factId)
      }
      if (rng.chance(0.15)) cluster.network.partition(rng.pick(ids), rng.pick(ids))
      if (rng.chance(0.2)) cluster.network.healAll()
      const victim = rng.pick(ids)
      if (rng.chance(0.12)) cluster.crashPeer(victim)
      for (const p of cluster.peers.values()) if (p.crashed && rng.chance(0.5)) {
        await cluster.restartPeer(p.id)
        // With a service, a device signs nothing before it has read what the service holds of its own
        p.session.setOnline(true)
        await p.session.syncWithHost()
        p.session.setOnline(false)
      }
      for (const p of cluster.peers.values()) if (!p.crashed) { await p.session.publishVotes(); await p.session.publishBatches() }
      for (const a of ids) for (const b of ids) if (a !== b && rng.chance(0.5)) await cluster.gossip(a, b)
      await cluster.stepNetwork()
      check()
    }
    for (const p of cluster.peers.values()) if (p.crashed) { await cluster.restartPeer(p.id); p.session.setOnline(true); await p.session.syncWithHost(); p.session.setOnline(false) }
    for (let i = 0; i < 6; i++) {
      await cluster.healAndConverge(1)
      cluster.advanceTime(WINDOW / 2)
      for (const p of cluster.peers.values()) { await p.session.publishVotes(); await p.session.publishBatches() }
      check()
    }
    await cluster.healAndConverge()
    check()
    cluster.assertPartitionParity()

    const { session } = cluster.peers.get('owner')!
    const expected = oracle(genesis.logId, session.sequenceCertificates('app'), times, removed)
    expect(expected.order.length).toBeGreaterThan(3)
    for (const p of cluster.peers.values()) {
      expect(settled(p.session)).toEqual(expected.order)
      expect(counted(p.session)).toEqual(expected.counts)
      expect(p.session.finality('app').sequence).toMatchObject({ head: expected.head, conflicts: [] })
      for (const [id, t] of times) if (!expected.order.includes(id) && t < expected.floor) expect(p.session.factStatus('app', id)).toBe('refused')
    }
  }, 180_000)
})
