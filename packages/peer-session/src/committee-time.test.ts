import { beforeAll, describe, expect, it } from 'vitest'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { factId, Network, type Driver, type Kind } from './committee-network.fixture.js'
import { CrashCommittee } from './crash-committee.js'
import { loadCommitteeEngine } from './native.js'
import { SequenceCommittee } from './sequence-committee.js'
import { bftPolicy, crashQuorumPolicy, DEFAULT_MAX_LEAD_MS, maxLeadOf, sequencePolicyProblem, type SequencePolicyOptions } from './settled-sequence.js'

/**
 * The times of a committee's batches (docs/CONSENSUS_ENGINES.md): they go up, keep to the members'
 * clocks, and neither a wrong clock nor a lie about the time holds the chain up for long.
 */

const engines = new Map<string, ProtocolEngineFactory>()
beforeAll(async () => { for (const kind of ['bft-qc', 'crash-quorum'] as const) engines.set(kind, await loadCommitteeEngine(kind)) })
const BFT: Kind<Driver> = { policy: bftPolicy, open: o => SequenceCommittee.open(o), engine: () => engines.get('bft-qc')! }
const RAFT: Kind<Driver> = { policy: crashQuorumPolicy, open: o => CrashCommittee.open(o), engine: () => engines.get('crash-quorum')! }

async function committee(kind: Kind<Driver>, size: number, options: SequencePolicyOptions = {}, skews: Readonly<Record<number, number>> = {}, silent: readonly number[] = [], ahead: Readonly<Record<number, number>> = {}): Promise<Network<Driver>> {
  const net = new Network(kind, Array.from({ length: size }, () => 1), options)
  for (const m of net.members) { m.skew = skews[m.index] ?? 0; m.ahead = ahead[m.index] ?? 0 }
  for (const m of net.members) if (!silent.includes(m.index)) await net.start(m.index)
  return net
}
const heights = (net: Network<Driver>) => net.members.map(m => m.chain.height)

describe.each([['bft-qc', BFT, 4], ['crash-quorum', RAFT, 3]] as const)('the time of a %s chain', (_name, kind, size) => {
  it('goes up through a burst, and past no member’s limit for future times', async () => {
    const net = await committee(kind, size, { maxFutureSkewMs: 5 }), began = net.clock.time
    for (let n = 1; n <= 40; n++) { net.fact(n); await net.run(10_000, net.settledBy(n)) }
    const times = net.members[0]!.settled.map(b => b.atMs)
    expect(times).toHaveLength(40)
    for (const [i, t] of times.entries()) if (i > 0) expect(t).toBeGreaterThan(times[i - 1]!)
    // The chain keeps to the clock: 40 heights, 40 ms, and no timeout
    expect(times.at(-1)! - began).toBeLessThanOrEqual(40)
    expect(net.clock.time - began).toBeLessThanOrEqual(40)
    net.close()
  })

  it('is not held up by a member whose clock is behind, whether it proposes or votes', async () => {
    for (let slow = 0; slow < size; slow++) {
      const net = await committee(kind, size, { intervalMs: 0 }, { [slow]: -50_000 })
      for (let n = 1; n <= 6; n++) { net.fact(n); await net.run(300_000, net.settledBy(n)) }
      expect(heights(net)).toEqual(net.members.map(() => 6))
      const times = net.members[0]!.settled.map(b => b.atMs)
      for (const [i, t] of times.entries()) { if (i > 0) expect(t).toBeGreaterThan(times[i - 1]!); expect(t).toBeLessThanOrEqual(net.clock.time) }
      expect(new Set(net.members[0]!.settled.flatMap(b => b.ids))).toEqual(new Set([1, 2, 3, 4, 5, 6].map(factId)))
      net.close()
    }
  })
})

describe('a bft-qc member that dates its batches ahead', () => {
  /** How long `count` heights take under the default times with member 3 dating its batches `ahead` of everyone. */
  const takes = async (ahead: number, options: SequencePolicyOptions = {}, count = 12): Promise<number> => {
    const net = await committee(BFT, 4, { intervalMs: 1_000, ...options }, {}, [], { 3: ahead }), began = net.clock.time, honest = net.members.slice(0, 3)
    for (let n = 1; n <= count; n++) { net.fact(n); await net.run(600_000, net.settledBy(n, honest)) }
    expect(honest.map(m => m.chain.height)).toEqual([count, count, count])
    net.close()
    return net.clock.time - began
  }

  it('costs the others a round when it is its turn, or the lead the policy allows', async () => {
    const honest = await takes(0)
    // Three of twelve turns are its own: the round waits for its proposal in vain, and then for the votes
    expect(await takes(60_000)).toBeLessThanOrEqual(honest + 3 * 4_000)
    // Just within what the others vote for
    expect(await takes(DEFAULT_MAX_LEAD_MS)).toBeLessThanOrEqual(honest + 3 * DEFAULT_MAX_LEAD_MS)
    // What it cost while the skew allowed for facts was the limit
    expect(await takes(60_000, { maxLeadMs: 60_000 })).toBeGreaterThan(honest + 100_000)
  }, 120_000)

  it('is no reason to stop for honest members whose clocks differ by more than that', async () => {
    // One member is gone, so every vote is needed: ahead or behind, by more than the lead, and by more than a round
    for (const off of [1_200, 2_500, 9_000]) for (const sign of [1, -1]) {
      const net = await committee(BFT, 4, { intervalMs: 1_000 }, { 0: sign * off }, [3]), live = net.members.slice(0, 3), began = net.clock.time
      for (let n = 1; n <= 6; n++) { net.fact(n); await net.run(600_000, net.settledBy(n, live)) }
      expect([sign * off, live.map(m => m.chain.height)]).toEqual([sign * off, [6, 6, 6]])
      // A vote comes when the clock behind it does, not a poll later
      if (off < 3_000) expect(net.clock.time - began).toBeLessThan(6 * (1_000 + off) + 3 * 5_000)
      net.close()
    }
  }, 120_000)

  it('is a matter of the policy, which only a bft-qc one states', () => {
    const plain = bftPolicy(['a'.repeat(3904)])
    // One that does not say has the safe default, a policy made before it existed too
    expect([plain.maxLeadMs, maxLeadOf(plain), sequencePolicyProblem(plain)]).toEqual([undefined, DEFAULT_MAX_LEAD_MS, null])
    expect(maxLeadOf(bftPolicy(['a'.repeat(3904)], { maxLeadMs: 2_000 }))).toBe(2_000)
    expect(maxLeadOf(bftPolicy(['a'.repeat(3904)], { maxFutureSkewMs: 5 }))).toBe(5)
    expect(maxLeadOf(crashQuorumPolicy(['a'.repeat(3904)]))).toBe(60_000)
    expect(() => bftPolicy(['a'.repeat(3904)], { maxLeadMs: 60_001 })).toThrow('maxLeadMs')
    expect(() => crashQuorumPolicy(['a'.repeat(3904)], { maxLeadMs: 1 })).toThrow('maxLeadMs')
  })
})

describe('a crash-quorum leader whose clock is ahead', () => {
  it('leads on at its own pace, and holds the chain up at most once, by its error, when another takes over', async () => {
    const net = await committee(RAFT, 3, { intervalMs: 1_000 }, { 0: 20_000 }), began = net.clock.time
    for (let n = 1; n <= 5; n++) { net.fact(n); await net.run(600_000, net.settledBy(n)) }
    const led = net.clock.time - began
    net.members[0]!.driver!.close(); net.members[0]!.driver = null
    for (let n = 6; n <= 9; n++) { net.fact(n); await net.run(600_000, net.settledBy(n, net.members.slice(1))) }
    expect(heights(net)).toEqual([9, 9, 9])
    expect(led).toBeLessThan(20_000)
    expect(net.clock.time - began - led).toBeLessThan(20_000 + 15_000)
    net.close()
  }, 60_000)
})
