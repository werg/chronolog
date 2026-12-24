import { readFile } from 'node:fs/promises'
import { beforeAll, describe, expect, it } from 'vitest'
import { bytesToHex } from '@chronolog/canonical'
import { signMLDSA65Sync } from '@chronolog/crypto'
import { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { createWasiProtocolEngine } from '@chronolog/materializer/protocol-wasi'
import { MemoryBytesStore } from '@chronolog/records'
import { batchOver, DOMAIN, factId, keys, LOG, Network, verified, type Kind } from './committee-network.fixture.js'
import { commitFrame, CrashCommittee } from './crash-committee.js'
import { SEQUENCE_PROGRAM } from './finality-sequence.js'
import { prepareProgram } from './finality-runtime.js'
import { certificateSigners, crashCommitMessage, crashQuorumPolicy, sequenceBatchDigest, sequenceGenesis, sequenceGenesisHead } from './settled-sequence.js'

let engine: ProtocolEngineFactory
beforeAll(async () => {
  engine = await createWasiProtocolEngine({ bytes: await readFile(new URL('../../materializer/wasm/engine.wasm', import.meta.url)), manifest: PROTOCOL_ENGINE_MANIFESTS.raft })
  await prepareProgram(SEQUENCE_PROGRAM, undefined)
})
const RAFT: Kind<CrashCommittee> = { policy: crashQuorumPolicy, open: options => CrashCommittee.open(options), engine: () => engine }
class Net extends Network<CrashCommittee> {
  constructor(size: number, options?: Parameters<typeof crashQuorumPolicy>[1]) { super(RAFT, Array.from({ length: size }, () => 1), options) }
  async startAll(): Promise<this> { for (const m of this.members) await this.start(m.index); return this }
}

/** The batches a member signed commits for, by height: more than one at a height would let two certificates exist. */
function signedTwice(net: Net): string[] {
  const seen = new Map<string, string>(), twice: string[] = []
  for (const { frame } of net.sent) {
    if (frame[0] !== 2) continue
    const view = new DataView(frame.buffer, frame.byteOffset), place = `${view.getUint32(33, true)}/${view.getUint32(41, true)}`
    const batch = bytesToHex(frame.slice(45, frame.length - 4 - 3309))
    if ((seen.get(place) ?? batch) !== batch) twice.push(place)
    seen.set(place, batch)
  }
  return twice
}
const oneChain = (net: Net) => {
  const longest = [...net.members].sort((a, b) => b.settled.length - a.settled.length)[0]!.settled
  for (const m of net.members) expect(m.settled).toEqual(longest.slice(0, m.settled.length))
}

describe('a crash-tolerant committee orders a domain', () => {
  it('agrees on each height without waiting for a timeout, and its certificates pass the pinned verifier', async () => {
    for (const size of [1, 2, 3]) {
      const net = await new Net(size).startAll()
      await net.run(10_000)
      expect(net.sent).toEqual([])
      const began = net.clock.time
      for (let n = 1; n <= 3; n++) { net.fact(n); await net.run(10_000, net.settledBy(n)) }
      // Each height only waited for a time past the last one's
      expect(net.clock.time).toBe(began + 2)
      expect(net.members.map(m => m.settled.map(b => b.ids))).toEqual(net.members.map(() => [[factId(1)], [factId(2)], [factId(3)]]))
      for (const c of net.members[0]!.certificates) {
        expect(await verified(net, c)).toBe(true)
        expect(certificateSigners(net.policy, c.proof)).toHaveLength(Math.floor(size / 2) + 1)
      }
      net.close()
    }
  })

  it('elects another leader when one is gone, and stops without a majority', async () => {
    const net = await new Net(3).startAll()
    net.fact(1); await net.run(10_000, net.settledBy(1))
    net.members[0]!.driver!.close(); net.members[0]!.driver = null
    const live = net.members.slice(1)
    net.fact(2); await net.run(60_000, net.settledBy(2, live))
    expect(live.map(m => m.chain.height)).toEqual([2, 2])
    // The new leader goes on as soon as there is a time past the last batch's
    const began = net.clock.time
    net.fact(3); await net.run(60_000, net.settledBy(3, live))
    expect(live.map(m => m.chain.height)).toEqual([3, 3])
    expect(net.clock.time).toBeLessThanOrEqual(began + 1)
    net.members[1]!.driver!.close(); net.members[1]!.driver = null
    net.fact(4); await net.run(60_000)
    expect(net.members[2]!.chain.height).toBe(3)
    // One comes back: certificates it missed, then the height that waits
    await net.start(0, {})
    for (const c of net.members[2]!.certificates) net.settle(net.members[0]!, c)
    await net.run(60_000, net.settledBy(4, [net.members[0]!, net.members[2]!]))
    expect(net.members.map(m => m.chain.height)).toEqual([4, 4, 4])
    oneChain(net)
    expect(signedTwice(net)).toEqual([])
    net.close()
  })

  it('goes on to a new state key once a majority holds it, also where the one that leads lacks it', async () => {
    for (const without of [0, 1, 2]) {
      const net = await new Net(3, { stateBefore: 'test/state/v1' }).startAll()
      // The first to have something leads from then on
      net.fact(1, [net.members[without]!])
      await net.run(5_000)
      net.fact(1)
      await net.run(30_000, net.settledBy(1))
      for (const m of net.members) if (m.index !== without) m.stateKeys = [1]
      let n = 2
      for (; n < 8 && net.members[without]!.chain.stateKey === 0; n++) { net.fact(n); await net.run(30_000, net.settledBy(n)) }
      expect(net.members.map(m => m.chain.stateKey), `without ${without}`).toEqual([1, 1, 1])
      // Heard with the first messages, so the next height or the one after names it
      expect(n).toBeLessThanOrEqual(5)
      // Whoever leads now keeps it: the next heights wait for no timeout, though that member still lacks the key
      const began = net.clock.time
      for (let i = 0; i < 3; i++, n++) { net.fact(n); await net.run(30_000, net.settledBy(n)) }
      expect(net.clock.time - began).toBeLessThan(10)
      net.close()
    }
  })

  it('settles on the majority side of a partition, and the rest follows its certificates', async () => {
    const net = await new Net(3).startAll()
    // The first leader is alone
    net.cut = (a, b) => (a === 0) !== (b === 0)
    net.fact(1, [net.members[0]!]); net.fact(2, net.members.slice(1))
    await net.run(60_000, net.settledBy(1, net.members.slice(1)))
    expect(net.members.map(m => m.chain.height)).toEqual([0, 1, 1])
    net.cut = () => false
    for (const c of net.members[1]!.certificates) net.settle(net.members[0]!, c)
    net.fact(1); net.fact(2)
    await net.run(60_000, net.settledBy(2))
    expect(net.members[0]!.settled.map(b => b.ids)).toEqual([[factId(2)], [factId(1)]])
    oneChain(net)
    expect(signedTwice(net)).toEqual([])
    net.close()
  })

  it('signs a batch only once it holds its facts, and lets a member that has something lead', async () => {
    const net = await new Net(3).startAll()
    // Only the last member has the fact: the first leader has nothing to propose
    net.fact(1, [net.members[2]!])
    await net.run(60_000)
    expect(net.members.map(m => m.chain.height)).toEqual([0, 0, 0])
    expect(net.sent.filter(s => s.frame[0] === 2 && s.from !== 2)).toEqual([])
    expect(net.members[2]!.driver!.status()).toMatchObject({ phase: 'deciding', height: 1 })
    net.fact(1)
    await net.run(60_000, net.settledBy(1))
    expect(net.members.map(m => m.chain.height)).toEqual([1, 1, 1])
    net.close()
  })

  it('sends nothing after a store write whose outcome is unknown, until it is opened again', async () => {
    class LostAck extends MemoryBytesStore {
      left = Number.POSITIVE_INFINITY
      override async conditionalBatch(...args: Parameters<MemoryBytesStore['conditionalBatch']>) {
        const written = await super.conditionalBatch(...args)
        if (--this.left < 0) throw new Error('test:lost-ack')
        return written
      }
    }
    let failures = 0
    for (let writes = 0; writes < 12; writes++) {
      const net = new Net(3), store = new LostAck()
      Object.assign(net.members[0]!, { store })
      const driver = (await net.startAll()).members[0]!.driver!
      store.left = writes
      net.fact(1)
      await net.quiet()
      if (driver.status().phase !== 'failed') { net.close(); continue }
      failures++
      const sent = net.sent.filter(s => s.from === 0).length
      store.left = Number.POSITIVE_INFINITY
      await net.run(60_000, net.settledBy(1, net.members.slice(1)))
      expect(net.sent.filter(s => s.from === 0)).toHaveLength(sent)
      await net.start(0, {})
      net.fact(2)
      await net.run(60_000, net.settledBy(2))
      expect(net.members.map(m => m.chain.height)).toEqual([2, 2, 2])
      expect(signedTwice(net)).toEqual([])
      net.close()
    }
    // Joining, the vote, the log and the commit each take a write
    expect(failures).toBeGreaterThanOrEqual(6)
  })

  it('signs nothing for a height it has left, nor without its journal', async () => {
    const net = await new Net(3).startAll()
    for (let n = 1; n <= 2; n++) { net.fact(n); await net.run(10_000, net.settledBy(n)) }
    const m = net.members[0]!, sent = net.sent.length
    m.driver!.close()
    m.chain = sequenceGenesis(LOG, DOMAIN)
    m.settled.length = 0
    const again = await net.start(0, {})
    await again.settled()
    expect(again.status()).toMatchObject({ height: 1, phase: 'behind' })
    expect(net.sent.length).toBe(sent)
    again.close()
    Object.assign(m, { store: new MemoryBytesStore() })
    await expect(net.start(0, {})).rejects.toThrow('CONSENSUS_SAFETY_STATE_MISSING')
    // One said to be new learns from the batches settled with its vote that it isn't
    m.chain = net.members[1]!.chain
    const fresh = await net.start(0, { create: true })
    net.fact(3); await net.run(20_000, net.settledBy(3, net.members.slice(1)))
    expect(fresh.status()).toMatchObject({ phase: 'failed', error: 'CONSENSUS_JOURNAL_LOST' })
    expect(net.sent.slice(sent).filter(s => s.from === 0)).toEqual([])
    net.close()
  })

  it('stops at once when the key learns in another domain that its journal is an old copy', async () => {
    const net = await new Net(3).startAll(), [m, ...others] = net.members
    net.fact(1); await net.run(10_000, net.settledBy(1))
    await m!.journal!.lose()
    const sent = net.sent.filter(s => s.from === 0).length
    net.fact(2); await net.run(20_000, net.settledBy(2, others))
    expect(net.sent.filter(s => s.from === 0).length).toBe(sent)
    expect(m!.driver!.status()).toMatchObject({ phase: 'failed', error: 'CONSENSUS_JOURNAL_LOST' })
    expect(others.map(o => o.chain.height >= 2)).toEqual([true, true])
    net.close()
  })

  it('takes a commit only from its author, reports two at one height, and refuses weights', async () => {
    const net = new Net(3)
    const driver = await net.start(0)
    const commit = (id: number, signer: number) => {
      const batch = batchOver({ height: 0, head: sequenceGenesisHead(LOG, DOMAIN) }, { atMs: 1_000_000, ids: [factId(id)] })
      const signature = signMLDSA65Sync(keys[signer]!.signingSeed, crashCommitMessage(net.committee, sequenceBatchDigest(LOG, DOMAIN, batch)))
      return commitFrame(net.committee, 1, { member: 1, batch, signature })
    }
    driver.receive(commit(7, 2), 1)
    await driver.settled()
    expect(driver.status().phase).toBe('idle')
    driver.receive(commit(7, 1), 1)
    driver.receive(commit(8, 1), 1)
    driver.receive(commit(9, 1), 1)
    await driver.settled()
    expect(net.members[0]!.equivocations).toHaveLength(1)
    expect(net.members[0]!.equivocations[0]).toMatchObject({ member: keys[1]!.key, height: 1, step: 'commit' })
    expect(net.members[0]!.chain.height).toBe(0)
    net.close()
    await expect(new Network(RAFT, [2, 1, 1]).start(0)).rejects.toThrow('COMMITTEE_POLICY_UNSUPPORTED')
  })

  it('never forks while members stop, start and lose frames at random, and goes on once they stay', async () => {
    for (const seed of [1, 2, 3, 4]) {
      let x = seed * 7919
      const next = (n: number) => (x = (x * 1103515245 + 12345) & 0x7fffffff) % n
      const net = await new Net(3).startAll()
      net.cut = () => next(4) === 0
      for (let n = 1; n <= 12; n++) {
        net.fact(n, net.members.filter(() => next(3) > 0))
        const m = net.members[next(3)]!
        if (m.driver === null) await net.start(m.index, {})
        else if (next(2) === 0) { m.driver.close(); m.driver = null }
        await net.run(next(4_000))
        oneChain(net)
      }
      net.cut = () => false
      for (const m of net.members) if (m.driver === null) await net.start(m.index, {})
      const all = net.members.flatMap(m => m.certificates)
      for (const m of net.members) for (const c of [...all].sort((a, b) => a.batch.height - b.batch.height)) net.settle(m, c)
      for (let n = 1; n <= 12; n++) net.fact(n)
      await net.run(120_000, () => net.members.every(m => m.settled.flatMap(b => b.ids).length === 12))
      expect(net.members.map(m => new Set(m.settled.flatMap(b => b.ids)).size)).toEqual([12, 12, 12])
      oneChain(net)
      expect(signedTwice(net)).toEqual([])
      net.close()
    }
  })
})
