import { readFile } from 'node:fs/promises'
import { beforeAll, describe, expect, it } from 'vitest'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { signMLDSA65Sync } from '@chronolog/crypto'
import { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { createWasiProtocolEngine } from '@chronolog/materializer/protocol-wasi'
import { MemoryBytesStore } from '@chronolog/records'
import { SEQUENCE_PROGRAM } from './finality-sequence.js'
import { prepareProgram } from './finality-runtime.js'
import { DOMAIN, factId, keys, LOG, Network, verified, type Kind } from './committee-network.fixture.js'
import { SequenceCommittee } from './sequence-committee.js'
import { bftPolicy, bftVoteMessage, certificateSigners, sequenceBatchDigest, sequenceGenesis } from './settled-sequence.js'

let engine: ProtocolEngineFactory
beforeAll(async () => {
  engine = await createWasiProtocolEngine({ bytes: await readFile(new URL('../../materializer/wasm/engine.wasm', import.meta.url)), manifest: PROTOCOL_ENGINE_MANIFESTS.bft })
  await prepareProgram(SEQUENCE_PROGRAM, undefined)
})

const BFT: Kind<SequenceCommittee> = { policy: bftPolicy, open: options => SequenceCommittee.open(options), engine: () => engine }
class Net extends Network<SequenceCommittee> {
  constructor(weights: readonly number[], options: Parameters<typeof bftPolicy>[1] = {}) { super(BFT, weights, options) }
}

/** Everything a member signed, by place: more than one content at one place is a double vote. */
function signedTwice(net: Net, member: number): string[] {
  const seen = new Map<string, string>(), twice: string[] = []
  for (const { frame } of net.sent) {
    if (frame[0] === 4) continue
    const view = new DataView(frame.buffer, frame.byteOffset)
    if (view.getUint32(45, true) !== member) continue
    const place = `${frame[0]}/${view.getUint32(33, true)}/${view.getUint32(41, true)}`, content = bytesToHex(frame.slice(49 + 3309))
    if ((seen.get(place) ?? content) !== content) twice.push(place)
    seen.set(place, content)
  }
  return twice
}

/** Member 3's prevote in round 0 of height 1, written by hand. */
function prevoteOf3(net: { readonly committee: string }, digest: string | null): Uint8Array {
  const message = bftVoteMessage(net.committee, { type: 'prevote', height: 1, round: 0, digest })
  const frame = new Uint8Array(1 + 32 + 8 + 4 + 4 + 3309 + 1 + (digest === null ? 0 : 32)), view = new DataView(frame.buffer)
  frame[0] = 2
  frame.set(hexToBytes(net.committee), 1)
  view.setUint32(33, 1, true); view.setUint32(41, 0, true); view.setUint32(45, 3, true)
  frame.set(signMLDSA65Sync(keys[3]!.signingSeed, message), 49)
  if (digest !== null) { frame[49 + 3309] = 1; frame.set(hexToBytes(digest), 50 + 3309) }
  return frame
}

describe('a committee orders a domain', () => {
  it('agrees on each height, and its certificates pass the pinned verifier', async () => {
    const net = new Net([1, 1, 1, 1])
    for (const m of net.members) await net.start(m.index)
    await net.run(10_000)
    // Nothing to settle: nobody speaks
    expect(net.sent).toEqual([])
    for (let n = 1; n <= 3; n++) { net.fact(n); await net.run(10_000, net.settledBy(n)) }
    for (const m of net.members) expect(m.settled).toEqual(net.members[0]!.settled)
    expect(net.members[0]!.settled.map(b => b.ids)).toEqual([[factId(1)], [factId(2)], [factId(3)]])
    for (const c of net.members[0]!.certificates) {
      expect(await verified(net, c)).toBe(true)
      expect(certificateSigners(net.policy, c.proof)).toHaveLength(3)
    }
    // No round timed out: each height only waited for a time past the last one's
    expect(net.clock.time).toBe(1_000_002)
    net.close()
  })

  it('goes on with one of four silent, whoever proposes', async () => {
    const net = new Net([1, 1, 1, 1])
    for (const i of [0, 2, 3]) await net.start(i)
    const live = [0, 2, 3].map(i => net.members[i]!)
    for (let n = 1; n <= 4; n++) { net.fact(n); await net.run(60_000, net.settledBy(n, live)) }
    expect(live.map(m => m.chain.height)).toEqual([4, 4, 4])
    expect(new Set(live.map(m => m.chain.head)).size).toBe(1)
    net.close()
  })

  it('stalls without a quorum, never forks, and goes on once the partition heals', async () => {
    const net = new Net([1, 1, 1, 1])
    for (const m of net.members) await net.start(m.index)
    net.cut = (a, b) => (a < 2) !== (b < 2)
    // Each side holds a fact of its own, so each has something else to settle
    net.fact(1, net.members.slice(0, 2)); net.fact(2, net.members.slice(2))
    await net.run(120_000)
    expect(net.members.map(m => m.chain.height)).toEqual([0, 0, 0, 0])
    net.cut = () => false
    net.fact(1); net.fact(2)
    await net.run(120_000, net.settledBy(1))
    expect(net.members.map(m => m.chain.height)).toEqual([1, 1, 1, 1])
    expect(new Set(net.members.map(m => m.chain.head)).size).toBe(1)
    for (const m of net.members) expect(signedTwice(net, m.index)).toEqual([])
    net.close()
  })

  it('recovers lost frames by asking for them', async () => {
    const net = new Net([1, 1, 1, 1])
    for (const m of net.members) await net.start(m.index)
    let n = 0
    // Two frames of three are lost
    net.cut = () => n++ % 3 !== 0
    net.fact(1)
    await net.run(300_000, () => net.members.some(m => m.chain.height === 1))
    expect(net.members.some(m => m.chain.height === 1)).toBe(true)
    net.close()
  })

  it('a member that starts again in the middle of a round signs only what it signed before', async () => {
    const net = new Net([1, 1, 1, 1])
    for (const m of net.members) await net.start(m.index)
    net.fact(1)
    // Member 0 proposes and votes; nobody hears it, then it loses everything but its store
    net.cut = (a, b) => a === 0 || b === 0
    await net.quiet()
    const before = net.sent.filter(s => s.from === 0).length
    expect(before).toBeGreaterThan(0)
    net.members[0]!.driver!.close()
    // The facts it holds now would make another proposal
    net.fact(9, [net.members[0]!])
    await net.start(0, {})
    await net.quiet()
    net.cut = () => false
    net.fact(9)
    await net.run(120_000, net.settledBy(1))
    expect(net.members.map(m => m.chain.height >= 1)).toEqual([true, true, true, true])
    for (const m of net.members) expect(signedTwice(net, m.index)).toEqual([])
    net.close()
  })

  it('would sign twice if its journal were dropped (what the check above must be able to see)', async () => {
    const net = new Net([1, 1, 1, 1])
    await net.start(0)
    net.fact(1)
    await net.quiet()
    net.members[0]!.driver!.close()
    Object.assign(net.members[0]!, { store: new MemoryBytesStore() })
    net.fact(9)
    await net.start(0)
    await net.quiet()
    expect(signedTwice(net, 0)).toContain('1/1/0')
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
    // Whichever write it is: joining the height, the batch, or a step of the engine
    for (const writes of [0, 1, 2, 3, 4, 5]) {
      const net = new Net([1, 1, 1, 1]), store = new LostAck()
      Object.assign(net.members[0]!, { store })
      const driver = await net.start(0)
      store.left = writes
      net.fact(1)
      await net.quiet()
      expect(driver.status().phase).toBe('failed')
      const sent = net.sent.length
      store.left = Number.POSITIVE_INFINITY
      await net.run(60_000)
      expect(net.sent.length).toBe(sent)
      const again = await net.start(0, {})
      await net.quiet()
      expect(again.status().phase).toBe('deciding')
      expect(signedTwice(net, 0)).toEqual([])
      net.close()
    }
  })

  it('gives no vote for a height it has left, whatever its host says, nor without its journal', async () => {
    const net = new Net([1, 1, 1, 1])
    for (const m of net.members) await net.start(m.index)
    net.fact(1); await net.run(10_000, net.settledBy(1))
    net.fact(2); await net.run(10_000, net.settledBy(2))
    const m = net.members[0]!, sent = net.sent.length
    m.driver!.close()
    m.chain = sequenceGenesis(LOG, DOMAIN)
    m.settled.length = 0
    const again = await net.start(0, {})
    await again.settled()
    expect(again.status()).toMatchObject({ height: 1, phase: 'behind' })
    expect(net.sent.length).toBe(sent)
    // Its certificates bring it back
    for (const c of net.members[1]!.certificates) net.settle(m, c)
    await again.settled()
    expect(again.status()).toMatchObject({ height: 3, phase: 'idle' })
    again.close()
    const lost = net.members[1]!
    lost.driver!.close()
    Object.assign(lost, { store: new MemoryBytesStore() })
    await expect(net.start(1, {})).rejects.toThrow('CONSENSUS_SAFETY_STATE_MISSING')
    net.close()
  })

  it('a second driver over the same journal shuts the first one out', async () => {
    const net = new Net([1, 1, 1, 1])
    const first = await net.start(0)
    const second = await net.start(0, {})
    net.members[0]!.facts.add(factId(1))
    first.poke()
    await first.settled()
    expect(first.status()).toMatchObject({ phase: 'failed', error: 'CONSENSUS_FENCED' })
    second.close()
  })

  it('reports a member that votes twice, counts it once, and still settles', async () => {
    const net = new Net([1, 1, 1, 1])
    for (const i of [0, 1, 2]) await net.start(i)
    net.fact(1)
    // It prevotes nil to one and something else to another
    const vote = (digest: string | null) => prevoteOf3(net, digest)
    const target = net.members[0]!
    target.driver!.receive(vote(null), 3)
    target.driver!.receive(vote('f'.repeat(64)), 3)
    // A vote that is not its author's own goes nowhere
    const forged = vote(null); forged[60]! ^= 1
    target.driver!.receive(forged, 3)
    const live = net.members.slice(0, 3)
    await net.run(60_000, net.settledBy(1, live))
    expect(live.map(m => m.chain.height)).toEqual([1, 1, 1])
    expect(new Set(live.map(m => m.chain.head)).size).toBe(1)
    expect(target.equivocations).toHaveLength(1)
    expect(target.equivocations[0]).toMatchObject({ member: keys[3]!.key, height: 1, round: 0, step: 'prevote' })
    net.close()
  })

  it('settles though a member helped two to lock on a batch, told the third something else, and says nothing more', async () => {
    const net = new Net([1, 1, 1, 1]), live = net.members.slice(0, 3)
    for (const i of [0, 1, 2]) await net.start(i)
    // The third can't judge the first batch in time
    net.fact(1, net.members.slice(0, 2))
    const batch = { height: 1, prev: net.members[0]!.chain.head, atMs: 1_000_000, authorityMs: 1_000_000, ids: [factId(1)] }
    const word = prevoteOf3(net, sequenceBatchDigest(LOG, DOMAIN, batch))
    net.members[2]!.driver!.receive(prevoteOf3(net, 'f'.repeat(64)), 3)
    for (const i of [0, 1]) net.members[i]!.driver!.receive(word, 3)
    await net.run(10_000)
    expect(live.map(m => m.chain.height)).toEqual([0, 0, 0])
    net.fact(1, live)
    await net.run(120_000, net.settledBy(1, live))
    expect(live.map(m => m.settled[0])).toEqual([batch, batch, batch])
    expect(net.members[2]!.equivocations).toHaveLength(1)
    net.close()
  })

  it('waits for a batch whose facts it lacks, and votes once they come', async () => {
    const net = new Net([1, 1, 1, 1])
    for (const m of net.members) await net.start(m.index)
    net.cut = (a, b) => a === 3 || b === 3
    // Two of the three that can talk lack the fact: no quorum
    net.fact(1, [net.members[0]!])
    await net.quiet()
    expect(net.members[1]!.driver!.status().phase).toBe('deciding')
    expect(net.members[1]!.chain.height).toBe(0)
    net.fact(1, net.members.slice(0, 3))
    await net.run(60_000, net.settledBy(1, net.members.slice(0, 3)))
    expect(net.members.slice(0, 3).map(m => m.chain.height)).toEqual([1, 1, 1])
    net.close()
  })

  it('counts unequal weights', async () => {
    // 3 of 6: more than two thirds needs the heavy member and two more
    const net = new Net([3, 1, 1, 1])
    for (const i of [1, 2, 3]) await net.start(i)
    net.fact(1)
    await net.run(60_000)
    expect(net.members.slice(1).map(m => m.chain.height)).toEqual([0, 0, 0])
    net.members[3]!.driver!.close(); net.members[3]!.driver = null
    await net.start(0)
    const live = net.members.slice(0, 3)
    await net.run(120_000, net.settledBy(1, live))
    expect(live.map(m => m.chain.height)).toEqual([1, 1, 1])
    expect(await verified(net, net.members[0]!.certificates[0]!)).toBe(true)
    net.close()
  })
})
