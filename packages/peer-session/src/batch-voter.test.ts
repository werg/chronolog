import { readFile } from 'node:fs/promises'
import { beforeAll, describe, expect, it } from 'vitest'
import { bytesToHex, hexToBytes, NO_STEP } from '@chronolog/canonical'
import { signMLDSA65Sync } from '@chronolog/crypto'
import { authorId } from '@chronolog/kernel'
import { PROTOCOL_ENGINE_MANIFESTS } from '@chronolog/materializer/protocol-artifacts'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { createWasiProtocolEngine } from '@chronolog/materializer/protocol-wasi'
import { MemoryBytesStore } from '@chronolog/records'
import { SEQUENCE_PROGRAM } from './finality-sequence.js'
import { prepareProgram } from './finality-runtime.js'
import { BatchVoter, decodeBatchFrame, encodeBatchMessage, signBatchMessage, type BatchMessage } from './batch-voter.js'
import { batchOver, DOMAIN, factId, keys, LOG, Network, verified, type Kind } from './committee-network.fixture.js'
import { bftPolicy, bftVoteMessage, certificateSigners, sequenceBatchDigest, sequenceGenesis } from './settled-sequence.js'
import { firstToPropose } from './vote-agreements.js'

let engine: ProtocolEngineFactory
beforeAll(async () => {
  engine = await createWasiProtocolEngine({ bytes: await readFile(new URL('../../materializer/wasm/engine.wasm', import.meta.url)), manifest: PROTOCOL_ENGINE_MANIFESTS.bft })
  await prepareProgram(SEQUENCE_PROGRAM, undefined)
})

const BFT: Kind<BatchVoter> = { policy: bftPolicy, open: options => BatchVoter.open(options), engine: () => engine }
type Member = Net['members'][number]
class Net extends Network<BatchVoter> {
  constructor(weights: readonly number[], options: Parameters<typeof bftPolicy>[1] = {}) { super(BFT, weights, options) }
}

/** Whether `member` voted since frame `since`, and only behind the batch with the entry it wrote after its loss. */
function votedAfter(net: Net, member: Member, since: number): boolean {
  const own = member.settled.find(b => b.ids.includes(member.number!))?.height
  // It passes on what others signed as well
  const at = (frame: Uint8Array, offset: number) => new DataView(frame.buffer, frame.byteOffset).getUint32(offset, true)
  const heights = net.sent.slice(since).filter(s => s.frame[0]! < 4 && at(s.frame, 45) === member.index).map(s => at(s.frame, 33))
  return own !== undefined && heights.length > 0 && heights.every(h => h > own)
}

/** The same numbers for the same seed. */
function lottery(seed: number): () => number {
  let n = seed
  return () => { n = (n * 1_103_515_245 + 12_345) % 2 ** 31; return n / 2 ** 31 }
}

/** Everything a member signed, by place: more than one content at one place is a double vote. */
function signedTwice(net: Net, member: number): string[] {
  const seen = new Map<string, string>(), twice: string[] = []
  for (const { frame } of net.sent) {
    if (frame[0]! >= 4) continue
    const view = new DataView(frame.buffer, frame.byteOffset)
    if (view.getUint32(45, true) !== member) continue
    const place = `${frame[0]}/${view.getUint32(33, true)}/${view.getUint32(41, true)}`, content = bytesToHex(frame.slice(49 + 3309))
    if ((seen.get(place) ?? content) !== content) twice.push(place)
    seen.set(place, content)
  }
  return twice
}

/** Whether `member` signed anything yet. Its other frames only ask. */
const spoke = (net: Net, member: number): boolean => net.sent.some(s => s.from === member && s.frame[0]! < 4)

/** The member that proposes first at `height`, and the others after it. */
function inTurn(net: Net, height = 1): number[] {
  const byId = net.members.map(m => ({ index: m.index, id: bytesToHex(authorId('ml-dsa-65', hexToBytes(keys[m.index]!.key))) })).sort((a, b) => a.id < b.id ? -1 : 1), size = byId.length
  const first = firstToPropose(net.committee, { under: NO_STEP, topic: null, after: hexToBytes(net.members[0]!.chain.head), from: 0 }, { from: 0, signers: byId.map(m => m.id) }, height - 1)
  return byId.map((_, i) => byId[(first + i) % size]!.index)
}

/** `member`'s prevote in round 0 of height 1, written by hand. */
function prevoteOf(net: { readonly committee: string }, member: number, digest: string | null): Uint8Array {
  const message = bftVoteMessage(net.committee, { type: 'prevote', height: 1, round: 0, digest })
  const frame = new Uint8Array(1 + 32 + 8 + 4 + 4 + 3309 + 1 + (digest === null ? 0 : 32)), view = new DataView(frame.buffer)
  frame[0] = 2
  frame.set(hexToBytes(net.committee), 1)
  view.setUint32(33, 1, true); view.setUint32(41, 0, true); view.setUint32(45, member, true)
  frame.set(signMLDSA65Sync(keys[member]!.signingSeed, message), 49)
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
    const random = lottery(1)
    // Two frames of three are lost
    net.cut = () => random() < 2 / 3
    net.fact(1)
    await net.run(300_000, () => net.members.some(m => m.chain.height === 1))
    expect(net.members.some(m => m.chain.height === 1)).toBe(true)
    net.close()
  })

  it('a member that starts again in the middle of a round signs only what it signed before', async () => {
    const net = new Net([1, 1, 1, 1]), [who] = inTurn(net) as [number], member = net.members[who]!
    for (const m of net.members) await net.start(m.index)
    // It proposes and votes; nobody hears it, then it loses everything but its store
    net.cut = (a, b) => (a === who || b === who) && spoke(net, who)
    net.fact(1)
    await net.run(60_000, () => spoke(net, who))
    member.driver!.close()
    // The facts it holds now would make another proposal
    net.cut = () => false
    net.fact(9, [member])
    await net.start(who, {})
    await net.quiet()
    net.fact(9)
    await net.run(120_000, net.settledBy(1))
    expect(net.members.map(m => m.chain.height >= 1)).toEqual([true, true, true, true])
    for (const m of net.members) expect(signedTwice(net, m.index)).toEqual([])
    net.close()
  })

  it('would sign twice if somebody said its key were new (what the check above must be able to see)', async () => {
    const net = new Net([1, 1, 1, 1]), [who] = inTurn(net) as [number], member = net.members[who]!
    for (const m of net.members) await net.start(m.index)
    net.cut = (a, b) => (a === who || b === who) && spoke(net, who)
    net.fact(1, [member])
    await net.run(60_000, () => spoke(net, who))
    member.driver!.close()
    Object.assign(member, { store: new MemoryBytesStore() })
    net.cut = () => false
    net.fact(9, [member])
    await net.start(who)
    await net.run(60_000, () => signedTwice(net, who).length > 0)
    expect(signedTwice(net, who).length).toBeGreaterThan(0)
    net.close()
  })

  it('says nothing after a start until enough others told what they have of it, and names those it waits for', async () => {
    const net = new Net([1, 1, 1, 1]), member = net.members[0]!
    for (const i of [0, 1]) await net.start(i)
    net.fact(1)
    await net.run(600_000)
    // One of three needed is missing, however long it takes
    expect(member.driver!.status()).toMatchObject({ phase: 'silent', waiting: { state: 'asking', answered: 2, needed: 3, silent: [keys[2]!.key, keys[3]!.key] } })
    expect(net.sent.filter(s => s.frame[0]! < 4)).toEqual([])
    await net.start(2)
    await net.run(120_000, net.settledBy(1, net.members.slice(0, 3)))
    expect(net.members.slice(0, 3).map(m => m.chain.height)).toEqual([1, 1, 1])
    net.close()
  })

  it('without its journal it votes again behind an entry of its own, and not before', async () => {
    const net = new Net([1, 1, 1, 1]), member = net.members[0]!
    for (const m of net.members) await net.start(m.index)
    net.fact(1); await net.run(10_000, net.settledBy(1))
    // Nobody hears what it said about the second batch
    const said = net.sent.length
    net.cut = (a, b) => (a === 0 || b === 0) && net.sent.slice(said).some(s => s.from === 0 && s.frame[0]! < 4)
    net.fact(2)
    await net.run(0)
    member.driver!.close()
    Object.assign(member, { store: new MemoryBytesStore() })
    const before = net.sent.length
    net.fact(9, [member])
    // Alone with one other nothing settles, and it says why
    for (const m of net.members.slice(2)) m.driver!.close()
    for (const m of net.members) if (m.chain.height > 1) { m.chain = member.chain; m.settled.length = member.settled.length }
    net.cut = () => false
    const again = await net.start(0, { create: 'lost' })
    await net.run(60_000)
    expect(again.status()).toMatchObject({ phase: 'silent', waiting: { state: 'journal-lost', until: 'next-batch' } })
    expect(net.sent.slice(before).filter(s => s.from === 0 && s.frame[0]! < 4)).toEqual([])
    for (const i of [2, 3]) await net.start(i, {})
    net.fact(9)
    await net.run(600_000, () => member.settled.length > 1 && member.settled.some(b => b.height > 1))
    for (let n = 10; n < 14; n++) { net.fact(n); await net.run(60_000, net.settledBy(net.members[1]!.chain.height + 1)) }
    expect(votedAfter(net, member, before)).toBe(true)
    for (const m of net.members) expect(signedTwice(net, m.index)).toEqual([])
    net.close()
  })

  it('knows an old copy of its journal by its own messages, which the others show it', async () => {
    const net = new Net([1, 1, 1, 1]), member = net.members[0]!
    for (const m of net.members) await net.start(m.index)
    net.fact(1); await net.run(10_000, net.settledBy(1))
    member.driver!.close()
    const copy = new MemoryBytesStore()
    for (const key of await member.store.keys('')) await copy.put(key, (await member.store.get(key))!)
    await net.start(0, {})
    // Two of the others can't judge the next batch, so it stays open until one comes that they can
    net.fact(2, net.members.slice(0, 2))
    await net.run(30_000)
    expect(net.sent.some(s => s.from === 0 && s.frame[0]! < 4 && new DataView(s.frame.buffer, s.frame.byteOffset).getUint32(33, true) === 2)).toBe(true)
    member.driver!.close()
    Object.assign(member, { store: copy })
    const before = net.sent.length
    const again = await net.start(0, {})
    await net.run(30_000, () => again.status().waiting?.state === 'journal-lost')
    expect(again.status().waiting).toEqual({ state: 'journal-lost', until: 'next-batch' })
    net.fact(2)
    await net.run(600_000, net.settledBy(2))
    for (let n = 10; n < 14; n++) { net.fact(n); await net.run(60_000, net.settledBy(net.members[1]!.chain.height + 1)) }
    expect(votedAfter(net, member, before)).toBe(true)
    for (const m of net.members) expect(signedTwice(net, m.index)).toEqual([])
    net.close()
  })

  it('tells every member once too many journals are lost for a batch, and whose', async () => {
    const net = new Net([1, 1, 1, 1])
    for (const m of net.members) await net.start(m.index)
    net.fact(1, net.members.slice(0, 2))
    await net.run(10)
    for (const m of net.members.slice(0, 2)) {
      m.driver!.close()
      Object.assign(m, { store: new MemoryBytesStore() })
      await net.start(m.index, { create: 'lost' })
    }
    net.fact(1)
    await net.run(60_000)
    for (const m of net.members) {
      expect(m.driver!.status().waiting).toMatchObject({ state: 'needs-step', needed: 3 })
      expect([...(m.driver!.status().waiting as unknown as { readonly lost: readonly string[] }).lost].sort()).toEqual([keys[0]!.key, keys[1]!.key].sort())
    }
    expect(net.members.map(m => m.chain.height)).toEqual([0, 0, 0, 0])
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
      for (const m of net.members) await net.start(m.index)
      const driver = net.members[0]!.driver!, sent = () => net.sent.filter(s => s.from === 0).length
      store.left = writes
      // The others lack the fact, so the batch stays open
      net.fact(1, [net.members[0]!])
      await net.run(10_000, () => driver.status().phase === 'failed')
      expect(driver.status().phase, `after ${writes} writes`).toBe('failed')
      const before = sent()
      store.left = Number.POSITIVE_INFINITY
      await net.run(60_000)
      expect(sent()).toBe(before)
      const again = await net.start(0, {})
      await net.run(10_000)
      expect(again.status().phase).toBe('deciding')
      expect(signedTwice(net, 0)).toEqual([])
      net.close()
    }
  })

  it('gives no vote for a height it has left, whatever its host says', async () => {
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
    const vote = (digest: string | null) => prevoteOf(net, 3, digest)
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

  it('keeps nothing of what a member says a second time, nor of a proposal out of turn, and hands neither on', async () => {
    const net = new Net([1, 1, 1, 1]), [target, , later, liar] = inTurn(net).map(i => net.members[i]!) as [Member, Member, Member, Member]
    await net.start(target.index)
    net.fact(1, [target])
    await net.quiet()
    const batch = batchOver(target.chain, { atMs: 1_000_000, ids: [factId(1)] }), first = prevoteOf(net, liar.index, null)
    const proposal: Omit<BatchMessage, 'signature'> = { kind: 'proposal', height: 1, round: 0, member: liar.index, answer: sequenceBatchDigest(LOG, DOMAIN, batch), backed: null, batch }
    target.driver!.receive(first, liar.index)
    for (let n = 1; n <= 20; n++) target.driver!.receive(prevoteOf(net, liar.index, factId(n)), liar.index)
    target.driver!.receive(encodeBatchMessage(net.committee, signBatchMessage(net.committee, keys[liar.index]!.signingSeed, proposal)), liar.index)
    await target.driver!.settled()
    expect(target.equivocations).toHaveLength(1)
    // It gets everything the other holds
    await net.start(later.index)
    net.fact(1, [later])
    await net.run(10_000)
    const handedOn = net.sent.filter(s => s.from === target.index && s.frame[0]! < 4 && new DataView(s.frame.buffer, s.frame.byteOffset).getUint32(45, true) === liar.index)
    expect([...new Set(handedOn.map(s => bytesToHex(s.frame)))]).toEqual([bytesToHex(first)])
    net.close()
  })

  it('settles though a member helped two to lock on a batch, told the third something else, and says nothing more', async () => {
    const net = new Net([1, 1, 1, 1]), [first, second, third, liar] = inTurn(net).map(i => net.members[i]!) as [Member, Member, Member, Member], live = [first, second, third]
    for (const m of live) await net.start(m.index)
    // The third can't judge the first batch in time
    net.fact(1, [first, second])
    const batch = batchOver(first.chain, { atMs: 1_000_000, ids: [factId(1)] })
    third.driver!.receive(prevoteOf(net, liar.index, 'f'.repeat(64)), liar.index)
    for (const m of [first, second]) m.driver!.receive(prevoteOf(net, liar.index, sequenceBatchDigest(LOG, DOMAIN, batch)), liar.index)
    await net.run(10_000)
    expect(live.map(m => m.chain.height)).toEqual([0, 0, 0])
    net.fact(1, live)
    await net.run(120_000, net.settledBy(1, live))
    expect(live.map(m => m.settled[0])).toEqual([batch, batch, batch])
    expect(third.equivocations).toHaveLength(1)
    net.close()
  })

  it.each([4, 7])('settles within one turn of %i proposers though a liar tells each member something else in every step, and frames were lost', async size => {
    for (let seed = 1; seed <= 6; seed++) {
      const net = new Net(Array.from({ length: size }, () => 1)), liar = seed % size, live = net.members.filter(m => m.index !== liar), random = lottery(seed)
      for (const m of live) await net.start(m.index)
      let lossy = true, highest = 0
      net.cut = () => lossy && random() < 0.4
      for (const n of [1, 2]) net.fact(n, live)
      const chain = live[0]!.chain, batches = [[1], [2], [1, 2]].map(ids => batchOver(chain, { atMs: 1_000_000, ids: ids.map(factId) }))
      const told = new Set<string>()
      const lie = () => {
        for (const { from, frame } of net.sent) {
          const read = from === liar || frame[0]! > 3 ? null : decodeBatchFrame(frame, net.committee, size, LOG, DOMAIN)
          if (read === null || !('signed' in read)) continue
          const { round, batch } = read.signed
          highest = Math.max(highest, round)
          if (batch !== null && !batches.some(b => sequenceBatchDigest(LOG, DOMAIN, b) === read.signed.answer)) batches.push(batch)
          for (const { index } of live) for (const kind of ['proposal', 'prevote', 'precommit'] as const) {
            if (told.has(`${round}/${index}/${kind}`)) continue
            told.add(`${round}/${index}/${kind}`)
            const said = batches[Math.floor(random() * batches.length)]!, none = kind !== 'proposal' && random() < 0.3
            const word: Omit<BatchMessage, 'signature'> = { kind, height: 1, round, member: liar, answer: none ? null : sequenceBatchDigest(LOG, DOMAIN, said), backed: null, batch: kind === 'proposal' ? said : null }
            net.frames.push({ from: liar, to: index, frame: encodeBatchMessage(net.committee, signBatchMessage(net.committee, keys[liar]!.signingSeed, word)) })
          }
        }
        net.sent.length = 0
        return net.settledBy(1, live)()
      }
      await net.run(5_000, lie)
      lossy = false
      const atHeal = highest
      // Whoever missed one gets it from the others, as in a log
      for (const m of live) for (const c of m.certificates) for (const other of live) net.settle(other, c)
      await net.run(600_000, lie)
      expect(live.map(m => m.chain.height), `seed ${seed}`).toEqual(live.map(() => 1))
      expect(new Set(live.map(m => m.chain.head)).size).toBe(1)
      expect(Math.max(...live.flatMap(m => m.certificates.map(c => new DataView(c.proof.buffer, c.proof.byteOffset).getUint32(0, true)))), `seed ${seed}`).toBeLessThanOrEqual(atHeal + size)
      expect(await verified(net, live[0]!.certificates[0]!)).toBe(true)
      net.close()
    }
  })

  it('waits for a batch whose facts it lacks, and votes once they come', async () => {
    const net = new Net([1, 1, 1, 1]), [first, second, third, away] = inTurn(net).map(i => net.members[i]!) as [Member, Member, Member, Member], live = [first, second, third]
    for (const m of net.members) await net.start(m.index)
    net.cut = (a, b) => a === away.index || b === away.index
    // Two of the three that can talk lack the fact: no quorum
    net.fact(1, [first])
    await net.quiet()
    expect(second.driver!.status().phase).toBe('deciding')
    expect(second.chain.height).toBe(0)
    net.fact(1, live)
    await net.run(60_000, net.settledBy(1, live))
    expect(live.map(m => m.chain.height)).toEqual([1, 1, 1])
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
