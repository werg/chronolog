import { beforeAll, describe, expect, it } from 'vitest'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { BatchVoter } from './batch-voter.js'
import { batchOver, Network, type Driver, type Kind } from './committee-network.fixture.js'
import { CrashCommittee } from './crash-committee.js'
import { ByteReader } from './finality-call.js'
import { loadCommitteeEngine } from './native.js'
import type { SequenceCommitteeHost } from './sequence-committee.js'
import { bftPolicy, crashQuorumPolicy, type SequenceCommitteeOptions } from './settled-sequence.js'

/**
 * A change of the authority that comes while a batch without it is on its way (docs/SOVEREIGN_DOMAINS.md §3). Who knows of it doesn't vote for such a
 * batch, until enough were for it: some members hold to it then, and a height where the others refuse it would never end.
 */

let engines: Readonly<Record<'bft-qc' | 'crash-quorum', ProtocolEngineFactory>>
beforeAll(async () => { engines = { 'bft-qc': await loadCommitteeEngine('bft-qc'), 'crash-quorum': await loadCommitteeEngine('crash-quorum') } })

/** `host` for a member that knows of the change while `knows` says so: its batches name authority time 2 with it and 1 without. */
const aware = (host: SequenceCommitteeHost, knows: () => boolean): SequenceCommitteeHost => ({
  ...host,
  propose: async chain => { const b = await host.propose(chain); return b === null || b === 'app-state' ? b : batchOver(chain, { atMs: b.atMs, ids: b.ids, authorityMs: knows() ? 2 : 1 }) },
  validate: (b, _chain, stands) => !knows() || b.authorityMs >= 2 || stands ? 'valid' : 'wait',
})
/** Kind, round and answer of a signed message of a `bft-qc` committee. */
const read = (frame: Uint8Array) => {
  const kind = frame[0]!, tail = new ByteReader(frame.slice(49 + 3309))
  return { kind, round: new DataView(frame.buffer, frame.byteOffset).getUint32(41, true), answer: kind === 2 || kind === 3 ? (tail.u8() === 1 ? tail.id() : null) : null }
}

describe('a change that comes while a batch without it is voted on', () => {
  it.each([[2, 3], [1, 3], [3, 0]])('bft-qc: member %i knew of it, member %i is silent after its first vote, the others hold to the batch: the height ends', async (holder, silent) => {
    const knows = [false, false, false, false]
    let net!: Network<Driver>
    const kind: Kind<Driver> = { policy: bftPolicy, engine: () => engines['bft-qc'], open: (o: SequenceCommitteeOptions) => {
      const i = net.members.findIndex(m => m.driver === null)
      return BatchVoter.open({ ...o, host: aware(o.host, () => knows[i]!) })
    } }
    net = new Network(kind, [1, 1, 1, 1])
    for (const m of net.members) await net.start(m.index)
    knows[holder] = true
    const others = [0, 1, 2, 3].filter(i => i !== holder && i !== silent)
    // What it says in the first round goes to the other two, and nothing after
    const push = net.frames.push.bind(net.frames)
    net.frames.push = (...frames) => push(...frames.filter(f => f.from !== silent || (f.frame[0]! <= 2 && read(f.frame).round === 0))
      .map(f => f.from === silent ? { ...f, from: f.to === others[0] ? others[1]! : others[0]! } : f))
    net.cut = from => from === silent
    net.fact(1)
    await net.run(60_000, () => others.every(i => net.sent.some(s => s.from === i && s.frame[0] === 3 && read(s.frame).answer !== null)))
    for (const i of others) knows[i] = true
    for (const m of net.members) m.driver?.poke()
    const honest = net.members.filter(m => m.index !== silent), from = net.clock.time
    await net.run(600_000, net.settledBy(1, honest))
    expect(honest.map(m => m.chain.height)).toEqual([1, 1, 1])
    expect(net.clock.time - from).toBeLessThan(120_000)
    net.close()
  }, 120_000)

  it.each([false, true])('crash-quorum: it comes to the others before they sign; the member who signed is alone with it (one away: %s)', async away => {
    const knows = [false, false, false]
    let net!: Network<Driver>
    const kind: Kind<Driver> = { policy: crashQuorumPolicy, engine: () => engines['crash-quorum'], open: (o: SequenceCommitteeOptions) => {
      const i = net.members.findIndex(m => m.driver === null)
      return CrashCommittee.open({ ...o, host: aware(o.host, () => knows[i]!) })
    } }
    net = new Network(kind, [1, 1, 1])
    for (const m of net.members) await net.start(m.index)
    net.fact(1)
    let signer = -1
    const push = net.frames.push.bind(net.frames)
    net.frames.push = (...frames) => {
      for (const f of frames) if (f.frame[0] === 2 && signer < 0) { signer = f.from; for (const i of [0, 1, 2]) if (i !== signer) knows[i] = true }
      return push(...frames)
    }
    await net.run(60_000, () => signer >= 0)
    knows[signer] = true
    const gone = away ? [0, 1, 2].find(i => i !== signer)! : -1
    net.cut = (a, b) => a === gone || b === gone
    const live = net.members.filter(m => m.index !== gone), from = net.clock.time
    await net.run(600_000, net.settledBy(1, live))
    expect(live.map(m => m.chain.height)).toEqual(live.map(() => 1))
    expect(net.clock.time - from).toBeLessThan(120_000)
    net.close()
  }, 120_000)
})
