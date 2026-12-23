import { beforeAll, describe, expect, it } from 'vitest'
import type { ProtocolEngineFactory } from '@chronolog/materializer/protocol-engine'
import { DOMAIN, LOG, Network, stateAt, stateNamed, verified, type Driver, type Kind } from './committee-network.fixture.js'
import { CrashCommittee } from './crash-committee.js'
import { SEQUENCE_PROGRAM } from './finality-sequence.js'
import { prepareProgram } from './finality-runtime.js'
import { loadCommitteeEngine } from './native.js'
import { SequenceCommittee } from './sequence-committee.js'
import { bftPolicy, certificateSigners, crashQuorumPolicy, sequenceBatchDigest, sequenceMembers, type SequencePolicyOptions } from './settled-sequence.js'

/**
 * A committee whose batches name the application's state before them (docs/CONSENSUS_ENGINES.md): a
 * member votes only for its own state, one that does not know it yet waits, and neither holds up the
 * rest. The same for both drivers.
 */

const engines = new Map<string, ProtocolEngineFactory>()
beforeAll(async () => {
  for (const kind of ['bft-qc', 'crash-quorum'] as const) engines.set(kind, await loadCommitteeEngine(kind))
  await prepareProgram(SEQUENCE_PROGRAM, undefined)
})
const BFT: Kind<Driver> = { policy: bftPolicy, open: o => SequenceCommittee.open(o), engine: () => engines.get('bft-qc')! }
const RAFT: Kind<Driver> = { policy: crashQuorumPolicy, open: o => CrashCommittee.open(o), engine: () => engines.get('crash-quorum')! }
const OTHER = 'f'.repeat(64)
const FORMAT = 'test/state/v1'
const named = (root: string | null) => ({ ...stateNamed('', FORMAT), root })

/** `size` members, one of which the committee can do without. */
async function committee(kind: Kind<Driver>, size: number, options: SequencePolicyOptions = { stateBefore: FORMAT }): Promise<Network<Driver>> {
  const net = new Network(kind, Array.from({ length: size }, () => 1), options)
  for (const m of net.members) await net.start(m.index)
  return net
}
const heights = (net: Network<Driver>) => net.members.map(m => m.chain.height)
/** No member's signature stands under a batch naming another state than its own. */
const signedOwnStateOnly = (net: Network<Driver>) => {
  for (const m of net.members) for (const c of m.certificates) for (const key of certificateSigners(net.policy, c.proof)) {
    const signer = net.members[sequenceMembers(net.policy).findIndex(x => x.key === key)]!
    expect(c.batch.stateBefore).toEqual(named(signer.appState(c.batch.height - 1)))
  }
}

describe.each([['bft-qc', BFT, 4], ['crash-quorum', RAFT, 3]] as const)('application state in a %s committee', (_name, kind, size) => {
  it('is named by every batch and passes the pinned verifier; without the policy none names it', async () => {
    const net = await committee(kind, size)
    for (let n = 1; n <= 3; n++) { net.fact(n); await net.run(10_000, net.settledBy(n)) }
    expect(heights(net)).toEqual(net.members.map(() => 3))
    expect(net.members[0]!.settled.map(b => b.stateBefore)).toEqual([0, 1, 2].map(h => named(stateAt(h))))
    for (const c of net.members[0]!.certificates) expect(await verified(net, c)).toBe(true)
    for (const m of net.members) expect(m.driver!.status().appState).toEqual({ known: true, mismatch: null })
    net.close()
    const plain = await committee(kind, size, {})
    plain.fact(1); await plain.run(10_000, plain.settledBy(1))
    expect(plain.members[0]!.settled[0]!.stateBefore).toBeUndefined()
    expect(plain.members[0]!.driver!.status().appState).toBeNull()
    plain.close()
  })

  it.each([0, 1, 2])('gets no vote from a member with another state (member %i), which shows it, follows the rest and votes again once it agrees', async odd => {
    const net = await committee(kind, size), wrong = net.members[odd]!
    wrong.appState = height => height === 1 ? OTHER : stateAt(height)
    for (let n = 1; n <= 3; n++) { net.fact(n); await net.run(300_000, net.settledBy(n)) }
    expect(heights(net)).toEqual(net.members.map(() => 3))
    expect(net.members.map(m => m.chain.head)).toEqual(net.members.map(() => net.members[0]!.chain.head))
    expect(net.members[0]!.settled.map(b => b.stateBefore)).toEqual([0, 1, 2].map(h => named(stateAt(h))))
    signedOwnStateOnly(net)
    expect(wrong.driver!.status().appState).toEqual({ known: true, mismatch: { height: 2, own: OTHER, proposed: stateAt(1) } })
    net.close()
  })

  it('waits for a state that is not known yet, is not held up by one member, and goes on when it is told or looks again', async () => {
    const net = await committee(kind, size), late = net.members[size - 1]!
    late.appState = () => null
    net.fact(1); await net.run(300_000, net.settledBy(1))
    expect(heights(net)).toEqual(net.members.map(() => 1))
    signedOwnStateOnly(net)
    expect(late.driver!.status().appState).toEqual({ known: false, mismatch: null })
    // Now nobody knows it: nobody proposes, and nobody gives up
    for (const m of net.members) m.appState = () => null
    net.fact(2)
    await net.run(60_000)
    expect(heights(net)).toEqual(net.members.map(() => 1))
    for (const m of net.members) expect(m.driver!.status()).toMatchObject({ error: null, appState: { known: false } })
    // Known again, and no driver is told: each looks by itself
    for (const m of net.members) m.appState = stateAt
    await net.run(300_000, net.settledBy(2))
    expect(net.members[0]!.settled[1]!.stateBefore).toEqual(named(stateAt(1)))
    net.close()
  })

  it('stands still, for all to see, while no quorum agrees, and never settles two states', async () => {
    const net = await committee(kind, size)
    for (const m of net.members) m.appState = () => m.index.toString(16).repeat(64)
    net.fact(1)
    await net.run(60_000)
    expect(heights(net)).toEqual(net.members.map(() => 0))
    expect(net.members.filter(m => m.driver!.status().appState!.mismatch !== null).length).toBeGreaterThanOrEqual(size - 1)
    // Rounds go on, so a BFT committee settles once its members agree. A crash-tolerant member commits
    // to one batch a height, and each has now signed its own: governance has to name where to go on.
    for (const m of net.members) m.appState = stateAt
    await net.run(kind === BFT ? 600_000 : 30_000, net.settledBy(1))
    expect(heights(net)).toEqual(net.members.map(() => kind === BFT ? 1 : 0))
    expect(new Set(net.members.flatMap(m => m.certificates.map(c => sequenceBatchDigest(LOG, DOMAIN, c.batch)))).size).toBe(kind === BFT ? 1 : 0)
    net.close()
  })

  it('is judged again by a member that starts in the middle of a height, which keeps what it signed', async () => {
    const net = await committee(kind, size), m = net.members[0]!
    net.fact(1); await net.run(10_000, net.settledBy(1))
    // Every member decides height 2 alone, then the first comes back without its state
    net.cut = () => true
    net.fact(2)
    await net.run(3_000)
    m.driver!.close()
    m.appState = () => null
    await net.start(0, {})
    net.cut = () => false
    await net.run(300_000, net.settledBy(2))
    expect(heights(net)).toEqual(net.members.map(() => 2))
    expect(m.settled[1]!.stateBefore).toEqual(named(stateAt(1)))
    m.appState = stateAt
    m.driver!.poke()
    net.fact(3); await net.run(300_000, net.settledBy(3))
    expect(heights(net)).toEqual(net.members.map(() => 3))
    net.close()
  })
})
