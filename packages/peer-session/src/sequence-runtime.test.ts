import { bytesToHex, sha256Sync, utf8, NO_STEP, sameStep, type StepName } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync, signMLDSA65Sync } from '@chronolog/crypto'
import { pinnedWasmCounters } from '@chronolog/materializer/pinned-wasm'
import { describe, expect, it } from 'vitest'
import type { VerifierHeldFact } from './finality-call.js'
import { prepareProgram } from './finality-runtime.js'
import { SEQUENCE_PROGRAM } from './finality-sequence.js'
import { SequenceRuntime, sequenceViolation, type SequenceBinding, type SequenceInput, type SettledBatch } from './sequence-runtime.js'
import {
  bftPolicy, bftVoteMessage, crashCommitMessage, crashQuorumPolicy, encodeQuorumProof, sequenceBatchDigest, sequenceCommitteeId, sequenceGenesis, sequencePolicyProblem, sequenceQuorum, sequencerPolicy,
  signSequencerCertificate, type SequenceBatch, type SequenceCertificate, type SequencePolicy,
} from './settled-sequence.js'

/**
 * The `settled-sequence` lane's runtime over the pinned verifier (docs/SOVEREIGN_DOMAINS.md §2, §3):
 * which certificates settle, in what order, what the guard refuses, and what stops a chain.
 */

const LOG = bytesToHex(sha256Sync(utf8('sequence-runtime-log')))
const DOMAIN = 'trades'
const id = (n: number) => n.toString(16).padStart(64, '0')
const fact = (n: number, t: number, aliases: readonly string[] = []): VerifierHeldFact => ({ id: id(n), t, aliases: [id(n), ...aliases] })
const keyAt = (n: number) => {
  const secretKey = sha256Sync(utf8(`sequence-member-${n}`))
  return { secretKey, hex: bytesToHex(mldsa65PublicKeyFromSeedSync(secretKey)) }
}
const keys = Array.from({ length: 5 }, (_, i) => keyAt(i))
const [alice, bob] = keys as [typeof keys[0], typeof keys[0]]
const binding = (policy: SequencePolicy, from = 0, step = NO_STEP): SequenceBinding => ({ from, policy, program: SEQUENCE_PROGRAM, step })
const whole = (...bindings: SequenceBinding[]): SequenceInput['segment'] => ({ from: Number.NEGATIVE_INFINITY, until: Number.POSITIVE_INFINITY, bindings })
const digestOf = (batch: SequenceBatch, domain = DOMAIN) => sequenceBatchDigest(LOG, domain, batch)
const genesis = sequenceGenesis(LOG, DOMAIN)

/** Batches of one chain, each over the one before. */
function chainOf(batches: readonly (Pick<SequenceBatch, 'atMs' | 'authorityMs' | 'ids'> & Partial<SequenceBatch>)[], start = { height: 0, head: genesis.head }): SequenceBatch[] {
  let { height, head } = start
  return batches.map(b => {
    const batch = { height: ++height, prev: head, step: NO_STEP, programs: id(0xc0de), ...b }
    head = digestOf(batch)
    return batch
  })
}
const sign = (key: typeof alice, batch: SequenceBatch, domain = DOMAIN) => signSequencerCertificate({ signingSeed: key.secretKey }, LOG, domain, batch)

async function runtime(options: Partial<ConstructorParameters<typeof SequenceRuntime>[0]> = {}): Promise<SequenceRuntime> {
  await prepareProgram(SEQUENCE_PROGRAM, undefined)
  return new SequenceRuntime({ logId: LOG, ...options })
}

const WINDOW = 100
const solo = binding(sequencerPolicy(alice.hex, { windowMs: WINDOW }))

describe('a sequencer orders a domain', () => {
  it('settles each batch in the certificate’s order, not author time, and never settles a fact twice', async () => {
    const r = await runtime()
    const [one, two] = chainOf([
      { atMs: 1000, authorityMs: 1000, ids: [id(2), id(1)] },
      // Names a fact settled already: skipped
      { atMs: 1010, authorityMs: 1010, ids: [id(1), id(3)] },
    ])
    for (const b of [two!, one!]) expect(await r.take(sign(alice, b), [solo])).toBe('added')
    const held = [fact(1, 950), fact(2, 990), fact(3, 940), fact(4, 1005)]
    const record = r.evaluate(DOMAIN, { segment: whole(solo), held, ceiling: 2000 })
    expect(record.order).toEqual([id(2), id(1), id(3)])
    expect(record.chain).toMatchObject({ height: 2, head: digestOf(two!), atMs: 1010, authorityMs: 1010, floorMs: 910 })
    expect([...record.refused]).toEqual([])
    expect(record.waiting).toEqual({ kind: 'certificate' })
    expect(r.reports()).toEqual([])
  })

  it('refuses a fact dated before the window, named or not, whenever it comes, and takes one that is newer than the authority’s cut', async () => {
    const r = await runtime()
    const [one] = chainOf([{ atMs: 1000, authorityMs: 980, ids: [id(1), id(2), id(3)] }])
    await r.take(sign(alice, one!), [solo])
    const input = { segment: whole(solo), ceiling: 2000 }
    const record = r.evaluate(DOMAIN, { ...input, held: [fact(1, 899), fact(2, 900), fact(3, 981), fact(4, 10)] })
    expect(record.order).toEqual([id(2), id(3)])
    expect([...record.refused].sort()).toEqual([id(1), id(4)])
    // It comes after its window closed: refused with no new certificate
    const later = r.evaluate(DOMAIN, { ...input, held: [fact(1, 899), fact(2, 900), fact(3, 981), fact(4, 10), fact(5, 899), fact(6, 900)] })
    expect([...later.refused].sort()).toEqual([id(1), id(4), id(5)])
    expect(later.chain.height).toBe(1)
  })

  it('waits for the authority domain to be final through the batch, and for every fact it names', async () => {
    const r = await runtime()
    const [one] = chainOf([{ atMs: 1000, authorityMs: 1000, ids: [id(1), id(2)] }])
    await r.take(sign(alice, one!), [solo])
    const held = [fact(1, 950)]
    expect(r.evaluate(DOMAIN, { segment: whole(solo), held, ceiling: 999 })).toMatchObject({ order: [], waiting: { kind: 'authority', throughMs: 1000 } })
    expect(r.evaluate(DOMAIN, { segment: whole(solo), held, ceiling: 1000 })).toMatchObject({ order: [], waiting: { kind: 'facts', missing: [id(2)] } })
    // Known by another id (a private domain's envelope): held
    expect(r.evaluate(DOMAIN, { segment: whole(solo), held: [...held, fact(9, 960, [id(2)])], ceiling: 1000 }).order).toEqual([id(1), id(9)])
  })

  it('goes on past an entry that is no fact for anyone (withdrawn, or junk no key opens)', async () => {
    const r = await runtime()
    const [one] = chainOf([{ atMs: 1000, authorityMs: 1000, ids: [id(7), id(1)] }])
    await r.take(sign(alice, one!), [solo])
    const input = { segment: whole(solo), held: [fact(1, 950)], ceiling: 1000 }
    expect(r.evaluate(DOMAIN, input).waiting).toEqual({ kind: 'facts', missing: [id(7)] })
    expect(r.evaluate(DOMAIN, { ...input, isVoid: x => x === id(7) })).toMatchObject({ order: [id(1)], chain: { height: 1 } })
  })

  it('takes no certificate another key, domain or log signed, nor one changed after it was signed', async () => {
    const r = await runtime()
    const [one] = chainOf([{ atMs: 1000, authorityMs: 1000, ids: [id(1)] }])
    expect(await r.take(sign(bob, one!), [solo])).toBe('unjudged')
    expect(await r.take({ ...sign(alice, one!, 'other'), domain: DOMAIN }, [solo])).toBe('unjudged')
    expect(await r.take({ ...sign(alice, one!), batch: { ...one!, atMs: 1001 } }, [solo])).toBe('unjudged')
    expect(await r.take({ ...sign(alice, one!), logId: id(7) }, [solo])).toBe('invalid')
    expect(await r.take({ ...sign(alice, one!), batch: { ...one!, ids: [id(1), id(1)] } }, [solo])).toBe('invalid')
    expect(r.certificates(DOMAIN)).toEqual([])
    expect(r.evaluate(DOMAIN, { segment: whole(solo), held: [fact(1, 950)], ceiling: 2000 }).chain.height).toBe(0)
  })

  it('goes on after a restart from the batches the store kept, asking the verifier about none of them again', async () => {
    const settled: SettledBatch[] = []
    const r = await runtime({ onSettled: (_, b) => settled.push(b) })
    const batches = chainOf([{ atMs: 1000, authorityMs: 1000, ids: [id(2), id(1)] }, { atMs: 1100, authorityMs: 1100, ids: [id(3)] }])
    const held = [fact(1, 990), fact(2, 995), fact(3, 1050)]
    for (const b of batches) await r.take(sign(alice, b), [solo])
    const before = r.evaluate(DOMAIN, { segment: whole(solo), held, ceiling: 2000 })
    const again = await runtime()
    for (const c of r.certificates(DOMAIN)) again.restoreCertificate(c, r.validUnder(c))
    again.restore(DOMAIN, settled)
    const calls = pinnedWasmCounters.verifierCalls
    const after = again.evaluate(DOMAIN, { segment: whole(solo), held, ceiling: 2000 })
    expect(pinnedWasmCounters.verifierCalls - calls).toBe(0)
    expect(after).toMatchObject({ chain: before.chain, order: before.order })
  })
})

describe('a contradicted chain', () => {
  const held = [fact(1, 990), fact(2, 995), fact(3, 1000)]
  it('settles neither of two batches at one height, keeps what it settled, and shows both as evidence', async () => {
    const r = await runtime()
    const [one, two] = chainOf([{ atMs: 1000, authorityMs: 1000, ids: [id(1)] }, { atMs: 1010, authorityMs: 1010, ids: [id(2)] }])
    const other: SequenceBatch = { ...two!, ids: [id(3)] }
    await r.take(sign(alice, one!), [solo])
    await r.take(sign(alice, two!), [solo])
    expect(await r.take(sign(alice, other), [solo])).toBe('conflict')
    const record = r.evaluate(DOMAIN, { segment: whole(solo), held, ceiling: 2000 })
    expect(record).toMatchObject({ order: [id(1)], chain: { height: 1 }, waiting: { kind: 'conflict' } })
    expect(record.conflicts.map(c => [c.height, digestOf(c.a.batch), digestOf(c.b.batch)])).toEqual([[2, digestOf(two!), digestOf(other)]])
  })

  it('never reorders a settled height, and stops at a batch over another history', async () => {
    const r = await runtime()
    const [one, two] = chainOf([{ atMs: 1000, authorityMs: 1000, ids: [id(1)] }, { atMs: 1010, authorityMs: 1010, ids: [id(2)] }])
    await r.take(sign(alice, one!), [solo])
    r.evaluate(DOMAIN, { segment: whole(solo), held, ceiling: 2000 })
    const [, foreign] = chainOf([{ atMs: 1000, authorityMs: 1000, ids: [id(3)] }, { atMs: 1010, authorityMs: 1010, ids: [id(1)] }])
    await r.take(sign(alice, foreign!), [solo])
    const record = r.evaluate(DOMAIN, { segment: whole(solo), held, ceiling: 2000 })
    expect(record).toMatchObject({ order: [id(1)], chain: { height: 1, head: digestOf(one!) }, waiting: { kind: 'conflict' } })
    expect(two!.prev).toBe(digestOf(one!))
  })

  it('goes on after the next step, from the batch its first one names', async () => {
    const r = await runtime(), step: StepName = { number: 1, hash: id(66) }
    const [one, two] = chainOf([{ atMs: 1000, authorityMs: 1000, ids: [id(1)] }, { atMs: 1010, authorityMs: 1010, ids: [id(2)] }])
    const other: SequenceBatch = { ...two!, ids: [id(3)] }
    for (const b of [one!, two!, other]) await r.take(sign(alice, b), [solo])
    r.evaluate(DOMAIN, { segment: whole(solo), held, ceiling: 2000 })
    const next = binding(sequencerPolicy(bob.hex, { windowMs: WINDOW }), 1501, step)
    const [mine] = chainOf([{ atMs: 1600, authorityMs: 1600, ids: [id(4)], step }], { height: 1, head: digestOf(one!) })
    const segment = whole(solo, next)
    await r.take(sign(bob, mine!), segment.bindings)
    // Not before the authority domain is final through the step
    expect(r.evaluate(DOMAIN, { segment, held, ceiling: 1499 }).waiting).toEqual({ kind: 'conflict' })
    const record = r.evaluate(DOMAIN, { segment, held: [...held, fact(4, 1550)], ceiling: 1600 })
    expect(record).toMatchObject({ order: [id(1), id(4)], chain: { height: 2, head: digestOf(mine!) } })
    // A replica that settled past that batch cannot go back: it stops and says where
    const ahead = await runtime()
    for (const b of [one!, two!]) await ahead.take(sign(alice, b), [solo])
    expect(ahead.evaluate(DOMAIN, { segment: whole(solo), held, ceiling: 1499 }).chain.height).toBe(2)
    await ahead.take(sign(bob, mine!), segment.bindings)
    expect(ahead.evaluate(DOMAIN, { segment, held, ceiling: 1600 })).toMatchObject({ chain: { height: 2 }, waiting: { kind: 'back', height: 1 } })
  })
})

describe('a step', () => {
  const step: StepName = { number: 1, hash: id(66) }, other: StepName = { number: 1, hash: id(67) }
  const held = [fact(1, 990), fact(2, 995), fact(3, 1000)]
  const [one, two] = chainOf([{ atMs: 1000, authorityMs: 1000, ids: [id(1)] }, { atMs: 1010, authorityMs: 1010, ids: [id(2)] }])
  const [after] = chainOf([{ atMs: 1600, authorityMs: 1600, ids: [id(3)], step }], { height: 1, head: digestOf(one!) })
  const next = binding(sequencerPolicy(bob.hex, { windowMs: 1000 }), 1501, step)

  it('is unknown to a replica that was not told: it says so, goes on with what it knows, and takes the batch once it is told', async () => {
    const r = await runtime(), segment = whole(solo)
    for (const [key, b] of [[alice, one!], [bob, after!]] as const) await r.take(sign(key, b), [solo])
    expect(r.evaluate(DOMAIN, { segment, held, ceiling: 1600 })).toMatchObject({ order: [id(1)], waiting: { kind: 'step', step } })
    // Whoever made that batch up holds nobody up
    const forged = await runtime()
    for (const [key, b] of [[alice, one!], [bob, after!], [alice, two!]] as const) await forged.take(sign(key, b), [solo])
    expect(forged.evaluate(DOMAIN, { segment, held, ceiling: 1600 }).order).toEqual([id(1), id(2)])
    expect((await r.rejudge(DOMAIN, [solo, next])).map(c => c.batch)).toEqual([after])
    expect(r.evaluate(DOMAIN, { segment: whole(solo, next), held, ceiling: 1600 })).toMatchObject({ order: [id(1), id(3)], waiting: { kind: 'certificate' } })
  })

  it('is unknown too where the replica holds another one in its place', async () => {
    const r = await runtime(), mine = binding(sequencerPolicy(bob.hex, { windowMs: 1000 }), 1501, other), segment = whole(solo, mine)
    await r.take(sign(alice, one!), [solo, mine])
    r.evaluate(DOMAIN, { segment, held, ceiling: 1499 })
    expect(await r.take(sign(bob, after!), [solo, mine])).toBe('unjudged')
    expect(r.evaluate(DOMAIN, { segment, held, ceiling: 1600 })).toMatchObject({ order: [id(1)], waiting: { kind: 'step', step } })
    // The same key makes the same height again under the step held here: one of the two settles, and none proves a lie
    const again = { ...after!, step: other }
    expect(await r.take(sign(bob, again), [solo, mine])).toBe('added')
    expect(r.evaluate(DOMAIN, { segment, held, ceiling: 1600 })).toMatchObject({ order: [id(1), id(3)], conflicts: [] })
  })

  it('puts an end to every batch under an earlier one', async () => {
    const r = await runtime(), stale = { ...after!, step: NO_STEP }
    await r.take(sign(alice, one!), [solo, next])
    r.evaluate(DOMAIN, { segment: whole(solo, next), held, ceiling: 1499 })
    expect(await r.take(sign(bob, stale), [solo, next])).toBe('unjudged')
    expect(r.evaluate(DOMAIN, { segment: whole(solo, next), held, ceiling: 1600 })).toMatchObject({ order: [id(1)], waiting: { kind: 'certificate' } })
  })

  it('begins with one batch: until it comes nothing settles, then all that leads to it', async () => {
    const r = await runtime(), segment = whole(solo, next)
    for (const b of [one!, two!]) await r.take(sign(alice, b), segment.bindings)
    // Who orders from now on takes in what it was shown, and is to go on from there
    const own = await runtime()
    for (const b of [one!, two!]) await own.take(sign(alice, b), segment.bindings)
    expect(own.evaluate(DOMAIN, { segment, held, ceiling: 1600, certifies: p => p === next.policy })).toMatchObject({ order: [id(1), id(2)], begun: false, active: next })
    expect(r.evaluate(DOMAIN, { segment, held, ceiling: 1600 })).toMatchObject({ order: [], begun: false, active: next, waiting: { kind: 'certificate' } })
    const [first] = chainOf([{ atMs: 1600, authorityMs: 1600, ids: [id(3)], step }], { height: 2, head: digestOf(two!) })
    await r.take(sign(bob, first!), segment.bindings)
    expect(r.evaluate(DOMAIN, { segment, held, ceiling: 1600 })).toMatchObject({ order: [id(1), id(2), id(3)], begun: true })
    // One without the batches that lead to its first one waits for them
    const gap = await runtime()
    for (const [key, b] of [[alice, one!], [bob, first!]] as const) await gap.take(sign(key, b), segment.bindings)
    expect(gap.evaluate(DOMAIN, { segment, held, ceiling: 1600 })).toMatchObject({ order: [], waiting: { kind: 'certificate' } })
  })

  it('has one first batch: whoever goes on from two is proven to lie, whichever comes first', async () => {
    const segment = whole(solo, next), [later] = chainOf([{ atMs: 1700, authorityMs: 1700, ids: [], step }], { height: 2, head: digestOf(two!) })
    const all = [[alice, one!], [alice, two!], [bob, after!], [bob, later!]] as const
    for (const order of [all, [...all].reverse()]) {
      const r = await runtime()
      for (const [key, b] of order) await r.take(sign(key, b), segment.bindings)
      const record = r.evaluate(DOMAIN, { segment, held, ceiling: 1700 })
      expect(record).toMatchObject({ waiting: { kind: 'conflict' }, conflicts: [{ height: 2, a: { batch: after }, b: { batch: later } }] })
    }
  })

  it('that keeps the orderer needs a first batch too, and the next one names it alone', async () => {
    const same = binding(solo.policy, 1501, step), segment = whole(solo, same), r = await runtime()
    const [first] = chainOf([{ atMs: 1600, authorityMs: 1600, ids: [], step }], { height: 2, head: digestOf(two!) })
    for (const b of [one!, two!, first!]) await r.take(sign(alice, b), segment.bindings)
    expect(r.evaluate(DOMAIN, { segment, held, ceiling: 1600 })).toMatchObject({ order: [id(1), id(2)], chain: { height: 3 }, conflicts: [] })
    const [stale] = chainOf([{ atMs: 1700, authorityMs: 1700, ids: [] }], { height: 3, head: digestOf(first!) })
    await r.take(sign(alice, stale!), segment.bindings)
    expect(r.evaluate(DOMAIN, { segment, held, ceiling: 1700 }).chain.height).toBe(3)
  })

  it('may have a lower number than one known here, after a replica went over from a longer chain: its batch waits for the facts', async () => {
    const third: StepName = { number: 3, hash: id(68) }, r = await runtime()
    const mine = binding(sequencerPolicy(bob.hex, { windowMs: 1000 }), 1501, third)
    await r.take(sign(alice, one!), [solo, mine])
    expect(await r.take(sign(bob, after!), [solo, mine])).toBe('unjudged')
    expect((await r.rejudge(DOMAIN, [solo, next])).map(c => c.batch)).toEqual([after])
    expect(r.evaluate(DOMAIN, { segment: whole(solo, next), held, ceiling: 1600 }).order).toEqual([id(1), id(3)])
  })
})

describe('two replicas on two chains', () => {
  const step: StepName = { number: 1, hash: id(66) }
  const blank = (from: number, to: number) => Array.from({ length: to - from + 1 }, (_, i) => ({ atMs: 1000 + 10 * (from + i), authorityMs: 1000 + 10 * (from + i), ids: [] as string[] }))
  const old = chainOf(blank(1, 40))
  const next = binding(sequencerPolicy(bob.hex, { windowMs: 1000 }), 1501, step), segment = whole(solo, next)
  const later = chainOf(blank(1, 50).map(b => ({ ...b, atMs: b.atMs + 1000, authorityMs: b.authorityMs + 1000, step })), { height: 6, head: digestOf(old[5]!) })
  const endOf = (b: SequenceBatch) => ({ height: b.height, head: digestOf(b) })
  const holding = async (...batches: SequenceBatch[]) => {
    const r = await runtime()
    for (const b of batches) await r.take(sign(sameStep(b.step, step) ? bob : alice, b), segment.bindings)
    // It settles the first chain, and then hears of the step
    for (const ceiling of [1499, 5000]) r.evaluate(DOMAIN, { segment, held: [], ceiling })
    return r
  }

  it('find where they part in few asks, and stop asking then', async () => {
    const r = await holding(...old), s = await holding(...old.slice(0, 6), ...later)
    const tip = s.reach(DOMAIN)
    expect(tip).toEqual(endOf(later[49]!))
    const asks: number[] = []
    for (let asked: number | null = r.reach(DOMAIN).height; asked !== null; asked = r.lacks(DOMAIN, tip, asked)) {
      asks.push(asked)
      for (const { certificate } of s.after(DOMAIN, r.settledAt(DOMAIN, asked))) await r.take(certificate, segment.bindings)
    }
    expect(asks).toEqual([40, 6])
    expect(r.evaluate(DOMAIN, { segment, held: [], ceiling: 5000 }).waiting).toEqual({ kind: 'back', height: 6 })
    // A batch nobody hands out is asked for once
    expect(r.lacks(DOMAIN, { height: 90, head: id(5) }, 89)).toBe(null)
    expect(r.lacks(DOMAIN, { height: 20, head: id(5) }, 40)).toBe(19)
    expect(r.lacks(DOMAIN, endOf(old[20]!), 40)).toBe(null)
  })

  it('know from where the other lacks the chain that counts', async () => {
    const s = await holding(...old.slice(0, 20), ...later.slice(0, 5))
    // Behind on the same chain, past its end, on it whole
    expect(s.owes(DOMAIN, null)).toBe(0)
    expect(s.owes(DOMAIN, endOf(old[3]!))).toBe(4)
    expect(s.owes(DOMAIN, endOf(later[2]!))).toBe(9)
    expect(s.owes(DOMAIN, endOf(later[4]!))).toBe(null)
    expect(s.owes(DOMAIN, endOf(later[9]!))).toBe(null)
    // On the one before the step, however long that is
    expect(s.owes(DOMAIN, endOf(old[19]!))).toBe(6)
    expect(s.chain(DOMAIN, 6).map(c => c.certificate.batch.height)).toEqual([7, 8, 9, 10, 11])
    expect(s.chain(DOMAIN, 0)).toHaveLength(11)
    // Without a step: the longer one has it all
    const alone = await runtime()
    for (const b of old.slice(0, 20)) await alone.take(sign(alice, b), [solo])
    alone.evaluate(DOMAIN, { segment: whole(solo), held: [], ceiling: 5000 })
    expect([alone.owes(DOMAIN, endOf(old[30]!)), alone.owes(DOMAIN, endOf(old[10]!))]).toEqual([null, 11])
  })
})

describe('rotations at a cut', () => {
  it('judges from the height after the batch whose authority cut includes the rotation', async () => {
    const r = await runtime()
    const next = binding(sequencerPolicy(bob.hex, { windowMs: WINDOW }), 1006)
    const segment = whole(solo, next)
    const [one, two, three] = chainOf([
      { atMs: 1000, authorityMs: 1000, ids: [id(1)] },
      { atMs: 1010, authorityMs: 1005, ids: [id(2)] },
      { atMs: 1020, authorityMs: 1015, ids: [id(3)] },
    ])
    const held = [fact(1, 990), fact(2, 995), fact(3, 1000)]
    // The old sequencer still certifies height 2, whose cut takes the rotation in; not height 3
    for (const [key, b] of [[alice, one!], [alice, two!], [alice, three!]] as const) await r.take(sign(key, b), segment.bindings)
    expect(r.evaluate(DOMAIN, { segment, held, ceiling: 2000 })).toMatchObject({ order: [id(1), id(2)], waiting: { kind: 'certificate' }, active: { from: 1006 } })
    expect(await r.take(sign(bob, three!), segment.bindings)).toBe('known')
    const fresh = await runtime()
    for (const [key, b] of [[alice, one!], [alice, two!], [bob, three!]] as const) await fresh.take(sign(key, b), segment.bindings)
    expect(fresh.evaluate(DOMAIN, { segment, held, ceiling: 2000 }).order).toEqual([id(1), id(2), id(3)])
  })

  it('takes a batch that goes by an authority from after its own time, and none after it that goes by an earlier one', async () => {
    const r = await runtime(), [one, two] = chainOf([{ atMs: 1000, authorityMs: 1500, ids: [id(1)] }, { atMs: 1010, authorityMs: 1499, ids: [id(2)] }])
    const segment = whole(solo), held = [fact(1, 990), fact(2, 995)]
    for (const b of [one!, two!]) await r.take(sign(alice, b), segment.bindings)
    expect(r.evaluate(DOMAIN, { segment, held, ceiling: 1499 })).toMatchObject({ order: [], waiting: { kind: 'authority', throughMs: 1500 } })
    expect(r.evaluate(DOMAIN, { segment, held, ceiling: 2000 })).toMatchObject({ order: [id(1)], chain: { height: 1, atMs: 1000, authorityMs: 1500 } })
  })

  it('never lowers the floor: a wider window opens no fact an earlier batch closed', async () => {
    const wide = binding(sequencerPolicy(alice.hex, { windowMs: 1000 }), 1001)
    const segment = whole(solo, wide)
    const [one, two] = chainOf([{ atMs: 1000, authorityMs: 1000, ids: [] }, { atMs: 1010, authorityMs: 1010, ids: [id(1), id(2)] }])
    const early = await runtime(), late = await runtime()
    for (const r of [early, late]) for (const b of [one!, two!]) await r.take(sign(alice, b), segment.bindings)
    // One replica holds the late fact when height 1 settles, the other only learns of it with height 2
    const [old, ok] = [fact(1, 850), fact(2, 950)]
    early.evaluate(DOMAIN, { segment, held: [old], ceiling: 1000 })
    const a = early.evaluate(DOMAIN, { segment, held: [old, ok], ceiling: 2000 })
    const b = late.evaluate(DOMAIN, { segment, held: [old, ok], ceiling: 2000 })
    for (const r of [a, b]) {
      expect(r.order).toEqual([id(2)])
      expect([...r.refused]).toEqual([id(1)])
      expect(r.chain.floorMs).toBe(900)
    }
  })

  it('ends with the batch whose cut passes the lane’s last author time: what it left out is refused, later facts are its own only where it names them', async () => {
    const r = await runtime()
    const segment = { from: 500, until: 1005, bindings: [solo] }
    const [one, two] = chainOf([{ atMs: 1010, authorityMs: 1008, ids: [id(1), id(3)] }, { atMs: 1020, authorityMs: 1020, ids: [id(2)] }])
    for (const b of [one!, two!]) await r.take(sign(alice, b), [solo])
    const record = r.evaluate(DOMAIN, { segment, held: [fact(1, 1000), fact(2, 1001), fact(3, 1007)], ceiling: 2000 })
    expect(record).toMatchObject({ order: [id(1), id(3)], chain: { height: 1 }, waiting: { kind: 'closed' } })
    expect([...record.refused]).toEqual([id(2)])
    expect([...record.ends]).toEqual([[1005, 2]])
    // Back on the lane later: heights go on over the same chain, under the new segment's own binding
    const again = binding(sequencerPolicy(bob.hex, { windowMs: WINDOW }), 1500)
    const later = { from: 1500, until: Number.POSITIVE_INFINITY, bindings: [again] }
    const [three] = chainOf([{ atMs: 1600, authorityMs: 1600, ids: [id(4)] }], { height: 1, head: digestOf(one!) })
    await r.take(sign(bob, three!), [solo, again])
    const held = [fact(1, 1000), fact(2, 1001), fact(3, 1007), fact(4, 1550)]
    r.evaluate(DOMAIN, { segment, held, ceiling: 2000 })
    expect(r.evaluate(DOMAIN, { segment: later, held, ceiling: 2000 })).toMatchObject({ order: [id(1), id(3), id(4)], chain: { height: 2 }, waiting: { kind: 'certificate' } })
  })
})

describe('committees', () => {
  const batch = chainOf([{ atMs: 1000, authorityMs: 1000, ids: [id(1)] }])[0]!
  const held = [fact(1, 990)]
  const certificate = (kind: 'bft-qc' | 'crash-quorum', policy: SequencePolicy, signers: readonly number[], options: { round?: number; signed?: number; domain?: string; epoch?: number; of?: SequenceBatch; type?: 'prevote' | 'precommit' } = {}): SequenceCertificate => {
    const of = options.of ?? batch, digest = digestOf(of)
    const committee = sequenceCommitteeId(LOG, options.domain ?? DOMAIN, policy, NO_STEP, options.epoch ?? 0)
    const message = kind === 'crash-quorum' ? crashCommitMessage(committee, digest)
      : bftVoteMessage(committee, { type: options.type ?? 'precommit', height: of.height, round: options.signed ?? options.round ?? 0, digest })
    return { v: 1, logId: LOG, domain: DOMAIN, batch: of, proof: encodeQuorumProof(kind, signers.map(member => ({ member, signature: signMLDSA65Sync(keys[member]!.secretKey, message) })), options.round ?? 0) }
  }
  const settles = async (policy: SequencePolicy, c: SequenceCertificate): Promise<boolean> => {
    const r = await runtime()
    const b = binding(policy)
    await r.take(c, [b])
    return r.evaluate(DOMAIN, { segment: whole(b), held, ceiling: 2000 }).chain.height === 1
  }

  it('bft-qc settles on more than two thirds of the weight, precommitted for this batch, height, round, domain and binding', async () => {
    const four = bftPolicy(keys.slice(0, 4).map(k => k.hex))
    expect(sequenceQuorum(four)).toBe(3)
    expect(await settles(four, certificate('bft-qc', four, [0, 1, 3], { round: 2 }))).toBe(true)
    expect(await settles(four, certificate('bft-qc', four, [0, 1]))).toBe(false)
    expect(await settles(four, certificate('bft-qc', four, [0, 1, 2], { round: 1, signed: 0 }))).toBe(false)
    expect(await settles(four, certificate('bft-qc', four, [0, 1, 2], { type: 'prevote' }))).toBe(false)
    expect(await settles(four, certificate('bft-qc', four, [0, 1, 2], { domain: 'other' }))).toBe(false)
    expect(await settles(four, certificate('bft-qc', four, [0, 1, 2], { epoch: 5 }))).toBe(false)
    // One member twice is one vote
    const twice = certificate('bft-qc', four, [0, 1, 1])
    expect(await settles(four, twice)).toBe(false)
  })

  it('weighs the members: one of weight 4 among 7 cannot certify without a second', async () => {
    const weighted = bftPolicy([{ key: keys[0]!.hex, weight: 4 }, keys[1]!.hex, keys[2]!.hex, keys[3]!.hex])
    expect(sequenceQuorum(weighted)).toBe(5)
    expect(await settles(weighted, certificate('bft-qc', weighted, [0]))).toBe(false)
    expect(await settles(weighted, certificate('bft-qc', weighted, [0, 2]))).toBe(true)
    expect(await settles(weighted, certificate('bft-qc', weighted, [1, 2, 3]))).toBe(false)
  })

  it('crash-quorum settles on a majority of the nodes', async () => {
    const three = crashQuorumPolicy(keys.slice(0, 3).map(k => k.hex))
    expect(await settles(three, certificate('crash-quorum', three, [0, 2]))).toBe(true)
    expect(await settles(three, certificate('crash-quorum', three, [1]))).toBe(false)
    // A crash commit is no BFT vote, nor the other way round
    const bft = bftPolicy(keys.slice(0, 3).map(k => k.hex))
    expect(await settles(bft, certificate('crash-quorum', three, [0, 1, 2]))).toBe(false)
  })

  it('names the members two conflicting certificates share', async () => {
    const four = bftPolicy(keys.slice(0, 4).map(k => k.hex))
    const b = binding(four)
    const r = await runtime()
    await r.take(certificate('bft-qc', four, [0, 1, 2]), [b])
    r.evaluate(DOMAIN, { segment: whole(b), held, ceiling: 2000 })
    await r.take(certificate('bft-qc', four, [1, 2, 3], { of: { ...batch, ids: [] } }), [b])
    const record = r.evaluate(DOMAIN, { segment: whole(b), held, ceiling: 2000 })
    expect(record).toMatchObject({ chain: { height: 1 }, order: [id(1)], waiting: { kind: 'conflict' } })
    expect(record.conflicts[0]!.signers).toEqual([keys[1]!.hex, keys[2]!.hex])
  })

  it('checks a committee of 100 within the budget', async () => {
    const many = Array.from({ length: 100 }, (_, i) => keys[i] ?? keyAt(i))
    const policy = bftPolicy(many.map(k => k.hex))
    const committee = sequenceCommitteeId(LOG, DOMAIN, policy, NO_STEP, 0)
    const message = bftVoteMessage(committee, { type: 'precommit', height: 1, round: 0, digest: digestOf(batch) })
    const proof = encodeQuorumProof('bft-qc', many.slice(0, sequenceQuorum(policy)).map((k, member) => ({ member, signature: signMLDSA65Sync(k.secretKey, message) })))
    expect(await settles(policy, { v: 1, logId: LOG, domain: DOMAIN, batch, proof })).toBe(true)
  })
})

describe('the guard', () => {
  const [batch] = chainOf([{ atMs: 1000, authorityMs: 1000, ids: [id(1), id(2), id(3)] }])
  const certificate = sign(alice, batch!), digest = digestOf(batch!)
  const asked = { certificate, digest, named: [id(1), id(2), id(3)], proposal: new Map([[id(1), 950], [id(2), 960], [id(4), 10]]) }
  const chain = { height: 1, head: digest, atMs: 1000, authorityMs: 1000, floorMs: 900, stateKey: 0 }
  it('passes what the batch says, and refuses every other answer by its rule', () => {
    expect(sequenceViolation(genesis, { chain, order: [id(1), id(2)], refused: [id(4)] }, asked)).toBeNull()
    expect(sequenceViolation(genesis, { chain: genesis, order: [], refused: [id(4)] }, asked)).toBeNull()
    const rule = (d: Parameters<typeof sequenceViolation>[1], before = genesis, a: Parameters<typeof sequenceViolation>[2] = asked) => sequenceViolation(before, d, a)?.rule
    expect(rule({ chain: { ...chain, height: 2 }, order: [], refused: [] })).toBe('height')
    expect(rule({ chain, order: [], refused: [] }, { ...chain, height: 5 })).toBe('height')
    expect(rule({ chain, order: [], refused: [] }, genesis, { ...asked, certificate: null })).toBe('height')
    expect(rule({ chain: genesis, order: [id(1)], refused: [] })).toBe('height')
    expect(rule({ chain: { ...chain, head: id(9) }, order: [], refused: [] })).toBe('chain')
    expect(rule({ chain: { ...genesis, head: id(9) }, order: [], refused: [] })).toBe('chain')
    expect(rule({ chain: { ...genesis, floorMs: 5 }, order: [], refused: [] })).toBe('chain')
    expect(rule({ chain, order: [id(2), id(1)], refused: [] })).toBe('order')
    expect(rule({ chain, order: [id(1), id(1)], refused: [] })).toBe('order')
    expect(rule({ chain, order: [id(4)], refused: [] })).toBe('order')
    // A batch that is the one asked about, over a chain already past its times or its floor
    for (const past of [{ atMs: 1001 }, { authorityMs: 1001 }, { floorMs: 901 }]) expect(rule({ chain, order: [], refused: [] }, { ...genesis, ...past })).toBe('chain')
    expect(rule({ chain: { ...chain, floorMs: 955 }, order: [id(1)], refused: [] })).toBe('order')
    expect(rule({ chain, order: [id(3)], refused: [] })).toBe('decided-changed')
    expect(rule({ chain, order: [id(1)], refused: [id(1)] })).toBe('decided-changed')
    expect(rule({ chain, order: [id(8)], refused: [] })).toBe('not-held')
    expect(rule({ chain, order: [], refused: [id(8)] })).toBe('not-held')
    expect(rule({ chain, order: [id(1)], refused: [] }, genesis, { ...asked, proposal: new Map([[id(1), 1001]]) })).toBe('order')
  })
})

describe('policies', () => {
  it('have one encoding each', () => {
    expect(bftPolicy([{ key: alice.hex, weight: 1 }])).toEqual(bftPolicy([alice.hex]))
    const ok = sequencerPolicy(alice.hex)
    expect(sequencePolicyProblem(ok)).toBeNull()
    expect(sequencePolicyProblem({ ...ok, members: [alice.hex, bob.hex] })).toMatch('one key')
    expect(sequencePolicyProblem({ ...ok, extra: 1 })).toMatch('malformed')
    expect(sequencePolicyProblem({ ...ok, windowMs: -1 })).toMatch('windowMs')
    expect(() => bftPolicy([alice.hex, alice.hex])).toThrow('distinct')
  })
})
