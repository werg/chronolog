import { NO_STEP, type StepName } from '@chronolog/canonical'
import { expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { finalityBinding } from './domain-records.js'
import { createLog, createLogIdentity, LogService } from './log-session.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { stepFacts, withPasskey } from './ordering-step.fixture.js'
import { packCertificate, sequenceBatchDigest, sequenceGenesis, sequencerPolicy, signSequencerCertificate, type SequenceBatch, type SequenceCertificate } from './settled-sequence.js'
import { handIn } from './entries.fixture.js'

/** What a service keeps of batches that contradict one another, or that a step of the log leaves behind. */

const T0 = 1_800_000_000_000, POLICY = { windowMs: 1_000, intervalMs: 0 } as const

async function service() {
  let now = T0
  const [owner, first, second] = [createLogIdentity(), createLogIdentity(), createLogIdentity()]
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => now, autoVote: false })
  const { logId } = await createLog(host, {
    creator: owner, creatorAccountId: 'owner', signers: withPasskey(owner),
    domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'], finality: sequencerPolicy(orderingKeyOf(first).publicKeyHex, POLICY) }],
  })
  const chain = (by: typeof owner, heights: number, from: { height: number; head: string }, step: StepName = NO_STEP, salt = 0): SequenceCertificate[] => {
    let { height, head } = from
    // A step's first batch goes by the authority as of the step at least
    const since = step === NO_STEP ? T0 : now
    return Array.from({ length: heights }, () => {
      const batch: SequenceBatch = { height: ++height, prev: head, step, programs: '0'.repeat(64), atMs: since + 10 * height + salt, authorityMs: since + 10 * height, ids: [] }
      head = sequenceBatchDigest(logId, 'notes', batch)
      return signSequencerCertificate(orderingKeyOf(by), logId, 'notes', batch)
    })
  }
  const end = (c: SequenceCertificate) => ({ height: c.batch.height, head: sequenceBatchDigest(logId, 'notes', c.batch) })
  const put = async (...certificates: SequenceCertificate[]) => {
    const { accepted, lacks, rejected } = await host.putCertificates(logId, 'notes', certificates.map(packCertificate))
    return { accepted, lacks, rejected: rejected.map(r => r.reason) }
  }
  const page = (height: number) => host.certificatesAfter(logId, 'notes', height)
  /** The owner's keys name `by`; returns the step. */
  const step = async (by: typeof owner): Promise<StepName> => {
    now += 10_000
    const last = (await host.authorityRegisters(logId)).signers.step
    for (const fact of stepFacts(logId, owner, last, { notes: finalityBinding(sequencerPolicy(orderingKeyOf(by).publicKeyHex, POLICY)) }, now)) {
      const res = await handIn(host, logId, { domain: 'authority', ...fact })
      if (!res.ok) throw new Error(res.code)
    }
    const { number, hash } = (await host.authorityRegisters(logId)).signers.step
    return { number, hash }
  }
  return { logId, first, second, chain, end, put, page, step, genesis: sequenceGenesis(logId, 'notes') }
}

it('names the end of the chain under the last step, however far an earlier one went on', async () => {
  const { first, second, chain, end, put, page, step, genesis } = await service()
  expect(await page(0)).toEqual({ certificates: [], evidence: [], more: false, tip: null, wants: [] })
  const old = chain(first, 6, genesis)
  expect(await put(...old)).toEqual({ accepted: 6, lacks: null, rejected: [] })
  expect((await page(4)).tip).toEqual(end(old[5]!))
  const under = await step(second)
  // The old orderer goes on after the step
  const [seventh] = chain(first, 1, end(old[5]!))
  expect(await put(seventh!)).toMatchObject({ accepted: 1 })
  expect((await page(4)).tip).toEqual(end(seventh!))
  const next = chain(second, 2, end(old[2]!), under)
  expect(await put(...next)).toEqual({ accepted: 2, lacks: null, rejected: [] })
  const { tip, evidence, certificates } = await page(3)
  expect(tip).toEqual(end(next[1]!))
  // Batches of two steps at one height contradict nothing
  expect(evidence).toEqual([])
  expect(certificates.map(c => [c.height, c.step.number]).sort()).toEqual([[4, 0], [4, 1], [5, 0], [5, 1], [6, 0], [7, 0]])
  const [eighth] = chain(first, 1, end(seventh!))
  await put(eighth!)
  expect((await page(3)).tip).toEqual(end(next[1]!))
})

it('takes the next step’s batch at a height where the one before was contradicted', async () => {
  const { first, second, chain, end, put, page, step, genesis } = await service()
  const [one] = chain(first, 1, genesis), two = [1, 2, 3].map(salt => chain(first, 1, end(one!), NO_STEP, salt)[0]!)
  await put(one!)
  expect(await put(...two)).toEqual({ accepted: 2, lacks: null, rejected: ['CERTIFICATE_HEIGHT_FULL'] })
  expect((await page(9)).evidence).toHaveLength(2)
  const [next] = chain(second, 1, end(one!), await step(second))
  expect(await put(next!)).toEqual({ accepted: 1, lacks: null, rejected: [] })
  expect((await page(1)).tip).toEqual(end(next!))
})

it('hands out both first batches of an orderer that goes on from two', async () => {
  for (const turned of [false, true]) {
    const { first, second, chain, end, put, page, step, genesis } = await service()
    const old = chain(first, 5, genesis), under = await step(second)
    const [a, b] = [chain(second, 1, end(old[1]!), under)[0]!, chain(second, 1, end(old[4]!), under)[0]!]
    // Whether the batches below come first or last
    if (turned) {
      expect(await put(b, a)).toMatchObject({ lacks: 2 })
      await put(...old)
    } else {
      await put(...old)
      expect(await put(a, b)).toMatchObject({ lacks: null })
    }
    expect((await page(9)).evidence.map(c => c.height).sort()).toEqual([3, 6])
  }
})

it('says which batch it lacks below those it is given', async () => {
  const { first, chain, put, page, genesis } = await service()
  const old = chain(first, 6, genesis)
  expect(await put(...old.slice(4))).toEqual({ accepted: 2, lacks: 4, rejected: [] })
  expect(await put(...old.slice(0, 4))).toEqual({ accepted: 4, lacks: null, rejected: [] })
  expect((await page(5)).tip!.height).toBe(6)
})
