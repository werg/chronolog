import { give } from './entries.fixture.js'
import { describe, expect, it } from 'vitest'
import { bytesToHex, NO_STEP, sha256Sync, utf8 } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { ProtocolStepJournal } from '@chronolog/materializer/protocol-step-journal'
import { MemoryBytesStore } from '@chronolog/records'
import { AUTHORITY_DOMAIN, admitAs } from './datalog-authority.js'
import { finalityBinding } from './domain-records.js'
import type { SettlementPolicy } from './log-anchors.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import type { OrderingKey } from './log-session-identity.js'
import { buildLogGenesis, createLogIdentity, LogSession } from './log-session.js'
import type { DomainLogGenesis } from './log-session-types.js'
import { nameOrderers, withPasskey } from './ordering-step.fixture.js'
import { sequencerPolicy } from './settled-sequence.js'

/**
 * A sequencer whose host keeps a journal of what its key signed (`LogSessionOptions.signing`):
 * whatever happens to the process, its stores or its key, no height gets a second batch from it.
 */

const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const SLACK = 200
const POLICY = { signers: { roles: ['owner'] }, slackMs: SLACK, intervalMs: 0 } as const satisfies SettlementPolicy
const TIMING = { windowMs: 1_000, intervalMs: 0, quietMs: 0 } as const
type Identity = ReturnType<typeof createLogIdentity>
interface Clock { t: number }
/** All that a host has to hand over: the two fields, and nothing else an identity has. */
const orderingKeyOf = ({ publicKeyHex, signingSeed }: Identity): OrderingKey => ({ publicKeyHex, signingSeed })
type Start = { create?: true | 'lost'; fromLog?: true }

const session = (genesis: DomainLogGenesis, identity: Identity, clock: Clock, extra: { store?: MemoryBytesStore; orderingKey?: OrderingKey; signing?: ProtocolStepJournal } = {}) => ({
  logId: genesis.logId, genesis, identity, domains: genesis.domains, programs: [LIST], gatherMs: 0,
  initialBindings: [{ domain: 'notes', topic: 'list', programHash: LIST.hash, initialState: [] }], now: () => clock.t, ...extra,
})
const write = (s: LogSession, text: string) => s.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input: text })
const settled = (s: LogSession): unknown[] => s.finalCommands('notes', { limit: 1000 }).map(c => (c.parts[0] as { input: unknown }).input)
const batches = (s: LogSession) => s.sequenceCertificates('notes').map(c => c.batch)

async function journalOf(store: MemoryBytesStore, logId: string, signer: Identity, start: Start = {}): Promise<ProtocolStepJournal> {
  return ProtocolStepJournal.open({ store, logId, signer: signer.publicKeyHex, owner: 'test', ...start })
}
async function copied(from: MemoryBytesStore): Promise<MemoryBytesStore> {
  const to = new MemoryBytesStore()
  for (const key of await from.keys('')) await to.put(key, (await from.get(key))!)
  return to
}

/** An owner who writes, and what a sequencer's machine keeps. `machine` is that machine's process, started anew each time. */
async function ordered() {
  const clock = { t: 1_000_000 }, owner = createLogIdentity(), device = createLogIdentity(), sequencer = createLogIdentity()
  const { genesis, entries: facts } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', signers: withPasskey(owner), createdAtMs: clock.t, finality: POLICY,
    domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'], finality: sequencerPolicy(sequencer.publicKeyHex, TIMING) },
      { domain: 'other', isDefaultDomain: false, topics: ['else'], finality: sequencerPolicy(createLogIdentity().publicKeyHex, TIMING) }],
    initialAuthority: [...admitAs(device.publicKeyHex, 'reader')],
  })
  const a = new LogSession(session(genesis, owner, clock))
  await give(a, AUTHORITY_DOMAIN, facts)
  clock.t += 10
  const disk = new MemoryBytesStore(), signed = new MemoryBytesStore()
  const machine = async (start: Start = {}, on = { disk, signed }) => {
    const signing = await journalOf(on.signed, genesis.logId, sequencer, start)
    const q = await LogSession.open(session(genesis, device, clock, { store: on.disk, orderingKey: orderingKeyOf(sequencer), signing }))
    return { q, signing }
  }
  /** Everything is in the sequencer's hands, and its next batch is due. */
  const due = async (...sessions: LogSession[]): Promise<void> => {
    clock.t += SLACK + 10
    await a.publishVotes()
    for (const s of sessions) await reconcilePeerSessions(a, s)
  }
  return { clock, genesis, sequencer, a, disk, signed, machine, due }
}

describe('a sequencer with a journal of what it signed', () => {
  it('gives the same bytes again after it was killed between writing and sending, and goes on from there', async () => {
    const { a, machine, due } = await ordered()
    const { q, signing } = await machine({ create: true })
    await write(a, 'one')
    await due(q)
    const sign = signing.sign.bind(signing)
    let written: Uint8Array | null = null
    signing.sign = async (place, make) => { written = (await sign(place, make)).bytes; throw new Error('killed') }
    await expect(q.publishBatches()).rejects.toThrow('killed')
    expect(batches(q)).toEqual([])
    // What comes in while it is down is not in the batch it had signed
    await write(a, 'two')
    const { q: again, signing: opened } = await machine()
    await due(again)
    const [given] = await again.publishBatches()
    expect(given!.batch.height).toBe(1)
    expect((await opened.last('notes', 'batch'))!.bytes).toEqual(written)
    expect(given!.batch.ids).toHaveLength(1)
    await due(again)
    await again.publishBatches()
    await reconcilePeerSessions(a, again)
    expect(settled(a)).toEqual(['one', 'two'])
    expect(batches(a)).toEqual(batches(again))
  }, 120_000)

  it('signs nothing while a write to the journal may or may not have happened, until it is opened again', async () => {
    const { a, signed, machine, due } = await ordered()
    const { q } = await machine({ create: true })
    await write(a, 'one')
    await due(q)
    const put = signed.conditionalBatch.bind(signed)
    signed.conditionalBatch = async (...args) => { await put(...args); throw new Error('disk gone') }
    await expect(q.publishBatches()).rejects.toThrow('disk gone')
    signed.conditionalBatch = put
    await expect(q.publishBatches()).rejects.toThrow('CONSENSUS_JOURNAL_RECOVERY_REQUIRED')
    expect(batches(q)).toEqual([])
    const { q: again } = await machine()
    await due(again)
    await again.publishBatches()
    expect(batches(again)).toHaveLength(1)
  }, 120_000)

  it('goes on after a restart from its own disk alone', async () => {
    const { a, machine, due } = await ordered()
    let { q } = await machine({ create: true })
    for (const text of ['one', 'two', 'three']) {
      await write(a, text)
      await due(q)
      await q.publishBatches()
      await q.close()
      ;({ q } = await machine())
    }
    expect(settled(q)).toEqual(['one', 'two', 'three'])
    expect(batches(q).map(b => b.height)).toEqual([1, 2, 3])
  }, 120_000)

  it('refuses with a journal that is a copy from before, and with none, as soon as the log shows more', async () => {
    const { a, disk, signed, machine, due } = await ordered()
    const { q } = await machine({ create: true })
    await write(a, 'one')
    await due(q)
    await q.publishBatches()
    const old = { disk: await copied(disk), signed: await copied(signed) }
    await write(a, 'two')
    await due(q)
    await q.publishBatches()
    await write(a, 'three')
    await due(q)
    const { q: copy } = await machine({}, old)
    await due(copy)
    await expect(copy.publishBatches()).rejects.toThrow('CONSENSUS_JOURNAL_BEHIND')
    const { q: empty } = await machine({ create: true }, { disk: new MemoryBytesStore(), signed: new MemoryBytesStore() })
    await due(empty)
    await expect(empty.publishBatches()).rejects.toThrow('CONSENSUS_JOURNAL_BEHIND')
    expect(batches(empty)).toHaveLength(2)
    // Whoever knows that the log holds everything the key signed says so once
    const { q: taken } = await machine({ create: true, fromLog: true }, { disk: new MemoryBytesStore(), signed: new MemoryBytesStore() })
    await due(taken)
    await taken.publishBatches()
    expect(batches(taken).map(b => b.height)).toEqual([1, 2, 3])
  }, 120_000)

  it('stops when the log holds something else at its height than it signed', async () => {
    const { a, disk, signed, machine, due } = await ordered()
    const { q } = await machine({ create: true })
    await due(q)
    const twin = { disk: await copied(disk), signed: await copied(signed) }
    await write(a, 'one')
    await due(q)
    await q.publishBatches()
    const { q: other, signing } = await machine({}, twin)
    // The twin signed for the same height before it heard of the first one's
    await signing.sign({ domain: 'notes', kind: 'batch', step: NO_STEP, n: 1 }, () => ({ id: 'ab'.repeat(32), bytes: Uint8Array.of(1) }))
    await due(q)
    await reconcilePeerSessions(a, q)
    await due(other)
    await expect(other.publishBatches()).rejects.toThrow('CONSENSUS_SIGNED_ELSEWHERE')
    await expect(other.publishBatches()).rejects.toThrow('CONSENSUS_SIGNED_ELSEWHERE')
  }, 120_000)

  it('signs nothing once another process has opened its journal', async () => {
    const { a, machine, due } = await ordered()
    const { q } = await machine({ create: true })
    await write(a, 'one')
    await due(q)
    const { q: second } = await machine()
    await expect(q.publishBatches()).rejects.toThrow('CONSENSUS_FENCED')
    expect(batches(q)).toEqual([])
    await due(second)
    await second.publishBatches()
    expect(batches(second)).toHaveLength(1)
  }, 120_000)

  it('takes a domain over from another sequencer with a new journal', async () => {
    const { a, clock, genesis, machine, due } = await ordered()
    const { q } = await machine({ create: true })
    await write(a, 'one')
    await due(q)
    await q.publishBatches()
    await reconcilePeerSessions(a, q)
    const machineKey = createLogIdentity(), next = createLogIdentity(), store = new MemoryBytesStore()
    const r = await LogSession.open(session(genesis, machineKey, clock, { store: new MemoryBytesStore(), orderingKey: orderingKeyOf(next), signing: await journalOf(store, genesis.logId, next, { create: true }) }))
    await nameOrderers(a, { notes: finalityBinding(sequencerPolicy(next.publicKeyHex, TIMING)) }, clock.t, admitAs(machineKey.publicKeyHex, 'reader'))
    const rounds = async (n: number) => {
      for (let i = 0; i < n; i++) {
        await due(q, r)
        for (const s of [q, r]) { await s.publishBatches(); await reconcilePeerSessions(a, s) }
      }
    }
    // The old one closes the time up to the change
    await rounds(3)
    await write(a, 'two')
    await rounds(2)
    expect(settled(a)).toEqual(['one', 'two'])
    expect(await (await journalOf(store, genesis.logId, next)).last('notes', 'batch')).toMatchObject({ n: batches(a).at(-1)!.height })
  }, 120_000)

  /** A step about something else: whoever orders `notes` stays. */
  const again = (a: LogSession, atMs: number) => nameOrderers(a, { other: finalityBinding(sequencerPolicy(createLogIdentity().publicKeyHex, TIMING)) }, atMs)

  it('signs a height again under a step that keeps it, and never twice under one', async () => {
    const { a, clock, disk, signed, machine, due } = await ordered()
    const { q } = await machine({ create: true })
    await write(a, 'one')
    await due(q)
    await q.publishBatches()
    await reconcilePeerSessions(a, q)
    const before = await copied(disk)
    await write(a, 'two')
    await due(q)
    const [lost] = await q.publishBatches()
    clock.t += 10
    await q.publishBatches()
    expect([lost!.batch.height, batches(a).length]).toEqual([2, 1])
    // Its disk forgets the second one, which nobody else has, and the journal does not
    await again(a, clock.t)
    const { q: next, signing } = await machine({}, { disk: before, signed })
    const places: string[] = [], sign = signing.sign.bind(signing)
    signing.sign = async (place, make) => sign(place, () => { places.push(`${place.kind === 'batch' ? place.step.number : ''}/${place.n}`); return make() })
    const rounds = async (s: LogSession) => { for (let i = 0; i < 3; i++) { await due(s); await s.publishBatches(); await reconcilePeerSessions(a, s) } }
    await rounds(next)
    expect(settled(a)).toEqual(['one', 'two'])
    expect(places[0]).toBe('1/2')
    expect(new Set(places).size).toBe(places.length)
    expect(await signing.lastUnder('notes', lost!.batch.step)).toMatchObject({ n: 2, settled: true })
    // Under the old step it signs nothing any more, whoever asks
    await expect(signing.sign({ domain: 'notes', kind: 'batch', step: lost!.batch.step, n: 3 }, () => { throw new Error('signed') })).rejects.toThrow('CONSENSUS_PLACE_PASSED')
    // After a restart it goes on under the new one
    const { q: last } = await machine({}, { disk: before, signed })
    await write(a, 'three')
    await rounds(last)
    expect(settled(a)).toEqual(['one', 'two', 'three'])
    expect(a.finality('notes').sequence!.conflicts).toEqual([])
  }, 120_000)

  it('first gives a batch nobody had under the old step, and goes on from there under the new one', async () => {
    const { a, clock, machine, due } = await ordered()
    const { q, signing } = await machine({ create: true })
    await write(a, 'one')
    await due(q)
    const sign = signing.sign.bind(signing)
    signing.sign = async (place, make) => { await sign(place, make); throw new Error('killed') }
    await expect(q.publishBatches()).rejects.toThrow('killed')
    await write(a, 'two')
    await again(a, clock.t)
    const { q: next, signing: opened } = await machine()
    for (let i = 0; i < 4; i++) { await due(next); await next.publishBatches(); await reconcilePeerSessions(a, next) }
    expect(settled(a)).toEqual(['one', 'two'])
    expect(batches(a).map(b => [b.height, b.step.number])).toEqual(batches(a).map((_, i) => [i + 1, i === 0 ? 0 : 1]))
    expect(batches(a).length).toBeGreaterThan(1)
    expect(await opened.last('notes', 'batch')).toMatchObject({ n: batches(a).at(-1)!.height, step: { number: 1 } })
    expect(a.finality('notes').sequence!.conflicts).toEqual([])
  }, 120_000)
})
