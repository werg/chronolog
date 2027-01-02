import { give, held } from './entries.fixture.js'
import { describe, expect, it, onTestFinished, vi } from 'vitest'
import { handedOver } from './checkpoint-state-fixture.js'
import { bytesToHex, sha256Sync, utf8, NO_STEP, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import type { DomainProgram } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { authorityRoot, programsRoot } from './authority-roots.js'
import { admitAs } from './authority-asked.js'
import { createAuthorityEntry } from './authority-fold.js'
import type { SettlementPolicy } from './log-anchors.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { buildLogGenesis, createLog, createLogIdentity, LogSession } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import type { LogServiceApi } from './log-service-runtime.js'
import type { DomainLogGenesis } from './log-session-types.js'
import { anchorBinding, finalityBinding } from './domain-records.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { nameOrderers, withPasskey } from './ordering-step.fixture.js'
import { SEQUENCE_REGISTRY, STANDARD_USES } from './program-registry.js'
import { sequencerPolicy, signSequencerCertificate, type BatchState, type SequenceBatch, type SequencePolicy } from './settled-sequence.js'
import { giveVotes } from './votes.fixture.js'

/**
 * A domain on the `settled-sequence` lane in a log session (docs/SOVEREIGN_DOMAINS.md §2, §3, §7):
 * its sequencer's batches fix the order, whatever the author times say.
 */

const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
/** The authority domain's window: a batch settles only what the authority is final past, so the lane's own is wider. */
const SLACK = 200
const POLICY = { signers: { roles: ['owner'] }, quietMs: SLACK, intervalMs: 0 } as const satisfies SettlementPolicy
const WINDOW = 1_000
const TIMING = { windowMs: WINDOW, intervalMs: 0, quietMs: 0 } as const

/** The next batch over what `s` holds of the chain, without a fact, as its sequencer would make it at `atMs`. */
function emptyBatch(s: LogSession, atMs: number, domain = '/'): SequenceBatch {
  const { height, head } = s.finality(domain).sequence!, authorityMs = atMs - SLACK - 10
  return { height: height + 1, prev: head, step: NO_STEP, atMs, authorityMs, programs: programsRoot(s.authority!.bindings(authorityMs), domain), ids: [] }
}
const stateNamed = (s: LogSession, batch: SequenceBatch, root: string, key = 0): BatchState => ({ format: FORMAT, root, key, authority: authorityRoot(s.authority!.registersAt(batch.authorityMs)) })

const FORMAT = 'test/list/v1'
const stateOf = (list: unknown, format = FORMAT) => bytesToHex(sha256Sync(utf8(JSON.stringify(format === FORMAT ? list : [format, list]))))
/** What a host does for a domain whose batches name its state: here the hash of the final list. */
const namesState = (s: LogSession, domain: string) => s.attachAppState(domain, (_at, format) => stateOf(finalTexts(s, domain), format))

/** What a log founded without a sequencer states before it names one. */
const SEQUENCER = [
  { relation: 'registry_entry', at: '/', name: 'sequencer', ...SEQUENCE_REGISTRY.get('sequencer')! },
  { relation: 'settings', topic: '/', allows: [...STANDARD_USES, 'sequencer'].sort() },
] as const

type Identity = ReturnType<typeof createLogIdentity>
interface Clock { t: number }

function options(genesis: DomainLogGenesis, identity: Identity, clock: Clock, extra: { host?: LogServiceApi; store?: MemoryBytesStore } = {}) {
  return {
    logId: genesis.logId, genesis, identity, orderingKey: orderingKeyOf(identity), gatherMs: 0, programs: [LIST],
    initialBindings: [{ topic: 'list', programHash: LIST.hash, initialState: [] }],
    now: () => clock.t, ...extra,
  }
}
const open = (...args: Parameters<typeof options>): LogSession => new LogSession(options(...args))
const write = async (s: LogSession, text: string, authorTimeMs?: number): Promise<string> =>
  (await s.authorCommand({ topic: 'list', command: 'add', input: text, ...(authorTimeMs !== undefined ? { authorTimeMs } : {}) })).factId
const live = (s: LogSession): unknown => s.getEngine().getTopicState('list')
const finalTexts = (s: LogSession, domain = '/'): unknown[] => s.finalCommands(domain, { limit: 1000 }).map(c => (c.parts[0] as { input: unknown }).input)

async function gossip(...sessions: LogSession[]): Promise<void> {
  for (let i = 0; i < sessions.length; i++) for (let j = i + 1; j < sessions.length; j++) await reconcilePeerSessions(sessions[i]!, sessions[j]!)
}
/** Let `ms` pass; the authority's signers and then the sequencers do what is due. */
async function settle(clock: Clock, ms: number, ...sessions: LogSession[]): Promise<void> {
  clock.t += ms
  for (const s of sessions) await s.publishVotes()
  await gossip(...sessions)
  for (const s of sessions) await s.publishBatches()
  await gossip(...sessions)
}

/** Owner `a`, writer `w` and sequencer `q`, who is a reader of the log and no signer of anything else. */
async function sequencedLog(extra: { order?: SettlementPolicy; policy?: Partial<SequencePolicy>; store?: MemoryBytesStore } = {}) {
  const clock = { t: 1_000_000 }
  const owner = createLogIdentity(), writer = createLogIdentity(), sequencer = createLogIdentity()
  const { genesis, entries: facts } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, settings: { '/': { order: extra.order ?? sequencerPolicy(orderingKeyOf(sequencer).publicKeyHex, TIMING) } }, signers: withPasskey(owner),
    initialAuthority: [...admitAs(writer.publicKeyHex, 'writer'), ...admitAs(sequencer.publicKeyHex, 'reader')],
  })
  const a = open(genesis, owner, clock), w = open(genesis, writer, clock), q = open(genesis, sequencer, clock, extra.store !== undefined ? { store: extra.store } : {})
  await give(a, AUTHORITY_DOMAIN, facts)
  await gossip(a, w, q)
  clock.t += 10
  return { clock, genesis, facts, owner, writer, sequencer, a, w, q }
}

describe('a domain its sequencer orders', () => {
  it('takes no settled fact back: a withdrawal is refused by name while the domain has an order and after it had one, on every replica', async () => {
    const { clock, genesis, owner, a, q } = await sequencedLog()
    const x = await write(a, 'x')
    await write(a, 'y')
    await gossip(a, q)
    for (let i = 0; i < 4; i++) await settle(clock, SLACK + 10, a, q)
    const withdraw = [{ relation: 'withdraw', domain: '/', factIds: [x] }] as const
    expect(await a.submitAuthority(withdraw)).toMatchObject({ ok: false, code: 'AUTHORITY_WITHDRAW_ORDERED' })
    // What a sequencer settled stands after the domain goes back to authored order
    await nameOrderers(a, { '/': anchorBinding(POLICY) }, clock.t)
    for (let i = 0; i < 4; i++) await settle(clock, SLACK + 10, a, q)
    expect(await a.submitAuthority(withdraw)).toMatchObject({ ok: false, code: 'AUTHORITY_WITHDRAW_ORDERED' })
    // An author that does not check it itself: every replica gets the fact, and none counts it
    const forced = createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: clock.t, assertions: withdraw })
    const n = open(genesis, createLogIdentity(), clock)
    await gossip(a, q)
    for (const s of [a, q]) await give(s, AUTHORITY_DOMAIN, [forced])
    await gossip(a, q, n)
    for (let i = 0; i < 2; i++) await settle(clock, SLACK + 10, a, q, n)
    for (const s of [a, q, n]) {
      expect(s.authority!.has(forced.said.id)).toBe(true)
      expect(s.authority!.latest().registers.withdrawn.size).toBe(0)
      expect(live(s)).toEqual(['x', 'y'])
    }
  }, 120_000)

  it('is held up by nobody who makes up a batch under a step not known here: it says so, and the sequencer goes on', async () => {
    const { clock, genesis, sequencer, a, w, q } = await sequencedLog()
    const step = { number: 1, hash: 'c'.repeat(64) }, texts = ['x', 'y']
    for (const text of texts) {
      const next = emptyBatch(q, clock.t)
      // By a stranger, and by the sequencer itself, whose key a thief may have
      const forged = [createLogIdentity(), orderingKeyOf(sequencer)].map(key => signSequencerCertificate(key, genesis.logId, '/', { ...next, step }))
      for (const s of [a, w, q]) expect((await s.ingestCertificates(forged)).accepted).toEqual([])
      await write(w, text)
      await gossip(a, w, q)
      for (const s of [a, w, q]) expect(s.finality().sequence!.waiting).toEqual({ kind: 'step', step })
      await settle(clock, SLACK + 10, a, w, q)
    }
    for (const s of [a, w, q]) {
      expect(finalTexts(s)).toEqual(texts)
      expect(s.finality().sequence).toMatchObject({ height: 2, conflicts: [] })
    }
  })

  it('folds in the certified order with the undecided tail on top, the same on every replica', async () => {
    const { clock, a, w, q } = await sequencedLog()
    const t = clock.t
    const late = await write(w, 'dated first, settled second', t + 1)
    const x = await write(a, 'x', t + 5)
    expect(q.finality()).toMatchObject({ policy: null, finalThroughMs: null, sequence: { height: 0, waiting: { kind: 'certificate' } } })
    // The sequencer holds only x when its first batch is due
    await reconcilePeerSessions(a, q)
    clock.t += SLACK + 10
    await a.publishVotes()
    await reconcilePeerSessions(a, q)
    await q.publishBatches()
    expect(q.factStatus('/', x)).toBe('final')
    await gossip(a, w, q)
    for (const s of [a, w, q]) {
      expect(s.factStatus('/', x)).toBe('final')
      expect(s.factStatus('/', late)).toBe('provisional')
      expect(live(s)).toEqual(['x', 'dated first, settled second'])
    }
    await settle(clock, SLACK + 10, a, w, q)
    const last = await write(w, 'tail')
    await gossip(a, w, q)
    for (const s of [a, w, q]) {
      expect(finalTexts(s)).toEqual(['x', 'dated first, settled second'])
      expect(live(s)).toEqual(['x', 'dated first, settled second', 'tail'])
      expect(s.factStatus('/', last)).toBe('provisional')
      expect(s.finality().sequence).toMatchObject({ height: 2, conflicts: [] })
    }
    expect(new Set([a, w, q].map(s => s.finality().sequence!.head)).size).toBe(1)
  }, 120_000)

  it('settles while writes go on, however close together they come', async () => {
    const { clock, a, q } = await sequencedLog()
    // A write every quarter of the authority's window, and never a pause as long as it
    for (let i = 0; i < 20; i++) {
      clock.t += SLACK / 4
      await write(a, String(i))
      await settle(clock, 1, a, q)
    }
    expect(finalTexts(q).length).toBeGreaterThanOrEqual(15)
  }, 120_000)

  it('folds again what an authority fact judged that turns out refused, though a fold was going on meanwhile', async () => {
    let gate: Promise<void> | null = null, open_ = () => {}
    const slow: DomainProgram = { ...LIST, async reduce(state, command, input, ctx) { if (input === 'wait') await gate; return LIST.reduce(state, command, input, ctx) } }
    const { clock, genesis, facts, owner, writer, a, w } = await sequencedLog({ order: POLICY })
    const r = new LogSession({ ...options(genesis, createLogIdentity(), clock), programs: [slow] })
    await gossip(a, w, r)
    for (let i = 0; i < 2; i++) await settle(clock, SLACK + 10, a, w, r)
    clock.t += 10
    const from = clock.t
    await write(w, 'x', from + 5)
    await gossip(a, w)
    // An owner's device takes the writer's role away, dated back; only `r` hears of it before it is too late
    const revoked = createAuthorityEntry({ logId: genesis.logId, author: owner, authorTimeMs: from, assertions: [{ relation: 'revoke_device', principalHex: writer.publicKeyHex }] })
    await give(r, AUTHORITY_DOMAIN, [revoked])
    await give(r, '/', a.heldEntries('/')!)
    expect(live(r)).toEqual([])
    gate = new Promise(resolve => { open_ = resolve })
    await write(a, 'wait', from + 8)
    const taken = give(r, '/', a.heldEntries('/')!)
    // The signers closed that time without it: it never counted. The fold that judged by it still runs
    clock.t += SLACK + 10
    await a.publishVotes()
    clock.t += SLACK + 10
    await a.publishVotes()
    const heard = giveVotes(a, r)
    await new Promise(resolve => setTimeout(resolve, 20))
    open_()
    await Promise.all([taken, heard])
    await gossip(a, r)
    const cold = open(genesis, createLogIdentity(), clock)
    await give(cold, AUTHORITY_DOMAIN, facts)
    await gossip(a, cold)
    expect([live(cold), finalTexts(cold)]).toEqual([['x', 'wait'], ['x', 'wait']])
    expect([live(r), finalTexts(r)]).toEqual([['x', 'wait'], ['x', 'wait']])
    expect((await r.exportCheckpoint('/'))!.base.stateRoot).toBe((await cold.exportCheckpoint('/'))!.base.stateRoot)
  }, 120_000)

  it.each(['in authored order', 'in its sequencer’s order'])('runs a fact’s program once on each device, though it turns final under newer writes, %s', async order => {
    const reduce = vi.spyOn(LIST, 'reduce')
    try {
      const { clock, a, q } = await sequencedLog(order === 'in authored order' ? { order: POLICY } : {})
      const written: string[] = []
      // Never a pause as long as the window: in authored order, whatever turns final has newer facts folded on top
      for (let i = 0; i < 20; i++) {
        clock.t += SLACK / 4
        written.push(await write(a, String(i)))
        await settle(clock, 1, a, q)
      }
      const runs = new Map<string, number>()
      for (const [, , , ctx] of reduce.mock.calls) runs.set(ctx.factId, (runs.get(ctx.factId) ?? 0) + 1)
      const inOrder = order !== 'in authored order'
      // By their dates the last ones are still open. A batch settles what is there
      for (const s of [a, q]) if (inOrder) expect(finalTexts(s)).toHaveLength(20); else { expect(finalTexts(s).length).toBeGreaterThanOrEqual(10); expect(finalTexts(s).length).toBeLessThan(20) }
      // Until the authority is final for the first time, a batch goes by what it was before anybody was let in: another state than the live one
      expect(written.map(id => runs.get(id))).toEqual(written.map((_, i) => inOrder && i < 3 ? 4 : 2))
    } finally { reduce.mockRestore() }
  }, 120_000)

  it('decides a fact dated at the very edge of the window the last batch left: no later batch can take it, one refuses it', async () => {
    const { clock, a, w, q } = await sequencedLog()
    clock.t += WINDOW
    await write(a, 'x')
    await gossip(a, w, q)
    await settle(clock, SLACK + 10, a, w, q)
    const { atMs, height } = q.finality().sequence!
    const edge = await write(w, 'edge', atMs! - WINDOW)
    await gossip(a, w, q)
    expect(q.factStatus('/', edge)).toBe('provisional')
    await settle(clock, 5, a, w, q)
    for (const s of [a, w, q]) expect([s.factStatus('/', edge), s.finality().sequence!.height]).toEqual(['refused', height + 1])
    await settle(clock, 5, a, w, q)
    expect(q.finality().sequence!.height).toBe(height + 1)
  }, 120_000)

  it('keeps its order and its signed heights across a reopen, and signs none again', async () => {
    const store = new MemoryBytesStore()
    const { clock, genesis, sequencer, a, w, q } = await sequencedLog({ store })
    await write(w, 'second', clock.t + 1)
    await write(a, 'first', clock.t)
    await gossip(a, w, q)
    await settle(clock, SLACK + 10, a, w, q)
    const before = q.finality().sequence!
    expect(before.height).toBeGreaterThan(0)
    await q.flush()
    await q.close()
    const again = await LogSession.open(options(genesis, sequencer, clock, { store }))
    expect(finalTexts(again)).toEqual(['first', 'second'])
    expect(again.finality().sequence).toMatchObject({ height: before.height, head: before.head })
    await write(w, 'third')
    await gossip(a, w, again)
    await settle(clock, SLACK + 10, a, w, again)
    for (const s of [a, w, again]) expect(finalTexts(s)).toEqual(['first', 'second', 'third'])
    expect(a.finality().sequence!.conflicts).toEqual([])
  }, 120_000)

  it('stops at two batches for one height, keeps what was final, and goes on where governance says', async () => {
    const { clock, genesis, sequencer, a, w, q } = await sequencedLog()
    const x = await write(a, 'x')
    await gossip(a, w, q)
    await settle(clock, SLACK + 10, a, w, q)
    const next = createLogIdentity(), n = open(genesis, next, clock)
    await gossip(a, n)
    const good = q.sequenceCertificates()
    const { batch } = good[0]!
    const other: SequenceBatch = { ...batch, ids: [] }
    await w.ingestCertificates([signSequencerCertificate(orderingKeyOf(sequencer), genesis.logId, '/', other)])
    await gossip(a, w, q)
    const y = await write(w, 'y')
    await gossip(a, w, q)
    await settle(clock, SLACK + 10, a, w, q)
    for (const s of [a, w, q]) {
      expect(s.finality().sequence!.conflicts[0]).toMatchObject({ height: 1, signers: [orderingKeyOf(sequencer).publicKeyHex] })
      expect(s.finality().sequence!.waiting).toEqual({ kind: 'conflict' })
      expect([s.factStatus('/', x), s.factStatus('/', y)]).toEqual(['final', 'provisional'])
    }
    // The owner names another key, which goes on from what is settled
    clock.t += 10
    await nameOrderers(a, { '/': finalityBinding(sequencerPolicy(orderingKeyOf(next).publicKeyHex, { ...TIMING, windowMs: 10_000 })) }, clock.t)
    await gossip(a, w, q, n)
    for (let i = 0; i < 3; i++) await settle(clock, SLACK + 10, a, w, q, n)
    for (const s of [a, w, q, n]) expect([finalTexts(s), s.finality().sequence]).toMatchObject([['x', 'y'], { waiting: { kind: 'certificate' }, policy: { members: [orderingKeyOf(next).publicKeyHex] } }])
  }, 180_000)

  it('starts a device from a checkpoint at a settled height; the heights go on from there', async () => {
    const { clock, genesis, facts, a, w, q } = await sequencedLog()
    await write(w, 'late', clock.t + 1)
    await write(a, 'x', clock.t + 5)
    await gossip(a, w, q)
    for (let i = 0; i < 3; i++) await settle(clock, WINDOW + 10, a, w, q)
    const bundle = (await a.exportCheckpoint('/'))!
    const { height, head } = a.finality().sequence!
    expect(bundle.base.height).toBe(height)
    const checkpoint = (await a.signCheckpoint(bundle.base))!
    const fresh = open(genesis, createLogIdentity(), clock)
    await give(fresh, AUTHORITY_DOMAIN, facts)
    await giveVotes(a, fresh)
    expect(await fresh.installCheckpoints([handedOver(fresh, checkpoint, bundle)])).toEqual({ installed: ['/'], refused: [] })
    expect(live(fresh)).toEqual(['late', 'x'])
    expect(fresh.finality().sequence).toMatchObject({ height, head })
    await write(w, 'after')
    await gossip(a, w, q, fresh)
    await settle(clock, SLACK + 10, a, w, q, fresh)
    for (const s of [a, w, q, fresh]) expect(live(s)).toEqual(['late', 'x', 'after'])
    expect(fresh.finality().sequence!.head).toBe(a.finality().sequence!.head)
  }, 180_000)
})

describe('batches and the authority', () => {
  const HOLD = 2 * SLACK
  /** What counted, in the final order, and the ids of what the final order refused. */
  const accepted = (s: LogSession) => s.finalCommands('/', { limit: 100 }).filter(c => c.parts.every(p => p.outcome === 'accepted')).map(c => (c.parts[0] as { input: unknown }).input)
  const refused = (s: LogSession) => s.finalCommands('/', { limit: 100 }).filter(c => c.parts.some(p => p.outcome === 'rejected')).map(c => c.factId)
  /** The log above with an admin who can remove and take in but signs for nothing, and all that is there so far final. */
  async function governedLog(rulesMs?: number) {
    const clock = { t: 1_000_000 }, [owner, admin, writer, sequencer] = [0, 1, 2, 3].map(() => createLogIdentity()) as [Identity, Identity, Identity, Identity]
    const { genesis, entries } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, signers: withPasskey(owner),
      settings: { '/': { order: sequencerPolicy(orderingKeyOf(sequencer).publicKeyHex, TIMING), ...(rulesMs === undefined ? {} : { rulesMs }) } },
      initialAuthority: [...admitAs(admin.publicKeyHex, 'admin'), ...admitAs(writer.publicKeyHex, 'writer'), ...admitAs(sequencer.publicKeyHex, 'reader')],
    })
    const [a, m, w, q] = [owner, admin, writer, sequencer].map(who => open(genesis, who, clock)) as [LogSession, LogSession, LogSession, LogSession]
    await give(a, AUTHORITY_DOMAIN, entries)
    await gossip(a, m, w, q)
    clock.t += 10
    await write(a, 'first')
    await gossip(a, q)
    for (let i = 0; i < 2; i++) await settle(clock, SLACK + 10, a, m, w, q)
    expect(accepted(q)).toEqual(['first'])
    return { clock, genesis, owner, admin, writer, a, m, w, q }
  }
  /** A moment passes and the sequencer does what is due; nobody votes on the authority. */
  const order = async (clock: Clock, ms: number, ...sessions: LogSession[]) => {
    clock.t += ms
    await gossip(...sessions)
    for (const s of sessions) await s.publishBatches()
    await gossip(...sessions)
  }

  it('an entry is final with the next batch: it waits for no vote on the authority, nor for a change that can\'t reach it', async () => {
    const { clock, a, m, w, q } = await governedLog(), until = q.finality(AUTHORITY_DOMAIN).finalThroughMs!
    clock.t += 5
    expect(await m.submitAuthority([{ relation: 'display_name', displayName: 'somebody' }])).toMatchObject({ ok: true })
    expect(await m.submitAuthority(admitAs(createLogIdentity().publicKeyHex, 'writer'))).toMatchObject({ ok: true })
    clock.t += 5
    await write(w, 'x')
    await order(clock, 1, a, m, w, q)
    for (const s of [a, w, q]) expect(accepted(s)).toEqual(['first', 'x'])
    const { batch } = q.sequenceCertificates().at(-1)!
    expect([batch.authorityMs, batch.atMs]).toEqual([until, clock.t])
  }, 120_000)

  it('names an entry that is dated a little ahead as soon as its time comes, though nothing else happens', async () => {
    const { clock, a, q } = await governedLog(), before = q.nextVoteDueAt()
    await write(a, 'ahead', clock.t + 50)
    await order(clock, 1, a, q)
    expect([accepted(q), before === null || before > clock.t + 49, q.nextVoteDueAt()]).toEqual([['first'], true, clock.t + 49])
    clock.t += 49
    await q.publishBatches()
    expect(accepted(q)).toEqual(['first', 'ahead'])
  }, 120_000)

  it('has the authority closed once in half a window, however many entries come, and none of them waits for that', async () => {
    const { clock, a, m, w, q } = await governedLog(), votes = () => a.votesOn(AUTHORITY_DOMAIN).length
    const start = a.finality(AUTHORITY_DOMAIN).finalThroughMs!, before = votes(), said = ['first']
    const goesOn = async (untilMs: number, each: number) => {
      for (let i = 0; clock.t + each < untilMs; i++) {
        await write(w, `${untilMs} ${i}`)
        said.push(`${untilMs} ${i}`)
        await settle(clock, each, a, m, w, q)
        expect(accepted(q)).toEqual(said)
      }
    }
    await goesOn(start + WINDOW / 2, SLACK / 10)
    expect([said.length > 2, votes()]).toEqual([true, before])
    // Entries go on past the window of the first cut, and there is a later one by then
    await goesOn(start + 2 * WINDOW, SLACK / 2)
    expect(votes() - before).toBeGreaterThan(0)
    expect(votes() - before).toBeLessThanOrEqual(4)
    expect(q.sequenceCertificates().at(-1)!.batch.authorityMs).toBeGreaterThan(start + WINDOW / 2)
  }, 120_000)

  it('waits for a removal that is on its way; it counts from its place in the order on, whatever date the removed one gives its entries', async () => {
    const { clock, writer, a, m, w, q } = await governedLog()
    const early = await write(w, 'dated before')
    clock.t += 5
    await write(a, 'y')
    expect(await m.submitAuthority([{ relation: 'revoke_device', principalHex: writer.id }])).toMatchObject({ ok: true })
    const height = q.finality().sequence!.height
    await order(clock, 1, a, m, w, q)
    expect(q.finality().sequence!.height).toBe(height)
    // It says when it looks again
    expect(q.nextVoteDueAt()).toBeLessThanOrEqual(clock.t + HOLD)
    await settle(clock, SLACK + 10, a, m, q)
    for (const s of [a, m, q]) {
      expect(accepted(s)).toEqual(['first', 'y'])
      expect(refused(s)).toEqual([early])
    }
  }, 120_000)

  it('ends what a removed one can bring as soon as its removal is final, also where no entry waits', async () => {
    const { clock, writer, a, m, w, q } = await governedLog(), { height } = q.finality().sequence!
    const early = await write(w, 'dated before')
    // Two changes that one closing covers share a batch
    for (const principalHex of [writer.id, q.identity.id]) {
      clock.t += 5
      expect(await m.submitAuthority(principalHex === writer.id ? [{ relation: 'revoke_device', principalHex }] : [{ relation: 'revoke_grant', subject: `pid:${principalHex}`, role: 'reader', target: 'page' }])).toMatchObject({ ok: true })
    }
    const removedMs = m.authority!.latestTimeMs
    await order(clock, 1, a, m, q)
    await settle(clock, SLACK + 10, a, m, q)
    const { batch } = q.sequenceCertificates().at(-1)!
    expect([batch.height, batch.ids, batch.authorityMs >= removedMs]).toEqual([height + 1, [], true])
    // And no more than one for it
    for (let i = 0; i < 3; i++) await order(clock, 20, a, m, q)
    expect(q.finality().sequence!.height).toBe(height + 1)
    await give(q, '/', [held(w, '/', early)!])
    await order(clock, 1, a, m, q)
    for (const s of [a, m, q]) expect(accepted(s)).toEqual(['first'])
  }, 120_000)

  it.each(['heard of the batch', 'was refused by the service before there was a batch'])('takes nothing back that has its place in the order: the service judged its author removed at its date, and that device %s', async how => {
    const clock = { t: 1_000_000 }, [owner, writer, sequencer] = [0, 1, 2].map(() => createLogIdentity()) as [Identity, Identity, Identity]
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => clock.t, autoVote: false })
    const genesis = await createLog(host, {
      creator: owner, creatorAccountId: 'owner', finality: POLICY, signers: withPasskey(owner),
      settings: { '/': { order: sequencerPolicy(orderingKeyOf(sequencer).publicKeyHex, TIMING) } },
      initialAuthority: [...admitAs(writer.publicKeyHex, 'writer'), ...admitAs(sequencer.publicKeyHex, 'reader')],
    })
    const [a, w, q] = [owner, writer, sequencer].map(who => open(genesis, who, clock, { host })) as [LogSession, LogSession, LogSession]
    for (let i = 0; i < 3; i++) { clock.t += SLACK + 10; for (const s of [a, w, q]) await s.syncWithHost() }
    expect(await a.submitAuthority([{ relation: 'revoke_device', principalHex: writer.id }])).toMatchObject({ ok: true })
    clock.t += 5
    // Whoever orders hasn't heard of the removal yet
    const id = await write(w, 'x')
    await gossip(w, q)
    const refusal = async () => (await w.syncWithHost()).rejected.map(r => [r.factId, r.code])
    if (how !== 'heard of the batch') {
      expect(await refusal()).toEqual([[id, 'UNAUTHORIZED']])
      expect(w.factStatus('/', id)).toBe('unknown')
    }
    clock.t += 1
    expect(await q.publishBatches()).toHaveLength(1)
    if (how === 'heard of the batch') {
      await gossip(w, q)
      expect(accepted(w)).toEqual(['x'])
      expect(await refusal()).toEqual([])
      expect([accepted(w), w.pendingCount]).toEqual([['x'], 0])
    }
    await q.syncWithHost()
    // From the service alone, and it owes nobody anything more
    const fresh = open(genesis, createLogIdentity(), clock, { host })
    for (const s of [a, fresh]) {
      await s.syncWithHost()
      expect(accepted(s)).toEqual(['x'])
    }
    expect((await host.certificatesAfter(genesis.logId, '/', 0)).wants).toEqual([])
  }, 120_000)

  it('makes no batch for a removal alone where one with entries goes by it already', async () => {
    const { clock, writer, a, m, w, q } = await governedLog(), { height } = q.finality().sequence!
    expect(await m.submitAuthority([{ relation: 'revoke_device', principalHex: writer.id }])).toMatchObject({ ok: true })
    clock.t += 5
    await write(a, 'y')
    await gossip(a, m, w, q)
    for (let i = 0; i < 3; i++) await settle(clock, SLACK + 10, a, m, w, q)
    const since = q.sequenceCertificates().filter(c => c.batch.height > height)
    expect(since.filter(c => c.batch.authorityMs - m.authority!.latestTimeMs >= 0)).toHaveLength(since.length)
    expect(accepted(q)).toEqual(['first', 'y'])
    expect(q.finality().sequence!.height).toBe(height + 1)
  }, 120_000)

  it('takes nothing from a removed one in a batch dated more than the window after the removal, though whoever orders never hears of it', async () => {
    const { clock, writer, a, m, w, q } = await governedLog()
    expect(await m.submitAuthority([{ relation: 'revoke_device', principalHex: writer.id }])).toMatchObject({ ok: true })
    const removedMs = m.authority!.latestTimeMs, { height } = q.finality().sequence!
    for (let i = 0; i < 10; i++) {
      clock.t += WINDOW / 4
      await gossip(a, m)
      for (const s of [a, m]) await s.publishVotes()
      await give(q, '/', [held(w, '/', await write(w, `after ${i}`))!])
      await q.publishBatches()
    }
    const named = q.sequenceCertificates().filter(c => c.batch.height > height && c.batch.ids.length > 0)
    expect(named.length).toBeGreaterThan(0)
    expect(clock.t).toBeGreaterThan(removedMs + 2 * WINDOW)
    expect(Math.max(...named.map(c => c.batch.atMs))).toBeLessThanOrEqual(removedMs + WINDOW)
    // Once it hears of the removal, nothing more; what got in stays
    const got = accepted(q)
    for (let i = 0; i < 3; i++) await settle(clock, SLACK + 10, a, m, q)
    for (const s of [a, m, q]) expect(accepted(s)).toEqual(got)
  }, 120_000)

  it('is not stopped by changes that never get final: neither one, nor many by the same author', async () => {
    const { clock, writer, a, m, w, q } = await governedLog()
    const from = clock.t
    await write(w, 'x')
    expect(await m.submitAuthority([{ relation: 'revoke_device', principalHex: writer.id }])).toMatchObject({ ok: true })
    await order(clock, 1, m, w, q)
    expect(accepted(q)).toEqual(['first'])
    await order(clock, HOLD + 1, m, w, q)
    // The owner, who signs for the authority, is gone: what the removed one wrote gets in before the removal does
    expect(accepted(q)).toEqual(['first', 'x'])
    for (const text of ['y', 'z']) {
      expect(await m.submitAuthority([{ relation: 'grant', subject: `pid:${a.identity.id}`, role: 'reader', target: 'topic:list', ...(text === 'z' ? { untilMs: clock.t + 10_000 } : {}) }])).toMatchObject({ ok: true })
      await write(a, text)
      await order(clock, 1, a, m, q)
      expect(accepted(q)).toContain(text)
    }
    expect(clock.t - from).toBeLessThan(WINDOW)
  }, 120_000)

  it('leaves out who is not let in yet for good, and holds nobody else up for that', async () => {
    const { clock, genesis, a, m, q } = await governedLog(), late = createLogIdentity()
    expect(await m.submitAuthority(admitAs(late.publicKeyHex, 'writer'))).toMatchObject({ ok: true })
    const n = open(genesis, late, clock)
    await gossip(a, m, q, n)
    clock.t += 5
    const x = await write(n, 'x')
    await write(a, 'y')
    await order(clock, 1, a, m, n, q)
    expect(accepted(q)).toEqual(['first', 'y'])
    expect(q.factStatus('/', x)).toBe('provisional')
    for (let i = 0; i < 2; i++) await settle(clock, SLACK + 10, a, m, n, q)
    for (const s of [a, n, q]) expect(accepted(s)).toEqual(['first', 'y', 'x'])
  }, 120_000)

  it.each([0, 7 * 24 * 60 * 60_000])('judges a right that ends by the clock at the date of the entry, also on a log that was quiet for %i ms', async quiet => {
    const { clock, writer, a, m, w, q } = await governedLog(), ends = clock.t + SLACK + 100
    expect(await m.submitAuthority([{ relation: 'revoke_grant', subject: `pid:${writer.id}`, role: 'writer', target: 'page' }, { relation: 'grant', subject: `pid:${writer.id}`, role: 'writer', target: 'page', untilMs: ends }])).toMatchObject({ ok: true })
    await gossip(a, m, w, q)
    await settle(clock, SLACK + 10, a, m, w, q)
    clock.t = ends - 1
    await write(w, 'in time')
    clock.t = ends + 1 + quiet
    const late = await write(w, 'too late')
    await write(a, 'y')
    for (let i = 0; i < 3; i++) await settle(clock, SLACK + 10, a, m, w, q)
    for (const s of [a, w, q]) {
      expect(accepted(s)).toEqual(['first', 'in time', 'y'])
      expect(refused(s)).toEqual([late])
    }
  }, 120_000)

  it.each(['final', 'on its way'])('takes nothing from a removed one that comes while the removal is %s, also where the domain was quiet for longer than its window', async removal => {
    const { clock, writer, a, m, w, q } = await governedLog()
    clock.t += 5
    // Dated so that the batch which can still take it is dated before the removal
    const x = held(w, '/', await write(w, 'x'))!
    clock.t += WINDOW + SLACK
    expect(await m.submitAuthority([{ relation: 'revoke_device', principalHex: writer.id }])).toMatchObject({ ok: true })
    const removedMs = m.authority!.latestTimeMs
    expect(x.said.head.at! + WINDOW).toBeLessThan(removedMs)
    const [{ height }, close] = [q.finality().sequence!, async () => { for (let i = 0; i < 2; i++) await settle(clock, SLACK + 10, a, m) }]
    if (removal === 'final') await close()
    await give(q, '/', [x])
    await gossip(a, m, q)
    if (removal !== 'final') {
      expect(await q.publishBatches()).toEqual([])
      expect(q.finality().sequence!.height).toBe(height)
      await close()
    }
    await order(clock, 1, a, m, q)
    for (const s of [a, m, q]) {
      expect(s.sequenceCertificates().at(-1)!.batch.authorityMs).toBeGreaterThanOrEqual(removedMs)
      expect(accepted(s)).toEqual(['first'])
      expect(refused(s)).toEqual([x.said.id])
    }
  }, 120_000)

  it('takes no entry dated before its author was let in, keeps nobody waiting for it, and refuses it once its window has passed', async () => {
    const { clock, genesis, a, m, q } = await governedLog(), late = createLogIdentity(), n = open(genesis, late, clock)
    await gossip(a, n)
    clock.t += 5
    const x = held(n, '/', await write(n, 'x'))!
    clock.t += 5
    expect(await m.submitAuthority(admitAs(late.publicKeyHex, 'writer'))).toMatchObject({ ok: true })
    await give(q, '/', [x])
    // The change that lets its author in is on its way, then final
    await write(a, 'y')
    await order(clock, 1, a, m, q)
    expect(accepted(q)).toEqual(['first', 'y'])
    for (let i = 0; i < 2; i++) await settle(clock, SLACK + 10, a, m, q)
    clock.t += 5
    await write(a, 'z')
    await order(clock, 1, a, m, q)
    expect(accepted(q)).toEqual(['first', 'y', 'z'])
    expect(q.factStatus('/', x.said.id)).toBe('provisional')
    const due = q.nextVoteDueAt()!
    expect(due).toBeLessThanOrEqual(x.said.head.at! + WINDOW + 1)
    clock.t = x.said.head.at! + WINDOW + 1
    await order(clock, 0, a, m, q)
    for (const s of [a, m, q]) {
      expect(s.factStatus('/', x.said.id)).toBe('refused')
      expect(accepted(s)).toEqual(['first', 'y', 'z'])
    }
  }, 120_000)

  it('names no entry under an authority from longer ago than the window, and goes on once that is final again', async () => {
    const { clock, a, m, q } = await governedLog()
    clock.t += WINDOW + SLACK
    await write(a, 'x')
    await order(clock, 1, a, m, q)
    expect(accepted(q)).toEqual(['first'])
    for (let i = 0; i < 2; i++) await settle(clock, SLACK + 10, a, m, q)
    expect(accepted(q)).toEqual(['first', 'x'])
  }, 120_000)

  it('goes by old rules for as long as `rulesMs` says, however late an entry can come, and stops then; the rules change it', async () => {
    const long = 5 * WINDOW, { clock, a, m, q } = await governedLog(long), final = q.finality(AUTHORITY_DOMAIN).finalThroughMs!
    const goes = async (text: string, at: number) => { clock.t = at; await write(a, text); await order(clock, 1, a, m, q) }
    // Nobody closes the rules in the meantime
    await goes('x', final + WINDOW + SLACK)
    await goes('y', final + long - 10)
    expect([accepted(q), q.sequenceCertificates().at(-1)!.batch.authorityMs]).toEqual([['first', 'x', 'y'], final])
    await goes('z', final + long + SLACK)
    expect(accepted(q)).toEqual(['first', 'x', 'y'])
    for (let i = 0; i < 2; i++) await settle(clock, SLACK + 10, a, m, q)
    expect(accepted(q)).toEqual(['first', 'x', 'y', 'z'])
    // Shorter than the window: a new binding of the same order, under which every device takes the batches
    expect(await a.submitAuthority([{ relation: 'settings', topic: '/', rulesMs: WINDOW / 2 }])).toMatchObject({ ok: true })
    await write(a, 'u')
    for (let i = 0; i < 3; i++) await settle(clock, SLACK + 10, a, m, q)
    expect(accepted(q)).toEqual(['first', 'x', 'y', 'z', 'u'])
    await goes('v', q.finality(AUTHORITY_DOMAIN).finalThroughMs! + WINDOW / 2 + 1)
    expect(accepted(q)).toEqual(['first', 'x', 'y', 'z', 'u'])
    for (let i = 0; i < 2; i++) await settle(clock, SLACK + 10, a, m, q)
    for (const s of [a, m, q]) expect(accepted(s)).toEqual(['first', 'x', 'y', 'z', 'u', 'v'])
  }, 120_000)

  it('asks the voters of the authority for the time it needs, also for an entry that nobody else has', async () => {
    const { clock, a, w, q } = await governedLog(), asked: (readonly [string, number])[] = []
    onTestFinished(q.onAsk((domain, throughMs) => { asked.push([domain, throughMs]); a.heardAsk(domain, throughMs, q.identity.id) }))
    clock.t += WINDOW + SLACK
    const x = held(w, '/', await write(w, 'x'))!
    await give(q, '/', [x])
    // Once for one time, and again where nobody answered
    for (let i = 0; i < 3; i++) { clock.t += 1; await q.publishBatches() }
    expect([accepted(q), asked]).toEqual([['first'], [[AUTHORITY_DOMAIN, x.said.head.at]]])
    clock.t += 2 * SLACK + 1
    for (let i = 0; i < 2; i++) await q.publishBatches()
    expect(asked).toHaveLength(2)
    // The next time after twice as long
    clock.t += 2 * SLACK + 1
    await q.publishBatches()
    expect(asked).toHaveLength(2)
    clock.t += 2 * SLACK + 1
    await q.publishBatches()
    expect(asked).toHaveLength(3)
    // The voters never saw the entry
    clock.t += SLACK + 10
    await a.publishVotes()
    await giveVotes(a, q)
    await q.publishBatches()
    expect(a.knownFact('/', x.said.id)).toBeUndefined()
    expect(accepted(q)).toEqual(['first', 'x'])
  }, 120_000)
})

describe('certificates over changes of the certifying key', () => {
  it('show each change to somebody who has the genesis alone; no key certifies past its time', async () => {
    const { clock, genesis, sequencer, a, w, q } = await sequencedLog()
    const second = createLogIdentity(), third = createLogIdentity()
    const n = open(genesis, second, clock), o = open(genesis, third, clock), all = [a, w, q, n, o]
    const x = await write(a, 'x')
    await gossip(...all)
    await settle(clock, SLACK + 10, ...all)
    clock.t += 10
    await nameOrderers(a, { '/': finalityBinding(sequencerPolicy(orderingKeyOf(second).publicKeyHex, TIMING)) }, clock.t)
    for (let i = 0; i < 3; i++) await settle(clock, SLACK + 10, ...all)
    const y = await write(w, 'y')
    await gossip(...all)
    await settle(clock, SLACK + 10, ...all)
    // The second key is gone: nobody has to ask it for anything
    clock.t += 10
    await nameOrderers(a, { '/': finalityBinding(sequencerPolicy(orderingKeyOf(third).publicKeyHex, TIMING)) }, clock.t)
    const rest = [a, w, q, o]
    await gossip(...rest)
    const z = await write(w, 'z')
    for (let i = 0; i < 3; i++) await settle(clock, SLACK + 10, ...rest)
    expect(finalTexts(a)).toEqual(['x', 'y', 'z'])

    const certificates = a.sequenceCertificates(), last = certificates.at(-1)!
    const newcomer = async (shown: typeof certificates) => {
      const to = open(genesis, createLogIdentity(), clock)
      for (const domain of [AUTHORITY_DOMAIN, '/']) await give(to, domain, a.heldEntries(domain)!)
      await giveVotes(a, to)
      return { to, ...await to.ingestCertificates(shown) }
    }
    const { to, accepted } = await newcomer(certificates)
    expect([accepted.length, finalTexts(to), to.finality().sequence!.head]).toEqual([certificates.length, ['x', 'y', 'z'], a.finality().sequence!.head])
    expect([x, y, z].map(id => to.factStatus('/', id))).toEqual(['final', 'final', 'final'])

    // The first and the second key sign on after their time, over the same history: nobody goes by that
    for (const key of [sequencer, second]) {
      const forged = signSequencerCertificate(orderingKeyOf(key), genesis.logId, '/', { ...last.batch, ids: [] }), misled = await newcomer([...certificates.slice(0, -1), forged])
      expect([misled.accepted.length, misled.to.factStatus('/', z)]).toEqual([certificates.length - 1, 'provisional'])
    }
  }, 180_000)
})

describe('a domain whose batches name the application’s state', () => {
  const withState = async (timing: Partial<SequencePolicy> = {}) => {
    const clock = { t: 1_000_000 }, owner = createLogIdentity(), sequencer = createLogIdentity(), store = new MemoryBytesStore()
    const { genesis, entries: facts } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY,
      settings: { '/': { order: sequencerPolicy(orderingKeyOf(sequencer).publicKeyHex, { ...TIMING, ...timing, stateBefore: FORMAT }) } },
      initialAuthority: [...admitAs(sequencer.publicKeyHex, 'reader')],
    })
    const a = open(genesis, owner, clock), q = open(genesis, sequencer, clock, { store })
    await give(a, AUTHORITY_DOMAIN, facts)
    await gossip(a, q)
    clock.t += 10
    return { clock, genesis, facts, owner, sequencer, store, a, q }
  }

  it('names it in every batch, and in one more without facts once the last ones settled; only the sequencer has to know it', async () => {
    const { clock, a, q } = await withState()
    await write(a, 'x')
    await gossip(a, q)
    await settle(clock, SLACK + 10, a, q)
    // Not told the state: it orders nothing, and says why. Others wait for a certificate, as ever.
    expect(q.finality().sequence).toMatchObject({ height: 0, waiting: { kind: 'app-state' } })
    expect(a.finality().sequence).toMatchObject({ height: 0, waiting: { kind: 'certificate' } })
    expect((await q.sequenceHost()).dueAt()).not.toBeNull()
    const host = namesState(q, '/')
    expect(() => namesState(q, '/')).toThrow('APP_STATE_ATTACHED')
    for (let i = 0; i < 4; i++) await settle(clock, 10, a, q)
    const batches = () => a.sequenceCertificates().map(c => [c.batch.ids.length, c.batch.stateBefore!.root])
    // Then it stops: an empty batch changes no state
    expect(batches()).toEqual([[1, stateOf([])], [0, stateOf(['x'])]])
    expect(q.finality().sequence!.waiting).toEqual({ kind: 'certificate' })
    await write(a, 'y')
    await gossip(a, q)
    for (let i = 0; i < 4; i++) await settle(clock, SLACK + 10, a, q)
    expect(batches().slice(2)).toEqual([[1, stateOf(['x'])], [0, stateOf(['x', 'y'])]])
    host.detach()
    expect(q.finality().sequence!.waiting).toEqual({ kind: 'app-state' })
  }, 120_000)

  it('makes a batch without facts only once the domain was quiet for a while, and one more when the authority changes', async () => {
    // The window is longer, so that the batch that closes it does not come first
    const { clock, a, q } = await withState({ quietMs: 1_000, windowMs: 3 * WINDOW }), host = namesState(q, '/')
    const counts = () => a.sequenceCertificates().map(c => c.batch.ids.length)
    // Busy: every batch names the state after the one before
    for (const text of ['x', 'y', 'z']) { await write(a, text); await gossip(a, q); await settle(clock, SLACK + 10, a, q) }
    expect(counts()).toEqual([1, 1, 1])
    const last = a.finality().sequence!.atMs!
    expect((await q.sequenceHost()).dueAt()).toBe(last + 1_000)
    clock.t = last + 999
    await settle(clock, 0, a, q)
    expect(counts()).toEqual([1, 1, 1])
    await settle(clock, 1, a, q)
    expect(counts()).toEqual([1, 1, 1, 0])
    for (let i = 0; i < 5; i++) await settle(clock, WINDOW, a, q)
    const quiet = counts().length, named = () => a.sequenceCertificates().at(-1)!.batch.stateBefore!
    expect((await q.sequenceHost()).dueAt()).toBeNull()
    const before = named()
    expect(await a.submitAuthority(admitAs(createLogIdentity().publicKeyHex, 'reader'))).toMatchObject({ ok: true })
    for (let i = 0; i < 5; i++) await settle(clock, WINDOW, a, q)
    expect(counts()).toHaveLength(quiet + 1)
    expect([named().root === before.root, named().authority === before.authority]).toEqual([true, false])
    host.detach()
  }, 120_000)

  it('goes on after a reopen, once the state is known again', async () => {
    const { clock, genesis, sequencer, store, a, q } = await withState()
    namesState(q, '/')
    await write(a, 'x')
    await gossip(a, q)
    for (let i = 0; i < 3; i++) await settle(clock, SLACK + 10, a, q)
    await q.flush()
    await q.close()
    const again = await LogSession.open(options(genesis, sequencer, clock, { store }))
    await write(a, 'y')
    await gossip(a, again)
    for (let i = 0; i < 2; i++) await settle(clock, SLACK + 10, a, again)
    expect(finalTexts(a)).toEqual(['x'])
    expect(again.finality().sequence!.waiting).toEqual({ kind: 'app-state' })
    namesState(again, '/')
    for (let i = 0; i < 4; i++) await settle(clock, SLACK + 10, a, again)
    expect(finalTexts(a)).toEqual(['x', 'y'])
    expect(a.sequenceCertificates().at(-1)!.batch).toMatchObject({ ids: [], stateBefore: { format: FORMAT, root: stateOf(['x', 'y']) } })
    expect(a.finality().sequence!.conflicts).toEqual([])
  }, 120_000)

  it('gives a log that goes quiet one more batch without facts, which names its last state, also in a format asked for later', async () => {
    const { clock, sequencer, a, q } = await withState()
    namesState(q, '/')
    const batches = () => a.sequenceCertificates().map(c => c.batch)
    for (const burst of [['x'], ['y', 'z'], ['u']]) {
      for (const text of burst) await write(a, text)
      await gossip(a, q)
      await settle(clock, SLACK + 10, a, q)
    }
    // Quiet from here on, for much longer than the window
    for (let i = 0; i < 8; i++) await settle(clock, SLACK + 10, a, q)
    const last = { format: FORMAT, root: stateOf(['x', 'y', 'z', 'u']) }
    expect(finalTexts(a)).toEqual(['x', 'y', 'z', 'u'])
    expect(batches().at(-1)).toMatchObject({ ids: [], stateBefore: last })
    // One that names it and one that closes the window behind the last fact, then none
    const facts = batches().findLastIndex(b => b.ids.length > 0), height = batches().length
    expect(batches()[facts + 1]).toMatchObject({ ids: [], stateBefore: last })
    expect(height - facts - 1).toBeLessThanOrEqual(2)
    for (let i = 0; i < 3; i++) await settle(clock, WINDOW, a, q)
    expect(batches()).toHaveLength(height)
    // A new policy asks for another format, and nobody writes
    expect(await a.submitAuthority([{ relation: 'settings', topic: '/', order: finalityBinding(sequencerPolicy(orderingKeyOf(sequencer).publicKeyHex, { ...TIMING, stateBefore: 'test/list/v2' })) }])).toMatchObject({ ok: true })
    for (let i = 0; i < 5; i++) await settle(clock, SLACK + 10, a, q)
    expect(batches().at(-1)).toMatchObject({ ids: [], stateBefore: { format: 'test/list/v2', root: stateOf(['x', 'y', 'z', 'u'], 'test/list/v2') } })
    expect(batches().slice(height).every(b => b.ids.length === 0)).toBe(true)
  }, 120_000)

  it('keeps the state over a batch without facts: no member certifies another, and a host that says otherwise is told', async () => {
    const { clock, genesis, sequencer, store, a, q } = await withState()
    namesState(q, '/')
    await write(a, 'x')
    await gossip(a, q)
    for (let i = 0; i < 3; i++) await settle(clock, SLACK + 10, a, q)
    await write(a, 'y')
    await gossip(a, q)
    clock.t += SLACK + 10
    await a.publishVotes()
    await gossip(a, q)
    const { batch: quiet } = q.sequenceCertificates().at(-1)!, host = await q.sequenceHost(), next = host.propose(host.chain()) as SequenceBatch
    expect([quiet.ids.length, next.ids.length]).toEqual([0, 1])
    // The state before the next batch is the one the quiet batch began with, whatever this member's own host says
    expect(host.validate({ ...next, stateBefore: { ...quiet.stateBefore!, authority: next.stateBefore!.authority } }, host.chain(), false)).toBe('valid')
    expect(host.validate({ ...next, stateBefore: { ...next.stateBefore!, root: stateOf(['other']) } }, host.chain(), false)).toBe('invalid')
    await q.flush()
    await q.close()
    const again = await LogSession.open(options(genesis, sequencer, clock, { store })), height = a.sequenceCertificates().length
    const wrong = again.attachAppState('/', () => stateOf(['other']))
    for (let i = 0; i < 3; i++) await settle(clock, 10, a, again)
    expect(again.finality().sequence!.waiting).toMatchObject({ kind: 'app-state', error: expect.stringContaining('APP_STATE_CHANGED') as string })
    expect(a.sequenceCertificates()).toHaveLength(height)
    wrong.detach()
    namesState(again, '/')
    for (let i = 0; i < 4; i++) await settle(clock, 10, a, again)
    const batches = a.sequenceCertificates().map(c => c.batch)
    expect(finalTexts(a)).toEqual(['x', 'y'])
    for (const [i, b] of batches.entries()) if (b.ids.length === 0 && i + 1 < batches.length) expect(batches[i + 1]!.stateBefore!.root).toBe(b.stateBefore!.root)
  }, 120_000)

  it('keeps out what was withdrawn before the domain had an order', async () => {
    const { clock, sequencer, a, q } = await sequencedLog({ order: POLICY })
    const x = await write(a, 'x')
    await write(a, 'y')
    await gossip(a, q)
    for (let i = 0; i < 3; i++) await settle(clock, SLACK + 10, a, q)
    expect(await a.submitAuthority([{ relation: 'withdraw', domain: '/', factIds: [x] }])).toMatchObject({ ok: true })
    clock.t += 10
    await nameOrderers(a, { '/': finalityBinding(sequencerPolicy(orderingKeyOf(sequencer).publicKeyHex, { ...TIMING, stateBefore: FORMAT })) }, clock.t, SEQUENCER)
    q.attachAppState('/', () => stateOf(live(q)))
    await gossip(a, q)
    for (let i = 0; i < 4; i++) await settle(clock, SLACK + 10, a, q)
    expect(a.sequenceCertificates().at(-1)!.batch.stateBefore).toMatchObject({ format: FORMAT, root: stateOf(['y']) })
    expect([live(a), live(q)]).toEqual([['y'], ['y']])
  }, 120_000)

  it('takes no batch that leaves it out, though the sequencer signed it, and none that names one unasked', async () => {
    const { clock, genesis, sequencer, a } = await withState()
    await settle(clock, SLACK + 10, a)
    const batch = emptyBatch(a, clock.t)
    expect((await a.ingestCertificates([signSequencerCertificate(orderingKeyOf(sequencer), genesis.logId, '/', batch)])).accepted).toEqual([])
    expect((await a.ingestCertificates([signSequencerCertificate(orderingKeyOf(sequencer), genesis.logId, '/', { ...batch, stateBefore: stateNamed(a, batch, stateOf([])) })])).accepted).toHaveLength(1)
    const plain = await sequencedLog()
    await settle(plain.clock, SLACK + 10, plain.a)
    const next = emptyBatch(plain.a, plain.clock.t), bare = { ...next, stateBefore: stateNamed(plain.a, next, stateOf([])) }
    expect((await plain.a.ingestCertificates([signSequencerCertificate(orderingKeyOf(plain.sequencer), plain.genesis.logId, '/', bare)])).accepted).toEqual([])
  }, 120_000)
})

describe('a sequencer and a service that stores and relays', () => {
  it('brings a fresh device the certificates, and a sequencer that lost its store the heights it used', async () => {
    const clock = { t: 1_700_000_000_000 }
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => clock.t, autoVote: false })
    const owner = createLogIdentity(), sequencer = createLogIdentity()
    const genesis = await createLog(service, {
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY,
      settings: { '/': { order: sequencerPolicy(orderingKeyOf(sequencer).publicKeyHex, TIMING) } },
    })
    const a = open(genesis, owner, clock, { host: service }), q = open(genesis, sequencer, clock, { host: service })
    const sync = async (...sessions: LogSession[]) => { for (const s of [...sessions, ...sessions]) await s.syncWithHost() }
    await sync(a, q)
    clock.t += 10
    await write(a, 'one', clock.t + 3)
    await write(a, 'two', clock.t + 1)
    await sync(a, q)
    clock.t += SLACK + 10
    await sync(a, q)
    expect(finalTexts(a)).toEqual(['two', 'one'])
    const { height, head } = q.finality().sequence!
    // A new device, and the sequencer's key on a device with nothing stored
    const fresh = open(genesis, createLogIdentity(), clock, { host: service }), again = open(genesis, sequencer, clock, { host: service })
    // Given every fact by a peer, it still signs nothing before it has read the service's certificates
    await give(again, AUTHORITY_DOMAIN, a.heldEntries(AUTHORITY_DOMAIN)!)
    await giveVotes(a, again)
    await give(again, '/', a.heldEntries('/')!)
    expect((await again.sequenceHost()).propose((await again.sequenceHost()).chain())).not.toBeNull()
    expect(await again.publishBatches()).toEqual([])
    await sync(fresh, again)
    for (const s of [fresh, again]) {
      expect(finalTexts(s)).toEqual(['two', 'one'])
      expect(s.finality().sequence).toMatchObject({ height, head })
    }
    await write(a, 'three')
    await sync(a, again)
    clock.t += SLACK + 10
    await sync(a, again, fresh)
    for (const s of [a, again, fresh]) {
      expect(finalTexts(s)).toEqual(['two', 'one', 'three'])
      expect(s.finality().sequence!.conflicts).toEqual([])
    }
  }, 180_000)
})

describe('a domain that changes lanes', () => {
  it('goes from authored order to a sequencer and back, each stretch in its own order', async () => {
    const clock = { t: 1_000_000 }
    const owner = createLogIdentity(), writer = createLogIdentity(), sequencer = createLogIdentity()
    const { genesis, entries: facts } = buildLogGenesis({
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, finality: POLICY, signers: withPasskey(owner),
      initialAuthority: [...admitAs(writer.publicKeyHex, 'writer'), ...admitAs(sequencer.publicKeyHex, 'reader')],
    })
    const a = open(genesis, owner, clock), w = open(genesis, writer, clock), q = open(genesis, sequencer, clock)
    await give(a, AUTHORITY_DOMAIN, facts)
    await gossip(a, w, q)
    clock.t += 10
    expect(a.finality().sequence).toBeUndefined()
    await write(a, 'authored 2', clock.t + 5)
    await write(w, 'authored 1', clock.t + 1)
    await settle(clock, 20, a, w, q)
    const policy = sequencerPolicy(orderingKeyOf(sequencer).publicKeyHex, { ...TIMING, windowMs: 5_000 })
    // Whoever governs the page doesn't give a domain its order
    expect(await a.submitAuthority([...SEQUENCER, { relation: 'settings', topic: '/', order: finalityBinding(policy) }])).toMatchObject({ ok: false, code: 'SIGNERS_BY_STEP' })
    clock.t += 10
    await nameOrderers(a, { '/': finalityBinding(policy) }, clock.t, SEQUENCER)
    clock.t += 10
    await write(a, 'sequenced 2', clock.t + 5)
    await write(w, 'sequenced 1', clock.t + 1)
    for (let i = 0; i < 3; i++) await settle(clock, SLACK + 10, a, w, q)
    for (const s of [a, w, q]) {
      expect(finalTexts(s)).toEqual(['authored 1', 'authored 2', 'sequenced 1', 'sequenced 2'])
      expect(s.finality().sequence!.height).toBeGreaterThan(0)
    }
    clock.t += 10
    await nameOrderers(a, { '/': anchorBinding(POLICY) }, clock.t)
    clock.t += 10
    await write(w, 'authored 3')
    for (let i = 0; i < 4; i++) await settle(clock, SLACK + 10, a, w, q)
    for (const s of [a, w, q]) expect(finalTexts(s)).toEqual(['authored 1', 'authored 2', 'sequenced 1', 'sequenced 2', 'authored 3'])
    // A device that comes now folds the same history
    const fresh = open(genesis, createLogIdentity(), clock)
    await gossip(a, fresh)
    expect(finalTexts(fresh)).toEqual(finalTexts(a))
  }, 180_000)
})
