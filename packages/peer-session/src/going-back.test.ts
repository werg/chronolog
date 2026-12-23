import { describe, expect, it } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { AUTHORITY_DOMAIN, admitAs } from './datalog-authority.js'
import { finalityBinding } from './domain-records.js'
import { signCheckpointClaim } from './log-signatures.js'
import { notaryPolicy } from './log-anchors.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { LogApplicationSession } from './log-application.js'
import { connectLogApplication, serveLogApplication } from './log-owner.js'
import { createLog, createLogIdentity, encodeCheckpointBundle, LogService, LogSession, type LogServiceApi } from './log-session.js'
import type { LogSessionOptions } from './log-session-types.js'
import { finalTexts, LIST, orderedLog, TIMES } from './ordered-log.fixture.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { nameOrderers, stepFacts, withPasskey } from './ordering-step.fixture.js'
import { sequencerPolicy } from './settled-sequence.js'

/** A device whose log goes on from before what was final here: when it follows by itself, when it asks, and what it tells. */

const DAY = 86_400_000
const back = (s: LogSession) => s.finality('notes').sequence!.waiting

/** A log in which `before` is final everywhere, and `stolen` only at the writer's device: a thief ordered it, and the next orderer never saw that. */
async function split(options: Partial<LogSessionOptions> = {}) {
  const log = await orderedLog(({ owner }) => notaryPolicy(owner, TIMES))
  const { clock, open, ids, facts, a, q, n, write, gossip, settle } = log
  const w = open(ids.writer, options)
  await w.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
  const before = await write(w, 'before')
  await gossip(a, w, q, n)
  await settle(a, w, q, n)
  const { height } = a.finality('notes').sequence!
  const stolen = await write(w, 'stolen')
  await write(a, 'after')
  /** The thief orders what `w` has; from the owner both have the closings alone. */
  const thief = async () => {
    clock.t += TIMES.slackMs + 10
    await a.publishAnchors()
    for (const s of [w, q]) await s.ingestAnchors(a.anchorStatements(AUTHORITY_DOMAIN))
    await gossip(w, q)
    await q.publishBatches()
    await gossip(w, q)
  }
  await thief()
  expect(finalTexts(w)).toEqual(['before', 'stolen'])
  /** The next orderer takes over, and everybody but the thief meets. */
  const over = async (...on: LogSession[]) => {
    await log.replace(false)
    await settle(a, n)
    await gossip(a, ...on, n)
    await settle(a, ...on, n)
  }
  return { ...log, w, before, stolen, height, thief, over }
}

describe('a log that goes on from before what was final here', () => {
  it('is followed, and says which entries fell away and what became of them', async () => {
    const { a, w, n, stolen, over } = await split()
    const told: string[] = []
    w.onGivenUp(entries => { told.push(...entries.map(e => e.factId)) })
    await over(w)
    for (const s of [a, w, n]) expect(finalTexts(s)).toEqual(['before', 'after', 'stolen'])
    expect(told).toEqual([stolen])
    expect(w.givenUp('notes')).toMatchObject([{ factId: stolen, status: 'final', step: { number: 1 } }])
    expect(a.givenUp('notes')).toEqual([])
    w.acknowledgeGivenUp('notes')
    expect(w.givenUp('notes')).toEqual([])
  }, 120_000)

  it('is followed by a phone that was off for a month: no time ran in which it could have heard of it', async () => {
    const { clock, a, w, n, stolen, settle, over } = await split()
    clock.t += 30 * DAY
    await over(w)
    // The next orderer was past it by then, so the phone wrote it again
    await settle(a, w, n)
    for (const s of [a, w, n]) expect(finalTexts(s)).toEqual(['before', 'after', 'stolen'])
    const [gone] = w.givenUp('notes')
    expect(gone).toMatchObject({ factId: stolen, status: 'final', again: expect.any(String) as string })
    expect(a.factStatus('notes', stolen)).toBe('refused')
  }, 120_000)

  it('is not followed past what a device held for longer than the waiting time, until its person says so', async () => {
    const { clock, a, w, q, n, stolen, height, gossip, settle, over } = await split()
    expect(w.settledFor('notes', stolen)).toBeGreaterThan(6 * DAY)
    for (let day = 0; day < 9; day++) { clock.t += DAY; await gossip(w, q) }
    expect(w.settledFor('notes', stolen)).toBe(0)
    await over(w)
    for (const s of [a, n]) expect(finalTexts(s)).toEqual(['before', 'after'])
    // Nothing is lost, and nothing new turns final
    expect([finalTexts(w), back(w)]).toEqual([['before', 'stolen'], { kind: 'back', height }])
    expect(w.ordererToFollow('notes')).toMatchObject({ height, earlier: false, step: { number: 1 }, entries: [{ factId: stolen }] })
    expect(a.ordererToFollow('notes')).toBeNull()
    await expect(a.followOrderer('notes')).rejects.toThrow('NO_ORDERER_TO_FOLLOW')
    await w.followOrderer('notes')
    expect(finalTexts(w)).toEqual(['before', 'after'])
    await settle(a, w, n)
    for (const s of [a, w, n]) expect(finalTexts(s)).toEqual(['before', 'after', 'stolen'])
    expect(w.givenUp('notes')).toMatchObject([{ factId: stolen, status: 'final' }])
    expect(w.ordererToFollow('notes')).toBeNull()
  }, 120_000)

  it('goes on from before the checkpoint a device started at: it reads the log again from its start', async () => {
    const { clock, open, ids, facts, a, w, n, gossip, settle, over } = await split()
    const bundle = (await w.exportCheckpoint('notes'))!
    const { throughMs } = bundle.header, { stateRoot } = bundle
    const checkpoint = { domain: 'notes', throughMs, stateRoot, claim: signCheckpointClaim(ids.owner, { logId: a.logId, domain: 'notes', throughMs, stateRoot }) }
    const start = async () => {
      const s = open(createLogIdentity())
      await s.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
      await s.ingestAnchors(a.anchorStatements(AUTHORITY_DOMAIN))
      expect(await s.installCheckpoints([{ checkpoint, bundle: encodeCheckpointBundle(bundle) }])).toEqual({ installed: ['notes'], refused: [] })
      return s
    }
    const [fresh, old] = [await start(), await start()]
    for (let day = 0; day < 9; day++) { clock.t += DAY; await gossip(old, w) }
    await over(w)
    await w.followOrderer('notes')
    await settle(a, w, n)
    await gossip(a, fresh, n)
    await gossip(a, fresh, n)
    expect(finalTexts(fresh)).toEqual(['before', 'after', 'stolen'])
    expect(fresh.finality('notes').sequence!.head).toBe(n.finality('notes').sequence!.head)
    // The same checkpoint again would take it back there
    expect((await fresh.installCheckpoints([{ checkpoint, bundle: encodeCheckpointBundle(bundle) }])).installed).toEqual([])
    // One that stood on it for longer than the waiting time asks
    await gossip(a, old, n)
    await gossip(a, old, n)
    expect(old.ordererToFollow('notes')).toMatchObject({ earlier: true })
    await old.followOrderer('notes')
    await gossip(a, old, n)
    await gossip(a, old, n)
    expect(finalTexts(old)).toEqual(['before', 'after', 'stolen'])
  }, 180_000)

  it('is followed over a service too, by a device that started at a checkpoint of what fell away', async () => {
    const clock = { t: 1_800_000_000_000 }, now = () => clock.t
    const [owner, writer, orderer, next] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]
    const service = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoAnchor: false })
    const orders = (by: typeof owner) => sequencerPolicy(orderingKeyOf(by).publicKeyHex, { windowMs: 10_000, intervalMs: 0 })
    const genesis = await createLog(service, {
      creator: owner, creatorAccountId: 'owner', signers: withPasskey(owner), createdAtMs: clock.t, finality: notaryPolicy(owner.publicKeyHex, TIMES),
      domains: [{ domain: 'notes', isDefaultDomain: true, topics: ['list'], finality: orders(orderer) }],
      initialAuthority: [writer, orderer, next].flatMap(i => admitAs(i.publicKeyHex, 'writer')),
    })
    const open = (identity: typeof owner, host: LogServiceApi | null = service) => new LogSession({
      logId: genesis.logId, genesis, identity, orderingKey: orderingKeyOf(identity), domains: genesis.domains, programs: [LIST], host, now, gatherMs: 0,
      initialBindings: [{ domain: 'notes', topic: 'list', programHash: LIST.hash, initialState: [] }],
    })
    const [a, w, q, n] = [open(owner), open(writer), open(orderer), open(next, null)]
    const sync = async (...on: LogSession[]) => { for (let i = 0; i < 4; i++) { clock.t += TIMES.slackMs + 10; for (const s of on) await s.syncWithHost() } }
    /** `n` hears of the log from the owner's device, which keeps the thief's batches from it. */
    const tell = async () => {
      await n.ingestPeerFacts(AUTHORITY_DOMAIN, a.heldFacts(AUTHORITY_DOMAIN)!)
      await n.ingestAnchors(a.anchorStatements(AUTHORITY_DOMAIN))
      await n.ingestPeerFacts('notes', a.heldFacts('notes')!)
    }
    const write = (s: LogSession, text: string) => s.authorCommand({ domain: 'notes', topic: 'list', command: 'add', input: text })
    // An app of somebody who only reads, with a page that asks it over a port
    const app = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: service, store: new MemoryBytesStore(), now, syncIntervalMs: 0 })
    await sync(a, w, q)
    await write(w, 'before')
    await sync(a, w, q)
    await tell()
    await n.ingestCertificates(a.sequenceCertificates('notes'))
    expect(finalTexts(n)).toEqual(['before'])
    const stolen = (await write(w, 'stolen')).factId
    await sync(w, a, q)
    await app.sync()
    // It has no program for the topic, so what is in the order folds to nothing there
    expect(app.session.factStatus('notes', stolen)).toBe('accepted')
    expect([a, w].map(finalTexts)).toEqual([['before', 'stolen'], ['before', 'stolen']])

    const bundle = (await w.exportCheckpoint('notes'))!, { throughMs } = bundle.header, { stateRoot } = bundle
    const checkpoint = { domain: 'notes', throughMs, stateRoot, claim: signCheckpointClaim(owner, { logId: genesis.logId, domain: 'notes', throughMs, stateRoot }) }
    const fresh = open(createLogIdentity())
    await fresh.ingestPeerFacts(AUTHORITY_DOMAIN, a.heldFacts(AUTHORITY_DOMAIN)!)
    await fresh.ingestAnchors(a.anchorStatements(AUTHORITY_DOMAIN))
    expect((await fresh.installCheckpoints([{ checkpoint, bundle: encodeCheckpointBundle(bundle) }])).installed).toEqual(['notes'])
    await sync(fresh)
    // One that the service answers no more by then, and that hears of the change from a peer
    let gone = false
    const alone = open(createLogIdentity(), new Proxy(service, { get: (target, name) => {
      const value = Reflect.get(target, name, target) as unknown
      return typeof value !== 'function' ? value : (...args: unknown[]) => gone ? Promise.reject(new Error('offline')) : (value as (...a: unknown[]) => unknown).apply(target, args)
    } }))
    await alone.ingestPeerFacts(AUTHORITY_DOMAIN, a.heldFacts(AUTHORITY_DOMAIN)!)
    await alone.ingestAnchors(a.anchorStatements(AUTHORITY_DOMAIN))
    expect((await alone.installCheckpoints([{ checkpoint, bundle: encodeCheckpointBundle(bundle) }])).installed).toEqual(['notes'])
    await sync(alone)
    gone = true
    expect(fresh.finality('notes').sequence!.head).toBe(a.finality('notes').sequence!.head)

    for (const fact of stepFacts(genesis.logId, owner, a.authority!.latest().registers.signers.step, { notes: finalityBinding(orders(next)) }, clock.t)) {
      expect(await service.submitAuthorityFact(genesis.logId, fact)).toMatchObject({ ok: true })
    }
    await sync(a)
    await tell()
    await n.publishBatches()
    await n.publishBatches()
    await a.ingestCertificates(n.sequenceCertificates('notes'))
    await sync(a, w, fresh)
    const { head } = n.finality('notes').sequence!
    for (let i = 0; i < 3; i++) await reconcilePeerSessions(alone, a)
    for (const s of [a, w, fresh, alone]) expect([finalTexts(s), s.finality('notes').sequence!.head]).toEqual([['before', 'stolen'], head])
    expect(n.sequenceCertificates('notes').at(-1)!.batch.step.number).toBe(1)

    await app.sync()
    const { port1, port2 } = new MessageChannel()
    const stop = serveLogApplication(app, port1), page = await connectLogApplication(port2)
    try {
      expect(await page.givenUp()).toMatchObject([{ domain: 'notes', factId: stolen, status: 'accepted', step: { number: 1 } }])
      expect(await page.ordererToFollow()).toBeNull()
      await expect(page.followOrderer()).rejects.toThrow('NO_ORDERER_TO_FOLLOW')
      await page.acknowledgeGivenUp()
      expect([await page.givenUp(), app.givenUp()]).toEqual([[], []])
    } finally { page.close(); stop(); port1.close(); port2.close(); await app.close() }
  }, 180_000)

  it('is found again after two changes of its orderer', async () => {
    const { clock, ids, a, w, s2, n, gossip, settle, over } = await split()
    await over()
    clock.t += 10
    await nameOrderers(a, { notes: finalityBinding(sequencerPolicy(orderingKeyOf(ids.second).publicKeyHex, { windowMs: 10_000, intervalMs: 0 })) }, clock.t)
    await gossip(a, n, s2)
    await settle(a, n, s2)
    // The device slept through both, with the thief's batch as its last
    await gossip(a, w, s2)
    await settle(a, w, s2)
    expect(w.finality('notes').sequence!.head).toBe(s2.finality('notes').sequence!.head)
    for (const s of [a, w, s2]) expect(finalTexts(s)).toEqual(['before', 'after', 'stolen'])
  }, 120_000)

  it('reaches the same state wherever the device stops while it goes back', async () => {
    const stops: Map<string, Uint8Array>[] = []
    let watching = false
    /** Keeps what a device that stops right after each write would find. */
    class Watched extends MemoryBytesStore {
      async #stop() {
        if (!watching) return
        const rows = new Map<string, Uint8Array>()
        for await (const e of this.iteratePrefix('')) rows.set(e.key, e.value.slice())
        stops.push(rows)
      }
      override async put(...args: Parameters<MemoryBytesStore['put']>) { await super.put(...args); await this.#stop() }
      override async putMany(...args: Parameters<MemoryBytesStore['putMany']>) { await super.putMany(...args); await this.#stop() }
      override async delete(...args: Parameters<MemoryBytesStore['delete']>) { await super.delete(...args); await this.#stop() }
      override async deleteMany(...args: Parameters<MemoryBytesStore['deleteMany']>) { await super.deleteMany(...args); await this.#stop() }
    }
    const watched = new Watched()
    const { reopen, ids, a, w, n, stolen, gossip, over } = await split({ store: watched })
    watching = true
    await over(w)
    await w.close()
    watching = false
    expect(stops.length).toBeGreaterThan(5)
    for (let i = 0; i < stops.length; i += Math.max(1, Math.floor(stops.length / 12))) {
      const again = new MemoryBytesStore()
      for (const [key, value] of stops[i]!) await again.put(key, value)
      const s = await reopen(ids.writer, { store: again })
      await gossip(a, s, n)
      await gossip(a, s, n)
      expect(finalTexts(s)).toEqual(['before', 'after', 'stolen'])
      expect(s.givenUp('notes').map(e => e.factId)).toEqual([stolen])
      await s.close()
    }
  }, 240_000)
})

describe('the next orderer', () => {
  it('gathers for ten minutes, and goes on from what it is shown by then', async () => {
    const { clock, open, ids, facts, a, w, n: _, height, write, gossip, settle, replace } = await split()
    const n = open(ids.next, { gatherMs: 600_000 })
    await n.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
    await gossip(a, n)
    await replace(false)
    await settle(a, n)
    expect(n.finality('notes').sequence!.height).toBe(height)
    await gossip(w, n)
    clock.t += 600_000
    await write(a, 'new')
    await settle(a, w, n)
    await settle(a, w, n)
    for (const s of [a, w, n]) expect(finalTexts(s).slice(0, 2)).toEqual(['before', 'stolen'])
    expect(w.givenUp('notes')).toEqual([])
  }, 120_000)

  it('first enters what fell away, in its old order, and then the rest', async () => {
    const { clock, open, ids, facts, a, w, q, n, write, gossip, settle, replace } = await orderedLog(({ owner }) => notaryPolicy(owner, TIMES))
    await write(w, 'before')
    await gossip(a, w, q, n)
    await settle(a, w, q, n)
    // The orderer's key signs two batches for one height, each shown to somebody else
    const twin = open(ids.orderer)
    await twin.ingestPeerFacts(AUTHORITY_DOMAIN, facts)
    await gossip(w, twin)
    await write(n, 'new')
    await write(w, 'one')
    await write(a, 'two')
    clock.t += TIMES.slackMs + 10
    await a.publishAnchors()
    for (const s of [w, q, twin]) await s.ingestAnchors(a.anchorStatements(AUTHORITY_DOMAIN))
    await gossip(w, q)
    await gossip(a, twin)
    for (const s of [q, twin]) await s.publishBatches()
    await gossip(w, q)
    await gossip(a, twin)
    expect([finalTexts(w), finalTexts(a)]).toEqual([['before', 'one'], ['before', 'two']])
    await replace(false)
    await gossip(a, w, n)
    await settle(a, w, n)
    await settle(a, w, n)
    expect(finalTexts(n).at(-1)).toBe('new')
    expect([...finalTexts(n)].sort()).toEqual(['before', 'new', 'one', 'two'])
    for (const s of [a, w]) expect(finalTexts(s)).toEqual(finalTexts(n))
  }, 120_000)
})
