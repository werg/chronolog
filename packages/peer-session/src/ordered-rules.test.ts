import { bytesToHex, sha256Sync, utf8, AUTHORITY_DOMAIN } from '@chronolog/canonical'
import { encodeKernelCbor, type DomainProgram } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { handedOver } from './checkpoint-state-fixture.js'
import { finalityBinding } from './domain-records.js'
import { give, held } from './entries.fixture.js'
import type { SettlementPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { buildLogGenesis, createLog, createLogIdentity, LogSession } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import type { DomainLogGenesis } from './log-session-types.js'
import { orderingKeyOf } from './ordering-key.fixture.js'
import { nameOrderers, passkeyOf, withPasskey } from './ordering-step.fixture.js'
import { sequencerPolicy } from './settled-sequence.js'
import { admitAs } from './authority-page.fixture.js'

/** A log whose rules somebody orders (docs/ONE_TREE.md, "Who orders the rules"). */

const LIST: DomainProgram = {
  hash: bytesToHex(sha256Sync(utf8('test/list/v1'))),
  reduce(state, _command, input) { return { state: [...(Array.isArray(state) ? state : []), input] } },
}
const QUIET = 100, WINDOW = 5_000
const TIMING = { windowMs: WINDOW, intervalMs: 0, quietMs: QUIET } as const
const VOTES = { signers: { holders: ['govern'] }, quietMs: QUIET, intervalMs: 0 } as const satisfies SettlementPolicy

type Identity = ReturnType<typeof createLogIdentity>
interface Clock { t: number }
const by = (who: Identity) => sequencerPolicy(orderingKeyOf(who).publicKeyHex, TIMING)

const open = (genesis: DomainLogGenesis, identity: Identity, clock: Clock, store?: MemoryBytesStore): Promise<LogSession> => LogSession.open({
  logId: genesis.logId, genesis, identity, orderingKey: orderingKeyOf(identity), gatherMs: 0, programs: [LIST],
  initialBindings: [{ topic: 'list', programHash: LIST.hash, initialState: [] }], now: () => clock.t, ...(store === undefined ? {} : { store }),
})
const write = async (s: LogSession, text: string, authorTimeMs?: number): Promise<string> =>
  (await s.authorCommand({ topic: 'list', command: 'add', input: text, ...(authorTimeMs === undefined ? {} : { authorTimeMs }) })).factId
const texts = (s: LogSession): unknown[] => s.settledEngine()!.getTopicState('list') as unknown[]
const rules = (s: LogSession) => s.finality(AUTHORITY_DOMAIN)

async function gossip(...sessions: LogSession[]): Promise<void> {
  for (let i = 0; i < sessions.length; i++) for (let j = i + 1; j < sessions.length; j++) await reconcilePeerSessions(sessions[i]!, sessions[j]!)
}
async function settle(clock: Clock, ms: number, ...sessions: LogSession[]): Promise<void> {
  clock.t += ms
  for (let i = 0; i < 2; i++) {
    for (const s of sessions) { await s.publishVotes(); await s.publishBatches() }
    await gossip(...sessions)
  }
}

/** Owner `a`, writer `w`, and `q`, who orders the rules; `r` orders the branch, or the owner's vote closes it. */
async function orderedLog(branch: 'ordered' | 'voters') {
  const clock = { t: 1_000_000 }, [owner, writer, q1, r1, q2] = Array.from({ length: 5 }, () => createLogIdentity()) as [Identity, Identity, Identity, Identity, Identity]
  const { genesis, entries } = buildLogGenesis({
    creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, signers: withPasskey(owner),
    settings: { [AUTHORITY_DOMAIN]: { order: by(q1) }, '/': { order: branch === 'ordered' ? by(r1) : VOTES } },
    initialAuthority: [writer, q1, r1, q2].flatMap((who, i) => [...admitAs(who.publicKeyHex, i === 0 ? 'writer' : 'reader')]),
  })
  const store = new MemoryBytesStore()
  const a = await open(genesis, owner, clock, store), w = await open(genesis, writer, clock), q = await open(genesis, q1, clock), r = await open(genesis, r1, clock)
  await give(a, AUTHORITY_DOMAIN, entries)
  await gossip(a, w, q, r)
  clock.t += 10
  return { clock, genesis, owner, writer, next: q2, store, a, w, q, r }
}

describe('the rules in the batches of whoever orders them', () => {
  it.each(['ordered', 'voters'] as const)('a member is removed while they write, where the branch has %s', async branch => {
    const { clock, writer, a, w, q, r } = await orderedLog(branch), all = [a, w, q, r]
    await write(w, 'before')
    await settle(clock, QUIET + 10, ...all)
    await settle(clock, QUIET + 10, ...all)
    for (const s of all) expect(texts(s)).toEqual(['before'])
    expect(rules(q).sequence!.height).toBeGreaterThan(0)

    clock.t += 10
    expect(await a.submitAuthority([{ relation: 'revoke_device', principalHex: writer.id }])).toMatchObject({ ok: true })
    // The one who is removed hasn't heard of it, and goes on
    clock.t += 10
    const after = await write(w, 'after')
    for (let i = 0; i < 3; i++) await settle(clock, QUIET + 10, ...all)
    for (const s of all) {
      expect(texts(s)).toEqual(['before'])
      expect(s.settledEngine()!.getOutcome(after, 0)?.status).toBe('rejected')
      expect(s.authority!.can(writer.id, 'write', '/', clock.t)).toBe(false)
      expect(rules(s)).toMatchObject({ finalCount: 2, sequence: { height: rules(q).sequence!.height, head: rules(q).sequence!.head, conflicts: [] } })
    }
  }, 60_000)

  it.each(['ordered', 'voters'] as const)('whoever orders them is gone and replaced, after they placed a change that others called final, where the branch has %s', async branch => {
    const { clock, genesis, writer, next, store, a, w, q, r } = await orderedLog(branch)
    await write(w, 'before')
    for (let i = 0; i < 2; i++) await settle(clock, QUIET + 10, a, w, q, r)
    const { height, head } = rules(a).sequence!

    // Only two of the others get the last batch, with the removal in it
    clock.t += 10
    const removal = await a.submitAuthority([{ relation: 'revoke_device', principalHex: writer.id }])
    if (!removal.ok) throw new Error(removal.reason)
    await give(q, AUTHORITY_DOMAIN, [held(a, AUTHORITY_DOMAIN, removal.factId)!])
    clock.t += QUIET + 10
    await q.publishBatches()
    await gossip(q, r)
    expect(r.factStatus(AUTHORITY_DOMAIN, removal.factId)).toBe('final')
    expect(rules(a).sequence).toMatchObject({ height, head })

    clock.t += 10
    await nameOrderers(a, { [AUTHORITY_DOMAIN]: finalityBinding(by(next)) }, clock.t)
    const n = await open(genesis, next, clock), all = [a, w, r, n]
    await gossip(...all)
    // It fell away, and who had called it final says so
    expect(r.givenUp(AUTHORITY_DOMAIN).map(e => e.factId)).toEqual([removal.factId])
    expect(a.givenUp(AUTHORITY_DOMAIN)).toEqual([])
    for (const s of all) expect(rules(s)).toMatchObject({ sequence: { height, head } })
    const after = await write(w, 'after')
    // The former orderer comes back with more
    clock.t += QUIET + 10
    await q.publishBatches()
    for (let i = 0; i < 3; i++) await settle(clock, QUIET + 10, ...all, q)
    for (const s of [...all, q]) {
      expect(rules(s)).toMatchObject({ sequence: { head: rules(n).sequence!.head, conflicts: [] } })
      expect(rules(s).sequence!.height).toBeGreaterThan(height)
      expect(s.factStatus(AUTHORITY_DOMAIN, removal.factId)).toBe('final')
      expect(s.authority!.latest().registers.signers.step.number).toBe(1)
      expect(texts(s)).toEqual(['before'])
      expect(s.settledEngine()!.getOutcome(after, 0)?.status).toBe('rejected')
    }
    // It stands so after opening again
    const shown = rules(a)
    await a.close()
    const again = await open(genesis, a.identity, clock, store)
    expect(rules(again)).toEqual(shown)
    expect(texts(again)).toEqual(['before'])
  }, 60_000)

  it('the times of who orders them change, and a device takes the batches from before and after that at once', async () => {
    const { clock, genesis, writer, a, w, q, r } = await orderedLog('ordered')
    for (let i = 0; i < 2; i++) await settle(clock, QUIET + 10, a, w, q, r)
    const quicker = finalityBinding(sequencerPolicy(orderingKeyOf(q.identity).publicKeyHex, { ...TIMING, quietMs: 1 }))
    expect(await a.submitAuthority([{ relation: 'settings', topic: AUTHORITY_DOMAIN, order: quicker }])).toMatchObject({ ok: true })
    await settle(clock, QUIET + 10, a, w, q, r)
    clock.t += 10
    expect(await a.submitAuthority([{ relation: 'revoke_device', principalHex: writer.id }])).toMatchObject({ ok: true })
    await settle(clock, 10, a, w, q, r)
    expect(rules(a)).toMatchObject({ finalCount: 3, sequence: { height: 3 } })
    const fresh = await open(genesis, createLogIdentity(), clock)
    await give(fresh, AUTHORITY_DOMAIN, a.heldEntries(AUTHORITY_DOMAIN)!)
    await fresh.ingestCertificates(a.sequenceCertificates(AUTHORITY_DOMAIN))
    await vi.waitFor(() => { expect(rules(fresh)).toEqual(rules(a)) })
  }, 60_000)

  it('a device starts from a state of them, and goes on with the batches after it', async () => {
    const { clock, genesis, owner, writer, a, w, q, r } = await orderedLog('ordered')
    await write(w, 'before')
    for (let i = 0; i < 2; i++) await settle(clock, WINDOW + 10, a, w, q, r)
    const { height, head } = rules(a).sequence!, { finalThroughMs } = rules(a), state = (await a.exportCheckpoint('/'))!
    const fresh = await open(genesis, createLogIdentity(), clock)
    fresh.keys.add(owner.publicKey)
    for (const bundle of [(await a.exportCheckpoint(AUTHORITY_DOMAIN, { throughMs: state.base.throughMs }))!, state]) {
      const { domain } = bundle.base
      if (domain === AUTHORITY_DOMAIN) expect(bundle.base.throughMs).toBe(finalThroughMs)
      expect(await fresh.installCheckpoints([handedOver(fresh, (await a.signCheckpoint(bundle.base))!, bundle)])).toEqual({ installed: [domain], refused: [] })
    }
    expect(rules(fresh)).toMatchObject({ finalThroughMs, sequence: { height, head } })

    clock.t += 10
    expect(await a.submitAuthority([{ relation: 'revoke_device', principalHex: writer.id }])).toMatchObject({ ok: true })
    for (let i = 0; i < 3; i++) await settle(clock, QUIET + 10, a, w, q, r, fresh)
    expect(rules(a).sequence!.height).toBeGreaterThan(height)
    expect(rules(fresh)).toMatchObject({ finalCount: 2, sequence: { height: rules(a).sequence!.height, head: rules(a).sequence!.head } })
    expect(fresh.authority!.can(writer.id, 'write', '/', clock.t)).toBe(false)
    expect(fresh.getEngine().getTopicState('list')).toEqual(['before'])
  }, 60_000)

  it('a service judges by them as devices do, also after it opened again, and brings a new device the batches', async () => {
    const clock = { t: 1_000_000 }, [owner, writer, orderer, stranger] = Array.from({ length: 4 }, () => createLogIdentity()) as [Identity, Identity, Identity, Identity]
    const kept = new MemoryBytesStore(), identity = createLogIdentity(), service = () => new LogService({ identity, store: kept, now: () => clock.t, autoVote: false })
    let host = service()
    const genesis = await createLog(host, {
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, signers: withPasskey(owner),
      settings: { [AUTHORITY_DOMAIN]: { order: by(orderer) }, '/': { order: by(orderer) } },
      initialAuthority: [...admitAs(writer.publicKeyHex, 'writer'), ...admitAs(orderer.publicKeyHex, 'reader')],
    })
    const at = (who: Identity) => LogSession.open({
      logId: genesis.logId, genesis, identity: who, orderingKey: orderingKeyOf(who), gatherMs: 0, programs: [LIST], host,
      initialBindings: [{ topic: 'list', programHash: LIST.hash, initialState: [] }], now: () => clock.t,
    })
    const sync = async (...sessions: LogSession[]): Promise<void> => { for (const s of [...sessions, ...sessions, ...sessions]) await s.syncWithHost() }
    const [a, w, q] = [await at(owner), await at(writer), await at(orderer)]
    await sync(a, w, q)
    await write(w, 'one')
    clock.t += 50
    expect(await a.submitAuthority([...admitAs(stranger.publicKeyHex, 'reader')])).toMatchObject({ ok: true })
    clock.t += QUIET + 10
    await sync(w, q, a)
    clock.t += QUIET + 10
    await sync(w, q, a)
    const { height } = rules(a).sequence!, through = rules(a).finalThroughMs!
    expect(height).toBeGreaterThan(0)

    // Dated while the rules were open, it comes to the service after they were closed: it counts from after that
    const was = clock.t
    expect(through).toBeGreaterThan(genesis.createdAtMs + 50)
    clock.t = through - 5
    const removal = await a.submitAuthority([{ relation: 'revoke_device', principalHex: writer.id }])
    clock.t = was
    if (!removal.ok) throw new Error(removal.reason)
    await sync(a)
    expect(a.authority!.positionOf(a.authority!.entries().get(removal.factId)!)).toBe(through + 1)
    const refusals = async (s: LogSession) => (await s.syncWithHost()).rejected.map(r => r.code)
    const early = await write(w, 'two', through - 1), late = await write(w, 'three', through + 2)
    expect(await refusals(w)).toEqual(['UNAUTHORIZED'])
    expect([w.factStatus('/', early), w.factStatus('/', late)]).toEqual(['provisional', 'unknown'])
    host = service()
    expect((await host.pullAfter(genesis.logId, AUTHORITY_DOMAIN, '')).entries.map(e => e.id)).toContain(removal.factId)
    for (let i = 0; i < 3; i++) { clock.t += QUIET + 10; await sync(q, a, w) }
    const fresh = await at(stranger), later = await at(stranger), bundle = (await a.exportCheckpoint(AUTHORITY_DOMAIN))!
    // One of them starts from the rules' state, and needs those before it for the entries from before
    later.keys.add(owner.publicKey)
    expect(await later.installCheckpoints([handedOver(later, (await a.signCheckpoint(bundle.base))!, bundle)])).toEqual({ installed: [AUTHORITY_DOMAIN], refused: [] })
    await sync(fresh, later)
    for (const s of [a, w, q, fresh, later]) {
      // A branch with an order goes by the rights at the place there, which came after the removal
      expect(texts(s)).toEqual(['one'])
      expect(s.settledEngine()!.getOutcome(early, 0)?.status).toBe('rejected')
      expect(rules(s).sequence).toMatchObject({ height: rules(q).sequence!.height, head: rules(q).sequence!.head, conflicts: [] })
      if (s !== later) expect(s.factStatus(AUTHORITY_DOMAIN, removal.factId)).toBe('final')
    }
  }, 60_000)

  it('the owner replaces them in one act, which names the last batch by itself', async () => {
    const clock = { t: 1_000_000 }, [owner, writer, first, second] = Array.from({ length: 4 }, () => createLogIdentity()) as [Identity, Identity, Identity, Identity]
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => clock.t, autoVote: false })
    const genesis = await createLog(host, {
      creator: owner, creatorAccountId: 'owner', createdAtMs: clock.t, signers: withPasskey(owner),
      settings: { [AUTHORITY_DOMAIN]: { order: by(first) }, '/': { order: VOTES } },
      initialAuthority: [writer, first, second].flatMap(who => [...admitAs(who.publicKeyHex, 'reader')]),
    })
    const at = (identity: Identity) => LogApplicationSession.open({ genesis, identity, host, orderingKey: orderingKeyOf(identity), store: new MemoryBytesStore(), syncIntervalMs: 0, gatherMs: 0, now: () => clock.t })
    const app = await at(owner), one = await at(first), two = await at(second)
    const settled = async (...apps: LogApplicationSession[]) => { for (let i = 0; i < 3; i++) { clock.t += QUIET + 10; for (const a of [...apps, ...apps]) await a.session.syncWithHost() } }
    await settled(app, one, two)
    const { height, head } = rules(app.session).sequence!
    expect(height).toBeGreaterThan(0)
    await one.close()

    clock.t += 10
    expect(await app.session.submitAuthority([{ relation: 'revoke_device', principalHex: writer.id }])).toMatchObject({ ok: true })
    await settled(app, two)
    expect(rules(app.session)).toMatchObject({ sequence: { height, head } })
    const orders = { [AUTHORITY_DOMAIN]: bytesToHex(encodeKernelCbor(finalityBinding(by(second)))) }
    expect((await app.changeSigners([{ orders }], { with: [owner, passkeyOf(owner)] })).step?.number).toBe(1)
    await settled(two, app)
    for (const { session } of [app, two]) {
      expect(rules(session).sequence).toMatchObject({ height: height + 1, conflicts: [] })
      expect(session.authority!.unplaced()).toEqual([])
      expect(session.authority!.can(writer.id, 'read', '/', clock.t)).toBe(false)
    }
    await app.close()
    await two.close()
  }, 60_000)
})
