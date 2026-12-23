import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { SIGNATURE_RECEIPTS_TASK, computeFactId, type ComputeRunner, type DomainProgram, type SignatureCheck } from '@chronolog/kernel'
import { QuickJsSandbox } from '@chronolog/materializer'
import type { ReducerHost } from '@chronolog/materializer/reducer-host'
import { clearMLDSA65Memo } from '@chronolog/protocol/primitives'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { notaryPolicy } from './log-anchors.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, publishCheckpointClaim } from './log-session.js'

/**
 * A checkpoint claim is a candidate, not verified state (docs/CRDT_CONTRACT.md section 4): a
 * domain's fold cursor moves past a cut only from that cut's installed state, whose header hashes
 * to the claimed root. Anything else (a claim whose state is never loaded, a stored base altered
 * under its root, a sibling tab's cursor over a base this tab does not hold) means reading the
 * domain from the genesis or the last verified checkpoint.
 */

const COUNTER = 'export default { reduce(state, tx) { const n = (state && state.n) || 0; return { ok: true, state: { n: n + 1, last: tx.payload } } }, query(state) { return state } }'

const SLACK = 1_000

/** A service that anchors only when told to, on a clock it shares with the test's devices (log-checkpoint.test.ts). */
function anchoringService() {
  const identity = createLogIdentity()
  const clock = { offsetMs: 0 }
  const now = () => Date.now() + clock.offsetMs
  const host = new LogService({ identity, store: new MemoryBytesStore(), now, autoAnchor: false })
  const settlement = notaryPolicy(identity.publicKeyHex, { slackMs: SLACK, intervalMs: 0 })
  const settle = async (...syncs: readonly (() => Promise<unknown>)[]) => {
    for (const sync of syncs) await sync()
    await host.anchor()
    clock.offsetMs += SLACK + 1
    await host.anchor()
    for (const sync of syncs) { await sync(); await sync() }
  }
  return { host, now, settlement, settle }
}

async function publicPage() {
  const { host, now, settlement, settle } = anchoringService()
  const owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, finality: settlement, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }] })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: createLogIdentity().publicKeyHex, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
  return { host, owner, genesis, now, settle: (...apps: readonly LogApplicationSession[]) => settle(...apps.map(app => () => app.sync())) }
}

/** A compute pool that records the signature checks a session sends it (no receipts: every signature is still checked there). */
function recordingPool() {
  const sent: SignatureCheck[] = []
  const pool: ComputeRunner = {
    cap: 1, parallel: true, idle: 1, start: () => {},
    runTask: async <O,>(kind: string, input: unknown) => {
      if (kind === SIGNATURE_RECEIPTS_TASK) sent.push(...input as readonly SignatureCheck[])
      return (input as readonly unknown[]).map(() => []) as O
    },
    runBatch: async () => [],
  }
  return { pool, sent }
}

const verifies = () => perfCounters()['mldsa65.verify'] ?? 0
const reduces = () => perfCounters()['vm.reduce'] ?? 0

describe('checkpoint claims: the fold cursor moves past a cut only with its verified state', () => {
  it('a trusted claim over a state this device never loads never moves its fold cursor: sync replays every fact, cold and warm', async () => {
    const { host, now, settlement, settle } = anchoringService()
    const owner = createLogIdentity()
    const counter: DomainProgram = {
      hash: 'c0'.repeat(32),
      reduce: (state, _cmd, input) => ({ state: (typeof state === 'number' ? state : 0) + ((input as { delta?: number } | null)?.delta ?? 1) }),
    }
    const genesis = await createLog(host, { creator: owner, finality: settlement, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }] })
    const open = (identity: ReturnType<typeof createLogIdentity>, store?: MemoryBytesStore) => LogSession.open({
      logId: genesis.logId, identity, host, domains: genesis.domains, programs: [counter], now,
      initialBindings: [{ domain: 'app', topic: 'counter', programHash: counter.hash, initialState: 0 }],
      ...(store !== undefined ? { store } : {}),
    })
    const writer = await open(owner)
    await writer.bootFromHost()
    const syncs = () => writer.syncWithHost()
    const author = async (n: number) => { for (let i = 0; i < n; i++) await writer.authorCommand({ domain: 'app', topic: 'counter', command: 'inc', input: { delta: 1 } }) }
    await author(20)
    await settle(syncs)
    const { finalThroughMs, finalCount } = writer.finality('app')
    expect(finalCount).toBe(20)
    // An owner's claim through the first 20 facts, over a root that names no content anywhere
    const bogus = 'cd'.repeat(32)
    await publishCheckpointClaim(host, genesis.logId, { domain: 'app', throughMs: finalThroughMs!, stateRoot: bogus, content: [], signer: owner })
    await author(20)
    await settle(syncs)
    expect(writer.getEngine('app').getTopicState('counter')).toBe(40)
    const trusted = new Set([owner.publicKeyHex])

    // Cold: the answer offers the claim and only the facts past it; the device installs nothing
    const store = new MemoryBytesStore()
    const id = createLogIdentity()
    const reader = await open(id, store)
    const boot = await reader.bootFromHost({ trustedClaimers: trusted })
    expect(boot.response.bestCheckpoints.app?.stateRoot).toBe(bogus)
    expect(boot.response.deltaEntries.app).toHaveLength(20)
    expect(reader.checkpointBaseOf('app')).toBeUndefined()
    await reader.syncWithHost()
    expect(reader.getEngine('app').getTopicState('counter')).toBe(40)
    expect(reader.getEngine('app').computeStateRoot()).toBe(writer.getEngine('app').computeStateRoot())
    await reader.flush()

    // Warm: reopened from its own store, booting with the same trust again
    const again = await open(id, store)
    expect(again.getEngine('app').getTopicState('counter')).toBe(40)
    await again.bootFromHost({ trustedClaimers: trusted })
    await again.syncWithHost()
    expect(again.checkpointBaseOf('app')).toBeUndefined()
    expect(again.getEngine('app').getTopicState('counter')).toBe(40)
    expect(again.getEngine('app').computeStateRoot()).toBe(writer.getEngine('app').computeStateRoot())
  }, 120_000)

  it('a verified checkpoint installs its state and folds only the tail, cold and warm; a stored base that no longer matches its root is dropped with its cursor', async () => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    for (let i = 0; i < 120; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    expect((await app.publishCheckpoint('app')).length).toBe(1)
    for (let i = 0; i < 10; i++) await app.write('counter', 'inc', { after: i })
    await settle(app)
    const expected = app.session.getEngine('app').computeStateRoot()
    const coldRead = async (options: { readonly store?: MemoryBytesStore; readonly trust?: 'none' } = {}) => {
      clearMLDSA65Memo()
      resetPerfCounters()
      const t0 = performance.now()
      const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: options.store ?? new MemoryBytesStore(), syncIntervalMs: 0, now,
        ...(options.trust !== undefined ? { checkpoints: { trust: options.trust } } : {}) })
      await reader.caughtUp()
      const n = (await reader.query<{ n: number }>('counter', null)).n
      return { reader, n, ms: performance.now() - t0, reduces: reduces(), verifies: verifies() }
    }
    const store = new MemoryBytesStore()
    const fromCheckpoint = await coldRead({ store })
    expect([...fromCheckpoint.reader.checkpointNotes]).toEqual([])
    expect(fromCheckpoint.reader.session.checkpointBaseOf('app')?.entryCount).toBe(120)
    expect(fromCheckpoint.n).toBe(130)
    expect(fromCheckpoint.reader.session.getEngine('app').computeStateRoot()).toBe(expected)
    // The tail's work, not the history's
    expect(fromCheckpoint.reduces).toBeLessThanOrEqual(10 + 3)
    await fromCheckpoint.reader.close()
    const replay = await coldRead({ trust: 'none' })
    expect(replay.n).toBe(130)
    expect(replay.reduces).toBeGreaterThanOrEqual(130)
    await replay.reader.close()
    console.info(`cold read 130 facts: checkpoint ${fromCheckpoint.ms.toFixed(0)} ms (${fromCheckpoint.reduces} reduces, ${fromCheckpoint.verifies} verifies), replay ${replay.ms.toFixed(0)} ms (${replay.reduces} reduces, ${replay.verifies} verifies)`)
    expect(fromCheckpoint.verifies).toBeLessThan(replay.verifies)

    // Warm: the installed base and the tail come back from the store, nothing before the cut is folded
    resetPerfCounters()
    const warm = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store, syncIntervalMs: 0, now })
    expect((await warm.query<{ n: number }>('counter', null)).n).toBe(130)
    expect(reduces()).toBeLessThanOrEqual(10 + 3)
    await warm.close()

    // The stored base's state altered under its root: never a starting point, and its cursor goes with it
    const { decodeKernelCbor, encodeKernelCbor } = await import('@chronolog/kernel')
    const key = (await store.keys()).find(k => k.endsWith('/cb/app'))!
    const record = decodeKernelCbor((await store.get(key))!) as { stateRoot: string; header: string }
    expect(record.header).toContain('"n":120')
    await store.put(key, encodeKernelCbor({ ...record, header: record.header.replace('"n":120', '"n":1000') }))
    const damaged = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store, syncIntervalMs: 0, now })
    expect(damaged.session.checkpointBaseOf('app')).toBeUndefined()
    await damaged.session.flush()
    expect((await store.keys('ls/')).filter(k => /\/(cb|sc)\/app$/u.test(k))).toEqual([])
    await damaged.caughtUp()
    expect((await damaged.query<{ n: number }>('counter', null)).n).toBe(130)
    expect(damaged.session.getEngine('app').computeStateRoot()).toBe(expected)
    for (const s of [damaged, app]) await s.close()
  }, 120_000)

  it('a catch-up past a checkpoint floor prewarms nothing behind it: only the facts the device checks reach the pool', async () => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    for (let i = 0; i < 40; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    expect((await app.publishCheckpoint('app')).length).toBe(1)
    for (let i = 0; i < 5; i++) await app.write('counter', 'inc', { after: i })
    await settle(app)
    const { pool, sent } = recordingPool()
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now,
      sandbox: new QuickJsSandbox(), reducerHost: pool as unknown as ReducerHost })
    await reader.caughtUp()
    const floor = reader.session.checkpointBaseOf('app')?.throughMs
    expect(reader.session.checkpointBaseOf('app')?.entryCount).toBe(40)
    expect(floor).toBeDefined()
    // Written after the reader's boot: a peer offering everything it holds brings 40 behind the
    // floor, 5 the reader holds and these 10 new ones
    for (let i = 0; i < 10; i++) await app.write('counter', 'inc', { late: i })
    const offered = app.session.heldFacts('app')!
    expect(offered.filter(f => (f.authorTime ?? 0) <= floor!).length).toBeGreaterThanOrEqual(40)
    sent.length = 0
    const result = await reader.session.ingestPeerFacts('app', offered)
    expect(result.rejected).toBe(0)
    expect(result.added.length).toBe(10)
    const prewarmed = sent.map(c => 'fact' in c ? c.fact : undefined)
    expect(prewarmed.every(f => f !== undefined && (f.authorTime ?? 0) > floor!)).toBe(true)
    expect(prewarmed.length).toBe(10)
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(55)
    for (const s of [reader, app]) await s.close()
  }, 120_000)

  it('a private catch-up past a checkpoint floor prewarms no envelope behind it', async () => {
    const { host, now, settlement, settle } = anchoringService()
    const owner = createLogIdentity()
    const groupId = 'b3'.repeat(32)
    const key = generateEpochKey()
    const genesis = await createLog(host, { creator: owner, finality: settlement, domains: [{ domain: 'app', privacy: { content: { group: groupId } }, isDefaultDomain: true, topics: ['counter'] }], initialGroups: [groupEpoch(groupId, key)] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    app.session.setGroupKey(groupId, 1, key)
    await app.sync()
    for (let i = 0; i < 40; i++) await app.write('counter', 'inc', { i })
    await settle(() => app.sync())
    expect((await app.publishCheckpoint('app')).length).toBe(1)
    for (let i = 0; i < 5; i++) await app.write('counter', 'inc', { after: i })
    await settle(() => app.sync())
    const { pool, sent } = recordingPool()
    // The owner's second device, keyed: its boot starts the private domain from the checkpoint
    const reader = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now,
      sandbox: new QuickJsSandbox(), reducerHost: pool as unknown as ReducerHost })
    reader.session.setGroupKey(groupId, 1, key)
    await reader.caughtUp()
    await reader.caughtUp()
    expect(reader.session.checkpointBaseOf('app')?.entryCount).toBe(40)
    const floor = reader.session.checkpointBaseOf('app')!.throughMs
    for (let i = 0; i < 10; i++) await app.write('counter', 'inc', { late: i })
    await app.sync()
    const { envelopes } = await app.session.peerFacts('app', app.session.heldFacts('app')!.map(computeFactId))
    expect(envelopes.length).toBe(55)
    expect(envelopes.filter(e => e.authorTime !== null && e.authorTime <= floor).length).toBeGreaterThanOrEqual(40)
    sent.length = 0
    const result = await reader.session.ingestPeerEnvelopes('app', envelopes)
    expect(result.rejected).toBe(0)
    expect(result.added.length).toBe(10)
    const prewarmed = sent.map(c => 'envelope' in c ? c.envelope : undefined)
    expect(prewarmed.every(e => e !== undefined && e.authorTime !== null && e.authorTime > floor)).toBe(true)
    // Every envelope after the floor (the 10 new and the 5 the reader holds, whose outer headers name
    // no fact, so the loop opens them again), none of the 40 behind it
    expect(prewarmed.length).toBe(envelopes.filter(e => e.authorTime !== null && e.authorTime > floor).length)
    expect(prewarmed.length).toBe(15)
    expect(envelopes.every(e => e.outerNoticeHeader?.factHash === undefined)).toBe(true)
    expect((await reader.query<{ n: number }>('counter', null)).n).toBe(55)
    for (const s of [reader, app]) await s.close()
  }, 120_000)

  it("a sibling tab's cursor past a checkpoint this tab does not hold is not taken: the tab replays rather than fold the tail alone", async () => {
    const { host, owner, genesis, now, settle } = await publicPage()
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    for (let i = 0; i < 40; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    expect((await app.publishCheckpoint('app')).length).toBe(1)
    for (let i = 0; i < 5; i++) await app.write('counter', 'inc', { after: i })
    await settle(app)
    const store = new MemoryBytesStore()
    const id = createLogIdentity()
    // Two tabs of one profile; the second trusts no claims and has not read the domain yet
    const replaying = await LogApplicationSession.open({ genesis, identity: id, host, store, syncIntervalMs: 0, now, checkpoints: { trust: 'none' } })
    const installing = await LogApplicationSession.open({ genesis, identity: id, host, store, syncIntervalMs: 0, now })
    await installing.caughtUp()
    expect(installing.session.checkpointBaseOf('app')).toBeDefined()
    await installing.session.flush()
    await replaying.syncFromStore()
    await replaying.caughtUp()
    expect(replaying.session.checkpointBaseOf('app')).toBeUndefined()
    expect((await replaying.query<{ n: number }>('counter', null)).n).toBe(45)
    expect(replaying.session.getEngine('app').computeStateRoot()).toBe(app.session.getEngine('app').computeStateRoot())
    for (const s of [replaying, installing, app]) await s.close()
  }, 120_000)

  it('a fresh member whose key arrives after its first sync starts the private domain from the checkpoint, whatever a peer offers first', async () => {
    const { host, now, settlement, settle } = anchoringService()
    const owner = createLogIdentity()
    const groupId = 'b2'.repeat(32)
    const key = generateEpochKey()
    const genesis = await createLog(host, { creator: owner, finality: settlement, domains: [{ domain: 'app', privacy: { content: { group: groupId } }, isDefaultDomain: true, topics: ['counter'] }], initialGroups: [groupEpoch(groupId, key)] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
    await setup.bootFromHost()
    const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    app.session.setGroupKey(groupId, 1, key)
    await app.sync()
    for (let i = 0; i < 40; i++) await app.write('counter', 'inc', { i })
    await settle(() => app.sync())
    expect((await app.publishCheckpoint('app')).length).toBe(1)
    for (let i = 0; i < 5; i++) await app.write('counter', 'inc', { after: i })
    await settle(() => app.sync())

    // A fresh device opens before it is a member (no key yet: nothing of the domain is readable),
    // is admitted, and gets its key sealed by the owner's device. `peerFirst`: before its next
    // boot, a peer holding the whole history offers it everything
    const fresh = async (peerFirst: boolean) => {
      const member = createLogIdentity()
      clearMLDSA65Memo()
      resetPerfCounters()
      const device = await LogApplicationSession.open({ genesis, identity: member, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
      await device.caughtUp()
      expect(device.session.heldForCheckpoint('app')).toBe(true)
      await app.admitMember({ principalHex: member.publicKeyHex, role: 'reader' })
      await device.caughtUp()
      await app.sync()
      if (peerFirst) {
        expect(await device.session.fetchGroupKeys()).toBe(1)
        expect((await reconcilePeerSessions(app.session, device.session)).b.factsReceived).toBe(0)
        expect(device.session.holdsFacts('app')).toBe(false)
      }
      // The key comes in this sync (or came above): the next boot starts the domain from the checkpoint
      await device.caughtUp()
      expect([...device.checkpointNotes]).toEqual([])
      expect(device.session.heldForCheckpoint('app')).toBe(false)
      expect(device.session.checkpointBaseOf('app')?.entryCount).toBe(40)
      expect((await device.query<{ n: number }>('counter', null)).n).toBe(45)
      expect(device.session.getEngine('app').computeStateRoot()).toBe(app.session.getEngine('app').computeStateRoot())
      const counted = perfCounters()
      // Exactly the tail's work: five reductions; five envelopes and their inner facts checked,
      // besides each authority fact and the one checkpoint claim (a replay: 45 reductions, and 45
      // envelopes and inner facts)
      expect(reduces()).toBe(5)
      expect(counted['mldsa65.verify:chronolog/enc-fact-outer/v1']).toBe(5)
      expect(counted['mldsa65.verify:chronolog/fact/v1']).toBe(device.session.authority!.size + 5)
      expect(counted['mldsa65.verify:chronolog/log-checkpoint/v1']).toBe(1)
      // Linked after the boot: the history behind the checkpoint is neither opened nor kept
      expect((await reconcilePeerSessions(app.session, device.session)).b.factsReceived).toBe(0)
      expect(counted['mldsa65.verify:chronolog/fact/v1']).toBe(perfCounters()['mldsa65.verify:chronolog/fact/v1'])
      return device
    }
    const viaService = await fresh(false)
    const viaPeer = await fresh(true)
    for (const s of [viaService, viaPeer, app]) await s.close()
  }, 120_000)
})
