import { perfCounters } from '@chronolog/canonical'
import { computeFactId, decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { stateRootOf } from './domain-tree.js'
import type { LogFoldSnapshot } from './log-session-fold-snapshot.js'
import { createAuthorityFact } from './datalog-authority.js'
import { LogApplicationSession } from './log-application.js'
import { memoryFrameLanePair, PeerFactLink } from './log-peer-facts.js'
import { notaryPolicy } from './log-anchors.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from './log-session.js'

// A device keeps its own fold of each domain across reopen (log-session-fold-snapshot.ts): a reopen
// folds only the facts after it, and a kept fold that no longer matches what is held is discarded.

const COUNTER = 'export default { reduce(state, tx) { const n = (state && state.n) || 0; return { ok: true, state: { n: n + 1, last: tx.payload } } }, query(state, input, ctx) { return input?.topic ? ctx.topic(input.topic) : state } }'
const SLACK = 1_000
const FACTS = 40

const reduces = () => perfCounters()['vm.reduce'] ?? 0
const counter = (name: string) => perfCounters()[`session.fold-snapshot.${name}`] ?? 0

async function page(sibling = false) {
  const identity = createLogIdentity()
  const clock: { offsetMs: number; stoppedAt?: number } = { offsetMs: 0 }
  const now = () => (clock.stoppedAt ?? Date.now()) + clock.offsetMs
  const host = new LogService({ identity, store: new MemoryBytesStore(), now, autoAnchor: false })
  const owner = createLogIdentity()
  const writer = createLogIdentity()
  const genesis = await createLog(host, {
    creator: owner,
    finality: notaryPolicy(identity.publicKeyHex, { slackMs: SLACK, intervalMs: 0 }),
    domains: [{ domain: 'app', isDefaultDomain: true, topics: sibling ? ['counter', 'other'] : ['counter'] }],
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
  if (sibling) expect((await setup.bindTopic({ domain: 'app', topic: 'other', module, initialState: { n: 9 } })).ok).toBe(true)
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (const app of apps) await app.sync()
    await host.anchor()
    clock.offsetMs += SLACK + 1
    await host.anchor()
    for (const app of apps) { await app.sync(); await app.sync() }
  }
  const open = (store: MemoryBytesStore, who = writer, residentTopics?: string[]) => LogApplicationSession.open({ ...(residentTopics && { residentTopics }), genesis, identity: who, host, store, syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
  return { open, settle, owner, writer, genesis, host, clock, now }
}

/** A copy of a device store without its kept folds: reopening it folds every fact again. */
async function withoutKeptFolds(store: MemoryBytesStore): Promise<MemoryBytesStore> {
  const copy = new MemoryBytesStore()
  for (const key of await store.keys()) if (!/\/fs\//u.test(key)) await copy.put(key, (await store.get(key))!)
  return copy
}

/** The parts of states read from here on. */
function partReads(store: MemoryBytesStore): string[] {
  const reads: string[] = [], get = store.get.bind(store)
  store.get = key => { if (key.startsWith('state-parts/')) reads.push(key); return get(key) }
  return reads
}

/** Everything a fold leaves in an engine that a reader can see: state, outcomes. */
function foldOf(app: LogApplicationSession) {
  const engine = app.session.getEngine('app')
  const outcomes = [...engine.listOutcomes()].sort((a, b) => `${a.factId}:${a.partIndex}`.localeCompare(`${b.factId}:${b.partIndex}`))
  return { root: stateRootOf(engine), state: engine.exportState(), outcomes }
}

describe('a device keeps its own fold across reopen', () => {
  it('reopens a live domain by digest, shares the first demand read and preserves a pinned cut across a write', async () => {
    const { open } = await page(true)
    const store = new MemoryBytesStore()
    const first = await open(store)
    await first.sync()
    // Too large to stand beside its name in the state's first parts
    const long = 'x'.repeat(20_000)
    await first.write('counter', 'inc', { i: 1, long })
    await first.write('other', 'inc', { i: 2, long: 'y'.repeat(20_000) })
    await first.sync()
    const root = first.session.computeStateRoot()
    await first.close()
    const reads = partReads(store)
    const app = await open(store, undefined, [])
    try {
      const cut = await app.readView()
      expect(app.session.computeStateRoot()).toBe(root)
      const before = reads.length
      const pair = await Promise.all([cut.query('counter'), app.query('counter', null)])
      expect(pair).toEqual([{ n: 1, last: { i: 1, long } }, { n: 1, last: { i: 1, long } }])
      const one = reads.length
      expect(one).toBeGreaterThan(before)
      expect(await cut.query('counter', {topic:'other'})).toMatchObject({ n: 10 })
      expect(reads.length).toBeGreaterThan(one)
      // Each part once, whoever asked
      expect(new Set(reads).size).toBe(reads.length)
      await app.write('other', 'inc', { i: 3 })
      expect(await cut.query('other')).toMatchObject({ n: 10 })
      expect(await app.query('other', null)).toMatchObject({ n: 11 })
      cut.release()
    } finally { await app.close() }
  }, 60_000)

  it('drops a fold kept from before an authority fact it was judged by was refused', async () => {
    const { open, owner, writer, genesis, host, clock, now } = await page()
    const store = new MemoryBytesStore(), other = await open(new MemoryBytesStore())
    let device = await open(store, owner)
    await device.sync(); await other.sync()
    clock.stoppedAt = Date.now()
    // Dated before the write, and heard of by this device only until it is too late
    const revoked = createAuthorityFact({ logId: genesis.logId, author: owner, authorTimeMs: now(), assertions: [{ relation: 'revoke_device', principalHex: writer.publicKeyHex }] })
    clock.offsetMs += SLACK + 500
    for (let i = 0; i < FACTS; i++) await other.write('counter', 'inc', { i })
    await other.sync()
    await device.session.ingestPeerFacts('authority', [revoked])
    await device.sync()
    expect(await device.query('counter', null)).toEqual({ n: 0 })
    await device.close()
    const before = new Map<string, Uint8Array>()
    for (const key of await store.keys()) if (/\/fs\/|^state-parts\//u.test(key)) before.set(key, (await store.get(key))!)
    expect(before.size).toBeGreaterThan(0)
    // The cut falls between the two: the writes are no more final than before
    await host.anchor()
    device = await open(store, owner)
    await device.sync(); await device.sync()
    expect(device.session.factStatus('authority', computeFactId(revoked))).toBe('refused')
    expect(device.session.finalCommands('app')).toEqual([])
    await device.close(); await other.close()
    // It stopped before it could save the fold again
    for (const [key, bytes] of before) await store.put(key, bytes)
    const reopened = await open(store, owner), cold = await open(await withoutKeptFolds(store), owner)
    try {
      expect(await cold.query('counter', null)).toEqual({ n: FACTS, last: { i: FACTS - 1 } })
      expect(foldOf(reopened)).toEqual(foldOf(cold))
    } finally { await reopened.close(); await cold.close() }
  }, 60_000)

  for (const settled of [true, false]) {
    it(`reopens ${settled ? 'final' : 'provisional'} facts without folding them again: the same state, outcomes and history as a refold`, async () => {
      const { open, settle } = await page()
      const store = new MemoryBytesStore()
      const app = await open(store)
      for (let i = 0; i < FACTS; i++) await app.write('counter', 'inc', { i })
      if (settled) await settle(app)
      else await app.sync()
      if (settled) expect(app.session.finality('app').finalThroughMs).not.toBeNull()
      // (This device's own writes go onto its live fold as it authors them, and are kept with it)
      await app.close()

      const reducesBefore = reduces(), restoredBefore = counter('restored')
      const reopened = await open(store)
      expect(reduces() - reducesBefore).toBe(0)
      expect(counter('restored') - restoredBefore).toBe(1)
      expect((await reopened.query<{ n: number }>('counter', null)).n).toBe(FACTS)

      // The same store folded again from the start reaches exactly what was restored
      const refoldBefore = reduces()
      const refolded = await open(await withoutKeptFolds(store))
      expect(reduces() - refoldBefore).toBe(FACTS)
      expect(foldOf(reopened)).toEqual(foldOf(refolded))
      expect(await reopened.history({ limit: 100 })).toEqual((await refolded.history({ limit: 100 })))

      // New facts fold onto the kept fold, and the next reopen keeps them too
      for (let i = 0; i < 3; i++) await reopened.write('counter', 'inc', { more: i })
      if (settled) await settle(reopened)
      await reopened.close()
      const again = reduces()
      const third = await open(store)
      // Settled or only authored, the three were kept with the fold
      expect(reduces() - again).toBe(0)
      expect((await third.query<{ n: number }>('counter', null)).n).toBe(FACTS + 3)
      for (const s of [third, refolded]) await s.close()
    }, 120_000)
  }

  it('discards a kept fold that no longer matches the facts held, and one damaged in storage: the domain folds again', async () => {
    const { open, settle } = await page()
    const store = new MemoryBytesStore()
    const app = await open(store)
    for (let i = 0; i < FACTS; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    await app.close()
    const keys = await store.keys()
    const keptKey = keys.find(k => k.endsWith('/fs/app'))!
    expect(keptKey).toBeDefined()

    expect(keys.some(k => k.startsWith('state-parts/'))).toBe(true)
    const pageReads = partReads(store)

    // One stored fact goes missing (a torn write, a cleared record): the kept fold covers a fact not held
    const factKeys = keys.filter(k => /^le\/[^/]+\/app\/.*\/f\//u.test(k))
    expect(factKeys.length).toBe(FACTS)
    // Held as stored and as received
    const id = factKeys[17]!.split('/').at(-1)!
    const missing = keys.filter(k => k.startsWith('le/') && k.endsWith(`/${id}`))
    expect(missing.map(k => k.split('/').at(4)).sort()).toEqual(['f', 'origin', 'r'])
    const missingBytes = await Promise.all(missing.map(async k => (await store.get(k))!))
    for (const k of missing) await store.delete(k)
    const discardedBefore = counter('discarded'), reducesBefore = reduces()
    const short = await open(store)
    expect(counter('discarded') - discardedBefore).toBe(1)
    expect(pageReads).toEqual([])
    expect(reduces() - reducesBefore).toBe(FACTS - 1)
    expect((await short.query<{ n: number }>('counter', null)).n).toBe(FACTS - 1)
    await short.close()
    // The fact comes back: the fold kept for the 39 is discarded in turn, and all 40 fold again
    for (const [i, k] of missing.entries()) await store.put(k, missingBytes[i]!)
    const whole = await open(store)
    expect((await whole.query<{ n: number }>('counter', null)).n).toBe(FACTS)
    const refolded = await open(await withoutKeptFolds(store))
    expect(foldOf(whole)).toEqual(foldOf(refolded))
    await whole.close()

    // A kept fold that names another state, and one whose parts were altered or are gone, are not used
    const record = decodeKernelCbor((await store.get(keptKey))!) as { settled: { state: { root: string } } }
    const { settled } = record as unknown as LogFoldSnapshot
    const damages: (() => Promise<void>)[] = [
      () => store.put(keptKey, encodeKernelCbor({ ...record, settled: { ...settled, state: { ...settled.state, root: 'f'.repeat(64) } } })),
      async () => { for (const k of await store.keys('state-parts/')) await store.put(k, (await store.get(k))!.map((b, i) => (i === 40 ? b ^ 1 : b))) },
      async () => { for (const k of await store.keys('state-parts/')) await store.delete(k) },
    ]
    for (const damage of damages) {
      await damage()
      const before = reduces()
      const repaired = await open(store)
      expect((await repaired.query<{ n: number }>('counter', null)).n).toBe(FACTS)
      expect(reduces() - before).toBe(FACTS)
      expect(foldOf(repaired)).toEqual(foldOf(refolded))
      await repaired.close()
    }
    await refolded.close()
  }, 120_000)

  it('writes the changed topic and the page of its row alone, however many topics there are', async () => {
    for (const many of [100, 10_000]) {
      const store = new MemoryBytesStore(), pages = new FoldPages('log', 'app')
      const values = Array.from({ length: many }, (_, i) => ({ i })), names = values.map((_, i) => `account/${String(i).padStart(6, '0')}`)
      const cut = (count: number): LogFoldSnapshot<FoldWrite> => ({
        format: LOG_FOLD_SNAPSHOT_FORMAT, logId: 'log', domain: 'app',
        settled: { count, digest: String(count), outcomes: [], state: {
          topics: names.map((name, i) => [name, 'p', values[i]] as const), lastOps: names.map((name, i) => [name, String(i)] as const), authorLastOps: [],
        } },
      })
      await pages.stage(cut(1))(store, 'head')
      let written = 0
      const putMany = store.putMany.bind(store)
      store.putMany = entries => { written += entries.length; return putMany(entries) }
      values[many / 2] = { i: -1 }
      await pages.stage(cut(2))(store, 'head')
      expect(written).toBe(2)
      expect(await new FoldPages('log', 'app').read(store, (decodeKernelCbor((await store.get('head'))!) as LogFoldSnapshot).settled)).toEqual(cut(2).settled)
      expect((await store.keys('fold-pages/')).length).toBeLessThan(many + many / 32 + 4)
    }
  })

  it('keeps the fold of a short history too: a reopen of an unchanged 5-fact domain runs no reducer', async () => {
    const { open } = await page()
    const store = new MemoryBytesStore()
    const app = await open(store)
    for (let i = 0; i < 5; i++) await app.write('counter', 'inc', { i })
    await app.sync()
    await app.close()
    expect((await store.keys()).some(k => /\/fs\//u.test(k))).toBe(true)
    const before = reduces(), restoredBefore = counter('restored')
    const reopened = await open(store)
    expect(reduces() - before).toBe(0)
    expect(counter('restored') - restoredBefore).toBe(1)
    expect((await reopened.query<{ n: number }>('counter', null)).n).toBe(5)
    // Reopening again without a change writes nothing new and still folds nothing
    await reopened.close()
    const again = reduces()
    const third = await open(store)
    expect(reduces() - again).toBe(0)
    await third.close()
  }, 60_000)
})

describe('a device starts a domain from a state of its own fold (`OwnBase`)', () => {
  /** How many rows of the log of `app` were read from the store since the last call. */
  const rowsRead = (store: MemoryBytesStore): (() => number) => {
    const scan = store.iteratePrefix.bind(store)
    let rows = 0
    store.iteratePrefix = async function* (prefix, options) {
      for await (const row of scan(prefix, options)) { if (/^le\/[^/]+\/app\//u.test(row.key)) rows++; yield row }
    }
    return () => { const read = rows; rows = 0; return read }
  }

  it('reads what follows it and nothing before, however long the log is, and the rest when somebody asks', async () => {
    const { open, settle } = await page()
    const store = new MemoryBytesStore(), taken = rowsRead(store), opened: number[] = []
    let app = await open(store), written = 0
    for (const upTo of [200, 600]) {
      while (written < upTo) {
        for (let i = 0; i < 50; i++) await app.write('counter', 'inc', { i: written++ }, { operationId: `op-${written}` })
        await settle(app)
      }
      await app.close()
      taken()
      const reduced = reduces()
      app = await open(store)
      opened.push(taken())
      expect(reduces() - reduced).toBe(0)
      expect(app.session.lacksEarlier('app')).toBe(true)
      expect((await app.query<{ n: number }>('counter', null)).n).toBe(upTo)
      expect(app.session.finality('app').finalCount).toBe(upTo)
      // Its own fold is nobody else's word
      expect(app.session.readEvidence('app').computation).toEqual({ kind: 'local-replay' })
    }
    // Statements of the signer and facts alike
    expect(opened[1]).toBeLessThan(400)
    expect(opened[1]! - opened[0]!).toBeLessThan(150)

    // The last ones are there; asking further back reads the whole, and folds none of it again
    const reduced = reduces()
    const tail = await app.history({ tail: true, limit: 10 })
    expect(tail.commands.map(c => (c.parts[0]!.input as { i: number }).i)).toEqual(Array.from({ length: 10 }, (_, i) => 590 + i))
    expect(app.session.lacksEarlier('app')).toBe(true)
    expect(await app.session.ownFactOfCommand('op-3')).not.toBeNull()
    expect(app.session.lacksEarlier('app')).toBe(true)
    expect(app.session.heldFacts('app')).toBeNull()
    const all = await app.history({ limit: 700 })
    expect(app.session.lacksEarlier('app')).toBe(false)
    expect(reduces() - reduced).toBe(0)
    expect(app.session.heldFacts('app')).toHaveLength(600)
    const refolded = await open(await withoutKeptFolds(store))
    expect(all).toEqual(await refolded.history({ limit: 700 }))
    expect(foldOf(app)).toEqual(foldOf(refolded))
    // It writes on, and goes on from there
    await app.write('counter', 'inc', { i: 600 })
    await settle(app)
    expect((await app.query<{ n: number }>('counter', null)).n).toBe(601)
    await app.close()
    await refolded.close()
    const again = await open(store)
    expect(again.session.lacksEarlier('app')).toBe(true)
    expect((await again.query<{ n: number }>('counter', null)).n).toBe(601)
    await again.close()
  }, 300_000)

  it('folds the history again without a fact that was withdrawn from before it', async () => {
    const { open, settle, owner } = await page()
    const store = new MemoryBytesStore(), admin = await open(new MemoryBytesStore(), owner)
    let app = await open(store), old = ''
    for (let i = 0; i < 200; i++) { const { id } = await app.write('counter', 'inc', { i }); if (i === 5) old = id }
    await settle(app, admin)
    await app.close()
    await admin.withdraw([old], { domain: 'app' })
    await settle(admin)
    app = await open(store)
    await settle(app, admin)
    expect((await app.query<{ n: number }>('counter', null)).n).toBe(199)
    expect(app.session.prunedBehind()).toEqual([])
    expect(foldOf(app)).toEqual(foldOf(admin))
    await app.close()
    await admin.close()
  }, 300_000)

  it('drops one whose state is gone from the store, and folds from the start', async () => {
    const { open, settle } = await page()
    const store = new MemoryBytesStore()
    let app = await open(store)
    for (let i = 0; i < 200; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    await app.close()
    for (const key of await store.keys('state-parts/')) await store.delete(key)
    const reduced = reduces()
    app = await open(store)
    expect((await app.query<{ n: number }>('counter', null)).n).toBe(200)
    expect(reduces() - reduced).toBe(200)
    expect(app.session.lacksEarlier('app')).toBe(false)
    await app.close()
  }, 300_000)

  it('gives a linked device what it lacks from the store, and compares with one that has the same nothing of the past', async () => {
    const { open, settle, genesis, owner, now } = await page()
    const store = new MemoryBytesStore()
    let app = await open(store)
    for (let i = 0; i < 200; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    await app.close()
    app = await open(store)
    const linked = async (other: LogApplicationSession) => {
      const [left, right] = memoryFrameLanePair(), stop = new AbortController(), violations: string[] = []
      const links = ([[app, left, true], [other, right, false]] as const).map(([{ session }, lane, initiator]) => new PeerFactLink({ session, lane, initiator, peerMayRead: () => true, selfReads: () => true, signal: stop.signal, onViolation: e => { violations.push(e.message) } }))
      for (const link of links) link.start()
      await vi.waitFor(async () => {
        for (const link of links) await link.settled()
        expect(links.some(link => link.busy)).toBe(false)
        expect((await other.query<{ n: number } | null>('counter', null))?.n).toBe(200)
      }, 60_000)
      stop.abort()
      expect(violations).toEqual([])
      return links.map(link => link.stats)
    }
    // One with nothing but the genesis, and no service
    const fresh = await LogApplicationSession.open({ genesis, identity: owner, store: new MemoryBytesStore(), syncIntervalMs: 0, now })
    const [given] = await linked(fresh)
    expect(given!.factsSent).toBeGreaterThanOrEqual(200)
    expect(app.session.lacksEarlier('app')).toBe(true)
    expect(fresh.session.finality('app').finalCount).toBe(200)
    const again = await linked(fresh)
    expect(again.map(stats => stats.factsSent + stats.statementsSent)).toEqual([0, 0])
    await app.session.holdEarlier('app')
    expect(foldOf(fresh)).toEqual(foldOf(app))
    await fresh.close()
    await app.close()
  }, 300_000)
})
