import { perfCounters } from '@chronolog/canonical'
import { computeFactId, DomainFoldEngine, decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { FoldPages } from './log-fold-pages.js'
import { LOG_FOLD_SNAPSHOT_FORMAT, type KeptTopic, type LogFoldSnapshot, type FoldWrite } from './log-session-fold-snapshot.js'
import { createAuthorityFact } from './datalog-authority.js'
import { LogApplicationSession } from './log-application.js'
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

/** Everything a fold leaves in an engine that a reader can see: state, outcomes. */
function foldOf(app: LogApplicationSession) {
  const engine = app.session.getEngine('app')
  const outcomes = [...engine.listOutcomes()].sort((a, b) => `${a.factId}:${a.partIndex}`.localeCompare(`${b.factId}:${b.partIndex}`))
  return { root: engine.computeStateRoot(), state: engine.exportState(), outcomes }
}

describe('a device keeps its own fold across reopen', () => {
  it('reopens a live domain by digest, shares the first demand read and preserves a pinned cut across a write', async () => {
    const { open } = await page(true)
    const store = new MemoryBytesStore()
    const first = await open(store)
    await first.sync()
    await first.write('counter', 'inc', { i: 1 })
    await first.write('other', 'inc', { i: 2 })
    await first.sync()
    const root = first.session.computeStateRoot()
    await first.close()
    const reads: string[] = []
    const get = store.get.bind(store)
    store.get = async key => {
      const bytes = await get(key)
      if (key.startsWith('fold-pages/') && bytes && !Array.isArray(decodeKernelCbor(bytes))) reads.push(key)
      return bytes
    }
    const app = await open(store, undefined, [])
    try {
      const cut = await app.readView()
      expect(app.session.computeStateRoot()).toBe(root)
      expect(reads).toEqual([])
      const pair = await Promise.all([cut.query('counter'), app.query('counter', null)])
      expect(pair).toEqual([{ n: 1, last: { i: 1 } }, { n: 1, last: { i: 1 } }])
      expect(reads).toHaveLength(1)
      expect(await cut.query('counter', {topic:'other'})).toMatchObject({ n: 10 })
      expect(reads).toHaveLength(2)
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
    for (const key of await store.keys()) if (/\/fs\/|^fold-pages\//u.test(key)) before.set(key, (await store.get(key))!)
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
      expect(reopened.history({ limit: 100 })).toEqual(refolded.history({ limit: 100 }))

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

    const pages = keys.filter(k => k.startsWith('fold-pages/'))
    expect(pages.length).toBeGreaterThan(0)
    const pageReads: string[] = []
    const get = store.get.bind(store)
    store.get = key => {
      if (key.startsWith('fold-pages/')) pageReads.push(key)
      return get(key)
    }

    // One stored fact goes missing (a torn write, a cleared record): the kept fold covers a fact not held
    const factKeys = keys.filter(k => /\/f\/app\//u.test(k))
    expect(factKeys.length).toBe(FACTS)
    // Held as stored and as received
    const id = factKeys[17]!.split('/').at(-1)!
    const missing = keys.filter(k => k.endsWith(`/app/${id}`))
    expect(missing.length).toBe(2)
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

    // A kept fold whose state was altered in storage is not used
    const record = decodeKernelCbor((await store.get(keptKey))!) as { settled: { topics: string[] } }
    const rowsKey = keys.find(k => k.endsWith(`/${record.settled.topics[0]!}`))!, rows = decodeKernelCbor((await store.get(rowsKey))!) as unknown[][]
    rows[0]![2] = 'f'.repeat(64)
    await store.put(rowsKey, encodeKernelCbor(rows))
    const damagedBefore = reduces()
    const repaired = await open(store)
    expect(reduces() - damagedBefore).toBe(FACTS)
    expect((await repaired.query<{ n: number }>('counter', null)).n).toBe(FACTS)
    expect(foldOf(repaired)).toEqual(foldOf(refolded))
    for (const s of [repaired, refolded]) await s.close()
  }, 120_000)

  it('does not use a kept fold whose stored state no longer matches its own digest, though every field reads well', async () => {
    const { open, settle } = await page()
    const store = new MemoryBytesStore()
    const app = await open(store)
    for (let i = 0; i < FACTS; i++) await app.write('counter', 'inc', { i })
    await settle(app)
    await app.close()
    const keptKey = (await store.keys()).find(k => k.endsWith('/fs/app'))!
    const record = decodeKernelCbor((await store.get(keptKey))!) as { settled: { authors: string[] } }
    record.settled.authors = []
    await store.put(keptKey, encodeKernelCbor(record))

    const before = reduces()
    const repaired = await open(store)
    expect(reduces() - before).toBe(FACTS)
    expect((await repaired.query<{ n: number }>('counter', null)).n).toBe(FACTS)
    await repaired.close()
  }, 120_000)

  it('writes only new topic pages, preserves the last published cut on interruption and detects page corruption', async () => {
    const store = new MemoryBytesStore()
    const pages = new FoldPages('log', 'app')
    const untouched = { data: 'untouched' }
    const cut = (n: number): LogFoldSnapshot<FoldWrite> => ({
      format: LOG_FOLD_SNAPSHOT_FORMAT, logId: 'log', domain: 'app',
      settled: { count: n, digest: String(n), outcomes: [], state: {
        topics: [['a', null, { n }], ['b', null, untouched]],
        lastOps: [], authorLastOps: [],
      } },
    })
    const writes: number[] = []
    const put = store.put.bind(store)
    store.put = (key, bytes) => {
      if (key.startsWith('fold-pages/')) writes.push(1)
      return put(key, bytes)
    }
    const putMany = store.putMany.bind(store)
    store.putMany = entries => { writes.push(entries.length); return putMany(entries) }
    await pages.stage(cut(1))(store, 'head')
    await pages.stage(cut(2))(store, 'head')
    // The two values and the page with their rows; then the one that changed, and that page
    expect(writes).toEqual([3, 2])
    expect(await store.keys('fold-pages/')).toHaveLength(3)
    const previous = (await store.get('head'))!
    store.put = (key, bytes) => key === 'head' ? Promise.reject(new Error('interrupted')) : put(key, bytes)
    await expect(pages.stage(cut(3))(store, 'head')).rejects.toThrow('interrupted')
    expect(await store.get('head')).toEqual(previous)
    const manifest = decodeKernelCbor(previous) as LogFoldSnapshot
    const reopened = new FoldPages('log', 'app')
    expect(await reopened.read(store, manifest.settled)).toEqual(cut(2).settled)
    const rows = decodeKernelCbor((await store.get('fold-pages/log/app/' + manifest.settled.topics[0]!))!) as KeptTopic[]
    const key = 'fold-pages/log/app/' + rows[0]![2]
    const cold = await reopened.read(store, manifest.settled, new Set())
    const engine = new DomainFoldEngine({ domain:'app', label:'public', topics:['a','b'], logId:'log' })
    engine.importState(cold!.state)
    await put(key, encodeKernelCbor({ n: 99 }))
    await expect(engine.hydrateTopics(['a'])).rejects.toThrow('FOLD_PAGE_CORRUPT')
    await engine.hydrateTopics(['b'])
    expect(engine.getTopicState('b')).toEqual(untouched)
    expect(await reopened.read(store, manifest.settled)).toBeNull()
  })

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
