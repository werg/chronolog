import { perfCounters } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { notaryPolicy } from './log-anchors.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from './log-session.js'

// A device keeps its own fold of each domain across reopen (log-session-fold-snapshot.ts): a reopen
// folds only the facts after it, and a kept fold that no longer matches what is held is discarded.

const COUNTER = 'export default { reduce(state, tx) { const n = (state && state.n) || 0; return { ok: true, state: { n: n + 1, last: tx.payload } } }, query(state) { return state } }'
const SLACK = 1_000
const FACTS = 40

const reduces = () => perfCounters()['vm.reduce'] ?? 0
const counter = (name: string) => perfCounters()[`session.fold-snapshot.${name}`] ?? 0

async function page() {
  const identity = createLogIdentity()
  const clock = { offsetMs: 0 }
  const now = () => Date.now() + clock.offsetMs
  const host = new LogService({ identity, store: new MemoryBytesStore(), now, autoAnchor: false })
  const owner = createLogIdentity()
  const writer = createLogIdentity()
  const genesis = await createLog(host, {
    creator: owner,
    settlement: notaryPolicy(identity.publicKeyHex, { slackMs: SLACK, intervalMs: 0 }),
    domains: [{ domain: 'app', label: 'public', isDefaultDomain: true, topics: ['counter'] }],
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module, initialState: { n: 0 } })).ok).toBe(true)
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (const app of apps) await app.sync()
    await host.anchor()
    clock.offsetMs += SLACK + 1
    await host.anchor()
    for (const app of apps) { await app.sync(); await app.sync() }
  }
  const open = (store: MemoryBytesStore, who = writer) => LogApplicationSession.open({ genesis, identity: who, host, store, syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
  return { open, settle, owner }
}

/** A copy of a device store without its kept folds: reopening it folds every fact again. */
async function withoutKeptFolds(store: MemoryBytesStore): Promise<MemoryBytesStore> {
  const copy = new MemoryBytesStore()
  for (const key of await store.keys()) if (!/\/fs\//u.test(key)) await copy.put(key, (await store.get(key))!)
  return copy
}

/** Everything a fold leaves in an engine that a reader can see: state, outcomes, effects. */
function foldOf(app: LogApplicationSession) {
  const engine = app.session.getEngine('app')
  const outcomes = [...engine.listOutcomes()].sort((a, b) => `${a.factId}:${a.partIndex}`.localeCompare(`${b.factId}:${b.partIndex}`))
  return { root: engine.computeStateRoot(), state: engine.exportState(), outcomes, effects: engine.listEffects() }
}

describe('a device keeps its own fold across reopen', () => {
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
    const record = decodeKernelCbor((await store.get(keptKey))!) as { settled: { state: { topics: [string, string | null, { n: number }][] } } }
    record.settled.state.topics[0]![2] = { n: 1_000 }
    await store.put(keptKey, encodeKernelCbor(record))
    const damagedBefore = reduces()
    const repaired = await open(store)
    expect(reduces() - damagedBefore).toBe(FACTS)
    expect((await repaired.query<{ n: number }>('counter', null)).n).toBe(FACTS)
    expect(foldOf(repaired)).toEqual(foldOf(refolded))
    for (const s of [repaired, refolded]) await s.close()
  }, 120_000)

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
