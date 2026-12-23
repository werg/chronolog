import { perfCounters } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { stateRootOf } from './domain-tree.js'
import { LogApplicationSession } from './log-application.js'
import { notaryPolicy } from './log-anchors.js'
import { deviceSubjectOf } from './datalog-authority.js'
import { PAGE } from '@chronolog/authority'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from './log-session.js'

// The live (provisional) fold goes on from itself (log-session.ts `#appendLive`, `#resumeLive`): a
// fact after its tip folds onto it, whether this device authored it or it arrived; a fact inside it
// folds again from the nearest engine kept before it. Every way of reaching a fold reaches the same
// one: written incrementally, refolded from the start, and restored on reopen.

// Order-sensitive on purpose: a fold applied out of order gives another `h`
const LEDGER = `export default {
  reduce(state, tx) {
    const s = state ?? { n: 0, h: 0 }
    const v = (tx.payload && tx.payload.v) || 0
    return { ok: true, state: { n: s.n + 1, h: (s.h * 31 + v + 7) % 1000003 } }
  },
  query(state) { return state },
}`
const SLACK = 1_000
const STEP_MS = 10

const reduces = () => perfCounters()['vm.reduce'] ?? 0
const counter = (name: string) => perfCounters()[`session.live-fold.${name}`] ?? 0

async function page() {
  const identity = createLogIdentity()
  const clock = { offsetMs: 0 }
  const now = () => Date.now() + clock.offsetMs
  const host = new LogService({ identity, store: new MemoryBytesStore(), now, autoAnchor: false })
  const owner = createLogIdentity()
  const writer = createLogIdentity()
  const genesis = await createLog(host, {
    creator: owner,
    finality: notaryPolicy(identity.publicKeyHex, { slackMs: SLACK, intervalMs: 0 }),
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['ledger', 'extra'] }],
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(LEDGER), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'app', topic: 'ledger', module, initialState: { n: 0, h: 0 } })).ok).toBe(true)
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (const app of apps) await app.sync()
    await host.anchor()
    clock.offsetMs += SLACK + 1
    await host.anchor()
    for (const app of apps) { await app.sync(); await app.sync() }
  }
  const open = async (store: MemoryBytesStore, who = writer) => {
    const app = await LogApplicationSession.open({ genesis, identity: who, host, store, syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    // The module's code comes with the first sync: writes before it wait for it (an interruption)
    await app.sync()
    return app
  }
  /** `count` writes, each STEP_MS after the last (room to author one between two of them). */
  const writes = async (app: LogApplicationSession, from: number, count: number) => {
    const times: number[] = []
    for (let i = 0; i < count; i++) {
      clock.offsetMs += STEP_MS
      await app.write('ledger', 'add', { v: from + i })
      // This write is the newest command
      times.push((await allHistory(app)).at(-1)!.authorTimeMs!)
    }
    return times
  }
  const third = createLogIdentity()
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: third.publicKeyHex, role: 'writer' })
  // A bound topic changes its program with `rebindTopic` (binding it again is refused); an unbound one is bound
  const rebind = async (source: string, topic = 'ledger') => {
    const hash = `cas:sha256-${await cas.put(new TextEncoder().encode(source), [], 'public')}`
    const res = topic === 'ledger'
      ? await setup.rebindTopic({ topic, module: hash })
      : await setup.bindTopic({ domain: 'app', topic, module: hash, initialState: { n: 0, h: 0 } })
    expect(res.ok).toBe(true)
  }
  return { open, settle, writes, owner, writer, third, setup, rebind, clock }
}

/** A copy of a device store with no kept fold: opening it folds every fact again from the start. */
async function refoldedCopy(store: MemoryBytesStore): Promise<MemoryBytesStore> {
  const copy = new MemoryBytesStore()
  for (const key of await store.keys()) if (!/\/fs\//u.test(key)) await copy.put(key, (await store.get(key))!)
  return copy
}

/** Everything a fold leaves that a reader can see: state root and state, outcomes. */
function foldOf(app: LogApplicationSession) {
  const engine = app.session.getEngine('app')
  const outcomes = [...engine.listOutcomes()].sort((a, b) => `${a.factId}:${a.partIndex}`.localeCompare(`${b.factId}:${b.partIndex}`))
  return { root: stateRootOf(engine), state: engine.exportState(), outcomes }
}

async function allHistory(app: LogApplicationSession) {
  const commands = []
  let cursor: string | undefined
  for (;;) {
    const page = await app.history({ limit: 256, ...(cursor !== undefined ? { cursor } : {}) })
    commands.push(...page.commands)
    if (!page.more) return commands
    cursor = page.next
  }
}

/** The same fold three ways: this session's (incremental), the store opened afresh (refolded), the store reopened (restored). */
async function expectSameFold(app: LogApplicationSession, store: MemoryBytesStore, open: (store: MemoryBytesStore) => Promise<LogApplicationSession>, facts: number) {
  const before = reduces()
  const refolded = await open(await refoldedCopy(store))
  // (At least: its first sync can bring an authority fact that has it fold its tail again)
  expect(reduces() - before).toBeGreaterThanOrEqual(facts)
  expect(foldOf(app)).toEqual(foldOf(refolded))
  expect(await allHistory(app)).toEqual(await allHistory(refolded))
  await refolded.close()
}

describe('the live fold goes on from itself', () => {
  it('a replica finalizes an unchanged live tip without replay and skips unchanged snapshot exports', async () => {
    const { open, settle, writes, owner } = await page()
    const store = new MemoryBytesStore()
    const author = await open(new MemoryBytesStore(), owner)
    const reader = await open(store)
    await writes(author, 0, 5)
    await author.sync()
    await reader.sync()
    expect(reader.session.unfinalFacts('app')).toBe(5)
    await reader.session.flush()
    const before = foldOf(reader)
    const changes = vi.fn()
    const off = reader.session.onChange(changes)
    const exports = vi.spyOn(reader.session.getEngine('app'), 'exportState')
    await reader.sync()
    await reader.session.flush()
    expect.soft(exports).not.toHaveBeenCalled()
    off()
    expect(changes).not.toHaveBeenCalled()
    exports.mockRestore()
    const start = reduces()
    await settle(reader)
    expect(reader.session.unfinalFacts('app')).toBe(0)
    expect(reduces() - start).toBe(0)
    expect(foldOf(reader)).toEqual(before)
    await reader.session.flush()
    await expectSameFold(reader, store, open, 5)
    await reader.close()
    await author.close()
    const restored = await open(store)
    expect(foldOf(restored)).toEqual(before)
    await restored.close()
  })

  it('folds a write after its tip once, on a long page as on a short one; syncing and finality fold nothing again; incremental, refolded and restored folds are the same, provisional and final', async () => {
    const { open, settle, writes } = await page()
    const store = new MemoryBytesStore()
    const app = await open(store)

    // A short page and a long one: each write folds exactly its own fact
    for (const [from, count] of [[0, 4], [4, 196]] as const) {
      const r = reduces(), appended = counter('appended')
      await writes(app, from, count)
      expect(reduces() - r).toBe(count)
      expect(counter('appended') - appended).toBe(count)
    }
    const r1 = reduces(), refolded1 = counter('refolded')
    // The host takes them and answers with its receipts: the fold holds them already
    await app.sync()
    expect(reduces() - r1).toBe(0)
    expect(counter('refolded') - refolded1).toBe(0)
    expect((await app.query<{ n: number }>('ledger', null)).n).toBe(200)
    expect(app.session.finality('app').finalThroughMs).toBeNull()
    await app.session.flush()
    await expectSameFold(app, store, open, 200)

    // Final: the settled fold takes the final facts (once each); the live fold folds nothing again
    const r2 = reduces(), refolded2 = counter('refolded')
    await settle(app)
    expect(app.session.finality('app').finalThroughMs).not.toBeNull()
    expect(app.session.unfinalFacts('app')).toBe(0)
    expect(counter('refolded') - refolded2).toBe(0)
    expect(reduces() - r2).toBeLessThanOrEqual(200)
    expect((await app.history({ limit: 1, final: true })).commands[0]?.final).toBe(true)
    const r3 = reduces()
    await writes(app, 200, 3)
    expect(reduces() - r3).toBe(3)
    await app.session.flush()
    await expectSameFold(app, store, open, 203)

    // Reopened: the kept fold, nothing folded again, the same fold
    const expected = foldOf(app)
    await app.close()
    const r4 = reduces()
    const restored = await open(store)
    expect(reduces() - r4).toBe(0)
    await restored.session.holdEarlier('app')
    expect(reduces() - r4).toBe(0)
    expect(foldOf(restored)).toEqual(expected)
    await restored.close()
  }, 180_000)

  it('folds a fact authored inside the live fold again from the nearest kept engine before it, as a refold folds it; one arriving after the tip folds onto it', async () => {
    const { open, settle, writes, owner } = await page()
    const store = new MemoryBytesStore()
    const app = await open(store)
    const times = await writes(app, 0, 200)
    await app.sync()
    expect((await app.query<{ n: number }>('ledger', null)).n).toBe(200)

    // This device authors one between its 151st and 152nd writes: the 49 after it fold again,
    // from a kept engine at most one keeping interval before it, not all 200 from the start
    const behind = 151
    let r = reduces()
    const refolded = counter('refolded') + counter('extended')
    await app.write('ledger', 'add', { v: -1 }, { authorTimeMs: times[behind - 1]! + STEP_MS / 2 })
    const refoldedNow = reduces() - r
    expect(refoldedNow).toBeGreaterThanOrEqual(200 - behind + 1)
    expect(refoldedNow).toBeLessThanOrEqual(200 - behind + 1 + 64)
    expect(counter('refolded') + counter('extended') - refolded).toBe(refoldedNow)
    await app.sync()
    await app.session.flush()
    await expectSameFold(app, store, open, 201)

    // Another member's facts arrive: one dated inside this device's live fold (again from a kept
    // engine), then one after its tip (onto it, one fold)
    const ownerStore = new MemoryBytesStore()
    const other = await open(ownerStore, owner)
    await other.write('ledger', 'add', { v: -2 }, { authorTimeMs: times[20]! + STEP_MS / 2 })
    await other.sync()
    r = reduces()
    await app.sync()
    expect(reduces() - r).toBeGreaterThanOrEqual(202 - 22)
    expect(reduces() - r).toBeLessThanOrEqual(202 - 22 + 64)
    await writes(other, 1000, 1)
    await other.sync()
    r = reduces()
    await app.sync()
    expect(reduces() - r).toBe(1)
    await app.session.flush()
    await expectSameFold(app, store, open, 203)

    // Final as well: the same fold every way, and on reopen
    await settle(app, other)
    expect(app.session.unfinalFacts('app')).toBe(0)
    expect(foldOf(app)).toEqual(foldOf(other))
    await app.session.flush()
    await expectSameFold(app, store, open, 203)
    const expected = foldOf(app)
    await app.close()
    r = reduces()
    const restored = await open(store)
    expect(reduces() - r).toBe(0)
    await restored.session.holdEarlier('app')
    expect(reduces() - r).toBe(0)
    expect(foldOf(restored)).toEqual(expected)
    for (const s of [restored, other]) await s.close()
  }, 240_000)

  it('folds a fact dated further back than the dense copies again from a sparse copy, not from the start', async () => {
    const { open, writes } = await page()
    const store = new MemoryBytesStore()
    const app = await open(store)
    const times = await writes(app, 0, 300)
    await app.sync()
    // The dense copies cover the last 64 facts (from 240 on); the sparse ones are every 64 (64, 128,
    // 192). One authored between the 200th and 201st write folds again from the copy at 192:
    // 300 - 192 + 1 folds, where 128-fact spacing folds from 128 and no sparse copy folds all 301
    // from the start (nothing is final here)
    const behind = 200
    const r = reduces()
    await app.write('ledger', 'add', { v: -1 }, { authorTimeMs: times[behind - 1]! + STEP_MS / 2 })
    expect(reduces() - r).toBeGreaterThanOrEqual(300 - behind + 1)
    expect(reduces() - r).toBeLessThanOrEqual(300 - 192 + 1)
    await app.sync()
    await app.session.flush()
    await expectSameFold(app, store, open, 301)
    await app.close()
  }, 240_000)

  it('folds again from before an authority fact dated inside the live fold, and from before a binding dated after a write behind it', async () => {
    const { open, writes, owner, third, setup, rebind, clock } = await page()
    const store = new MemoryBytesStore()
    const app = await open(store)
    const thirdApp = await open(new MemoryBytesStore(), third)
    const times = await writes(thirdApp, 0, 100)
    await thirdApp.sync()
    await app.sync()
    expect((await app.query<{ n: number }>('ledger', null)).n).toBe(100)

    // The third member reads only from a time between its 60th and 61st writes: those after it
    // are still held, but no longer its to make, wherever they were folded
    const subject = deviceSubjectOf(third.publicKeyHex)
    const demoted = await setup.submitAuthority([
      { relation: 'revoke_grant', subject, role: 'writer', target: PAGE },
      { relation: 'grant', subject, role: 'reader', target: PAGE },
    ], { authorTimeMs: times[59]! + STEP_MS / 2 })
    expect(demoted.ok).toBe(true)
    const r = reduces()
    await app.sync()
    expect(reduces() - r).toBeLessThanOrEqual(100 - 60 + 64)
    expect((await app.query<{ n: number }>('ledger', null)).n).toBe(60)
    await app.session.flush()
    // (A refold runs the program for the 60 only: the 40 after are refused before it runs)
    await expectSameFold(app, store, open, 60)
    expect((await allHistory(app)).length).toBe(100)

    // A new program for the topic and a first one for another topic, from a time after the fold's
    // tip, and a write authored between the two: it runs the program before, as a refold runs it
    const tip = (await allHistory(app)).at(-1)!.authorTimeMs!
    clock.offsetMs += 10 * STEP_MS
    await rebind(LEDGER.replace('+ v + 7', '+ v + 11'))
    await rebind(LEDGER, 'extra')
    await app.sync()
    const bound = app.session.authority!.bindings(Number.MAX_SAFE_INTEGER)
    const bindTime = Math.max(...[...app.session.authority!.facts().values()].map(f => f.authorTime ?? 0))
    expect(bindTime).toBeGreaterThan(tip + STEP_MS)
    expect([...bound.values()].some(b => b.topic === 'ledger')).toBe(true)
    // A live engine holding the newer binding cannot append this older write.
    // Rebuilding later would mask an incorrect append at the time of writing.
    const appended = counter('appended')
    await app.write('ledger', 'add', { v: 5 }, { authorTimeMs: tip + STEP_MS / 2 })
    expect(counter('appended')).toBe(appended)
    // A time asked for before the other topic's binding: every fold would refuse it
    // (TOPIC_UNBOUND_AT_TIME), so the write is refused at once
    await expect(app.write('extra', 'add', { v: 5 }, { authorTimeMs: tip + STEP_MS / 2 + 1 })).rejects.toThrow(/AUTHOR_TIME_BEFORE_BINDING/u)
    await app.sync()
    expect(await app.query('extra', null).catch(() => 'unbound')).toEqual({ n: 0, h: 0 })
    expect((await app.query<{ n: number }>('ledger', null)).n).toBe(61)
    await app.session.flush()
    await expectSameFold(app, store, open, 61)
    for (const s of [app, thirdApp]) await s.close()
    void owner
  }, 240_000)
})
