import { MemoryBytesStore, ContentAddressedStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import { describe, expect, it, onTestFinished, vi } from 'vitest'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { checkpointStateRoot } from './log-session-checkpoint-format.js'
import { createPseudonym } from './log-session-identity.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch, type LogPrincipalIdentity } from './log-session.js'
import type { BootResponse, StoredLogEntry } from './log-session-types.js'
import { decodeLogWire, encodeLogWire } from './log-wire.js'

/**
 * A device that wrote while it was away, and whose base another checkpoint then replaces: because
 * the service dropped the history it had not read, or because its base is an old version's
 * (docs/FINALITY.md). Installing one drops every fact behind its cut, so what the device wrote
 * itself is settled first (`LogSession.settleOwnWrites`): once in the log, or named to the person.
 */
const COUNTER = `export default {
  reduce(state, tx) { const id = (tx.payload && tx.payload.id) || 'x', seen = (state && state.seen) || {}; return { ok: true, state: { n: ((state && state.n) || 0) + 1, seen: tx.payload && tx.payload.id ? { ...seen, [id]: (seen[id] || 0) + 1 } : seen } } },
  query(state) { return state }
}`

const DAY = 86_400_000
/** A short covering window: the owner's device anchors the log, and its writes are final a few seconds on. */
const SLACK = 1_000

/** Where the writes of a page are: readable by all, or sealed under a group with hidden author times and authors. */
type Privacy = 'public' | 'sealed'

/** A page finalized by its service (`one`), or by two of three administrators' devices. */
async function smallPage(privacy: Privacy, signers: 'one' | 'three') {
  const notary = createLogIdentity(), owner = createLogIdentity(), admins = [createLogIdentity(), createLogIdentity()], writer = createLogIdentity()
  const clock = { t: 1_000_000 }, now = () => clock.t
  const host = new LogService({ identity: notary, store: new MemoryBytesStore(), now, autoAnchor: false })
  const groupId = 'b2'.repeat(32), key = generateEpochKey(), pseudonym = createPseudonym(), sealed = privacy === 'sealed'
  const genesis = await createLog(host, {
    creator: owner, createdAtMs: clock.t,
    finality: signers === 'one' ? notaryPolicy(notary.publicKeyHex, { slackMs: SLACK, intervalMs: 0 }) : { signers: { roles: ['owner', 'admin'] }, quorum: 2, slackMs: SLACK, intervalMs: 0 },
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['count'], ...(sealed ? { privacy: { content: { group: groupId }, authorTime: 'sealed' as const, author: 'pseudonym' as const } } : {}) }],
    ...(sealed ? { initialGroups: [groupEpoch(groupId, key, 1, [pseudonym.publicKey])] } : {}),
  })
  for (const admin of admins) await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: admin.publicKeyHex, role: 'admin' })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  if (sealed) setup.setGroupKey(groupId, 1, key, pseudonym.seed)
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'app', topic: 'count', module, initialState: { n: 0 } })).ok).toBe(true)
  await setup.close()

  /** The service as `writer` meets it: the entries whose bodies it `dropped` behind a checkpoint through `cut`, `down` that it is out of reach, `deaf` that its answers to a write are lost, `mute` that no statement of the page's signers comes, `unoffered` that it names no checkpoint. */
  const link = { dropped: new Set<string>(), cut: 0, down: false, deaf: false, mute: false, unoffered: false }
  /** Every entry of the page the owner's device read. */
  const read = new Set<string>()
  const drop = (entries: readonly StoredLogEntry[]) => entries.map(e => {
    if (!link.dropped.has(e.factId)) return e
    const { publicFact: _fact, encryptedEnvelope: _envelope, ...stub } = e
    return { ...stub, authorTime: Math.max(stub.authorTime, link.cut), pruned: true }
  })
  const pruning = new Proxy(host, { get(target, name) {
    const value = Reflect.get(target, name) as unknown
    if (typeof value !== 'function') return value
    return async (...args: unknown[]) => {
      if (link.down) throw new Error('OFFLINE')
      const answer = await (value as (...a: unknown[]) => unknown).apply(target, args)
      if (name === 'submitEntries' && link.deaf) throw new Error('ANSWER_LOST')
      if (name === 'pullAfter') {
        const page = answer as { entries: StoredLogEntry[]; anchors: unknown[] }
        return { ...page, entries: drop(page.entries), ...(link.mute && args[1] === 'app' ? { anchors: [] } : {}) }
      }
      if (name === 'boot') {
        const boot = answer as BootResponse
        return { ...boot, deltaEntries: Object.fromEntries(Object.entries(boot.deltaEntries).map(([d, entries]) => [d, drop(entries)])), ...(link.mute ? { anchors: { ...boot.anchors, app: [] } } : {}), ...(link.unoffered ? { bestCheckpoints: { ...boot.bestCheckpoints, app: null } } : {}) }
      }
      return answer
    }
  } })
  const noting = new Proxy(host, { get(target, name) {
    const value = Reflect.get(target, name) as unknown
    if (typeof value !== 'function') return value
    return async (...args: unknown[]) => {
      const answer = await (value as (...a: unknown[]) => unknown).apply(target, args)
      const entries = name === 'pullAfter' && args[1] !== AUTHORITY_DOMAIN ? (answer as { entries: StoredLogEntry[] }).entries : name === 'boot' ? (answer as BootResponse).deltaEntries['app'] ?? [] : []
      for (const e of entries) read.add(e.factId)
      return answer
    }
  } })
  /** The same with its stream of notices open: nothing comes on it unless somebody writes. */
  const quiet = new Proxy(pruning, { get(target, name) {
    if (name !== 'watchSignals') return Reflect.get(target, name) as unknown
    return async (request: Parameters<LogService['authorizeSignalWatch']>[0], onSignals: (batch: unknown) => void, signal: AbortSignal) => {
      onSignals(await host.authorizeSignalWatch(request))
      await new Promise(resolve => { signal.addEventListener('abort', resolve, { once: true }) })
    }
  } })
  const open = async (identity: LogPrincipalIdentity, store = new MemoryBytesStore(), on: LogService = host, syncIntervalMs = 0) => {
    const app = await LogApplicationSession.open({ genesis, identity, host: on, store, syncIntervalMs, now, checkpoints: { publishEvery: 0 } })
    if (sealed) app.session.setGroupKey(groupId, 1, key, pseudonym.seed)
    onTestFinished(() => app.close())
    await app.caughtUp()
    return app
  }
  const owned = await open(owner, undefined, noting), others = signers === 'three' ? [await open(admins[0]!), await open(admins[1]!)] : []
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    const all = [owned, ...others, ...apps]
    for (const app of all) await app.caughtUp()
    if (signers === 'one') await host.anchor()
    clock.t += SLACK + 1
    for (let i = 0; i < 2; i++) { if (signers === 'one') await host.anchor(); for (const app of all) await app.caughtUp() }
  }
  return { host, pruning, quiet, link, read, owned, writer, open, settle, clock, genesis }
}

/** The base the store holds, as a version before `LogCheckpointHeader.settled` kept it. */
async function makeStale(store: MemoryBytesStore): Promise<void> {
  const at = (await store.keys()).find(k => k.endsWith('/cb/app'))!
  const { settled: _settled, ...header } = decodeLogWire((decodeKernelCbor((await store.get(at))!) as { header: string }).header) as { settled?: string[] }
  const text = encodeLogWire(header)
  await store.put(at, encodeKernelCbor({ stateRoot: checkpointStateRoot(text), header: text }))
}

type Page = Awaited<ReturnType<typeof smallPage>>

/** What the log holds, as the owner's device sees it, which was never away: how often each input was counted. */
const counted = (p: Page) => seen(p.owned)
const seen = async (app: LogApplicationSession) => (await app.query<{ seen: Record<string, number> }>('count', null)).seen

describe('a base replaced under a device that wrote while it was away', () => {
  const cases = [
    { why: 'pruned', privacy: 'public', signers: 'one' }, { why: 'pruned', privacy: 'public', signers: 'three' },
    { why: 'pruned', privacy: 'sealed', signers: 'one' }, { why: 'pruned', privacy: 'sealed', signers: 'three' },
    { why: 'stale', privacy: 'sealed', signers: 'one' }, { why: 'stale', privacy: 'sealed', signers: 'three' },
  ] as const
  for (const { why, privacy, signers } of cases) {
    /** The writer's device with a base of its own, gone offline; `away` runs there; then the log goes on without it, and it comes back until it is settled. */
    const scene = async (away: (app: LogApplicationSession, p: Page) => Promise<unknown>, options: { readonly closes?: readonly number[]; readonly shut?: boolean } = {}) => {
      const p = await smallPage(privacy, signers), store = new MemoryBytesStore()
      for (let i = 0; i < 4; i++) await p.owned.write('count', 'add', { id: `before ${i}` })
      await p.settle()
      expect(await p.owned.publishCheckpoint('app')).toHaveLength(1)
      let app = await p.open(p.writer, store, p.pruning)
      if (why === 'stale') { await app.close(); await makeStale(store); app = await p.open(p.writer, store, p.pruning) }
      const first = app.session.checkpointBaseOf('app')!.throughMs
      p.clock.t += 5
      await away(app, p)
      p.link.down = true
      await app.close()
      p.clock.t += 5
      for (let i = 0; i < 4; i++) await p.owned.write('count', 'add', { id: `after ${i}` })
      await p.settle()
      if (why === 'pruned') { p.link.dropped = new Set(p.read); p.link.cut = p.owned.session.finality('app').finalThroughMs! }
      p.clock.t += 5
      await p.owned.write('count', 'add', { id: 'last' })
      await p.settle()
      expect(await p.owned.publishCheckpoint('app')).toHaveLength(1)
      p.link.down = false
      p.link.deaf = false
      for (const ms of options.closes ?? []) {
        app = await p.open(p.writer, store, p.pruning).catch(() => app)
        const going = app.sync().catch(() => undefined)
        await new Promise(resolve => setTimeout(resolve, ms))
        await app.close().catch(() => undefined)
        await going
      }
      app = await p.open(p.writer, store, p.pruning)
      for (let i = 0; i < 6; i++) {
        p.clock.t += 61_000
        await app.caughtUp()
        await new Promise(resolve => setTimeout(resolve, 30))
        await p.settle(app)
      }
      // Without the group's key there is no newer state to read
      if (options.shut) { expect(app.session.checkpointBaseOf('app')!.throughMs).toBe(first); return { p, app, store } }
      expect(app.session.checkpointBaseOf('app')!.throughMs).toBeGreaterThan(first)
      expect([app.session.prunedBehind(), app.session.staleCheckpointBases(), app.session.pendingCount]).toEqual([[], [], 0])
      return { p, app, store }
    }
    const others = Object.fromEntries([0, 1, 2, 3].flatMap(i => [[`before ${i}`, 1], [`after ${i}`, 1]]).concat([['last', 1]])) as Record<string, number>
    const name = `${why}, ${privacy}, ${signers === 'one' ? 'one signer' : 'three signers'}`

    it(`${name}: what never left the device is there once, also when the app is closed in the middle`, async () => {
      for (const closes of [[], [0, 5, 20, 60]]) {
        const { p, app } = await scene(async mine => { goOffline(mine); for (let i = 0; i < 3; i++) await mine.write('count', 'add', { id: `mine ${i}` }) }, { closes })
        const all = { ...others, 'mine 0': 1, 'mine 1': 1, 'mine 2': 1 }
        expect(await counted(p)).toEqual(all)
        expect(await seen(app)).toEqual(all)
      }
    }, 120_000)

    it(`${name}: what the service had got, though the device never heard, is there once`, async () => {
      const { p, app } = await scene(async (mine, page) => {
        page.link.deaf = true
        for (let i = 0; i < 2; i++) await mine.write('count', 'add', { id: `mine ${i}` })
        await mine.sync().catch(() => undefined)
        expect(mine.session.pendingCount).toBe(2)
        await page.settle()
      })
      const all = { ...others, 'mine 0': 1, 'mine 1': 1 }
      expect(await counted(p)).toEqual(all)
      expect(await seen(app)).toEqual(all)
    }, 120_000)

    it(`${name}: one at a date the person chose is not moved to another, and named to them`, async () => {
      const ids: string[] = []
      const { p, app, store } = await scene(async (mine, page) => { goOffline(mine); ids.push((await mine.write('count', 'add', { id: 'dated' }, { authorTimeMs: page.clock.t - 2 })).id) })
      expect(await counted(p)).toEqual(others)
      expect(app.session.refusalOf(ids[0]!)).toMatchObject({ domain: 'app', code: 'late' })
      expect((await app.refusals()).map(r => [r.opId, r.code])).toEqual([[ids[0], 'late']])
      await app.close()
      const again = await p.open(p.writer, store, p.pruning)
      expect(again.session.refusalOf(ids[0]!)).toMatchObject({ domain: 'app', code: 'late' })
      expect((await again.refusals()).map(r => [r.opId, r.code])).toEqual([[ids[0], 'late']])
    }, 120_000)

    it(`${name}: a person removed meanwhile hears that nothing of theirs is in the log${privacy === 'public' ? ', and the device goes on' : ''}`, async () => {
      const ids: string[] = []
      const { p, app } = await scene(async (mine, page) => {
        goOffline(mine)
        for (let i = 0; i < 2; i++) ids.push((await mine.write('count', 'add', { id: `mine ${i}` })).id)
        await page.owned.removeMember(page.writer.publicKeyHex)
      }, { shut: privacy === 'sealed' })
      expect(await counted(p)).toEqual(others)
      expect((await app.refusals()).map(r => r.opId).sort()).toEqual([...ids].sort())
    }, 120_000)

    it(`${name}: where no statement ever decides them, the wait ends: they are named, kept, and not counted twice`, async () => {
      const ids: string[] = []
      const { p, app, store } = await scene(async (mine, page) => {
        page.link.mute = true
        goOffline(mine)
        for (let i = 0; i < 2; i++) ids.push((await mine.write('count', 'add', { id: `mine ${i}` })).id)
      })
      expect(await counted(p)).toEqual(others)
      const named = async (on: LogApplicationSession) => (await on.refusals()).map(r => [r.opId, r.code]).sort()
      const all = ids.map(id => [id, 'undetermined']).sort()
      expect(await named(app)).toEqual(all)
      await app.close()
      const again = await p.open(p.writer, store, p.pruning)
      expect(await named(again)).toEqual(all)
      // With what was written and where, for the person to look and decide; until they have
      const listed = [...await again.refusals()].sort((x, y) => ids.indexOf(x.opId) - ids.indexOf(y.opId))
      expect(listed.map(r => [r.domain, r.updates])).toEqual([0, 1].map(i => ['app', [{ topic: 'count', command: 'add', input: { id: `mine ${i}` } }]]))
      for (const r of listed) await again.acknowledgeRefusal(r.operationId)
      expect(await again.refusals()).toEqual([])
      expect((await store.keys()).filter(k => ids.some(id => k.endsWith(`/q/${id}`)))).toHaveLength(2)
    }, 120_000)
  }
})

describe('history the service itself dropped', () => {
  for (const privacy of ['public', 'sealed'] as const) it(`a device behind it starts from the newest checkpoint, with what it wrote offline and what others did (${privacy})`, async () => {
    const p = await smallPage(privacy, 'one')
    await p.owned.setHistoryRetention({ keep: 'auto', minEntries: 1_000, minAgeMs: DAY })
    for (let i = 0; i < 4; i++) await p.owned.write('count', 'add', { id: `before ${i}` })
    await p.settle()
    expect(await p.owned.publishCheckpoint('app')).toHaveLength(1)
    const store = new MemoryBytesStore()
    let app = await p.open(p.writer, store)
    const first = app.session.checkpointBaseOf('app')!.throughMs
    goOffline(app)
    p.clock.t += 5
    for (let i = 0; i < 3; i++) await app.write('count', 'add', { id: `mine ${i}` })
    await app.close()
    p.clock.t += 5
    for (let i = 0; i < 1_000; i++) await p.owned.write('count', 'add', { i })
    await p.settle()
    // The service indexes a hidden time by its own clock, minutes ahead
    p.clock.t += 3_600_000
    await p.owned.write('count', 'add', { id: 'an hour on' })
    await p.settle()
    expect(await p.owned.publishCheckpoint('app')).toHaveLength(1)
    p.clock.t += 2 * DAY
    await p.owned.write('count', 'add', { id: 'last' })
    await p.settle()
    expect(await p.owned.publishCheckpoint('app')).toHaveLength(1)
    app = await p.open(p.writer, store)
    for (let i = 0; i < 3; i++) { await app.caughtUp(); await new Promise(resolve => setTimeout(resolve, 30)); await p.settle(app) }
    expect(app.session.checkpointBaseOf('app')!.throughMs).toBeGreaterThan(first)
    for (const on of [app, p.owned]) expect(await on.query('count', null)).toEqual({ n: 1_009, seen: { 'an hour on': 1, 'before 0': 1, 'before 1': 1, 'before 2': 1, 'before 3': 1, last: 1, 'mine 0': 1, 'mine 1': 1, 'mine 2': 1 } })
  }, 300_000)
})

it('a write that came too late counts as pending until it is written again and sent', async () => {
  const p = await smallPage('public', 'one')
  const app = await p.open(p.writer)
  goOffline(app)
  for (let i = 0; i < 3; i++) await app.write('count', 'add', { id: `mine ${i}` })
  expect(app.status.pendingOperations).toBe(3)
  for (let i = 0; i < 2; i++) await p.settle()
  app.session.setOnline(true)
  let gaps = 0
  for (let i = 0; i < 40; i++) {
    await app.sync()
    const { pendingOperations } = app.status
    if (app.session.pendingCount === 0 && pendingOperations > 0) { gaps++; expect(pendingOperations).toBe(3) }
    // Nothing pending: every other device gets them
    if (pendingOperations === 0 && gaps > 0) break
    await new Promise(resolve => setTimeout(resolve, 5))
  }
  expect(app.status.pendingOperations).toBe(0)
  expect(gaps).toBeGreaterThan(0)
  await p.settle()
  expect(await counted(p)).toEqual({ 'mine 0': 1, 'mine 1': 1, 'mine 2': 1 })
}, 60_000)

it('a device waiting for a decision goes on by itself, with its notices coming in and nobody writing', async () => {
  const p = await smallPage('public', 'one'), store = new MemoryBytesStore()
  await p.owned.write('count', 'add', { id: 'before' })
  await p.settle()
  expect(await p.owned.publishCheckpoint('app')).toHaveLength(1)
  let app = await p.open(p.writer, store, p.pruning)
  const first = app.session.checkpointBaseOf('app')!.throughMs
  goOffline(app)
  p.clock.t += 5
  const mine = await app.write('count', 'add', { id: 'mine' })
  await app.close()
  p.clock.t += 5
  await p.owned.write('count', 'add', { id: 'after' })
  await p.settle()
  p.link.dropped = new Set(p.read)
  p.link.cut = p.owned.session.finality('app').finalThroughMs!
  p.clock.t += 5
  await p.owned.write('count', 'add', { id: 'last' })
  await p.settle()
  expect(await p.owned.publishCheckpoint('app')).toHaveLength(1)
  // No statement comes: only time ends the wait. From here on nobody calls a sync
  p.link.mute = true
  app = await p.open(p.writer, store, p.quiet, 20)
  await vi.waitFor(() => { expect(app.status.signalStream && app.session.settlingOwnWrites).toBe(true) }, 10_000)
  await new Promise(resolve => setTimeout(resolve, 200))
  expect([app.session.prunedBehind(), app.session.checkpointBaseOf('app')!.throughMs]).toEqual([['app'], first])
  p.clock.t += 61_000
  await vi.waitFor(() => { expect(app.session.prunedBehind()).toEqual([]) }, 10_000)
  expect(app.session.checkpointBaseOf('app')!.throughMs).toBeGreaterThan(first)
  await vi.waitFor(async () => { expect((await app.refusals()).map(r => [r.opId, r.code])).toEqual([[mine.id, 'undetermined']]) }, 10_000)
  expect(await seen(app)).toEqual({ before: 1, after: 1, last: 1 })
}, 60_000)

it.each(['visible', 'hidden'] as const)('a device behind dropped history asks less and less in a %s tab, and takes the checkpoint as soon as its wait ends', async tab => {
  const p = await smallPage('public', 'one'), store = new MemoryBytesStore()
  await p.owned.write('count', 'add', { id: 'before' })
  await p.settle()
  expect(await p.owned.publishCheckpoint('app')).toHaveLength(1)
  let app = await p.open(p.writer, store, p.pruning)
  goOffline(app)
  p.clock.t += 5
  await app.write('count', 'add', { id: 'mine' })
  await app.close()
  p.clock.t += 5
  await p.owned.write('count', 'add', { id: 'after' })
  await p.settle()
  p.link.dropped = new Set(p.read)
  p.link.cut = p.owned.session.finality('app').finalThroughMs!
  p.clock.t += 5
  await p.owned.write('count', 'add', { id: 'last' })
  await p.settle()
  p.link.mute = true

  const syncs: number[] = []
  const metered = new Proxy(p.pruning, { get(target, name) {
    const value = Reflect.get(target, name) as unknown
    if (name === 'watchSignals') return async () => { throw new Error('SIGNAL_WATCH_UNAVAILABLE') }
    if (typeof value !== 'function') return value
    return (...args: unknown[]) => { syncs.push(p.clock.t); return (value as (...a: unknown[]) => unknown).apply(target, args) }
  } })
  vi.stubGlobal('document', Object.assign(new EventTarget(), { visibilityState: tab }))
  vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] })
  onTestFinished(() => { vi.useRealTimers(); vi.unstubAllGlobals() })
  const pass = async (ms: number) => { for (let gone = 0; gone < ms; gone += 500) { p.clock.t += 500; await vi.advanceTimersByTimeAsync(500) } }
  // No checkpoint past its base is there: it can only wait for one
  const opening = p.open(p.writer, store, metered, 2_000)
  await pass(5_000)
  app = await opening
  expect(app.session.prunedBehind()).toEqual(['app'])
  const from = p.clock.t
  await pass(3_600_000)
  expect(app.session.prunedBehind()).toEqual(['app'])
  expect(new Set(syncs.filter(t => t > from)).size).toBeLessThanOrEqual(tab === 'hidden' ? 30 : 75)

  // One comes. The device's write behind it stays open for a minute, then the device goes on
  expect(await p.owned.publishCheckpoint('app')).toHaveLength(1)
  for (let i = 0; app.session.ownWritesDueAt === null; i++) { expect(i).toBeLessThan(700); await pass(500) }
  const due = app.session.ownWritesDueAt
  await pass(due - p.clock.t - 1_000)
  expect(app.session.prunedBehind()).toEqual(['app'])
  await pass(3_000)
  expect(app.session.prunedBehind()).toEqual([])
  expect(await seen(app)).toEqual({ before: 1, after: 1, last: 1 })
}, 120_000)

it('a checkpoint that is no longer offered is not waited for', async () => {
  const p = await smallPage('sealed', 'one'), store = new MemoryBytesStore()
  await p.owned.write('count', 'add', { id: 'before' })
  await p.settle()
  expect(await p.owned.publishCheckpoint('app')).toHaveLength(1)
  let app = await p.open(p.writer, store, p.pruning)
  await app.close()
  await makeStale(store)
  app = await p.open(p.writer, store, p.pruning)
  goOffline(app)
  p.clock.t += 5
  await app.write('count', 'add', { id: 'mine' })
  await app.close()
  p.clock.t += 5
  await p.owned.write('count', 'add', { id: 'after' })
  await p.settle()
  expect(await p.owned.publishCheckpoint('app')).toHaveLength(1)
  p.link.mute = true
  app = await p.open(p.writer, store, p.pruning)
  await app.sync()
  // Offered, it waits for the device's own write, sync after sync
  expect([app.session.settlingOwnWrites, app.session.staleCheckpointBases()]).toEqual([true, ['app']])
  p.link.unoffered = true
  await app.sync()
  await app.sync()
  p.clock.t += 61_000
  await app.sync()
  expect([app.session.settlingOwnWrites, app.session.ownWritesDueAt, app.session.staleCheckpointBases()]).toEqual([false, null, ['app']])
}, 60_000)

it('of two domains that wait for their own writes, the one whose time has passed does not hide when the other\'s ends', async () => {
  const clock = { t: 1_000_000 }, now = () => clock.t, owner = createLogIdentity()
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoAnchor: false })
  const genesis = await createLog(host, { creator: owner, createdAtMs: clock.t, finality: notaryPolicy(host.identity.publicKeyHex, { slackMs: SLACK, intervalMs: 0 }),
    domains: [{ domain: 'one', isDefaultDomain: true, topics: ['one'] }, { domain: 'two', topics: ['two'] }] })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
  for (const topic of ['one', 'two']) expect((await setup.bindTopic({ domain: topic, topic, module, initialState: { n: 0 } })).ok).toBe(true)
  await setup.close()
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } }), session = app.session
  onTestFinished(() => app.close())
  for (const topic of ['one', 'two']) await app.write(topic, 'add', { id: topic })
  await app.sync()
  const start = clock.t += 5
  expect([session.settlingOwnWrites, session.ownWritesDueAt]).toEqual([false, null])
  expect(await session.settleOwnWrites('one', clock.t)).toBe(false)
  clock.t = start + 40_000
  expect(await session.settleOwnWrites('two', clock.t)).toBe(false)
  expect(session.ownWritesDueAt).toBe(start + 60_000)
  clock.t = start + 61_000
  expect(session.ownWritesDueAt).toBe(start + 100_000)
  session.settlingOnly(new Set(['two']))
  expect([session.settlingOwnWrites, session.ownWritesDueAt]).toEqual([true, start + 100_000])
  expect(await session.settleOwnWrites('two', clock.t)).toBe(false)
  clock.t = start + 100_000
  expect(await session.settleOwnWrites('two', clock.t)).toBe(true)
  expect([session.settlingOwnWrites, session.ownWritesDueAt]).toEqual([false, null])
}, 60_000)

/** The device writes, and sends nothing. */
function goOffline(app: LogApplicationSession): void { app.session.setOnline(false) }
