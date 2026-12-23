/**
 * An authority checkpoint newer than a domain's (docs/FINALITY.md "Statements from a checkpoint"):
 * the base says how the authority stands at its cut, so a device that starts from it judges the
 * domain's facts before that cut by the authority history, never by the base; and no device
 * publishes such a pair, or a state folded without that history.
 */
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { describe, expect, it, onTestFinished, vi } from 'vitest'
import { AUTHORITY_DOMAIN, createAuthorityFact, type AuthorityAssertion } from './datalog-authority.js'
import { LogApplicationSession } from './log-application.js'
import { notaryPolicy } from './log-anchors.js'
import { checkpointStateRoot, type LogCheckpointBundle } from './log-session-checkpoint-format.js'
import { signCheckpointClaim } from './log-signatures.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity, encodeCheckpointBundle, publishCheckpointClaim, type LogPrincipalIdentity } from './log-session.js'

const COUNTER = 'export default { reduce(state, tx) { const n = (state && state.n) || 0; return { ok: true, state: { n: n + 1, last: tx.payload } } }, query(state) { return state } }'
const SLACK = 1_000
type Checkpoints = NonNullable<Parameters<typeof LogApplicationSession.open>[0]['checkpoints']>

async function page() {
  const notary = createLogIdentity(), owner = createLogIdentity(), writer = createLogIdentity(), admin = createLogIdentity(), clock = { t: 1_000_000 }, now = () => clock.t
  const host = new LogService({ identity: notary, store: new MemoryBytesStore(), now, autoAnchor: false })
  const genesis = await createLog(host, { creator: owner, createdAtMs: clock.t, finality: notaryPolicy(notary.publicKeyHex, { slackMs: SLACK, intervalMs: 0 }),
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter'] }, { domain: 'quiet', isDefaultDomain: false, topics: ['quiet'] }] })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: admin.publicKeyHex, role: 'admin' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
  for (const [domain, topic] of [['app', 'counter'], ['quiet', 'quiet']] as const) expect((await setup.bindTopic({ domain, topic, module, initialState: { n: 0 } })).ok).toBe(true)
  await setup.close()
  const open = async (identity: LogPrincipalIdentity = createLogIdentity(), checkpoints: Checkpoints = { publishEvery: 0 }, store = new MemoryBytesStore(), on: LogService = host, sandbox?: QuickJsSandbox) => {
    const app = await LogApplicationSession.open({ genesis, identity, host: on, store, syncIntervalMs: 0, now, checkpoints, ...(sandbox && { sandbox }) })
    onTestFinished(() => app.close())
    await app.caughtUp()
    return app
  }
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (const app of apps) await app.caughtUp()
    await host.anchor()
    clock.t += SLACK + 1
    await host.anchor()
    for (const app of apps) { await app.caughtUp(); await app.caughtUp() }
  }
  /** Publish `bundle` as it is, as a version that knew no better would. */
  const publish = async (app: LogApplicationSession, bundle: LogCheckpointBundle) => {
    const ref = await app.content.put(encodeCheckpointBundle(bundle), { visibility: 'public' }) as { hash: string }
    await app.session.publishContent([ref.hash])
    await publishCheckpointClaim(host, genesis.logId, { domain: bundle.header.domain, throughMs: bundle.header.throughMs, stateRoot: bundle.stateRoot, signer: owner, bundle: { roots: [ref.hash], refs: [ref] } })
  }
  const count = async (app: LogApplicationSession, topic = 'counter') => (await app.query<{ n: number } | null>(topic, null))?.n ?? 0
  const cutOf = async (domain: string) => (await host.getLatestCheckpoint(genesis.logId, domain))?.throughMs ?? Number.NEGATIVE_INFINITY
  /** No write of a domain lies between its own checkpoint and the authority's: what a reader of any version needs. */
  const consistent = async () => {
    const authority = await cutOf(AUTHORITY_DOMAIN)
    for (const domain of ['app', 'quiet']) {
      const cut = await cutOf(domain)
      const { entries } = await host.pullAfter(genesis.logId, domain, '')
      expect(entries.filter(e => e.authorTime > cut && e.authorTime <= authority), domain).toEqual([])
    }
  }
  return { host, owner, writer, admin, genesis, clock, now, open, settle, publish, count, cutOf, consistent }
}

/** `target` with some of its methods replaced. */
const bound = <T extends object>(target: T, methods: Partial<T>): T => new Proxy(target, { get(_, key) {
  const value = Reflect.get(key in methods ? methods : target, key) as unknown
  return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
} })

/** A sandbox whose calls wait while `hold` has them wait. */
function slowSandbox() {
  let gate: Promise<void> | null = null, waiting = 0, go = () => {}
  const quick = new QuickJsSandbox()
  const sandbox = bound(quick, { invoke: async (...args: Parameters<QuickJsSandbox['invoke']>) => {
    if (gate !== null) { waiting++; await gate }
    return quick.invoke(...args)
  } })
  return {
    sandbox, hold: () => { gate = new Promise(resolve => { go = () => { gate = null; resolve() } }) }, go: () => { go() },
    held: () => vi.waitFor(() => { expect(waiting).toBeGreaterThan(0) }, 10_000),
  }
}

/** One write under a checkpoint of the app (or none), three more, a change of the authority (or none), then the authority's checkpoint past all of it. */
async function pair(change: 'none' | 'removed' | 'admitted', covered: boolean) {
  const p = await page(), app = await p.open(p.owner)
  if (change !== 'admitted') await admitPrincipal(p.host, p.genesis.logId, { admitter: p.owner, principalHex: p.writer.publicKeyHex, role: 'writer' })
  await app.write('counter', 'inc', { first: true })
  await p.settle(app)
  if (covered) expect(await app.publishCheckpoint('app')).toHaveLength(1)
  let writes = 1
  if (change === 'admitted') {
    for (let i = 0; i < 3; i++, writes++) await app.write('counter', 'inc', { i })
    const before = p.clock.t
    p.clock.t += 10
    await app.admitMember({ principalHex: p.writer.publicKeyHex, role: 'writer' })
    p.clock.t += 10
    // Dated before it was given the right to write: refused for good, also by who knows of the right alone
    const member = await p.open(p.writer)
    await member.write('counter', 'inc', { early: true }, { authorTimeMs: before + 5 }).catch(() => undefined)
    await member.write('counter', 'inc', { allowed: true })
    writes++
    await p.settle(app, member)
  } else {
    const member = await p.open(p.writer)
    for (let i = 0; i < 3; i++, writes++) await member.write('counter', 'inc', { i })
    await p.settle(app, member)
    if (change === 'removed') await app.removeMember(p.writer.publicKeyHex)
  }
  await p.settle(app)
  const bundle = (await app.session.exportCheckpoint(AUTHORITY_DOMAIN))!
  expect(bundle.header.throughMs).toBeGreaterThan(await p.cutOf('app'))
  await p.publish(app, bundle)
  return { ...p, app, writes }
}

describe('an authority checkpoint newer than a domain\'s', () => {
  for (const change of ['none', 'removed', 'admitted'] as const) for (const covered of [true, false]) {
    it(`a new device judges the writes between them by the authority as it stood (${change}, ${covered ? 'after' : 'without'} a checkpoint of the domain), and so do the devices that start from what it publishes`, async () => {
      const { open, admin, count, writes } = await pair(change, covered)
      const whole = await open(undefined, { trust: 'none' })
      expect(await count(whole)).toBe(writes)
      const second = await open(admin)
      expect(second.session.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeDefined()
      expect(await count(second)).toBe(writes)
      expect(second.session.finality('app').finalCount).toBe(whole.session.finality('app').finalCount)
      expect(await second.publishCheckpoint('app')).toHaveLength(1)
      const third = await open()
      expect(third.session.checkpointBaseOf('app')?.entryCount).toBe(writes)
      expect(await count(third)).toBe(writes)
    }, 60_000)
  }

  it('a device that folded and kept a state without the history calls nothing of it final or refused, publishes nothing, and folds again once it has it, also offline afterwards', async () => {
    const { host, genesis, open, admin, settle, count, writes: before } = await pair('removed', true)
    const writes = before + 1
    // The service answers everything but the authority's history
    let refuse = true
    const partial = new Proxy(host, { get(target, key) {
      const value = Reflect.get(target, key) as unknown
      if (key === 'pullAfter') return async (...args: Parameters<LogService['pullAfter']>) => {
        if (refuse && args[1] === AUTHORITY_DOMAIN && args[2] === '') throw new Error('UNAVAILABLE')
        return target.pullAfter(...args)
      }
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    } })
    const store = new MemoryBytesStore()
    const first = await open(admin, { publishEvery: 1 }, store, partial)
    const op = await first.write('counter', 'inc', { mine: true })
    await settle(first)
    expect(await count(first)).toBeLessThan(writes)
    expect(first.session.lacksAuthorityHistory('app')).toBe(true)
    expect(first.session.finality('app')).toMatchObject({ lacking: 'authority-history', finalThroughMs: first.session.checkpointBaseOf('app')!.throughMs, finalCount: first.session.checkpointBaseOf('app')!.entryCount, refused: 0 })
    const { entries } = await host.pullAfter(genesis.logId, 'app', '')
    const past = entries.filter(e => e.authorTime > first.session.checkpointBaseOf('app')!.throughMs)
    expect(past.map(e => [first.factStatus(e.factId, 'app'), first.session.refusalOf(e.factId)])).toEqual(past.map(() => ['provisional', undefined]))
    let final = false
    void op.finalized().then(() => { final = true }, () => undefined)
    await settle(first)
    expect(final).toBe(false)
    expect(await first.publishCheckpoint('app')).toEqual([])
    await first.close()
    refuse = false
    const again = await open(admin, { publishEvery: 0 }, store, partial)
    await again.session.authorityCheckpointChecked()
    await again.caughtUp()
    expect(await count(again)).toBe(writes)
    expect(again.session.finality('app').lacking).toBeUndefined()
    expect(again.session.finality('app').finalCount).toBe(writes)
    expect(past.map(e => again.factStatus(e.factId, 'app'))).toEqual(past.map(() => 'final'))
    await again.close()
    // The history is kept: without the service the state stays right
    refuse = true
    const offline = await open(admin, { publishEvery: 0 }, store, partial)
    expect(offline.session.lacksAuthorityHistory('app')).toBe(false)
    expect(await count(offline)).toBe(writes)
  }, 60_000)

  it('keeps nothing of a fold that went on without the history while it came', async () => {
    const { host, open, settle, count, writes, app } = await pair('removed', true)
    let refuse = true
    const slow = slowSandbox()
    const partial = bound(host, { pullAfter: async (...args: Parameters<LogService['pullAfter']>) => {
      if (refuse && args[1] === AUTHORITY_DOMAIN && args[2] === '') throw new Error('UNAVAILABLE')
      return host.pullAfter(...args)
    } })
    const device = await open(undefined, { publishEvery: 0 }, undefined, partial, slow.sandbox)
    expect(device.session.lacksAuthorityHistory('app')).toBe(true)
    expect(await count(device)).toBeLessThan(writes)
    slow.hold()
    await app.write('counter', 'inc', { more: true })
    await app.caughtUp()
    const taken = device.sync()
    await slow.held()
    // The fold of that write goes on by the base alone; the service gives the history now
    refuse = false
    const real = Date.now, later = vi.spyOn(Date, 'now').mockImplementation(() => real() + 60_000)
    try {
      const checked = device.session.authorityCheckpointChecked()
      await vi.waitFor(() => { expect(device.session.lacksAuthorityHistory('app')).toBe(false) }, 10_000)
      slow.go()
      await Promise.all([taken, checked])
      expect(await count(device)).toBe(writes + 1)
      await settle(app, device)
      const whole = await open(undefined, { trust: 'none' })
      // Its final state is what a checkpoint would carry to others
      expect((await device.session.exportCheckpoint('app'))!.stateRoot).toBe((await whole.session.exportCheckpoint('app'))!.stateRoot)
      expect(device.session.getEngine('app').computeStateRoot()).toBe(whole.session.getEngine('app').computeStateRoot())
    } finally { later.mockRestore(); slow.go() }
  }, 60_000)

  /** The app's state with `n` writes counted, as a device of an older version published it: all but one missing, unless said otherwise. */
  const wrongState = async (p: Awaited<ReturnType<typeof pair>>, n = 1) => {
    const { judged: _, ...right } = (await p.app.session.exportCheckpoint('app'))!.header
    const topics = right.state.topics.map(([topic, binding, value]) => [topic, binding, topic === 'counter' ? { ...(value as object), n } : value])
    const header = { ...right, state: { ...right.state, topics } } as unknown as typeof right
    await p.publish(p.app, { ...(await p.app.session.exportCheckpoint('app'))!, header, stateRoot: checkpointStateRoot(header) })
    expect(await p.count(await p.open())).toBe(n)
    return p.cutOf('app')
  }

  it.each(['the same cut', 'a later cut'])('keeps nothing of a fold that went on from a wrong checkpoint while a right one took its place, at %s', async cut => {
    const p = await pair('removed', false), slow = slowSandbox()
    const wrong = await wrongState(p)
    const device = await p.open(undefined, { publishEvery: 0 }, undefined, undefined, slow.sandbox)
    expect(await p.count(device)).toBe(1)
    let writes = p.writes
    if (cut === 'a later cut') { await p.app.write('counter', 'inc', { covered: true }); writes++; await p.settle(p.app) }
    const right = (await p.app.session.exportCheckpoint('app'))!
    expect([right.header.judged, right.header.throughMs > wrong]).toEqual([true, cut === 'a later cut'])
    await p.app.write('counter', 'inc', { after: true })
    writes++
    await p.app.caughtUp()
    // The fold of that write goes on from the wrong state when the right one is installed
    slow.hold()
    const taken = device.sync()
    await slow.held()
    const claim = signCheckpointClaim(p.owner, { logId: p.genesis.logId, domain: 'app', stateRoot: right.stateRoot, throughMs: right.header.throughMs })
    const installed = device.session.installCheckpoints([{ checkpoint: { throughMs: right.header.throughMs, stateRoot: right.stateRoot, claim }, bundle: encodeCheckpointBundle(right) }], { rebase: new Set(['app']) })
    await vi.waitFor(() => { expect(device.session.unjudgedBase('app')).toBe(false) }, 10_000)
    slow.go()
    expect(await installed).toEqual({ installed: ['app'], refused: [] })
    await taken
    const whole = await p.open(undefined, { trust: 'none' })
    expect(await p.count(whole)).toBe(writes)
    expect(await p.count(device)).toBe(writes)
    expect(device.session.getEngine('app').computeStateRoot()).toBe(whole.session.getEngine('app').computeStateRoot())
    await p.settle(p.app, device, whole)
    // (Which listings its statements carry along depends on where a device started, not on what it folded)
    const exported = async (app: LogApplicationSession) => ({ ...(await app.session.exportCheckpoint('app'))!.header, anchorHeads: [] })
    expect(await exported(device)).toEqual(await exported(whole))
  }, 60_000)

  it('a wrong checkpoint already on the log is replaced by itself when an administrator\'s device that holds the whole history opens', async () => {
    const p = await pair('removed', false)
    // The owner's device from the page's start, kept closed until now
    const store = new MemoryBytesStore(), kept = await p.open(p.owner, { trust: 'none', publishEvery: 0 }, store)
    expect(await p.count(kept)).toBe(p.writes)
    await kept.close()
    const wrong = await wrongState(p)
    // Another administrator's device starts from it: it holds no better state, and publishes none
    const fooled = await p.open(p.admin, { publishEvery: 256 })
    await fooled.caughtUp()
    expect([await p.count(fooled), (await p.host.getLatestCheckpoint(p.genesis.logId, 'app'))!.bundle!.judged]).toEqual([1, undefined])
    const owner = await p.open(p.owner, { publishEvery: 256 }, store)
    await owner.caughtUp()
    const latest = (await p.host.getLatestCheckpoint(p.genesis.logId, 'app'))!
    expect([latest.throughMs, latest.bundle!.judged]).toEqual([wrong, true])
    expect(await p.count(await p.open())).toBe(p.writes)
    // Once: the next opening finds nothing to replace
    await owner.close()
    let published = 0
    const counting = new Proxy(p.host, { get(target, key) {
      const value = Reflect.get(target, key) as unknown
      if (key === 'publishCheckpoint') published++
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    } })
    await (await p.open(p.owner, { publishEvery: 256 }, store, counting)).caughtUp()
    expect(published).toBe(0)
  }, 60_000)

  for (const late of [false, true]) it(`a device that started from the wrong checkpoint moves to the right one by itself and keeps its unsent write${late ? ', dated behind the new cut' : ''}`, async () => {
    const p = await pair('removed', false)
    const store = new MemoryBytesStore(), kept = await p.open(p.owner, { trust: 'none', publishEvery: 0 }, store)
    await kept.close()
    await wrongState(p)
    // An administrator's own device, offline since: one write that never left it
    let down = false
    const flaky = new Proxy(p.host, { get(target, key) {
      const value = Reflect.get(target, key) as unknown
      if (typeof value !== 'function') return value
      return down ? async () => { throw new Error('OFFLINE') } : (value as (...a: unknown[]) => unknown).bind(target)
    } })
    const mine = new MemoryBytesStore(), third = await p.open(p.admin, { publishEvery: 0 }, mine, flaky)
    expect([await p.count(third), third.session.unjudgedBase('app')]).toEqual([1, true])
    down = true
    p.clock.t += 5
    await third.write('counter', 'inc', { unsent: true }).catch(() => undefined)
    expect([await p.count(third), third.session.pendingCount]).toEqual([2, 1])
    await third.close()
    if (late) { const other = await p.open(p.owner); await other.write('counter', 'inc', { later: true }); await p.settle(other); await other.close() }
    const owner = await p.open(p.owner, { publishEvery: 256 }, store)
    await owner.caughtUp()
    const latest = (await p.host.getLatestCheckpoint(p.genesis.logId, 'app'))!
    expect(latest.bundle!.judged).toBe(true)
    down = false
    const again = await p.open(p.admin, { publishEvery: 0 }, mine, flaky)
    await again.caughtUp()
    // Its own write is decided on the old base first, and written again if that was too late
    for (let i = 0; i < 3; i++) { await p.settle(again, owner); await again.session.requeueQuotaWrites() }
    await p.settle(again, owner)
    expect(again.session.checkpointBaseOf('app')!.throughMs).toBeGreaterThanOrEqual(latest.throughMs)
    expect(again.session.unjudgedBase('app')).toBe(false)
    const total = p.writes + (late ? 1 : 0) + 1
    const whole = await p.open(undefined, { trust: 'none' })
    expect([await p.count(again), await p.count(owner), await p.count(whole), again.session.pendingCount]).toEqual([total, total, total, 0])
  }, 60_000)

  it.each((['wrong', 'right'] as const).flatMap(base => (['open', 'closed'] as const).flatMap(app => (['in time', 'too late'] as const).flatMap(back =>
    (['before', 'after'] as const).map(published => ({ base, app, back, published }))))))('keeps what a device wrote offline on a $base old checkpoint: $app meanwhile, back $back, the new one published $published its return', async ({ base, app, back, published }) => {
    const p = await pair('none', false), store = new MemoryBytesStore()
    await wrongState(p, base === 'wrong' ? 1 : p.writes)
    let device = await p.open(p.admin, { publishEvery: 0 }, store)
    expect(device.session.unjudgedBase('app')).toBe(true)
    device.setOnline(false)
    for (let i = 0; i < 3; i++) { p.clock.t += 5; await device.write('counter', 'inc', { offline: i }) }
    if (app === 'closed') await device.close()
    await p.app.write('counter', 'inc', { other: true })
    if (back === 'too late') { await p.settle(p.app); await p.settle(p.app) }
    const publish = async () => { expect(await p.app.publishCheckpoint('app')).toHaveLength(1) }
    if (published === 'before') await publish()
    if (app === 'closed') device = await p.open(p.admin, { publishEvery: 0 }, store)
    else device.setOnline(true)
    await device.sync()
    if (published === 'after') await publish()
    // A write that came too late is written again after a fold, in its own time
    await vi.waitFor(async () => { p.clock.t += 61_000; await p.settle(p.app, device); expect(device.session.hasOwnUndecided('app')).toBe(false) }, { timeout: 20_000, interval: 20 })
    await device.close()
    device = await p.open(p.admin, { publishEvery: 0 }, store)
    for (let i = 0; i < 2; i++) { p.clock.t += 61_000; await p.settle(p.app, device) }
    const whole = await p.open(undefined, { trust: 'none' })
    expect([await p.count(whole), await p.count(device), device.session.pendingCount]).toEqual([p.writes + 4, p.writes + 4, 0])
  }, 60_000)

  it('a device left open moves to the right checkpoint by itself within a minute or so, and asks no more once it has', async () => {
    const p = await pair('removed', false)
    const store = new MemoryBytesStore(), kept = await p.open(p.owner, { trust: 'none', publishEvery: 0 }, store)
    await kept.close()
    await wrongState(p)
    let boots = 0
    const counting = new Proxy(p.host, { get(target, key) {
      const value = Reflect.get(target, key) as unknown
      if (key === 'boot') boots++
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    } })
    const open = await p.open(p.admin, { publishEvery: 0 }, new MemoryBytesStore(), counting)
    expect([await p.count(open), open.session.unjudgedBase('app')]).toEqual([1, true])
    await (await p.open(p.owner, { publishEvery: 256 }, store)).caughtUp()
    expect((await p.host.getLatestCheckpoint(p.genesis.logId, 'app'))!.bundle!.judged).toBe(true)
    // Not at every sync
    boots = 0
    await open.sync()
    expect([boots, open.session.unjudgedBase('app')]).toEqual([0, true])
    p.clock.t += 61_000
    await open.sync()
    expect([await p.count(open), open.session.unjudgedBase('app')]).toEqual([p.writes, false])
    boots = 0
    for (let i = 0; i < 3; i++) { p.clock.t += 61_000; await open.sync() }
    expect(boots).toBe(0)
  }, 60_000)

  it('an owner\'s new device that replays the whole log (`trust: \'none\'`) replaces a wrong checkpoint, though its cut is no later', async () => {
    const p = await pair('none', false), wrong = await wrongState(p)
    const replaying = await p.open(p.owner, { trust: 'none', publishEvery: 0 })
    expect(await p.count(replaying)).toBe(p.writes)
    expect(await replaying.publishCheckpoint('app')).toHaveLength(1)
    expect(await p.cutOf('app')).toBe(wrong)
    expect(await p.count(await p.open())).toBe(p.writes)
  }, 60_000)
})

describe('publishing the authority\'s checkpoint', () => {
  it('after a withdrawal, with one busy and one quiet domain, by itself: never past a write its domain\'s checkpoint does not cover', async () => {
    const { owner, open, settle, count, cutOf, consistent } = await page()
    const app = await open(owner, { publishEvery: 256 })
    await app.write('quiet', 'inc', { once: true })
    const first = await app.write('counter', 'inc', { i: -1 })
    await settle(app)
    await app.withdraw([first.id])
    for (let i = 0; i < 24; i++) {
      await app.write('counter', 'inc', { i })
      // Not every write is final when the device looks
      if (i % 3 === 2) await settle(app); else await app.caughtUp()
      await consistent()
    }
    await settle(app)
    await consistent()
    expect(await cutOf(AUTHORITY_DOMAIN)).toBeGreaterThan(0)
    for (const reader of [await open(), await open(undefined, { trust: 'none' })]) expect([await count(reader), await count(reader, 'quiet')]).toEqual([24, 1])
  }, 120_000)

  it('a domain whose checkpoint keeps failing holds the authority\'s back at its own: opening stays right', async () => {
    const { host, owner, open, settle, count, cutOf, consistent } = await page()
    const failing = new Proxy(host, { get(target, key) {
      const value = Reflect.get(target, key) as unknown
      if (key === 'publishCheckpoint') return async (...args: Parameters<LogService['publishCheckpoint']>) => {
        if (args[1].domain === 'quiet') throw new Error('REFUSED')
        return target.publishCheckpoint(...args)
      }
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    } })
    const app = await open(owner, { publishEvery: 8 }, undefined, failing)
    await app.write('counter', 'inc', { i: -1 })
    await settle(app)
    await app.write('quiet', 'inc', { once: true })
    for (let i = 0; i < 30; i++) { await app.write('counter', 'inc', { i }); await settle(app) }
    for (let i = 0; i < 10; i++) await app.setDisplayName(`name ${i}`)
    await settle(app)
    await consistent()
    expect(app.checkpointNotes.get('quiet')).toBe('REFUSED')
    expect(await cutOf('app')).toBeGreaterThan(await cutOf(AUTHORITY_DOMAIN))
    const reader = await open()
    expect([await count(reader), await count(reader, 'quiet')]).toEqual([31, 1])
  }, 120_000)

  it('two administrators publishing at once never leave such a pair', async () => {
    const { owner, admin, open, settle, count, consistent } = await page()
    const apps = [await open(owner, { publishEvery: 4 }), await open(admin, { publishEvery: 4 })] as const
    for (let i = 0; i < 24; i++) {
      await apps[i % 2]!.write(i % 5 === 0 ? 'quiet' : 'counter', 'inc', { i })
      if (i % 6 === 5) await apps[0].setDisplayName(`name ${i}`)
      // Both look at the same moment, before and after the writes turn final
      await Promise.all(apps.map(a => a.caughtUp()))
      await settle()
      await Promise.all(apps.map(a => a.caughtUp()))
      await consistent()
    }
    await settle(...apps)
    await consistent()
    const reader = await open()
    const whole = await open(undefined, { trust: 'none' })
    for (const r of [reader, whole]) expect([await count(r), await count(r, 'quiet')]).toEqual([19, 5])
  }, 120_000)
})

describe('a change of rights the log refused as late', () => {
  const role = (...caps: string[]): AuthorityAssertion => ({ relation: 'role', name: 'helper', label: 'Helper', caps })
  const changer = (p: Awaited<ReturnType<typeof page>>) => async (a: AuthorityAssertion, at = p.clock.t) => {
    expect((await p.host.submitAuthorityFact(p.genesis.logId, createAuthorityFact({ logId: p.genesis.logId, author: p.owner, authorTimeMs: at, assertions: [a] }))).ok).toBe(true)
  }
  /** What a reader shows and calls final. */
  const seen = async (p: Awaited<ReturnType<typeof page>>, app: LogApplicationSession) => {
    const { entries } = await p.host.pullAfter(p.genesis.logId, 'app', '')
    const past = app.session.checkpointBaseOf('app')?.throughMs ?? Number.NEGATIVE_INFINITY
    return { n: await p.count(app), finalCount: app.session.finality('app').finalCount, statuses: entries.map(e => e.authorTime <= past ? 'behind' : app.factStatus(e.factId, 'app')) }
  }
  const agrees = async (p: Awaited<ReturnType<typeof page>>, app: LogApplicationSession, whole: LogApplicationSession, what: string) => {
    await app.session.authorityCheckpointChecked()
    await app.caughtUp()
    const [a, b] = [await seen(p, app), await seen(p, whole)]
    expect({ ...a, statuses: b.statuses.map((s, i) => a.statuses[i] === 'behind' ? 'behind' : s) }, what).toEqual({ ...b, statuses: a.statuses })
    expect(app.session.authorityCheckpointWarnings, what).toEqual([])
  }

  // 'plain': the registers at the cut show that it was folded; 'hidden': a later change covers it
  for (const [mode, marked] of [['plain', true], ['hidden', true], ['plain', false], ['hidden', false]] as const) it(`${mode}, the authority's checkpoint ${marked ? 'naming what the log took' : 'from an older version'}: a new device never folds it, nor who starts from what it publishes`, async () => {
    const p = await page(), app = await p.open(p.owner), change = changer(p)
    await change(role('read', 'write'))
    p.clock.t += 5
    await admitPrincipal(p.host, p.genesis.logId, { admitter: p.owner, principalHex: p.writer.publicKeyHex, role: 'helper' })
    await app.write('counter', 'inc', { first: true })
    await p.settle(app)
    const member = await p.open(p.writer), dated = p.clock.t
    p.clock.t += 10
    for (let i = 0; i < 3; i++) await member.write('counter', 'inc', { i })
    for (let i = 0; i < 3; i++) await p.settle(app, member)
    await change(role('read'), dated)
    await p.settle(app)
    if (mode === 'hidden') await change(role('read', 'write'))
    for (let i = 0; i < 2; i++) await p.settle(app)
    const { header } = (await app.session.exportCheckpoint(AUTHORITY_DOMAIN))!
    // As an older version made it: no digest, and facts taken after the cut in its count
    const { judged, authority, ...rest } = header, { accepted, ...older } = authority!
    expect([judged, typeof accepted]).toEqual([true, 'string'])
    const old = marked ? header : { ...rest, authority: older, entryCount: header.entryCount + 1 }
    await p.publish(app, { header: old, stateRoot: checkpointStateRoot(old), nodes: [], externalPublicRoots: [] })
    const whole = await p.open(undefined, { trust: 'none' })
    expect(await seen(p, whole)).toMatchObject({ n: 4, finalCount: 4 })
    const store = new MemoryBytesStore(), fresh = await p.open(p.owner, { publishEvery: 0 }, store)
    // From the first moment: right, or not final
    if (await p.count(fresh) !== 4) expect(fresh.session.finality('app').finalCount).toBe(0)
    await agrees(p, fresh, whole, 'new')
    expect(await fresh.publishCheckpoint('app')).toHaveLength(1)
    await fresh.close()
    await agrees(p, await p.open(), whole, 'third')
    await agrees(p, await p.open(p.owner, { publishEvery: 0 }, store), whole, 'again')
  }, 60_000)

  it('a service that gives a refused change and withholds one the log took: nothing past the base is final', async () => {
    const p = await page(), app = await p.open(p.owner), change = changer(p)
    await change(role('read', 'write'))
    p.clock.t += 5
    await admitPrincipal(p.host, p.genesis.logId, { admitter: p.owner, principalHex: p.writer.publicKeyHex, role: 'helper' })
    const member = await p.open(p.writer), dated = p.clock.t
    p.clock.t += 10
    for (let i = 0; i < 3; i++) await member.write('counter', 'inc', { i })
    for (let i = 0; i < 3; i++) await p.settle(app, member)
    await change(role('read'), dated)
    await p.settle(app)
    const at = p.clock.t
    await change(role('read'))
    await p.settle(app)
    await change(role('read', 'write'))
    for (let i = 0; i < 2; i++) await p.settle(app)
    await p.publish(app, (await app.session.exportCheckpoint(AUTHORITY_DOMAIN))!)
    // As many facts, and the same registers: only their digest tells
    const lying = new Proxy(p.host, { get(target, key) {
      const value = Reflect.get(target, key) as unknown
      if (key === 'pullAfter') return async (...args: Parameters<LogService['pullAfter']>) => {
        const got = await target.pullAfter(...args)
        return args[1] === AUTHORITY_DOMAIN ? { ...got, entries: got.entries.filter(e => e.authorTime !== at) } : got
      }
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    } })
    const deceived = await p.open(undefined, { publishEvery: 0 }, undefined, lying)
    await deceived.session.authorityCheckpointChecked()
    await deceived.caughtUp()
    expect(deceived.session.finality('app')).toMatchObject({ lacking: 'authority-history', finalCount: 0, refused: 0 })
    const honest = await p.open()
    await honest.session.authorityCheckpointChecked()
    expect([await p.count(honest), honest.session.finality('app').finalCount]).toEqual([3, 3])
  }, 60_000)

  it('a forged authority checkpoint is dropped, also where the service gives no statements', async () => {
    const p = await page(), app = await p.open(p.owner)
    await app.write('counter', 'inc', {})
    await p.settle(app)
    const { header } = (await app.session.exportCheckpoint(AUTHORITY_DOMAIN))!, { accepted: _accepted, ...authority } = header.authority!
    const forged = { ...header, authority: { ...authority, registers: { ...authority.registers, displayNames: new Map([...authority.registers.displayNames, [`pid:${p.writer.publicKeyHex}`, 'forged']]) } } }
    await p.publish(app, { header: forged, stateRoot: checkpointStateRoot(forged), nodes: [], externalPublicRoots: [] })
    let silent = false
    const mute = new Proxy(p.host, { get(target, key) {
      const value = Reflect.get(target, key) as unknown
      if (key === 'pullAfter') return async (...args: Parameters<LogService['pullAfter']>) => {
        const got = await target.pullAfter(...args)
        return silent && args[1] === AUTHORITY_DOMAIN ? { ...got, anchors: [] } : got
      }
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    } })
    for (silent of [false, true]) {
      const reader = await p.open(undefined, { publishEvery: 0 }, undefined, mute)
      await reader.session.authorityCheckpointChecked()
      expect(reader.session.authorityCheckpointWarnings, `silent ${silent}`).toHaveLength(1)
      expect(reader.session.authority!.latest().registers.displayNames.size).toBe(0)
    }
  }, 60_000)

  for (let seed = 1; seed <= 12; seed++) it(`random changes, writes and checkpoints, some late (${seed}): a new device is as one that replays`, async () => {
    let x = seed * 2654435761 >>> 0
    const pick = (n: number) => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x % n }
    const p = await page(), change = changer(p)
    await change(role('read', 'write'))
    p.clock.t += 5
    await admitPrincipal(p.host, p.genesis.logId, { admitter: p.owner, principalHex: p.writer.publicKeyHex, role: 'helper' })
    let down = false
    const flaky = new Proxy(p.host, { get(target, key) {
      const value = Reflect.get(target, key) as unknown
      if (typeof value !== 'function') return value
      return down ? async () => { throw new Error('OFFLINE') } : (value as (...a: unknown[]) => unknown).bind(target)
    } })
    const app = await p.open(p.owner), member = await p.open(p.writer, { publishEvery: 0 }, undefined, flaky)
    const admins = [app], trace: string[] = []
    for (let i = 0; i < 40; i++) {
      p.clock.t += 1 + pick(40)
      const op = pick(12)
      trace.push(String(op))
      if (op < 3) await app.write('counter', 'inc', { i })
      else if (op < 6) await member.write('counter', 'inc', { i }).catch(() => undefined)
      else if (op === 6) await change(pick(2) === 0 ? role('read') : role('read', 'write'))
      // Dated into a window that may be closed
      else if (op === 7) await change(pick(2) === 0 ? role('read') : role('read', 'write'), Math.max(1_000_010, p.clock.t - pick(3 * SLACK)))
      else if (op === 8) down = !down
      else if (op === 9) await admins[pick(admins.length)]!.publishCheckpoint(pick(2) === 0 ? 'app' : AUTHORITY_DOMAIN).catch(() => undefined)
      else if (op === 10 && admins.length < 3) admins.push(await p.open(p.admin))
      else await p.settle(...admins, member)
    }
    down = false
    for (let i = 0; i < 4; i++) { await p.settle(...admins, member); await member.session.requeueQuotaWrites() }
    const whole = await p.open(undefined, { trust: 'none' }), what = `seed ${seed}: ${trace.join(' ')}`
    await agrees(p, await p.open(), whole, what)
    for (const a of admins) await agrees(p, a, whole, `${what}, an administrator`)
    const last = await p.open(p.admin)
    await last.publishCheckpoint()
    await agrees(p, await p.open(), whole, `${what}, after another checkpoint`)
  }, 60_000)
})
