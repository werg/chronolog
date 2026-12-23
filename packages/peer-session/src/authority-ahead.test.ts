/**
 * An authority checkpoint newer than a domain's (docs/FINALITY.md "Statements from a checkpoint"):
 * the base says how the authority stands at its cut, so a device that starts from it judges the
 * domain's facts before that cut by the authority history, never by the base; and no device
 * publishes such a pair, or a state folded without that history.
 */
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { QuickJsSandbox } from '@chronolog/materializer'
import { describe, expect, it, onTestFinished } from 'vitest'
import { AUTHORITY_DOMAIN } from './datalog-authority.js'
import { LogApplicationSession } from './log-application.js'
import { notaryPolicy } from './log-anchors.js'
import { checkpointStateRoot, type LogCheckpointBundle } from './log-session-checkpoint-format.js'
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
  const open = async (identity: LogPrincipalIdentity = createLogIdentity(), checkpoints: Checkpoints = { publishEvery: 0 }, store = new MemoryBytesStore(), on: LogService = host) => {
    const app = await LogApplicationSession.open({ genesis, identity, host: on, store, syncIntervalMs: 0, now, checkpoints })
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

  it('a device that folded and kept a state without the history publishes nothing, and folds again once it has it, also offline afterwards', async () => {
    const { host, open, admin, count, writes } = await pair('removed', true)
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
    expect(await count(first)).toBeLessThan(writes)
    expect(first.session.lacksAuthorityHistory('app')).toBe(true)
    expect(await first.publishCheckpoint('app')).toEqual([])
    await first.close()
    refuse = false
    const again = await open(admin, { publishEvery: 0 }, store, partial)
    await again.session.authorityCheckpointChecked()
    await again.caughtUp()
    expect(await count(again)).toBe(writes)
    await again.close()
    // The history is kept: without the service the state stays right
    refuse = true
    const offline = await open(admin, { publishEvery: 0 }, store, partial)
    expect(offline.session.lacksAuthorityHistory('app')).toBe(false)
    expect(await count(offline)).toBe(writes)
  }, 60_000)

  /** The app's state with all but one of the writes missing, as a device of an older version published it. */
  const wrongState = async (p: Awaited<ReturnType<typeof pair>>) => {
    const { judged: _, ...right } = (await p.app.session.exportCheckpoint('app'))!.header
    const topics = right.state.topics.map(([topic, binding, value]) => [topic, binding, topic === 'counter' ? { ...(value as object), n: 1 } : value])
    const header = { ...right, state: { ...right.state, topics } } as unknown as typeof right
    await p.publish(p.app, { ...(await p.app.session.exportCheckpoint('app'))!, header, stateRoot: checkpointStateRoot(header) })
    expect(await p.count(await p.open())).toBe(1)
    return p.cutOf('app')
  }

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
