/**
 * An authority checkpoint newer than a domain's (docs/FINALITY.md "Statements from a checkpoint"):
 * the base says how the authority stands at its cut, so a device that starts from it judges the
 * domain's facts before that cut by the authority history, never by the base; and no device
 * publishes such a pair, or a state folded without that history.
 */
import { hostOf } from '../../materializer/src/sandbox.fixture.js'
import type { ReducerSandbox } from '../../materializer/src/reducer-host.js'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, onTestFinished, vi } from 'vitest'
import { otherAuthority } from './checkpoint-state-fixture.js'
import { authorityRoot } from './authority-roots.js'
import { stateRootOf } from './domain-tree.js'
import { REGISTRY_0_22_4 } from './program-registry.js'
import { AUTHORITY_DOMAIN, createAuthorityEntry, displayNameKey, type AuthorityAssertion } from './datalog-authority.js'
import { LogApplicationSession } from './log-application.js'
import { notaryPolicy } from './log-anchors.js'
import type { LogCheckpointBundle } from './log-session-checkpoint-format.js'
import { LogSession, admitPrincipal, createLog, createLogIdentity, encodeCheckpointBundle, type LogPrincipalIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { handIn } from './entries.fixture.js'
import { createInProcessSandbox } from '@chronolog/materializer'

const COUNTER = 'export default { reduce(state, tx) { const n = (state && state.n) || 0; return { ok: true, state: { n: n + 1, last: tx.payload } } }, query(state) { return state } }'
const SLACK = 1_000
type Checkpoints = NonNullable<Parameters<typeof LogApplicationSession.open>[0]['checkpoints']>

async function page() {
  const notary = createLogIdentity(), owner = createLogIdentity(), writer = createLogIdentity(), admin = createLogIdentity(), second = createLogIdentity(), clock = { t: 1_000_000 }, now = () => clock.t
  const host = new LogService({ identity: notary, store: new MemoryBytesStore(), now, autoVote: false })
  const genesis = await createLog(host, { creator: owner, createdAtMs: clock.t, signers: { roots: { keys: [owner.id, second.id], quorum: 'any' } }, finality: notaryPolicy(notary.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }),
    settings: { quiet: { readers: 'public' } } })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: admin.id, role: 'admin' })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: second.id, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(COUNTER), [], 'public')}`
  for (const topic of ['counter', 'quiet']) expect((await setup.bindTopic({ topic, module, initialState: { n: 0 } })).ok).toBe(true)
  await setup.close()
  const open = async (identity: LogPrincipalIdentity = createLogIdentity(), checkpoints: Checkpoints = { publishEvery: 0 }, store = new MemoryBytesStore(), on: LogService = host, sandbox?: ReducerSandbox) => {
    const app = await LogApplicationSession.open({ genesis, identity, host: on, store, syncIntervalMs: 0, now, checkpoints, ...(sandbox && { reducerHost: hostOf(sandbox) }) })
    onTestFinished(() => app.close())
    await app.caughtUp()
    return app
  }
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (const app of apps) await app.caughtUp()
    await host.vote()
    clock.t += SLACK + 10
    await host.vote()
    for (const app of apps) { await app.caughtUp(); await app.caughtUp() }
  }
  /** Publish `bundle` as it is, signed by the owner's device `app`, wherever the domains' checkpoints stand. */
  const publish = async (app: LogApplicationSession, bundle: LogCheckpointBundle) => {
    const ref = await app.content.put(encodeCheckpointBundle(bundle), { visibility: 'public' }) as { hash: string }
    await app.session.publishContent([ref.hash])
    expect(await app.session.publishCheckpoint(bundle, { roots: [ref.hash], refs: [ref] })).not.toBeNull()
  }
  const count = async (app: LogApplicationSession, topic = 'counter') => (await app.query<{ n: number } | null>(topic, null))?.n ?? 0
  const cutOf = async (domain: string) => (await host.getLatestCheckpoint(genesis.logId, domain))?.throughMs ?? Number.NEGATIVE_INFINITY
  /** No write of a domain lies between its own checkpoint and the authority's: what spares a reader the history. */
  const consistent = async () => {
    const authority = await cutOf(AUTHORITY_DOMAIN)
    for (const domain of ['/', 'quiet']) {
      const cut = await cutOf(domain)
      const { entries } = await host.pullAfter(genesis.logId, domain, '')
      expect(entries.filter(e => e.at > cut && e.at <= authority), domain).toEqual([])
    }
  }
  return { host, owner, writer, admin, second, genesis, clock, now, open, settle, publish, count, cutOf, consistent }
}

/** `target` with some of its methods replaced. */
const bound = <T extends object>(target: T, methods: Partial<T>): T => new Proxy(target, { get(_, key) {
  const value = Reflect.get(key in methods ? methods : target, key) as unknown
  return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
} })

/** A sandbox whose calls wait while `hold` has them wait. */
function slowSandbox() {
  let gate: Promise<void> | null = null, waiting = 0, go = () => {}
  const quick = createInProcessSandbox()
  const sandbox = bound(quick, { invoke: async (...args: Parameters<ReducerSandbox['invoke']>) => {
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
  if (change !== 'admitted') await admitPrincipal(p.host, p.genesis.logId, { admitter: p.owner, principalHex: p.writer.id, role: 'writer' })
  await app.write('counter', 'inc', { first: true })
  await p.settle(app)
  if (covered) expect(await app.publishCheckpoint('/')).toHaveLength(1)
  let writes = 1
  if (change === 'admitted') {
    for (let i = 0; i < 3; i++, writes++) await app.write('counter', 'inc', { i })
    const before = p.clock.t
    p.clock.t += 10
    await app.admitMember({ principalHex: p.writer.id, role: 'writer' })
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
    if (change === 'removed') await app.removeDevice(p.writer.publicKeyHex)
  }
  await p.settle(app)
  const bundle = (await app.session.exportCheckpoint(AUTHORITY_DOMAIN))!
  expect(bundle.base.throughMs).toBeGreaterThan(await p.cutOf('/'))
  await p.publish(app, bundle)
  return { ...p, app, writes }
}

describe('an authority checkpoint newer than a domain\'s', () => {
  for (const [change, covered] of [['removed', true], ['removed', false], ['admitted', true]] as const) {
    it(`a new device judges the writes between them by the authority as it stood (${change}, ${covered ? 'after' : 'without'} a checkpoint of the domain), and so do the devices that start from what it publishes`, async () => {
      const { open, second: other, count, writes } = await pair(change, covered)
      const whole = await open(undefined, { trust: 'none' })
      expect(await count(whole)).toBe(writes)
      const second = await open(other)
      expect(second.session.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeDefined()
      expect(await count(second)).toBe(writes)
      expect(second.session.finality().finalCount).toBe(whole.session.finality().finalCount)
      expect(await second.publishCheckpoint('/')).toHaveLength(1)
      const third = await open()
      expect(third.session.checkpointBaseOf('/')?.entryCount).toBe(writes)
      expect(await count(third)).toBe(writes)
    }, 60_000)
  }

  it('a device without the history calls nothing final or refused, takes no write, publishes nothing, and folds once it has it, also offline afterwards', async () => {
    const { host, genesis, open, owner, settle, count, writes } = await pair('removed', true)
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
    const first = await open(owner, { publishEvery: 1 }, store, partial)
    // What a write would do here cannot be shown
    await expect(first.write('counter', 'inc', { mine: true })).rejects.toThrow('AUTHORITY_HISTORY_UNAVAILABLE')
    await settle(first)
    expect(await count(first)).toBeLessThan(writes)
    expect(first.session.finality()).toMatchObject({ lacking: 'authority-history', finalThroughMs: null, finalCount: 0, refused: 0 })
    // Nor is the domain's checkpoint taken: whether its signer might sign it then is not known
    expect(first.session.checkpointBaseOf('/')).toBeUndefined()
    const past = (await host.pullAfter(genesis.logId, '/', '')).entries
    expect(past.map(e => [first.factStatus(e.id, '/'), first.session.refusalOf(e.id)])).toEqual(past.map(() => ['provisional', undefined]))
    expect(await first.publishCheckpoint('/')).toEqual([])
    await first.close()
    refuse = false
    const again = await open(owner, { publishEvery: 0 }, store, partial)
    await again.caughtUp()
    expect(await count(again)).toBe(writes)
    expect(again.session.finality().lacking).toBeUndefined()
    expect(again.session.finality().finalCount).toBe(writes)
    expect(past.map(e => again.factStatus(e.id, '/'))).toEqual(past.map(() => 'final'))
    await again.close()
    // The history is kept: without the service the state stays right
    refuse = true
    const offline = await open(owner, { publishEvery: 0 }, store, partial)
    expect(offline.session.finality().lacking).toBeUndefined()
    expect(await count(offline)).toBe(writes)
  }, 60_000)

})

describe('publishing the authority\'s checkpoint', () => {
  it('after a withdrawal, with one busy and one quiet domain, by itself: never past a write its domain\'s checkpoint does not cover', async () => {
    const { owner, open, settle, count, cutOf, consistent } = await page()
    const app = await open(owner, { publishEvery: 8 })
    await app.write('quiet', 'inc', { once: true })
    const first = await app.write('counter', 'inc', { i: -1 })
    await settle(app)
    await app.withdraw([first.id])
    for (let i = 0; i < 24; i++) {
      await app.write('counter', 'inc', { i })
      if (i % 3 === 0) await app.setDisplayName(`name ${i}`)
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
        if (args[1].body.domain === 'quiet') throw new Error('REFUSED')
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
    expect(await cutOf('/')).toBeGreaterThan(await cutOf(AUTHORITY_DOMAIN))
    const reader = await open()
    expect([await count(reader), await count(reader, 'quiet')]).toEqual([31, 1])
  }, 120_000)

  it('two administrators at once, one of whom signs roots, never leave such a pair', async () => {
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
    expect((await handIn(p.host, p.genesis.logId, { domain: 'authority', ...createAuthorityEntry({ logId: p.genesis.logId, author: p.owner, authorTimeMs: at, assertions: [a] }) })).ok).toBe(true)
  }
  /** What a reader shows and calls final. */
  const seen = async (p: Awaited<ReturnType<typeof page>>, app: LogApplicationSession) => {
    const { entries } = await p.host.pullAfter(p.genesis.logId, '/', '')
    const past = app.session.checkpointBaseOf('/')?.throughMs ?? Number.NEGATIVE_INFINITY
    return { n: await p.count(app), finalCount: app.session.finality().finalCount, statuses: entries.map(e => e.at <= past ? 'behind' : app.factStatus(e.id, '/')) }
  }
  const agrees = async (p: Awaited<ReturnType<typeof page>>, app: LogApplicationSession, whole: LogApplicationSession, what: string) => {
    await app.caughtUp()
    const [a, b] = [await seen(p, app), await seen(p, whole)]
    expect({ ...a, statuses: b.statuses.map((s, i) => a.statuses[i] === 'behind' ? 'behind' : s) }, what).toEqual({ ...b, statuses: a.statuses })
    expect(app.session.wrongRoots, what).toEqual([])
  }

  // 'plain': the registers at the cut show that it was folded; 'hidden': a later change covers it
  for (const mode of ['plain', 'hidden'] as const) it(`${mode}: a new device never folds it, nor who starts from what it publishes`, async () => {
    const p = await page(), app = await p.open(p.owner), change = changer(p)
    await change(role('read', 'write'))
    p.clock.t += 5
    await admitPrincipal(p.host, p.genesis.logId, { admitter: p.owner, principalHex: p.writer.id, role: 'helper' })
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
    await p.publish(app, (await app.session.exportCheckpoint(AUTHORITY_DOMAIN))!)
    const whole = await p.open(undefined, { trust: 'none' })
    expect(await seen(p, whole)).toMatchObject({ n: 4, finalCount: 4 })
    const store = new MemoryBytesStore(), fresh = await p.open(p.second, { publishEvery: 0 }, store)
    // From the first moment: right, or not final
    if (await p.count(fresh) !== 4) expect(fresh.session.finality().finalCount).toBe(0)
    await agrees(p, fresh, whole, 'new')
    expect(await fresh.publishCheckpoint('/')).toHaveLength(1)
    await fresh.close()
    await agrees(p, await p.open(), whole, 'third')
    await agrees(p, await p.open(p.second, { publishEvery: 0 }, store), whole, 'again')
  }, 60_000)

  it('a service that gives a refused change and withholds one the log took: nothing past the base is final', async () => {
    const p = await page(), app = await p.open(p.owner), change = changer(p)
    await change(role('read', 'write'))
    p.clock.t += 5
    await admitPrincipal(p.host, p.genesis.logId, { admitter: p.owner, principalHex: p.writer.id, role: 'helper' })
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
        return args[1] === AUTHORITY_DOMAIN ? { ...got, entries: got.entries.filter(e => e.at !== at) } : got
      }
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    } })
    const deceived = await p.open(undefined, { publishEvery: 0 }, undefined, lying)
    await deceived.caughtUp()
    expect(deceived.session.finality()).toMatchObject({ lacking: 'authority-history', finalCount: 0, refused: 0 })
    const honest = await p.open()
    await honest.caughtUp()
    expect([await p.count(honest), honest.session.finality().finalCount]).toEqual([3, 3])
  }, 60_000)

  it('a forged authority checkpoint is dropped, also where the service gives no statements', async () => {
    const p = await page(), app = await p.open(p.owner)
    await app.write('counter', 'inc', {})
    await p.settle(app)
    const bundle = (await app.session.exportCheckpoint(AUTHORITY_DOMAIN))!, { displayNames } = bundle.base.authority!.registers
    await p.publish(app, otherAuthority(bundle, { displayNames: new Map([...displayNames, [displayNameKey(p.writer.id, undefined), 'forged']]) }))
    let silent = false
    const mute = new Proxy(p.host, { get(target, key) {
      const value = Reflect.get(target, key) as unknown
      if (key === 'pullAfter') return async (...args: Parameters<LogService['pullAfter']>) => {
        const got = await target.pullAfter(...args)
        return silent && args[1] === AUTHORITY_DOMAIN ? { ...got, votes: [] } : got
      }
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    } })
    for (silent of [false, true]) {
      const reader = await p.open(undefined, { publishEvery: 0, checkAfterMs: 0 }, undefined, mute)
      await vi.waitFor(() => { expect(reader.session.wrongRoots, `silent ${silent}`).toMatchObject([{ domain: AUTHORITY_DOMAIN }]) }, 10_000)
      await reader.caughtUp()
      expect(reader.session.authority!.latest().registers.displayNames.size).toBe(0)
    }
  }, 60_000)

  it('starts from an authority checkpoint of release 0.22.4, and accuses nobody for it', async () => {
    const p = await page(), app = await p.open(p.owner)
    await app.write('counter', 'inc', {})
    await p.settle(app)
    const bundle = (await app.session.exportCheckpoint(AUTHORITY_DOMAIN))!, { registry } = bundle.base.authority!.registers
    const then = otherAuthority(bundle, { registry: new Map([...registry, ...[...REGISTRY_0_22_4].map(([name, entry]) => [name, [{ from: 0, ...entry }]] as const)]) })
    expect(then.base.stateRoot).not.toBe(bundle.base.stateRoot)
    await p.publish(app, then)
    // Its signer gives that cut no second root
    expect(await app.session.signCheckpoint(bundle.base)).toBeNull()
    for (const checkAfterMs of [undefined, 0]) {
      const reader = await p.open(undefined, { publishEvery: 0, ...(checkAfterMs === undefined ? {} : { checkAfterMs }) })
      expect(await p.count(reader)).toBe(1)
      if (checkAfterMs === undefined) expect(reader.session.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeDefined()
      else await vi.waitFor(() => { expect(reader.session.entriesUnchecked()).toBe(0) }, 10_000)
      expect(authorityRoot(reader.session.authority!.latest().registers)).toBe(bundle.base.stateRoot)
      expect(reader.session.wrongRoots).toEqual([])
    }
    // Who has read all of the log compares the signed root with its own
    const other = await p.open(p.second, { trust: 'none', publishEvery: 0 })
    await vi.waitFor(() => { expect(other.session.rootsCompared).toBeGreaterThan(0) }, 10_000)
    expect(other.session.wrongRoots).toEqual([])
  }, 60_000)

  it('reads the history where it can make nothing of an authority checkpoint', async () => {
    const p = await page(), app = await p.open(p.owner)
    await app.write('counter', 'inc', {})
    await p.settle(app)
    const bundle = (await app.session.exportCheckpoint(AUTHORITY_DOMAIN))!
    await p.publish(app, { ...bundle, base: { ...bundle.base, stateRoot: 'e'.repeat(64) } })
    const reader = await p.open()
    expect(reader.session.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeUndefined()
    expect(authorityRoot(reader.session.authority!.latest().registers)).toBe(bundle.base.stateRoot)
    expect([await p.count(reader), reader.session.finality().finalCount]).toEqual([1, 1])
    // And goes on
    await app.write('counter', 'inc', {})
    await p.settle(app, reader)
    expect(await p.count(reader)).toBe(2)
  }, 60_000)

  it('keeps nothing of a fold going on under a forged authority checkpoint when that is dropped', async () => {
    const p = await page(), app = await p.open(p.owner)
    await app.admitMember({ principalHex: p.writer.id, role: 'writer' })
    const member = await p.open(p.writer)
    await member.write('counter', 'inc', {})
    await p.settle(app, member)
    // Without the writer: what it writes from here on folds to nothing under it
    await p.publish(app, otherAuthority((await app.session.exportCheckpoint(AUTHORITY_DOMAIN))!, { revoked: new Map([[p.writer.id, { byHex: p.writer.id, atMs: 0, keys: 1 }]]) }))
    expect(await app.publishCheckpoint('/')).toHaveLength(1)
    await app.write('counter', 'inc', {})
    await app.caughtUp()
    let refuse = true
    const slow = slowSandbox(), partial = bound(p.host, { pullAfter: async (...args: Parameters<LogService['pullAfter']>) => {
      if (refuse && args[1] === AUTHORITY_DOMAIN && args[2] === '') throw new Error('UNAVAILABLE')
      return p.host.pullAfter(...args)
    } })
    const reader = await p.open(undefined, { publishEvery: 0 }, undefined, partial, slow.sandbox)
    expect(await p.count(reader)).toBe(2)
    await member.write('counter', 'inc', {})
    await app.write('counter', 'inc', {})
    await member.caughtUp(); await app.caughtUp()
    slow.hold()
    const taken = reader.sync()
    await slow.held()
    refuse = false
    // Somebody asks for the past: that takes the history
    const asked = reader.readViewAt({ atMs: p.genesis.createdAtMs }).then(view => { view.release() }, () => undefined)
    await vi.waitFor(() => { expect(reader.session.wrongRoots).toHaveLength(1) }, 10_000)
    slow.go()
    await Promise.all([taken, asked])
    await reader.caughtUp()
    const whole = await p.open(undefined, { trust: 'none' })
    expect([await p.count(reader), await p.count(whole)]).toEqual([4, 4])
    expect(stateRootOf(reader.session.getEngine())).toBe(stateRootOf(whole.session.getEngine()))
  }, 60_000)

  for (let seed = 1; seed <= 6; seed++) it(`random changes, writes and checkpoints, some late (${seed}): a new device is as one that replays`, async () => {
    let x = seed * 2654435761 >>> 0
    const pick = (n: number) => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x % n }
    const p = await page(), change = changer(p)
    await change(role('read', 'write'))
    p.clock.t += 5
    await admitPrincipal(p.host, p.genesis.logId, { admitter: p.owner, principalHex: p.writer.id, role: 'helper' })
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
      else if (op === 9) await app.publishCheckpoint(pick(2) === 0 ? '/' : AUTHORITY_DOMAIN).catch(() => undefined)
      else if (op === 10 && admins.length < 3) admins.push(await p.open(p.admin))
      else await p.settle(...admins, member)
    }
    down = false
    for (let i = 0; i < 4; i++) { await p.settle(...admins, member); await member.session.writeLateAgain() }
    const whole = await p.open(undefined, { trust: 'none' }), what = `seed ${seed}: ${trace.join(' ')}`
    await agrees(p, await p.open(), whole, what)
    for (const a of admins) await agrees(p, a, whole, `${what}, an administrator`)
    const last = await p.open(p.second)
    await last.publishCheckpoint()
    await agrees(p, await p.open(), whole, `${what}, after another checkpoint`)
  }, 60_000)
})
