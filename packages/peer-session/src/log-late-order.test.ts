import { handIn, give, given, written } from './entries.fixture.js'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, onTestFinished, vi } from 'vitest'
import { createAuthorityEntry } from './datalog-authority.js'
import { notaryPolicy } from './log-anchors.js'
import { LATE_HOLD_MS } from './log-late-writes.js'
import { LogApplicationSession } from './log-application.js'
import { reconcilePeerSessions } from './log-peer-facts.js'
import { LogSessionStore } from './log-session-store.js'
import { epochNo, newestNo } from './log-testing.js'
import { LogService, LogSession, admitPrincipal, buildLogGenesis, createLog, createLogIdentity, generateEpochKey, groupEpoch } from './log-session.js'

/**
 * Writes made offline on one topic, hours apart: only the last is still in time when the device is
 * back. The earlier ones are written again, and the later ones after them, so all arrive in the
 * order they were made, and none counts twice (docs/FINALITY.md).
 */

const SLACK = 1_000
/** Each write is appended: a second one of the same entry would show. */
const LIST = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'

type Submit = LogService['submitEntries']

interface PageOptions {
  readonly quietMs?: number
  readonly intervalMs?: number
  readonly module?: string
  /** The topics are private to a group whose first key everyone holds. */
  readonly sealed?: boolean
  /** The device that goes offline is the writer's, not the owner's. */
  readonly writerAway?: boolean
}

/** An owner whose device (`a`) goes offline, on a store the test keeps, and an admin (`b`). The clock is everyone's, and the service signs when asked. */
async function page({ quietMs = SLACK, intervalMs = 0, module: source = LIST, sealed = false, writerAway = false }: PageOptions = {}) {
  const clock = { t: 1_000_000 }, now = () => clock.t
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now, autoVote: false })
  const creator = createLogIdentity(), second = createLogIdentity()
  const [owner, writer] = writerAway ? [second, creator] : [creator, second]
  const group = '7'.repeat(64), key = generateEpochKey()
  const genesis = await createLog(host, {
    creator, createdAtMs: clock.t, finality: notaryPolicy(host.info().voterId, { quietMs, intervalMs }),
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['list', 'other'], ...(sealed ? { privacy: { content: { group } } } : {}) }],
    ...(sealed ? { initialGroups: [groupEpoch(group, key)] } : {}),
  })
  await admitPrincipal(host, genesis.logId, { admitter: creator, principalHex: second.id, role: writerAway ? 'writer' : 'admin' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: creator, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(new TextEncoder().encode(source), [], 'public')}`
  for (const topic of ['list', 'other']) expect((await setup.bindTopic({ domain: 'app', topic, module, initialState: [] })).ok).toBe(true)
  await setup.close()
  /** What becomes of a request of `a` that carries writes: as it is, or as the test says. */
  let submit: Submit | null = null
  const wire = new Proxy(host, { get(target, key) {
    if (key === 'submitEntries') return (...args: Parameters<Submit>) => (submit ?? target.submitEntries.bind(target))(...args)
    const value = Reflect.get(target, key) as unknown
    return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
  } })
  const store = new MemoryBytesStore()
  const open = async (identity = owner, on: MemoryBytesStore = store, service: LogService = identity === owner ? wire : host) => {
    const app = await LogApplicationSession.open({ genesis, identity, host: service, store: on, syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    onTestFinished(() => app.close())
    if (sealed) app.session.setGroupKey(group, key)
    return app
  }
  const a = await open(), b = await open(writer, new MemoryBytesStore())
  await a.caughtUp(); await b.caughtUp()
  /** The service closes past all it has, and `apps` hear of it and settle what follows. */
  const settle = async (...apps: LogApplicationSession[]) => {
    // It notes what came
    await host.vote(genesis.logId)
    for (let i = 0; i < 2; i++) {
      clock.t += quietMs + 500
      await host.vote(genesis.logId)
      for (const app of apps) { await app.sync(); await app.session.writeLateAgain(); await app.sync() }
    }
  }
  const write = async (app: LogApplicationSession, text: string, topic = 'list') => { clock.t += 10; return app.write(topic, 'add', text) }
  const list = (app: LogApplicationSession, topic = 'list') => app.query<string[]>(topic, null)
  /** What a device that joins now replays from the log's start. */
  const whole = async (topic = 'list') => {
    const app = await LogApplicationSession.open({ genesis, identity: sealed ? writer : createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { trust: 'none', publishEvery: 0 } })
    if (sealed) app.session.setGroupKey(group, key)
    onTestFinished(() => app.close())
    await app.caughtUp()
    return list(app, topic)
  }
  return { a, b, host, genesis, creator, open, owner, store, logId: genesis.logId, clock, settle, write, list, whole, setSubmit: (s: Submit | null) => { submit = s } }
}

/** `texts` written offline on `a`, two windows apart but for the last, which is in time when the device is back. */
async function away(p: Awaited<ReturnType<typeof page>>, texts: readonly string[]) {
  await p.write(p.a, 'first')
  await p.a.sync()
  await p.settle(p.a, p.b)
  p.a.setOnline(false)
  const ops = []
  for (const text of texts) {
    if (ops.length > 0) await p.settle(p.b)
    ops.push(await p.write(p.a, text))
    await p.write(p.b, `b after ${text}`, 'other')
    await p.b.sync()
  }
  return ops
}

/** `by` was given `id` over a link, and gives it to the service. */
async function deliver(p: Awaited<ReturnType<typeof page>>, by: LogApplicationSession, id: string) {
  const facts = await given(by.session, 'app', [id])
  expect(await handIn(p.host, p.logId, { domain: 'app', ...facts[0]! })).toMatchObject({ ok: true })
}

/** Each thing under the id its command has, as programs name what they make. */
const NAMED = `export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.opId + ' ' + tx.payload + ' ' + tx.factId] } }, query(state) { return state ?? [] } }`

it('what a late write makes has the same name after it is written again', async () => {
  const p = await page({ module: NAMED })
  const [early, late] = await away(p, ['one', 'two'])
  const before = (await p.list(p.a)).filter(row => / (?:one|two) /u.test(row))
  expect(before.map(row => row.split(' ')[0])).toEqual([early!.commandIds[0], late!.commandIds[0]])
  p.a.setOnline(true)
  await p.settle(p.a, p.b)
  await p.settle(p.a, p.b)
  const after = (await p.whole()).filter(row => / (?:one|two) /u.test(row))
  expect(after.map(row => row.split(' ').slice(0, 2))).toEqual(before.map(row => row.split(' ').slice(0, 2)))
  expect(after[0]!.split(' ')[2], 'it is another entry').not.toBe(before[0]!.split(' ')[2])
  expect((await p.a.operations.get(early!.commandIds[0]!))?.id).toBe(early!.id)
})

it('two devices of one person use one name for two different writes: both show before the vote, and both count after it', async () => {
  const p = await page(), second = await p.open(p.owner, new MemoryBytesStore(), p.host)
  await second.caughtUp()
  p.clock.t += 10
  const one = await p.a.write('list', 'add', 'one', { operationId: 'same' })
  p.clock.t += 10
  const two = await second.write('list', 'add', 'two', { operationId: 'same' })
  expect(one.commandIds).not.toEqual(two.commandIds)
  for (const app of [p.a, second, p.b, p.a]) await app.sync()
  // `b` only reads them: it can't know them from a write and its second copy but by what they ask for
  for (const app of [p.b, second, p.a]) expect(await p.list(app)).toEqual(['one', 'two'])
  await p.settle(p.a, second, p.b)
  for (const app of [p.b, second, p.a]) expect(await p.list(app)).toEqual(['one', 'two'])
  expect(await p.whole()).toEqual(['one', 'two'])
  // The same commands under the same name from a device that hasn't heard of the first: until the vote it shows once, as a write sent
  // again does, and then both count, since the log never drops one
  const third = await p.open(p.owner, new MemoryBytesStore(), p.host)
  await third.caughtUp()
  p.clock.t += 10
  await p.a.write('list', 'add', 'three', { operationId: 'again' })
  p.clock.t += 10
  await third.write('list', 'add', 'three', { operationId: 'again' })
  for (const app of [p.a, third, p.b]) await app.sync()
  expect(await p.list(p.b)).toEqual(['one', 'two', 'three'])
  await p.settle(p.a, third, p.b)
  expect(await p.list(p.b)).toEqual(['one', 'two', 'three', 'three'])
  expect(await p.whole()).toEqual(['one', 'two', 'three', 'three'])
})

const once = (list: readonly string[], text: string) => list.filter(t => t === text).length

describe('writes made offline on one topic, hours apart', () => {
  it.each([['the device stays open', false], ['the page is opened again', true]] as const)('all arrive, in the order they were made: %s', async (_, closes) => {
    const p = await page()
    const ops = await away(p, ['one', 'two', 'three'])
    if (closes) await p.a.close()
    const back = closes ? await p.open() : p.a
    back.setOnline(true)
    await back.caughtUp()
    await p.settle(back, p.b)
    const all = ['first', 'one', 'two', 'three']
    expect([await p.list(back), await p.list(p.b), await p.whole()]).toEqual([all, all, all])
    await back.recheckOwnWrites()
    expect(await back.refusals()).toEqual([])
    if (!closes) for (const op of ops) expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
  }, 120_000)

  it('1,500 of them, half of them too late: all arrive in the order they were made', async () => {
    const p = await page({ quietMs: 60_000 })
    await away(p, ['late'])
    const texts = Array.from({ length: 1_500 }, (_, i) => `w${i}`)
    for (const [i, text] of texts.entries()) {
      if (i === 0 || i === 750) await p.settle(p.b)
      await p.write(p.a, text)
      // Nothing here waits for a network: without a pause Vitest hears nothing from this file for a minute, and calls the run failed
      if (i % 50 === 0) await new Promise(resolve => setImmediate(resolve))
      if (i === 749) { await p.write(p.b, 'b', 'other'); await p.b.sync() }
    }
    p.a.setOnline(true)
    await p.a.caughtUp()
    await p.settle(p.a, p.b)
    const all = ['first', 'late', ...texts]
    expect(await p.whole()).toEqual(all)
    expect(await p.list(p.a)).toEqual(all)
    await p.a.recheckOwnWrites()
    expect(await p.a.refusals()).toEqual([])
    expect(p.a.status.pendingOperations).toBe(0)
  }, 400_000)

  it('others\' writes made meanwhile stay before them', async () => {
    const p = await page()
    await away(p, ['one'])
    await p.write(p.b, 'theirs')
    await p.b.sync()
    await p.settle(p.b)
    await p.write(p.a, 'two')
    p.a.setOnline(true)
    await p.a.caughtUp()
    await p.settle(p.a, p.b)
    const all = ['first', 'theirs', 'one', 'two']
    expect([await p.list(p.a), await p.list(p.b), await p.whole()]).toEqual([all, all, all])
  }, 120_000)
})

/** A value under each key. */
const KEYED = 'export default { reduce(state, tx) { return { ok: true, state: { ...(state ?? {}), [tx.payload.key]: tx.payload.value } } }, query(state) { return Object.entries(state ?? {}).map(([k, v]) => k + v).sort() } }'

it('late writes that disturb no later one are written again in one step, and one that does brings the later one along', async () => {
  const p = await page({ module: KEYED })
  const set = async (key: string, value: string) => { p.clock.t += 10; return p.a.write('list', 'set', { key, value }) }
  await set('a', '0')
  await p.a.sync()
  await p.settle(p.a, p.b)
  p.a.setOnline(false)
  for (const key of ['a', 'b', 'c', 'd', 'e', 'f']) await set(key, '1')
  await p.write(p.b, 'theirs', 'other')
  await p.b.sync()
  await p.settle(p.b)
  // In time, and over one of the late ones
  await set('c', '2')
  const stored = vi.spyOn(LogSessionStore.prototype, 'moveAuthored')
  onTestFinished(() => { stored.mockRestore() })
  p.a.setOnline(true)
  await p.settle(p.a, p.b)
  // `a` and `b`; then `c`, and with it all that was written on the topic after it
  expect(stored.mock.calls.map(([moves]) => moves.length)).toEqual([2, 5])
  const all = ['a1', 'b1', 'c2', 'd1', 'e1', 'f1']
  expect([await p.list(p.a), await p.list(p.b), await p.whole()]).toEqual([all, all, all])
}, 120_000)

describe('a later write somebody else may have is never written twice', () => {
  /** The later write went somewhere by `hand`; whatever becomes of the early one, each counts at most once, at every moment. */
  const never = async (p: Awaited<ReturnType<typeof page>>, back: LogApplicationSession, others: readonly LogApplicationSession[]) => {
    for (let i = 0; i < 4; i++) {
      for (const list of [await p.list(back), ...await Promise.all(others.map(o => p.list(o))), await p.whole()]) for (const text of ['one', 'two']) expect(once(list, text), `${text} in ${list.join(', ')}`).toBeLessThanOrEqual(1)
      await p.settle(back, ...others)
    }
    const last = await p.whole()
    expect(once(last, 'two')).toBe(1)
    expect(await p.list(back)).toEqual(last)
    for (const o of others) expect(await p.list(o)).toEqual(last)
    // The early one is in the log, or the person hears of it
    await back.recheckOwnWrites()
    expect(once(last, 'one') + (await back.refusals()).length).toBe(1)
    return last
  }

  it.each([
    ['that sends it on at once', 'before', false], ['that sends it on at once, and the page is opened again', 'before', true],
    ['that sends it on once the device is back', 'after', false], ['that sends it on once the page is opened again', 'after', true], ['that stays offline itself', 'never', false],
  ] as const)('handed to a link %s', async (_, sent, closes) => {
    const p = await page()
    const two = (await away(p, ['one', 'two']))[1]!
    // A second device beside it, with no service of its own for now
    p.b.setOnline(false)
    await reconcilePeerSessions(p.a.session, p.b.session)
    if (sent === 'before') await deliver(p, p.b, two.id)
    if (closes) await p.a.close()
    const back = closes ? await p.open() : p.a
    back.setOnline(true)
    await back.caughtUp()
    if (sent === 'after') await deliver(p, p.b, two.id)
    p.b.setOnline(true)
    const last = await never(p, back, [p.b])
    // Whoever had it brought it in time: it keeps its place, and the early one is named
    if (sent !== 'never') expect(last).toEqual(['first', 'two'])
  }, 120_000)

  it.each([['the service stored it', true, false], ['the service stored it, and the page is opened again', true, true], ['the service never got it', false, false], ['the service never got it, and the page is opened again', false, true]] as const)('sent without an answer: %s', async (_, stored, closes) => {
    const p = await page()
    await away(p, ['one', 'two'])
    p.setSubmit(async (logId, request) => {
      // What is late is refused by the signers; only the later one matters here
      if (stored) await p.host.submitEntries(logId, request)
      throw new Error('NETWORK')
    })
    p.a.setOnline(true)
    await p.a.sync().catch(() => undefined)
    if (closes) await p.a.close()
    p.setSubmit(null)
    const back = closes ? await p.open() : p.a
    back.setOnline(true)
    await back.caughtUp()
    const last = await never(p, back, [p.b])
    // Refused by the signers, or not: with nobody holding the later one, both arrive in order
    if (!stored) expect(last).toEqual(['first', 'one', 'two'])
  }, 120_000)

  it('by another tab of the same device', async () => {
    const p = await page()
    await away(p, ['one', 'two'])
    p.a.setOnline(true)
    const other = await p.open()
    await Promise.all([p.a.caughtUp(), other.caughtUp()])
    await never(p, p.a, [p.b, other])
  }, 120_000)
})

/**
 * While a later write (`two`) may be with somebody, the early one (`one`) waits for the signers to
 * decide it, and what is written meanwhile on the topic waits too: nobody is given it.
 */
describe('while a later write may be with somebody', () => {
  /**
   * `one` and `two` were given away in time and never arrived (with `stored`, `two` did, unanswered;
   * with `link`, only a device beside it has `two`). Now `one` is refused as late, and `two` is still in time.
   */
  const waiting = async ({ stored = false, link = false, quietMs = SLACK, intervalMs = SLACK / 2 }: { stored?: boolean; link?: boolean; quietMs?: number; intervalMs?: number } = {}) => {
    const p = await page({ intervalMs, quietMs })
    await p.write(p.a, 'first')
    await p.a.sync()
    await p.settle(p.a, p.b)
    p.a.setOnline(false)
    const one = await p.write(p.a, 'one')
    // Something for the signers to close: in a quiet log no window closes, and `one` would still be taken
    await p.write(p.b, 'theirs', 'other')
    await p.b.sync()
    await p.host.vote(p.logId)
    p.clock.t += 0.6 * quietMs
    const two = await p.write(p.a, 'two')
    if (link) {
      p.b.setOnline(false)
      await give(p.b.session, 'app', (await given(p.a.session, 'app', [two.id])))
    } else {
      p.setSubmit(async (logId, request) => {
        if (stored) await p.host.submitEntries(logId, { ...request, items: request.items.slice(-1) })
        throw new Error('NETWORK')
      })
      p.a.setOnline(true)
      await p.a.sync().catch(() => undefined)
      p.setSubmit(null)
      // The page hears nothing until the statement comes
      p.a.setOnline(false)
    }
    p.clock.t += 0.6 * quietMs
    await p.host.vote(p.logId)
    p.a.setOnline(true)
    return { ...p, one, two }
  }
  /** What the service was given so far. */
  const sent = async (p: Awaited<ReturnType<typeof page>>, topic = 'list') => p.whole(topic)
  const pushed = async (app: LogApplicationSession) => { for (let i = 0; i < 40; i++) { await app.session.writeLateAgain(); await new Promise(r => setTimeout(r, 5)) } }

  it('keeps back what is written on the topic, and nothing else, and says so', async () => {
    const p = await waiting()
    await p.write(p.a, 'three')
    await p.write(p.a, 'elsewhere', 'other')
    await p.a.sync(); await pushed(p.a)
    expect(await p.list(p.a)).toEqual(['first', 'one', 'two', 'three'])
    expect(await sent(p)).toEqual(['first'])
    expect(await sent(p, 'other')).toContain('elsewhere')
    // `one`, `two` and `three`: on this device alone for now
    expect(p.a.status.pendingOperations).toBe(3)
    await p.a.recheckOwnWrites()
    expect(await p.a.refusals()).toEqual([])
    // A link is not given them either
    await reconcilePeerSessions(p.a.session, p.b.session)
    expect(await p.list(p.b)).toEqual(['first'])
    // The signers refuse `two`: all go, in their old order
    await p.settle(p.a, p.b)
    const all = ['first', 'one', 'two', 'three']
    expect([await p.list(p.a), await p.list(p.b), await p.whole()]).toEqual([all, all, all])
    expect(p.a.status.pendingOperations).toBe(0)
  }, 120_000)

  it('its author sees it all the while: refused, kept back, after a reopen, and written again', async () => {
    const p = await waiting()
    const seen: string[][] = [], watch = (app: LogApplicationSession) => app.session.onChange(() => { seen.push(app.session.getEngine('app').getTopicState('list') as string[]) })
    let stop = watch(p.a)
    await p.a.sync(); await pushed(p.a)
    expect(p.a.session.factStatus('app', p.one.id)).toBe('refused')
    expect(await p.list(p.a)).toEqual(['first', 'one', 'two'])
    stop()
    await p.a.close()
    const again = await p.open()
    stop = watch(again)
    await again.caughtUp()
    expect(await p.list(again)).toEqual(['first', 'one', 'two'])
    await p.settle(again, p.b)
    stop()
    expect(seen.length).toBeGreaterThan(2)
    expect(seen.filter(list => list.join() !== 'first,one,two')).toEqual([])
    expect([await p.list(again), await p.list(p.b), await p.whole()]).toEqual(Array(3).fill(['first', 'one', 'two']))
  }, 120_000)

  it('ends when the signers say that the later one counts: what waited goes out, and the early one is named', async () => {
    const p = await waiting({ stored: true })
    await p.write(p.a, 'three')
    await p.a.sync(); await pushed(p.a)
    p.clock.t += SLACK + 10
    await p.host.vote(p.logId)
    await p.a.sync(); await pushed(p.a); await p.a.sync()
    expect(await sent(p)).toEqual(['first', 'two', 'three'])
    expect(p.a.status.pendingOperations).toBe(0)
    await p.a.recheckOwnWrites()
    expect((await p.a.refusals()).map(r => [r.code, r.updates[0]!.input])).toEqual([['late', 'one']])
    await p.settle(p.a, p.b)
    expect([await p.list(p.a), await p.list(p.b)]).toEqual([['first', 'two', 'three'], ['first', 'two', 'three']])
  }, 120_000)

  it.each([['in time', true], ['after its window', false]] as const)('a peer that alone has it delivers it %s: it never counts twice', async (_, inTime) => {
    const p = await waiting({ link: true })
    await p.a.sync(); await pushed(p.a)
    expect(await sent(p)).toEqual(['first'])
    await p.write(p.a, 'three')
    const delivers = async () => {
      await deliver(p, p.b, p.two.id)
      p.b.setOnline(true)
      await p.b.sync()
    }
    // The log goes on elsewhere, so its signers close the window
    await p.write(p.a, 'elsewhere', 'other')
    await p.a.sync()
    if (inTime) await delivers()
    await p.settle(p.a)
    if (!inTime) await delivers()
    await p.settle(p.a, p.b)
    const all = inTime ? ['first', 'two', 'three'] : ['first', 'one', 'two', 'three']
    expect([await p.list(p.a), await p.list(p.b), await p.whole()]).toEqual([all, all, all])
    await p.a.recheckOwnWrites()
    expect((await p.a.refusals()).length).toBe(inTime ? 1 : 0)
  }, 120_000)

  it('a reader who is handed both copies, and no statement, shows each write once; somebody else under the same id stands beside it', async () => {
    const p = await waiting({ link: true })
    const lists = async () => [await p.list(p.a), await p.list(p.b)]
    // The signers refuse `two` as well: nobody brought it in time
    p.clock.t += SLACK
    await p.write(p.a, 'elsewhere', 'other')
    await p.a.sync(); await p.settle(p.a)
    expect((await lists())[0]).toEqual(['first', 'one', 'two'])
    expect((await lists())[1]).toEqual(['first', 'two'])
    const all = [...new Set([...p.a.session.getEngine('app').listOutcomes()].map(o => o.factId))]
    await give(p.b.session, 'app', (await given(p.a.session, 'app', all)))
    expect((await lists())[1]).toEqual(['first', 'one', 'two'])
    // Another author's write under the same request id takes nothing out
    p.clock.t += 10
    await p.b.write('list', 'add', 'theirs too', { operationId: p.two.operationId })
    expect((await lists())[1]).toEqual(['first', 'one', 'two', 'theirs too'])
    p.b.setOnline(true)
    await p.settle(p.a, p.b)
    expect([...await lists(), await p.whole()]).toEqual(Array(3).fill(['first', 'one', 'two', 'theirs too']))
  }, 120_000)

  it('waits on after the page was opened again', async () => {
    const p = await waiting()
    await p.write(p.a, 'three')
    await p.a.sync(); await pushed(p.a)
    await p.a.close()
    const back = await p.open()
    await back.caughtUp(); await pushed(back)
    expect(await sent(p)).toEqual(['first'])
    expect(back.status.pendingOperations).toBe(3)
    await p.write(back, 'four')
    await p.write(back, 'elsewhere', 'other')
    await back.sync()
    await p.settle(back, p.b)
    const all = ['first', 'one', 'two', 'three', 'four']
    expect([await p.list(back), await p.list(p.b), await p.whole()]).toEqual([all, all, all])
  }, 120_000)

  // Two kinds of waiting on one topic: for the signers of the domain, and for those of the authority
  it.each([['one', 'taken'], ['one', 'refused'], ['two', 'taken'], ['two', 'refused']] as const)('the withdrawal of `%s` is open meanwhile, and then %s: nothing falls between the two', async (which, outcome) => {
    const p = await waiting()
    const withdraw = createAuthorityEntry({ logId: p.logId, author: p.creator, authorTimeMs: p.clock.t, assertions: [{ relation: 'withdraw', domain: 'app', factIds: [p[which].id] }] })
    // The device hears of it before the signers do
    await give(p.a.session, 'authority', [withdraw])
    await p.write(p.a, 'three')
    await p.a.sync(); await pushed(p.a); await p.a.sync()
    // Of `one` nothing may come back: it holds up nothing. For `two` all is as before
    if (which === 'one') expect((await sent(p)).slice(-1)).toEqual(['three'])
    else expect(await sent(p)).toEqual(['first'])
    if (outcome === 'taken') await handIn(p.host, p.logId, { domain: 'authority', ...withdraw })
    await p.write(p.a, 'elsewhere', 'other')
    await p.a.sync()
    // The window of `two` is over, and that of its withdrawal is not: refused as late, it still does not go out again
    p.clock.t += 0.7 * SLACK
    await p.host.vote(p.logId)
    await p.a.sync(); await pushed(p.a); await p.a.sync()
    if (which === 'two') expect(p.a.session.revisedWrite(p.two.id)).toBeUndefined()
    for (let i = 0; i < 3; i++) { await p.settle(p.a, p.b); await pushed(p.a) }
    const last = await p.whole()
    expect([await p.list(p.a), await p.list(p.b)]).toEqual([last, last])
    await p.a.recheckOwnWrites()
    const named = (await p.a.refusals()).map(r => r.updates[0]!.input)
    if (which === 'two') expect(last).toEqual(outcome === 'taken' ? ['first', 'one', 'three'] : ['first', 'one', 'two', 'three'])
    else {
      expect(last).toEqual(['first', 'two', 'three'])
      if (outcome === 'refused') expect(named).toEqual(['one'])
    }
    expect(p.a.status.pendingOperations).toBe(0)
  }, 120_000)

  it('where nobody else writes, the signers close its date because they are asked: all go in their old order within seconds, and meanwhile the early one says what it waits for', async () => {
    const p = await waiting()
    await p.write(p.a, 'three')
    await p.a.sync(); await pushed(p.a)
    const one = await p.a.operations.get(p.one.operationId), said: unknown[] = []
    expect(await one!.inspect()).toMatchObject({ status: 'provisional', pending: { reason: 'voters' }, materialized: null, finalized: false })
    const until = new AbortController(), heard = (async () => { for await (const now of p.a.operations.subscribe({ operationId: p.one.operationId, signal: until.signal })) said.push([now.status, now.pending]) })()
    p.clock.t += SLACK + 10
    await p.host.vote(p.logId)
    await p.a.sync(); await pushed(p.a); await p.a.sync()
    expect(await sent(p)).toEqual(['first', 'one', 'two', 'three'])
    await p.settle(p.a, p.b)
    expect([await p.list(p.a), await p.list(p.b)]).toEqual(Array(2).fill(['first', 'one', 'two', 'three']))
    expect(await one!.inspect()).toMatchObject({ status: 'final', pending: null, finalized: true })
    await p.a.recheckOwnWrites()
    expect([await p.a.refusals(), p.a.status.pendingOperations]).toEqual([[], 0])
    until.abort()
    await heard.catch(() => undefined)
    expect(said[0]).toEqual(['provisional', { reason: 'voters' }])
    expect(said.at(-1)).toEqual(['final', null])
  }, 120_000)

  it('does not wait for good for signers who are away: after a minute all goes out as it is, and the early one is named once they answer', async () => {
    const p = await waiting()
    await p.write(p.a, 'three')
    await p.a.sync()
    expect(await sent(p)).toEqual(['first'])
    p.clock.t += LATE_HOLD_MS + 10
    await p.a.sync(); await pushed(p.a); await p.a.sync()
    expect(await sent(p)).toEqual(['first', 'two', 'three'])
    await p.write(p.a, 'four')
    await p.a.sync()
    expect(await sent(p)).toEqual(['first', 'two', 'three', 'four'])
    await p.settle(p.a, p.b)
    expect([await p.list(p.a), await p.list(p.b), await p.whole()]).toEqual(Array(3).fill(['first', 'two', 'three', 'four']))
    await p.a.recheckOwnWrites()
    expect((await p.a.refusals()).map(r => [r.code, r.updates[0]!.input])).toEqual([['late', 'one']])
    expect(p.a.status.pendingOperations).toBe(0)
  }, 120_000)
})

describe('what keeps its place', () => {
  it('a later write dated at a time asked for is sent at once, and the early one is named', async () => {
    const p = await page()
    await away(p, ['one'])
    await p.settle(p.b)
    p.clock.t += 10
    await p.a.submit({ updates: [{ topic: 'list', command: 'add', input: 'dated' }], authorTimeMs: p.clock.t })
    p.a.setOnline(true)
    await p.a.caughtUp()
    expect(await p.whole()).toEqual(['first', 'dated'])
    await p.settle(p.a, p.b)
    expect(await p.list(p.a)).toEqual(['first', 'dated'])
    await p.a.recheckOwnWrites()
    expect((await p.a.refusals()).map(r => r.updates[0]!.input)).toEqual(['one'])
  }, 120_000)

  it('a write on another topic keeps its date; one on two topics brings what follows it on the second', async () => {
    const p = await page()
    await away(p, ['one'])
    await p.settle(p.b)
    p.clock.t += 10
    const both = await p.a.submit({ updates: [{ topic: 'list', command: 'add', input: 'both' }, { topic: 'other', command: 'add', input: 'both' }] })
    const after = await p.write(p.a, 'after', 'other')
    p.a.setOnline(true)
    await p.a.caughtUp()
    await p.settle(p.a, p.b)
    expect(await p.whole()).toEqual(['first', 'one', 'both'])
    expect((await p.whole('other')).slice(-2)).toEqual(['both', 'after'])
    for (const op of [both, after]) expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
  }, 120_000)

  it('what a later write assumed of an earlier one still holds once both are written again', async () => {
    const p = await page()
    await away(p, ['one'])
    await p.settle(p.b)
    p.clock.t += 10
    const next = await p.a.submit({ updates: [{ topic: 'list', command: 'add', input: 'next' }], expects: [{ topic: 'list', entry: p.a.topicLastOpId('list') }] })
    p.a.setOnline(true)
    await p.a.caughtUp()
    await p.settle(p.a, p.b)
    expect(await p.whole()).toEqual(['first', 'one', 'next'])
    expect(await next.finalized()).toMatchObject({ outcome: 'accepted' })
  }, 120_000)

  it('more later writes than a trial takes still arrive behind the early one', async () => {
    const p = await page()
    await away(p, ['one'])
    await p.settle(p.b)
    const many = Array.from({ length: 300 }, (_, i) => `n${i}`)
    for (const text of many) await p.write(p.a, text)
    p.clock.t -= 10 * many.length - 100
    p.a.setOnline(true)
    await p.a.caughtUp()
    p.clock.t += 10 * many.length
    await p.settle(p.a, p.b)
    expect(await p.whole()).toEqual(['first', 'one', ...many])
  }, 240_000)

  it('goes past a later write in the log that it leaves as it is, and takes along those it does not', async () => {
    const p = await page({ module: 'export default { reduce(state, tx) { return { ok: true, state: { ...state, [tx.payload.slice(0, 1)]: tx.payload } } }, query(state) { return state } }' })
    await away(p, ['x one'])
    await p.settle(p.b)
    // Another device got this one, and it is in time
    const given = await p.write(p.a, 'y one')
    p.b.setOnline(false)
    await reconcilePeerSessions(p.a.session, p.b.session)
    await deliver(p, p.b, given.id)
    p.b.setOnline(true)
    await p.settle(p.b)
    await p.write(p.a, 'x two')
    p.a.setOnline(true)
    await p.a.caughtUp()
    await p.settle(p.a, p.b)
    expect(p.a.session.revisedWrite(given.id)).toBeUndefined()
    expect([await p.whole(), await p.list(p.a)]).toEqual([{ f: 'first', x: 'x two', y: 'y one' }, { f: 'first', x: 'x two', y: 'y one' }])
    await p.a.recheckOwnWrites()
    expect(await p.a.refusals()).toEqual([])
    expect(p.a.status.pendingOperations).toBe(0)
  }, 120_000)

  it('writes that grow too old while the outbox is sent are settled before they go', async () => {
    const p = await page()
    await away(p, ['one', 'two'])
    const big = 'x'.repeat(600_000)
    for (const text of ['a', 'b', 'c']) await p.write(p.a, `${text}${big}`)
    // Each request takes longer than a window, and the signers go on
    p.setSubmit(async (logId, request) => {
      const answer = await p.host.submitEntries(logId, request)
      p.clock.t += SLACK + 500
      await p.host.vote(logId)
      return answer
    })
    p.a.setOnline(true)
    await p.a.caughtUp()
    p.setSubmit(null)
    await p.settle(p.a, p.b)
    expect((await p.whole()).map(t => t.slice(0, 5))).toEqual(['first', 'one', 'two', 'axxxx', 'bxxxx', 'cxxxx'])
  }, 120_000)
})

describe('what a write says of itself', () => {
  it('a program sees the operation id it saw at first, also of writes made without one', async () => {
    const p = await page({ module: 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload + " " + tx.operationId] } }, query(state) { return state ?? [] } }' })
    p.a.setOnline(false)
    await p.a.session.authorCommand({ domain: 'app', topic: 'list', command: 'add', input: 'one' })
    await p.write(p.b, 'theirs', 'other')
    await p.b.sync()
    await p.settle(p.b)
    p.clock.t += 10
    await p.a.session.authorCommand({ domain: 'app', topic: 'list', command: 'add', input: 'two' })
    const before = await p.list(p.a)
    expect(before.map(t => t.split(' ')[0])).toEqual(['one', 'two'])
    p.a.setOnline(true)
    await p.a.caughtUp()
    await p.settle(p.a, p.b)
    expect([await p.list(p.a), await p.whole()]).toEqual([before, before])
  }, 120_000)

  it('sealed writes go out in order under the key of a rotation made meanwhile', async () => {
    const p = await page({ sealed: true })
    const carol = createLogIdentity()
    await admitPrincipal(p.host, p.logId, { admitter: p.creator, principalHex: carol.id, role: 'reader' })
    await away(p, ['one'])
    await p.b.sync()
    await p.b.removeDevice(carol.publicKeyHex)
    await p.write(p.b, 'theirs')
    await p.b.sync()
    await p.settle(p.b)
    await p.write(p.a, 'two')
    p.a.setOnline(true)
    await p.a.caughtUp(); await p.a.caughtUp()
    await p.settle(p.a, p.b)
    const all = ['first', 'theirs', 'one', 'two']
    expect([await p.list(p.a), await p.list(p.b), await p.whole()]).toEqual([all, all, all])
    expect([newestNo(p.a.session, '7'.repeat(64)), p.a.session.getGroupKey('7'.repeat(64))!.epoch]).toEqual([2, epochNo(p.a.session, '7'.repeat(64), 2)])
  }, 120_000)

  it('a sealed write that was stored though its answer was lost counts once, also after the page is opened again', async () => {
    const p = await page({ sealed: true })
    await away(p, ['one', 'two'])
    p.setSubmit(async (logId, request) => { await p.host.submitEntries(logId, request); throw new Error('NETWORK') })
    p.a.setOnline(true)
    await p.a.sync().catch(() => undefined)
    await p.a.close()
    p.setSubmit(null)
    await p.settle(p.b)
    const back = await p.open()
    await back.caughtUp()
    await p.settle(back, p.b)
    const all = ['first', 'one', 'two']
    expect([await p.list(back), await p.list(p.b), await p.whole()]).toEqual([all, all, all])
  }, 120_000)

  it('someone who may not write any more keeps what still counts under its old date', async () => {
    const p = await page({ writerAway: true })
    await away(p, ['one', 'two'])
    p.clock.t += 10
    await p.b.removeDevice(p.owner.publicKeyHex)
    p.a.setOnline(true)
    await p.a.sync()
    await p.settle(p.a, p.b)
    const last = await p.whole()
    expect(last.filter(t => t !== 'first' && t !== 'two')).toEqual([])
    expect(once(last, 'two')).toBeLessThanOrEqual(1)
    expect(await p.list(p.b)).toEqual(last)
    await p.a.recheckOwnWrites()
    expect((await p.a.refusals()).map(r => r.updates[0]!.input)).toContain('one')
  }, 120_000)
})

describe('a move is whole, whatever happens to the device', () => {
  /** A store that stops (a page killed) at its `at`-th write from when it is armed. */
  const failing = () => {
    const inner = new MemoryBytesStore()
    let left = Number.POSITIVE_INFINITY
    const writes = new Set(['put', 'putMany', 'conditionalBatch', 'compareAndSwap', 'delete', 'deleteMany'])
    const store = new Proxy(inner, { get(target, key) {
      const value = Reflect.get(target, key) as unknown
      if (typeof value !== 'function') return value
      const call = (value as (...a: unknown[]) => unknown).bind(target)
      return writes.has(String(key)) ? (...args: unknown[]) => (--left < 0 ? Promise.reject(new Error('KILLED')) : call(...args)) : call
    } })
    return { inner, store, killAfter: (n: number) => { left = n }, killed: () => left < 0 }
  }

  it('the page is killed at each of its writes to the store: every write arrives once, in order', async () => {
    let at = 0
    for (; ; at++) {
      const p = await page()
      const device = failing()
      const a = await p.open(p.owner, device.store)
      await a.caughtUp()
      a.setOnline(false)
      await p.write(a, 'one')
      await p.write(p.b, 'theirs', 'other')
      await p.b.sync()
      await p.settle(p.b)
      await p.write(a, 'two')
      await p.write(a, 'three')
      device.killAfter(at)
      a.setOnline(true)
      await a.sync().catch(() => undefined)
      await a.session.writeLateAgain().catch(() => undefined)
      await a.close().catch(() => undefined)
      const back = await p.open(p.owner, device.inner)
      await back.caughtUp()
      await p.settle(back, p.b)
      const all = ['one', 'two', 'three']
      expect([await p.list(back), await p.whole()], `killed at write ${at}`).toEqual([all, all])
      if (!device.killed()) break
    }
    expect(at).toBeGreaterThan(5)
  }, 590_000)

  it('killed while it stores many of them: all are the old ones or all the new ones', async () => {
    const me = createLogIdentity(), { genesis } = buildLogGenesis({ creator: me, creatorAccountId: 'me', createdAtMs: 1, finality: { signers: { roles: ['owner'] }, quietMs: 1, intervalMs: 0 }, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['list'] }] }), { logId } = genesis
    const write = (n: number, authorTime: number) => {
      const own = written(me, { logId, domain: 'app', at: authorTime, request: { id: `op${n}` }, commands: [{ topic: 'list', command: 'add', input: `w${n}` }] }), { id, copy } = own.said
      return { domain: 'app', entry: own.said, row: { domain: 'app', label: 'public', id, copy, at: authorTime, entry: own.entry, unsent: true } as const }
    }
    const old = Array.from({ length: 100 }, (_, i) => write(i, 1_000 + i)), next = old.map((_, i) => write(i, 9_000 + i))
    const ids = (items: readonly { readonly entry: { readonly id: string } }[]) => items.map(i => i.entry.id)
    for (let at = 0; ; at++) {
      const device = failing()
      const first = new LogSessionStore(device.store, logId)
      first.putGenesis(genesis)
      for (const item of old) first.putAuthored([item], 1_000)
      await first.flush()
      device.killAfter(at)
      await first.moveAuthored(old.map((o, i) => ({ domain: 'app', from: o.entry, row: o.row, onlyUnsent: true, serving: [], to: [next[i]!], origin: 1_000 + i, code: 'moved', reason: '' }))).catch(() => undefined)
      const left = await new LogSessionStore(device.inner, logId).load()
      const outbox = left!.outbox.map(i => i.factId), moved = outbox.includes(next[0]!.entry.id)
      expect(outbox, `killed at write ${at}`).toEqual(ids(moved ? next : old))
      expect(left!.domains.get('app')!.entries.map(e => e.id).sort()).toEqual(ids(moved ? next : old).sort())
      if (device.killed()) continue
      expect(moved).toBe(true)
      break
    }
  }, 120_000)

  it('two tabs settle the same writes at once: each arrives once, in both', async () => {
    const p = await page()
    await away(p, ['one', 'two', 'three'])
    const other = await p.open()
    p.a.setOnline(true)
    await Promise.all([p.a.sync(), other.sync(), p.a.session.writeLateAgain(), other.session.writeLateAgain()])
    const all = ['first', 'one', 'two', 'three']
    for (let i = 0; i < 3; i++) {
      for (const app of [p.a, other]) for (const text of all) expect(once(await p.list(app), text)).toBeLessThanOrEqual(1)
      await p.settle(p.a, other, p.b)
    }
    await other.syncFromStore(); await p.a.syncFromStore()
    expect([await p.list(p.a), await p.list(other), await p.list(p.b), await p.whole()]).toEqual([all, all, all, all])
  }, 120_000)

  it('a tab that only read a write another tab moves does not hand the old one to a link', async () => {
    const p = await page()
    await away(p, ['one', 'two'])
    const other = await p.open()
    const [two] = other.session.peerItems('app').filter(i => other.session.knownFact('app', i.id)?.commands.some(x => x.input === 'two'))
    p.a.setOnline(true)
    await p.a.sync()
    expect((await given(other.session, 'app', [two!.id]))).toEqual([])
    expect(once(await p.list(other), 'two')).toBe(1)
  }, 120_000)
})

describe('what entries that come too late cost a service that signs', () => {
  it('1,000 of them in a log of 20 domains: no more votes than one a minute, on their domain alone', async () => {
    const MINUTE = 60_000, clock = { t: 1_000_000 }
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore(), now: () => clock.t, autoVote: false })
    const owner = createLogIdentity(), names = Array.from({ length: 20 }, (_, i) => `d${i}`)
    const genesis = await createLog(host, {
      creator: owner, createdAtMs: clock.t, finality: notaryPolicy(host.info().voterId, { quietMs: 10 * MINUTE, intervalMs: MINUTE }),
      domains: names.map((domain, i) => ({ domain, topics: [domain], ...(i === 0 ? { isDefaultDomain: true } : {}) })),
    })
    /** The service's statements until it owes none, or up to `until`, by domain. */
    const signed = async (until = Number.POSITIVE_INFINITY) => {
      const count = new Map<string, number>()
      const run = async () => { for (const s of await host.vote(genesis.logId)) count.set(s.domain, (count.get(s.domain) ?? 0) + 1) }
      await run()
      for (let due = await host.nextVoteAt(genesis.logId), n = 0; due !== null && due <= until; due = await host.nextVoteAt(genesis.logId)) {
        clock.t = Math.max(clock.t, due)
        await run()
        expect(n++).toBeLessThan(200)
      }
      return Object.fromEntries(count)
    }
    // All dated an hour before, by a device with a wrong clock
    const late = (i: number, domain: string) => handIn(host, genesis.logId, { domain, ...written(owner, { logId: genesis.logId, domain, at: genesis.createdAtMs + i, commands: [{ topic: domain, command: 'add', input: i }] }) })
    // The log was in use: every domain is sealed past what the late ones are dated at
    clock.t += 60 * MINUTE
    await late(clock.t - genesis.createdAtMs, 'd1')
    await signed()
    clock.t += 60 * MINUTE
    // Over ten minutes, to one domain
    const first = clock.t, all = new Map<string, number>()
    for (let i = 0; i < 1_000; i++) {
      expect(await late(i, 'd0')).toMatchObject({ ok: true })
      clock.t += 600
      for (const [domain, n] of Object.entries(await signed(clock.t))) all.set(domain, (all.get(domain) ?? 0) + n)
    }
    for (const [domain, n] of Object.entries(await signed())) all.set(domain, (all.get(domain) ?? 0) + n)
    const minutes = (clock.t - first) / MINUTE + 1
    expect([...all.keys()].sort()).toEqual(['d0'])
    for (const n of all.values()) expect(n).toBeLessThanOrEqual(Math.ceil(minutes))
    // To all domains at once: each lists its own and closes past them later, but for the one that had closed past them long ago
    clock.t += 60 * MINUTE
    for (let i = 0; i < 1_000; i++) expect(await late(1_000 + i, names[i % 20]!)).toMatchObject({ ok: true })
    const spread = await signed()
    expect(spread).toEqual(Object.fromEntries(names.filter(d => d !== 'd1').map(d => [d, 2])))
  }, 240_000)
})
