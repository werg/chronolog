import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { expect, it, onTestFinished, vi } from 'vitest'
import { LogApplicationSession } from './log-application.js'
import { notaryPolicy } from './log-anchors.js'
import type { LogServiceApi } from './log-service-runtime.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity } from './log-session.js'

/**
 * The votes decide at once, and the fold works it out later: it may have to fetch content first. Until then nothing
 * a reader can ask says more than the rest shows (`FoldedCut.decided`), and `whenFinal` waits.
 */
const list = (mark: string) => `export default {
  reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload.v + '${mark}'] } },
  query(state) { return state ?? [] },
}`
const SLACK = 1_000

async function page() {
  const identity = createLogIdentity(), clock = { offsetMs: 0 }, now = () => Date.now() + clock.offsetMs
  const host = new LogService({ identity, store: new MemoryBytesStore(), now, autoVote: false }), owner = createLogIdentity(), writer = createLogIdentity()
  const genesis = await createLog(host, {
    creator: owner, finality: notaryPolicy(identity.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }), domains: [{ domain: 'app', isDefaultDomain: true, topics: ['list'] }],
  })
  await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.id, role: 'writer' })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
  await setup.bootFromHost()
  const put = async (mark: string) => `cas:sha256-${await cas.put(new TextEncoder().encode(list(mark)), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'app', topic: 'list', module: await put(''), initialState: [] })).ok).toBe(true)
  const open = async (who: ReturnType<typeof createLogIdentity>, at: LogServiceApi = host) => {
    const app = await LogApplicationSession.open({ genesis, identity: who, host: at, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { publishEvery: 0 } })
    onTestFinished(() => app.close())
    await app.sync()
    return app
  }
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (const app of apps) await app.sync()
    // The service notes what came, and closes past it later
    await host.vote()
    clock.offsetMs += SLACK + 60
    await host.vote()
    for (const app of apps) { await app.sync(); await app.sync() }
  }
  /** The list has another program from now on, whose code a device has to fetch. */
  const change = async (mark: string) => {
    const module = await put(mark)
    expect((await setup.rebindTopic({ topic: 'list', module })).ok).toBe(true)
  }
  return { host, owner, writer, clock, open, settle, change }
}

/** `host`, whose content waits, and to which what is written travels, for as long as `held` says so. */
function slow(host: LogService) {
  const held: { asked: number; sent: number; until: Promise<void> | null; line: Promise<void> | null } = { asked: 0, sent: 0, until: null, line: null }
  const api = new Proxy<LogServiceApi>(host, { get(target, key) {
    const value = Reflect.get(target, key) as unknown
    if (typeof value !== 'function') return value
    if (key !== 'getContent') return async (...args: unknown[]) => {
      if (String(key).startsWith('submit')) { held.sent++; await held.line }
      return await (value as (...args: unknown[]) => unknown).apply(target, args)
    }
    return async (...args: Parameters<LogServiceApi['getContent']>) => {
      held.asked++
      await held.until
      return await target.getContent(...args)
    }
  } })
  return { api, held }
}

/** What each way of asking says, which has to be one and the same. */
const shown = ({ session }: LogApplicationSession) => {
  const finals = session.finalCommands('app', { limit: 1_000 }), { finalCount, finalThroughMs, refused } = session.finality('app'), { ordering } = session.readEvidence('app')
  expect(finals.map(c => session.factStatus('app', c.factId))).toEqual(finals.map(() => 'final'))
  expect(finalCount).toBe(finals.length)
  expect([ordering.final, ordering.finalThroughMs, ordering.refused]).toEqual([finalCount, finalThroughMs, refused])
  return { finals: finals.length, finalThroughMs, refused }
}

it('nothing is said to be final or refused before everything shows it, and a write that came too late is waited for', async () => {
  const p = await page(), { api, held } = slow(p.host), app = await p.open(p.writer, api), other = await p.open(p.owner)
  await other.write('list', 'add', { v: 'before' })
  await p.settle(other, app)
  const before = shown(app)
  expect(before.finals).toBe(1)
  // Sent in time on a line so slow that its time is closed when it gets there
  app.setOnline(false)
  for (const v of ['mine 1', 'mine 2']) await app.write('list', 'add', { v })
  let arrive!: () => void
  held.line = new Promise(resolve => { arrive = resolve })
  app.setOnline(true)
  const syncing = app.sync()
  await vi.waitFor(() => expect(held.sent).toBeGreaterThan(0), { timeout: 5_000 })
  await p.change('!')
  await other.write('list', 'add', { v: 'theirs' })
  await p.settle(other)
  let goOn!: () => void
  held.until = new Promise(resolve => { goOn = resolve })
  held.asked = 0
  arrive()
  await vi.waitFor(() => expect(held.asked).toBeGreaterThan(0), { timeout: 5_000 })
  let final = false
  const heard: ReturnType<typeof shown>[] = [], stop = app.onChange(() => heard.push(shown(app)))
  const waiting = app.whenFinal('app').then(finality => { final = true; return { finality, last: heard.at(-1), ...shown(app) } })
  await new Promise(resolve => setTimeout(resolve, 200))
  expect(final).toBe(false)
  expect(shown(app)).toEqual(before)
  goOn()
  await syncing
  await vi.waitFor(async () => { await p.settle(app); expect(final).toBe(true) }, { timeout: 20_000 })
  const { finality, last, ...then } = await waiting
  expect(then).toMatchObject({ finals: 4, refused: 2 })
  expect(finality).toMatchObject({ finalCount: 4, finalThroughMs: then.finalThroughMs })
  // Whoever listens heard of it first
  expect(last).toEqual(then)
  expect(await app.session.queryFinal('app', 'list', null)).toMatchObject({ kind: 'final', value: ['before', 'theirs!', 'mine 1!', 'mine 2!'], cut: { throughMs: then.finalThroughMs } })
  stop()
}, 60_000)

it('what a checkpoint stands for counts as there', async () => {
  const p = await page(), owned = await p.open(p.owner)
  for (const v of ['a', 'b', 'c']) await owned.write('list', 'add', { v })
  await p.settle(owned)
  expect((await owned.whenFinal('app')).finalCount).toBe(3)
  expect((await owned.publishCheckpoint('app'))).toHaveLength(1)
  const fresh = await p.open(p.writer)
  await fresh.caughtUp()
  expect((await fresh.whenFinal('app')).finalCount).toBe(3)
  expect(fresh.session.checkpointBaseOf('app')?.entryCount).toBe(3)
  expect(await fresh.query('list', null)).toEqual(['a', 'b', 'c'])
}, 60_000)
