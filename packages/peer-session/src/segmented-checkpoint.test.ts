import { SharedMap, TopicPage, TopicState } from '@chronolog/kernel'
import { QuickJsSandbox, seedStandardModules } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import {
  LogService,
  LogSession,
  admitPrincipal,
  createLog,
  createLogIdentity,
} from './log-session.js'

const BLOB_TOPIC = `
export default {
  reduce(state, tx) {
    const cur = state && typeof state === 'object' ? state : { items: [] };
    return { ok: true, state: { items: [...cur.items, tx.payload] } };
  },
  query(state) { return state; },
};
`

const SLACK = 1_000

/** Those of `topics` whose state is in memory. */
const loadedOf = (app: LogApplicationSession, topics: readonly string[]): string[] => {
  const held = app.session.getEngine('app').rows().states
  return topics.filter(topic => { const value = held.raw(topic); return !(value instanceof TopicPage) || value.resident })
}

function setupAnchoring() {
  const identity = createLogIdentity()
  const clock = { offsetMs: 0 }
  const now = () => 1_700_000_000_000 + clock.offsetMs
  const host = new LogService({ identity, store: new MemoryBytesStore(), now, autoAnchor: false })
  const settlement = notaryPolicy(identity.publicKeyHex, { slackMs: SLACK, intervalMs: 0 })
  const settle = async (...apps: readonly LogApplicationSession[]) => {
    for (const app of apps) await app.caughtUp()
    await host.anchor()
    clock.offsetMs += SLACK + 5_000
    await host.anchor()
    for (const app of apps) { await app.caughtUp(); await app.caughtUp() }
  }
  return { host, now, settlement, settle, clock }
}

/** The root of a session's state, of which it need not have loaded a topic. */
const rootOf = (app: LogApplicationSession): string => app.session.captureSnapshot().domains.get('app')!.stateRoot

describe('per-topic segmented checkpoints and focused builtin hints', () => {
  it('a reader who looks at some topics loads none of the others, and has the same root', async context => {
    const { host, now, settlement, settle } = setupAnchoring()
    const owner = createLogIdentity()
    const readerId = createLogIdentity()
    const topicNames = ['active', ...Array.from({ length: 12 }, (_, i) => `cold-${i}`), 'tiny']
    const genesis = await createLog(host, {
      creator: owner,
      finality: settlement,
      domains: [{ domain: 'app', isDefaultDomain: true, topics: topicNames }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: readerId.publicKeyHex, role: 'reader' })

    const setupCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({
      logId: genesis.logId,
      identity: owner,
      host,
      domains: genesis.domains,
      modules: { cas: setupCas, sandbox: new QuickJsSandbox() },
      now,
    })
    await setup.bootFromHost()
    const modRef = `cas:sha256-${await setupCas.put(new TextEncoder().encode(BLOB_TOPIC), [], 'public')}`
    for (const t of topicNames) {
      expect((await setup.bindTopic({ domain: 'app', topic: t, module: modRef, initialState: { items: [] } })).ok).toBe(true)
    }

    const writer = await LogApplicationSession.open({
      genesis,
      identity: owner,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      prefetch: false,
      checkpoints: { publishEvery: 0 },
      now,
    })
    context.onTestFinished(() => writer.close())
    await writer.caughtUp()

    // Populate 12 cold topics + 1 active topic with 40 KiB each, no two parts the same, plus 1 tiny topic
    const body = (topic: string) => Array.from({ length: 4096 }, (_, i) => `${topic} ${i}`.padEnd(10)).join('')
    for (const t of ['active', ...Array.from({ length: 12 }, (_, i) => `cold-${i}`)]) {
      const op = await writer.submit({
        updates: [{ topic: t, command: 'append', input: { tag: t, body: body(t) } }],
      })
      expect((await op.materialized()).outcome).toBe('accepted')
    }
    const tinyOp = await writer.submit({
      updates: [{ topic: 'tiny', command: 'append', input: 'hi' }],
    })
    expect((await tinyOp.materialized()).outcome).toBe('accepted')
    await settle(writer)
    await tinyOp.finalized()
    const exported = await writer.session.exportCheckpoint('app')
    expect(exported).not.toBeNull()
    const headerBytes = new TextEncoder().encode(JSON.stringify(exported!.header)).byteLength
    expect(headerBytes).toBeLessThan(2_048)
    await writer.publishCheckpoint('app')

    const expectedRoot = rootOf(writer)
    // Cold reader with focused topic affinity boots from the segmented checkpoint.
    const fetchedHashes = new Set<string>()
    const rawGetContent = host.getContent.bind(host)
    const getContentSpy = vi.spyOn(host, 'getContent').mockImplementation(async (logId, hashes, options) => {
      for (const h of hashes) fetchedHashes.add(h)
      return rawGetContent(logId, hashes, options)
    })
    context.onTestFinished(() => getContentSpy.mockRestore())

    const readerStore = new MemoryBytesStore()
    const reader = await LogApplicationSession.open({
      genesis,
      identity: readerId,
      host,
      store: readerStore,
      syncIntervalMs: 0,
      prefetch: false,
      residentTopics: [],
      topicAffinity: { mode: 'focused', always: ['active', 'tiny'] },
      now,
    })
    context.onTestFinished(() => reader.close())
    await reader.caughtUp()

    // Exact cryptographic state root matches WITHOUT hydrating any cold topic!
    expect(reader.session.checkpointBaseOf('app')).toBeDefined()
    expect(rootOf(reader)).toEqual(expectedRoot)

    // Reading active and tiny topics succeeds without fetching ANY of the 12 cold topic pages.
    const activeState = await reader.query<{ items: { tag: string }[] }>('active', null)
    expect(activeState.items[0]?.tag).toBe('active')
    const tinyState = await reader.query<{ items: string[] }>('tiny', null)
    expect(tinyState.items).toEqual(['hi'])
    const coldTopics = Array.from({ length: 12 }, (_, i) => `cold-${i}`)
    expect(loadedOf(reader, coldTopics)).toEqual([])
    const before = fetchedHashes.size

    // Whoever asks for one of them loads that one
    const cold3 = await reader.query<{ items: { tag: string }[] }>('cold-3', null)
    expect(cold3.items[0]?.tag).toBe('cold-3')
    expect(loadedOf(reader, coldTopics)).toEqual(['cold-3'])
    const loaded = fetchedHashes.size
    expect(loaded).toBeGreaterThan(before)
    expect(loaded - before).toBeLessThan(20)

    // Opened again from its own store, it asks the service for none of them
    await reader.close()
    const reopened = await LogApplicationSession.open({
      genesis,
      identity: readerId,
      host,
      store: readerStore,
      syncIntervalMs: 0,
      prefetch: false,
      residentTopics: [],
      topicAffinity: { mode: 'focused', always: ['active', 'tiny'] },
      now,
    })
    context.onTestFinished(() => reopened.close())
    await reopened.caughtUp()
    expect(rootOf(reopened)).toEqual(expectedRoot)
    expect(loadedOf(reopened, coldTopics.slice(4))).toEqual([])
    expect(fetchedHashes.size).toBe(loaded)
  })

  it('skips declared sqlite builtin prefetch for unfocused topics under focused topicAffinity until focused', async context => {
    const { host, now, settlement } = setupAnchoring()
    const owner = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      finality: settlement,
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['counter', 'db'] }],
    })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const imports = await seedStandardModules(cas)
    const setup = new LogSession({
      logId: genesis.logId,
      identity: owner,
      host,
      domains: genesis.domains,
      modules: { cas, sandbox: new QuickJsSandbox() },
      now,
    })
    await setup.bootFromHost()
    const counterRef = `cas:sha256-${await cas.put(new TextEncoder().encode(BLOB_TOPIC), [], 'public')}`
    expect((await setup.bindTopic({ domain: 'app', topic: 'counter', module: counterRef, initialState: { items: [] } })).ok).toBe(true)
    expect((await setup.bindTopic({ domain: 'app', topic: 'db', module: imports['chronolog/sql']!, imports })).ok).toBe(true)

    const sqliteLoad = vi.fn(async () => ({ builtinId: 'sqlite-cas@1#sha256-972cd7a37ab329d2fcfd6abfa0db71407b70324b4c79730f69949669420f4e63' } as never))
    const { createBuiltinRuntime } = await import('./builtin-providers.js')
    const builtins = createBuiltinRuntime({
      providers: [{
        builtin: 'chronolog:sqlite',
        id: 'sqlite-cas@1#sha256-972cd7a37ab329d2fcfd6abfa0db71407b70324b4c79730f69949669420f4e63',
        label: 'SQLite',
        load: sqliteLoad,
      }],
    })
    const app = await LogApplicationSession.open({
      genesis,
      identity: owner,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      builtins,
      prefetch: [],
      topicAffinity: { mode: 'focused', always: ['counter'] },
      now,
    })
    context.onTestFinished(() => app.close())
    await app.caughtUp()
    await new Promise(r => setTimeout(r, 50))
    // Unfocused `db` topic must NOT have triggered eager sqlite-cas download!
    expect(sqliteLoad).not.toHaveBeenCalled()

    // Expressing interest in `db` triggers declared prefetch on demand.
    const leave = app.interests.join('db')
    await vi.waitFor(() => { expect(sqliteLoad).toHaveBeenCalledTimes(1) }, { timeout: 2_000 })
    leave()
  })

  it('DomainFoldEngine.clone() preserves unhydrated TopicPage without faulting cold topics', async () => {
    const { DomainFoldEngine } = await import('@chronolog/kernel')
    const coldValue = { items: Array.from({ length: 16 }, (_, i) => `item-${i}`) }
    const loadSpy = vi.fn(async () => coldValue)
    const coldPage = new TopicPage<unknown>('cold', loadSpy), states = new TopicState()
    const engine = new DomainFoldEngine({
      domain: 'app',
      label: 'public',
      topics: ['active', 'cold'],
      logId: 'a'.repeat(64),
    })
    states.set('active', { count: 1 })
    states.set('cold', coldPage)
    engine.start({ ...engine.rows(), states, programs: new SharedMap([['active', '1'.repeat(64)], ['cold', '2'.repeat(64)]]) })

    const forked = engine.clone()
    expect(loadSpy).not.toHaveBeenCalled()
    // Cold topic remains lazy until explicitly hydrated
    expect(forked.rows().states.raw('cold')).toBe(coldPage)
  })
})
