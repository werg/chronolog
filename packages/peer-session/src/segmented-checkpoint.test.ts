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

describe('per-topic segmented checkpoints and focused builtin hints', () => {
  it('segments large public topics into CAS topicPages so cold readers skip unfocused topics and converge identically', async context => {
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

    // Populate 12 cold topics + 1 active topic with > 10 KiB each, plus 1 tiny topic (< 8 KiB).
    const bigPayload = 'x'.repeat(10 * 1024)
    for (const t of ['active', ...Array.from({ length: 12 }, (_, i) => `cold-${i}`)]) {
      const op = await writer.submit({
        updates: [{ topic: t, command: 'append', input: { tag: t, body: bigPayload } }],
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
    expect(exported!.header.topicPages).toBeDefined()
    expect(Object.keys(exported!.header.topicPages!).sort()).toEqual(
      ['active', ...Array.from({ length: 12 }, (_, i) => `cold-${i}`)].sort(),
    )
    // Tiny topic remains inline while large topics have null inline slots and externalized CAS refs.
    expect(exported!.header.topicPages!['tiny']).toBeUndefined()
    const headerBytes = new TextEncoder().encode(JSON.stringify(exported!.header)).byteLength
    expect(headerBytes).toBeLessThan(8_192)
    await writer.publishCheckpoint('app')

    const expectedRoot = writer.session.getEngine('app').computeStateRoot()
    const coldPageHashes = new Set(
      Array.from({ length: 12 }, (_, i) => exported!.header.topicPages![`cold-${i}`]!.ref.slice('cas:sha256-'.length)),
    )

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
    expect(reader.session.getEngine('app').computeStateRoot()).toEqual(expectedRoot)

    // Reading active and tiny topics succeeds without fetching ANY of the 12 cold topic pages.
    const activeState = await reader.query<{ items: { tag: string }[] }>('active', null)
    expect(activeState.items[0]?.tag).toBe('active')
    const tinyState = await reader.query<{ items: string[] }>('tiny', null)
    expect(tinyState.items).toEqual(['hi'])
    for (const coldHash of coldPageHashes) {
      expect(fetchedHashes.has(coldHash)).toBe(false)
    }

    // Querying a specific cold topic hydrates ONLY that one cold topic on demand.
    const cold3 = await reader.query<{ items: { tag: string }[] }>('cold-3', null)
    expect(cold3.items[0]?.tag).toBe('cold-3')
    const cold3Hash = exported!.header.topicPages!['cold-3']!.ref.slice('cas:sha256-'.length)
    expect(fetchedHashes.has(cold3Hash)).toBe(true)
    const cold4Hash = exported!.header.topicPages!['cold-4']!.ref.slice('cas:sha256-'.length)
    expect(fetchedHashes.has(cold4Hash)).toBe(false)

    // Re-open the same store (warm fold snapshot path): still does not fetch cold-4!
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
    expect(reopened.session.getEngine('app').computeStateRoot()).toEqual(expectedRoot)
    expect(fetchedHashes.has(cold4Hash)).toBe(false)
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

  it('DomainFoldEngine.fork() preserves unhydrated TopicPage without faulting cold topics and matches computeStateRoot', async () => {
    const { DomainFoldEngine, TopicPage, encodeKernelCbor } = await import('@chronolog/kernel')
    const { bytesToHex, sha256Sync } = await import('@chronolog/canonical')
    const coldValue = { items: Array.from({ length: 16 }, (_, i) => `item-${i}`) }
    const loadSpy = vi.fn(async () => coldValue)
    const coldPage = new TopicPage(bytesToHex(sha256Sync(encodeKernelCbor(coldValue))), loadSpy)
    const engine = new DomainFoldEngine({
      domain: 'app',
      label: 'public',
      isDefaultDomain: true,
      topics: ['active', 'cold'],
      logId: 'a'.repeat(64),
    })
    engine.bindInitial('active', 'cas:sha256-' + '1'.repeat(64), { count: 1 })
    engine.bindInitial('cold', 'cas:sha256-' + '2'.repeat(64), coldPage)

    const { engine: forked, descriptor } = engine.fork({
      parentLogId: 'a'.repeat(64),
      scope: 'log',
      lifetime: 'persistent',
      baseCut: 'current',
      following: 'none',
    })
    expect(loadSpy).not.toHaveBeenCalled()
    expect(descriptor.stateRoot).toBe(engine.computeStateRoot())
    expect(forked.computeStateRoot()).toBe(engine.computeStateRoot())
    // Cold topic remains lazy until explicitly hydrated
    expect(forked.exportState(true).topics.find(([t]) => t === 'cold')?.[2]).toBe(coldPage)
  })
})
