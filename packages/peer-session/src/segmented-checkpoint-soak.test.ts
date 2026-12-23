import { QuickJsSandbox } from '@chronolog/materializer'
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

/** For a test that is mostly work: a limit against standing still, since a loaded machine takes several times as long as a quiet one. */
const STANDS_STILL_MS = 300_000

const RING_TOPIC = `
export default {
  reduce(state, tx) {
    const cur = state && typeof state === 'object' ? state : { count: 0, last: '', ring: [] };
    const ring = cur.ring.length >= 24 ? [...cur.ring.slice(1), tx.payload] : [...cur.ring, tx.payload];
    return { ok: true, state: { count: cur.count + 1, last: tx.payload.slice(0, 24), ring } };
  },
  query(state) { return state; },
};
`

const SLACK = 1_000

describe('long-history segmented checkpoint compaction soak (10,000 updates)', () => {
  it('compacts 10,000 updates across 10 topics into segmented CAS topicPages so cold latecomers boot fast without fetching cold topics', async context => {
    const notaryId = createLogIdentity()
    const clock = { offsetMs: 0 }
    const now = () => 1_700_000_000_000 + clock.offsetMs
    const host = new LogService({ identity: notaryId, store: new MemoryBytesStore(), now, autoAnchor: false })
    const settlement = notaryPolicy(notaryId.publicKeyHex, { slackMs: SLACK, intervalMs: 0 })
    const settle = async (...apps: readonly LogApplicationSession[]) => {
      for (const app of apps) await app.caughtUp()
      await host.anchor()
      clock.offsetMs += SLACK + 5_000
      await host.anchor()
      for (const app of apps) { await app.caughtUp(); await app.caughtUp() }
    }

    const owner = createLogIdentity()
    const readerId = createLogIdentity()
    const coldTopics = Array.from({ length: 9 }, (_, i) => `cold-${i}`)
    const topicNames = ['active', ...coldTopics]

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
    const modRef = `cas:sha256-${await setupCas.put(new TextEncoder().encode(RING_TOPIC), [], 'public')}`
    for (const topic of topicNames) {
      expect((await setup.bindTopic({ domain: 'app', topic, module: modRef, initialState: { count: 0, last: '', ring: [] } })).ok).toBe(true)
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

    // Submit 10,000 updates (250 batches × 40 updates/batch) across all 10 topics,
    // publishing segmented checkpoints periodically to exercise repeated compaction.
    const TOTAL_UPDATES = 10_000
    const BATCH_SIZE = 40
    const BATCHES = TOTAL_UPDATES / BATCH_SIZE
    const payloadPad = 'p'.repeat(512)
    const heapBeforeMb = process.memoryUsage().heapUsed / (1024 * 1024)
    const writeStart = performance.now()

    let lastOp: Awaited<ReturnType<LogApplicationSession['submit']>> | null = null
    for (let b = 0; b < BATCHES; b++) {
      const updates = Array.from({ length: BATCH_SIZE }, (_, j) => {
        const idx = b * BATCH_SIZE + j
        const topic = topicNames[idx % topicNames.length]!
        return { topic, command: 'append', input: `u-${idx}:${payloadPad}` }
      })
      const op = await writer.submit({ updates })
      expect((await op.materialized()).outcome).toBe('accepted')
      lastOp = op
      if ((b + 1) % 50 === 0) {
        await settle(writer)
        await op.finalized()
        await writer.publishCheckpoint('app')
      }
    }
    expect(lastOp).not.toBeNull()
    const writeMs = performance.now() - writeStart

    const exported = await writer.session.exportCheckpoint('app')
    expect(exported).not.toBeNull()
    expect(exported!.header.topicPages).toBeDefined()
    for (const topic of topicNames) {
      expect(exported!.header.topicPages![topic]).toBeDefined()
    }
    const headerBytes = new TextEncoder().encode(JSON.stringify(exported!.header)).byteLength
    expect(headerBytes).toBeLessThan(16_384)

    const expectedRoot = writer.session.getEngine('app').computeStateRoot()
    const coldPageHashes = new Set(
      coldTopics.map(t => exported!.header.topicPages![t]!.ref.slice('cas:sha256-'.length)),
    )

    // Cold latecomer with focused topicAffinity boots from the 10,000-update log.
    const fetchedHashes = new Set<string>()
    const rawGetContent = host.getContent.bind(host)
    const spy = vi.spyOn(host, 'getContent').mockImplementation(async (logId, hashes, options) => {
      for (const h of hashes) fetchedHashes.add(h)
      return rawGetContent(logId, hashes, options)
    })
    context.onTestFinished(() => spy.mockRestore())

    const bootStart = performance.now()
    const latecomer = await LogApplicationSession.open({
      genesis,
      identity: readerId,
      host,
      store: new MemoryBytesStore(),
      syncIntervalMs: 0,
      prefetch: false,
      topicAffinity: { mode: 'focused', always: ['active'] },
      now,
    })
    context.onTestFinished(() => latecomer.close())
    await latecomer.caughtUp()
    const bootMs = performance.now() - bootStart

    // Latecomer never fetched any of the 9 cold topics' CAS pages during boot!
    for (const h of coldPageHashes) {
      expect(fetchedHashes.has(h)).toBe(false)
    }

    // Active topic has exact 1,000 updates and clone() preserves unhydrated cold pages + exact stateRoot.
    const activeState = await latecomer.query('active', null)
    expect((activeState as { count: number }).count).toBe(TOTAL_UPDATES / topicNames.length)
    const forked = latecomer.session.getEngine('app').clone()
    expect(forked.computeStateRoot()).toBe(expectedRoot)
    for (const h of coldPageHashes) {
      expect(fetchedHashes.has(h)).toBe(false)
    }

    // Faulting in one cold topic on demand fetches only that topic's page and returns all 1,000 updates.
    const coldState = await latecomer.query('cold-4', null)
    expect((coldState as { count: number }).count).toBe(TOTAL_UPDATES / topicNames.length)
    expect(fetchedHashes.has(exported!.header.topicPages!['cold-4']!.ref.slice('cas:sha256-'.length))).toBe(true)
    expect(fetchedHashes.has(exported!.header.topicPages!['cold-8']!.ref.slice('cas:sha256-'.length))).toBe(false)

    const heapAfterMb = process.memoryUsage().heapUsed / (1024 * 1024)
    expect(bootMs).toBeLessThan(2_000)
    console.log(
      `[segmented-checkpoint-soak] 10,000 updates across 10 topics | write=${Math.round(writeMs)}ms | header=${headerBytes}B | coldBoot=${Math.round(bootMs)}ms | coldTopicsSkipped=9/9 | heap=${heapBeforeMb.toFixed(1)}->${heapAfterMb.toFixed(1)}MB`,
    )
  }, STANDS_STILL_MS)
})
