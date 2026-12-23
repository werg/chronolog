import { TopicPage } from '@chronolog/kernel'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { stateRootOf } from './domain-tree.js'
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
  it('compacts 10,000 updates across 10 topics so that a latecomer opens fast and loads no topic nobody looks at', async context => {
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
    const headerBytes = new TextEncoder().encode(JSON.stringify(exported!.header)).byteLength
    // The signer's key, in hex, and little besides
    expect(headerBytes - notaryId.publicKeyHex.length).toBeLessThan(1_024)

    const expectedRoot = stateRootOf(writer.session.getEngine('app'))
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

    // Of the 9 topics nobody looks at the latecomer has those that came along with the checkpoint, and loaded none
    const loaded = (): string[] => {
      const held = latecomer.session.getEngine('app').rows().topics
      return coldTopics.filter(topic => { const value = held.raw(topic); return !(value instanceof TopicPage) || value.resident })
    }
    const along = loaded(), one = coldTopics.find(topic => !along.includes(topic))!, asked = fetchedHashes.size
    expect(one).toBeDefined()

    // Active topic has exact 1,000 updates and clone() preserves unhydrated cold pages + exact stateRoot.
    const activeState = await latecomer.query('active', null)
    expect((activeState as { count: number }).count).toBe(TOTAL_UPDATES / topicNames.length)
    const forked = latecomer.session.getEngine('app').clone()
    expect(exported!.header.state!.root).toBe(expectedRoot)
    expect(latecomer.session.checkpointBaseOf('app')).toMatchObject({ throughMs: exported!.header.throughMs, entryCount: exported!.header.entryCount })
    expect(forked.rows().topics.raw(one)).toBe(latecomer.session.getEngine('app').rows().topics.raw(one))
    expect(loaded()).toEqual(along)
    expect(fetchedHashes.size).toBe(asked)

    // Faulting in one cold topic on demand fetches only that topic's page and returns all 1,000 updates.
    const coldState = await latecomer.query(one, null)
    expect((coldState as { count: number }).count).toBe(TOTAL_UPDATES / topicNames.length)
    expect(loaded()).toEqual([...along, one].sort())
    expect(fetchedHashes.size).toBeGreaterThan(asked)

    const heapAfterMb = process.memoryUsage().heapUsed / (1024 * 1024)
    expect(bootMs).toBeLessThan(2_000)
    console.log(
      `[segmented-checkpoint-soak] 10,000 updates across 10 topics | write=${Math.round(writeMs)}ms | header=${headerBytes}B | coldBoot=${Math.round(bootMs)}ms | coldTopicsSkipped=${9 - along.length}/9 | heap=${heapBeforeMb.toFixed(1)}->${heapAfterMb.toFixed(1)}MB`,
    )
  }, STANDS_STILL_MS)
})
