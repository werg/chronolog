import { perfCounters, resetPerfCounters, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { CONTENT_TREE_FETCH_LIMITS, fetchBoundedContent } from './content-fetch.js'
import { verifierProgramsSettled } from './finality-runtime.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'

// As in a browser: no native SHA-256, so a batch of nodes is hashed by WebCrypto
vi.mock('../../canonical/src/sync-hash.js', async importOriginal => ({
  ...await importOriginal<Record<string, unknown>>(),
  hasNativeSha256: () => false,
}))

const fresh = () => new ContentAddressedStore({ store: new MemoryBytesStore(), maxCacheBytes: 1 })

/** A host holding a tree of 1 + 6 + 48 nodes, pages of a few KB that it answers compressed. */
async function tree(context: { onTestFinished(fn: () => unknown): void }) {
  // A writer close does not cancel the host’s anchor timer. Its signatures would
  // count as synchronous hashing during the isolated WebCrypto measurement.
  const host = new LogService({ autoVote: false, identity: createLogIdentity(), store: new MemoryBytesStore() })
  const identity = createLogIdentity()
  const genesis = await createLog(host, { creator: identity })
  const app = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  context.onTestFinished(() => app.close())
  const branches: string[] = []
  for (let b = 0; b < 6; b++) {
    const leaves = await Promise.all(Array.from({ length: 8 }, (_, i) => app.cas.put(utf8(`leaf ${b}.${i}: ${'page text '.repeat(200 + 40 * i)}`), [], 'public')))
    branches.push(await app.cas.put(utf8(`branch ${b}`), [...leaves].sort(), 'public'))
  }
  const root = await app.cas.put(utf8('root'), [...branches].sort(), 'public')
  await app.session.publishContent([root])
  const all = await app.cas.reachable([root])
  return { host, genesis, app, root, all }
}

describe('arriving content hashed by WebCrypto', () => {
  it('a bounded closure fetch and the session\'s own store the same nodes, hashing each once in a batch and never one at a time', async context => {
    const { host, genesis, app, root, all } = await tree(context)
    const bytes = async (cas: ContentAddressedStore) => Promise.all([...all].map(async hash => cas.getRaw(hash, 'public')))
    const expected = await bytes(app.cas)
    // The host's answers, recorded first: what is counted below is this side's work alone
    const answers = new Map<string, Awaited<ReturnType<LogService['getContent']>>>()
    const ask = (hashes: readonly string[]) => host.getContent(genesis.logId, hashes, { encodings: ['deflate-raw'], closure: true })
    await fetchBoundedContent(fresh(), [root], CONTENT_TREE_FETCH_LIMITS, async hashes => {
      const answer = await ask(hashes)
      answers.set(hashes.join(), answer)
      return answer
    }, 'tree', { closure: true })
    // The host now holds every node. Close the writer before counting the reader's work:
    // its anchor timer can sign during a slow WebCrypto batch, sharing these process-wide counters.
    await app.close()
    // Loading the session’s verifier also hashes its program on a background task.
    await verifierProgramsSettled()
    resetPerfCounters()
    const cold = fresh()
    expect(await fetchBoundedContent(cold, [root], CONTENT_TREE_FETCH_LIMITS, async hashes => answers.get(hashes.join())!, 'tree', { closure: true })).toBe(all.size)
    // One batch per answer, every arriving node in it; none hashed by the portable hasher
    expect(perfCounters().sha256Many).toBe(answers.size)
    expect(perfCounters()['sha256Many.bytes'] ?? 0).toBeGreaterThan(50 * 1024)
    expect(perfCounters()['sha256Sync.bytes'] ?? 0).toBe(0)
    expect(await bytes(cold)).toEqual(expected)

    resetPerfCounters()
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false })
    context.onTestFinished(() => reader.close())
    expect(await reader.session.fetchContent([root])).toBe(all.size)
    expect(await bytes(reader.cas)).toEqual(expected)
    expect(perfCounters()['sha256Many.bytes'] ?? 0).toBeGreaterThan(50 * 1024)
  })

  it('refuses an answer with a node that does not hash to its name, storing none of it', async context => {
    const { host, genesis, app, root, all } = await tree(context)
    // Two leaves: the same links (none), other bytes
    const leaves: string[] = []
    for (const hash of all) if ((await app.cas.get(hash, 'public'))!.links.length === 0) leaves.push(hash)
    const [victim, other] = leaves
    const honest = host.getContent.bind(host)
    const forged = async (hashes: readonly string[]) => {
      const answer = await honest(genesis.logId, hashes, { encodings: ['deflate-raw'], closure: true })
      const swap = answer.nodes.find(n => n.hash === other)!
      return { ...answer, nodes: answer.nodes.map(n => n.hash === victim ? { ...n, encoded: swap.encoded } : n) }
    }
    const cold = fresh()
    await expect(fetchBoundedContent(cold, [root], CONTENT_TREE_FETCH_LIMITS, forged, 'tree', { closure: true })).rejects.toThrow('CONTENT_FETCH_NODE_INVALID')
    for (const hash of all) expect(await cold.getRaw(hash, 'public')).toBeNull()
    // The session's own fetch refuses it too, and keeps nothing that hashes to another name
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: Object.assign(Object.create(host) as LogService, { getContent: (_: string, hashes: readonly string[]) => forged(hashes) }), store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false })
    context.onTestFinished(() => reader.close())
    await reader.session.fetchContent([root]).catch(() => {})
    expect(await reader.cas.getRaw(victim!, 'public')).toBeNull()
  })
})
