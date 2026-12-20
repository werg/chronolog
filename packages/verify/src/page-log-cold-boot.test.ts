/**
 * Cold boot's checked shortcuts against the paths that take none (docs/PERFORMANCE.md, "Cold boot:
 * checked shortcuts"). One public page: a program that imports a module and reads a configuration
 * node, a checkpoint after the first facts, then a tail. Compared on the same facts:
 *  - a reader started from the checkpoint, whose bundle carries the program's working set (it asks
 *    the service for none of it), against a reader that replays from the genesis (`trust: 'none'`)
 *    and against the publisher: the same state root and answer;
 *  - the checkpoint reader reopened from its store (its own kept fold: no reducer call) against the
 *    same reader cold: the same state root and answer;
 *  - the nearest refusal: the same claim over a bundle whose working set has one altered node is
 *    refused, and that reader replays to the same state.
 */
import { describe, expect, it, vi } from 'vitest'
import { perfCounters, utf8 } from '@chronolog/canonical'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  LogApplicationSession,
  LogService,
  LogSession,
  admitPrincipal,
  createLog,
  createLogIdentity,
  encodeCheckpointBundle,
  notaryPolicy,
} from '@chronolog/peer-session/log-service'

const SLACK = 1_000
const reduces = () => perfCounters()['vm.reduce'] ?? 0

describe('page-log cold boot: checked shortcuts reach the state the full paths reach', () => {
  it('a checkpoint carrying its working set, a replay and a warm reopen agree; an altered working-set node means replay', async () => {
    const identity = createLogIdentity()
    const clock = { offsetMs: 0 }
    const now = () => Date.now() + clock.offsetMs
    const host = new LogService({ identity, store: new MemoryBytesStore(), now, autoAnchor: false })
    const owner = createLogIdentity(), reader = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      finality: notaryPolicy(identity.publicKeyHex, { slackMs: SLACK, intervalMs: 0 }),
      domains: [{ domain: 'app', isDefaultDomain: true, topics: ['sum'] }],
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: reader.publicKeyHex, role: 'reader' })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() }, now })
    await setup.bootFromHost()
    const step = await cas.put(utf8('export const step = 3'), [], 'public')
    const leaf = await cas.put(new Uint8Array([7]), [], 'public')
    const config = await cas.put(new Uint8Array([1]), [leaf], 'public')
    const module = await cas.put(utf8(`import { step } from 'step';
      export default {
        reduce(state, tx) { const s = state ?? { n: 0, sum: 0 }; return { ok: true, state: { n: s.n + 1, sum: s.sum + step * tx.payload.i } } },
        query(state) { return state ?? { n: 0, sum: 0 } },
      }`), [], 'public')
    const workingSet = [module, step, config, leaf]
    expect((await setup.bindTopic({ domain: 'app', topic: 'sum', module: 'cas:sha256-' + module, imports: { step: 'cas:sha256-' + step }, config: { root: 'cas:sha256-' + config } })).ok).toBe(true)
    await setup.close()

    const apps: LogApplicationSession[] = []
    const open = async (who: typeof owner, store = new MemoryBytesStore(), trust: 'admins' | 'none' = 'admins') => {
      const app = await LogApplicationSession.open({ genesis, identity: who, host, store, syncIntervalMs: 0, now, checkpoints: { trust, publishEvery: 0 } })
      apps.push(app)
      await app.caughtUp()
      return app
    }
    try {
      const publisher = await open(owner)
      const settle = async () => {
        await publisher.sync(); await host.anchor(); clock.offsetMs += SLACK + 1; await host.anchor(); await publisher.sync(); await publisher.sync()
      }
      for (let i = 1; i <= 12; i++) await publisher.write('sum', 'add', { i })
      await settle()
      // The publisher holds the program and its imports (it ran them) and, read here, the configuration
      expect(await publisher.session.fetchContent([config])).toBeGreaterThan(0)
      const bundle = (await publisher.session.exportCheckpoint('app'))!
      expect(bundle.header.nodes).toEqual(expect.arrayContaining(workingSet))
      await publisher.publishCheckpoint('app')
      for (let i = 13; i <= 16; i++) await publisher.write('sum', 'add', { i })
      await settle()
      const expected = { n: 16, sum: 3 * (16 * 17) / 2 }
      expect(await publisher.query('sum', null)).toEqual(expected)
      const root = publisher.session.getEngine('app').computeStateRoot()

      // From the checkpoint: the working set came in the bundle, checked; nothing of it was asked for
      const asked: string[] = []
      const getContent = host.getContent.bind(host)
      const spy = vi.spyOn(host, 'getContent').mockImplementation(async (id, hashes, options) => { asked.push(...hashes); return getContent(id, hashes, options) })
      const store = new MemoryBytesStore()
      let cold: LogApplicationSession
      try {
        cold = await open(reader, store)
      } finally { spy.mockRestore() }
      expect(cold.session.checkpointBaseOf('app')).toBeDefined()
      expect(asked.filter(hash => workingSet.includes(hash))).toEqual([])
      expect(await cold.query('sum', null)).toEqual(expected)
      expect(cold.session.getEngine('app').computeStateRoot()).toBe(root)
      await cold.close()

      // Replayed from the genesis: no checkpoint, the same state
      const replayed = await open(createLogIdentity(), new MemoryBytesStore(), 'none')
      expect(replayed.session.checkpointBaseOf('app')).toBeUndefined()
      expect(await replayed.query('sum', null)).toEqual(expected)
      expect(replayed.session.getEngine('app').computeStateRoot()).toBe(root)

      // Immediate app.sync() right after open() awaits the in-flight boot cycle without firing redundant pullAfters
      const pullSpy = vi.spyOn(host, 'pullAfter')
      const freshNoDup = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0, now, checkpoints: { trust: 'none', publishEvery: 0 } })
      apps.push(freshNoDup)
      await freshNoDup.sync()
      expect(pullSpy).not.toHaveBeenCalled()
      pullSpy.mockRestore()
      await freshNoDup.close()

      // Reopened from its store: its kept fold, no reducer call, the same state
      const before = reduces()
      const warm = await open(reader, store)
      expect(await warm.query('sum', null)).toEqual(expected)
      expect(warm.session.getEngine('app').computeStateRoot()).toBe(root)
      expect(reduces() - before).toBe(0)

      // The same claim over a bundle with one working-set node altered: refused, and the reader replays
      const altered = await publisher.content.put(encodeCheckpointBundle({
        ...bundle, nodes: bundle.nodes.map(node => node.hash === step ? { ...node, encoded: utf8('export const step = 4') } : node),
      }), { visibility: 'public' })
      const alteredRoot = (altered as { hash: string }).hash
      await publisher.session.publishContent([alteredRoot])
      const boot = host.boot.bind(host)
      const bootSpy = vi.spyOn(host, 'boot').mockImplementation(async request => {
        const response = await boot(request)
        const cp = response.bestCheckpoints['app']
        return cp ? { ...response, bestCheckpoints: { ...response.bestCheckpoints, app: { ...cp, bundle: { roots: [alteredRoot], refs: [altered] } } } } : response
      })
      try {
        const refused = await open(createLogIdentity())
        expect(refused.checkpointNotes.get('app')).toBe('CAS_NODE_HASH_MISMATCH:' + step)
        expect(refused.session.checkpointBaseOf('app')).toBeUndefined()
        expect(await refused.query('sum', null)).toEqual(expected)
        expect(refused.session.getEngine('app').computeStateRoot()).toBe(root)
      } finally { bootSpy.mockRestore() }
    } finally {
      for (const app of apps) await app.close().catch(() => undefined)
    }
  }, 120_000)
})

it('a sweep during a tree walk cannot leave a deleted root marked complete', async () => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner, domains: [{ domain: 'app', isDefaultDomain: true, topics: ['sum'] }] })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const session = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  try {
    await session.bootFromHost()
    const leaf = await cas.put(utf8('leaf'), [], 'public')
    const root = await cas.put(utf8('root'), [leaf], 'public')
    const read = cas.getMany.bind(cas)
    vi.spyOn(cas, 'getMany').mockImplementationOnce(async (...args) => {
      const nodes = await read(...args)
      expect(await cas.deleteNodes([root], 'public')).toBe(1)
      return nodes
    })
    await session.fetchContent([root])
    expect(await cas.get(root, 'public')).toBeNull()
    await expect(session.fetchContent([root])).rejects.toThrow('CONTENT_MISSING')
  } finally { await session.close() }
})
