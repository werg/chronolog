/**
 * Cold boot's checked shortcuts against the paths that take none (docs/PERFORMANCE.md, "Cold boot:
 * checked shortcuts"). One public page: a program that imports a module and reads a configuration
 * node, a checkpoint after the first facts, then a tail. Compared on the same facts:
 *  - a reader started from the checkpoint, whose bundle carries the program's working set (it asks
 *    the service for none of it), against a reader that replays from the genesis (`trust: 'none'`)
 *    and against the publisher: the same state root and answer;
 *  - the checkpoint reader reopened from its store (its own kept fold: no reducer call) against the
 *    same reader cold: the same state root and answer;
 *  - the same claim over a bundle that brings one of the programs' nodes altered: that reader asks the
 *    service for it and reaches the same state.
 */
import { describe, expect, it, vi } from 'vitest'
import { perfCounters, utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, hashCasNode, MemoryBytesStore } from '@chronolog/records'
import {
  LogApplicationSession,
  LogService,
  LogSession,
  admitPrincipal,
  createLog,
  createLogIdentity,
  generateEpochKey,
  groupEpoch,
  notaryPolicy,
} from '@chronolog/peer-session/log-service'
import { AUTHORITY_DOMAIN } from '../../peer-session/src/datalog-authority.js'
import { stateRootOf } from '../../peer-session/src/domain-tree.js'
import { createInProcessSandbox } from '@chronolog/materializer'

const SLACK = 1_000
const reduces = () => perfCounters()['vm.reduce'] ?? 0

describe('page-log cold boot: checked shortcuts reach the state the full paths reach', () => {
  it('a checkpoint carrying its working set, a replay and a warm reopen agree; an altered working-set node means replay', async () => {
    const identity = createLogIdentity()
    const clock = { offsetMs: 0 }
    const now = () => Date.now() + clock.offsetMs
    const host = new LogService({ identity, store: new MemoryBytesStore(), now, autoVote: false })
    const owner = createLogIdentity(), reader = createLogIdentity()
    const genesis = await createLog(host, {
      creator: owner,
      finality: notaryPolicy(identity.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }),
    })
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: reader.id, role: 'reader' })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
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
    expect((await setup.bindTopic({ topic: 'sum', module: 'cas:sha256-' + module, imports: { step: 'cas:sha256-' + step }, config: { root: 'cas:sha256-' + config } })).ok).toBe(true)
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
        await publisher.sync(); await host.vote(); clock.offsetMs += SLACK + 1; await host.vote(); await publisher.sync(); await publisher.sync()
      }
      for (let i = 1; i <= 12; i++) await publisher.write('sum', 'add', { i })
      await settle()
      // The publisher holds the program and its imports (it ran them) and, read here, the configuration
      expect(await publisher.session.fetchContent([config])).toBeGreaterThan(0)
      const bundle = (await publisher.session.exportCheckpoint('/'))!
      expect(bundle.programs.map(hashCasNode)).toEqual(expect.arrayContaining(workingSet))
      await publisher.publishCheckpoint('/')
      for (let i = 13; i <= 16; i++) await publisher.write('sum', 'add', { i })
      await settle()
      const expected = { n: 16, sum: 3 * (16 * 17) / 2 }
      expect(await publisher.query('sum', null)).toEqual(expected)
      const root = stateRootOf(publisher.session.getEngine())

      // From the checkpoint: the working set came in the bundle, checked; nothing of it was asked for
      const asked: string[] = []
      const getContent = host.getContent.bind(host)
      const spy = vi.spyOn(host, 'getContent').mockImplementation(async (id, hashes, options) => { asked.push(...hashes); return getContent(id, hashes, options) })
      const store = new MemoryBytesStore()
      let cold: LogApplicationSession
      try {
        cold = await open(reader, store)
      } finally { spy.mockRestore() }
      expect(cold.session.checkpointBaseOf('/')).toBeDefined()
      expect(asked.filter(hash => workingSet.includes(hash))).toEqual([])
      expect(await cold.query('sum', null)).toEqual(expected)
      expect(stateRootOf(cold.session.getEngine())).toBe(root)
      await cold.close()

      // Replayed from the genesis: no checkpoint, the same state
      const replayed = await open(createLogIdentity(), new MemoryBytesStore(), 'none')
      expect(replayed.session.checkpointBaseOf('/')).toBeUndefined()
      expect(await replayed.query('sum', null)).toEqual(expected)
      expect(stateRootOf(replayed.session.getEngine())).toBe(root)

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
      expect(stateRootOf(warm.session.getEngine())).toBe(root)
      expect(reduces() - before).toBe(0)

      // One of the programs comes altered: the reader starts from the checkpoint all the same, and asks for what didn't come
      const boot = host.boot.bind(host)
      const bootSpy = vi.spyOn(host, 'boot').mockImplementation(async request => {
        const response = await boot(request)
        return { ...response, content: response.content.map(node => (node.hash === step ? { ...node, encoded: utf8('export const step = 4') } : node)) }
      })
      try {
        const other = await open(createLogIdentity())
        expect(other.session.checkpointBaseOf('/')).toBeDefined()
        expect(await other.query('sum', null)).toEqual(expected)
        expect(stateRootOf(other.session.getEngine())).toBe(root)
      } finally { bootSpy.mockRestore() }
    } finally {
      for (const app of apps) await app.close().catch(() => undefined)
    }
  }, 120_000)
})

it('a sweep during a tree walk cannot leave a deleted root marked complete', async () => {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { creator: owner })
  // Stored by an earlier page: what this one stored itself it knows to be whole, and walks nothing
  const store = new MemoryBytesStore(), before = new ContentAddressedStore({ store })
  const leaf = await before.put(utf8('leaf'), [], 'public'), root = await before.put(utf8('root'), [leaf], 'public')
  const cas = new ContentAddressedStore({ store })
  const session = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() } })
  try {
    await session.bootFromHost()
    const read = cas.getMany.bind(cas)
    const walked = vi.spyOn(cas, 'getMany').mockImplementationOnce(async (...args) => {
      const nodes = await read(...args)
      expect(await cas.deleteNodes([root], 'public')).toBe(1)
      return nodes
    })
    await session.fetchContent([root])
    expect(walked).toHaveBeenCalled()
    expect(await cas.get(root, 'public')).toBeNull()
    await expect(session.fetchContent([root])).rejects.toThrow('CONTENT_MISSING')
    // Nor does what was known to be whole stay so once a part of it is deleted
    const own = await cas.put(utf8('own'), [leaf], 'public')
    expect(cas.isWhole(own)).toBe(true)
    expect(await cas.deleteNodes([leaf], 'public')).toBe(1)
    expect(cas.isWhole(own)).toBe(false)
    await expect(session.fetchContent([own])).rejects.toThrow('CONTENT_MISSING')
  } finally { await session.close() }
})

it('a private page whose authority alone has a checkpoint: a writer started from it, its reopen and a replay agree', async () => {
  const identity = createLogIdentity(), owner = createLogIdentity(), writer = createLogIdentity()
  const clock = { t: 1_000_000 }, now = () => clock.t
  const host = new LogService({ identity, store: new MemoryBytesStore(), now, autoVote: false })
  const group = 'd'.repeat(64), key = generateEpochKey()
  const genesis = await createLog(host, { creator: owner, createdAtMs: clock.t, finality: notaryPolicy(identity.publicKeyHex, { quietMs: SLACK, intervalMs: 0 }),
    settings: { '/': { readers: { group } } }, initialGroups: [groupEpoch(group, key)] })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
  await setup.bootFromHost()
  const module = await cas.put(utf8(`export default {
    reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload.i] } },
    query(state) { return state ?? [] },
  }`), [], 'public')
  await setup.publishContent([module])
  expect((await setup.bindTopic({ topic: 'list', module: 'cas:sha256-' + module, initialState: [] })).ok).toBe(true)
  await setup.close()

  const apps: LogApplicationSession[] = []
  const open = async (who: typeof owner, store = new MemoryBytesStore(), trust: 'admins' | 'none' = 'admins') => {
    const app = await LogApplicationSession.open({ genesis, identity: who, host, store, syncIntervalMs: 0, now, checkpoints: { trust, publishEvery: 0 } })
    apps.push(app)
    if (who === owner) app.session.setGroupKey(group, key)
    await app.sync()
    await app.caughtUp()
    return app
  }
  try {
    const publisher = await open(owner)
    const settle = async () => {
      await publisher.caughtUp(); await host.vote(); clock.t += SLACK + 1; await host.vote(); await publisher.caughtUp(); await publisher.caughtUp()
    }
    await publisher.admitMember({ principalHex: writer.id, role: 'writer' })
    await settle()
    // Nothing is written yet, so the domain owes no checkpoint: the authority's alone, as a page's owner publishes it
    expect((await publisher.publishCheckpoint(AUTHORITY_DOMAIN)).map(c => c.domain)).toEqual([AUTHORITY_DOMAIN])

    const store = new MemoryBytesStore()
    let device = await open(writer, store)
    await settle()
    await device.sync()
    await device.caughtUp()
    expect(device.session.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeDefined()
    expect(device.session.checkpointBaseOf('/')).toBeUndefined()
    for (const i of [1, 2]) {
      expect((await (await device.write('list', 'add', { i })).materialized()).outcome).toBe('accepted')
      await device.sync()
      await device.close()
      device = await open(writer, store)
    }
    await settle()
    expect(await publisher.query('list', null)).toEqual([1, 2])
    const root = stateRootOf(publisher.session.getEngine())
    expect(await device.query('list', null)).toEqual([1, 2])
    expect(stateRootOf(device.session.getEngine())).toBe(root)
    const replayed = await open(owner, new MemoryBytesStore(), 'none')
    expect(replayed.session.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeUndefined()
    expect(await replayed.query('list', null)).toEqual([1, 2])
    expect(stateRootOf(replayed.session.getEngine())).toBe(root)
  } finally {
    for (const app of apps) await app.close().catch(() => undefined)
  }
}, 120_000)
