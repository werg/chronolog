import { hostOf } from '../../materializer/src/sandbox.fixture.js'
import type { ReducerInvocationInput, ReducerSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { stateRootOf } from './domain-tree.js'
import { LogApplicationSession, type LogOperationInspection } from './log-application.js'
import { LogSession, admitPrincipal, createLog, createLogIdentity, type LogServiceApi } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { connectLogApplication, serveLogApplication } from './log-owner.js'
import { notaryPolicy } from './log-anchors.js'
import { publicNames } from './public-name.js'
import { createInProcessSandbox } from '@chronolog/materializer'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly voterId: string } }) => notaryPolicy(service.info().voterId, { quietMs: SLACK_MS, intervalMs: 0 })

/**
 * A device that lacks something a fact's program needs (a content node it cannot fetch yet, a
 * sandbox that fails) never decides the fact: its fold stops before it, reports what it waits
 * for, and goes on once the fault is gone, to the same state as a device that never lacked it.
 */
const READER = `import { get } from 'chronolog:cas';
export default {
  reduce(state, tx) {
    const seen = (state && state.seen) || [];
    const node = tx.payload.ref === null ? null : JSON.parse(get(tx.payload.ref)).bytesHex;
    if (node === '6e6f') return { ok: false, code: 'app:no' };
    return { ok: true, state: { seen: [...seen, node] } };
  },
  query(state) { return state },
};`

const utf8 = (s: string) => new TextEncoder().encode(s)

async function page() {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity()
  const genesis = await createLog(host, { finality: quickFinality(host),
    creator: owner,
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8(READER), [], 'public')}`
  expect((await setup.bindTopic({ topic: 'doc', module, initialState: null })).ok).toBe(true)
  return { host, owner, genesis }
}

/** The service, with its content answers failing (a network error) for `blocked` hashes, and lacking those in `gone`. */
function flakyContent(host: LogServiceApi, blocked: Set<string>, gone = new Set<string>()): LogServiceApi {
  return new Proxy(host, {
    get(target, prop, receiver) {
      if (prop === 'getContent') {
        return async (logId: string, hashes: readonly string[]) => {
          if (hashes.some(h => blocked.has(h))) throw new Error('NETWORK_DOWN')
          const { nodes, absent } = await target.getContent(logId, publicNames(hashes))
          return { nodes: nodes.filter(n => !gone.has(n.hash)), absent: [...absent, ...hashes.filter(h => gone.has(h))] }
        }
      }
      const value = Reflect.get(target, prop, receiver) as unknown
      return typeof value === 'function' ? (value as (...a: unknown[]) => unknown).bind(target) : value
    },
  })
}

describe('a fold interrupted by a fault of this device', () => {
  it('waits for content it cannot fetch, then catches up to the state of a device that always had it', async () => {
    const { host, owner, genesis } = await page()
    const writerCas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const writer = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), cas: writerCas, syncIntervalMs: 0 })
    await writer.sync()
    const yes = await writerCas.put(utf8('ok'), [], 'public')
    const no = await writerCas.put(utf8('no'), [], 'public')
    await writer.session.publishContent([yes, no])
    const first = await writer.write('doc', 'see', { ref: `cas:sha256-${yes}` })
    const refused = await writer.write('doc', 'see', { ref: `cas:sha256-${no}` })
    const after = await writer.write('doc', 'see', { ref: null })
    for (const op of [first, after]) expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
    expect(await refused.finalized()).toMatchObject({ outcome: 'rejected', rejectionCode: 'app:no' })
    const root = stateRootOf(writer.session.getEngine())

    // A reader whose content fetches of the first node fail
    const blocked = new Set([yes]), gone = new Set<string>()
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: flakyContent(host, blocked, gone), store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await reader.sync()
    const engine = () => reader.session.getEngine()
    // Stopped before the first write: no outcome for it, nothing after it folded
    expect(engine().getOutcome(first.id, 0)).toBeUndefined()
    expect(engine().getOutcome(refused.id, 0)).toBeUndefined()
    expect(engine().getTopicState('doc')).toBeNull()
    expect(reader.status.interruptedFolds).toEqual([{
      domain: '/', reason: 'missing-content', missing: [yes], factId: first.id,
      message: `FOLD_INTERRUPTED: waiting for content ${yes} (before fact ${first.id})`,
    }])
    expect(reader.session.factStatus('/', first.id)).not.toBe('final')
    // Still waiting after another sync while the content stays out of reach
    await reader.sync()
    expect(reader.status.interruptedFolds.map(i => i.factId)).toEqual([first.id])
    // Nobody answers for the content: whoever waits for the final state goes on waiting, also offline
    let ended = false
    const waiting = reader.whenFinal().finally(() => { ended = true })
    for (let i = 0; i < 8; i++) await reader.sync()
    reader.setOnline(false)
    await new Promise(resolve => setTimeout(resolve, 300))
    expect(ended).toBe(false)
    expect(reader.status.interruptedFolds.map(i => i.missing)).toEqual([[yes]])
    // The service says it has it nowhere: after a few tries the wait ends with what is missing
    blocked.clear()
    gone.add(yes)
    reader.setOnline(true)
    for (let i = 0; i < 3; i++) await reader.sync()
    const lacks = expect(waiting).rejects.toMatchObject({ code: 'FOLD_INTERRUPTED', interruption: { reason: 'missing-content', missing: [yes] } })
    for (let i = 0; i < 5; i++) await reader.sync()
    await lacks

    // The content comes through: the next sync folds on, to the writer's state
    gone.clear()
    await reader.sync()
    expect(reader.status.interruptedFolds).toEqual([])
    expect(engine().getOutcome(first.id, 0)?.status).toBe('accepted')
    expect(engine().getOutcome(refused.id, 0)).toMatchObject({ status: 'rejected', reason: 'app:no' })
    expect(engine().getOutcome(after.id, 0)?.status).toBe('accepted')
    expect(stateRootOf(engine())).toBe(root)
    expect(await reader.whenFinal()).toMatchObject({ finalCount: 3 })
    await writer.close()
    await reader.close()
  }, 120_000)

  it('a write behind the stop says that it waits and for what, also once its signers accepted it, and is folded by itself when the content is there', async () => {
    const { host, owner, genesis } = await page()
    const a = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 }), writer = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: writer.publicKeyHex, role: 'writer' })
    await a.sync()
    const root = await a.cas.put(utf8('ok'), [], 'public')
    await a.session.publishContent([root])
    await a.write('doc', 'see', { ref: `cas:sha256-${root}` })
    await a.sync()

    const blocked = new Set([root])
    const b = await LogApplicationSession.open({ genesis, identity: writer, host: flakyContent(host, blocked), store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await b.sync()
    const op = await b.write('doc', 'see', { ref: null }), waits = { status: 'provisional', materialized: null, finalized: false, pending: { reason: 'missing-content', missing: [root] } }
    expect(await op.inspect()).toMatchObject(waits)
    await b.sync()
    // Everybody else has it as final, and so have the votes that b holds
    await vi.waitFor(async () => { await a.sync(); expect(a.session.factStatus('/', op.id)).toBe('final') }, { timeout: 30_000, interval: 200 })
    await b.sync()
    expect(await op.inspect()).toMatchObject(waits)
    expect(b.session.factStatus('/', op.id)).toBe('provisional')
    // So does the answer of the session itself
    const again = await b.session.authorCommand({ topic: 'doc', command: 'see', input: { ref: null } })
    expect([again.provisionalOutcome, again.pending?.missing]).toEqual([undefined, [root]])

    const seen: (string | undefined)[] = [], end = new AbortController()
    const watching = (async () => { for await (const { status, pending } of b.operations.subscribe({ operationId: op.operationId, signal: end.signal })) seen.push(pending?.reason ?? status) })().catch(() => undefined)
    const answer = op.materialized()
    // No sync from here on
    blocked.clear()
    expect(await answer).toMatchObject({ outcome: 'accepted' })
    expect(await op.inspect()).toMatchObject({ status: 'final', pending: null, finalized: true })
    await watching
    expect(seen).toEqual(['missing-content', 'final'])
    end.abort()
    await a.close()
    await b.close()
  }, 120_000)

  it('a sandbox host fault interrupts instead of refusing; once the runtime recovers (a reopen) the fact folds as everywhere', async () => {
    const { host, owner, genesis } = await page()
    const writer = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await writer.sync()
    const ops = [await writer.write('doc', 'see', { ref: null }), await writer.write('doc', 'see', { ref: null, crash: true })]
    for (const op of ops) expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
    const root = stateRootOf(writer.session.getEngine())

    // A sandbox whose runtime runs out of host memory on the second write
    let real = createInProcessSandbox()
    let failing = true
    const sandbox: ReducerSandbox = {
      get sqliteBuiltinId() { return real.sqliteBuiltinId },
      get disposed() { return real.disposed },
      runJob: (job, env) => real.runJob(job, env),
      async invoke(input: ReducerInvocationInput) {
        if (failing && (input.payload as { crash?: boolean } | null)?.crash === true) throw new RangeError('WebAssembly.Memory(): could not allocate memory')
        return real.invoke(input)
      },
      dispose: () => real.dispose(),
    }
    const store = new MemoryBytesStore()
    const identity = createLogIdentity()
    const reader = await LogApplicationSession.open({ genesis, identity, host, store, reducerHost: hostOf(sandbox), syncIntervalMs: 0 })
    await reader.sync()
    expect(reader.session.getEngine().getOutcome(ops[0]!.id, 0)?.status).toBe('accepted')
    expect(reader.session.getEngine().getOutcome(ops[1]!.id, 0)).toBeUndefined()
    expect(reader.status.interruptedFolds).toMatchObject([{ domain: '/', reason: 'host-fault', missing: [], factId: ops[1]!.id }])
    expect(reader.status.interruptedFolds[0]!.message).toContain('could not allocate memory')
    await reader.close()

    failing = false
    const reopened = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0 })
    await reopened.sync()
    expect(reopened.status.interruptedFolds).toEqual([])
    expect(reopened.session.getEngine().getOutcome(ops[1]!.id, 0)?.status).toBe('accepted')
    expect(stateRootOf(reopened.session.getEngine())).toBe(root)
    await reopened.close()

    // It need not be reopened, nor sync: the fold tries again by itself. The reader closed its sandbox with it
    real = createInProcessSandbox()
    failing = true
    const staying = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), reducerHost: hostOf(sandbox), syncIntervalMs: 0 })
    await staying.sync()
    expect(staying.status.interruptedFolds).toMatchObject([{ reason: 'host-fault', factId: ops[1]!.id }])
    failing = false
    await vi.waitFor(() => { expect(staying.session.getEngine().getOutcome(ops[1]!.id, 0)?.status).toBe('accepted') }, { timeout: 30_000, interval: 100 })
    expect(staying.status.interruptedFolds).toEqual([])
    await staying.close()
    await writer.close()
  }, 120_000)

  it.each(['another\'s', 'its own'])('goes on from a signed state that covers %s command it cannot finish, and stays stuck where it takes no checkpoints', async whose => {
    const { host, owner, genesis } = await page()
    const writer = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0, checkpoints: { publishEvery: 0 } })
    await writer.sync()
    const identity = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: identity.publicKeyHex, role: 'writer' })
    // A device whose runtime runs out of memory on this command for good
    const real = createInProcessSandbox()
    const sandbox: ReducerSandbox = {
      get sqliteBuiltinId() { return real.sqliteBuiltinId },
      get disposed() { return real.disposed },
      runJob: (job, env) => real.runJob(job, env),
      async invoke(input: ReducerInvocationInput) {
        if ((input.payload as { crash?: boolean } | null)?.crash === true) throw new RangeError('WebAssembly.Memory(): could not allocate memory')
        return real.invoke(input)
      },
      dispose: () => real.dispose(),
    }
    const open = async (options: { readonly checkpoints?: { readonly trust: 'none' } } = {}, store = new MemoryBytesStore()) => {
      const app = await LogApplicationSession.open({ genesis, identity, host, store, reducerHost: hostOf({ ...sandbox, get disposed() { return false }, get sqliteBuiltinId() { return real.sqliteBuiltinId }, dispose: () => {} }), syncIntervalMs: 0, ...options })
      await app.sync()
      return app
    }
    const stuck = await open(), refusing = await open({ checkpoints: { trust: 'none' } })
    const author = whose === 'its own' ? stuck : writer
    const op = await author.write('doc', 'see', { ref: null, crash: true })
    await writer.sync()
    expect(await (await writer.write('doc', 'see', { ref: null })).finalized()).toMatchObject({ outcome: 'accepted' })
    for (const device of [stuck, refusing]) {
      await device.sync()
      expect(device.status.interruptedFolds).toMatchObject([{ reason: 'host-fault', factId: op.id }])
    }

    await writer.publishCheckpoint()
    await vi.waitFor(async () => { await writer.sync(); expect(await host.getLatestCheckpoint(genesis.logId, '/')).not.toBeNull() }, { timeout: 30_000, interval: 200 })
    await vi.waitFor(async () => { await stuck.sync(); expect(stuck.status.interruptedFolds).toEqual([]) }, { timeout: 30_000, interval: 200 })
    expect(stuck.session.checkpointBaseOf('/')).toBeDefined()
    expect(await stuck.query('doc', null)).toEqual(await writer.query('doc', null))
    // It writes and reads on
    expect(await (await stuck.write('doc', 'see', { ref: null })).finalized()).toMatchObject({ outcome: 'accepted' })
    await refusing.sync()
    expect(refusing.status.interruptedFolds).toMatchObject([{ reason: 'host-fault', factId: op.id }])
    await Promise.all([stuck.close(), refusing.close(), writer.close()])
  }, 120_000)

  it.each(['here', 'by another tab'])('goes on when somebody puts the content into the store %s, though nobody else gives it', async where => {
    const { host, owner, genesis } = await page()
    const a = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await a.sync()
    const root = await a.cas.put(utf8('ok'), [], 'public')
    await a.session.publishContent([root])
    const op = await a.write('doc', 'see', { ref: `cas:sha256-${root}` })
    await a.sync()
    const store = new MemoryBytesStore()
    const b = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: flakyContent(host, new Set([root])), store, syncIntervalMs: 0 })
    await b.sync()
    expect(b.status.interruptedFolds).toMatchObject([{ reason: 'missing-content', missing: [root] }])
    if (where === 'here') await b.cas.put(utf8('ok'), [], 'public')
    else {
      // Over the same store; what a tab does when it hears that another one changed something
      await new ContentAddressedStore({ store }).put(utf8('ok'), [], 'public')
      await b.syncFromStore()
    }
    await vi.waitFor(() => { expect(b.session.getEngine().getOutcome(op.id, 0)?.status).toBe('accepted') }, { timeout: 30_000 })
    expect(b.status.interruptedFolds).toEqual([])
    await a.close()
    await b.close()
  }, 120_000)

  it('a step that ends in a fault of the runtime runs three times, only while the page is visible, and then rests until somebody asks', async () => {
    const { host, owner, genesis } = await page()
    const writer = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 }), identity = createLogIdentity()
    await admitPrincipal(host, genesis.logId, { admitter: owner, principalHex: identity.publicKeyHex, role: 'writer' })
    await writer.sync()
    await (await writer.write('doc', 'see', { ref: null, crash: true })).finalized()

    const real = createInProcessSandbox()
    let failing = true, runs = 0, visible = false
    const sandbox: ReducerSandbox = {
      get sqliteBuiltinId() { return real.sqliteBuiltinId },
      get disposed() { return real.disposed },
      runJob: (job, env) => real.runJob(job, env),
      async invoke(input: ReducerInvocationInput) {
        if ((input.payload as { crash?: boolean } | null)?.crash === true) {
          runs++
          if (failing) throw new RangeError('WebAssembly.Memory(): could not allocate memory')
        }
        return real.invoke(input)
      },
      dispose: () => real.dispose(),
    }
    const page2 = await LogApplicationSession.open({ genesis, identity, host, store: new MemoryBytesStore(), reducerHost: hostOf(sandbox), syncIntervalMs: 0, idlePrefetch: { visible: () => visible } })
    await page2.sync()
    expect(runs).toBe(1)
    // Nobody looks: neither time nor a sync runs it again
    await new Promise(resolve => setTimeout(resolve, 1_500))
    await page2.sync()
    expect(runs).toBe(1)
    visible = true
    await vi.waitFor(() => { expect(page2.status.interruptedFolds).toMatchObject([{ reason: 'host-fault', resting: true }]) }, { timeout: 30_000 })
    expect(runs).toBe(3)
    // It rests, whatever else is folded and synced meanwhile, and the write behind it says so
    const op = await page2.write('doc', 'see', { ref: null }), told: LogOperationInspection[] = [], end = new AbortController()
    const listening = (async () => { for await (const seen of page2.operations.subscribe({ operationId: op.operationId, signal: end.signal })) told.push(seen) })().catch(() => undefined)
    for (let i = 0; i < 3; i++) await page2.sync()
    await new Promise(resolve => setTimeout(resolve, 1_500))
    expect(told.at(-1)).toMatchObject({ materialized: null, pending: { reason: 'host-fault', resting: true, message: expect.stringContaining('could not allocate memory') as string } })
    expect(await op.inspect()).toMatchObject({ status: 'provisional', materialized: null, pending: { reason: 'host-fault', resting: true } })
    // Whoever waits for its outcome is told so, and the write stays
    await expect(op.materialized()).rejects.toMatchObject({ code: 'FOLD_INTERRUPTED', operationId: op.operationId, interruption: { reason: 'host-fault', resting: true } })
    expect(runs).toBe(3)
    failing = false
    await page2.operations.retry(op.operationId)
    expect(await op.materialized()).toMatchObject({ outcome: 'accepted' })
    expect(runs).toBe(4)
    expect(page2.status.interruptedFolds).toEqual([])
    await vi.waitFor(() => { expect(told.at(-1)).toMatchObject({ materialized: { outcome: 'accepted' }, pending: null }) })
    end.abort()
    await listening
    await page2.close()
    await writer.close()
  }, 120_000)

  it('a tab hears that the fold stopped, that it rests and that it went on, though nothing else happens', async context => {
    const { host, owner, genesis } = await page()
    let failing = true
    const real = createInProcessSandbox()
    const sandbox: ReducerSandbox = {
      get sqliteBuiltinId() { return real.sqliteBuiltinId },
      get disposed() { return real.disposed },
      runJob: (job, env) => real.runJob(job, env),
      async invoke(input: ReducerInvocationInput) {
        if (failing && (input.payload as { crash?: boolean } | null)?.crash === true) throw new RangeError('WebAssembly.Memory(): could not allocate memory')
        return real.invoke(input)
      },
      dispose: () => real.dispose(),
    }
    let visible = false
    const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), reducerHost: hostOf(sandbox), syncIntervalMs: 0, idlePrefetch: { visible: () => visible } })
    await app.sync()
    // Nothing syncs from here on: what the tab learns, the fold tells it
    app.setOnline(false)
    const channel = new MessageChannel(), stop = serveLogApplication(app, channel.port1)
    const tab = await connectLogApplication(channel.port2)
    context.onTestFinished(async () => { tab.close(); stop(); channel.port1.close(); channel.port2.close(); await app.close() })

    // A write that folds says nothing of a stop
    await (await tab.write('doc', 'see', { ref: null })).materialized()
    expect(tab.status.interruptedFolds).toEqual([])
    const op = await tab.write('doc', 'see', { ref: null, crash: true })
    await vi.waitFor(() => { expect(tab.status.interruptedFolds).toMatchObject([{ domain: '/', reason: 'host-fault' }]) })
    expect(tab.status.interruptedFolds[0]).not.toHaveProperty('resting')
    // Whoever waits on the write reads why in the status at the moment it is told
    const waited = op.materialized().catch((error: { code?: string }) => [error.code, tab.status.interruptedFolds[0]?.resting])
    visible = true
    await vi.waitFor(() => { expect(tab.status.interruptedFolds).toMatchObject([{ reason: 'host-fault', resting: true }]) }, { timeout: 30_000 })
    expect(await waited).toEqual(['FOLD_INTERRUPTED', true])
    failing = false
    await tab.operations.retry(op.operationId)
    await vi.waitFor(() => { expect(tab.status.interruptedFolds).toEqual([]) })
  }, 120_000)
})
