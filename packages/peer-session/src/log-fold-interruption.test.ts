import { QuickJsSandbox, type ReducerInvocationInput, type ReducerSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import { stateRootOf } from './domain-tree.js'
import { LogApplicationSession } from './log-application.js'
import { isDeterministicSandboxCode } from './log-programs.js'
import { LogService, LogSession, createLog, createLogIdentity, type LogServiceApi } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

/** The test logs' settlement window: long enough for a write to reach the signer on a loaded machine. */
const SLACK_MS = 2_500

/** The service anchors alone with a short window, so writes become final within a test. */
const quickFinality = (service: { info(): { readonly anchorKeyHex: string } }) => notaryPolicy(service.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 })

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
    domains: [{ domain: 'app', isDefaultDomain: true, topics: ['doc'] }],
  })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, domains: genesis.domains, modules: { cas, sandbox: new QuickJsSandbox() } })
  await setup.bootFromHost()
  const module = `cas:sha256-${await cas.put(utf8(READER), [], 'public')}`
  expect((await setup.bindTopic({ domain: 'app', topic: 'doc', module, initialState: null })).ok).toBe(true)
  return { host, owner, genesis }
}

/** The service, with its content answers failing (a network error) for `blocked` hashes. */
function flakyContent(host: LogServiceApi, blocked: Set<string>): LogServiceApi {
  return new Proxy(host, {
    get(target, prop, receiver) {
      if (prop === 'getContent') {
        return async (logId: string, hashes: readonly string[]) => {
          if (hashes.some(h => blocked.has(h))) throw new Error('NETWORK_DOWN')
          return target.getContent(logId, hashes)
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
    const root = stateRootOf(writer.session.getEngine('app'))

    // A reader whose content fetches of the first node fail
    const blocked = new Set([yes])
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: flakyContent(host, blocked), store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await reader.sync()
    const engine = () => reader.session.getEngine('app')
    // Stopped before the first write: no outcome for it, nothing after it folded
    expect(engine().getOutcome(first.id, 0)).toBeUndefined()
    expect(engine().getOutcome(refused.id, 0)).toBeUndefined()
    expect(engine().getTopicState('doc')).toBeNull()
    expect(reader.status.interruptedFolds).toEqual([{
      domain: 'app', reason: 'missing-content', missing: [yes], factId: first.id,
      message: `FOLD_INTERRUPTED: waiting for content ${yes} (before fact ${first.id})`,
    }])
    expect(reader.session.factStatus('app', first.id)).not.toBe('final')
    // Still waiting after another sync while the content stays out of reach
    await reader.sync()
    expect(reader.status.interruptedFolds.map(i => i.factId)).toEqual([first.id])

    // The content comes through: the next sync folds on, to the writer's state
    blocked.clear()
    await reader.sync()
    expect(reader.status.interruptedFolds).toEqual([])
    expect(engine().getOutcome(first.id, 0)?.status).toBe('accepted')
    expect(engine().getOutcome(refused.id, 0)).toMatchObject({ status: 'rejected', reason: 'app:no' })
    expect(engine().getOutcome(after.id, 0)?.status).toBe('accepted')
    expect(stateRootOf(engine())).toBe(root)
    await writer.close()
    await reader.close()
  }, 120_000)

  it('a sandbox host fault interrupts instead of refusing; once the runtime recovers (a reopen) the fact folds as everywhere', async () => {
    const { host, owner, genesis } = await page()
    const writer = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await writer.sync()
    const ops = [await writer.write('doc', 'see', { ref: null }), await writer.write('doc', 'see', { ref: null, crash: true })]
    for (const op of ops) expect(await op.finalized()).toMatchObject({ outcome: 'accepted' })
    const root = stateRootOf(writer.session.getEngine('app'))

    // A sandbox whose runtime runs out of host memory on the second write
    const real = new QuickJsSandbox()
    let failing = true
    const sandbox: ReducerSandbox = {
      get sqliteBuiltinId() { return real.sqliteBuiltinId },
      get disposed() { return real.disposed },
      async invoke(input: ReducerInvocationInput) {
        if (failing && (input.payload as { crash?: boolean } | null)?.crash === true) throw new RangeError('WebAssembly.Memory(): could not allocate memory')
        return real.invoke(input)
      },
      dispose: () => real.dispose(),
    }
    const store = new MemoryBytesStore()
    const identity = createLogIdentity()
    const reader = await LogApplicationSession.open({ genesis, identity, host, store, sandbox, syncIntervalMs: 0 })
    await reader.sync()
    expect(reader.session.getEngine('app').getOutcome(ops[0]!.id, 0)?.status).toBe('accepted')
    expect(reader.session.getEngine('app').getOutcome(ops[1]!.id, 0)).toBeUndefined()
    expect(reader.status.interruptedFolds).toMatchObject([{ domain: 'app', reason: 'host-fault', missing: [], factId: ops[1]!.id }])
    expect(reader.status.interruptedFolds[0]!.message).toContain('could not allocate memory')
    await reader.close()

    failing = false
    const reopened = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0 })
    await reopened.sync()
    expect(reopened.status.interruptedFolds).toEqual([])
    expect(reopened.session.getEngine('app').getOutcome(ops[1]!.id, 0)?.status).toBe('accepted')
    expect(stateRootOf(reopened.session.getEngine('app'))).toBe(root)
    await reopened.close()
    await writer.close()
  }, 120_000)

  it('takes only the sandbox outcomes of the program itself as refusals', () => {
    for (const code of ['reducer:crash', 'vm:stack_exhausted', 'vm:fuel_exhausted', 'vm:limit', 'vm:invalid_output', 'vm:module_load_error', 'vm:missing_method:reduce']) {
      expect(isDeterministicSandboxCode(code)).toBe(true)
    }
    for (const code of ['vm:prelude_failed', 'MISSING_DEPENDENCY', 'vm:something_new']) expect(isDeterministicSandboxCode(code)).toBe(false)
  })
})
