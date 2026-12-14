import { describe, expect, it, vi, type TestContext } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import {
  MACHINE_BUILTIN_ID, MACHINE_DESCRIPTOR_FORMAT, MACHINE_PROFILE, QuickJsSandbox,
  WASI_PROCESS_DESCRIPTOR_FORMAT, WASI_PROCESS_PROFILE, putMachineDescriptor, putWasiProcessDescriptor,
} from '@chronolog/materializer'
import { MemoryBytesStore, casRef, putBlobDag, putPackageDag, type BytesStore } from '@chronolog/records'
import { buildInvocationWasiProcWasm } from '../../materializer/src/wasi-process-test-fixture.js'
import { compareLazyEager } from './lazy-replica-harness.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity, LogService } from './log-session.js'
import { notaryPolicy } from './log-anchors.js'

// Lazy against eager (docs/LAZY_REPLICAS.md#verification): a replica that trusts claims and
// observes nothing pays for none of the steps others ran, and once forced reaches exactly the state
// of a replica that ran everything, before and after both reopen.

const SLACK_MS = 2_500
const TRUST = { policy: { mode: 'trust' as const, trustedSigners: '*' as const, threshold: 1 } }
const EXECUTE = { policy: { mode: 'execute' as const } }

const WASI_REDUCER = `
import { derive } from 'chronolog:derive';
import { put, get } from 'chronolog:cas';
export default {
  reduce(state, tx, ctx) {
    const stdin = 'cas:sha256-' + put(tx.payload.stdin);
    const result = derive({ fn: ctx.config.derive.descriptors[0], inputs: {
      inputs: { stdin }, params: { args: ['echo'], env: {}, intentId: tx.opId, authorTimestampMs: tx.authorTimestampMs, pageRoots: [] },
    }, context: null });
    if (result.rejected) return { ok: false, code: result.rejected };
    const node = JSON.parse(get(result.stdoutRef));
    return { ok: true, state: { runs: [...(state?.runs ?? []), node.bytesHex] } };
  },
  query(state) { return state; },
};
`

const MACHINE_REDUCER = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { n: tx.payload.n }, context: null });
    return { ok: true, state: [...(state ?? []), out] };
  },
  query(state) { return state; },
};
`

/** A log with one public domain whose `process` topic runs `reducer`, and an owner writing to it. */
async function pageLog(context: TestContext, reducer: string, descriptorOf: (app: LogApplicationSession) => Promise<string>, ownerSandbox?: QuickJsSandbox) {
  const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
  const owner = createLogIdentity({ accountId: 'owner' })
  const genesis = await createLog(host, { settlement: notaryPolicy(host.info().anchorKeyHex, { slackMs: SLACK_MS, intervalMs: 0 }), creator: owner, domains: [
    { domain: 'os', label: 'public', isDefaultDomain: true, topics: ['process'] },
  ] })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0,
    derive: { ...EXECUTE, attest: true }, ...(ownerSandbox === undefined ? {} : { sandbox: ownerSandbox }) })
  context.onTestFinished(() => app.close())
  await app.sync()
  const descriptor = await descriptorOf(app)
  const module = await putPackageDag(app.cas, {
    name: 'test/lazy-replicas', version: '1.0.0', runtime: 'esm-quickjs',
    files: { 'index.mjs': reducer }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive', 'chronolog:cas'],
  }, 'public')
  expect((await app.session.bindTopic({ domain: 'os', topic: 'process', module: module.ref, imports: {},
    config: { derive: { descriptors: [descriptor] } } })).ok).toBe(true)
  await app.sync()
  const open = (derive: typeof TRUST | typeof EXECUTE, identity = createLogIdentity()) => async (store: BytesStore) => {
    const replica = await LogApplicationSession.open({ genesis, identity, host, store, syncIntervalMs: 0, prefetch: false, derive })
    await replica.sync()
    return replica
  }
  return { app, owner, open }
}

describe('lazy against eager replicas', () => {
  it('a lazy replica takes the submitter\'s claims without running or fetching the program, and once forced matches an eager replica, also after reopening', async context => {
    let programHash = ''
    const { app, owner, open } = await pageLog(context, WASI_REDUCER, async a => {
      const wasm = await putBlobDag(a.cas, buildInvocationWasiProcWasm(), 'public')
      programHash = wasm.hash
      return putWasiProcessDescriptor(a.cas, {
        format: WASI_PROCESS_DESCRIPTOR_FORMAT, profile: WASI_PROCESS_PROFILE, program: casRef(wasm.hash),
        maxMemoryBytes: 1024 * 1024, maxFuel: 1_000_000,
      })
    })
    for (const stdin of ['one', 'two', 'three']) {
      expect(await (await app.submit({ updates: [{ topic: 'process', command: 'run', input: { stdin } }], attest: true })).finalized()).toMatchObject({ outcome: 'accepted' })
    }
    await app.sync()
    expect(app.costs().executedSteps).toBe(3)

    const lazyIdentity = createLogIdentity(), eagerIdentity = createLogIdentity()
    const heldProgram: boolean[] = []
    const lazyOpen = open(TRUST, lazyIdentity)
    const run = await compareLazyEager({
      eager: open(EXECUTE, eagerIdentity),
      lazy: async store => {
        const replica = await lazyOpen(store)
        heldProgram.push(await replica.cas.get(programHash, 'public') !== null)
        return replica
      },
      budget: { instantiations: 0, executedSteps: 0, verifiedSteps: 0 },
      stores: { eager: new MemoryBytesStore(), lazy: new MemoryBytesStore() },
    })
    expect(run.overBudget).toEqual({})
    expect(run.background.trustedSteps).toBe(3)
    // Folding the log cost the lazy replica the claims' small JSON nodes, never the program
    expect(heldProgram[0]).toBe(false)
    expect(run.lazyAttestation).toMatchObject({ claimed: 3, executed: 0, verified: 0, claimers: [owner.publicKeyHex] })
    expect(run.forced).toEqual({ verified: 3, overturned: 0 })
    expect(run.mismatch).toBeNull()
    expect(run.reopened.lazyBackground.instantiations).toBe(0)
  }, 60_000)

  it('a lazy replica shows a false claim until forced, then overturns it and reaches the eager state, also after reopening', async context => {
    const lying = new QuickJsSandbox()
    context.onTestFinished(() => lying.dispose?.())
    const honest = lying.invoke.bind(lying)
    let derives = 0
    // The owner's device answers its first derivation falsely and claims that answer
    vi.spyOn(lying, 'invoke').mockImplementation(async input =>
      input.method === 'derive' && ++derives === 1 ? { ok: true, value: { output: 99, reads: {} } } : honest(input))
    const { app, open } = await pageLog(context, MACHINE_REDUCER, async a => putMachineDescriptor(a.cas, {
      format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, builtin: MACHINE_BUILTIN_ID,
      emulator: casRef(await a.cas.put(utf8('unused'), [], 'public')),
      host: { module: casRef(await a.cas.put(utf8(`export default {
        derive({ inputs }) { return { output: inputs.n, reads: {} }; },
        query() { return true; }
      };`), [], 'public')), imports: {} }, maxRamBytes: 65_536, maxFuel: 1_000_000,
    }), lying)
    for (const n of [1, 2]) {
      expect(await (await app.submit({ updates: [{ topic: 'process', command: 'run', input: { n } }], attest: true })).finalized()).toMatchObject({ outcome: 'accepted' })
    }
    await app.sync()
    expect(await app.query('process', null)).toEqual([99, 2])

    const shown: unknown[] = []
    const lazyOpen = open(TRUST)
    const run = await compareLazyEager({
      eager: open(EXECUTE),
      lazy: async store => {
        const replica = await lazyOpen(store)
        shown.push(await replica.query('process', null))
        return replica
      },
      budget: { instantiations: 0, executedSteps: 0 },
      stores: { eager: new MemoryBytesStore(), lazy: new MemoryBytesStore() },
    })
    // Before it is forced the lazy replica shows what the claims say, and says it took them on trust
    expect(shown[0]).toEqual([99, 2])
    expect(run.lazyAttestation).toMatchObject({ claimed: 2, executed: 0 })
    expect(run.overBudget).toEqual({})
    expect(run.forced).toEqual({ verified: 2, overturned: 1 })
    expect(run.mismatch).toBeNull()
    expect(JSON.parse(run.lazy.domains['os']!)).toMatchObject({ topics: [['process', expect.any(String), [1, 2]]] })
  }, 60_000)
})
