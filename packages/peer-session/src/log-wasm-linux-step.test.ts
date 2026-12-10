import { expect, it, vi } from 'vitest'
import { extractClaimAssertions } from '@chronolog/derivations'
import {
  QuickJsSandbox, WASM_LINUX_STEP_DESCRIPTOR_FORMAT, WASM_LINUX_STEP_PROFILE,
  putWasmLinuxStepDescriptor, type DerivationRunner,
} from '@chronolog/materializer'
import {
  ContentAddressedStore, MemoryBytesStore, casRef, decodeDerivationNode, parseCasRef, putPackageDag,
} from '@chronolog/records'
import { createLog, createLogIdentity, LogService, LogSession } from './log-session.js'

const REDUCER = `
import { derive } from 'chronolog:derive';
export default {
  reduce(state, tx, ctx) {
    const stateRef = state?.resultRef ?? ctx.config.seed;
    const out = derive({ fn: ctx.config.derive.descriptors[0], inputs: { state: stateRef } });
    if (out.rejected) return { ok: false, code: out.rejected };
    return { ok: true, state: out };
  },
  query(state) { return state; },
};
`

it('executes each Linux step from reducer state and replays from cold content despite signed claims', async () => {
  const sandbox = new QuickJsSandbox()
  try {
    const host = new LogService({ identity: createLogIdentity(), store: new MemoryBytesStore() })
    const owner = createLogIdentity({ accountId: 'owner' })
    const genesis = await createLog(host, { creator: owner, domains: [
      { domain: 'os', label: 'public', isDefaultDomain: true, topics: ['machine'], order: 'arrival' },
    ] })
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const seed = casRef(await cas.put(Uint8Array.of(0), [], 'public'))
    const program = casRef(await cas.put(Uint8Array.of(7), [], 'public'))
    const limits = { maxMemoryBytes: 65_536, maxFuel: 100 }
    const descriptor = await putWasmLinuxStepDescriptor(cas, {
      format: WASM_LINUX_STEP_DESCRIPTOR_FORMAT, profile: WASM_LINUX_STEP_PROFILE, program, ...limits,
    })
    const module = await putPackageDag(cas, {
      name: 'test/step', version: '1.0.0', runtime: 'esm-quickjs',
      files: { 'index.mjs': REDUCER }, exports: { '.': 'index.mjs' }, builtins: ['chronolog:derive'],
    }, 'public')
    const execute: DerivationRunner = async (drv, inputs, store, partition) => {
      expect(drv).toMatchObject({ profile: WASM_LINUX_STEP_PROFILE, fn: descriptor, params: {}, limits, verifiable: true })
      expect(partition).toBe('public')
      const old = await store.get(parseCasRef(inputs.state!), partition)
      const code = await store.get(parseCasRef(program), partition)
      return casRef(await store.put(Uint8Array.of(old!.bytes[0]! + code!.bytes[0]!), [], partition))
    }
    const run = vi.fn(execute)
    const registration = { [descriptor]: run }
    const session = { logId: genesis.logId, host, domains: genesis.domains }
    const writer = new LogSession({ ...session, identity: owner,
      modules: { cas, sandbox, derive: { policy: { mode: 'execute' }, linuxStepRunners: registration } } })
    // The host cannot change a session's execution namespace before a later binding loads.
    registration[descriptor] = vi.fn<DerivationRunner>()
    await writer.bootFromHost()
    expect((await writer.bindTopic({ domain: 'os', topic: 'machine', module: module.ref, imports: {},
      config: { seed, derive: { descriptors: [descriptor] } } })).ok).toBe(true)
    let predecessor = seed
    for (const value of [7, 14]) {
      const written = await writer.authorCommand({ domain: 'os', topic: 'machine', command: 'step', input: {}, attest: true })
      expect(written.provisionalOutcome?.status).toBe('accepted')
      expect(extractClaimAssertions(written.fact)).toMatchObject([{ kind: 'execution', runtime: WASM_LINUX_STEP_PROFILE }])
      await writer.syncWithHost()
      const out = await writer.query('os', 'machine', null) as { derivationRef: string; resultRef: string }
      const node = await cas.get(parseCasRef(out.derivationRef), 'public')
      expect(decodeDerivationNode(node!.bytes, node!.links).inputs).toEqual([{ name: 'state', ref: predecessor }])
      expect((await cas.get(parseCasRef(out.resultRef), 'public'))!.bytes).toEqual(Uint8Array.of(value))
      predecessor = out.resultRef
    }
    expect(run).toHaveBeenCalledTimes(2)
    const coldRun = vi.fn(execute)
    const cold = new LogSession({ ...session, identity: createLogIdentity({ accountId: 'reader' }),
      modules: { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox,
        derive: { policy: { mode: 'execute' }, linuxStepRunners: { [descriptor]: coldRun } } } })
    await cold.bootFromHost()
    expect(cold.interruptedFolds.size).toBe(0)
    expect(coldRun).toHaveBeenCalledTimes(2)
    expect(await cold.query('os', 'machine', null)).toEqual(await writer.query('os', 'machine', null))
    const disabled = new LogSession({ ...session, identity: createLogIdentity({ accountId: 'offline' }),
      modules: { cas: new ContentAddressedStore({ store: new MemoryBytesStore() }), sandbox } })
    await disabled.bootFromHost()
    expect(disabled.interruptedFolds.get('os')?.message).toContain('DERIVE_RUNTIME_UNAVAILABLE')
  } finally { sandbox.dispose() }
}, 30_000)
