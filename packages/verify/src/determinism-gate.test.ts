import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import {
  ContentAddressedStore,
  decodeVerifyResultNode,
  MemoryBytesStore,
  putDerivationNode,
  putPackageDag,
  putTreeDag,
} from '@chronolog/records'
import { derivationInputs, evaluateDerivation, QuickJsSandbox } from '@chronolog/materializer'
import {
  createTlaTsDerivationRunner,
  loadPinnedTlaTsDescriptor,
  runTlaCheck,
} from './tla.js'
import { verifyReducerPackage } from './reducer.js'
import { epochKeyCommitment } from '@chronolog/crypto'

const BOUNDED_COUNTER_TLA = `---- MODULE BoundedCounter ----
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x < 10 /\\ x' = x + 1
Safe == x <= 10
====
`
const BOUNDED_COUNTER_CFG = `INIT Init
NEXT Next
INVARIANT Safe
CHECK_DEADLOCK FALSE
`

describe('Phase 0.5 — Cross-Runtime Determinism Gate', () => {
  it('chronolog-prop-qjs enforces custom invariants, catches violations with counterexample, and stays byte-identical', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const goodReducer = await putPackageDag(cas, {
      name: 'wallet-good',
      files: {
        'index.js': utf8(`
export default {
  reduce(state, tx) {
    const bal = typeof state === 'number' ? state : 0;
    const d = tx.payload && typeof tx.payload.delta === 'number' ? Math.trunc(tx.payload.delta) : 0;
    if (bal + d < 0) return { ok: false, code: 'overdraft' };
    return { ok: true, state: bal + d };
  }
};
`),
      },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    const buggyReducer = await putPackageDag(cas, {
      name: 'wallet-buggy',
      files: {
        'index.js': utf8(`
export default {
  reduce(state, tx) {
    const bal = typeof state === 'number' ? state : 0;
    const d = tx.payload && typeof tx.payload.delta === 'number' ? Math.trunc(tx.payload.delta) : 0;
    return { ok: true, state: bal + d };
  }
};
`),
      },
      exports: { '.': 'index.js' },
      builtins: [],
    })
    const suite = await putPackageDag(cas, {
      name: 'wallet-suite',
      files: {
        'index.js': utf8(`
export default {
  initialState() { return 5; },
  generateInput(rng) { return { delta: Math.floor(rng() * 21) - 12 }; },
  invariants: {
    noOverdraft(_before, after) { return typeof after === 'number' && after >= 0; }
  }
};
`),
      },
      exports: { '.': 'index.js' },
      builtins: [],
    })

    const pass1 = await verifyReducerPackage({ cas, targetRef: goodReducer.ref, suiteRef: suite.ref, seeds: [1, 2], runsPerSeed: 8, maxSteps: 6 })
    const pass2 = await verifyReducerPackage({ cas, targetRef: goodReducer.ref, suiteRef: suite.ref, seeds: [1, 2], runsPerSeed: 8, maxSteps: 6 })
    expect(pass1.result.verdict).toBe('passed-bounded')
    expect(pass1.outputRef).toBe(pass2.outputRef)
    expect(pass1.result.obligations.find(o => o.name === 'noOverdraft')?.status).toBe('passed-bounded')

    const fail = await verifyReducerPackage({ cas, targetRef: buggyReducer.ref, suiteRef: suite.ref, seeds: [1, 2], runsPerSeed: 8, maxSteps: 6 })
    expect(fail.result.verdict).toBe('refuted')
    expect(fail.result.reason).toBe('invariant_failed:noOverdraft')
    expect(fail.result.counterexampleRef).not.toBeNull()
  })

  it('tla-ts derivation runner is byte-identical, marks budget exhaustion inconclusive, and preserves salted privacy', async () => {
    const desc = await loadPinnedTlaTsDescriptor()
    const runner = createTlaTsDerivationRunner()
    const casA = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const casB = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const sandbox = new QuickJsSandbox()

    try {
      const treeA = await putTreeDag(casA, { 'BoundedCounter.tla': BOUNDED_COUNTER_TLA, 'BoundedCounter.cfg': BOUNDED_COUNTER_CFG })
      const treeB = await putTreeDag(casB, { 'BoundedCounter.tla': BOUNDED_COUNTER_TLA, 'BoundedCounter.cfg': BOUNDED_COUNTER_CFG })

      const drvA = await putDerivationNode(casA, {
        format: 'chronolog-drv/v2',
        profile: 'wasi-cas-v1',
        fn: desc.ref,
        inputs: [{ name: 'spec', ref: treeA.ref }],
        params: { mode: 'check', mainModule: 'BoundedCounter.tla', configFile: 'BoundedCounter.cfg', maxStates: 100, maxDepth: 20, obligations: ['Safe'] },
        limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1_000_000 },
        verifiable: true,
      })
      const drvB = await putDerivationNode(casB, {
        format: 'chronolog-drv/v2',
        profile: 'wasi-cas-v1',
        fn: desc.ref,
        inputs: [{ name: 'spec', ref: treeB.ref }],
        params: { mode: 'check', mainModule: 'BoundedCounter.tla', configFile: 'BoundedCounter.cfg', maxStates: 100, maxDepth: 20, obligations: ['Safe'] },
        limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1_000_000 },
        verifiable: true,
      })

      const evA = await evaluateDerivation({ drvRefOrHash: drvA.ref, cas: casA, sandbox, runners: { 'wasi-cas-v1': { [desc.ref]: runner } } })
      const evB = await evaluateDerivation({ drvRefOrHash: drvB.ref, cas: casB, sandbox, runners: { 'wasi-cas-v1': { [desc.ref]: runner } } })
      expect(evA.drvRef).toBe(evB.drvRef)
      expect(evA.outputRef).toBe(evB.outputRef)
      const resA = decodeVerifyResultNode((await casA.get(evA.outputHash, 'public'))!.bytes)
      expect(resA.verdict).toBe('proved')
      expect(resA.obligations).toEqual([{ name: 'Safe', status: 'proved' }])

      // Budget exhaustion MUST return 'inconclusive' (never 'proved')!
      const bounded = await runTlaCheck({ source: BOUNDED_COUNTER_TLA, config: BOUNDED_COUNTER_CFG, maxStates: 3, maxDepth: 3 })
      expect(bounded.verdict).toBe('inconclusive')
      expect(['max_states_exceeded', 'max_depth_exceeded']).toContain(bounded.reason)

      // Salted private spec input: output records only `salted:sha256-...` and `counterexampleRef: null`!
      const epochKey = new Uint8Array(32).fill(7)
      const privTree = await putTreeDag(casA, { 'BoundedCounter.tla': BOUNDED_COUNTER_TLA, 'BoundedCounter.cfg': BOUNDED_COUNTER_CFG }, 'private')
      const saltedInputs = await derivationInputs([{ name: 'spec', ref: privTree.ref, private: { group: 'default', epoch: epochKeyCommitment(epochKey), epochKey } }])
      const drvPriv = await putDerivationNode(casA, {
        format: 'chronolog-drv/v2',
        profile: 'wasi-cas-v1',
        fn: desc.ref,
        inputs: saltedInputs,
        params: { mode: 'check', mainModule: 'BoundedCounter.tla', configFile: 'BoundedCounter.cfg', maxStates: 100, maxDepth: 20, obligations: ['Safe'] },
        limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1_000_000 },
        verifiable: true,
      }, 'public')
      const evPriv = await evaluateDerivation({
        drvRefOrHash: drvPriv.ref,
        cas: casA,
        sandbox,
        partition: 'public',
        runners: { 'wasi-cas-v1': { [desc.ref]: runner } },
        saltKeys: (g, e) => g === 'default' && e === epochKeyCommitment(epochKey) ? epochKey : null,
      })
      const resPriv = decodeVerifyResultNode((await casA.get(evPriv.outputHash, 'public'))!.bytes)
      expect(resPriv.verdict).toBe('proved')
      expect(resPriv.specRef.startsWith('salted:sha256-')).toBe(true)
      expect(resPriv.counterexampleRef).toBeNull()
    } finally {
      sandbox.dispose()
    }
  })
})
