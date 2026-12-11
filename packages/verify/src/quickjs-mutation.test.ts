import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, parseCasRef, putPackageDag } from '@chronolog/records'
import { verifyReducerPackage } from './reducer.js'

// Run the packaged property engine in the actual QuickJS sandbox. Each run
// makes one accepted change, a deliberate rejection, then a second change.
async function check(invariant: string) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const pack = (name: string, source: string) => putPackageDag(cas, {
    name, exports: { '.': 'index.js' }, builtins: [], files: { 'index.js': utf8(source) },
  })
  const target = await pack('counter', `export default {
    reduce(state, tx, ctx) {
      if (tx.payload.step === 1) ctx.reject('paused');
      return { ok: true, state: state + 1 };
    }
  };`)
  const suite = await pack('counter-suite', `export default {
    generateInput(_rng, _state, step) { return { step }; },
    invariants: { transition: ${invariant} }
  };`)
  const { result } = await verifyReducerPackage({
    cas, targetRef: target.ref, suiteRef: suite.ref, initialStates: [0, 10], seeds: [71], runsPerSeed: 2, maxSteps: 3,
  })
  return { cas, result }
}

describe('QuickJS property replay and evidence', () => {
  it('preserves the last accepted state across a deliberate rejection', async () => {
    const { result } = await check(`(before, after, input, result) => input.step === 1
      ? !result.ok && result.code === 'paused' && before === after
      : result.ok && after === before + 1`)
    expect(result.verdict).toBe('passed-bounded')
    expect(result.scope.coverage).toMatchObject({ accepted: 4, rejected: 2 })
    expect(result.counterexampleRef).toBeNull()
  })

  it('records the exact failing input and coordinates on the last step of the last run', async () => {
    const { cas, result } = await check('(_before, after) => after < 12')
    expect(result).toMatchObject({ verdict: 'refuted', reason: 'invariant_failed:transition' })
    expect(result.counterexampleRef).not.toBeNull()
    const evidence = await cas.get(parseCasRef(result.counterexampleRef!), 'public')
    expect(evidence).not.toBeNull()
    expect(JSON.parse(new TextDecoder().decode(evidence!.bytes))).toEqual({
      reason: 'invariant_failed:transition', seed: 71, run: 1, step: 2, payload: { step: 2 },
    })
  })

  it('requires a literal true verdict for an invariant to pass', async () => {
    const { result } = await check("() => 'false'")
    expect(result).toMatchObject({ verdict: 'refuted', reason: 'invariant_failed:transition' })
    expect(result.obligations).toContainEqual({ name: 'transition', status: 'failed' })
    expect(result.obligations.filter(item => item.status === 'passed-bounded')).toEqual([])
  })
})
