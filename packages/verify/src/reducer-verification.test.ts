import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, putPackageDag } from '@chronolog/records'
import { verifyReducerEquivalence, verifyReducerInvariants, verifyReducerPackage, verifyUpgradeCompatibility } from './reducer.js'

const options = {
  initialState: { n: 0 },
  // Generate fresh objects so a mutant cannot contaminate a later property.
  inputArbitrary: fc.record({ delta: fc.constant(1) }),
  numRuns: 12,
  seed: 71,
}
const counter = {
  reduce(state: { n: number }, input: { delta: number }) {
    return { ok: true as const, state: { n: state.n + input.delta } }
  },
}

describe('independent property checks', () => {
  it.each([0, -1, 1.5, NaN])('rejects empty or invalid run budgets (%s)', async numRuns => {
    const empty = { ...options, numRuns, invariants: {} }
    await expect(verifyReducerInvariants(counter, empty)).rejects.toThrow('numRuns')
    await expect(verifyReducerEquivalence(counter, counter, empty)).rejects.toThrow('numRuns')
    await expect(verifyUpgradeCompatibility(counter, counter, empty)).rejects.toThrow('numRuns')
    await expect(verifyReducerEquivalence(counter, counter, { ...options, maxCommands: numRuns })).rejects.toThrow('maxCommands')
  })

  it('requires at least one post-upgrade obligation even with a valid budget', async () => {
    await expect(verifyUpgradeCompatibility(counter, counter, { ...options, invariants: {} })).rejects.toThrow('invariant')
  })

  it('isolates invariant observers from each other and subsequent transitions', async () => {
    await expect(verifyReducerInvariants(counter, { ...options, invariants: {
      first: (before, after, input) => { before.n = -1; after.n = -2; input.delta = -3; return true },
      second: (before, after, input) => before.n >= 0 && after.n === before.n + 1 && input.delta === 1,
    } })).resolves.toBeUndefined()
    expect(options.initialState.n).toBe(0)
  })

  it('checks both accepted and rejected transitions against the original state', async () => {
    const refused = { reduce(state: { n: number }) {
      state.n++
      return { ok: false as const, code: 'refused' }
    } }
    await verifyReducerInvariants(refused, { ...options, invariants: {
      rollback: (before, after, _, accepted) => !accepted && before.n === 0 && after.n === 0,
    } })
    for (const reducer of [counter, refused]) {
      await expect(verifyReducerInvariants(reducer, { ...options, invariants: {
        broken: () => false,
      } })).rejects.toThrow(/Property failed/u)
    }
  })

  it('compares independent inputs even when the first implementation mutates its argument', async () => {
    await verifyReducerEquivalence(counter, counter, options)
    const wrong = { reduce(state: { n: number }, input: { delta: number }) {
      input.delta++
      return counter.reduce(state, input)
    } }
    await expect(verifyReducerEquivalence(wrong, counter, options)).rejects.toThrow(/Property failed/u)
  })

  it('snapshots reused results before replay and checks the actual pre-upgrade state', async () => {
    const shared = { ok: true as const, state: { n: 0 } }
    const changing = { reduce() { shared.state.n++; return shared } }
    await expect(verifyReducerInvariants(changing, { ...options, invariants: {} })).rejects.toThrow(/Property failed/u)
    const rejected = { reduce(state: { n: number }) {
      state.n = -1
      return { ok: false as const, code: 'refused' }
    } }
    await verifyUpgradeCompatibility(rejected, counter, { ...options, invariants: {
      clean: (before, after) => before.n >= 0 && after.n === before.n + 1,
    } })
    const broken = { reduce(state: { n: number }) {
      state.n++
      return { ok: true as const, state }
    } }
    await expect(verifyUpgradeCompatibility(counter, broken, { ...options, invariants: {
      unchanged: (before, after) => before.n === after.n,
    } })).rejects.toThrow(/Property failed/u)
  })

  it('refutes aliased QuickJS results and never credits obligations skipped on failure', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const target = await putPackageDag(cas, {
      name: 'reused-response', exports: { '.': 'index.js' }, builtins: [],
      files: { 'index.js': utf8(`const result = { ok: true, state: 0 };
        export default { reduce() { result.state++; return result; } };`) },
    })
    const result = (await verifyReducerPackage({ cas, targetRef: target.ref, seeds: [7], runsPerSeed: 1, maxSteps: 1 })).result
    expect(result).toMatchObject({ verdict: 'refuted', reason: 'nondeterministic_reduce' })
    expect(result.counterexampleRef).not.toBeNull()
    expect(result.obligations).toContainEqual({ name: 'determinism', status: 'failed' })
    expect(result.obligations.some(o => o.status === 'passed-bounded')).toBe(false)
  })
})
