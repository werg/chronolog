import { describe, expect, it } from 'vitest'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { derivationInputs, evaluateDerivation } from '@chronolog/materializer'
import {
  ContentAddressedStore,
  MemoryBytesStore,
  decodeVerifyResultNode,
  parseCasRef,
  putDerivationNode,
  putTraceNode,
  putTreeDag,
} from '@chronolog/records'
import {
  createTlaTsDerivationRunner,
  loadPinnedTlaTsDescriptor,
  parseTlaCfgCheckedObligations,
  runTlaCheck,
  runTlaProve,
  runTlaTraceValidation,
  TraceRecorder,
} from './tla.js'
import { epochKeyCommitment } from '@chronolog/crypto'

const source = `---- MODULE Counter ----
EXTENDS Naturals
VARIABLE x
Init == x = 0
Next == x < 3 /\\ x' = x + 1
Bound == x <= 3
Never == x < 0
Static == TRUE
Progress == <>(x = 3)
====
`
const config = 'INIT Init\nNEXT Next\nINVARIANT Bound\nCHECK_DEADLOCK FALSE\n'

async function derive(cfg: string, params: Record<string, JsonValue>) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const { ref } = await putTreeDag(cas, { 'Counter.tla': source, 'Counter.cfg': cfg })
  const desc = await loadPinnedTlaTsDescriptor()
  const result = await createTlaTsDerivationRunner()({
    format: 'chronolog-drv/v2',
    profile: 'wasi-cas-v1',
    fn: desc.ref,
    inputs: [{ name: 'spec', ref }],
    params,
    limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1_000_000 },
    verifiable: true,
  }, { spec: ref }, cas, 'public')
  return decodeVerifyResultNode((await cas.get(parseCasRef(result), 'public'))!.bytes)
}

describe('TLA+ verifier evidence', () => {
  it('binds scope to the actual checker configuration and ignores nested comments', async () => {
    const cfg = config + '(* disabled (* nested *) INVARIANT Never *)\n'
    expect([...parseTlaCfgCheckedObligations(cfg).invariants]).toEqual(['Bound'])
    const result = await derive(cfg, { obligations: ['Bound', 'Never'] })
    expect(result.scope).toMatchObject({ checkDeadlock: false, configSha256: bytesToHex(sha256Sync(utf8(cfg))) })
    expect(result.verdict).toBe('inconclusive')
    expect(result.obligations).toEqual([{ name: 'Bound', status: 'proved' }, { name: 'Never', status: 'inconclusive' }])
  })

  it('checks deadlocks by default and records a requested opt-out', async () => {
    const cfg = 'INIT Init\nNEXT Next\nINVARIANT Bound\n'
    expect(await derive(cfg, {})).toMatchObject({ verdict: 'refuted', reason: 'deadlock', scope: { checkDeadlock: true } })
    expect(await derive(cfg, { checkDeadlock: false })).toMatchObject({ verdict: 'proved', scope: { checkDeadlock: false } })
    expect(await derive(cfg + 'CHECK_DEADLOCK TRUE\n', { checkDeadlock: false }))
      .toMatchObject({ verdict: 'refuted', scope: { checkDeadlock: true } })
    expect(await derive(cfg + '(* CHECK_DEADLOCK TRUE *)\n', { checkDeadlock: false }))
      .toMatchObject({ verdict: 'proved', scope: { checkDeadlock: false } })
  })

  it('never credits disabled liveness to named or implicit obligations', async () => {
    const cfg = config + 'PROPERTY Progress\n'
    const skipped = { livenessCheck: 'off' }
    expect((await derive(cfg, skipped)).verdict).toBe('inconclusive')
    expect((await derive(cfg, { ...skipped, obligations: ['Progress'] })).verdict).toBe('inconclusive')
    expect((await derive(cfg, { ...skipped, obligations: ['Bound'] })).verdict).toBe('proved')
  })

  it('rejects malformed obligation lists instead of filtering them to a passing subset', async () => {
    for (const obligations of [[], ['Bound', 1], ['Bound', ' '], 'Bound']) {
      await expect(derive(config, { obligations })).rejects.toThrow('TLA_DRV_INVALID_OBLIGATIONS')
    }
  })

  it.each([
    ['empty_state_space', source.replace('x = 0', 'x \\in {}'), config],
    ['no_active_checks', source, config.replace('INVARIANT Bound', '')],
    ['constant_level_invariant', source, config.replace('Bound', 'Static')],
  ])('rejects vacuous success for %s', async (reason, model, cfg) => {
    expect(await runTlaCheck({ source: model, config: cfg })).toMatchObject({ verdict: 'inconclusive', reason })
  })

  it.each([
    ['THEOREM T == TRUE PROOF OBVIOUS', 'proved'],
    ['THEOREM T == FALSE PROOF OBVIOUS', 'refuted'],
    ['THEOREM T == TRUE PROOF OMITTED', 'inconclusive'],
  ])('distinguishes proof verdicts for "%s"', async (body, verdict) => {
    expect((await runTlaProve({ source: `---- MODULE M ----\n${body}\n====\n` })).verdict).toBe(verdict)
  })

  it('requires the initial state and respects the trace stuttering policy', async () => {
    const options = { specModuleName: 'Counter', specSource: source, stateVars: ['x'] }
    const wrong = new TraceRecorder('counter/v1', { x: 1 })
    expect((await runTlaTraceValidation({ ...options, trace: wrong.build() })).verdict).toBe('refuted')
    const rec = new TraceRecorder('counter/v1', { x: 0 })
    rec.record('Pause', {}, { x: 0 })
    rec.record('Next', {}, { x: 1 })
    const trace = rec.build()
    expect((await runTlaTraceValidation({ ...options, trace })).verdict).toBe('proved')
    expect((await runTlaTraceValidation({ ...options, trace, allowStuttering: false })).verdict).toBe('refuted')
  })

  it('checks strict and stuttering traces from private storage', async () => {
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const spec = await putTreeDag(cas, { 'Counter.tla': source })
    const recorder = new TraceRecorder('counter-schedule/v1', { x: 0 })
    recorder.record('Pause', {}, { x: 0 })
    const trace = await putTraceNode(cas, recorder.build(), 'private')
    const epochKey = new Uint8Array(32).fill(7), key = { group: 'default', epoch: epochKeyCommitment(epochKey), epochKey }
    const inputs = await derivationInputs([
      { name: 'spec', ref: spec.ref },
      { name: 'trace', ref: trace.ref, private: key },
    ])
    const { ref } = await loadPinnedTlaTsDescriptor()
    for (const allowStuttering of [true, false]) {
      const drv = await putDerivationNode(cas, {
        format: 'chronolog-drv/v2', profile: 'wasi-cas-v1', fn: ref, inputs,
        params: { mode: 'trace', allowStuttering },
        limits: { maxMemoryBytes: 64 * 1024 * 1024, maxFuel: 1_000_000 }, verifiable: true,
      })
      const result = await evaluateDerivation({
        cas, drvRefOrHash: drv.ref, saltKeys: () => key.epochKey,
        runners: { 'wasi-cas-v1': { [ref]: createTlaTsDerivationRunner() } },
      })
      const evidence = decodeVerifyResultNode((await cas.get(result.outputHash, 'public'))!.bytes)
      expect(evidence.kind).toBe('tla-trace')
      expect(evidence.verdict).toBe(allowStuttering ? 'passed-bounded' : 'refuted')
      expect(evidence.scope.allowStuttering).toBe(allowStuttering)
      expect(evidence.counterexampleRef).toBeNull()
      expect(evidence.scope.traceRef).toMatch(/^salted:sha256-[a-f0-9]{64}$/u)
      expect(JSON.stringify(evidence)).not.toContain(trace.hash)
      expect(JSON.stringify(evidence)).not.toContain('counter-schedule')
      expect(evidence.scope.stepCount).toBeUndefined()
      expect(await cas.get(trace.hash, 'public')).toBeNull()
    }
  })
})
