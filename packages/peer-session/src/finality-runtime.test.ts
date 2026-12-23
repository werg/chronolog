import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { bytesToHex, perfCounters, sha256Sync, utf8, type PrincipalId } from '@chronolog/canonical'
import { JetRegistry, setDefaultJetRegistry, type JetDivergenceRecord } from '@chronolog/kernel'
import { describe, expect, it } from 'vitest'
import { ANCHOR_QUORUM_PROGRAM, anchorQuorumProgram, STANDARD_FINALITY_JETS } from './finality-anchor-quorum.js'
import { programRef } from './program-bodies.js'
import type { VerifierDecision } from './finality-call.js'
import { FinalityRuntime, MAX_EVIDENCE_BYTES, verifierJet, verifierProgramsSettled, type BindingSegmentInput, type VerifierJetCall, type VerifierProgram } from './finality-runtime.js'
import type { VoteEvidence } from './vote-decision.js'

/**
 * The finality verifier runtime's guard (docs/SOVEREIGN_DOMAINS.md §3, Principle 5): an adversarial
 * verifier, a scripted jet, proposes decisions that break each rule. Each is dropped and reported
 * as `FINALITY_VERIFIER_VIOLATION`, and the verifier state and decision record stay as they were;
 * the nearest decision that keeps the rule is applied.
 */

const id = (n: number) => bytesToHex(sha256Sync(utf8(`fact:${n}`)))
const fact = (n: number, t: number) => ({ id: id(n), t, aliases: [id(n)] })

interface ScriptState { absorbed: string[] }

/** A verifier program known only by its ref: no bytes (the scripted jet always answers). */
const SCRIPTED: VerifierProgram<ScriptState, string, null> = {
  name: 'scripted',
  ref: `cas:sha256-${bytesToHex(sha256Sync(utf8('scripted verifier')))}`,
  newState: () => ({ absorbed: [] }),
  encodeState: s => utf8(JSON.stringify(s)),
  decodeState: b => JSON.parse(new TextDecoder().decode(b)) as ScriptState,
  encodeEvidence: e => utf8(e),
  encodeContext: () => new Uint8Array(),
  load: () => Promise.reject(new Error('no bytes')),
}

type Script = (call: VerifierJetCall<ScriptState, string, null>) => { decision: Partial<VerifierDecision> | null; instructions?: number; unasked?: boolean }

function harness(options: { fuelBudget?: (n: number) => number } = {}) {
  let script: Script = () => ({ decision: {} })
  let undone = 0
  const registry = new JetRegistry()
  // The jet changes the state in place and hands back an undo, like the anchor-quorum jet
  registry.register(verifierJet(SCRIPTED, 'test/scripted', call => {
    const s = script(call)
    if (call.evidence !== null) call.state.absorbed.push(call.evidence)
    const undo = () => { if (call.evidence !== null) call.state.absorbed.pop(); undone++ }
    const decision = s.decision === null || (!call.decide && s.unasked !== true) ? null : { finalThroughMs: null, accepted: [], refused: [], quietAboveMs: Number.NEGATIVE_INFINITY, extra: new Uint8Array(), ...s.decision }
    return { state: call.state, decision, undo, ...(s.instructions !== undefined ? { instructions: s.instructions } : {}) }
  }))
  const runtime = new FinalityRuntime({ jets: registry, ...(options.fuelBudget ? { fuelBudget: options.fuelBudget } : {}) })
  const binding: BindingSegmentInput = { from: Number.NEGATIVE_INFINITY, bindingRef: 'b0', program: SCRIPTED, context: () => null }
  let held = [fact(1, 10), fact(2, 20)]
  const evaluate = (opts: { ceiling?: number; held?: typeof held } = {}) => {
    if (opts.held) held = opts.held
    return runtime.evaluate('d', { held, bindings: [binding], ceiling: opts.ceiling ?? Number.POSITIVE_INFINITY, seed: () => [] })
  }
  const snapshot = () => ({ record: runtime.record('d'), state: bytesToHex(runtime.verifierState('d', 0)?.bytes ?? new Uint8Array()) })
  return {
    runtime, evaluate, snapshot,
    set: (s: Script) => { script = s },
    evidence: (e: string) => runtime.evidence('d', e),
    get undone() { return undone },
    violations: () => runtime.reports().filter(r => r.code === 'FINALITY_VERIFIER_VIOLATION').map(r => r.rule),
  }
}

describe('the finality guard drops a violating decision, reports it and keeps the state', () => {
  it('cut-monotone: a cut that moves back, or goes back to none, is dropped; an equal cut applies', () => {
    const h = harness()
    h.set(() => ({ decision: { finalThroughMs: 15, accepted: [id(1)] } }))
    h.evaluate()
    const before = h.snapshot()
    expect(before.record.finalThroughMs).toBe(15)
    h.set(() => ({ decision: { finalThroughMs: 14 } }))
    h.evidence('e1')
    h.evaluate()
    expect(h.violations()).toEqual(['cut-monotone'])
    expect(h.snapshot()).toEqual(before)
    expect(h.undone).toBe(1)
    h.set(() => ({ decision: { finalThroughMs: null } }))
    h.evidence('e2')
    h.evaluate()
    expect(h.violations()).toEqual(['cut-monotone', 'cut-monotone'])
    expect(h.snapshot()).toEqual(before)
    // Nearest accepted: the same cut, with new evidence absorbed
    h.set(() => ({ decision: { finalThroughMs: 15 } }))
    h.evidence('e3')
    h.evaluate()
    expect(h.violations()).toHaveLength(2)
    expect(h.runtime.record('d').finalThroughMs).toBe(15)
    expect(h.snapshot().state).toBe(bytesToHex(utf8(JSON.stringify({ absorbed: ['e3'] }))))
  })

  it('cut-ceiling: a cut past the authority ceiling is dropped; a cut at it applies', () => {
    const h = harness()
    h.set(c => ({ decision: { finalThroughMs: c.ceiling + 1 } }))
    h.evaluate({ ceiling: 40 })
    expect(h.violations()).toEqual(['cut-ceiling'])
    expect(h.snapshot().record.finalThroughMs).toBeNull()
    h.set(c => ({ decision: { finalThroughMs: c.ceiling } }))
    h.evaluate({ ceiling: 41 })
    expect(h.violations()).toEqual(['cut-ceiling'])
    expect(h.runtime.record('d').finalThroughMs).toBe(41)
  })

  it('decided-changed: refusing an accepted fact, accepting a refused one, or both at once is dropped; restating a decision applies', () => {
    const h = harness()
    h.set(() => ({ decision: { accepted: [id(1)], refused: [id(2)] } }))
    h.evaluate()
    const before = h.snapshot()
    expect([...before.record.decisions]).toEqual([[id(1), 'accepted'], [id(2), 'refused']])
    for (const d of [{ refused: [id(1)] }, { accepted: [id(2)] }]) {
      h.set(() => ({ decision: d }))
      h.evidence('e')
      h.evaluate()
      expect(h.snapshot()).toEqual(before)
    }
    h.set(() => ({ decision: { accepted: [id(3)], refused: [id(3)] } }))
    h.evaluate({ held: [fact(1, 10), fact(2, 20), fact(3, 30)] })
    expect(h.violations()).toEqual(['decided-changed', 'decided-changed', 'decided-changed'])
    expect(h.runtime.record('d').decisions.has(id(3))).toBe(false)
    // The proposal is only the undecided facts; restating a kept decision changes nothing and applies
    h.set(c => {
      expect(c.proposal).toEqual([id(3)])
      return { decision: { accepted: [id(1), id(3)], refused: [id(2)] } }
    })
    h.evidence('e')
    h.evaluate()
    expect(h.violations()).toHaveLength(3)
    expect(h.runtime.record('d').decisions.get(id(3))).toBe('accepted')
  })

  it('not-held: deciding a fact not held is dropped; deciding a held one applies', () => {
    const h = harness()
    h.set(() => ({ decision: { accepted: [id(9)] } }))
    h.evaluate()
    h.set(() => ({ decision: { refused: [id(8)] } }))
    h.evidence('e')
    h.evaluate()
    expect(h.violations()).toEqual(['not-held', 'not-held'])
    expect(h.snapshot().record.decisions.size).toBe(0)
    expect(h.snapshot().state).toBe(bytesToHex(utf8(JSON.stringify({ absorbed: [] }))))
    h.set(() => ({ decision: { accepted: [id(2)] } }))
    h.evidence('e')
    h.evaluate()
    expect(h.violations()).toHaveLength(2)
    expect(h.runtime.record('d').decisions.get(id(2))).toBe('accepted')
  })

  it('past-ceiling: deciding a fact dated past the ceiling is dropped; deciding one at it applies', () => {
    const h = harness()
    // fact 2 (t 20) is past the authority ceiling: a rotation not final yet could govern it
    h.set(() => ({ decision: { accepted: [id(2)] } }))
    h.evaluate({ ceiling: 15 })
    h.set(() => ({ decision: { refused: [id(2)] } }))
    h.evidence('e')
    h.evaluate({ ceiling: 19 })
    expect(h.violations()).toEqual(['past-ceiling', 'past-ceiling'])
    expect(h.snapshot().record.decisions.size).toBe(0)
    h.set(() => ({ decision: { accepted: [id(2)] } }))
    h.evaluate({ ceiling: 20 })
    expect(h.violations()).toHaveLength(2)
    expect(h.runtime.record('d').decisions.get(id(2))).toBe('accepted')
  })

  it('fuel: a call over its instruction budget is dropped; one at the budget applies', () => {
    const h = harness({ fuelBudget: () => 1_000 })
    h.set(() => ({ decision: { finalThroughMs: 5 }, instructions: 1_001 }))
    h.evaluate()
    expect(h.violations()).toEqual(['fuel'])
    expect(h.snapshot().record.finalThroughMs).toBeNull()
    h.set(() => ({ decision: { finalThroughMs: 5 }, instructions: 1_000 }))
    h.evidence('e')
    h.evaluate()
    expect(h.violations()).toEqual(['fuel'])
    expect(h.runtime.record('d').finalThroughMs).toBe(5)
  })

  it('evidence-size: an item over the cap is dropped before any call; one at the cap applies', () => {
    const h = harness()
    let calls = 0
    h.set(() => { calls++; return { decision: { finalThroughMs: 7 } } })
    h.evaluate()
    calls = 0
    h.evidence('x'.repeat(MAX_EVIDENCE_BYTES + 1))
    h.evaluate()
    expect(h.violations()).toEqual(['evidence-size'])
    expect(calls).toBe(0)
    expect(h.snapshot().state).toBe(bytesToHex(utf8(JSON.stringify({ absorbed: [] }))))
    h.set(() => { calls++; return { decision: { finalThroughMs: 8 } } })
    h.evidence('y'.repeat(MAX_EVIDENCE_BYTES))
    h.evaluate()
    expect(h.violations()).toEqual(['evidence-size'])
    expect(calls).toBe(1)
    expect(h.runtime.record('d').finalThroughMs).toBe(8)
  })

  it('malformed: a decision on an absorb-only call is dropped; the decision the trial asked for applies', () => {
    const h = harness()
    const trial = () => h.runtime.evaluate('d', { held: [fact(1, 10)], bindings: [{ from: Number.NEGATIVE_INFINITY, bindingRef: 'b0', program: SCRIPTED, context: () => null }], ceiling: Number.POSITIVE_INFINITY, seed: () => [], commit: false })
    h.evaluate()
    const before = h.snapshot()
    // A trial absorbs each item without deciding, then decides once with no evidence
    h.set(c => ({ decision: { finalThroughMs: 3 }, unasked: c.evidence !== null }))
    h.evidence('a')
    trial()
    expect(h.violations()).toEqual(['malformed'])
    expect(h.snapshot()).toEqual(before)
    expect(h.runtime.commit('d', { held: [fact(1, 10)], ceiling: Number.POSITIVE_INFINITY }).finalThroughMs).toBe(3)
    h.set(() => ({ decision: { finalThroughMs: 4 } }))
    h.evidence('b')
    trial()
    expect(h.violations()).toEqual(['malformed'])
    expect(h.runtime.commit('d', { held: [fact(1, 10)], ceiling: Number.POSITIVE_INFINITY }).finalThroughMs).toBe(4)
    expect(h.snapshot().state).toBe(bytesToHex(utf8(JSON.stringify({ absorbed: ['b'] }))))
  })
})

/** The anchor-quorum program: one signer, quorum 1; fact 1 at 5 listed in time, then closed through 90. */
const wasm = readFileSync(resolve(import.meta.dirname, '../wasm/finality-anchor-quorum.wasm'))
const a = bytesToHex(sha256Sync(utf8('signer a'))) as PrincipalId
const binding: BindingSegmentInput = {
  from: Number.NEGATIVE_INFINITY, bindingRef: 'b0', program: ANCHOR_QUORUM_PROGRAM,
  context: () => ({ quorum: 1, equivocators: null, segments: [{ from: Number.NEGATIVE_INFINITY, signers: [a] }], signersKnownThrough: Number.POSITIVE_INFINITY, selfDetermined: false }),
}
const evidence: VoteEvidence[] = [
  { kind: 'vote', by: a, place: 0, at: 6, closed: Number.NEGATIVE_INFINITY, lists: [[id(1), 5]] },
  { kind: 'vote', by: a, place: 1, at: 100, closed: 90, lists: [] },
]
const input = (seed: () => readonly VoteEvidence[] = () => evidence) => ({ held: [fact(1, 5)], bindings: [binding], ceiling: Number.POSITIVE_INFINITY, seed })

describe('the standard jets: a registry of the runtime\'s own, never the shared one', () => {
  it('lists them at construction, answers from them, audits at the configured rate and reports divergences to its hook; the process default stays as it was', () => {
    const seen: JetDivergenceRecord[] = []
    const shared = new JetRegistry({ auditSampleRate: 0.5, onDivergence: d => { seen.push(d) } })
    setDefaultJetRegistry(shared)
    try {
      const runtime = new FinalityRuntime({ standardJets: STANDARD_FINALITY_JETS, programBytes: new Map([[ANCHOR_QUORUM_PROGRAM.ref, wasm]]) })
      // Before any decision: the standard set is there, and nothing was added to the default
      expect(runtime.standardJets!.list().map(j => j.programHash)).toEqual(STANDARD_FINALITY_JETS.map(j => j.programHash))
      expect(runtime.standardJets!.diagnostics().auditSampleRate).toBe(0.5)
      expect(shared.list()).toEqual([])
      runtime.evaluate('d', input())
      expect(runtime.record('d').finalThroughMs).toBe(90)
      expect(runtime.standardJets!.diagnostics().hits).toBeGreaterThan(0)
      expect(shared.list()).toEqual([])
      expect(shared.diagnostics()).toMatchObject({ hits: 0, audits: 0, divergences: [] })
      // A divergence on the runtime's registry reaches the shared registry's hook
      runtime.standardJets!.recordDivergence(STANDARD_FINALITY_JETS[0]!, 'test')
      expect(seen.map(d => d.jetId)).toEqual([STANDARD_FINALITY_JETS[0]!.jetId])
    } finally { setDefaultJetRegistry(null) }
  })

  it('two sessions sharing the process default: one deciding leaves the other\'s registered jets and counts as they were', () => {
    const shared = new JetRegistry({ auditSampleRate: 1 })
    setDefaultJetRegistry(shared)
    try {
      const options = { standardJets: STANDARD_FINALITY_JETS, programBytes: new Map([[ANCHOR_QUORUM_PROGRAM.ref, wasm]]) }
      const first = new FinalityRuntime(options)
      const second = new FinalityRuntime(options)
      const before = second.standardJets!.diagnostics()
      first.evaluate('d', input())
      first.evaluate('e', input())
      expect(first.record('d').finalThroughMs).toBe(90)
      expect(first.standardJets!.diagnostics().hits).toBeGreaterThan(0)
      // The second session's own registry and the shared one: as they were before the first decided
      expect(second.standardJets!.diagnostics()).toEqual(before)
      expect(before).toMatchObject({ hits: 0, audits: 0, divergences: [] })
      expect(before.registered.map(j => j.jetId)).toEqual(STANDARD_FINALITY_JETS.map(j => j.jetId))
      expect(shared.diagnostics()).toMatchObject({ registered: [], hits: 0, audits: 0, divergences: [] })
      // The second decides the same, counting on its own registry only
      second.evaluate('d', input())
      expect(second.record('d')).toEqual(first.record('d'))
      expect(second.standardJets!.diagnostics().hits).toBe(first.standardJets!.diagnostics().hits / 2)
    } finally { setDefaultJetRegistry(null) }
  })

  it('a jet the configured registry holds for the same program answers instead of the standard one', () => {
    let calls = 0
    const standard = STANDARD_FINALITY_JETS[0]!
    const own = new JetRegistry()
    own.register({ ...standard, jetId: 'test/own-anchor-quorum', invoke: (call: Parameters<typeof standard.invoke>[0], ctx: Parameters<typeof standard.invoke>[1]) => { calls++; return standard.invoke(call, ctx) } })
    const runtime = new FinalityRuntime({ jets: own, standardJets: STANDARD_FINALITY_JETS, programBytes: new Map([[ANCHOR_QUORUM_PROGRAM.ref, wasm]]) })
    runtime.evaluate('d', input())
    expect(runtime.record('d').finalThroughMs).toBe(90)
    expect(calls).toBeGreaterThan(0)
    expect(runtime.standardJets!.diagnostics().hits).toBe(0)
  })
})

describe('the compile: asynchronous, once per process, never in the way', () => {
  it('a first evaluation before the compile resolves decides through the jet; without a jet it waits, then the program answers the same', async () => {
    const loads = perfCounters()['programs.loads'] ?? 0
    const ready: string[] = []
    const viaJet = new FinalityRuntime({ jets: new JetRegistry(), standardJets: STANDARD_FINALITY_JETS, programBytes: new Map([[ANCHOR_QUORUM_PROGRAM.ref, wasm]]), onProgramReady: d => ready.push(d) })
    viaJet.evaluate('d', input())
    // Binding the program started its compile; the jet did not wait for it
    expect((perfCounters()['programs.loads'] ?? 0) - loads).toBe(0)
    expect(viaJet.record('d').finalThroughMs).toBe(90)
    expect([...viaJet.record('d').decisions]).toEqual([[id(1), 'accepted']])
    // No jet: the evaluation decides nothing yet and reports nothing (it is not the program's answer)
    const sandboxOnly = new FinalityRuntime({ jets: null, programBytes: new Map([[ANCHOR_QUORUM_PROGRAM.ref, wasm]]), onProgramReady: d => ready.push(d) })
    sandboxOnly.evaluate('e', input())
    expect(sandboxOnly.record('e').finalThroughMs).toBeNull()
    expect(sandboxOnly.reports()).toEqual([])
    await verifierProgramsSettled()
    expect((perfCounters()['programs.loads'] ?? 0) - loads).toBe(1)
    // Only the domain that waited is asked again
    expect(ready).toEqual(['e'])
    sandboxOnly.evaluate('e', input(() => []))
    expect(sandboxOnly.record('e').finalThroughMs).toBe(90)
    expect([...sandboxOnly.record('e').decisions]).toEqual([[id(1), 'accepted']])
    expect(sandboxOnly.verifierState('e', 0)!.root).toBe(viaJet.verifierState('d', 0)!.root)
    expect((perfCounters()['programs.loads'] ?? 0) - loads).toBe(1)
  })
})

describe('the sandbox: a program out of fuel decides nothing', () => {
  it('reports no decision and keeps the record when the budget runs out; the default budget decides', async () => {
    await verifierProgramsSettled()
    const loads = perfCounters()['programs.loads'] ?? 0
    for (const [budget, cut] of [[() => 10_000, null], [undefined, 90]] as const) {
      const runtime = new FinalityRuntime({ jets: null, programBytes: new Map([[ANCHOR_QUORUM_PROGRAM.ref, wasm]]), ...(budget ? { fuelBudget: budget } : {}) })
      runtime.evaluate('d', { held: [fact(1, 5)], bindings: [binding], ceiling: Number.POSITIVE_INFINITY, seed: () => evidence })
      expect(runtime.record('d').finalThroughMs).toBe(cut)
      expect(runtime.reports().map(r => [r.code, r.rule])).toEqual(cut === null ? [['FINALITY_VERIFIER_NO_DECISION', 'fuel'], ['FINALITY_VERIFIER_NO_DECISION', 'fuel']] : [])
    }
    // Compiled once per process, whatever the runtime
    expect((perfCounters()['programs.loads'] ?? 0) - loads).toBe(0)
  })
})

describe('a program a registry entry names: its bytes must hash to its ref', () => {
  it('a body that does not stand for the ref is reported and decides nothing; the body that does decides', async () => {
    // Another build of the same verifier (a custom section appended), so another ref
    const variant = new Uint8Array([...wasm, 0, 8, 5, ...utf8('build'), ...utf8('v2')])
    const ref = programRef(variant)
    for (const [bytes, cut] of [[new Uint8Array(wasm), null], [variant, 90]] as const) {
      const runtime = new FinalityRuntime({ jets: null })
      const program = anchorQuorumProgram('aq-2', ref, async () => bytes)
      runtime.evaluate('d', { ...input(), bindings: [{ ...binding, program }] })
      await verifierProgramsSettled()
      runtime.evaluate('d', { ...input(() => []), bindings: [{ ...binding, program }] })
      expect(runtime.record('d').finalThroughMs).toBe(cut)
      expect(runtime.reports().map(r => [r.code, r.rule, r.program, r.detail.split(':')[0]])).toEqual(
        cut === null ? [['FINALITY_PROGRAM_UNAVAILABLE', 'load', ref, 'FINALITY_PROGRAM_MISMATCH']] : [])
      // The second evaluation tried the load again (a body may arrive later)
      await verifierProgramsSettled()
    }
  })
})
