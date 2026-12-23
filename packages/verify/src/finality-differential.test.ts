import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { bytesToHex, sha256Sync, type PrincipalId } from '@chronolog/canonical'
import { JetRegistry } from '@chronolog/kernel'
import { callPinnedWasm, compilePinnedWasm } from '@chronolog/materializer/pinned-wasm'
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { decodeVerifierOutput, encodeVerifierCall, encodeVerifierOutput, type VerifierHeldFact } from '../../peer-session/src/finality-call.js'
import {
  ANCHOR_QUORUM_JET, ANCHOR_QUORUM_PROGRAM, anchorQuorumJetCall, decodeAnchorQuorumState, encodeAnchorContext, encodeAnchorEvidence, encodeAnchorQuorumState,
  type AnchorQuorumCallContext,
} from '../../peer-session/src/finality-anchor-quorum.js'
import { FinalityRuntime, VERIFIER_MEMORY_BYTES, type BindingSegmentInput, type VerifierJet } from '../../peer-session/src/finality-runtime.js'
import type { AnchorEvidence, SignerSegment } from '../../peer-session/src/log-anchors.js'

/**
 * The anchor-quorum verifier two ways (docs/SOVEREIGN_DOMAINS.md §3, Jets): the pinned wasm program
 * (rust/finality-verifiers) against its jet (`decideDomain`), call for call, over random statement
 * books, held-fact sets, signer segments, signer weights, declared equivocators, genesis times,
 * late injections, hidden times and forks. Both must answer the same
 * bytes: the same decision and the same verifier state.
 */

const wasm = readFileSync(resolve(import.meta.dirname, '../../peer-session/wasm/finality-anchor-quorum.wasm'))
const program = compilePinnedWasm(ANCHOR_QUORUM_PROGRAM.ref, wasm, { memoryMaxBytes: VERIFIER_MEMORY_BYTES, exports: ['verify_finality'], forbidFloats: true })
const hex = (tag: string, n: number) => bytesToHex(sha256Sync(new TextEncoder().encode(`${tag}:${n}`)))
const factId = (n: number) => hex('fact', n)
const envelopeId = (n: number) => hex('envelope', n)
const signerId = (n: number) => hex('signer', n) as PrincipalId

type Step =
  | { readonly kind: 'statement'; readonly signer: number; readonly gap: number; readonly honest: boolean; readonly covers: readonly (readonly [fact: number, time: 'own' | 'null' | 'other', envelope: boolean])[] }
  | { readonly kind: 'fork'; readonly signer: number; readonly back: number }
  | { readonly kind: 'hold'; readonly fact: number }
  | { readonly kind: 'evaluate' }

interface Scenario {
  readonly signers: number
  /** Each signer's weight (by index), or null: 1 each. */
  readonly weights: readonly number[] | null
  readonly quorum: AnchorQuorumCallContext['quorum']
  readonly slackMs: number
  /** Second signer segment: from this time, the signers in `mask`. */
  readonly rotation: { readonly at: number; readonly mask: number } | null
  readonly knownThrough: number
  readonly ceiling: number
  readonly selfDetermined: boolean
  readonly floor: number | null
  readonly equivocators: number | null
  readonly genesisMs: number | null
  readonly times: readonly number[]
  readonly steps: readonly Step[]
  /** Decide on every evidence item, or only on a batch's last. */
  readonly decideEach: boolean
}

const FACTS = 8
const scenario: fc.Arbitrary<Scenario> = fc.record({
  signers: fc.integer({ min: 1, max: 5 }),
  // Mostly small weights, now and then one past 2^32 (the ABI's u64)
  weights: fc.option(fc.array(fc.oneof({ weight: 6, arbitrary: fc.integer({ min: 1, max: 5 }) }, { weight: 1, arbitrary: fc.constantFrom(2 ** 33, 2 ** 40 + 1) }), { minLength: 6, maxLength: 6 }), { nil: null }),
  quorum: fc.oneof(fc.constantFrom('majority' as const, 'all' as const, 'any' as const), fc.integer({ min: 1, max: 5 }), fc.integer({ min: 6, max: 30 }), fc.constant(2 ** 34)),
  slackMs: fc.constantFrom(0, 3, 10, 25, 40),
  rotation: fc.option(fc.record({ at: fc.integer({ min: 0, max: 60 }), mask: fc.integer({ min: 1, max: 31 }) }), { nil: null }),
  knownThrough: fc.oneof(fc.constant(Number.POSITIVE_INFINITY), fc.integer({ min: 0, max: 80 })),
  ceiling: fc.oneof(fc.constant(Number.POSITIVE_INFINITY), fc.integer({ min: 0, max: 80 })),
  selfDetermined: fc.boolean(),
  floor: fc.option(fc.integer({ min: 0, max: 30 }), { nil: null }),
  equivocators: fc.option(fc.oneof(fc.integer({ min: 0, max: 3 }), fc.integer({ min: 4, max: 12 }), fc.constant(2 ** 35)), { nil: null }),
  genesisMs: fc.option(fc.integer({ min: 0, max: 30 }), { nil: null }),
  times: fc.array(fc.integer({ min: 0, max: 60 }), { minLength: FACTS, maxLength: FACTS }),
  steps: fc.array(fc.oneof(
    { weight: 8, arbitrary: fc.record({
      kind: fc.constant('statement' as const), honest: fc.boolean(), signer: fc.integer({ min: 0, max: 5 }), gap: fc.oneof(fc.integer({ min: 0, max: 6 }), fc.integer({ min: 0, max: 30 })),
      covers: fc.array(fc.tuple(fc.integer({ min: 0, max: FACTS + 2 }), fc.constantFrom('own' as const, 'own' as const, 'own' as const, 'null' as const, 'other' as const), fc.boolean()), { maxLength: 6 }),
    }) },
    { weight: 1, arbitrary: fc.record({ kind: fc.constant('fork' as const), signer: fc.integer({ min: 0, max: 4 }), back: fc.integer({ min: 0, max: 3 }) }) },
    { weight: 3, arbitrary: fc.record({ kind: fc.constant('hold' as const), fact: fc.integer({ min: 0, max: FACTS - 1 }) }) },
    { weight: 2, arbitrary: fc.constant({ kind: 'evaluate' as const }) },
  ), { minLength: 1, maxLength: 32 }),
  decideEach: fc.boolean(),
})

/** What the calls decided, across scenarios (so the agreement is not over empty answers). */
const seen = { accepted: 0, refused: 0, cuts: 0 }

/** Run a scenario through both paths; returns how many calls agreed, or throws at the first mismatch. */
function differential(s: Scenario, jetCall = anchorQuorumJetCall): number {
  const signers = Array.from({ length: s.signers }, (_, i) => signerId(i)).sort()
  const weightOf = new Map(Array.from({ length: s.signers }, (_, i) => [signerId(i), s.weights?.[i] ?? 1]))
  const segment = (from: number, list: readonly PrincipalId[]): SignerSegment => (s.weights === null ? { from, signers: list } : { from, signers: list, weights: list.map(x => weightOf.get(x)!) })
  const segments = [segment(Number.NEGATIVE_INFINITY, signers)]
  if (s.rotation !== null) segments.push(segment(s.rotation.at, signers.filter((_, i) => (s.rotation!.mask >> i) & 1)))
  const context: AnchorQuorumCallContext = {
    quorum: s.quorum, equivocators: s.equivocators, slackMs: s.slackMs, segments, signersKnownThrough: s.knownThrough, selfDetermined: s.selfDetermined,
    ...(s.floor !== null ? { floor: s.floor } : {}), ...(s.genesisMs !== null ? { genesisMs: s.genesisMs } : {}),
  }
  const contextBytes = encodeAnchorContext(context)
  const chains = new Map<number, { seq: number; at: number }>()
  const held = new Map<number, VerifierHeldFact>()
  const decided = new Set<string>()
  let state: Uint8Array = new Uint8Array()
  let calls = 0
  const call = (evidence: AnchorEvidence | null, decide: boolean) => {
    const heldList = [...held.values()]
    const proposal = heldList.map(f => f.id).filter(id => !decided.has(id)).sort()
    const input = encodeVerifierCall({ state, evidence: evidence === null ? null : encodeAnchorEvidence(evidence), decide, context: contextBytes, ceiling: s.ceiling, held: heldList, proposal })
    const out = callPinnedWasm(program, 'verify_finality', input, { kind: 'verifier', maxInstructions: 200_000_000, result: 'bytes', maxOutputBytes: 1 << 24 })
    if (!out.ok) throw new Error(`program decided nothing: ${out.reason}`)
    const jet = jetCall({ state: decodeAnchorQuorumState(state), evidence, decide, context, ceiling: s.ceiling, held: heldList, proposal })
    const jetBytes = encodeVerifierOutput({ state: encodeAnchorQuorumState(jet.state), decision: jet.decision })
    const wasmBytes = out.result as Uint8Array
    if (bytesToHex(jetBytes) !== bytesToHex(wasmBytes)) {
      const w = decodeVerifierOutput(wasmBytes)
      throw new Error(`call ${calls}: jet ${JSON.stringify({ ...jet.decision, extra: undefined })} != program ${JSON.stringify({ ...w.decision, extra: undefined })}, states ${bytesToHex(encodeAnchorQuorumState(jet.state)) === bytesToHex(w.state) ? 'equal' : 'differ'}`)
    }
    const decoded = decodeVerifierOutput(wasmBytes)
    if (decoded.decision !== null) {
      seen.accepted += decoded.decision.accepted.length
      seen.refused += decoded.decision.refused.length
      if (decoded.decision.finalThroughMs !== null) seen.cuts++
    }
    state = decoded.state
    for (const id of [...(decoded.decision?.accepted ?? []), ...(decoded.decision?.refused ?? [])]) decided.add(id)
    calls++
  }
  const batch: AnchorEvidence[] = []
  const flush = () => {
    if (batch.length === 0) { call(null, true); return }
    batch.forEach((e, i) => call(e, s.decideEach || i === batch.length - 1))
    batch.length = 0
  }
  for (const step of s.steps) {
    if (step.kind === 'statement') {
      // Mostly the scenario's signers; now and then one outside every segment
      const who = step.gap % 7 === 0 ? step.signer : step.signer % s.signers
      const c = chains.get(who) ?? { seq: 0, at: 0 }
      const at = c.at + step.gap
      // Late injections: an id listed with an old time long after its window, ids never held, wrong times, envelope ids
      const covers = new Map<string, number | null>()
      // An honest signer lists every fact it holds (here: the replica's)
      if (step.honest) for (const f of held.values()) for (const id of f.aliases) covers.set(id, f.t)
      for (const [f, time, envelope] of step.covers) {
        const id = envelope ? envelopeId(f) : factId(f)
        const t = s.times[f % FACTS]!
        covers.set(id, time === 'null' ? null : time === 'own' ? t : t + 1)
      }
      batch.push({ kind: 'statement', signer: signerId(who), seq: c.seq, atMs: at, covers: [...covers].sort((a, b) => (a[0] < b[0] ? -1 : 1)) })
      chains.set(who, { seq: c.seq + 1, at })
    } else if (step.kind === 'fork') {
      const c = chains.get(step.signer)
      if (c !== undefined && c.seq > 0) batch.push({ kind: 'fork', signer: signerId(step.signer), seq: Math.max(0, c.seq - 1 - step.back) })
    } else if (step.kind === 'hold') {
      flush()
      const t = s.times[step.fact]!
      held.set(step.fact, { id: factId(step.fact), t, aliases: step.fact % 3 === 0 ? [factId(step.fact), envelopeId(step.fact)].sort() : [factId(step.fact)] })
      call(null, true)
    } else {
      flush()
    }
  }
  flush()
  return calls
}

describe('anchor-quorum: the pinned program against its jet', () => {
  it('agree decision for decision and byte for byte on the verifier state', () => {
    let calls = 0
    const run = fc.check(fc.property(scenario, s => { calls += differential(s) }), { numRuns: 1000, seed: 0x5eed_f1a1 })
    // The first mismatching call, its scenario shrunk, and the seed to replay it
    expect(run.failed ? `seed ${run.seed} path ${run.counterexamplePath}: ${String(run.errorInstance)}\n${fc.stringify(run.counterexample)}` : null).toBeNull()
    // Thousands of calls, not a vacuous pass
    expect(calls).toBeGreaterThan(5_000)
    expect(seen.accepted).toBeGreaterThan(100)
    expect(seen.refused).toBeGreaterThan(50)
    expect(seen.cuts).toBeGreaterThan(1_000)
  })

  it('catch a jet that differs: a decision on one fact more is a mismatch', () => {
    const wrong: typeof anchorQuorumJetCall = c => {
      const r = anchorQuorumJetCall(c)
      if (r.decision === null || c.proposal.length === 0) return r
      return { ...r, decision: { ...r.decision, accepted: [...new Set([...r.decision.accepted, c.proposal[0]!])].sort(), refused: r.decision.refused.filter(id => id !== c.proposal[0]) } }
    }
    const caught = fc.sample(scenario, { numRuns: 50, seed: 7 }).filter(s => {
      try { differential(s, wrong); return false } catch (err) { return /jet .* != program/u.test(String(err)) }
    })
    expect(caught.length).toBeGreaterThan(10)
  })

  it("the registry's audit sampling runs the program beside the jet and quarantines a divergent jet", () => {
    const registry = new JetRegistry({ auditSampleRate: 1 })
    const divergent: VerifierJet = {
      ...(ANCHOR_QUORUM_JET as unknown as VerifierJet),
      jetId: 'test/divergent-anchor-quorum',
      invoke: (call, ctx) => {
        const out = (ANCHOR_QUORUM_JET as unknown as VerifierJet).invoke(call, ctx) as Extract<ReturnType<VerifierJet['invoke']>, { readonly value: unknown }>
        const d = out.value.decision
        return d === null || d.finalThroughMs === null ? out : { ...out, value: { ...out.value, decision: { ...d, finalThroughMs: d.finalThroughMs - 1 } } }
      },
    }
    registry.register(divergent)
    const runtime = new FinalityRuntime({ jets: registry, programBytes: new Map([[ANCHOR_QUORUM_PROGRAM.ref, wasm]]) })
    const a = signerId(0)
    const binding: BindingSegmentInput = {
      from: Number.NEGATIVE_INFINITY, bindingRef: hex('binding', 0), program: ANCHOR_QUORUM_PROGRAM,
      context: () => ({ quorum: 1, equivocators: null, slackMs: 10, segments: [{ from: Number.NEGATIVE_INFINITY, signers: [a] }], signersKnownThrough: Number.POSITIVE_INFINITY, selfDetermined: false }),
    }
    const held = [{ id: factId(1), t: 5, aliases: [factId(1)] }]
    const evidence: AnchorEvidence[] = [
      { kind: 'statement', signer: a, seq: 0, atMs: 6, covers: [[factId(1), 5]] },
      { kind: 'statement', signer: a, seq: 1, atMs: 100, covers: [] },
    ]
    runtime.evaluate('notes', { held, bindings: [binding], ceiling: Number.POSITIVE_INFINITY, seed: () => evidence })
    // The jet said 89, the program 90: the program's answer stands and the jet is quarantined
    expect(runtime.record('notes').finalThroughMs).toBe(90)
    expect(registry.isQuarantined('test/divergent-anchor-quorum')).toBe(true)
    expect(registry.diagnostics().divergences[0]).toMatchObject({ jetId: 'test/divergent-anchor-quorum', programHash: ANCHOR_QUORUM_JET.programHash, profileId: 'finality-verifier-v1' })
    expect(registry.diagnostics().audits).toBeGreaterThan(0)
    // Quarantined: later calls run in the sandbox and answer the same as before
    runtime.evidence('notes', { kind: 'statement', signer: a, seq: 2, atMs: 200, covers: [] })
    runtime.evaluate('notes', { held, bindings: [binding], ceiling: Number.POSITIVE_INFINITY, seed: () => [] })
    expect(runtime.record('notes').finalThroughMs).toBe(190)
    expect(registry.resolve(ANCHOR_QUORUM_JET.programHash, { profileId: 'finality-verifier-v1' })).toBeNull()
  })
})
