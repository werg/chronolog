import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { bytesToHex, sha256Sync, type PrincipalId } from '@chronolog/canonical'
import { JetRegistry } from '@chronolog/kernel'
import { callPinnedWasm, compilePinnedWasm } from '@chronolog/materializer/pinned-wasm'
import fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { decodeVerifierOutput, encodeVerifierCall, encodeVerifierOutput, type VerifierHeldFact } from '../../peer-session/src/finality-call.js'
import { ANCHOR_QUORUM_JET, ANCHOR_QUORUM_PROGRAM, ANCHOR_QUORUM_PROGRAM_REF } from '../../peer-session/src/finality-anchor-quorum.js'
import { FinalityRuntime, VERIFIER_MEMORY_BYTES, type BindingSegmentInput, type VerifierJet } from '../../peer-session/src/finality-runtime.js'
import { withStops, type SignerSegment } from '../../peer-session/src/log-anchors.js'
import { decodeVoteState, encodeVoteContext, encodeVoteEvidence, encodeVoteState, voteJetCall, type VoteContext, type VoteEvidence } from '../../peer-session/src/vote-decision.js'

/**
 * The anchor-quorum verifier two ways (docs/SOVEREIGN_DOMAINS.md §3, Jets): the pinned wasm program
 * (rust/finality-verifiers) against its jet (`decideVotes`), call for call, over random votes,
 * held facts, voters by time, their weights, how many may lie, stopped voters, genesis times, late
 * listings, hidden times and forks. Both must answer the same
 * bytes: the same decision and the same verifier state.
 */

const wasm = readFileSync(process.env.VOTES_WASM ?? resolve(import.meta.dirname, '../../peer-session/wasm/finality-anchor-quorum.wasm'))
const program = compilePinnedWasm(ANCHOR_QUORUM_PROGRAM_REF, wasm, { memoryMaxBytes: VERIFIER_MEMORY_BYTES, exports: ['verify_finality'], forbidFloats: true })
const hex = (tag: string, n: number) => bytesToHex(sha256Sync(new TextEncoder().encode(`${tag}:${n}`)))
const factId = (n: number) => hex('fact', n)
/** Another copy of the entry: the votes for one say nothing of the other. */
const otherCopy = (n: number) => hex('other', n)
const signerId = (n: number) => hex('signer', n) as PrincipalId

type Step =
  | { readonly kind: 'vote'; readonly signer: number; readonly gap: number; readonly behind: number; readonly closes: boolean; readonly honest: boolean; readonly lists: readonly (readonly [fact: number, time: 'own' | 'null' | 'other', other: boolean])[] }
  | { readonly kind: 'fork'; readonly signer: number; readonly back: number }
  | { readonly kind: 'hold'; readonly fact: number }
  | { readonly kind: 'evaluate' }

interface Scenario {
  readonly signers: number
  /** Each signer's weight (by index), or null: 1 each. */
  readonly weights: readonly number[] | null
  readonly quorum: VoteContext['quorum']
  /** Second signer segment: from this time, the signers in `mask`. */
  readonly rotation: { readonly at: number; readonly mask: number } | null
  /** The weight that may lie, as the segments say it. */
  readonly liars: number
  /** Voters whose votes count no more from this time on. */
  readonly stopped: { readonly at: number; readonly mask: number } | null
  readonly knownThrough: number
  readonly ceiling: number
  readonly selfDetermined: boolean
  readonly floor: number | null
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
  liars: fc.oneof(fc.integer({ min: 0, max: 2 }), fc.constant(2 ** 35)),
  stopped: fc.option(fc.record({ at: fc.integer({ min: 0, max: 60 }), mask: fc.integer({ min: 1, max: 31 }) }), { nil: null, freq: 1 }),
  rotation: fc.option(fc.record({ at: fc.integer({ min: 0, max: 60 }), mask: fc.integer({ min: 1, max: 31 }) }), { nil: null }),
  knownThrough: fc.oneof(fc.constant(Number.POSITIVE_INFINITY), fc.integer({ min: 0, max: 80 })),
  ceiling: fc.oneof(fc.constant(Number.POSITIVE_INFINITY), fc.integer({ min: 0, max: 80 })),
  selfDetermined: fc.boolean(),
  floor: fc.option(fc.integer({ min: 0, max: 30 }), { nil: null }),
  genesisMs: fc.option(fc.integer({ min: 0, max: 30 }), { nil: null }),
  times: fc.array(fc.integer({ min: 0, max: 60 }), { minLength: FACTS, maxLength: FACTS }),
  steps: fc.array(fc.oneof(
    { weight: 8, arbitrary: fc.record({
      kind: fc.constant('vote' as const), honest: fc.boolean(), closes: fc.constantFrom(true, true, true, false), behind: fc.integer({ min: 0, max: 8 }), signer: fc.integer({ min: 0, max: 5 }), gap: fc.oneof(fc.integer({ min: 0, max: 6 }), fc.integer({ min: 0, max: 30 }), fc.integer({ min: 20, max: 70 })),
      lists: fc.array(fc.tuple(fc.integer({ min: 0, max: FACTS + 2 }), fc.constantFrom('own' as const, 'own' as const, 'own' as const, 'null' as const, 'other' as const), fc.boolean()), { maxLength: 6 }),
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
function differential(s: Scenario, jetCall = voteJetCall): number {
  const signers = Array.from({ length: s.signers }, (_, i) => signerId(i)).sort()
  const weightOf = new Map(Array.from({ length: s.signers }, (_, i) => [signerId(i), s.weights?.[i] ?? 1]))
  const segment = (from: number, list: readonly PrincipalId[]): SignerSegment => (s.weights === null ? { from, signers: list } : { from, signers: list, weights: list.map(x => weightOf.get(x)!) })
  const segments = [segment(Number.NEGATIVE_INFINITY, signers)]
  if (s.rotation !== null) segments.push(segment(s.rotation.at, signers.filter((_, i) => (s.rotation!.mask >> i) & 1)))
  const withLiars = segments.map(seg => ({ ...seg, liars: s.liars }))
  const stops = s.stopped === null ? [] : signers.filter((_, i) => (s.stopped!.mask >> i) & 1).map(signer => ({ signer, fromMs: s.stopped!.at }))
  const context: VoteContext = {
    quorum: s.quorum, equivocators: null, segments: withStops(withLiars, stops), signersKnownThrough: s.knownThrough, selfDetermined: s.selfDetermined,
    ...(s.floor !== null ? { floor: s.floor } : {}), ...(s.genesisMs !== null ? { genesisMs: s.genesisMs } : {}),
  }
  const contextBytes = encodeVoteContext(context)
  const chains = new Map<number, { place: number; at: number; dates: number[] }>()
  const held = new Map<number, VerifierHeldFact>()
  const decided = new Set<string>()
  let state: Uint8Array = new Uint8Array()
  let calls = 0
  const call = (evidence: VoteEvidence | null, decide: boolean) => {
    const heldList = [...held.values()]
    const proposal = heldList.map(f => f.id).filter(id => !decided.has(id)).sort()
    const input = encodeVerifierCall({ state, evidence: evidence === null ? null : encodeVoteEvidence(evidence), decide, context: contextBytes, ceiling: s.ceiling, held: heldList, proposal })
    const out = callPinnedWasm(program, 'verify_finality', input, { kind: 'verifier', maxInstructions: 200_000_000, result: 'bytes', maxOutputBytes: 1 << 24 })
    if (!out.ok) throw new Error(`program decided nothing: ${out.reason}`)
    const jet = jetCall({ state: decodeVoteState(state), evidence, decide, context, ceiling: s.ceiling, held: heldList, proposal })
    const jetBytes = encodeVerifierOutput({ state: encodeVoteState(jet.state), decision: jet.decision })
    const wasmBytes = out.result as Uint8Array
    if (bytesToHex(jetBytes) !== bytesToHex(wasmBytes)) {
      const w = decodeVerifierOutput(wasmBytes)
      throw new Error(`call ${calls}: jet ${JSON.stringify({ ...jet.decision, extra: undefined })} != program ${JSON.stringify({ ...w.decision, extra: undefined })}, states ${bytesToHex(encodeVoteState(jet.state)) === bytesToHex(w.state) ? 'equal' : 'differ'}`)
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
  const batch: VoteEvidence[] = []
  const flush = () => {
    if (batch.length === 0) { call(null, true); return }
    batch.forEach((e, i) => call(e, s.decideEach || i === batch.length - 1))
    batch.length = 0
  }
  for (const step of s.steps) {
    if (step.kind === 'vote') {
      // Mostly the scenario's signers; now and then one outside every segment
      const who = step.gap % 7 === 0 ? step.signer : step.signer % s.signers
      const c = chains.get(who) ?? { place: 0, at: 0, dates: [] }
      const at = c.at + 1 + step.gap
      // Late ones: a copy listed with an old date long after that was closed, copies never held, wrong dates, some later than the vote
      const lists = new Map<string, number | null>()
      // An honest signer lists every fact it holds (here: the replica's)
      if (step.honest) for (const f of held.values()) lists.set(f.id, f.t)
      for (const [f, time, other] of step.lists) {
        const id = other ? otherCopy(f) : factId(f)
        const t = s.times[f % FACTS]!
        lists.set(id, time === 'null' ? null : time === 'own' ? t : t + 1)
      }
      batch.push({ kind: 'vote', by: signerId(who), place: c.place, at, closed: step.closes ? Math.max(0, at - step.behind) : Number.NEGATIVE_INFINITY, lists: [...lists].sort((a, b) => (a[0] < b[0] ? -1 : 1)) })
      chains.set(who, { place: c.place + 1, at, dates: [...c.dates, at] })
    } else if (step.kind === 'fork') {
      const c = chains.get(step.signer)
      if (c !== undefined && c.place > 0) batch.push({ kind: 'fork', by: signerId(step.signer), at: c.dates[Math.max(0, c.place - 1 - step.back)]! })
    } else if (step.kind === 'hold') {
      flush()
      const t = s.times[step.fact]!
      held.set(step.fact, { id: factId(step.fact), t, aliases: [factId(step.fact)] })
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
    expect(seen.accepted).toBeGreaterThan(50)
    expect(seen.refused).toBeGreaterThan(50)
    expect(seen.cuts).toBeGreaterThan(1_000)
  })

  it('catch a jet that differs: a decision on one fact more is a mismatch', () => {
    const wrong: typeof voteJetCall = c => {
      const r = voteJetCall(c)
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
      context: () => ({ quorum: 1, equivocators: null, segments: [{ from: Number.NEGATIVE_INFINITY, signers: [a] }], signersKnownThrough: Number.POSITIVE_INFINITY, selfDetermined: false }),
    }
    const held = [{ id: factId(1), t: 5, aliases: [] }]
    const evidence: VoteEvidence[] = [
      { kind: 'vote', by: a, place: 0, at: 6, closed: Number.NEGATIVE_INFINITY, lists: [[factId(1), 5]] },
      { kind: 'vote', by: a, place: 1, at: 100, closed: 90, lists: [] },
    ]
    runtime.evaluate('notes', { held, bindings: [binding], ceiling: Number.POSITIVE_INFINITY, seed: () => evidence })
    // The jet said 89, the program 90: the program's answer stands and the jet is quarantined
    expect(runtime.record('notes').finalThroughMs).toBe(90)
    expect(registry.isQuarantined('test/divergent-anchor-quorum')).toBe(true)
    expect(registry.diagnostics().divergences[0]).toMatchObject({ jetId: 'test/divergent-anchor-quorum', programHash: ANCHOR_QUORUM_JET.programHash, profileId: 'finality-verifier-v1' })
    expect(registry.diagnostics().audits).toBeGreaterThan(0)
    // Quarantined: later calls run in the sandbox and answer the same as before
    runtime.evidence('notes', { kind: 'vote', by: a, place: 2, at: 200, closed: 190, lists: [] })
    runtime.evaluate('notes', { held, bindings: [binding], ceiling: Number.POSITIVE_INFINITY, seed: () => [] })
    expect(runtime.record('notes').finalThroughMs).toBe(190)
    expect(registry.resolve(ANCHOR_QUORUM_JET.programHash, { profileId: 'finality-verifier-v1' })).toBeNull()
  })
})
