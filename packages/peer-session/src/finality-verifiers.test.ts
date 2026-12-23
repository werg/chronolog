import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { bytesToHex, sha256Sync, type PrincipalId } from '@chronolog/canonical'
import { callPinnedWasm, compilePinnedWasm } from '@chronolog/materializer/pinned-wasm'
import { describe, expect, it } from 'vitest'
import { decodeVerifierOutput, encodeVerifierCall, type VerifierHeldFact } from './finality-call.js'
import { ANCHOR_QUORUM_PROGRAM_REF } from './finality-anchor-quorum.js'
import { decodeVoteState, decodeWaitingOn, encodeVoteContext, encodeVoteEvidence, encodeVoteState, VoteChains, voteJetCall, type Listing, type VoteContext, type VoteEvidence } from './vote-decision.js'
import { programRef } from './program-bodies.js'

/**
 * The standard finality verifier programs as built (tools/build-finality-verifiers.mjs): their
 * pinned identity, the strict profile they run in, and one call each through the byte ABI.
 */

const wasmDir = resolve(import.meta.dirname, '../wasm')
const manifest = JSON.parse(readFileSync(resolve(wasmDir, 'finality-verifiers.manifest.json'), 'utf8')) as {
  readonly programs: Record<string, { readonly file: string; readonly wasmSha256: string; readonly ref: string; readonly bytes: number }>
}
const anchorQuorum = readFileSync(resolve(wasmDir, 'finality-anchor-quorum.wasm'))
const id = (n: number) => n.toString(16).padStart(64, '0')
const signer = (n: number) => bytesToHex(sha256Sync(new Uint8Array([n]))) as PrincipalId
const vote = (place: number, at: number, closed: number | null, lists: readonly Listing[] = []): VoteEvidence => ({ kind: 'vote', by: signer(1), place, at, closed: closed ?? Number.NEGATIVE_INFINITY, lists })

describe('standard finality verifier programs', () => {
  it('are pinned by the manifest, the generated ref and the embedded copy', async () => {
    const entry = manifest.programs['chronolog/finality/anchor-quorum']!
    expect(entry.file).toBe('packages/peer-session/wasm/finality-anchor-quorum.wasm')
    expect(entry.bytes).toBe(anchorQuorum.length)
    expect(entry.wasmSha256).toBe(bytesToHex(sha256Sync(anchorQuorum)))
    expect(entry.ref).toBe(programRef(anchorQuorum))
    expect(ANCHOR_QUORUM_PROGRAM_REF).toBe(entry.ref)
    const { ANCHOR_QUORUM_WASM_BASE64 } = await import('./finality-verifiers-wasm.generated.js')
    expect(Buffer.from(ANCHOR_QUORUM_WASM_BASE64, 'base64').equals(anchorQuorum)).toBe(true)
  })

  it('run in the strict profile: no imports, no floats, metered', () => {
    const module = new WebAssembly.Module(anchorQuorum)
    expect(WebAssembly.Module.imports(module)).toEqual([])
    const program = compilePinnedWasm(ANCHOR_QUORUM_PROGRAM_REF, anchorQuorum, { memoryMaxBytes: 64 << 20, exports: ['verify_finality'], forbidFloats: true })
    const input = encodeVerifierCall({
      state: new Uint8Array(), evidence: null, decide: true, ceiling: Number.POSITIVE_INFINITY, held: [], proposal: [],
      context: encodeVoteContext({ quorum: 1, equivocators: null, segments: [{ from: Number.NEGATIVE_INFINITY, signers: [signer(1)] }], signersKnownThrough: Number.POSITIVE_INFINITY, selfDetermined: false }),
    })
    const out = callPinnedWasm(program, 'verify_finality', input, { kind: 'verifier', maxInstructions: 10_000_000, result: 'bytes', maxOutputBytes: 1 << 20 })
    expect(out.ok).toBe(true)
    // Too little fuel decides nothing; a malformed input traps
    expect(callPinnedWasm(program, 'verify_finality', input, { kind: 'verifier', maxInstructions: 50, result: 'bytes', maxOutputBytes: 1 << 20 })).toMatchObject({ ok: false, reason: 'fuel' })
    expect(callPinnedWasm(program, 'verify_finality', input.subarray(0, input.length - 1), { kind: 'verifier', maxInstructions: 10_000_000, result: 'bytes', maxOutputBytes: 1 << 20 })).toMatchObject({ ok: false, reason: 'trap' })
  })

  it('anchor-quorum: takes a vote and decides as its jet (decideVotes) does', () => {
    const program = compilePinnedWasm(ANCHOR_QUORUM_PROGRAM_REF, anchorQuorum, { memoryMaxBytes: 64 << 20, exports: ['verify_finality'], forbidFloats: true })
    const [a, b] = [signer(1), signer(2)]
    const segments = [{ from: Number.NEGATIVE_INFINITY, signers: [a, b].sort() }]
    const chains = VoteChains.of([vote(0, 50, null, [[id(1), 10]])]), evidence = vote(1, 500, 400, [[id(2), 450]])
    const held = [{ id: id(1), t: 10, aliases: [] }, { id: id(3), t: 20, aliases: [] }]
    const context: VoteContext = { quorum: 'any', equivocators: null, segments, signersKnownThrough: Number.POSITIVE_INFINITY, selfDetermined: false }
    const input = encodeVerifierCall({
      state: encodeVoteState(chains), evidence: encodeVoteEvidence(evidence), decide: true, ceiling: Number.POSITIVE_INFINITY,
      held, proposal: [id(1), id(3)], context: encodeVoteContext(context),
    })
    const out = callPinnedWasm(program, 'verify_finality', input, { kind: 'verifier', maxInstructions: 10_000_000, result: 'bytes', maxOutputBytes: 1 << 20 })
    if (!out.ok) throw new Error(out.reason)
    const decoded = decodeVerifierOutput(out.result as Uint8Array)
    const expected = voteJetCall({ state: chains, evidence, decide: true, ceiling: Number.POSITIVE_INFINITY, held, proposal: [id(1), id(3)], context }).decision!
    expect(decoded.decision).toMatchObject({ finalThroughMs: expected.finalThroughMs, accepted: [id(1)], refused: [], quietAboveMs: expected.quietAboveMs })
    expect(decodeWaitingOn(decoded.decision!.extra)).toEqual(decodeWaitingOn(expected.extra))
    expect(bytesToHex(decoded.state)).toBe(bytesToHex(encodeVoteState(chains)))
    expect(encodeVoteState(decodeVoteState(decoded.state))).toEqual(decoded.state)
  })
})

describe('the anchor-quorum jet around decideVotes', () => {
  const a = signer(1)
  const context: VoteContext = { quorum: 1, equivocators: null, segments: [{ from: Number.NEGATIVE_INFINITY, signers: [a] }], signersKnownThrough: Number.POSITIVE_INFINITY, selfDetermined: false }
  const fact = (n: number, t: number): VerifierHeldFact => ({ id: id(n), t, aliases: [] })
  const call = (state: VoteChains, held: readonly VerifierHeldFact[], proposal: readonly string[], evidence: VoteEvidence | null = null) =>
    voteJetCall({ state, evidence, decide: true, ceiling: Number.POSITIVE_INFINITY, held, proposal, context })

  it('the cut ratchets on the state: a fork that shortens the closing history leaves it, and the undo restores both', () => {
    const state = VoteChains.of([vote(0, 50, 5, [[id(1), 10]]), vote(1, 500, 400)])
    expect(call(state, [fact(1, 10)], [id(1)]).decision!.finalThroughMs).toBe(400)
    expect(state.cut).toBe(400)
    const fork: VoteEvidence = { kind: 'fork', by: a, at: 500 }, forked = call(state, [fact(1, 10)], [], fork)
    expect(state.closedThrough(a)).toBe(5)
    expect(forked.decision!.finalThroughMs).toBe(400)
    // Fed the same evidence from nothing, the shortened history closes less
    expect(call(VoteChains.of([vote(0, 50, 5, [[id(1), 10]]), fork]), [fact(1, 10)], [id(1)]).decision!.finalThroughMs).toBe(5)
    forked.undo()
    expect([state.closedThrough(a), state.cut]).toEqual([400, 400])
  })

  it('decides only the proposal: the other held facts are decided already, and their listings hold nothing; quiet above the newest time closed', () => {
    const evidence = [vote(0, 50, null, [[id(1), 10]]), vote(1, 500, 400, [[id(9), 350]])]
    // Fact 9 is held and decided already (not proposed): its listing at 350 does not hold the cut
    const r = call(VoteChains.of(evidence), [fact(1, 10), fact(2, 20), fact(9, 350)], [id(2)]).decision!
    expect([r.accepted, r.refused]).toEqual([[], [id(2)]])
    expect(r.finalThroughMs).toBe(400)
    expect(r.quietAboveMs).toBe(400)
    // Not held, the listed fact holds the cut before it until fetched
    expect(call(VoteChains.of(evidence), [fact(1, 10), fact(2, 20)], [id(2)]).decision!.finalThroughMs).toBe(349)
  })
})
