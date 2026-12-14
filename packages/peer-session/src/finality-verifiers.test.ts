import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { bytesToHex, sha256Sync } from '@chronolog/canonical'
import { callPinnedWasm, compilePinnedWasm } from '@chronolog/materializer/pinned-wasm'
import { describe, expect, it } from 'vitest'
import { decodeVerifierOutput, encodeVerifierCall } from './finality-call.js'
import { ANCHOR_QUORUM_PROGRAM_REF, decodeAnchorQuorumState, decodeWaitingOn, encodeAnchorContext, encodeAnchorEvidence, encodeAnchorQuorumState } from './finality-anchor-quorum.js'
import { AnchorChains, decideDomain } from './log-anchors.js'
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
const signer = (n: number) => bytesToHex(sha256Sync(new Uint8Array([n])))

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
      context: encodeAnchorContext({ quorum: 1, slackMs: 100, segments: [{ from: Number.NEGATIVE_INFINITY, signers: [signer(1)] }], signersKnownThrough: Number.POSITIVE_INFINITY, selfDetermined: false }),
    })
    const out = callPinnedWasm(program, 'verify_finality', input, { kind: 'verifier', maxInstructions: 10_000_000, result: 'bytes', maxOutputBytes: 1 << 20 })
    expect(out.ok).toBe(true)
    // Too little fuel decides nothing; a malformed input traps
    expect(callPinnedWasm(program, 'verify_finality', input, { kind: 'verifier', maxInstructions: 50, result: 'bytes', maxOutputBytes: 1 << 20 })).toMatchObject({ ok: false, reason: 'fuel' })
    expect(callPinnedWasm(program, 'verify_finality', input.subarray(0, input.length - 1), { kind: 'verifier', maxInstructions: 10_000_000, result: 'bytes', maxOutputBytes: 1 << 20 })).toMatchObject({ ok: false, reason: 'trap' })
  })

  it('anchor-quorum: absorbs a statement and decides as decideDomain does', () => {
    const program = compilePinnedWasm(ANCHOR_QUORUM_PROGRAM_REF, anchorQuorum, { memoryMaxBytes: 64 << 20, exports: ['verify_finality'], forbidFloats: true })
    const [a, b] = [signer(1), signer(2)]
    const segments = [{ from: Number.NEGATIVE_INFINITY, signers: [a, b].sort() }]
    const chains = AnchorChains.of([{ kind: 'statement', signer: a, seq: 0, atMs: 50, covers: [[id(1), 10]] }])
    const evidence = { kind: 'statement', signer: a, seq: 1, atMs: 500, covers: [[id(2), 450]] } as const
    const held = [{ id: id(1), t: 10, aliases: [id(1)] }, { id: id(3), t: 20, aliases: [id(3)] }]
    const input = encodeVerifierCall({
      state: encodeAnchorQuorumState(chains), evidence: encodeAnchorEvidence(evidence), decide: true, ceiling: Number.POSITIVE_INFINITY,
      held, proposal: [id(1), id(3)],
      context: encodeAnchorContext({ quorum: 'any', slackMs: 100, segments, signersKnownThrough: Number.POSITIVE_INFINITY, selfDetermined: false }),
    })
    const out = callPinnedWasm(program, 'verify_finality', input, { kind: 'verifier', maxInstructions: 10_000_000, result: 'bytes', maxOutputBytes: 1 << 20 })
    if (!out.ok) throw new Error(out.reason)
    const decoded = decodeVerifierOutput(out.result as Uint8Array)
    chains.absorb(evidence)
    const expected = decideDomain({ chains, policy: { quorum: 'any', slackMs: 100 }, segments, signersKnownThrough: Number.POSITIVE_INFINITY, held })
    chains.cut = expected.finalThroughMs
    expect(decoded.decision).toMatchObject({ finalThroughMs: expected.finalThroughMs, accepted: [id(1)], refused: [], quietAboveMs: expected.quietAboveMs })
    expect(decodeWaitingOn(decoded.decision!.extra)).toEqual(expected.waitingOn)
    expect(bytesToHex(decoded.state)).toBe(bytesToHex(encodeAnchorQuorumState(chains)))
    expect(encodeAnchorQuorumState(decodeAnchorQuorumState(decoded.state))).toEqual(decoded.state)
  })
})
