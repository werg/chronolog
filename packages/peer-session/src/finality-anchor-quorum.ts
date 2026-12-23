/**
 * `chronolog/finality/anchor-quorum` on the TypeScript side (docs/SOVEREIGN_DOMAINS.md §3): the
 * codec of its state, evidence, context and decision extra, byte for byte as
 * `rust/finality-verifiers` reads and writes them.
 *
 * Signers are named by the ids of their keys.
 */
import type { PrincipalId } from '@chronolog/canonical'
import { ByteReader, ByteWriter, U64_MAX } from './finality-call.js'
import { ANCHOR_QUORUM_PROGRAM_REF } from './finality-programs.generated.js'
import { verifierJet, type VerifierJet, type VerifierProgram } from './finality-runtime.js'
import { AnchorChains, decideDomain, signerWeight, type AnchorCover, type AnchorEvidence, type SettlementQuorum, type SignerSegment } from './log-anchors.js'

export { ANCHOR_QUORUM_PROGRAM_REF }

function writeCovers(w: ByteWriter, covers: readonly AnchorCover[]): void {
  w.u32(covers.length)
  for (const [id, t] of covers) {
    w.id(id)
    if (t === null) w.u8(0)
    else w.u8(1).time(t)
  }
}

function readCovers(r: ByteReader): AnchorCover[] {
  const n = r.count(33)
  const out: AnchorCover[] = []
  for (let i = 0; i < n; i++) {
    const id = r.id()
    const flag = r.u8()
    if (flag > 1) throw new Error('FINALITY_OUTPUT_INVALID: cover')
    out.push([id, flag === 0 ? null : r.time()])
  }
  return out
}

/** The state's canonical bytes: its cut, then each signer's chain, signers ascending. */
export function encodeAnchorQuorumState(chains: AnchorChains): Uint8Array {
  const w = new ByteWriter().u8(1).time(chains.cut ?? Number.NEGATIVE_INFINITY)
  const signers = chains.signers()
  w.u32(signers.length)
  for (const signer of signers) {
    const c = chains.chain(signer)!
    w.id(signer).u32(c.forkedAt ?? 0xffff_ffff).u32(c.atMs.length)
    for (let i = 0; i < c.atMs.length; i++) {
      w.time(c.atMs[i]!)
      writeCovers(w, c.covers[i]!)
    }
  }
  return w.done()
}

export function decodeAnchorQuorumState(bytes: Uint8Array): AnchorChains {
  const chains = new AnchorChains()
  if (bytes.length === 0) return chains
  const r = new ByteReader(bytes)
  if (r.u8() !== 1) throw new Error('FINALITY_OUTPUT_INVALID: state version')
  const cut = r.time()
  chains.cut = Number.isFinite(cut) ? cut : null
  const n = r.count(40)
  let last = ''
  for (let i = 0; i < n; i++) {
    const signer = r.id() as PrincipalId
    if (signer <= last) throw new Error('FINALITY_OUTPUT_INVALID: signer order')
    last = signer
    const forked = r.u32()
    const k = r.count(12)
    for (let seq = 0; seq < k; seq++) {
      const atMs = r.time()
      chains.absorb({ kind: 'statement', signer, seq, atMs, covers: readCovers(r) })
    }
    if (forked !== 0xffff_ffff) chains.absorb({ kind: 'fork', signer, seq: forked })
  }
  r.done()
  return chains
}

export function encodeAnchorEvidence(e: AnchorEvidence): Uint8Array {
  const w = new ByteWriter().u8(e.kind === 'statement' ? 0 : 1).id(e.signer).u32(e.seq)
  if (e.kind === 'statement') {
    w.time(e.atMs)
    writeCovers(w, e.covers)
  }
  return w.done()
}

/** What the anchor-quorum verifier is told beside its evidence, in its own terms (signer ids). */
export interface AnchorQuorumCallContext {
  /** The accepting weight (`SettlementPolicy.quorum`). */
  readonly quorum: SettlementQuorum
  /** Declared tolerated equivocating weight (`SettlementPolicy.equivocators`; null: none declared). */
  readonly equivocators: number | null
  readonly slackMs: number
  /** The signers per author time, each with its weight (`SignerSegment.weights`; absent: 1 each). */
  readonly segments: readonly SignerSegment[]
  readonly signersKnownThrough: number
  readonly selfDetermined: boolean
  /** Listings at or before this block nothing: a checkpoint covers them, or an earlier binding segment. */
  readonly floor?: number
  /** The log's genesis: a fact authored before it is refused (`before_genesis`). */
  readonly genesisMs?: number
}

export function encodeAnchorContext(ctx: AnchorQuorumCallContext): Uint8Array {
  const q = ctx.quorum
  const w = new ByteWriter()
  if (typeof q === 'number') w.u8(0).u64(q)
  else w.u8(q === 'majority' ? 1 : q === 'all' ? 2 : 3).u64(0)
  w.u64(ctx.equivocators === null ? U64_MAX : ctx.equivocators)
  w.time(ctx.slackMs).time(ctx.signersKnownThrough).u8(ctx.selfDetermined ? 1 : 0)
  w.time(ctx.floor ?? Number.NEGATIVE_INFINITY).time(ctx.genesisMs ?? Number.NEGATIVE_INFINITY)
  w.u32(ctx.segments.length)
  for (const s of ctx.segments) {
    w.time(s.from).u32(s.signers.length)
    s.signers.forEach((signer, i) => w.id(signer).u64(signerWeight(s, i)))
  }
  return w.done()
}

/** The decision extra: the signers waited on. */
export function encodeWaitingOn(signers: readonly string[]): Uint8Array {
  const w = new ByteWriter().u32(signers.length)
  for (const s of signers) w.id(s)
  return w.done()
}

export function decodeWaitingOn(bytes: Uint8Array): PrincipalId[] {
  const r = new ByteReader(bytes)
  const n = r.count(32)
  const out: PrincipalId[] = []
  for (let i = 0; i < n; i++) out.push(r.id() as PrincipalId)
  r.done()
  return out
}

export function fromBase64(text: string): Uint8Array {
  const binary = atob(text)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

export type AnchorQuorumProgram = VerifierProgram<AnchorChains, AnchorEvidence, AnchorQuorumCallContext>

/**
 * A program with anchor-quorum's byte ABI (registry profile `finality-verifier-v1/anchor-quorum`)
 * at `ref`, its bytes from `load`: a registry entry rotated to another build of the verifier.
 */
export function anchorQuorumProgram(name: string, ref: string, load: () => Promise<Uint8Array>): AnchorQuorumProgram {
  return Object.freeze({
    name,
    ref,
    newState: () => new AnchorChains(),
    encodeState: encodeAnchorQuorumState,
    decodeState: decodeAnchorQuorumState,
    encodeEvidence: encodeAnchorEvidence,
    encodeContext: encodeAnchorContext,
    load,
  })
}

/** `chronolog/finality/anchor-quorum`: the standard registry's `anchor-quorum` entry, its wasm embedded. */
export const ANCHOR_QUORUM_PROGRAM: AnchorQuorumProgram = anchorQuorumProgram('chronolog/finality/anchor-quorum', ANCHOR_QUORUM_PROGRAM_REF,
  async () => fromBase64((await import(/*! @chronolog-lazy */ './finality-verifiers-wasm.generated.js')).ANCHOR_QUORUM_WASM_BASE64))

/**
 * `decideDomain` as the anchor-quorum program's jet (abi `host-js`): absorbs the evidence into the
 * state in place and decides the proposal, answering what the program answers. The proposal's facts
 * are the facts decided; the other held facts are decided already (`decidedElsewhere`: their
 * listings hold nothing). The cut never moves below the state's (a ratchet, as the session keeps
 * per domain), and `quietAboveMs` is the newest window any signer closed.
 */
export function anchorQuorumJetCall(call: Parameters<VerifierJet<AnchorChains, AnchorEvidence, AnchorQuorumCallContext>['invoke']>[0]) {
  const state = call.state
  const undos: (() => void)[] = []
  if (call.evidence !== null) {
    const undo = state.absorb(call.evidence)
    if (undo !== null) undos.push(undo)
  }
  const undo = () => { for (const u of undos.splice(0).reverse()) u() }
  if (!call.decide) return { state, decision: null, undo }
  const ctx = call.context
  const proposal = new Set(call.proposal)
  const elsewhere = new Set<string>()
  for (const f of call.held) if (!proposal.has(f.id)) for (const a of f.aliases) elsewhere.add(a)
  const r = decideDomain({
    book: state, policy: { quorum: ctx.quorum, slackMs: ctx.slackMs, equivocators: ctx.equivocators }, segments: ctx.segments,
    signersKnownThrough: ctx.signersKnownThrough, selfDetermined: ctx.selfDetermined, ceiling: call.ceiling,
    ...(ctx.floor !== undefined ? { floor: ctx.floor } : {}), ...(ctx.genesisMs !== undefined ? { genesisMs: ctx.genesisMs } : {}),
    facts: call.held.filter(f => proposal.has(f.id)), decidedElsewhere: elsewhere,
  })
  const before = state.cut
  const finalThroughMs = before !== null && !(r.finalThroughMs !== null && r.finalThroughMs >= before) ? before : r.finalThroughMs
  state.cut = finalThroughMs
  undos.push(() => { state.cut = before })
  let quietAboveMs = Number.NEGATIVE_INFINITY
  for (const seg of ctx.segments) for (const s of seg.signers) quietAboveMs = Math.max(quietAboveMs, state.latestAtMs(s) - ctx.slackMs)
  const accepted: string[] = [], refused: string[] = []
  for (const [id, d] of r.decisions) {
    if (d === 'accepted') accepted.push(id)
    else if (d === 'refused') refused.push(id)
  }
  return {
    state,
    decision: { finalThroughMs, accepted: accepted.sort(), refused: refused.sort(), quietAboveMs, extra: encodeWaitingOn(r.waitingOn) },
    undo,
  }
}

export const ANCHOR_QUORUM_JET = verifierJet(ANCHOR_QUORUM_PROGRAM, 'chronolog/finality/anchor-quorum:decideDomain', anchorQuorumJetCall)

/** The jets the standard verifier programs bring (registered into a session's registry). */
export const STANDARD_FINALITY_JETS: readonly VerifierJet[] = Object.freeze([ANCHOR_QUORUM_JET as unknown as VerifierJet])
