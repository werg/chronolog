/**
 * `chronolog/finality/anchor-quorum` on the TypeScript side (docs/SOVEREIGN_DOMAINS.md §3): the
 * codec of its state, evidence, context and decision extra, byte for byte as
 * `rust/finality-verifiers` reads and writes them.
 *
 * Signers are named by 64-hex ids here (the runtime uses the SHA-256 of a signer's public key).
 */
import { ByteReader, ByteWriter } from './finality-call.js'
import { AnchorChains, type AnchorCover, type AnchorEvidence, type SettlementQuorum, type SignerSegment } from './log-anchors.js'

export { ANCHOR_QUORUM_PROGRAM_REF } from './finality-programs.generated.js'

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
    const signer = r.id()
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
  readonly quorum: SettlementQuorum
  readonly slackMs: number
  readonly segments: readonly SignerSegment[]
  readonly signersKnownThrough: number
  readonly selfDetermined: boolean
  readonly floor?: number
  readonly rangeFrom?: number
}

export function encodeAnchorContext(ctx: AnchorQuorumCallContext): Uint8Array {
  const q = ctx.quorum
  const w = new ByteWriter()
  if (typeof q === 'number') w.u8(0).u32(q)
  else w.u8(q === 'majority' ? 1 : q === 'all' ? 2 : 3).u32(0)
  w.time(ctx.slackMs).time(ctx.signersKnownThrough).u8(ctx.selfDetermined ? 1 : 0)
  w.time(ctx.floor ?? Number.NEGATIVE_INFINITY).time(ctx.rangeFrom ?? Number.NEGATIVE_INFINITY)
  w.u32(ctx.segments.length)
  for (const s of ctx.segments) {
    w.time(s.from).u32(s.signers.length)
    for (const signer of s.signers) w.id(signer)
  }
  return w.done()
}

/** The decision extra: the signers waited on. */
export function encodeWaitingOn(signers: readonly string[]): Uint8Array {
  const w = new ByteWriter().u32(signers.length)
  for (const s of signers) w.id(s)
  return w.done()
}

export function decodeWaitingOn(bytes: Uint8Array): string[] {
  const r = new ByteReader(bytes)
  const n = r.count(32)
  const out: string[] = []
  for (let i = 0; i < n; i++) out.push(r.id())
  r.done()
  return out
}
