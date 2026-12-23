/**
 * `chronolog/finality/anchor-quorum`, the standard program that decides a domain by its votes
 * (docs/SOVEREIGN_DOMAINS.md §3): its bytes, and its jet. What goes in and out is in
 * `vote-decision.ts`, byte for byte as `rust/finality-verifiers` reads and writes it.
 */
import { ANCHOR_QUORUM_PROGRAM_REF } from './finality-programs.generated.js'
import { verifierJet, type VerifierJet, type VerifierProgram } from './finality-runtime.js'
import { decodeVoteState, encodeVoteContext, encodeVoteEvidence, encodeVoteState, VoteChains, voteJetCall, type VoteContext, type VoteEvidence } from './vote-decision.js'

export { ANCHOR_QUORUM_PROGRAM_REF }

export function fromBase64(text: string): Uint8Array {
  const binary = atob(text)
  const out = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i)
  return out
}

export type AnchorQuorumProgram = VerifierProgram<VoteChains, VoteEvidence, VoteContext>

/**
 * A program with anchor-quorum's byte ABI (registry profile `finality-verifier-v1/anchor-quorum`)
 * at `ref`, its bytes from `load`: a registry entry rotated to another build of the verifier.
 */
export function anchorQuorumProgram(name: string, ref: string, load: () => Promise<Uint8Array>): AnchorQuorumProgram {
  return Object.freeze({
    name,
    ref,
    newState: () => new VoteChains(),
    encodeState: encodeVoteState,
    decodeState: decodeVoteState,
    encodeEvidence: encodeVoteEvidence,
    encodeContext: encodeVoteContext,
    load,
  })
}

/** `chronolog/finality/anchor-quorum`: the standard registry's `anchor-quorum` entry, its wasm embedded. */
export const ANCHOR_QUORUM_PROGRAM: AnchorQuorumProgram = anchorQuorumProgram('chronolog/finality/anchor-quorum', ANCHOR_QUORUM_PROGRAM_REF,
  async () => fromBase64((await import(/*! @chronolog-lazy */ './finality-verifiers-wasm.generated.js')).ANCHOR_QUORUM_WASM_BASE64))

export const ANCHOR_QUORUM_JET = verifierJet(ANCHOR_QUORUM_PROGRAM, 'chronolog/finality/anchor-quorum:decideVotes', voteJetCall)

/** The jets the standard verifier programs bring (registered into a session's registry). */
export const STANDARD_FINALITY_JETS: readonly VerifierJet[] = Object.freeze([ANCHOR_QUORUM_JET as unknown as VerifierJet])
