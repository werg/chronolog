/**
 * A log session's finality (docs/SOVEREIGN_DOMAINS.md §3, §7): the verifier runtime with the
 * session's bindings, signer sets and evidence. Signers are named to verifier programs by the
 * SHA-256 of their public key; their statements reach the runtime as anchor evidence the session's
 * `AnchorBook`s link.
 */
import { bytesToHex, hexToBytes, sha256Sync } from '@chronolog/canonical'
import { encodeKernelCbor, type JetRegistry } from '@chronolog/kernel'
import { ANCHOR_QUORUM_PROGRAM, decodeWaitingOn, STANDARD_FINALITY_JETS, type AnchorQuorumCallContext } from './finality-anchor-quorum.js'
import { FinalityRuntime, type BindingSegmentInput, type DomainDecisionRecord, type FinalityVerifierReport } from './finality-runtime.js'
import { resolveSettlement, type AnchorEvidence, type DomainDecisions, type HeldFact, type ResolvedSettlement, type SignerSegment } from './log-anchors.js'
import type { VerifierBinding } from './log-session-types.js'

/** The program a binding names. */
export function programOfBinding(binding: VerifierBinding): typeof ANCHOR_QUORUM_PROGRAM | null {
  return binding.policy === 'none' ? null : ANCHOR_QUORUM_PROGRAM
}

const BINDING_REFS = new WeakMap<VerifierBinding, string>()

/** The ref of a canonical binding: its verifier, policy and the program it runs. */
export function bindingRefOf(binding: VerifierBinding): string {
  let ref = BINDING_REFS.get(binding)
  if (ref === undefined) {
    const program = programOfBinding(binding)
    ref = bytesToHex(sha256Sync(encodeKernelCbor({ verifier: binding.verifier, policy: binding.policy, program: program?.ref ?? null })))
    BINDING_REFS.set(binding, ref)
  }
  return ref
}

export interface DecideFinalityInput {
  /** The domain's binding segments (`domain_finality`), ascending; the first from genesis. */
  readonly bindings: readonly { readonly from: number; readonly verifier: VerifierBinding }[]
  /** The authority domain decides itself: its signer sets come from its own earlier facts. */
  readonly isAuthority: boolean
  /** The authority domain's final cut (-Infinity while nothing is final); ignored for the authority domain. */
  readonly authorityFinal: number
  /** A policy's signers per author time (public keys). */
  readonly segmentsOf: (policy: ResolvedSettlement) => readonly SignerSegment[]
  readonly held: readonly HeldFact[]
  /** Facts at or before this are covered by a checkpoint. */
  readonly floor?: number
  /** The log's genesis time: facts authored before it are refused (`before_genesis`). */
  readonly genesisMs?: number
  /** Every anchor statement and fork the domain's book linked so far. */
  readonly seed: () => readonly AnchorEvidence[]
  readonly commit?: boolean
  /** Held facts refused before the verifier (as `quota`): never proposed, decided elsewhere. */
  readonly excluded?: ReadonlySet<string>
}

export class SessionFinality {
  readonly runtime: FinalityRuntime
  readonly #ids = new Map<string, string>()
  readonly #keys = new Map<string, string>()

  constructor(options: { readonly jets?: JetRegistry | null; readonly onProgramReady?: (domain: string) => void; readonly onReport?: (r: FinalityVerifierReport) => void } = {}) {
    this.runtime = new FinalityRuntime({
      standardJets: STANDARD_FINALITY_JETS,
      ...(options.jets !== undefined ? { jets: options.jets } : {}),
      ...(options.onProgramReady !== undefined ? { onProgramReady: options.onProgramReady } : {}),
      ...(options.onReport !== undefined ? { onReport: options.onReport } : {}),
    })
  }

  /** The id a verifier program knows a signer by: the SHA-256 of its public key. */
  signerId(key: string): string {
    let id = this.#ids.get(key)
    if (id === undefined) {
      id = bytesToHex(sha256Sync(hexToBytes(key)))
      this.#ids.set(key, id)
      this.#keys.set(id, key)
    }
    return id
  }

  #evidence(e: AnchorEvidence): AnchorEvidence {
    return { ...e, signer: this.signerId(e.signer) }
  }

  /** Evidence a domain's book linked (a statement, a fork). */
  evidence(domain: string, e: AnchorEvidence): void {
    this.runtime.evidence(domain, this.#evidence(e))
  }

  noteAuthored(domain: string, factId: string, t: number): void {
    this.runtime.noteAuthored(domain, factId, t)
  }

  record(domain: string): DomainDecisionRecord {
    return this.runtime.record(domain)
  }

  /** Decide `domain` (or answer its record when nothing changed), as `DomainDecisions` over public keys. */
  decide(domain: string, input: DecideFinalityInput): DomainDecisions {
    const ceiling = input.isAuthority ? Number.POSITIVE_INFINITY : input.authorityFinal
    // A rotation applies only once the authority domain is final behind it (§7)
    const known = input.bindings.filter((b, i) => i === 0 || input.isAuthority || b.from - 1 <= input.authorityFinal)
    const bindings: BindingSegmentInput[] = known.map(b => {
      const policy = resolveSettlement(b.verifier.policy)
      const program = programOfBinding(b.verifier)
      const context = (range: { readonly from: number }): AnchorQuorumCallContext => {
        const p = policy!
        const segments = input.segmentsOf(p).map(s => ({ from: s.from, signers: s.signers.map(k => this.signerId(k)) }))
        const floors = [input.floor, Number.isFinite(range.from) ? range.from - 1 : undefined].filter((x): x is number => x !== undefined)
        const floor = floors.length === 0 ? undefined : Math.max(...floors)
        return {
          quorum: p.quorum, equivocators: p.equivocators, slackMs: p.slackMs, segments,
          // An application domain's signer sets, and its bindings, are known only through the authority's cut
          signersKnownThrough: input.isAuthority ? Number.POSITIVE_INFINITY : input.authorityFinal,
          selfDetermined: input.isAuthority && p.roles.length > 0,
          // Listings before this binding segment belong to the one before it
          ...(floor !== undefined ? { floor } : {}),
          ...(input.genesisMs !== undefined ? { genesisMs: input.genesisMs } : {}),
        }
      }
      return {
        from: b.from, bindingRef: bindingRefOf(b.verifier), program: policy === null ? null : program, context,
        waitingOn: (extra: Uint8Array) => decodeWaitingOn(extra).map(id => this.#keys.get(id) ?? id),
      }
    })
    const held = input.held.map(f => ({ id: f.id, t: f.t, aliases: f.aliases }))
    const evaluate = {
      held, bindings, ceiling, seed: () => input.seed().map(e => this.#evidence(e)), commit: input.commit !== false,
      ...(input.excluded !== undefined ? { excluded: input.excluded } : {}),
    }
    const record = this.runtime.evaluate(domain, evaluate)
    return { decisions: record.decisions, finalThroughMs: record.finalThroughMs, waitingOn: record.waitingOn }
  }

  /** Apply the last trial of `domain` (`decide(..., { commit: false })`). */
  commit(domain: string, held: readonly HeldFact[]): DomainDecisions {
    const record = this.runtime.commit(domain, { held: held.map(f => ({ id: f.id, t: f.t, aliases: f.aliases })), ceiling: Number.POSITIVE_INFINITY })
    return { decisions: record.decisions, finalThroughMs: record.finalThroughMs, waitingOn: record.waitingOn }
  }
}
