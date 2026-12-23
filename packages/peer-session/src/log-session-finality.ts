/**
 * A log session's finality (docs/SOVEREIGN_DOMAINS.md §3, §7): the verifier runtime with the
 * session's bindings, voters and votes. A policy names voters by their keys and votes by the id of
 * each as an author; the votes reach the runtime as the session's `VoteBook`s link them.
 */
import { bytesToHex, hexToBytes, sha256Sync } from '@chronolog/canonical'
import { authorId, encodeKernelCbor, type JetRegistry } from '@chronolog/kernel'
import { ANCHOR_QUORUM_PROGRAM, anchorQuorumProgram, STANDARD_FINALITY_JETS, type AnchorQuorumProgram } from './finality-anchor-quorum.js'
import { FinalityRuntime, type BindingSegmentInput, type DomainDecisionRecord, type FinalityVerifierReport } from './finality-runtime.js'
import { settlementOf, type DomainDecisions, type FactDecision, type HeldFact, type ResolvedSettlement, type SignerSegment } from './log-anchors.js'
import type { VerifierBinding } from './log-session-types.js'
import { ANCHOR_QUORUM_PROFILE, type RegistrySegment } from './program-registry.js'
import { decodeWaitingOn, type VoteContext, type VoteEvidence } from './vote-decision.js'

/** A registry entry as resolved at a position (`registryAt`), or undefined for a name it lacks. */
export type ResolveRegistry = (name: string, position: number) => Omit<RegistrySegment, 'from'> | undefined

const BINDING_REFS = new Map<string, string>()

/** The ref of a canonical binding: its verifier name, policy and the program ref the name resolved to. */
export function bindingRefOf(binding: VerifierBinding, program: string | null): string {
  const key = `${program ?? ''}\u0000${JSON.stringify(binding)}`
  let ref = BINDING_REFS.get(key)
  if (ref === undefined) {
    ref = bytesToHex(sha256Sync(encodeKernelCbor({ verifier: binding.verifier, policy: binding.policy, program })))
    if (BINDING_REFS.size > 4096) BINDING_REFS.clear()
    BINDING_REFS.set(key, ref)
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
  /** Every vote and fork the domain's book linked so far. */
  readonly seed: () => readonly VoteEvidence[]
  /** The registry, at a position: each binding's verifier name resolves where its segment starts. */
  readonly resolve: ResolveRegistry
  readonly commit?: boolean
  /** Held facts refused before the verifier (as `quota`): never proposed, decided elsewhere. */
  readonly excluded?: ReadonlySet<string>
}

export class SessionFinality {
  readonly runtime: FinalityRuntime
  readonly #ids = new Map<string, string>()
  readonly #keys = new Map<string, string>()

  /** Where a program body not embedded comes from (inline in its registry entry, or fetched). */
  readonly #loadBody: (ref: string) => Promise<Uint8Array>
  readonly #programs = new Map<string, AnchorQuorumProgram>()

  constructor(options: {
    readonly jets?: JetRegistry | null
    readonly onProgramReady?: (domain: string) => void
    readonly onReport?: (r: FinalityVerifierReport) => void
    readonly loadBody?: (ref: string) => Promise<Uint8Array>
  } = {}) {
    this.#loadBody = options.loadBody ?? (async ref => { throw new Error(`FINALITY_PROGRAM_UNAVAILABLE: ${ref}`) })
    this.runtime = new FinalityRuntime({
      standardJets: STANDARD_FINALITY_JETS,
      ...(options.jets !== undefined ? { jets: options.jets } : {}),
      ...(options.onProgramReady !== undefined ? { onProgramReady: options.onProgramReady } : {}),
      ...(options.onReport !== undefined ? { onReport: options.onReport } : {}),
    })
  }

  /**
   * The program a binding's verifier name resolves to where its segment starts: the embedded
   * standard build, another build with anchor-quorum's ABI (its bytes loaded and checked against
   * the ref), or, for a name the registry lacks or a profile this session cannot run, a program
   * that never loads (the segment decides nothing, `FINALITY_PROGRAM_UNAVAILABLE`).
   */
  #programFor(name: string, entry: Omit<RegistrySegment, 'from'> | undefined): AnchorQuorumProgram {
    if (entry?.ref === ANCHOR_QUORUM_PROGRAM.ref && entry.profile === ANCHOR_QUORUM_PROFILE) return ANCHOR_QUORUM_PROGRAM
    const ref = entry?.ref ?? `registry:${name}`
    const key = `${name}\u0000${ref}\u0000${entry?.profile ?? ''}`
    let program = this.#programs.get(key)
    if (program === undefined) {
      const refusal = entry === undefined ? `REGISTRY_NAME_UNKNOWN: ${name}`
        : entry.registry !== 'finality' || entry.profile !== ANCHOR_QUORUM_PROFILE ? `FINALITY_PROFILE_UNSUPPORTED: ${name} (${entry.registry}, ${entry.profile})` : null
      program = anchorQuorumProgram(name, ref, refusal === null ? () => this.#loadBody(ref) : async () => { throw new Error(refusal) })
      this.#programs.set(key, program)
    }
    return program
  }

  /** The id votes name a voter by: that of its key as an author. */
  voterId(key: string): string {
    let id = this.#ids.get(key)
    if (id === undefined) {
      id = bytesToHex(authorId('ml-dsa-65', hexToBytes(key)))
      this.#ids.set(key, id)
      this.#keys.set(id, key)
    }
    return id
  }

  /** Seed `domain`'s verifier states again from its book (`FinalityRuntime.forget`). */
  forget(domain: string): void {
    this.runtime.forget(domain)
  }

  /** What a domain's book linked: a vote, a fork. */
  evidence(domain: string, e: VoteEvidence): void {
    this.runtime.evidence(domain, e)
  }

  noteAuthored(domain: string, copies: readonly string[], t: number): void {
    for (const copy of copies) this.runtime.noteAuthored(domain, copy, t)
  }

  record(domain: string): DomainDecisionRecord {
    return this.runtime.record(domain)
  }

  /** Decide `domain` (or answer its record when nothing changed), as `DomainDecisions` over public keys. */
  decide(domain: string, input: DecideFinalityInput): DomainDecisions {
    const ceiling = input.isAuthority ? Number.POSITIVE_INFINITY : input.authorityFinal
    // A rotation applies only once the authority domain is final behind it (§7)
    const applied = input.bindings.filter((b, i) => i === 0 || input.isAuthority || b.from - 1 <= input.authorityFinal)
    // A segment a checkpoint covers whole has nothing left to decide, and its signers may be gone
    const floorMs = input.floor
    const known = floorMs === undefined ? applied : applied.filter((_, i) => i === applied.length - 1 || applied[i + 1]!.from - 1 > floorMs)
    const bindings: BindingSegmentInput[] = known.map(b => {
      const policy = settlementOf(b.verifier)
      // The verifier name resolves where the segment starts: a later rotation of the entry never changes it
      const program = policy === null ? null : this.#programFor(b.verifier.verifier, input.resolve(b.verifier.verifier, b.from))
      const context = (range: { readonly from: number }): VoteContext => {
        const p = policy!
        const segments = input.segmentsOf(p).map(s => ({ ...s, signers: s.signers.map(k => this.voterId(k)), ...(s.stopped !== undefined ? { stopped: s.stopped.map(k => this.voterId(k)) } : {}) }))
        const floors = [input.floor, Number.isFinite(range.from) ? range.from - 1 : undefined].filter((x): x is number => x !== undefined)
        const floor = floors.length === 0 ? undefined : Math.max(...floors)
        return {
          quorum: p.quorum, equivocators: p.equivocators, segments,
          // An application domain's signer sets, and its bindings, are known only through the authority's cut
          signersKnownThrough: input.isAuthority ? Number.POSITIVE_INFINITY : input.authorityFinal,
          selfDetermined: input.isAuthority && p.roles.length > 0,
          // Listings before this binding segment belong to the one before it
          ...(floor !== undefined ? { floor } : {}),
          ...(input.genesisMs !== undefined ? { genesisMs: input.genesisMs } : {}),
        }
      }
      return {
        from: b.from, bindingRef: bindingRefOf(b.verifier, program?.ref ?? null), program, context,
        waitingOn: (extra: Uint8Array) => decodeWaitingOn(extra).map(id => this.#keys.get(id) ?? id),
      }
    })
    const held = copiesOf(input.held), excluded = input.excluded === undefined ? undefined : new Set(input.held.filter(f => input.excluded!.has(f.id)).flatMap(f => f.copies))
    const evaluate = {
      held, bindings, ceiling, seed: input.seed, commit: input.commit !== false,
      ownBindings: input.isAuthority,
      ...(excluded !== undefined ? { excluded } : {}),
    }
    return byFact(input.held, this.runtime.evaluate(domain, evaluate))
  }

  /** Apply the last trial of `domain` (`decide(..., { commit: false })`). */
  commit(domain: string, held: readonly HeldFact[]): DomainDecisions {
    return byFact(held, this.runtime.commit(domain, { held: copiesOf(held), ceiling: Number.POSITIVE_INFINITY }))
  }
}

/** Voters list copies, and each counts by itself. */
export const copiesOf = (held: readonly HeldFact[]) => held.flatMap(f => f.copies.map(id => ({ id, t: f.t, aliases: [id] })))

/**
 * What is decided of each fact: one copy that is in brings it in. With several copies it is refused only once
 * the domain is final past it, since voters may have listed one that isn't here yet.
 */
export function byFact(held: readonly HeldFact[], { decisions: byCopy, finalThroughMs, waitingOn }: Pick<DomainDecisions, 'decisions' | 'finalThroughMs' | 'waitingOn'>): DomainDecisions {
  const decisions = new Map<string, FactDecision>()
  for (const { id, copies, t } of held) {
    const said = copies.map(copy => byCopy.get(copy))
    if (said.includes('accepted')) decisions.set(id, 'accepted')
    else if (said.length > 0 && said.every(d => d === 'refused') && (copies[0] === id || (finalThroughMs !== null && t <= finalThroughMs))) decisions.set(id, 'refused')
  }
  return { decisions, finalThroughMs, waitingOn }
}
