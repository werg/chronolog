import type { ObservationDisclosureVerdict } from './observation-disclosure.js'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { computeCasHash, type ContentAddressedStore } from '@chronolog/records'
import { joinObservationCoverage, observationKnowledgeDomain, observationKnowledgeContributions, observationId, normalizeObservationCertificate, normalizeObservationProjection, observationCoverageRelation, type ObservationCertificate, type ObservationProjection } from './observations.js'
import { verifyPublicObservation, isVerifiedObservationVerdict,verifiedObservationCoverage } from './observation-verifier.js'
import { MissingDependencyError, OperationalTimeoutError, UnsupportedReducerRuntimeError, type QuickJsSandboxOptions } from './quickjs-sandbox.js'
import { ReducerStuckError } from './wasm-sandbox.js'
import { jsonDigest } from './json-tree.js'

export function observationContextKey(source: string, projection: ObservationProjection): string {
  if (!/^[0-9a-f]{64}$/u.test(source)) throw new Error('OBSERVATION_SOURCE_INVALID')
  return canonicalJson([source, normalizeObservationProjection(projection)] as unknown as JsonValue)
}

/** Created only by replay verification. Durable records contain refs, never cached verdicts. */
export class VerifiedObservationContext {
  readonly #certificates: readonly ObservationCertificate[]
  readonly #disclosures: readonly {readonly id:string;readonly verdict:ObservationDisclosureVerdict}[]
  readonly #dependencies: ReadonlyMap<string,readonly string[]>
  readonly #footprints: ReadonlyMap<string,Readonly<Record<string,JsonValue>>>
  readonly #knowledge: ReadonlyMap<string,readonly {readonly domain:string;readonly coverage:readonly string[]}[]>
  readonly #sourceCoverage: ReadonlyMap<string,readonly string[]>
  readonly #resolutions: ReadonlyMap<string,readonly ObservationCertificate[]>
  private constructor(
    readonly refs: readonly string[],
    readonly digest: string,
    readonly values: Readonly<Record<string, JsonValue>>,
    certificates: readonly ObservationCertificate[],
    disclosures: readonly {readonly id:string;readonly verdict:ObservationDisclosureVerdict}[],
    dependencies: ReadonlyMap<string, readonly string[]>,
    footprints: ReadonlyMap<string, Readonly<Record<string, JsonValue>>>,
    resolutions: ReadonlyMap<string, readonly ObservationCertificate[]>,
    knowledge: ReadonlyMap<string,readonly {readonly domain:string;readonly coverage:readonly string[]}[]>,
    sourceCoverage: ReadonlyMap<string,readonly string[]>,
  ) {
    this.#knowledge=knowledge;this.#sourceCoverage=sourceCoverage
    this.#certificates=certificates;this.#disclosures=disclosures;this.#dependencies=dependencies;this.#footprints=footprints;this.#resolutions=resolutions
    Object.freeze(this)
  }

  knowledge(source:string,domain:string):readonly string[] {return [...this.#sourceCoverage.get(source+':'+domain)??[]]}

  /** Authenticated knowledge for an exact source, supplied as immutable interpretation input. */
  knowledgeFor(source: string): Readonly<Record<string, readonly string[]>> {
    if (!/^[0-9a-f]{64}$/u.test(source)) throw new Error('OBSERVATION_SOURCE_INVALID')
    const prefix = source + ':'
    return Object.fromEntries([...this.#sourceCoverage].filter(([key]) => key.startsWith(prefix))
      .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
      .map(([key, coverage]) => [key.slice(prefix.length), [...coverage]]))
  }

  resolve(source: string, projection: ObservationProjection): {
    readonly required: readonly string[]; readonly sufficient: readonly ObservationCertificate[]; readonly status: 'pending' | 'sufficient' | 'reconciling'
  } {
    const key = observationContextKey(source, projection), value = this.values[key] as { required: readonly string[] } | undefined
    const sufficient = this.#resolutions.get(key) ?? []
    return { required: [...value?.required ?? []], sufficient: sufficient.map(c => structuredClone(c)),
      status: value === undefined ? 'pending' : sufficient.length ? 'sufficient' : 'reconciling' }
  }

  static async verify(refs: readonly string[], options: {
    readonly cas: ContentAddressedStore
    readonly fuelBudget: number
    readonly maxMemoryBytes: number
    readonly sandboxOptions?: QuickJsSandboxOptions
  }): Promise<VerifiedObservationContext> {
    const canonical = [...new Set(refs)].sort()
    const verdicts: JsonValue[] = []
    // Each root owns one bounded verification DAG; contexts accumulate independent roots.
    for (const ref of canonical) verdicts.push(await verifyPublicObservation({ ...options, ref }))
    return VerifiedObservationContext.fromVerifiedVerdicts(canonical, verdicts)
  }

  /** Reuses only immutable verifier outputs; arbitrary JSON verdicts are never trusted. */
  static fromVerifiedVerdicts(refs: readonly string[], verdicts: readonly JsonValue[]): VerifiedObservationContext {
    if (refs.length !== verdicts.length) throw new Error('OBSERVATION_CONTEXT_REFS_MISMATCH')
    const certificates: ObservationCertificate[] = []
    const disclosures: {id:string;verdict:ObservationDisclosureVerdict}[] = []
    const dependencies = new Map<string, readonly string[]>()
    const footprints = new Map<string, Readonly<Record<string, JsonValue>>>()
    interface Verdict { id: string; certificate: JsonValue; disclosure?: ObservationDisclosureVerdict; dependencies?: readonly JsonValue[]; contextFootprint?: Readonly<Record<string, JsonValue>>; knowledge?:readonly {readonly domain:string;readonly coverage:readonly string[]}[] }
    const knowledge=new Map<string,readonly {readonly domain:string;readonly coverage:readonly string[]}[]>()
    const collected = new WeakMap<object, string>()
    const collect = (raw: JsonValue): string => {
      if (!isVerifiedObservationVerdict(raw)) throw new Error('OBSERVATION_VERIFIED_VERDICT_REQUIRED')
      const previous = collected.get(raw as object)
      if (previous !== undefined) return previous
      const verdict = raw as unknown as Verdict
      const c = normalizeObservationCertificate(verdict.certificate), id = observationId(c)
      collected.set(raw as object, id)
      certificates.push(c)
      const derived='replay' in c || 'outbox' in c?observationKnowledgeContributions(c).map(domain=>({domain,coverage:verifiedObservationCoverage(raw)})):[]
      if(verdict.knowledge!==undefined || derived.length)knowledge.set(id,[...derived,...verdict.knowledge??[]])
      if (verdict.disclosure !== undefined) disclosures.push({id,verdict:verdict.disclosure})
      dependencies.set(id, (verdict.dependencies ?? []).map(collect))
      // Historical witnesses contribute authenticated knowledge, without making
      // the new execution result depend on the old result remaining usable.
      if (verdict.contextFootprint !== undefined) footprints.set(id, verdict.contextFootprint)
      return id
    }
    for (const [i, raw] of verdicts.entries()) {
      if (!isVerifiedObservationVerdict(raw) || (raw as unknown as Verdict).id !== refs[i]) throw new Error('OBSERVATION_CONTEXT_REFS_MISMATCH')
      collect(raw)
    }
    return VerifiedObservationContext.build([...new Set(refs)].sort(), certificates, disclosures, dependencies, footprints, knowledge)
  }

  static join(contexts: readonly VerifiedObservationContext[]): VerifiedObservationContext {
    return VerifiedObservationContext.build([...new Set(contexts.flatMap(c => c.refs))].sort(), contexts.flatMap(c => c.#certificates), contexts.flatMap(c => c.#disclosures), new Map(contexts.flatMap(c => [...c.#dependencies])), new Map(contexts.flatMap(c => [...c.#footprints])), new Map(contexts.flatMap(c => [...c.#knowledge])))
  }

  private static build(canonical: readonly string[], certificates: readonly ObservationCertificate[], disclosures: readonly {readonly id:string;readonly verdict:ObservationDisclosureVerdict}[], dependencies: ReadonlyMap<string, readonly string[]>, footprints: ReadonlyMap<string, Readonly<Record<string, JsonValue>>>, knowledge: ReadonlyMap<string,readonly {readonly domain:string;readonly coverage:readonly string[]}[]>): VerifiedObservationContext {
    const groups = new Map<string, ObservationCertificate[]>()
    const sourceCoverage=new Map<string,readonly string[]>()
    const coverageOf=(c:ObservationCertificate):readonly string[]=>'replay' in c || 'outbox' in c?knowledge.get(observationId(c))?.find(k=>k.domain===observationKnowledgeDomain(c))?.coverage??[]:c.coverage
    for (const c of certificates) for(const domain of observationKnowledgeContributions(c)) sourceCoverage.set(c.source + ':' + domain,joinObservationCoverage([sourceCoverage.get(c.source + ':' + domain)??[],coverageOf(c)]))
    for (const c of certificates) for(const entry of knowledge.get(observationId(c))??[]) sourceCoverage.set(c.source+':'+entry.domain,joinObservationCoverage([sourceCoverage.get(c.source+':'+entry.domain)??[],entry.coverage]))
    for (const c of certificates) {
      const key = observationContextKey(c.source, c.projection)
      const group = groups.get(key) ?? []
      group.push(c)
      groups.set(key, group)
    }
    const values: Record<string, JsonValue> = Object.create(null) as Record<string, JsonValue>
    const byId = new Map(certificates.map(c => [observationId(c), c]))
    const resolved = new Map<string, readonly ObservationCertificate[]>()
    const resolve = (key: string, active = new Set<string>()): readonly ObservationCertificate[] => {
      if (active.has(key)) throw new Error('OBSERVATION_AUTHORITY_CYCLE')
      const cached = resolved.get(key)
      if (cached !== undefined) return cached
      const group = groups.get(key) ?? []
      if (!group.length) return []
      const required = sourceCoverage.get(group[0]!.source + ':' + observationKnowledgeDomain(group[0]!)) ?? []
      const next = new Set([...active, key])
      const dependencyValid = (c: ObservationCertificate): boolean => {
        const footprint = footprints.get(observationId(c))
        if (footprint !== undefined) return Object.entries(footprint).every(([dependencyKey, expected]) => {
          resolve(dependencyKey, next)
          return canonicalJson(values[dependencyKey] ?? { status: 'pending', required: [], result: null }) === canonicalJson(expected)
        })
        return (dependencies.get(observationId(c)) ?? []).every(id => {
          const dependency = byId.get(id)
          return dependency !== undefined && resolve(observationContextKey(dependency.source, dependency.projection), next).some(v => observationId(v) === id)
        })
      }
      const sufficient = group.filter(c => observationCoverageRelation(coverageOf(c), required) === 'equal' && dependencyValid(c)).sort((a,b) => observationId(a) < observationId(b) ? -1 : observationId(a) > observationId(b) ? 1 : 0)
      if (sufficient.some(c => canonicalJson(c.result) !== canonicalJson(sufficient[0]!.result))) throw new Error('OBSERVATION_EQUIVALENCE_FAILURE')
      resolved.set(key, sufficient)
      values[key] = { status: sufficient.length === 0 ? 'reconciling' : 'verified', required: [...required], result: sufficient[0]?.result ?? null,
        disclosures: [...new Set(disclosures.filter(d => sufficient.some(c => observationId(c) === d.id)).map(d => canonicalJson(d.verdict as unknown as JsonValue)))].sort().map(text => JSON.parse(text) as JsonValue) }
      return sufficient
    }
    for (const key of groups.keys()) resolve(key)
    // Verified contexts accumulate many independently bounded certificates. Their combined
    // values are a Merkle tree, not another single 64 KiB protocol message.
    const digest=computeCasHash(utf8(canonicalJson({format:'chronolog-observation-context/v1',valuesRoot:jsonDigest(values).hash})))
    const freeze=(value:unknown):void=>{if(value!==null && typeof value==='object' && !Object.isFrozen(value)){for(const child of Object.values(value))freeze(child);Object.freeze(value)}}
    freeze(values);for(const certificate of certificates)freeze(certificate);for(const disclosure of disclosures)freeze(disclosure)
    return new VerifiedObservationContext(Object.freeze(canonical), digest, Object.freeze(values), Object.freeze([...certificates]), Object.freeze([...disclosures]), new Map(dependencies), new Map(footprints), resolved, new Map(knowledge), sourceCoverage)
  }
}

/** Evidence uses the existing independently persisted/synchronized public evidence channel. */
export function observationEvidenceRefs(evidence: readonly { readonly kind: string; readonly payload: unknown; readonly data: unknown }[], logId: string): readonly string[] {
  const refs = new Set<string>()
  for (const e of evidence) {
    if (e.kind !== 'observation') continue
    if (e.payload === null || typeof e.payload !== 'object' || Array.isArray(e.payload)) continue
    const p = e.payload as Record<string, unknown>
    if (Object.keys(p).length !== 2 || p.logId !== logId || typeof p.certificate !== 'string' || !/^cas:sha256-[0-9a-f]{64}$/u.test(p.certificate) || e.data !== null) continue
    refs.add(p.certificate)
  }
  return [...refs].sort()
}


/** Verified evidence joins independently of target membership. Unavailable data has no verdict. */
export class ObservationContextTracker {
  readonly #verified = new Map<string, VerifiedObservationContext>()
  readonly #invalid = new Set<string>()
  readonly #requiresInputs = new Map<string, MissingDependencyError>()
  #activeRefs = new Set<string>()
  /** CAS objects that can complete the existing immutable evidence. */
  readonly missing = new Set<string>()

  /** Original facts require a replacement certificate with an expanded cut, not a CAS pull. */
  get inputRequirements(): readonly { readonly certificate: string; readonly source?: string; readonly factIds: readonly string[] }[] {
    return [...this.#requiresInputs].filter(([ref]) => this.#activeRefs.has(ref)).map(([certificate, error]) => ({
      certificate, ...(error.source === undefined ? {} : { source: error.source }), factIds: [error.hash],
    }))
  }

  async update(refs: readonly string[], options: Parameters<typeof VerifiedObservationContext.verify>[1], allowMissing = true): Promise<VerifiedObservationContext> {
    const canonical = [...new Set(refs)].sort()
    this.missing.clear()
    this.#activeRefs = new Set(canonical)
    for (const ref of canonical) {
      const requiresInputs = this.#requiresInputs.get(ref)
      if (requiresInputs !== undefined && !allowMissing) throw requiresInputs
      if (this.#verified.has(ref) || this.#invalid.has(ref) || requiresInputs !== undefined) continue
      try {
        this.#verified.set(ref, await VerifiedObservationContext.verify([ref], options))
      } catch (error) {
        if (error instanceof MissingDependencyError) {
          if (!allowMissing) throw error
          if (error.kind === 'op') this.#requiresInputs.set(ref, error)
          else this.missing.add(error.hash)
        } else if (error instanceof OperationalTimeoutError || error instanceof UnsupportedReducerRuntimeError || error instanceof ReducerStuckError ||
            (error instanceof Error && ['REPLAY_REDUCER_STUCK', 'SANDBOX_DISPOSED'].includes(error.message))) throw error
        else this.#invalid.add(ref)
      }
    }
    return VerifiedObservationContext.join(canonical.flatMap(ref => {
      const c = this.#verified.get(ref)
      return c === undefined ? [] : [c]
    }))
  }
}
