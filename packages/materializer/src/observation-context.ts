import type { ObservationDisclosureVerdict } from './observation-disclosure.js'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { computeCasHash, type ContentAddressedStore } from '@chronolog/records'
import { joinObservationCoverage, observationId, normalizeObservationCertificate, normalizeObservationProjection, resolveObservationCoverage, type ObservationCertificate, type ObservationProjection } from './observations.js'
import { verifyPublicObservation } from './observation-verifier.js'
import { MissingDependencyError, OperationalTimeoutError, UnsupportedReducerRuntimeError, type QuickJsSandboxOptions } from './quickjs-sandbox.js'
import { ReducerStuckError } from './wasm-sandbox.js'
import { jsonDigest } from './json-tree.js'

export function observationContextKey(source: string, projection: ObservationProjection): string {
  if (!/^[0-9a-f]{64}$/u.test(source)) throw new Error('OBSERVATION_SOURCE_INVALID')
  return canonicalJson([source, normalizeObservationProjection(projection)] as unknown as JsonValue)
}

/** Created only by replay verification. Durable records contain refs, never cached verdicts. */
export class VerifiedObservationContext {
  private constructor(
    readonly refs: readonly string[],
    readonly digest: string,
    readonly values: Readonly<Record<string, JsonValue>>,
    private readonly certificates: readonly ObservationCertificate[],
    private readonly disclosures: readonly {readonly id:string;readonly verdict:ObservationDisclosureVerdict}[],
  ) { Object.freeze(this) }

  static async verify(refs: readonly string[], options: {
    readonly cas: ContentAddressedStore
    readonly fuelBudget: number
    readonly maxMemoryBytes: number
    readonly sandboxOptions?: QuickJsSandboxOptions
  }): Promise<VerifiedObservationContext> {
    const canonical = [...new Set(refs)].sort()
    const certificates: ObservationCertificate[] = []
    const disclosures: {id:string;verdict:ObservationDisclosureVerdict}[] = []
    // Verification limits are per certificate. Transport quotas are operational, not a way to invalidate an entire accepted context.
    for (const ref of canonical) {
      const verdict = await verifyPublicObservation({ ...options, ref }) as unknown as { certificate: JsonValue; disclosure?: ObservationDisclosureVerdict }
      const c = normalizeObservationCertificate(verdict.certificate)
      certificates.push(c)
      if (verdict.disclosure !== undefined) disclosures.push({id:observationId(c),verdict:verdict.disclosure})
    }
    return VerifiedObservationContext.build(canonical, certificates, disclosures)
  }

  static join(contexts: readonly VerifiedObservationContext[]): VerifiedObservationContext {
    return VerifiedObservationContext.build([...new Set(contexts.flatMap(c => c.refs))].sort(), contexts.flatMap(c => c.certificates), contexts.flatMap(c => c.disclosures))
  }

  private static build(canonical: readonly string[], certificates: readonly ObservationCertificate[], disclosures: readonly {readonly id:string;readonly verdict:ObservationDisclosureVerdict}[]): VerifiedObservationContext {
    const groups = new Map<string, ObservationCertificate[]>()
    const sourceCoverage=new Map<string,readonly string[]>()
    for (const c of certificates) sourceCoverage.set(c.source,joinObservationCoverage([sourceCoverage.get(c.source)??[],c.coverage]))
    for (const c of certificates) {
      const key = observationContextKey(c.source, c.projection)
      const group = groups.get(key) ?? []
      group.push(c)
      groups.set(key, group)
    }
    const values: Record<string, JsonValue> = Object.create(null) as Record<string, JsonValue>
    for (const [key, certificates] of groups) {
      const resolved = resolveObservationCoverage(certificates,sourceCoverage.get(certificates[0]!.source))
      const sufficient = resolved.sufficient[0]
      values[key] = { status: sufficient === undefined ? 'reconciling' : 'verified',
        required: [...resolved.required], result: sufficient === undefined ? null : sufficient.result,
        disclosures: [...new Set(disclosures.filter(d => resolved.sufficient.some(c => observationId(c) === d.id)).map(d => canonicalJson(d.verdict as unknown as JsonValue)))].sort().map(text => JSON.parse(text) as JsonValue) }
    }
    // Verified contexts accumulate many independently bounded certificates. Their combined
    // values are a Merkle tree, not another single 64 KiB protocol message.
    const digest=computeCasHash(utf8(canonicalJson({format:'chronolog-observation-context/v1',valuesRoot:jsonDigest(values).hash})))
    return new VerifiedObservationContext(Object.freeze(canonical), digest, Object.freeze(values), Object.freeze([...certificates]), Object.freeze([...disclosures]))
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
  readonly missing = new Set<string>()

  async update(refs: readonly string[], options: Parameters<typeof VerifiedObservationContext.verify>[1], allowMissing = true): Promise<VerifiedObservationContext> {
    const canonical = [...new Set(refs)].sort()
    this.missing.clear()
    for (const ref of canonical) {
      if (this.#verified.has(ref) || this.#invalid.has(ref)) continue
      try {
        this.#verified.set(ref, await VerifiedObservationContext.verify([ref], options))
      } catch (error) {
        if (error instanceof MissingDependencyError) {
          if (!allowMissing) throw error
          this.missing.add(error.hash)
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
