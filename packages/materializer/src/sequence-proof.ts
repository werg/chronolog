import type {JsonValue} from '@chronolog/protocol'
import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { FuelMeter } from './wasm-sandbox.js'
import { FuelMeter as Meter } from './wasm-sandbox.js'
import { createSequenceReceiptVerifier } from './sequence-proof-runtime.js'
import { normalizeSequenceProgram } from './sequence-program.js'
import { normalizeSequenceSignatures, verifySequenceSignatures, type SequenceExternalAuthentication, type SequenceSignatureRow } from './sequence-external-auth.js'

export type SequenceScalar = null | boolean | number | string
export type SequenceExpression =
  | { readonly op: 'literal'; readonly value: SequenceScalar }
  | { readonly op: 'field' | 'exists'; readonly path: readonly string[] }
  | { readonly op: 'eq' | 'lt' | 'le' | 'add' | 'sub' | 'mul'; readonly left: SequenceExpression; readonly right: SequenceExpression }
  | { readonly op: 'and' | 'or'; readonly args: readonly SequenceExpression[] }
  | { readonly op: 'not'; readonly arg: SequenceExpression }
  | { readonly op: 'contains'; readonly text: SequenceExpression; readonly part: SequenceExpression }
export interface SequenceProgram {
  /** Optional final predicate over { value, count, total }; only its result is disclosed. */
  readonly result?: SequenceExpression
  readonly profile: { readonly kind: 'signed-updates' | 'records' }
  readonly filter: SequenceExpression
  readonly output: { readonly kind: 'count' | 'any' | 'all' | 'snapshot' } |
    { readonly kind: 'sum' | 'min' | 'max' | 'last'; readonly value: SequenceExpression }
}
export interface SequenceProof { readonly receipt: Uint8Array; readonly journal: Uint8Array }
export interface SequenceAuthenticationProof extends SequenceProof { readonly signatures?: readonly SequenceSignatureRow[] }
export interface SequenceProofBundle { readonly projection: SequenceProof; readonly authentication: readonly SequenceAuthenticationProof[] }
export interface SequenceProofLimits { readonly fuel?: FuelMeter; readonly maxMemoryBytes?: number }
export interface SequenceAuthentication {
  readonly format: 'chronolog-sequence-auth/v1'
  readonly source: string
  readonly commitment: string
  readonly coverage: readonly string[]
}
export interface SequenceProjection {
  readonly format: 'chronolog-sequence-projection/v1'
  readonly source: string
  readonly authentication: readonly SequenceAuthentication[]
  readonly coverage: readonly string[]
  readonly program: SequenceProgram
  readonly output: SequenceScalar | { readonly commitment: string }
}
export interface SequenceRequirement {
  /** Independently selected source, never inferred from an incoming proof. */
  readonly source: string
  /** Independently selected exact computation; signed-updates does not imply source acceptance. */
  readonly program: SequenceProgram
  /** Accumulated source evidence. No clock or freshness oracle. */
  readonly coverage: readonly string[]
}

function canonical(value: unknown, depth = 0): string {
  if (depth > 40) throw new Error('SEQUENCE_VALUE_DEPTH')
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value)
  if (typeof value === 'number' && Number.isSafeInteger(value)) return JSON.stringify(value)
  if (Array.isArray(value)) return `[${value.map(v => canonical(v, depth + 1)).join(',')}]`
  if (typeof value === 'object' && value !== null && Object.getPrototypeOf(value) === Object.prototype) {
    return `{${Object.keys(value).sort().map(k => `${JSON.stringify(k)}:${canonical((value as Record<string, unknown>)[k], depth + 1)}`).join(',')}}`
  }
  throw new Error('SEQUENCE_VALUE_INVALID')
}
function journal(bytes: Uint8Array): unknown {
  if (!(bytes instanceof Uint8Array) || bytes.length > 32768) throw new Error('SEQUENCE_JOURNAL_LIMIT')
  return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)) as unknown
}
function ids(values: readonly string[]): boolean {
  return Array.isArray(values) && values.length <= 256 && values.every((v, i) => typeof v === 'string' && /^[0-9a-f]{64}$/u.test(v) && (i === 0 || values[i - 1]! < v))
}

/** A valid query receipt alone is INSUFFICIENT: every named authentication receipt is mandatory.
 * This verifier grants no target permissions and never installs a TopicKernel snapshot. */
export async function createSequenceProofVerifier(wasm: Uint8Array | undefined, options: {
  readonly precompiledModules?: Readonly<Record<string, WebAssembly.Module>>
} = {}): Promise<{
  /** Authenticate evidence even when its coverage is incomparable with current knowledge.
   * Persist the coverage union before deciding whether its output is usable. */
  verifyEvidence(bundle: SequenceProofBundle, requirement: Pick<SequenceRequirement, 'source' | 'program'>, limits?: SequenceProofLimits): SequenceProjection
  verify(bundle: SequenceProofBundle, requirement: SequenceRequirement, limits?: SequenceProofLimits): SequenceProjection
}> {
  const verifier = await createSequenceReceiptVerifier(wasm, options)
  // Only successful authentication checks enter this bounded, process-local cache.
  const authenticated = new Map<string, { encoded: string; fuel: number }>()
  const verifyEvidence = (bundle: SequenceProofBundle, requirement: Pick<SequenceRequirement, 'source' | 'program'>, limits: SequenceProofLimits = {}): SequenceProjection => {
    if (!/^[0-9a-f]{64}$/u.test(requirement.source)) throw new Error('SEQUENCE_REQUIREMENT_INVALID')
    const program = normalizeSequenceProgram(requirement.program)
    if (!Array.isArray(bundle.authentication) || bundle.authentication.length < 1 || bundle.authentication.length > 16) throw new Error('SEQUENCE_BATCH_LIMIT')
    const meter = limits.fuel ?? new Meter(2_000_000)
    const shared = { ...limits, fuel: meter }
    if (!(bundle.projection.receipt instanceof Uint8Array) || !(bundle.projection.journal instanceof Uint8Array) ||
        bundle.projection.receipt.length > 1024 * 1024 || bundle.projection.journal.length > 32768) throw new Error('SEQUENCE_PROOF_BYTES_INVALID')
    // Copy before verifying or parsing, including SharedArrayBuffer-backed inputs.
    const projectionProof = { receipt: Uint8Array.from(bundle.projection.receipt), journal: Uint8Array.from(bundle.projection.journal) }
    verifier.verify(projectionProof, shared)
    const p = journal(projectionProof.journal) as SequenceProjection
    if (p.format !== 'chronolog-sequence-projection/v1' || p.source !== requirement.source ||
        canonical(normalizeSequenceProgram(p.program)) !== canonical(program)) throw new Error('SEQUENCE_QUERY_MISMATCH')
    if (!ids(p.coverage)) throw new Error('SEQUENCE_COVERAGE_INVALID')
    if (p.authentication.length !== bundle.authentication.length) throw new Error('SEQUENCE_AUTHENTICATION_MISSING')
    const supplied = new Set<string>()
    for (const proof of bundle.authentication as readonly SequenceAuthenticationProof[]) {
      if (!(proof.receipt instanceof Uint8Array) || !(proof.journal instanceof Uint8Array) || proof.receipt.length > 1024 * 1024 || proof.journal.length > 32768) throw new Error('SEQUENCE_PROOF_BYTES_INVALID')
      const owned = { receipt: Uint8Array.from(proof.receipt), journal: Uint8Array.from(proof.journal) }
      const signatures = proof.signatures === undefined ? undefined : normalizeSequenceSignatures(proof.signatures)
      const table = signatures === undefined ? '' : canonical(signatures)
      const key = `${bytesToHex(sha256Sync(owned.receipt))}:${bytesToHex(sha256Sync(owned.journal))}:${bytesToHex(sha256Sync(utf8(table)))}`
      meter.charge(Math.ceil((owned.receipt.length + owned.journal.length) / 32768) + 1)
      meter.charge(Math.ceil(table.length / 32768))
      const cached = authenticated.get(key)
      let encoded: string
      if (cached === undefined) {
        const before = meter.used
        verifier.verify(owned, shared)
        const statement = journal(owned.journal) as SequenceAuthentication | SequenceExternalAuthentication
        if ((statement.format === 'chronolog-sequence-external-auth/v1') !== (signatures !== undefined)) throw new Error('SEQUENCE_AUTHENTICATION_KIND_MISMATCH')
        const a = statement.format === 'chronolog-sequence-external-auth/v1' ? verifySequenceSignatures(statement, signatures!, meter) : statement
        if (a.format !== 'chronolog-sequence-auth/v1' || !ids(a.coverage)) throw new Error('SEQUENCE_AUTHENTICATION_INVALID')
        encoded = canonical(a)
        if (authenticated.size >= 64) authenticated.delete(authenticated.keys().next().value!)
        authenticated.set(key, { encoded, fuel: meter.used - before })
      } else {
        // Cache changes wall time, never consensus fuel or acceptance at a fuel limit.
        meter.charge(cached.fuel)
        encoded = cached.encoded
      }
      if (supplied.has(encoded)) throw new Error('SEQUENCE_AUTHENTICATION_DUPLICATE')
      supplied.add(encoded)
    }
    if (p.authentication.some(a => !supplied.has(canonical(a)))) throw new Error('SEQUENCE_AUTHENTICATION_MISMATCH')
    return p
  }
  return {
    verifyEvidence,
    verify(bundle, requirement, limits) {
      if (!ids(requirement.coverage)) throw new Error('SEQUENCE_REQUIREMENT_INVALID')
      const projection = verifyEvidence(bundle, requirement, limits)
      if (requirement.coverage.some(id => !projection.coverage.includes(id))) throw new Error('SEQUENCE_COVERAGE_INCOMPLETE')
      return projection
    },
  }
}

/** Verify a disclosed closed-profile snapshot opening against an independently verified projection.
 * This is not a native execution-state checkpoint and must not bypass snapshot replay/admission. */
export function sequenceSnapshotCommitment(input: {
  readonly source: string
  readonly coverage: readonly string[]
  readonly state: JsonValue
  readonly salt: Uint8Array
}): string {
  if (!/^[0-9a-f]{64}$/u.test(input.source) || !ids(input.coverage) || input.salt.length !== 32) throw new Error('SEQUENCE_SNAPSHOT_INPUT_INVALID')
  const domain = utf8('chronolog/sequence-snapshot/v1')
  const body = utf8(canonical([input.source, input.coverage, [...input.salt], input.state]))
  const bytes = new Uint8Array(4 + domain.length + 1 + body.length)
  new DataView(bytes.buffer).setUint32(0, domain.length)
  bytes.set(domain, 4); bytes.set(body, 5 + domain.length)
  return bytesToHex(sha256Sync(bytes))
}
