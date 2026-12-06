import { sandboxOptionsOf } from './sandbox-options.js'
import { type ReplayPartition, normalizeAuthorityQuery, type AuthorityQuery } from '@chronolog/protocol'
import type { VerifiedObservationContext } from './observation-context.js'
import { observationVerificationBudget } from './observation-limits.js'
import { normalizeSequenceProgram } from './sequence-program.js'
import type { SequenceProgram } from './sequence-proof.js'
import type { SequenceProofRefs } from './sequence-proof-cas.js'
import { SEQUENCE_VERIFIER_CAS_REF } from './sequence-proof-artifact.js'
import { jsonDigest } from './json-tree.js'
import { OBSERVATION_LIMITS } from './observation-limits.js'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, decodeLogGenesis, normalizeJsonValue, type ComputationResult, type JsonValue } from '@chronolog/protocol'
import { casRef, computeCasHash, decodeDerivationNode, derivationInput, parseCasRef, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import { readReplayDerivationShape, runReplayDerivation, REPLAY_RUNTIME } from './replay-derivation.js'
import { MissingDependencyError, type QuickJsSandboxOptions } from './quickjs-sandbox.js'

const HASH = /^[0-9a-f]{64}$/u
const REF = /^cas:sha256-[0-9a-f]{64}$/u
const MAX_COVERAGE = 1_000_000
const MAX_PROOF_COVERAGE = 128
const MAX_PATH = 32

/** A projection has no host callbacks, ambient imports, diagnostics or hidden query state. */
export interface JsonPathObservationProjection {
  readonly kind: 'json-path'
  readonly topic: string
  readonly path: readonly (string | number)[]
}

export interface QueryObservationProjection {
  readonly kind:'query'
  readonly topic:string
  readonly input:JsonValue
}

export interface SequenceObservationProjection { readonly kind: 'sequence'; readonly program: SequenceProgram }
export interface ProvedSequenceObservationProjection {
  readonly kind: 'sequence'
  readonly program: SequenceProgram & {readonly profile: {readonly kind: 'signed-updates' | 'records'}}
}

export interface OutboxObservationProjection { readonly kind: 'outbox-message'; readonly requestKey: string; readonly index: number }

export interface AuthorityObservationProjection {readonly kind: 'authority'; readonly query: AuthorityQuery}

export type ObservationProjection = AuthorityObservationProjection | JsonPathObservationProjection | QueryObservationProjection | SequenceObservationProjection | OutboxObservationProjection

/** Portable computation evidence. Routing and target-local relationship IDs are not computation inputs. */
export interface ReplayObservationCertificate {
  readonly format: 'chronolog-observation/v1'
  readonly source: string
  readonly replay: {readonly profile:'operation-sequence/v1'; readonly genesisRef:string; readonly historyRef:string; readonly partition:ReplayPartition; readonly observationRefs:readonly string[]}
  readonly projection: ObservationProjection
  readonly coverage: {readonly sequence:string;readonly count:number}
  readonly result: { readonly present: boolean; readonly value: JsonValue }
}

export interface ProofObservationCertificate {
  readonly format: 'chronolog-observation/v1'
  readonly source: string
  readonly proof: SequenceProofRefs & {
    readonly profile: 'risc0-sequence/v1'
    readonly verifierRef: string
  }
  readonly projection: ProvedSequenceObservationProjection
  readonly coverage: readonly string[]
  readonly result: { readonly present: true; readonly value: JsonValue }
}

/** A content-opening witness over an ordinary verified source query. It asserts no separate execution semantics. */
export interface OutboxObservationCertificate {
  readonly format: 'chronolog-observation/v1'
  readonly source: string
  readonly outbox: {
    readonly profile: 'outbox-opening/v2'
    readonly operationRef: string
    readonly executionRef: string
    readonly leafRef: string
    readonly siblings: readonly string[]
  }
  readonly projection: OutboxObservationProjection
  readonly coverage: { readonly sequence: string; readonly count: number }
  readonly result: { readonly present: boolean; readonly value: JsonValue }
}

export type AuthorityObservationCertificate = ReplayObservationCertificate & {
  readonly projection: AuthorityObservationProjection
}

export type ObservationCertificate = ReplayObservationCertificate | ProofObservationCertificate | OutboxObservationCertificate

export interface VerifiedObservation {
  readonly certificate: ObservationCertificate
  readonly id: string
  readonly assurance: 'replayed-from-genesis' | 'proved-from-genesis' | 'replayed-outbox'
}

export interface ObservationVerifierOptions {
  readonly observationContext?: VerifiedObservationContext
  readonly cas: ContentAddressedStore
  readonly partition?: CasPartition
  readonly sandboxOptions?: QuickJsSandboxOptions
}

function record(raw: unknown): Record<string, unknown> {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('OBSERVATION_INVALID')
  return raw as Record<string, unknown>
}

function keys(raw: Record<string, unknown>, expected: readonly string[]): void {
  if (Object.keys(raw).length !== expected.length || expected.some(key => !Object.hasOwn(raw, key))) throw new Error('OBSERVATION_INVALID')
}

/** Canonical set encoding; duplicates are rejected at the certificate boundary. */
export function observationCoverage(raw: readonly string[]): readonly string[] {
  if (!Array.isArray(raw) || raw.length > MAX_COVERAGE || raw.some(id => typeof id !== 'string' || !HASH.test(id))) throw new Error('OBSERVATION_COVERAGE_INVALID')
  return [...new Set<string>(raw)].sort()
}

export function observationCoverageRelation(candidate: readonly string[], required: readonly string[]): 'equal' | 'superset' | 'subset' | 'incomparable' {
  const a = new Set(observationCoverage(candidate)), b = new Set(observationCoverage(required))
  const aHasB = [...b].every(id => a.has(id)), bHasA = [...a].every(id => b.has(id))
  return aHasB ? bHasA ? 'equal' : 'superset' : bHasA ? 'subset' : 'incomparable'
}

export function normalizeObservationProjection(raw: unknown): ObservationProjection {
  const p = record(raw)
  if (p.kind === 'authority') {keys(p, ['kind', 'query']); return {kind:'authority',query:normalizeAuthorityQuery(p.query)}}
  if (p.kind === 'outbox-message') {
    keys(p, ['kind', 'requestKey', 'index'])
    if (typeof p.requestKey !== 'string' || !HASH.test(p.requestKey) || typeof p.index !== 'number' || !Number.isInteger(p.index) || p.index < 0 || p.index >= 256) throw new Error('OBSERVATION_PROJECTION_INVALID')
    return { kind: 'outbox-message', requestKey: p.requestKey, index: p.index }
  }
  if (p.kind === 'sequence') { keys(p, ['kind', 'program']); return { kind: 'sequence', program: normalizeSequenceProgram(p.program) } }
  if (p.kind === 'query') {
    keys(p,['kind','topic','input'])
    if (typeof p.topic!=='string' || p.topic.length===0 || p.topic.length>256) throw new Error('OBSERVATION_PROJECTION_INVALID')
    const input=normalizeJsonValue(p.input)
    if (canonicalJson(input).length>16384) throw new Error('OBSERVATION_PROJECTION_INVALID')
    return {kind:'query',topic:p.topic,input}
  }
  keys(p, ['kind', 'topic', 'path'])
  if (p.kind !== 'json-path' || typeof p.topic !== 'string' || p.topic.length === 0 || p.topic.length > 256 ||
      !Array.isArray(p.path) || p.path.length > MAX_PATH || p.path.some(key =>
        !(typeof key === 'string' && key.length <= 256) && !(typeof key === 'number' && Number.isSafeInteger(key) && key >= 0))) throw new Error('OBSERVATION_PROJECTION_INVALID')
  return { kind: 'json-path', topic: p.topic, path: [...(p.path as (string | number)[])] }
}

export function normalizeObservationCertificate(raw: unknown): ObservationCertificate {
  const c = record(raw)
  if (Object.hasOwn(c, 'outbox')) {
    keys(c, ['format', 'source', 'outbox', 'projection', 'coverage', 'result'])
    const n = record(c.outbox), result = record(c.result), projection = normalizeObservationProjection(c.projection), coverage = record(c.coverage)
    keys(n, ['profile', 'operationRef', 'executionRef', 'leafRef', 'siblings'])
    keys(result, ['present', 'value']); keys(coverage, ['sequence', 'count'])
    if (c.format !== 'chronolog-observation/v1' || typeof c.source !== 'string' || !HASH.test(c.source) || n.profile !== 'outbox-opening/v2' ||
        [n.operationRef, n.executionRef, n.leafRef].some(ref => typeof ref !== 'string' || !REF.test(ref)) ||
        !Array.isArray(n.siblings) || n.siblings.length > 8 || n.siblings.some(hash => typeof hash !== 'string' || !REF.test(hash)) ||
        projection.kind !== 'outbox-message' || typeof coverage.sequence !== 'string' || !REF.test(coverage.sequence) ||
        typeof coverage.count !== 'number' || !Number.isSafeInteger(coverage.count) || coverage.count < 0 || coverage.count > MAX_COVERAGE ||
        typeof result.present !== 'boolean') throw new Error('OBSERVATION_INVALID')
    const value = normalizeJsonValue(result.value)
    if (!result.present && value !== null) throw new Error('OBSERVATION_ABSENCE_INVALID')
    return { format: 'chronolog-observation/v1', source: c.source, projection, coverage: { sequence: coverage.sequence, count: coverage.count }, result: { present: result.present, value },
      outbox: { profile: 'outbox-opening/v2', operationRef: n.operationRef as string, executionRef: n.executionRef as string,
        leafRef: n.leafRef as string, siblings: [...n.siblings as string[]] } }
  }
  if (Object.hasOwn(c, 'proof')) {
    keys(c, ['format', 'source', 'proof', 'projection', 'coverage', 'result'])
    const proof = record(c.proof), result = record(c.result)
    keys(proof, ['profile', 'projection', 'authentication', 'verifierRef'])
    keys(result, ['present', 'value'])
    const claimed = record(c.projection)
    if (claimed.kind === 'authority')
      throw new Error('OBSERVATION_AUTHORITY_PROOF_UNQUALIFIED')
    const rawProjection = normalizeObservationProjection(c.projection)
    if (rawProjection.kind !== 'sequence') throw new Error('OBSERVATION_INVALID')
    const profile = rawProjection.program.profile
    const projection: ProvedSequenceObservationProjection = {kind:'sequence',program:{...rawProjection.program,profile}}
    const receipt = (raw: unknown, authentication = false) => {
      const p = record(raw)
      const extra = authentication && Object.hasOwn(p, 'signaturesRef')
      keys(p, ['receiptRef', 'journalRef', ...(extra ? ['signaturesRef'] : [])])
      if (typeof p.receiptRef !== 'string' || !REF.test(p.receiptRef) || typeof p.journalRef !== 'string' || !REF.test(p.journalRef)) throw new Error('OBSERVATION_INVALID')
      if (extra && (typeof p.signaturesRef !== 'string' || !REF.test(p.signaturesRef))) throw new Error('OBSERVATION_INVALID')
      return { receiptRef: p.receiptRef, journalRef: p.journalRef, ...(extra ? { signaturesRef: p.signaturesRef as string } : {}) }
    }
    if (c.format !== 'chronolog-observation/v1' || typeof c.source !== 'string' || !HASH.test(c.source) ||
        proof.profile !== 'risc0-sequence/v1' || proof.verifierRef !== SEQUENCE_VERIFIER_CAS_REF ||
        result.present !== true ||
        !Array.isArray(c.coverage) || c.coverage.length > MAX_PROOF_COVERAGE ||
        !Array.isArray(proof.authentication) || proof.authentication.length < 1 || proof.authentication.length > 16) throw new Error('OBSERVATION_INVALID')
    const coverage = observationCoverage(c.coverage as string[])
    if (canonicalJson(coverage) !== canonicalJson(c.coverage as JsonValue)) throw new Error('OBSERVATION_COVERAGE_NOT_CANONICAL')
    return { format: 'chronolog-observation/v1', source: c.source, projection, coverage,
      proof: { profile: 'risc0-sequence/v1', projection: receipt(proof.projection), authentication: proof.authentication.map(raw => receipt(raw, true)), verifierRef: proof.verifierRef },
      result: { present: true, value: normalizeJsonValue(result.value) } }
  }
  keys(c, ['format', 'source', 'replay', 'projection', 'coverage', 'result'])
  const replay = record(c.replay), result = record(c.result)
  keys(replay, ['profile','genesisRef','historyRef','partition','observationRefs'])
  keys(result, ['present', 'value'])
  const coverage=record(c.coverage);keys(coverage,['sequence','count'])
  if (c.format!=='chronolog-observation/v1' || typeof c.source!=='string' || !HASH.test(c.source) || replay.profile!=='operation-sequence/v1' ||
      typeof replay.genesisRef!=='string' || !REF.test(replay.genesisRef) || typeof replay.historyRef!=='string' || !REF.test(replay.historyRef) ||
      (replay.partition!=='log' && replay.partition!=='public') || !Array.isArray(replay.observationRefs) || replay.observationRefs.length>32 ||
      replay.observationRefs.some((ref,i)=>typeof ref!=='string' || !REF.test(ref) || (i>0 && (replay.observationRefs as string[])[i-1]!>=ref)) ||
      typeof result.present!=='boolean' || coverage.sequence!==replay.historyRef || typeof coverage.count!=='number' || !Number.isSafeInteger(coverage.count) || coverage.count<0 || coverage.count>MAX_COVERAGE) throw new Error('OBSERVATION_INVALID')
  const value=normalizeJsonValue(result.value)
  if (!result.present && value!==null) throw new Error('OBSERVATION_ABSENCE_INVALID')
  return {format:'chronolog-observation/v1',source:c.source,replay:{profile:replay.profile,genesisRef:replay.genesisRef,historyRef:replay.historyRef,partition:replay.partition,observationRefs:[...replay.observationRefs as string[]]},
    projection:normalizeObservationProjection(c.projection),coverage:{sequence:replay.historyRef,count:coverage.count},result:{present:result.present,value}}

}

function observationLinks(c: ObservationCertificate): string[] {
  return ('replay' in c ? [c.replay.genesisRef,c.replay.historyRef,...c.replay.observationRefs] : 'outbox' in c ? [c.outbox.operationRef,c.outbox.executionRef,c.outbox.leafRef] : [c.proof.verifierRef, ...[c.proof.projection, ...c.proof.authentication].flatMap(p => [p.receiptRef, p.journalRef]), ...c.proof.authentication.flatMap(p => p.signaturesRef === undefined ? [] : [p.signaturesRef])]).map(parseCasRef)
}

export function observationId(certificate: ObservationCertificate): string {
  const c = normalizeObservationCertificate(certificate)
  return casRef(computeCasHash(utf8(canonicalJson(c as unknown as JsonValue)), observationLinks(c)))
}

export async function putObservationCertificate(cas: ContentAddressedStore, certificate: ObservationCertificate, partition: CasPartition = 'public'): Promise<string> {
  const c = normalizeObservationCertificate(certificate)
  return casRef(await cas.put(utf8(canonicalJson(c as unknown as JsonValue)), observationLinks(c), partition))
}

export async function readObservationCertificate(cas: ContentAddressedStore, ref: string, partition: CasPartition = 'public'): Promise<ObservationCertificate> {
  const hash = parseCasRef(ref)
  const node = await cas.get(hash, partition)
  if (node === null) throw new MissingDependencyError(hash, 'cas')
  const value = normalizeObservationCertificate(JSON.parse(new TextDecoder().decode(node.bytes)))
  if (observationId(value) !== ref) throw new Error('OBSERVATION_ENCODING_INVALID')
  return value
}

/** Missing and JSON null are different statements. Paths never traverse inherited properties. */
export function projectObservation(topics: Readonly<Record<string, JsonValue>>, projection: ObservationProjection): ObservationCertificate['result'] {
  const p = normalizeObservationProjection(projection)
  if (p.kind === 'authority') throw new Error('OBSERVATION_AUTHORITY_REQUIRES_KERNEL')
  if (p.kind === 'outbox-message') throw new Error('OBSERVATION_OUTBOX_REQUIRES_WITNESS')
  if (p.kind === 'sequence') throw new Error('OBSERVATION_SEQUENCE_REQUIRES_PROFILE')
  if (p.kind === 'query') throw new Error('OBSERVATION_QUERY_REQUIRES_KERNEL')
  if (!Object.hasOwn(topics, p.topic)) return { present: false, value: null }
  let value: JsonValue = topics[p.topic]!
  for (const key of p.path) {
    if (value === null || typeof value !== 'object' ||
        (Array.isArray(value) ? typeof key !== 'number' || key >= value.length : typeof key !== 'string') ||
        !Object.hasOwn(value, key)) return { present: false, value: null }
    value = (value as Record<string | number, JsonValue>)[key]!
  }
  return { present: true, value: structuredClone(value) }
}

/** A derivation remains general computation provenance. This adapter independently checks it,
 * then exports the same canonical signed-operation sequence as the direct factory. */
export async function createObservationCertificate(replay: ComputationResult, projection: ObservationProjection, options: ObservationVerifierOptions): Promise<ReplayObservationCertificate> {
  const shape=await readReplayDerivationShape(options.cas,replay.drvRef)
  if (!shape.observationOnlyContext || shape.preState!==null || shape.casPartition!=='public') throw new Error('OBSERVATION_KERNEL_COMPOSITION_UNSUPPORTED')
  const node=await options.cas.get(parseCasRef(replay.drvRef),'public')
  if(!node)throw new MissingDependencyError(parseCasRef(replay.drvRef),'cas')
  const drv=decodeDerivationNode(node.bytes)
  if(replay.runtime!==REPLAY_RUNTIME || casRef(await runReplayDerivation(drv,options.cas,'public',options.sandboxOptions))!==replay.outputRef)throw new Error('OBSERVATION_REPLAY_MISMATCH')
  const history=derivationInput(drv,'history')
  if(!history)throw new Error('OBSERVATION_HISTORY_REQUIRED')
  const {readReplayHistory}=await import('./history.js')
  const {createSequenceObservation}=await import('./observation-sequence-verifier.js')
  const genesis=decodeLogGenesis(shape.genesisBytes)
  return createSequenceObservation({genesis,operations:(await readReplayHistory(options.cas,history,'public')).map(e=>e.signed),projection,partition:shape.partition,
    cas:options.cas,observationRefs:shape.observationRefs,
    fuelBudget:observationVerificationBudget(genesis.limits.maxFuel),maxMemoryBytes:genesis.limits.maxMemoryBytes,...(options.sandboxOptions?{sandboxOptions:options.sandboxOptions}:{})})
}

/** Verification says nothing about disclosure permission or target-local authority. */
export async function verifyObservationCertificate(raw: unknown, options: ObservationVerifierOptions): Promise<VerifiedObservation> {
  const candidate = normalizeObservationCertificate(raw)
  if ('outbox' in candidate) {
    const { verifyPublicObservation } = await import('./observation-verifier.js')
    const ref = await putObservationCertificate(options.cas, candidate)
    await verifyPublicObservation({ ref, cas: options.cas, fuelBudget: OBSERVATION_LIMITS.maxProofFuel, maxMemoryBytes: 256 * 1024 * 1024, sandboxOptions: sandboxOptionsOf(options.sandboxOptions) })
    return { certificate: candidate, id: ref, assurance: 'replayed-outbox' }
  }
  if ('proof' in candidate) {
    const { verifyProofObservation } = await import('./observation-proof-verifier.js')
    await verifyProofObservation(candidate, {cas:options.cas,fuelBudget:OBSERVATION_LIMITS.maxProofFuel,maxMemoryBytes:256*1024*1024,...(options.sandboxOptions === undefined ? {} : {sandboxOptions:options.sandboxOptions})})
    return {certificate:candidate,id:observationId(candidate),assurance:'proved-from-genesis'}
  }
  const {verifyPublicObservation}=await import('./observation-verifier.js')
  const id=await putObservationCertificate(options.cas,candidate)
  await verifyPublicObservation({ref:id,cas:options.cas,fuelBudget:Number.MAX_SAFE_INTEGER,maxMemoryBytes:512*1024*1024,...(options.sandboxOptions?{sandboxOptions:options.sandboxOptions}:{})})
  return {certificate:candidate,id,assurance:'replayed-from-genesis'}
}

/** Desired coverage is a join of authenticated input sets, never a producer's latest timestamp. */
export function joinObservationCoverage(sets: readonly (readonly string[])[]): readonly string[] {
  const union = new Set<string>()
  for (const set of sets) for (const id of observationCoverage(set)) {
    union.add(id)
    if (union.size > MAX_COVERAGE) throw new Error('OBSERVATION_COVERAGE_LIMIT')
  }
  return [...union].sort()
}

/** Pure model: callers supply independently verified certificates, not unverified roots. */
export function resolveObservationCoverage(certificates: readonly ObservationCertificate[], sourceCoverage: readonly string[] = []): {
  readonly required: readonly string[]
  readonly sufficient: readonly ObservationCertificate[]
  readonly status: 'pending' | 'sufficient' | 'reconciling'
} {
  if (certificates.length === 0) return { required: [], sufficient: [], status: 'pending' }
  const values = certificates.map(normalizeObservationCertificate)
  if(values.some(c=>'replay' in c || 'outbox' in c))throw new Error('OBSERVATION_VERIFIED_CONTEXT_REQUIRED')
  const first = values[0]!
  if (values.some(c => c.source !== first.source || canonicalJson(c.projection as unknown as JsonValue) !== canonicalJson(first.projection as unknown as JsonValue))) throw new Error('OBSERVATION_PARTITION_MISMATCH')
  const required = joinObservationCoverage([sourceCoverage,...values.map(c => 'replay' in c || 'outbox' in c?[]:c.coverage)])
  const sufficient = values.filter(c => !('replay' in c) && !('outbox' in c) && observationCoverageRelation(c.coverage, required) === 'equal').sort((a, b) => observationId(a) < observationId(b) ? -1 : observationId(a) > observationId(b) ? 1 : 0)
  if (sufficient.length > 1 && sufficient.some(c => canonicalJson(c.result) !== canonicalJson(sufficient[0]!.result))) throw new Error('OBSERVATION_EQUIVALENCE_FAILURE')
  return { required, sufficient, status: sufficient.length > 0 ? 'sufficient' : 'reconciling' }
}

/**
 * Foreign evidence is retained independently of the membership/outcomes it may invalidate.
 * Ingest is the only mutation: certificates are re-verified, including after cold restoration.
 * The exported manifest is a persistence/replication input, never a trusted cache of verdicts.
 */
export class ObservationEvidence {
  readonly #options: ObservationVerifierOptions
  readonly #entries = new Map<string, VerifiedObservation>()
  #context: VerifiedObservationContext | undefined

  constructor(options: ObservationVerifierOptions) { this.#options = options }

  async ingest(certificate: unknown): Promise<VerifiedObservation> {
    const c = normalizeObservationCertificate(certificate), id = await putObservationCertificate(this.#options.cas, c)
    const { VerifiedObservationContext } = await import('./observation-context.js')
    const context = await VerifiedObservationContext.verify([id], { cas: this.#options.cas, fuelBudget: Number.MAX_SAFE_INTEGER,
      maxMemoryBytes: 512 * 1024 * 1024, ...(this.#options.sandboxOptions === undefined ? {} : { sandboxOptions: this.#options.sandboxOptions }) })
    const verified: VerifiedObservation = { certificate: c, id, assurance: 'outbox' in c ? 'replayed-outbox' : 'proof' in c ? 'proved-from-genesis' : 'replayed-from-genesis' }
    this.#entries.set(id, structuredClone(verified))
    this.#context = this.#context === undefined ? context : VerifiedObservationContext.join([this.#context, context])
    return structuredClone(verified)
  }

  manifest(): readonly ObservationCertificate[] {
    return [...this.#entries.entries()].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0).map(([, item]) => structuredClone(item.certificate))
  }

  digest(): string {
    const certificatesRoot=jsonDigest([...this.#entries.keys()].sort()).hash
    return casRef(computeCasHash(utf8(canonicalJson({format:'chronolog-observation-evidence/v2',certificatesRoot}))))
  }

  resolve(source: string, projection: ObservationProjection): ReturnType<typeof resolveObservationCoverage> {
    return this.#context?.resolve(source, projection) ?? { required: [], sufficient: [], status: 'pending' }
  }
}

/** Only receipt-qualified closed profiles enter the observation protocol. */
export function observationSequenceProgram(projection: ProofObservationCertificate['projection']): SequenceProgram {
  return normalizeSequenceProgram(projection.program)
}

/** Authorship alone is not contributor eligibility for source execution knowledge. */
export function observationKnowledgeDomain(c: ObservationCertificate): string {
  return observationProjectionDomain(c.projection)
}

/** Opening a ciphertext inherits the independently verified execution dependency's coverage. */
export function observationKnowledgeContributions(c: ObservationCertificate): readonly string[] {
  if (observationKnowledgeDomain(c) === 'authority') return ['authority', 'execution']
  return [observationKnowledgeDomain(c)]
}

/** Only protocol-defined independent semantics can introduce a distinct knowledge domain. */
export function observationProjectionDomain(projection: ObservationProjection): string {
  if (projection.kind === 'authority') return 'authority'
  return projection.kind === 'sequence' && projection.program.profile.kind === 'signed-updates' ? 'authored' : 'execution'
}
