import { XWING_PUBLIC_KEY_BYTES } from '@chronolog/crypto'
import { DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED, rejectDeviceRegistryProofProfile } from './device-registry-proof.js'
import { DEVICE_REGISTRY_VERIFIER_CAS_REF } from './device-registry-proof-artifact.js'
import { jsonDigest } from './json-tree.js'
import { OBSERVATION_LIMITS } from './observation-limits.js'
import { TopicKernel } from './kernel.js'
import { readReplayHistoryHeaders } from './history.js'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import { canonicalJson, genesisLogId, isSigningPublicKeyHex, normalizeJsonValue, type ComputationResult, type JsonValue } from '@chronolog/protocol'
import { casRef, computeCasHash, decodeDerivationNode, derivationInput, parseCasRef, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import { readReplayCheckpoint, readReplayDerivationShape, runReplayDerivation, REPLAY_RUNTIME } from './replay-derivation.js'
import { MissingDependencyError, type QuickJsSandboxOptions } from './quickjs-sandbox.js'

const HASH = /^[0-9a-f]{64}$/u
const REF = /^cas:sha256-[0-9a-f]{64}$/u
const WRAP_KEY = new RegExp(`^[0-9a-f]{${XWING_PUBLIC_KEY_BYTES * 2}}$`, 'u')
const MAX_COVERAGE = 1_000_000
const MAX_PROOF_COVERAGE = 128
const MAX_PATH = 32

/** A projection has no host callbacks, ambient imports, diagnostics or hidden query state. */
export interface JsonPathObservationProjection {
  readonly kind: 'json-path'
  readonly topic: string
  readonly path: readonly (string | number)[]
}

export interface DeviceAuthorizationProjection {
  readonly kind: 'device-authorized'
  readonly target: string
  readonly publicKey: string
  readonly wrapKey: string
}

export interface QueryObservationProjection {
  readonly kind:'query'
  readonly topic:string
  readonly input:JsonValue
}

export type ObservationProjection = JsonPathObservationProjection | DeviceAuthorizationProjection | QueryObservationProjection

/** Portable computation evidence. Routing and target-local relationship IDs are not computation inputs. */
export interface ReplayObservationCertificate {
  readonly format: 'chronolog-observation/v1'
  readonly source: string
  readonly replay: ComputationResult
  readonly projection: ObservationProjection
  readonly coverage: readonly string[]
  readonly result: { readonly present: boolean; readonly value: JsonValue }
}

export interface ProofObservationCertificate {
  readonly format: 'chronolog-observation/v1'
  readonly source: string
  readonly proof: {
    readonly profile: 'risc0-device-registry/v2'
    readonly receiptRef: string
    readonly journalRef: string
    readonly verifierRef: string
  }
  readonly projection: DeviceAuthorizationProjection
  readonly coverage: readonly string[]
  readonly result: { readonly present: true; readonly value: boolean }
}

export type ObservationCertificate = ReplayObservationCertificate | ProofObservationCertificate

export interface VerifiedObservation {
  readonly certificate: ObservationCertificate
  readonly id: string
  readonly assurance: 'replayed-from-genesis' | 'proved-from-genesis'
}

export interface ObservationVerifierOptions {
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
  if (p.kind === 'device-authorized') {
    keys(p, ['kind','target','publicKey','wrapKey'])
    if (typeof p.target !== 'string' || !HASH.test(p.target) || !isSigningPublicKeyHex(p.publicKey) ||
        typeof p.wrapKey !== 'string' || !WRAP_KEY.test(p.wrapKey)) throw new Error('OBSERVATION_PROJECTION_INVALID')
    return {kind:'device-authorized',target:p.target,publicKey:p.publicKey,wrapKey:p.wrapKey}
  }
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
  if (Object.hasOwn(c, 'proof')) {
    // Keep every proof boundary closed until the locally pinned backend qualifies.
    // Normalization validates the statement's shape; it never authenticates it.
    if (!DEVICE_REGISTRY_PROOF_PROFILE_SUPPORTED) return rejectDeviceRegistryProofProfile()
    keys(c, ['format', 'source', 'proof', 'projection', 'coverage', 'result'])
    const proof = record(c.proof), result = record(c.result)
    keys(proof, ['profile', 'receiptRef', 'journalRef', 'verifierRef'])
    keys(result, ['present', 'value'])
    const projection = normalizeObservationProjection(c.projection)
    if (c.format !== 'chronolog-observation/v1' || typeof c.source !== 'string' || !HASH.test(c.source) ||
        proof.profile !== 'risc0-device-registry/v2' ||
        typeof proof.receiptRef !== 'string' || !REF.test(proof.receiptRef) ||
        typeof proof.journalRef !== 'string' || !REF.test(proof.journalRef) ||
        typeof proof.verifierRef !== 'string' || !REF.test(proof.verifierRef) ||
        projection.kind !== 'device-authorized' || result.present !== true || typeof result.value !== 'boolean' ||
        !Array.isArray(c.coverage) || c.coverage.length > MAX_PROOF_COVERAGE) throw new Error('OBSERVATION_INVALID')
    if (proof.verifierRef !== DEVICE_REGISTRY_VERIFIER_CAS_REF) throw new Error('OBSERVATION_PROOF_VERIFIER_MISMATCH')
    const coverage = observationCoverage(c.coverage as string[])
    if (canonicalJson(coverage) !== canonicalJson(c.coverage as JsonValue)) throw new Error('OBSERVATION_COVERAGE_NOT_CANONICAL')
    return { format: 'chronolog-observation/v1', source: c.source, projection, coverage,
      proof: { profile: 'risc0-device-registry/v2', receiptRef: proof.receiptRef, journalRef: proof.journalRef, verifierRef: proof.verifierRef },
      result: { present: true, value: result.value } }
  }
  keys(c, ['format', 'source', 'replay', 'projection', 'coverage', 'result'])
  const replay = record(c.replay), result = record(c.result)
  keys(replay, ['drvRef', 'outputRef', 'runtime'])
  keys(result, ['present', 'value'])
  if (c.format !== 'chronolog-observation/v1' || typeof c.source !== 'string' || !HASH.test(c.source) ||
      typeof replay.drvRef !== 'string' || !REF.test(replay.drvRef) || typeof replay.outputRef !== 'string' || !REF.test(replay.outputRef) ||
      replay.runtime !== REPLAY_RUNTIME || typeof result.present !== 'boolean' || !Array.isArray(c.coverage)) throw new Error('OBSERVATION_INVALID')
  const coverage = observationCoverage(c.coverage as string[])
  if (canonicalJson(coverage) !== canonicalJson(c.coverage as JsonValue)) throw new Error('OBSERVATION_COVERAGE_NOT_CANONICAL')
  const value = normalizeJsonValue(result.value)
  if (!result.present && value !== null) throw new Error('OBSERVATION_ABSENCE_INVALID')
  return { format: 'chronolog-observation/v1', source: c.source,
    replay: { drvRef: replay.drvRef, outputRef: replay.outputRef, runtime: replay.runtime },
    projection: normalizeObservationProjection(c.projection), coverage, result: { present: result.present, value } }
}

function observationLinks(c: ObservationCertificate): string[] {
  return ('replay' in c ? [c.replay.drvRef,c.replay.outputRef] : [c.proof.receiptRef,c.proof.journalRef,c.proof.verifierRef]).map(parseCasRef)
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
  if (p.kind === 'device-authorized') {
    const devices = topics.devices
    const key = p.target + ':' + p.publicKey
    return {present:true,value:devices !== null && typeof devices === 'object' && !Array.isArray(devices) && Object.hasOwn(devices,key) && (devices as Readonly<Record<string, JsonValue>>)[key] === p.wrapKey}
  }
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

async function replayObservation(replay: ComputationResult, projection: ObservationProjection, options: ObservationVerifierOptions): Promise<ReplayObservationCertificate> {
  const partition = options.partition ?? 'public'
  const node = await options.cas.get(parseCasRef(replay.drvRef), partition)
  if (node === null) throw new MissingDependencyError(parseCasRef(replay.drvRef), 'cas')
  const drv = decodeDerivationNode(node.bytes)
  if (drv.profile !== 'chronolog-replay-v1' || replay.runtime !== REPLAY_RUNTIME) throw new Error('OBSERVATION_REPLAY_REQUIRED')
  // Strict verification is explicit and never imports the caller's trusted-base or memo policy.
  const actual = await runReplayDerivation(drv, options.cas, partition, { ...options.sandboxOptions, requireVerifiedAncestry: true })
  if (casRef(actual) !== replay.outputRef) throw new Error('OBSERVATION_REPLAY_MISMATCH')
  const shape = await readReplayDerivationShape(options.cas, replay.drvRef)
  if (shape.scope === 'control' && (projection.kind === 'device-authorized' || !projection.topic.startsWith('$'))) throw new Error('OBSERVATION_SCOPE_MISMATCH')
  const cache = await readReplayCheckpoint(options.cas, replay.outputRef, partition)
  const source = bytesToHex(genesisLogId(shape.genesisBytes))
  if (cache.logId !== source) throw new Error('OBSERVATION_SOURCE_MISMATCH')
  const historyRef = derivationInput(drv, 'history')
  if (historyRef === undefined) throw new Error('OBSERVATION_HISTORY_REQUIRED')
  const history = await readReplayHistoryHeaders(options.cas, historyRef, partition)
  let result:ObservationCertificate['result']
  if (projection.kind === 'query') {
    if (!shape.openContext) throw new Error('OBSERVATION_QUERY_CONTEXT_UNSUPPORTED')
    const kernel=new TopicKernel({genesis:shape.genesisBytes,cas:options.cas,...options.sandboxOptions,blindHostMode:shape.scope==='control'})
    try {result={present:true,value:await kernel.query(projection.topic,projection.input,cache.topics,cache.executionState,{consensus:true})}}
    finally {kernel.dispose()}
  } else result=projectObservation(cache.topics,projection)
  return { format: 'chronolog-observation/v1', source, replay: { ...replay }, projection: normalizeObservationProjection(projection),
    coverage: observationCoverage(history.map(op => op.opId)), result }

}

/** Creation verifies too: exporting a locally trusted snapshot must not launder its ancestry. */
export async function createObservationCertificate(replay: ComputationResult, projection: ObservationProjection, options: ObservationVerifierOptions): Promise<ReplayObservationCertificate> {
  return replayObservation(replay, normalizeObservationProjection(projection), options)
}

/** Verification says nothing about disclosure permission or target-local authority. */
export async function verifyObservationCertificate(raw: unknown, options: ObservationVerifierOptions): Promise<VerifiedObservation> {
  const candidate = normalizeObservationCertificate(raw)
  if ('proof' in candidate) {
    const { verifyProofObservation } = await import('./observation-proof-verifier.js')
    await verifyProofObservation(candidate, {cas:options.cas,fuelBudget:OBSERVATION_LIMITS.maxProofFuel,maxMemoryBytes:256*1024*1024,...(options.sandboxOptions === undefined ? {} : {sandboxOptions:options.sandboxOptions})})
    return {certificate:candidate,id:observationId(candidate),assurance:'proved-from-genesis'}
  }
  const actual = await replayObservation(candidate.replay, candidate.projection, options)
  if (canonicalJson(candidate as unknown as JsonValue) !== canonicalJson(actual as unknown as JsonValue)) throw new Error('OBSERVATION_STATEMENT_MISMATCH')
  return { certificate: actual, id: observationId(actual), assurance: 'replayed-from-genesis' }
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
  const first = values[0]!
  if (values.some(c => c.source !== first.source || canonicalJson(c.projection as unknown as JsonValue) !== canonicalJson(first.projection as unknown as JsonValue))) throw new Error('OBSERVATION_SCOPE_MISMATCH')
  const required = joinObservationCoverage([sourceCoverage,...values.map(c => c.coverage)])
  const sufficient = values.filter(c => observationCoverageRelation(c.coverage, required) === 'equal').sort((a, b) => observationId(a) < observationId(b) ? -1 : observationId(a) > observationId(b) ? 1 : 0)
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

  constructor(options: ObservationVerifierOptions) { this.#options = options }

  async ingest(certificate: unknown): Promise<VerifiedObservation> {
    const verified = await verifyObservationCertificate(certificate, this.#options)
    this.#entries.set(verified.id, structuredClone(verified))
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
    const p = canonicalJson(normalizeObservationProjection(projection) as unknown as JsonValue)
    const sourceCertificates=this.manifest().filter(c=>c.source===source)
    return resolveObservationCoverage(sourceCertificates.filter(c => canonicalJson(c.projection as unknown as JsonValue) === p),joinObservationCoverage(sourceCertificates.map(c=>c.coverage)))
  }
}
