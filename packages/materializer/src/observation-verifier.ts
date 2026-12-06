import { VerifiedObservationContext } from './observation-context.js'
import { FuelMeter, hostBytesFuel } from './wasm-sandbox.js'
import { normalizeObservationDisclosure, observationDisclosureId, readDisclosureComputations, disclosureVerdict } from './observation-disclosure.js'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { parseCasRef, type ContentAddressedStore } from '@chronolog/records'
import { readObservationCertificate, observationProjectionDomain, type ObservationProjection, type ObservationCertificate } from './observations.js'
import { MissingDependencyError, type QuickJsSandboxOptions } from './quickjs-sandbox.js'

/** Bounded public evidence verifier; identical in public logs and private-log blind hosts. */
interface PublicObservationOptions {
  readonly ref: string
  readonly cas: ContentAddressedStore
  readonly fuelBudget: number
  readonly maxMemoryBytes: number
  readonly sandboxOptions?: QuickJsSandboxOptions
  readonly replayWorkUnits?:number
  /** Deterministic total-work budget for an inline reducer verification request. */
  readonly inline?:boolean
}
interface VerificationGraph {
  readonly active: ReadonlySet<string>
  readonly origins: ReadonlySet<string>
  readonly memo: Map<string, JsonValue>
  readonly heights: Map<string, number>
  readonly height: { value: number }
  readonly budget: { remaining: number }
  readonly fuel: FuelMeter
}
const verifiedVerdicts = new WeakSet<object>()
interface CachedVerdict {value:JsonValue;height:number;nodes:number;bytes:number}
const completedVerdicts=new WeakMap<ContentAddressedStore,Map<string,CachedVerdict>>()
// A completed immutable verdict is reusable for its exact certificate, dependencies and bounded profile.
/** Only immutable outputs produced by this verifier may become replay inputs without rechecking. */
export function isVerifiedObservationVerdict(value: unknown): value is JsonValue {
  return value !== null && typeof value === 'object' && verifiedVerdicts.has(value)
}
/** Compact commitments are expanded only by independent verification, never by a
 * certificate's untrusted count or producer-supplied state. */
export function verifiedObservationCoverage(value:JsonValue):readonly string[]{
  if(!isVerifiedObservationVerdict(value))throw new Error('OBSERVATION_VERIFIED_VERDICT_REQUIRED')
  const v=value as unknown as {certificate:ObservationCertificate;coverage?:readonly string[]}
  if('replay' in v.certificate || 'outbox' in v.certificate){if(!v.coverage)throw new Error('OBSERVATION_VERIFIED_COVERAGE_REQUIRED');return v.coverage}
  return v.certificate.coverage
}
function sealVerdict(value: JsonValue): JsonValue {
  const freeze = (v: JsonValue): void => { if (v !== null && typeof v === 'object' && !Object.isFrozen(v)) { for (const child of Object.values(v)) freeze(child); Object.freeze(v) } }
  freeze(value)
  verifiedVerdicts.add(value as object)
  return value
}
/** A caller cannot supply a trusted memo or omit cycle/work checks. */
export async function verifyPublicObservation(options: PublicObservationOptions): Promise<JsonValue> {
  return verifyNode(options, { active: new Set(), origins: new Set(), memo: new Map(), heights: new Map(), height: { value: 0 }, budget: { remaining: 64 }, fuel: new FuelMeter(options.fuelBudget) })
}
async function verifyNode(options: PublicObservationOptions, graph: VerificationGraph): Promise<JsonValue> {
  if (graph.active.has(options.ref) || graph.active.size >= 8) throw new Error('OBSERVATION_DEPENDENCY_CYCLE')
  const cacheKey=options.ref+':'+options.fuelBudget+':'+options.maxMemoryBytes
  let completed=completedVerdicts.get(options.cas)
  if(!completed){completed=new Map();completedVerdicts.set(options.cas,completed)}
  const cached=options.inline?undefined:completed.get(cacheKey)
  const memo = graph.memo.get(options.ref)??cached?.value
  if (memo !== undefined) {
    // A cached subtree still has to be disjoint from this path's logical authority origins.
    const checked = new WeakSet<object>()
    const check = (value: JsonValue): void => {
      if (checked.has(value as object)) return
      checked.add(value as object)
      const verdict = value as unknown as { id:string;certificate: { source: string; projection: ObservationProjection }; dependencies?: JsonValue[];contextFootprint?:Record<string,JsonValue> }
      if(graph.active.has(verdict.id))throw new Error('OBSERVATION_DEPENDENCY_CYCLE')
      if (graph.origins.has(verdict.certificate.source + ":" + observationProjectionDomain(verdict.certificate.projection))) throw new Error('OBSERVATION_AUTHORITY_CYCLE')
      for(const key of Object.keys(verdict.contextFootprint??{})){const [source,projection]=JSON.parse(key) as [string,ObservationProjection];if(graph.origins.has(source+':'+observationProjectionDomain(projection)))throw new Error('OBSERVATION_AUTHORITY_CYCLE')}
      for (const dependency of verdict.dependencies ?? []) check(dependency)
    }
    check(memo)
    const height = graph.heights.get(options.ref)??cached!.height
    if(cached && !graph.memo.has(options.ref)){graph.budget.remaining-=cached.nodes;if(graph.budget.remaining<0)throw new Error('OBSERVATION_DEPENDENCY_LIMIT')}
    if (graph.active.size + height > 8) throw new Error('OBSERVATION_DEPENDENCY_LIMIT')
    graph.height.value = Math.max(graph.height.value, height + 1)
    return memo
  }
  const before=graph.budget.remaining
  if (--graph.budget.remaining < 0) throw new Error('OBSERVATION_DEPENDENCY_LIMIT')
  const next = { ...graph, active: new Set([...graph.active, options.ref]), height: { value: 1 } }
  const result = sealVerdict(await verifyBody(options, next))
  if(!options.inline){
    const bytes=JSON.stringify(result).length*2
    if(bytes<=16*1024*1024){completed.set(cacheKey,{value:result,height:next.height.value,nodes:before-graph.budget.remaining,bytes});let total=[...completed.values()].reduce((n,v)=>n+v.bytes,0);while(total>16*1024*1024||completed.size>64){const key=completed.keys().next().value!;total-=completed.get(key)!.bytes;completed.delete(key)}}
  }
  graph.memo.set(options.ref, result)
  graph.heights.set(options.ref, next.height.value)
  graph.height.value = Math.max(graph.height.value, next.height.value + 1)
  return result
}
async function verifyBody(options: PublicObservationOptions, graph: VerificationGraph): Promise<JsonValue> {
  const { cas } = options
  const read = async (ref: string) => {
    const hash = parseCasRef(ref), node = await cas.get(hash, 'public')
    if (node === null) throw new MissingDependencyError(hash, 'cas')
    if (node.bytes.length > 262144) throw new Error('OBSERVATION_BYTES_LIMIT')
    graph.fuel.charge(hostBytesFuel(node.bytes.length))
    return node.bytes
  }
  const root = JSON.parse(new TextDecoder().decode(await read(options.ref))) as {format?:unknown}
  if (root?.format === 'chronolog-disclosure/v1') {
    const disclosure = normalizeObservationDisclosure(root)
    if (observationDisclosureId(disclosure) !== options.ref) throw new Error('OBSERVATION_ENCODING_INVALID')
    const {computation,policy} = await readDisclosureComputations(cas,disclosure)
    const decision = disclosureVerdict(disclosure,computation,policy)
    const computed = await verifyNode({...options,ref:disclosure.computationRef}, graph) as Record<string, JsonValue>
    await verifyNode({...options,ref:disclosure.policyRef},graph)
    return {...computed,status:'observation-verified',id:options.ref,certificate:computation as unknown as JsonValue,disclosure:decision as unknown as JsonValue}
  }
  const certificate = await readObservationCertificate(cas, options.ref)
  const origin = certificate.source + ':' + observationProjectionDomain(certificate.projection)
  if (graph.origins.has(origin)) throw new Error('OBSERVATION_AUTHORITY_CYCLE')
  if(options.inline && 'replay' in certificate){
    const {readOperationSequenceRoot,readOperationSequenceGenesis}=await import('./operation-sequence.js')
    const descriptor=certificate.replay
    const root=await readOperationSequenceRoot(cas,descriptor.historyRef,graph.fuel)
    if('replay' in certificate){
      const genesis=await readOperationSequenceGenesis(cas,root,graph.fuel)
      // Reserve the bounded common replay and nested pinned-query work for the claimed cut.
      // Inline requests reserve that worst-case work; maintained observations use
      // independently scheduled continuations instead.
      const cost=genesis.limits.maxFuel*(32+64*root.count+(root.count+1)*(root.count+1))
      if(!Number.isSafeInteger(cost) || cost>graph.fuel.remaining)throw new Error('OBSERVATION_KERNEL_BUDGET_EXCEEDED')
      graph.fuel.charge(cost)
    }
  }
  if ('outbox' in certificate) {
    const { verifyOutboxObservation } = await import('./observation-outbox-verifier.js')
    // A ciphertext witness adds no semantic origin: its ordinary query dependency owns that origin.
    const verdict = await verifyOutboxObservation(certificate, { ...options, fuel: graph.fuel }, ref => verifyNode({ ...options, ref }, graph))
    return { ...(verdict as Record<string, JsonValue>), id: options.ref }
  }
  if ('proof' in certificate) {
    const { verifyProofObservation } = await import('./observation-proof-verifier.js')
    graph.fuel.charge(await verifyProofObservation(certificate, { ...options, fuelBudget: graph.fuel.remaining }))
    return {status:'observation-verified',id:options.ref,certificate:certificate as unknown as JsonValue}
  }
  const next={...graph,origins:new Set([...graph.origins,origin])}
  const dependencies:JsonValue[]=[]
  for(const ref of certificate.replay.observationRefs)dependencies.push(await verifyNode({...options,ref},next))
  const observationContext=VerifiedObservationContext.fromVerifiedVerdicts(certificate.replay.observationRefs,dependencies)
  const {computeSequenceProjection}=await import('./observation-sequence-verifier.js')
  const computed=await computeSequenceProjection({...options,historyRef:certificate.replay.historyRef,genesisRef:certificate.replay.genesisRef,source:certificate.source,
    partition:certificate.replay.partition,observationContext,projection:certificate.projection,...(options.replayWorkUnits===undefined?{}:{maxWorkUnits:options.replayWorkUnits})})
  if(computed.coverage.length!==certificate.coverage.count || canonicalJson(computed.result)!==canonicalJson(certificate.result))throw new Error('OBSERVATION_STATEMENT_MISMATCH')
  for(const key of Object.keys(computed.footprint)){
    const [source,projection]=JSON.parse(key) as [string,ObservationProjection]
    if(next.origins.has(source+':'+observationProjectionDomain(projection)))throw new Error('OBSERVATION_AUTHORITY_CYCLE')
  }
  return {status:'observation-verified',id:options.ref,certificate:certificate as unknown as JsonValue,coverage:computed.coverage,dependencies,
    knowledge:[{domain:'authority',coverage:[...computed.authorityCoverage]}],contextFootprint:computed.footprint}
}
