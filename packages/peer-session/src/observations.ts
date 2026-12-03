import { observationVerificationBudget } from '@chronolog/materializer'
import { bytesToHex, encodeCanonicalCbor, sha256Sync } from '@chronolog/canonical'
import { decodeOperationCore, decodeSignedOperation, verifySignedOperation, type JsonValue, type LogGenesis, type SignedOperation } from '@chronolog/protocol'
import { decodeCasNode, parseCasRef, type ContentAddressedStore } from '@chronolog/records'
import {
  reconcileReplayObservations, resolveObservationCoverage, joinObservationCoverage, verifyPublicObservation, observationEvidenceRefs, observationContextKey, VerifiedObservationContext, normalizeObservationDisclosure, observationDisclosureId, observationId, putObservationDisclosure, createObservationCertificate, createReplayCheckpoint, normalizeObservationCertificate,
  putObservationCertificate,
  type ObservationCertificate, type ObservationDisclosure, type ObservationProjection, type QuickJsSandboxOptions, type VerifiedObservation,
} from '@chronolog/materializer'
import type { ApplicationSession } from './session.js'
import type { AdmissionEvidence } from '@chronolog/authority'
import type { SessionCasNode } from './session-model.js'
import type { ApplicationSubmission } from './operation.js'
import { opFields } from './key-groups.js'

/** Identity and timestamp of the primary operation; retries keep its original signed intent. */
export type ObservationAuthoringOptions = Pick<ApplicationSubmission, 'operationId' | 'authorTimestampMs'>

function relatedTimestamp(value: bigint | undefined, offset: bigint): bigint | undefined {
  const timestamp = value === undefined ? undefined : value + offset
  if (timestamp !== undefined && timestamp < 0n) throw new Error('OBSERVATION_PREREQUISITE_TIMESTAMP_REQUIRED')
  if (timestamp !== undefined && timestamp > (1n << 63n) - 1n) throw new Error('OBSERVATION_TIMESTAMP_OUT_OF_RANGE')
  return timestamp
}

function relatedOperation(options: ObservationAuthoringOptions, step: string, offset: bigint): ObservationAuthoringOptions {
  const timestamp = relatedTimestamp(options.authorTimestampMs, offset)
  return {
    ...(options.operationId === undefined ? {} : {operationId: `observation:${bytesToHex(sha256Sync(encodeCanonicalCbor(['chronolog/observation-operation/v1',options.operationId,step])))}`}),
    ...(timestamp === undefined ? {} : {authorTimestampMs: timestamp}),
  }
}

export interface ObservationPacket {
  readonly certificate: ObservationCertificate
  readonly disclosure?: ObservationDisclosure
  readonly casNodes: readonly SessionCasNode[]
}

function isArray(value: unknown): boolean { return Array.isArray(value) }

interface SessionObservationOptions {
  readonly logId: string
  readonly session: Pick<ApplicationSession, 'submit' | 'updateReducers' | 'query' | 'topic' | 'mergeFacts' | 'recordKeyExposures' | 'admitMember' | 'rotateEpoch'>
  readonly evidence: () => readonly AdmissionEvidence[]
  readonly genesis: LogGenesis
  readonly cas: ContentAddressedStore
  readonly sandboxOptions: () => QuickJsSandboxOptions
  readonly publicOperations: () => Promise<readonly Uint8Array[]>
  readonly signedOperation: (opId: string) => Promise<SignedOperation | null>
  readonly requiredCoverage: () => readonly string[]
  readonly flush: () => Promise<void>
}

/** Public/control export and independent verification; no membership or disclosure grant is implied. */
export class SessionObservations {
  constructor(private readonly options: SessionObservationOptions) {}
  #attempted = ''
  #reconciling = false
  #closed = false
  #maintenanceTimer: ReturnType<typeof setTimeout> | undefined
  #maintenanceContext: VerifiedObservationContext | undefined
  /** Local background work only; evidence, never completion order, determines consensus. */
  maintain(context: VerifiedObservationContext | undefined): void {
    if (this.#closed) return
    // Materialization may learn more coverage while an earlier pass awaits replay.
    // Remember even settled contexts so completion cannot revive obsolete work.
    this.#maintenanceContext = context
    if (!context || this.#reconciling || !Object.values(context.values).some(v => v !== null && typeof v === 'object' && !Array.isArray(v) && (v as Record<string,JsonValue>).status === 'reconciling')) return
    const key = context.refs.join(',')
    if (key === this.#attempted) return
    this.#attempted = key
    this.#reconciling = true
    // Run after the current materialization lane, since reconcile itself waits for that lane.
    this.#maintenanceTimer=setTimeout(() => {
      this.#maintenanceTimer = undefined
      if (this.#closed) return
      void this.reconcile().catch(() => { this.#attempted='' }).finally(() => {
        this.#reconciling = false
        const latest = this.#maintenanceContext
        // Only changed inputs request a trailing pass. An unchanged unavailable
        // witness or failed replay must not become an immediate retry loop.
        if (latest && latest.refs.join(',') !== key) this.maintain(latest)
      })
    }, 0)
  }


  close():void { this.#closed=true;clearTimeout(this.#maintenanceTimer);this.#maintenanceContext=undefined }

  /** Keep generated/imported proof graphs until copied out or durably owned by materialized evidence. */
  async #publishing<T>(work: (cas: ContentAddressedStore, mergeFacts: SessionObservationOptions['session']['mergeFacts']) => Promise<T>): Promise<T> {
    const publication = await this.options.cas.beginPublication()
    let persisting = false
    try {
      const value = await work(publication.cas, (facts, options) => {
        persisting = true
        return this.options.session.mergeFacts(facts, options)
      })
      await publication.finish()
      return value
    } catch (error) {
      // An uncertain evidence-write acknowledgement cannot prove that nothing was stored.
      // As with other session producers, retain that graph until replay can own it safely.
      if (!persisting) await publication.abort()
      throw error
    }
  }

  /** Bind a source's device-grant semantics to target-local roles. */
  async trustDevices(input:{readonly source:string;readonly replaceDevices?:readonly string[];readonly policy:{readonly topic:string;readonly accountId?:string;readonly writer?:boolean;readonly administrator?:boolean;readonly publisher?:boolean;readonly scopes?:readonly string[]}}, options: ObservationAuthoringOptions = {}) {
    await this.options.session.recordKeyExposures()
    const keys=this.options.session.topic('$keys') as {groups?:Record<string,{currentEpoch:number;epochs:Record<string,{mailboxVerifyKey?:string}>}>} | null
    for (const [group,state] of Object.entries(keys?.groups??{})) {
      if(state.currentEpoch>=0 && !state.epochs[String(state.currentEpoch)]?.mailboxVerifyKey) {
        const repair=await this.options.session.rotateEpoch({group,...relatedOperation(options,`repair:${group}`,-1n)})
        if((await repair.operation.materialized()).outcome!=='accepted')throw new Error('OBSERVATION_KEY_MIGRATION_REQUIRED')
      }
    }
    return this.options.session.submit({visibility:'public',awaitMaterialized:true,...opFields(options),updates:[{topic:'$admission',input:{source:input.source,policy:input.policy,...(input.replaceDevices ? {replaceDevices:input.replaceDevices} : {}),action:'setObservationSource'}}]})
  }

  /** A source-controlled grant is specific to one target, key set and permanent generation. */
  async authorizeDevice(input:{readonly target:string;readonly publicKey:string;readonly wrapKey:string;readonly generation?:string}, options: ObservationAuthoringOptions = {}) {
    await this.options.flush()
    // Reserve room for the disclosure before writing any part of an explicitly dated grant.
    relatedTimestamp(options.authorTimestampMs,2n)
    const proposedGeneration=input.generation ?? bytesToHex(crypto.getRandomValues(new Uint8Array(16)))
    const reducers=this.options.session.topic('$reducers') as {topics?:Record<string,{module?:string}>} | null
    if (!reducers?.topics?.$devices) {
      const op=await this.options.session.updateReducers({topics:{$devices:{module:'chronolog/device-grants'}},...relatedOperation(options,'device-binding',-1n)})
      if ((await op.materialized()).outcome!=='accepted') throw new Error('DEVICE_GRANTS_BINDING_REJECTED')
    } else if (reducers.topics.$devices.module!=='chronolog/device-grants') throw new Error('DEVICE_GRANTS_BINDING_CONFLICT')
    const issued=await this.options.session.submit({visibility:'public',awaitMaterialized:true,...opFields(options),updates:[{topic:'$devices',input:{target:input.target,publicKey:input.publicKey,wrapKey:input.wrapKey,generation:proposedGeneration,action:'issue'}}]})
    if ((await issued.materialized()).outcome!=='accepted') throw new Error('DEVICE_GRANT_REJECTED')
    // submit may return a prior signed operation, even after restart or revocation. Read its
    // original intent before doing dependent writes, rather than exporting a newly generated grant.
    const signed=await this.options.signedOperation(issued.id)
    const core=signed===null ? null : decodeOperationCore(signed.coreBytes), update=core?.updates[0]
    const grant=update?.input as {action?:unknown;generation?:unknown;target?:unknown} | null
    if (core?.updates.length!==1 || update?.topic!=='$devices' || grant?.action!=='issue' || typeof grant.generation!=='string' || typeof grant.target!=='string') throw new Error('DEVICE_GRANT_HISTORY_REQUIRED')
    const {generation,target}=grant
    const defined=await this.defineExport({name:'grant-'+generation,projection:{kind:'query',topic:'$devices',input:{generation}},recipients:[target],disclosure:'full-replay'},relatedOperation({operationId:issued.operationId,authorTimestampMs:core.authorTimestampMs},'grant-export',2n))
    if ((await defined.materialized()).outcome!=='accepted') throw new Error('DEVICE_GRANT_DISCLOSURE_REJECTED')
    return {source:this.options.logId,generation,operation:issued,packet:await this.share('grant-'+generation,target)}
  }

  async revokeDevice(generation:string, options: ObservationAuthoringOptions = {}) {
    return this.options.session.submit({visibility:'public',awaitMaterialized:true,...opFields(options),updates:[{topic:'$devices',input:{action:'revoke',generation}}]})
  }

  async admitDevice(input:{readonly packet:ObservationPacket;readonly source:string;readonly generation:string;readonly publicKey:string;readonly wrapKey:string}, options: ObservationAuthoringOptions = {}) {
    await this.receive(input.packet)
    const state=this.options.session.topic('$admission') as {admission?:{observationSources?:Record<string,{reader?:boolean;writer?:boolean;administrator?:boolean;publisher?:boolean;scopes?:string[]}>}} | null
    const grant=state?.admission?.observationSources?.[input.source]
    if (!grant) throw new Error('OBSERVATION_SOURCE_NOT_CONFIGURED')
    return this.options.session.admitMember({...grant,publicKey:input.publicKey,wrapKey:input.wrapKey,observed:{source:input.source,generation:input.generation},...opFields(options)})
  }

  async export(projection: ObservationProjection): Promise<ObservationPacket> {
    return this.#publishing(cas => this.#export(projection, cas))
  }

  async #export(projection: ObservationProjection, cas: ContentAddressedStore): Promise<ObservationPacket> {
    await this.options.flush()
    if (this.options.genesis.privateLog && (projection.kind === 'device-authorized' || !projection.topic.startsWith('$'))) throw new Error('OBSERVATION_PRIVATE_EXPORT_UNSUPPORTED')
    const raw = await this.options.publicOperations()
    const signed = new Map<string, SignedOperation>()
    const inputs = []
    for (const bytes of raw) {
      const op = decodeSignedOperation(bytes), verified = await verifySignedOperation(op)
      if (verified.core.visibility !== 'public') throw new Error('OBSERVATION_PUBLIC_SCOPE_REQUIRED')
      signed.set(bytesToHex(verified.opId), op)
      inputs.push(verified)
    }
    if (this.options.requiredCoverage().some(id => !signed.has(id))) throw new Error('OBSERVATION_HISTORY_UNAVAILABLE')
    const scope = this.options.genesis.privateLog ? 'control' : 'state'
    const checkpoint = await createReplayCheckpoint({ genesis: this.options.genesis, cas, inputs,
      scope, evidence: this.options.evidence(), signedOperation: async id => signed.get(id) ?? null, sandboxOptions: this.options.sandboxOptions() })
    const certificate = await createObservationCertificate(checkpoint.derivation, projection, { cas, sandboxOptions: this.options.sandboxOptions() })
    const ref = await putObservationCertificate(cas, certificate)
    const nodes = await cas.collectSubgraph([parseCasRef(ref)], { allowedPartition: 'public', maxNodes: 100_000, maxBytes: 64 * 1024 * 1024 })
    const held = new Set(nodes.map(node => node.hash))
    if (nodes.reduce((sum, node) => sum + node.bytes.byteLength, 0) > 64 * 1024 * 1024 || nodes.some(node => decodeCasNode(node.bytes).links.some(link => !held.has(link)))) throw new Error('OBSERVATION_PACKET_INCOMPLETE')
    return { certificate, casNodes: nodes.map(node => ({ hash: node.hash, bytes: node.bytes, partition: 'public' })) }
  }

  async verify(packet: ObservationPacket): Promise<VerifiedObservation> {
    return this.#publishing(cas => this.#verify(packet, cas))
  }

  async #verify(packet: ObservationPacket, cas: ContentAddressedStore): Promise<VerifiedObservation> {
    const certificate=normalizeObservationCertificate(packet.certificate)
    if (!isArray(packet.casNodes) || packet.casNodes.length > 100_000 || packet.casNodes.some(node => node.partition !== 'public')) throw new Error('OBSERVATION_PACKET_INVALID')
    if (packet.casNodes.reduce((sum, node) => sum + node.bytes.byteLength, 0) > 64 * 1024 * 1024) throw new Error('OBSERVATION_PACKET_TOO_LARGE')
    await cas.putManyVerified(packet.casNodes)
    const id=await putObservationCertificate(cas,certificate)
    await verifyPublicObservation({ref:id,cas,fuelBudget:observationVerificationBudget(this.options.genesis.limits.maxFuel),maxMemoryBytes:this.options.genesis.limits.maxMemoryBytes,sandboxOptions:this.options.sandboxOptions()})
    return {certificate,id,assurance:'proof' in certificate?'proved-from-genesis':'replayed-from-genesis'}
  }

  /** A target-local grant to observe. It conveys no source membership or key material. */
  async connect(input: { readonly name: string; readonly source: string; readonly projection: ObservationProjection; readonly exportName?: string }, options: ObservationAuthoringOptions = {}) {
    await this.options.flush()
    const reducers = this.options.session.topic('$reducers') as { topics?: Record<string, {module?: string}> } | null
    const binding = reducers?.topics?.$observations
    if (binding === undefined) {
      const op = await this.options.session.updateReducers({topics: {$observations:{module:'chronolog/observations'}},...relatedOperation(options,'observation-binding',-1n)})
      const result = await op.materialized()
      if (result.outcome !== 'accepted') throw new Error(`OBSERVATION_BINDING_REJECTED:${result.rejectionCode}`)
    } else if (binding.module !== 'chronolog/observations') throw new Error('OBSERVATION_BINDING_CONFLICT')
    return this.options.session.submit({visibility:'public',awaitMaterialized:true,...opFields(options),updates:[{topic:'$observations',input:{name:input.name,source:input.source,projection:input.projection,...(input.exportName ? {exportName:input.exportName} : {}),action:'configure'} as unknown as JsonValue}]})
  }

  /** Durable evidence is independent of the operation outcomes it may retract. */
  async receive(packet: ObservationPacket): Promise<VerifiedObservation> {
    return this.#publishing(async (cas, mergeFacts) => {
      const verified = await this.#verify(packet, cas)
      let ref = await putObservationCertificate(cas, verified.certificate)
      if (packet.disclosure !== undefined) {
        const d = normalizeObservationDisclosure(packet.disclosure)
        if (d.target !== this.options.logId || d.computationRef !== observationId(verified.certificate)) throw new Error('OBSERVATION_RECIPIENT_MISMATCH')
        ref = observationDisclosureId(d)
      }
      await VerifiedObservationContext.verify([ref], {cas,
        fuelBudget:observationVerificationBudget(this.options.genesis.limits.maxFuel),maxMemoryBytes:this.options.genesis.limits.maxMemoryBytes,
        sandboxOptions:this.options.sandboxOptions()})
      await mergeFacts({publicOps:[],encryptedEnvelopes:[],casNodes:[],retentions:[],
        evidence:[{kind:'observation',payload:{logId:this.options.logId,certificate:ref},data:null}]})
      return verified
    })
  }

  async get(name: string) { return (await this.options.session.query('$observations',{name})).value }

  async disconnect(name: string, options: ObservationAuthoringOptions = {}) {
    return this.options.session.submit({visibility:'public',awaitMaterialized:true,...opFields(options),updates:[{topic:'$observations',input:{action:'disable',name}}]})
  }


  /** Full-replay consent includes verification history, not just the projected value. */
  async defineExport(input: {readonly name:string;readonly projection:ObservationProjection;readonly recipients:readonly string[];readonly disclosure:'full-replay'}, options: ObservationAuthoringOptions = {}) {
    await this.options.flush()
    const reducers = this.options.session.topic('$reducers') as {topics?:Record<string,{module?:string}>} | null
    const binding = reducers?.topics?.$exports
    if (binding === undefined) {
      const op = await this.options.session.updateReducers({topics:{$exports:{module:'chronolog/exports'}},...relatedOperation(options,'export-binding',-1n)})
      const result = await op.materialized()
      if (result.outcome !== 'accepted') throw new Error(`OBSERVATION_BINDING_REJECTED:${result.rejectionCode}`)
    } else if (binding.module !== 'chronolog/exports') throw new Error('OBSERVATION_BINDING_CONFLICT')
    return this.options.session.submit({visibility:'public',awaitMaterialized:true,...opFields(options),updates:[{topic:'$exports',input:{name:input.name,projection:input.projection,recipients:input.recipients,disclosure:input.disclosure,action:'define'} as unknown as JsonValue}]})
  }

  /** Disable reliance on an export; retained replay witnesses can still prove its withdrawal. */
  async withdrawExport(name:string, options: ObservationAuthoringOptions = {}) {
    return this.options.session.submit({visibility:'public',awaitMaterialized:true,...opFields(options),updates:[{topic:'$exports',input:{action:'withdraw',name}}]})
  }

  async share(name:string,target:string):Promise<ObservationPacket> {
    return this.#publishing(cas => this.#share(name, target, cas))
  }

  async #share(name:string,target:string,cas:ContentAddressedStore):Promise<ObservationPacket> {
    await this.options.flush()
    const policy = (await this.options.session.query('$exports',{name})).value as {projection?:ObservationProjection;recipients?:string[];disclosure?:string} | null
    if (!policy?.projection || policy.disclosure !== 'full-replay' || !policy.recipients?.includes(target)) throw new Error('OBSERVATION_DISCLOSURE_DENIED')
    const packet = await this.#export(policy.projection, cas)
    if (!('replay' in packet.certificate)) throw new Error('OBSERVATION_REPLAY_REQUIRED')
    const permission = await createObservationCertificate(packet.certificate.replay,{kind:'json-path',topic:'$exports',path:[name]},
      {cas,sandboxOptions:this.options.sandboxOptions()})
    // Re-check the permission from the exact exported replay, even if source state moved meanwhile.
    const value = permission.result.value as {recipients?:string[];disclosure?:string;projection?:JsonValue} | null
    if (value?.disclosure !== 'full-replay' || !value.recipients?.includes(target)) throw new Error('OBSERVATION_DISCLOSURE_DENIED')
    const ref = await putObservationDisclosure(cas,packet.certificate,permission,target,name)
    const disclosure = normalizeObservationDisclosure({format:'chronolog-disclosure/v1',target,exportName:name,
      computationRef:observationId(packet.certificate),policyRef:observationId(permission)})
    const nodes = await cas.collectSubgraph([parseCasRef(ref)],{allowedPartition:'public',maxNodes:100000,maxBytes:64*1024*1024})
    const held = new Set(nodes.map(n=>n.hash))
    if (nodes.reduce((sum,n)=>sum+n.bytes.length,0)>64*1024*1024 || nodes.some(n=>decodeCasNode(n.bytes).links.some(link=>!held.has(link)))) throw new Error('OBSERVATION_PACKET_INCOMPLETE')
    return {certificate:packet.certificate,disclosure,casNodes:nodes}
  }


  /** Reconcile disclosed replay witnesses locally. Proof-only unions wait for a witness holder. */
  async reconcile():Promise<{readonly reconciled:number;readonly pending:number}> {
    await this.options.flush()
    const groups = new Map<string,{certificates:ObservationCertificate[];exports:Set<string>}>()
    const refs = observationEvidenceRefs(this.options.evidence(),this.options.logId)
    for (const ref of refs) {
      let verdict
      try {
        const value:unknown = await verifyPublicObservation({ref,cas:this.options.cas,fuelBudget:observationVerificationBudget(this.options.genesis.limits.maxFuel),
          maxMemoryBytes:this.options.genesis.limits.maxMemoryBytes,sandboxOptions:this.options.sandboxOptions()})
        verdict=value as {certificate:ObservationCertificate;disclosure?:{target:string;exportName:string}}
      } catch { continue }
      const c = verdict.certificate, key = observationContextKey(c.source,c.projection)
      const group = groups.get(key) ?? {certificates:[],exports:new Set<string>()}
      group.certificates.push(c)
      if (verdict.disclosure?.target === this.options.logId) group.exports.add(verdict.disclosure.exportName)
      groups.set(key,group)
    }
    let reconciled=0,pending=0
    for (const group of groups.values()) {
      const support=[...groups.values()].flatMap(g=>g.certificates).filter(c=>c.source===group.certificates[0]!.source)
      try {
        // Every input above was strictly verified in this call. A settled projection
        // needs no new union proof; avoid replaying the source again for each such
        // projection. New coverage from any projection still forces reconciliation.
        if (resolveObservationCoverage(group.certificates,joinObservationCoverage(support.map(c=>c.coverage))).status !== 'reconciling') continue
      }
      catch {pending++;continue}
      const published=await this.#publishing(async (cas, mergeFacts) => {
        let certificate
        try {
          certificate=await reconcileReplayObservations(group.certificates,{fuelBudget:observationVerificationBudget(this.options.genesis.limits.maxFuel),maxMemoryBytes:this.options.genesis.limits.maxMemoryBytes,cas,sandboxOptions:this.options.sandboxOptions(),support})
        } catch {pending++;return false}
        if (certificate === null) return false
        const out:string[]=[]
        if (group.exports.size === 0) out.push(await putObservationCertificate(cas,certificate))
        else for (const name of group.exports) {
          const policy=await createObservationCertificate(certificate.replay,{kind:'json-path',topic:'$exports',path:[name]},
            {cas,sandboxOptions:this.options.sandboxOptions()})
          out.push(await putObservationDisclosure(cas,certificate,policy,this.options.logId,name))
        }
        await mergeFacts({publicOps:[],encryptedEnvelopes:[],casNodes:[],retentions:[],
          evidence:out.map(ref=>({kind:'observation',payload:{logId:this.options.logId,certificate:ref},data:null}))})
        return true
      })
      if (published) reconciled++
    }
    // Another receive or reconciliation can persist sufficient evidence while its
    // target materialization is still pending, even when no new union is needed here.
    await this.options.flush()
    return {reconciled,pending}
  }

}
