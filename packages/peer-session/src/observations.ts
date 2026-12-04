import { createAuthorityObservation, reconcileAuthorityObservations,MissingDependencyError,AuthoritySequencePendingError,ReplaySequencePendingError,createSequenceObservation,reprojectSequenceObservation } from '@chronolog/materializer'
import { replayAuthority } from '@chronolog/protocol'
import { observationVerificationBudget } from '@chronolog/materializer'
import { bytesToHex } from '@chronolog/canonical'
import { decodeSignedOperation, decodeOperationCore,operationIdDigest, type JsonValue, type LogGenesis, type SignedOperation } from '@chronolog/protocol'
import { decodeCasNode, parseCasRef, type ContentAddressedStore, type CasPublication } from '@chronolog/records'
import {
  reconcileReplayObservations, verifyPublicObservation, observationEvidenceRefs, observationContextKey, VerifiedObservationContext, normalizeObservationDisclosure, observationDisclosureId, observationId, putObservationDisclosure, normalizeObservationCertificate,
  putObservationCertificate, observationKnowledgeDomain, observationProjectionDomain, observationKnowledgeContributions, createOutboxObservation,
  type ObservationCertificate, type ObservationDisclosure, type ObservationProjection, type QuickJsSandboxOptions, type VerifiedObservation,
} from '@chronolog/materializer'
import type { ApplicationSession } from './session.js'
import type { AdmissionEvidence } from '@chronolog/authority'
import type { SessionCasNode } from './session-model.js'
import {ObservationTransfers,type ObservationTransfer} from './observation-transfers.js'
import type {BytesStore} from '@chronolog/records'

export interface ObservationPacket {
  readonly certificate: ObservationCertificate
  readonly disclosure?: ObservationDisclosure
  readonly casNodes: readonly SessionCasNode[]
  /** Source-local availability lease; not part of the cryptographic certificate. */
  readonly transfer?:ObservationTransfer
}

export type ObservationVerificationStep =
  | {readonly status:'pending';readonly missing:readonly string[];readonly verification:string}
  | {readonly status:'verified';readonly verified:VerifiedObservation;readonly verification:string}

interface VerificationLease {readonly root:string;readonly mode:'receive'|'verify';readonly publication:CasPublication;busy:boolean;pending?:Promise<void>}

function isArray(value: unknown): boolean { return Array.isArray(value) }

interface SessionObservationOptions {
  readonly store:BytesStore
  readonly logId: string
  readonly session: Pick<ApplicationSession, 'submit' | 'updateReducers' | 'query' | 'topic' | 'mergeFacts' | 'recordKeyExposures' | 'admitMember' | 'rotateEpoch'>
  readonly evidence: () => readonly AdmissionEvidence[]
  readonly genesis: LogGenesis
  readonly cas: ContentAddressedStore
  readonly sandboxOptions: () => QuickJsSandboxOptions
  readonly publicOperations: () => Promise<readonly Uint8Array[]>
  readonly requiredCoverage: () => readonly string[]
  readonly flush: () => Promise<void>
}

/** Public/control export and independent verification; no membership or disclosure grant is implied. */
export class SessionObservations {
  readonly #transfers:ObservationTransfers
  #closeGeneration=0
  #allocatingVerifications=0
  readonly #verifications=new Map<string,VerificationLease>()
  constructor(private readonly options: SessionObservationOptions) {this.#transfers=new ObservationTransfers(options.cas,options.store,options.logId)}
  #attempted = ''
  #reconciling = false
  #closed = false
  #maintenanceStopped = false
  #maintenanceTimer: ReturnType<typeof setTimeout> | undefined
  /** Local background work only; evidence, never completion order, determines consensus. */
  maintain(context: VerifiedObservationContext | undefined): void {
    if (this.#closed || this.#maintenanceStopped || !context || this.#reconciling || !Object.values(context.values).some(v => v !== null && typeof v === 'object' && !Array.isArray(v) && (v as Record<string,JsonValue>).status === 'reconciling')) return
    const key = context.refs.join(',')
    if (key === this.#attempted) return
    this.#attempted = key
    this.#reconciling = true
    // Run after the current materialization lane, since reconcile itself waits for that lane.
    this.#maintenanceTimer=setTimeout(() => { if(this.#closed||this.#maintenanceStopped)return; void this.reconcile().catch(() => { this.#attempted='' }).finally(() => { this.#reconciling = false }) }, 0)
  }


  stopMaintenance():void {this.#maintenanceStopped=true;clearTimeout(this.#maintenanceTimer)}

  async close():Promise<void> { this.#closed=true;this.#closeGeneration++;clearTimeout(this.#maintenanceTimer);await this.#transfers.close();await Promise.all([...this.#verifications.keys()].map(token=>this.cancelVerification(token))) }

  preparedTransfers(){return this.#transfers.list()}
  releasePrepared(transfer:ObservationTransfer){return this.#transfers.release(transfer)}

  /** Prepare a compact certificate without requiring its entire verification DAG
   * to fit one transport message. readNodes/receiveStep hydrate it incrementally. */
  async prepare(projection: ObservationProjection): Promise<ObservationPacket> {
    if(this.#closed)throw new Error('OBSERVATION_PREPARATION_CLOSED')
    const generation=this.#closeGeneration
    if((await this.#transfers.list()).length>=128)throw new Error('OBSERVATION_PREPARATION_LIMIT')
    await this.options.flush()
    if (this.options.genesis.privateLog && (projection.kind !== 'authority' && (projection.kind === 'sequence' || projection.kind === 'outbox-message' || !projection.topic.startsWith('$')))) throw new Error('OBSERVATION_PRIVATE_EXPORT_UNSUPPORTED')
    const raw = await this.options.publicOperations()
    const signed = new Map<string, SignedOperation>()
    const inputs = []
    for (const bytes of raw) {
      const op = decodeSignedOperation(bytes), verified = {core:decodeOperationCore(op.coreBytes),opId:operationIdDigest(op.coreBytes)}
      if (verified.core.visibility !== 'public') throw new Error('OBSERVATION_PUBLIC_SCOPE_REQUIRED')
      signed.set(bytesToHex(verified.opId), op)
      inputs.push(verified)
    }
    if (this.options.requiredCoverage().some(id => !signed.has(id))) throw new Error('OBSERVATION_HISTORY_UNAVAILABLE')
    const publication=await this.options.cas.beginPublication()
    let transfer:ObservationTransfer|undefined
    try{
    let certificate: ObservationCertificate
    if(projection.kind==='authority') {
      const eligible=new Set(replayAuthority(this.options.genesis,inputs).view.coverage)
      certificate=await createAuthorityObservation({cas:publication.cas,verificationCas:this.options.cas,genesis:this.options.genesis,operations:[...signed].filter(([id])=>eligible.has(id)).map(([,op])=>op),query:projection.query,fuelBudget:observationVerificationBudget(this.options.genesis.limits.maxFuel)})
    } else {
    const scope = this.options.genesis.privateLog ? 'control' : 'state'
    certificate = await createSequenceObservation({genesis:this.options.genesis,operations:[...signed.values()],projection,scope,
      observationRefs:observationEvidenceRefs(this.options.evidence(),this.options.logId),cas:publication.cas,verificationCas:this.options.cas,
      sandboxOptions:this.options.sandboxOptions(),fuelBudget:observationVerificationBudget(this.options.genesis.limits.maxFuel),maxMemoryBytes:this.options.genesis.limits.maxMemoryBytes})
    }
    const ref = await putObservationCertificate(publication.cas, certificate)
    if(generation!==this.#closeGeneration)throw new Error('OBSERVATION_PREPARATION_CLOSED')
    transfer=await this.#transfers.acquire(ref)
    if(generation!==this.#closeGeneration)throw new Error('OBSERVATION_PREPARATION_CLOSED')
    await publication.finish()
    return {certificate,transfer,casNodes:await this.readNodes([parseCasRef(ref)])}
    }catch(error){if(transfer)await this.#transfers.release(transfer);await publication.abort();throw error}
  }

  /** Bounded public CAS reads; hashes are content identities, never trusted state. */
  async readNodes(hashes:readonly string[]):Promise<readonly SessionCasNode[]>{
    if(!Array.isArray(hashes)||hashes.length>64||hashes.some(h=>typeof h!=='string'||!/^[0-9a-f]{64}$/u.test(h)))throw new Error('OBSERVATION_NODE_REQUEST_INVALID')
    const nodes=await this.options.cas.collectSubgraph(hashes,{allowedPartition:'public',maxNodes:64,maxBytes:8*1024*1024})
    if(nodes.reduce((n,node)=>n+node.bytes.length,0)>8*1024*1024)throw new Error('OBSERVATION_NODE_RESPONSE_LIMIT')
    return nodes.map(node=>({...node,partition:'public' as const}))
  }

  async export(projection: ObservationProjection): Promise<ObservationPacket> {
    const prepared=await this.prepare(projection),{certificate}=prepared,ref=observationId(certificate)
    try{
    const nodes = await this.options.cas.collectSubgraph([parseCasRef(ref)], { allowedPartition: 'public', maxNodes: 100_000, maxBytes: 64 * 1024 * 1024 })
    const held = new Set(nodes.map(node => node.hash))
    if (nodes.reduce((sum, node) => sum + node.bytes.byteLength, 0) > 64 * 1024 * 1024 || nodes.some(node => decodeCasNode(node.bytes).links.some(link => !held.has(link)))) throw new Error('OBSERVATION_PACKET_INCOMPLETE')
    return { certificate, casNodes: nodes.map(node => ({ hash: node.hash, bytes: node.bytes, partition: 'public' })) }
    }finally{if(prepared.transfer)await this.releasePrepared(prepared.transfer)}
  }

  /** Incomplete input has no verdict and contributes no absence/permission. The
   * caller may relay these exact missing hashes from any untrusted CAS holder. */
  async receiveStep(packet:ObservationPacket,options:{readonly verification?:string|undefined}={}):Promise<ObservationVerificationStep>{
    return this.#step('receive',packet,options.verification)
  }
  /** Stateless counterpart for reciprocal transport. Keep the local verification
   * handle until dependent consumption finishes, then cancel it in finally. */
  async verifyStep(packet:ObservationPacket,options:{readonly verification?:string|undefined}={}):Promise<ObservationVerificationStep>{
    return this.#step('verify',packet,options.verification)
  }
  async cancelVerification(token:string):Promise<boolean>{
    if(typeof token!=='string'||!/^[0-9a-f]{64}$/u.test(token))throw new Error('OBSERVATION_VERIFICATION_HANDLE_INVALID')
    const lease=this.#verifications.get(token)
    if(!lease)return false
    this.#verifications.delete(token)
    await lease.pending?.catch(()=>{})
    await lease.publication.abort()
    return true
  }
  async #step(mode:'receive'|'verify',packet:ObservationPacket,resume?:string):Promise<ObservationVerificationStep>{
    if(this.#closed)throw new Error('OBSERVATION_VERIFICATION_CLOSED')
    const certificate=normalizeObservationCertificate(packet.certificate)
    this.#validatePacket(packet)
    const ref=observationId(certificate),disclosure=packet.disclosure===undefined?undefined:normalizeObservationDisclosure(packet.disclosure)
    const root=disclosure===undefined?ref:observationDisclosureId(disclosure)
    let token=resume,lease=token===undefined?undefined:this.#verifications.get(token)
    if(token!==undefined&&(!lease||lease.root!==root||lease.mode!==mode))throw new Error('OBSERVATION_VERIFICATION_HANDLE_MISMATCH')
    if(lease===undefined){
      if(this.#verifications.size+this.#allocatingVerifications>=128)throw new Error('OBSERVATION_VERIFICATION_LIMIT')
      token=bytesToHex(crypto.getRandomValues(new Uint8Array(32)))
      this.#allocatingVerifications++
      try{
        const publication=await this.options.cas.beginPublication([parseCasRef(root),parseCasRef(ref)])
        if(this.#closed){await publication.abort();throw new Error('OBSERVATION_VERIFICATION_CLOSED')}
        lease={root,mode,publication,busy:false};this.#verifications.set(token,lease)
      }finally{this.#allocatingVerifications--}
    }
    if(lease.busy)throw new Error('OBSERVATION_VERIFICATION_BUSY')
    lease.busy=true
    try{
      // A publication owns each received node, including an out-of-order child
      // whose parent is still missing, until consumption or explicit cancellation.
      const held=lease
      lease.pending=(async()=>{await held.publication.cas.putManyVerified(packet.casNodes);await putObservationCertificate(held.publication.cas,certificate)})()
      await lease.pending
      if(!this.#verifications.has(token!))throw new Error('OBSERVATION_VERIFICATION_CANCELLED')
      const verified=await (mode==='receive'?this.#receive({...packet,casNodes:[]},{authorityWorkUnits:1,replayWorkUnits:1},this.options.cas):this.#verify({...packet,casNodes:[]},{authorityWorkUnits:1,replayWorkUnits:1},this.options.cas))
      if(mode==='receive')await this.cancelVerification(token!)
      return {status:'verified',verified,verification:token!}
    }catch(error){
      if(error instanceof MissingDependencyError)return {status:'pending',missing:[error.hash],verification:token!}
      if(error instanceof AuthoritySequencePendingError || error instanceof ReplaySequencePendingError)return {status:'pending',missing:[],verification:token!}
      await this.cancelVerification(token!);throw error
    }finally{lease.busy=false}
  }
  #validatePacket(packet:ObservationPacket):void{
    if (!isArray(packet.casNodes) || packet.casNodes.length > 100_000 || packet.casNodes.some(node => node.partition !== 'public')) throw new Error('OBSERVATION_PACKET_INVALID')
    if (packet.casNodes.reduce((sum, node) => sum + node.bytes.byteLength, 0) > 64 * 1024 * 1024) throw new Error('OBSERVATION_PACKET_TOO_LARGE')
  }

  async verify(packet:ObservationPacket,work:{readonly authorityWorkUnits?:number;readonly replayWorkUnits?:number}={}):Promise<VerifiedObservation>{
    const publication=await this.options.cas.beginPublication()
    try{return await this.#verify(packet,work,publication.cas)}finally{await publication.abort()}
  }
  async #verify(packet: ObservationPacket,work:{readonly authorityWorkUnits?:number;readonly replayWorkUnits?:number},writer:ContentAddressedStore): Promise<VerifiedObservation> {
    const certificate=normalizeObservationCertificate(packet.certificate)
    this.#validatePacket(packet)
    await writer.putManyVerified(packet.casNodes)
    const id=await putObservationCertificate(writer,certificate)
    await verifyPublicObservation({ref:id,cas:this.options.cas,fuelBudget:observationVerificationBudget(this.options.genesis.limits.maxFuel),maxMemoryBytes:this.options.genesis.limits.maxMemoryBytes,sandboxOptions:this.options.sandboxOptions(),...work})
    return {certificate,id,assurance:'authority' in certificate?'native-authority':'proof' in certificate?'proved-from-genesis':'native' in certificate?'native-outbox':'replayed-from-genesis'}
  }

  /** A target-local grant to observe. It conveys no source membership or key material. */
  async connect(input: { readonly name: string; readonly source: string; readonly projection: ObservationProjection; readonly exportName?: string }) {
    await this.options.flush()
    const reducers = this.options.session.topic('$reducers') as { topics?: Record<string, {module?: string}> } | null
    const binding = reducers?.topics?.$observations
    if (binding === undefined) {
      const op = await this.options.session.updateReducers({topics: {$observations:{module:'chronolog/observations'}}})
      const result = await op.materialized()
      if (result.outcome !== 'accepted') throw new Error(`OBSERVATION_BINDING_REJECTED:${result.rejectionCode}`)
    } else if (binding.module !== 'chronolog/observations') throw new Error('OBSERVATION_BINDING_CONFLICT')
    return this.options.session.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$observations',input:{name:input.name,source:input.source,projection:input.projection,...(input.exportName ? {exportName:input.exportName} : {}),action:'configure'} as unknown as JsonValue}]})
  }

  /** Durable evidence is independent of the operation outcomes it may retract. */
  async receive(packet:ObservationPacket,work:{readonly authorityWorkUnits?:number;readonly replayWorkUnits?:number}={}):Promise<VerifiedObservation>{
    const roots=packet.disclosure===undefined?[]:[parseCasRef(observationDisclosureId(normalizeObservationDisclosure(packet.disclosure)))]
    const publication=await this.options.cas.beginPublication(roots)
    try{return await this.#receive(packet,work,publication.cas)}finally{await publication.abort()}
  }
  async #receive(packet: ObservationPacket,work:{readonly authorityWorkUnits?:number;readonly replayWorkUnits?:number},writer:ContentAddressedStore): Promise<VerifiedObservation> {
    const verified = await this.#verify(packet,work,writer)
    let ref = await putObservationCertificate(writer, verified.certificate)
    if (packet.disclosure !== undefined) {
      const d = normalizeObservationDisclosure(packet.disclosure)
      if (d.target !== this.options.logId || d.computationRef !== observationId(verified.certificate)) throw new Error('OBSERVATION_RECIPIENT_MISMATCH')
      ref = observationDisclosureId(d)
    }
    await VerifiedObservationContext.verify([ref], {cas:this.options.cas,
      fuelBudget:observationVerificationBudget(this.options.genesis.limits.maxFuel),maxMemoryBytes:this.options.genesis.limits.maxMemoryBytes,
      sandboxOptions:this.options.sandboxOptions()})
    await this.options.session.mergeFacts({publicOps:[],encryptedEnvelopes:[],casNodes:[],retentions:[],
      evidence:[{kind:'observation',payload:{logId:this.options.logId,certificate:ref},data:null}]})
    return verified
  }

  async get(name: string) { return (await this.options.session.query('$observations',{name})).value }

  async disconnect(name: string) {
    return this.options.session.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$observations',input:{action:'disable',name}}]})
  }


  /** Full-replay consent includes verification history, not just the projected value. */
  async defineExport(input: {readonly name:string;readonly projection:ObservationProjection;readonly recipients:readonly string[];readonly disclosure:'full-replay'}) {
    await this.options.flush()
    const reducers = this.options.session.topic('$reducers') as {topics?:Record<string,{module?:string}>} | null
    const binding = reducers?.topics?.$exports
    if (binding === undefined) {
      const op = await this.options.session.updateReducers({topics:{$exports:{module:'chronolog/exports'}}})
      const result = await op.materialized()
      if (result.outcome !== 'accepted') throw new Error(`OBSERVATION_BINDING_REJECTED:${result.rejectionCode}`)
    } else if (binding.module !== 'chronolog/exports') throw new Error('OBSERVATION_BINDING_CONFLICT')
    return this.options.session.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$exports',input:{name:input.name,projection:input.projection,recipients:input.recipients,disclosure:input.disclosure,action:'define'} as unknown as JsonValue}]})
  }

  /** Disable reliance on an export; retained replay witnesses can still prove its withdrawal. */
  async withdrawExport(name:string) {
    return this.options.session.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$exports',input:{action:'withdraw',name}}]})
  }

  /** Prepare a recipient-bound disclosure over the identical history and policy. */
  async prepareExport(name:string,target:string):Promise<ObservationPacket>{
    const generation=this.#closeGeneration
    await this.options.flush()
    const policy=(await this.options.session.query('$exports',{name})).value as {projection?:ObservationProjection;recipients?:string[];disclosure?:string}|null
    if(!policy?.projection||policy.disclosure!=='full-replay'||!policy.recipients?.includes(target))throw new Error('OBSERVATION_DISCLOSURE_DENIED')
    const packet=await this.prepare(policy.projection)
    let publication:CasPublication|undefined,transfer:ObservationTransfer|undefined
    try{
      if(!('replay' in packet.certificate))throw new Error('OBSERVATION_REPLAY_REQUIRED')
      publication=await this.options.cas.beginPublication()
      const permission=await reprojectSequenceObservation(packet.certificate,{kind:'json-path',topic:'$exports',path:[name]},
        {cas:publication.cas,verificationCas:this.options.cas,sandboxOptions:this.options.sandboxOptions(),fuelBudget:observationVerificationBudget(this.options.genesis.limits.maxFuel),maxMemoryBytes:this.options.genesis.limits.maxMemoryBytes})
      // Source changes during transport cannot substitute a different policy history.
      const value=permission.result.value as {recipients?:string[];disclosure?:string}|null
      if(value?.disclosure!=='full-replay'||!value.recipients?.includes(target))throw new Error('OBSERVATION_DISCLOSURE_DENIED')
      const root=await putObservationDisclosure(publication.cas,packet.certificate,permission,target,name)
      const disclosure=normalizeObservationDisclosure({format:'chronolog-disclosure/v1',target,exportName:name,computationRef:observationId(packet.certificate),policyRef:observationId(permission)})
      transfer=await this.#transfers.acquire(root)
      if(generation!==this.#closeGeneration)throw new Error('OBSERVATION_PREPARATION_CLOSED')
      await publication.finish()
      return {certificate:packet.certificate,disclosure,transfer,casNodes:await this.readNodes([parseCasRef(root)])}
    }catch(error){if(transfer)await this.#transfers.release(transfer);await publication?.abort();throw error}
    finally{await this.releasePrepared(packet.transfer!)}
  }
  /** Complete-packet convenience; continuous following uses prepareExport/readNodes. */
  async share(name:string,target:string):Promise<ObservationPacket>{
    const packet=await this.prepareExport(name,target)
    try{
      const nodes=await this.options.cas.collectSubgraph([parseCasRef(packet.transfer!.root)],{allowedPartition:'public',maxNodes:100000,maxBytes:64*1024*1024})
      const held=new Set(nodes.map(n=>n.hash))
      if(nodes.reduce((n,node)=>n+node.bytes.length,0)>64*1024*1024||nodes.some(node=>decodeCasNode(node.bytes).links.some(link=>!held.has(link))))throw new Error('OBSERVATION_PACKET_INCOMPLETE')
      return {certificate:packet.certificate,...packet.disclosure===undefined?{}:{disclosure:packet.disclosure},casNodes:nodes}
    }finally{await this.releasePrepared(packet.transfer!)}
  }


  /** Reconcile disclosed replay witnesses locally. Proof-only unions wait for a witness holder. */
  async reconcile():Promise<{readonly reconciled:number;readonly pending:number}> {
    await this.options.flush()
    interface Node { id:string; certificate:ObservationCertificate; disclosure?:{target:string;exportName:string}; dependencies?:readonly JsonValue[]; eligibility?:readonly JsonValue[]; contextFootprint?:Record<string,JsonValue> }
    const roots = new Map<string,JsonValue>(), nodes = new Map<string,Node>()
    const groups = new Map<string,{certificates:ObservationCertificate[];exports:Set<string>;nodes:Node[]}>()
    const collect = (raw:JsonValue):void => {
      const verdict=raw as unknown as Node
      if(nodes.has(verdict.id))return
      nodes.set(verdict.id,verdict)
      // Dependencies first gives the common DAG case one bottom-up pass.
      for(const dependency of [...verdict.dependencies??[],...verdict.eligibility??[]])collect(dependency)
      const c=verdict.certificate,key=observationContextKey(c.source,c.projection)
      const group=groups.get(key)??{certificates:[],exports:new Set<string>(),nodes:[]}
      group.certificates.push(c);group.nodes.push(verdict)
      if(verdict.disclosure?.target===this.options.logId)group.exports.add(verdict.disclosure.exportName)
      groups.set(key,group)
    }
    const limits={cas:this.options.cas,fuelBudget:observationVerificationBudget(this.options.genesis.limits.maxFuel),
      maxMemoryBytes:this.options.genesis.limits.maxMemoryBytes,sandboxOptions:this.options.sandboxOptions()}
    const refs = observationEvidenceRefs(this.options.evidence(),this.options.logId)
    for (const ref of refs) {
      try {
        const verdict=await verifyPublicObservation({...limits,ref})
        roots.set(ref,verdict);collect(verdict)
      } catch { continue }
    }
    const context=()=>VerifiedObservationContext.fromVerifiedVerdicts([...roots.keys()],[...roots.values()])
    let reconciled=0
    for(let round=0;round<8;round++) {
      let advanced=false
      for (const group of [...groups.values()]) {
        const first=group.certificates[0]!
        if(context().resolve(first.source,first.projection).status!=='reconciling')continue
        try {
          if('authority' in first) {
            const certificate=await reconcileAuthorityObservations(first,[...nodes.values()].map(n=>n.certificate).filter(c=>c.source===first.source),limits)
            const ref=await putObservationCertificate(this.options.cas,certificate)
            if(roots.has(ref))continue
            const verdict=await verifyPublicObservation({...limits,ref})
            await this.options.session.mergeFacts({publicOps:[],encryptedEnvelopes:[],casNodes:[],retentions:[],evidence:[{kind:'observation',payload:{logId:this.options.logId,certificate:ref},data:null}]})
            roots.set(ref,verdict);collect(verdict);reconciled++;advanced=true
            continue
          }
          if('native' in first) {
            const authority=group.nodes[0]?.dependencies?.[0] as unknown as Node | undefined
            if(authority===undefined)continue
            const current=context().resolve(authority.certificate.source,authority.certificate.projection).sufficient[0]
            if(current===undefined)continue
            const certificate=await createOutboxObservation({...first,native:{...first.native,authorityRef:await putObservationCertificate(this.options.cas,current)}},limits)
            const ref=await putObservationCertificate(this.options.cas,certificate)
            if(roots.has(ref))continue
            const verdict=await verifyPublicObservation({...limits,ref})
            await this.options.session.mergeFacts({publicOps:[],encryptedEnvelopes:[],casNodes:[],retentions:[],evidence:[{kind:'observation',payload:{logId:this.options.logId,certificate:ref},data:null}]})
            roots.set(ref,verdict);collect(verdict);reconciled++;advanced=true
            continue
          }
          const support=[...groups.values()].flatMap(g=>g.certificates).filter(c=>c.source===first.source && observationKnowledgeContributions(c).includes(observationKnowledgeDomain(first)))
          const domains=new Set(group.nodes.flatMap(n=>Object.keys(n.contextFootprint??{})).map(key=>{
            const [source,projection]=JSON.parse(key) as [string,ObservationProjection]
            return source+':'+observationProjectionDomain(projection)
          }))
          // All authority carried by newly learned native inputs is relevant too.
          for(const c of support) if('native' in c) {
            const authority=nodes.get(c.native.authorityRef)
            if(authority)domains.add(authority.certificate.source+':'+observationKnowledgeDomain(authority.certificate))
          }
          const observationRefs=[...nodes.values()].filter(n=>observationKnowledgeContributions(n.certificate).some(domain=>domains.has(n.certificate.source+':'+domain))).map(n=>n.id).sort()
          const certificate=await reconcileReplayObservations(group.certificates,{...limits,support,observationRefs})
          if(certificate===null)continue
          const out:string[]=[]
          if (group.exports.size === 0) out.push(await putObservationCertificate(this.options.cas,certificate))
          else for (const name of group.exports) {
            const policy=await reprojectSequenceObservation(certificate,{kind:'json-path',topic:'$exports',path:[name]},limits)
            out.push(await putObservationDisclosure(this.options.cas,certificate,policy,this.options.logId,name))
          }
          const verified=await Promise.all(out.map(ref=>verifyPublicObservation({...limits,ref})))
          await this.options.session.mergeFacts({publicOps:[],encryptedEnvelopes:[],casNodes:[],retentions:[],
            evidence:out.map(ref=>({kind:'observation',payload:{logId:this.options.logId,certificate:ref},data:null}))})
          for(const [i,ref] of out.entries()){roots.set(ref,verified[i]!);collect(verified[i]!)}
          reconciled++;advanced=true
        } catch { /* Missing witnesses/limits leave this group provisionally unusable. */ }
      }
      if(!advanced)break
    }
    // Another receive or reconciliation can persist sufficient evidence while its
    // target materialization is still pending, even when no new union is needed here.
    await this.options.flush()
    const final=context(),pending=[...groups.values()].filter(g=>final.resolve(g.certificates[0]!.source,g.certificates[0]!.projection).status==='reconciling').length
    return {reconciled,pending}
  }

}
