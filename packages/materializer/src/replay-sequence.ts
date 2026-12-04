import {evaluateAdmission} from '@chronolog/authority'
import {projectObservation,type ObservationProjection} from './observations.js'
import {nativeOperationIds,bytesToHex,canonicalJson,replayAuthority,queryAuthority,validateOutboxOperation,outboxAuthority,outboxGrantProjection,outboxGrantMatches,type JsonValue,type LogGenesis} from '@chronolog/protocol'
import type {ContentAddressedStore} from '@chronolog/records'
import {TopicKernel,type VerifiedKernelFrontier} from './kernel.js'
import {FuelMeter} from './wasm-sandbox.js'
import {MissingDependencyError,type QuickJsSandboxOptions} from './quickjs-sandbox.js'
import {readOperationSequenceRoot,readOperationSequenceGenesis,readOperationSequencePage,readOperationSequenceEntry,compareOperationSequenceEntries,type OperationSequenceRoot,type OperationSequencePage,type OperationSequenceEntry} from './operation-sequence.js'
import {observationContextKey,type VerifiedObservationContext} from './observation-context.js'
import {jsonDigest} from './json-tree.js'
import {assertObservationReplayStepBudget} from './observation-limits.js'

export class ReplaySequencePendingError extends Error {constructor(readonly historyRef:string){super('REPLAY_SEQUENCE_WORK_PENDING');this.name='ReplaySequencePendingError'}}
export interface ReplaySequenceOptions {
  readonly cas:ContentAddressedStore
  readonly historyRef:string
  readonly genesisRef:string
  readonly source:string
  readonly scope:'state'|'control'
  readonly observationContext:VerifiedObservationContext
  readonly eligibleOperations?:ReadonlySet<string>
  readonly sandboxOptions?:QuickJsSandboxOptions
  readonly fuelBudget:number
  readonly maxMemoryBytes:number
}
interface Prefix {readonly token:VerifiedKernelFrontier;readonly eligible:readonly string[];readonly footprint:Readonly<Record<string,JsonValue>>;readonly count:number;readonly bytes:number}
interface LocalCache {readonly authenticated:Map<string,{entries:readonly OperationSequenceEntry[];bytes:number}>;readonly prefixes:Map<string,Prefix>}
const localCaches=new WeakMap<ContentAddressedStore,LocalCache>()
function localCache(cas:ContentAddressedStore):LocalCache {let c=localCaches.get(cas);if(!c){c={authenticated:new Map(),prefixes:new Map()};localCaches.set(cas,c)}return c}
function trim<T extends {bytes:number}>(map:Map<string,T>,maximum:number){let bytes=[...map.values()].reduce((sum,v)=>sum+v.bytes,0);while(map.size>maximum || bytes>32*1024*1024){const key=map.keys().next().value!;bytes-=map.get(key)!.bytes;map.delete(key)}}
function boundedBindings(raw:unknown,maximum:number):boolean {
  if(raw===null || typeof raw!=='object' || Array.isArray(raw))return true
  return Object.values((raw as {topics?:Record<string,{fuel?:unknown}>}).topics??{}).every(binding=>{
    const fuel=binding?.fuel
    return fuel===undefined || fuel==='inherit' || (fuel!==null && typeof fuel==='object' && (fuel as {mode?:unknown}).mode==='metered' && typeof (fuel as {max?:unknown}).max==='number' && (fuel as {max:number}).max<=maximum)
  })
}

/** A verifier-owned continuation. Each advance authenticates one bounded operation,
 * performs one deterministic reducer operation, or one contributor query. No claimed
 * state enters the prefix cache; source authority and external context bind every key. */
export class ReplaySequenceVerifier {
  readonly #cache:LocalCache
  #root:OperationSequenceRoot|undefined;#genesis:LogGenesis|undefined
  #next:string|null|undefined;#end=0
  #pages:{ref:string;page:OperationSequencePage}[]=[]
  #authPage=0;#authEntry=0;#pageEntries:OperationSequenceEntry[]=[]
  #entries:OperationSequenceEntry[]=[]
  #factory: (()=>TopicKernel)|undefined
  #resumed=false
  #kernel:TopicKernel|undefined;#position=0;#key=''
  #eligible=new Set<string>();#pending:string[]=[];#queryAt=0;#check=true
  #footprint:Record<string,JsonValue>={};#exposureRead=false
  #authorityCoverage:readonly string[]=[]
  #done=false;#working:Promise<boolean>|undefined
  constructor(readonly options:ReplaySequenceOptions){this.#cache=localCache(options.cas)}
  get entries():readonly OperationSequenceEntry[]{if(!this.#done)throw new ReplaySequencePendingError(this.options.historyRef);return structuredClone(this.#entries)}
  get coverage():readonly string[]{if(!this.#done)throw new ReplaySequencePendingError(this.options.historyRef);return this.#entries.map(e=>bytesToHex(e.opId)).sort()}
  get footprint():Readonly<Record<string,JsonValue>>{if(!this.#done)throw new ReplaySequencePendingError(this.options.historyRef);return structuredClone(this.#footprint)}
  get kernel():TopicKernel{if(!this.#done || !this.#kernel)throw new ReplaySequencePendingError(this.options.historyRef);return this.#kernel}
  get authorityCoverage():readonly string[]{if(!this.#done)throw new ReplaySequencePendingError(this.options.historyRef);return [...this.#authorityCoverage]}
  async project(projection:ObservationProjection){
    const kernel=this.kernel
    if(this.options.scope==='control' && ((projection.kind!=='query'&&projection.kind!=='json-path') || !projection.topic.startsWith('$')))throw new Error('OBSERVATION_SCOPE_MISMATCH')
    const result=projection.kind==='query'?{present:true,value:await kernel.query(projection.topic,projection.input,undefined,undefined,{consensus:true})}:projectObservation(kernel.snapshot().topics,projection)
    if(this.#exposureRead)throw new Error('OBSERVATION_EXPOSURE_DEPENDENCY_UNSUPPORTED')
    return result
  }
  async step():Promise<boolean>{if(this.#working)return this.#working;const work=this.#step();this.#working=work;try{return await work}finally{if(this.#working===work)this.#working=undefined}}
  async #step():Promise<boolean>{
    if(this.#done)return true
    const o=this.options,fuel=new FuelMeter(o.fuelBudget)
    if(!this.#root){this.#root=await readOperationSequenceRoot(o.cas,o.historyRef,fuel);if(this.#root.source!==o.source||this.#root.genesisRef!==o.genesisRef)throw new Error('OBSERVATION_SOURCE_MISMATCH');this.#next=this.#root.head;this.#end=this.#root.count}
    if(!this.#genesis){this.#genesis=await readOperationSequenceGenesis(o.cas,this.#root,fuel);const g=this.#genesis;if(g.branch!==undefined)throw new Error('OBSERVATION_BRANCH_UNSUPPORTED');if(g.limits.maxFuel>o.fuelBudget||g.limits.maxMemoryBytes>o.maxMemoryBytes||!boundedBindings(g.initialTopics.$reducers,g.limits.maxFuel))throw new Error('OBSERVATION_KERNEL_BUDGET_EXCEEDED')}
    const genesis=this.#genesis
    if(this.#next!==null){
      for(let i=0;i<64 && this.#next!==null;i++){
        const ref=this.#next!,page=await readOperationSequencePage(o.cas,ref,{source:o.source,genesisRef:o.genesisRef,end:this.#end,tail:ref===this.#root.head},fuel)
        this.#pages.unshift({ref,page});this.#next=page.previous;this.#end=page.start
      }
      return false
    }
    if(this.#end!==0)throw new Error('OPERATION_SEQUENCE_INVALID')
    if(this.#authPage<this.#pages.length){
      const {ref,page}=this.#pages[this.#authPage]!,known=this.#cache.authenticated.get(ref)
      if(known && this.#authEntry===0){
        const last=this.#entries.at(-1),first=known.entries[0]
        if(last&&first&&compareOperationSequenceEntries(last,first)>=0)throw new Error('OPERATION_SEQUENCE_ORDER')
        this.#entries.push(...known.entries);this.#authPage++;return false
      }
      const entry=await readOperationSequenceEntry(o.cas,page.operations[this.#authEntry]!,fuel)
      const last=this.#pageEntries.at(-1)??this.#entries.at(-1)
      if(last&&compareOperationSequenceEntries(last,entry)>=0)throw new Error('OPERATION_SEQUENCE_ORDER')
      if(bytesToHex(entry.core.logId)!==o.source||entry.core.visibility!=='public'||entry.core.historyInclusion!==undefined||entry.core.importedFrom!==undefined||
        entry.core.updates.some(u=>u.input!==null&&typeof u.input==='object'&&!Array.isArray(u.input)&&Object.hasOwn(u.input,'verify')))throw new Error('OBSERVATION_KERNEL_COMPOSITION_UNSUPPORTED')
      if(entry.core.updates.some(u=>u.topic==='$reducers'&&!boundedBindings(u.input,genesis.limits.maxFuel)))throw new Error('OBSERVATION_KERNEL_UNBOUNDED_FUEL')
      this.#pageEntries.push(entry);this.#authEntry++
      if(this.#authEntry===page.operations.length){this.#cache.authenticated.set(ref,{entries:this.#pageEntries,bytes:this.#pageEntries.reduce((n,e)=>n+6*e.signed.coreBytes.length+e.signed.signature.length,0)});trim(this.#cache.authenticated,64);this.#entries.push(...this.#pageEntries);this.#pageEntries=[];this.#authEntry=0;this.#authPage++}
      return false
    }
    if(this.#entries.length!==this.#root.count)throw new Error('OPERATION_SEQUENCE_INVALID')
    if(!this.#kernel){
      const native=genesis.initialTopics.$authority===undefined?null:replayAuthority(genesis,this.#entries)
      this.#authorityCoverage=native?.view.coverage??[]
      this.#eligible=new Set(o.eligibleOperations??[])
      for(const id of native?.view.coverage??[])this.#eligible.add(id)
      for(const entry of this.#entries)try{
        const {policy,batch}=validateOutboxOperation(genesis,entry.core)
        const authority=outboxAuthority(policy,o.source)
        const observed=o.observationContext.values[observationContextKey(authority,outboxGrantProjection(policy,batch))] as {status?:unknown;result?:{present?:unknown;value?:unknown}}|undefined
        const value=policy.authority==='self'&&native?queryAuthority(native.view,o.source,{kind:'grant',generation:batch.generation}):observed?.status==='verified'&&observed.result?.present===true?observed.result.value:null
        if(outboxGrantMatches(value,o.source,bytesToHex(entry.core.author),batch,authority))this.#eligible.add(bytesToHex(entry.opId))
      }catch{/* ordinary source operation requires replayed membership */}
      this.#pending=[...new Set(this.#entries.filter(e=>!this.#eligible.has(bytesToHex(e.opId))).map(e=>bytesToHex(e.core.author)))].sort()
      this.#footprint={...o.observationContext.values}
      this.#key=canonicalJson({source:o.source,genesisRef:o.genesisRef,scope:o.scope,context:o.observationContext.digest,eligibility:jsonDigest([...o.eligibleOperations??[]].sort()).hash,authority:native===null?null:jsonDigest(native.view as unknown as JsonValue).hash})
      this.#kernel=this.#newKernel()
      await this.#kernel.materialize([])
      // Only a prefix recomputed locally under identical complete authority/context can resume.
      for(let i=this.#pages.length-1;i>=0;i--){const p=this.#pages[i]!,known=this.#cache.prefixes.get(this.#key+':'+p.ref);if(known&&known.count===p.page.start+p.page.operations.length&&await this.#kernel.restoreVerifiedFrontier(known.token)){this.#resumed=true;this.#position=known.count;this.#eligible=new Set([...this.#eligible,...known.eligible]);Object.assign(this.#footprint,known.footprint);break}}
      return false
    }
    if(this.#check){
      const reducers=this.#kernel.topic('$reducers') as {topics?:Record<string,unknown>}|null
      if(!reducers?.topics?.$admission){for(const author of this.#pending)this.#eligible.add('author:'+author);this.#queryAt=this.#pending.length}
      if(this.#queryAt<this.#pending.length){
        const author=this.#pending[this.#queryAt++]!
        if(!this.#eligible.has('author:'+author)&&await this.#kernel.query('$admission',{kind:'can',capability:'member',actor:author},undefined,undefined,{consensus:true})===true)this.#eligible.add('author:'+author)
        if(this.#exposureRead)throw new Error('OBSERVATION_EXPOSURE_DEPENDENCY_UNSUPPORTED')
        return false
      }
      this.#check=false;this.#queryAt=0
    }
    if(this.#position<this.#entries.length){
      const entry=this.#entries[this.#position]!
      assertObservationReplayStepBudget(genesis,entry,o.fuelBudget,o.maxMemoryBytes)
      // Fold only through opaque local capabilities, keeping this work unit one original op.
      const token=this.#kernel.exportVerifiedFrontier(),next=this.#newKernel()
      try{
        if(!await next.restoreVerifiedFrontier(token))throw new Error('OBSERVATION_PREFIX_INVALID')
        for(;;){
          const result=await next.materialize([entry])
          if(result.stuck)throw new Error('REPLAY_REDUCER_STUCK')
          if(!result.pendingDependencies.length)break
          for(const dependency of result.pendingDependencies){const hash=dependency.slice(dependency.indexOf('/')+1);if(!await o.cas.ensureLoaded(hash,'public'))throw new MissingDependencyError(hash,'cas')}
        }
      }catch(error){
        next.dispose()
        if(this.recoverMissingCache(error))return false
        throw error
      }
      this.#kernel.dispose();this.#kernel=next;this.#position++;this.#check=true
      if(this.#exposureRead)throw new Error('OBSERVATION_EXPOSURE_DEPENDENCY_UNSUPPORTED')
      const page=this.#pages.find(p=>p.page.start+p.page.operations.length===this.#position)
      if(page){this.#cache.prefixes.set(this.#key+':'+page.ref,{token:next.exportVerifiedFrontier(),eligible:[...this.#eligible],footprint:structuredClone(this.#footprint),count:this.#position,bytes:JSON.stringify(next.exportMaterializedCache({suffix:false}),(_key:string,value:unknown)=>typeof value==='bigint'?value.toString():value).length*2+JSON.stringify(this.#footprint).length*2+this.#eligible.size*140});trim(this.#cache.prefixes,32)}
      return false
    }
    if(this.#pending.some(author=>!this.#eligible.has('author:'+author)))throw new Error('OBSERVATION_CONTRIBUTOR_NOT_ADMITTED')
    const headers=this.#entries.map(e=>({opId:bytesToHex(e.opId),author:bytesToHex(e.core.author),authorTimestampMs:e.core.authorTimestampMs,visibility:e.core.visibility}))
    const decision=await evaluateAdmission({logId:o.source,ops:headers,policyOps:headers,evidence:[],pinnedFrontier:null,evaluator:this.#kernel.createAdmissionEvaluator(),unfilteredOpIds:nativeOperationIds(genesis,this.#entries)})
    if(decision.excludedOpIds.size)throw new Error('OBSERVATION_HISTORY_POLICY_UNSUPPORTED')
    if(this.#exposureRead)throw new Error('OBSERVATION_EXPOSURE_DEPENDENCY_UNSUPPORTED')
    this.#done=true;return true
  }
  #newKernel():TopicKernel {
    const o=this.options
    if(this.#factory)return this.#factory()
    const kernel=TopicKernel.forFixedReplay({genesis:this.#genesis!,cas:o.cas,...o.sandboxOptions,observationContext:o.observationContext,blindHostMode:o.scope==='control',verificationMaxFuel:this.#genesis!.limits.maxFuel,nestedQueryMemo:false,
      onKeyExposureRead:()=>{this.#exposureRead=true},onObservationRead:(key,value)=>{this.#footprint[key]=structuredClone(value)}},this.#entries)
    this.#factory=()=>kernel.forkFixedReplay()
    return kernel
  }
  recoverMissingCache(error:unknown):boolean {
    if(!this.#resumed || !(error instanceof MissingDependencyError))return false
    this.#kernel?.dispose();this.#kernel=undefined;this.#factory=undefined;this.#position=0;this.#queryAt=0;this.#check=true;this.#resumed=false;this.#done=false
    for(const key of this.#cache.prefixes.keys())if(key.startsWith(this.#key+':'))this.#cache.prefixes.delete(key)
    return true
  }
  dispose(){this.#kernel?.dispose()}
}
