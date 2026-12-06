import {evaluateAdmission} from '@chronolog/authority'
import {projectObservation,type ObservationProjection} from './observations.js'
import { type ReplayPartition,bytesToHex,canonicalJson,authorityPolicyOf,type JsonValue,type LogGenesis} from '@chronolog/protocol'
import type {ContentAddressedStore} from '@chronolog/records'
import {TopicKernel,type VerifiedKernelFrontier} from './kernel.js'
import {FuelMeter} from './wasm-sandbox.js'
import {MissingDependencyError,type QuickJsSandboxOptions} from './quickjs-sandbox.js'
import {readOperationSequenceRoot,readOperationSequenceGenesis,readOperationSequencePage,readOperationSequenceEntry,compareOperationSequenceEntries,type OperationSequenceRoot,type OperationSequencePage,type OperationSequenceEntry} from './operation-sequence.js'
import type {VerifiedObservationContext} from './observation-context.js'
import {jsonDigest} from './json-tree.js'
import {sandboxOptionsOf} from './sandbox-options.js'
import {assertObservationReplayStepBudget} from './observation-limits.js'

export class ReplaySequencePendingError extends Error {constructor(readonly historyRef:string){super('REPLAY_SEQUENCE_WORK_PENDING');this.name='ReplaySequencePendingError'}}
export interface ReplaySequenceOptions {
  readonly cas:ContentAddressedStore
  readonly historyRef:string
  readonly genesisRef:string
  readonly source:string
  readonly partition:ReplayPartition
  readonly observationContext:VerifiedObservationContext
  readonly sandboxOptions?:QuickJsSandboxOptions
  readonly fuelBudget:number
  readonly maxMemoryBytes:number
}
interface Prefix {readonly token:VerifiedKernelFrontier;readonly footprint:Readonly<Record<string,JsonValue>>;readonly count:number;readonly bytes:number}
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
 * or executes at most 64 selected commands within the declared work budget. No claimed
 * state enters the prefix cache; the complete input cut and external context bind every key. */
export class ReplaySequenceVerifier {
  readonly #cache:LocalCache
  #root:OperationSequenceRoot|undefined;#genesis:LogGenesis|undefined
  #next:string|null|undefined;#end=0
  #pages:{ref:string;page:OperationSequencePage}[]=[]
  #authPage=0;#authEntry=0;#pageEntries:OperationSequenceEntry[]=[]
  #entries:OperationSequenceEntry[]=[]
  #commands:OperationSequenceEntry[]=[]
  #resumed=false
  #kernel:TopicKernel|undefined;#position=0;#key=''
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
    if(this.options.partition==='public' && projection.kind!=='authority' && ((projection.kind!=='query'&&projection.kind!=='json-path') || !projection.topic.startsWith('$')))throw new Error('OBSERVATION_PARTITION_MISMATCH')
    if(projection.kind==='authority') {
      if(authorityPolicyOf(this.#genesis!)===undefined)throw new Error('AUTHORITY_PROFILE_REQUIRED')
      const {kind,...arguments_}=projection.query
      const value=await kernel.query('$authority',{query:kind,arguments:arguments_},undefined,undefined,{consensus:true})
      if(this.#exposureRead)throw new Error('OBSERVATION_EXPOSURE_DEPENDENCY_UNSUPPORTED')
      return {present:true,value}
    }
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
      this.#authorityCoverage=authorityPolicyOf(genesis)===undefined?[]:this.#entries.map(entry=>bytesToHex(entry.opId)).sort()
      this.#footprint={...o.observationContext.values}
      this.#key=canonicalJson({source:o.source,genesisRef:o.genesisRef,partition:o.partition,context:o.observationContext.digest,input:jsonDigest(this.#entries.map(entry=>bytesToHex(entry.opId))).hash})
      const initial=this.#newKernel()
      try { await this.#materialize(initial,[]) }
      catch(error) { initial.dispose();throw error }
      this.#kernel=initial
      const entriesById=new Map(this.#entries.map(entry=>[bytesToHex(entry.opId),entry]))
      this.#commands=(await initial.fixedReplayCommandIds()).map(id=>{
        const entry=entriesById.get(id)
        if(entry===undefined)throw new MissingDependencyError(id,'op',undefined,o.source)
        return entry
      })
      // A prefix capability is reusable only for this exact full input cut, context and selected plan.
      const candidates=[...this.#cache.prefixes].filter(([key,value])=>key.startsWith(this.#key+':')&&value.count<=this.#commands.length)
        .sort((a,b)=>b[1].count-a[1].count)
      for(const [,known] of candidates)if(await initial.restoreVerifiedFrontier(known.token)) {
        this.#resumed=true;this.#position=known.count;Object.assign(this.#footprint,known.footprint);break
      }
      return false
    }
    if(this.#position<this.#commands.length){
      const pageEnd=Math.min(this.#commands.length,(Math.floor(this.#position/64)+1)*64)
      let end=this.#position,remaining=o.fuelBudget
      while(end<pageEnd) {
        const entry=this.#commands[end]!
        const cost=assertObservationReplayStepBudget(genesis,entry,o.fuelBudget,o.maxMemoryBytes)
        if(cost>remaining)break
        remaining-=cost;end++
      }
      // Reusing the same sandbox keeps module compilation and immutable interpretation state warm.
      // The supplied inputs are always the cumulative selected prefix; omitted original facts remain
      // bound by the fixed interpretation cut and authenticated coverage.
      try { await this.#materialize(this.#kernel,this.#commands.slice(0,end)) }
      catch(error) { if(this.recoverMissingCache(error))return false;throw error }
      this.#position=end
      if(this.#exposureRead)throw new Error('OBSERVATION_EXPOSURE_DEPENDENCY_UNSUPPORTED')
      if(end===pageEnd) {
        this.#cache.prefixes.set(this.#key+':'+end,{token:this.#kernel.exportVerifiedFrontier(),
          footprint:structuredClone(this.#footprint),count:end,
          bytes:JSON.stringify(this.#kernel.exportMaterializedCache({suffix:false}),(_key:string,value:unknown)=>typeof value==='bigint'?value.toString():value).length*2+JSON.stringify(this.#footprint).length*2})
        trim(this.#cache.prefixes,32)
      }
      return false
    }
    const headers=this.#entries.map(e=>({opId:bytesToHex(e.opId),author:bytesToHex(e.core.author),authorTimestampMs:e.core.authorTimestampMs,visibility:e.core.visibility}))
    const decision=await evaluateAdmission({logId:o.source,ops:headers,policyOps:headers,evidence:[],pinnedFrontier:null,evaluator:this.#kernel.createAdmissionEvaluator()})
    if(decision.excludedOpIds.size)throw new Error('OBSERVATION_HISTORY_POLICY_UNSUPPORTED')
    if(this.#exposureRead)throw new Error('OBSERVATION_EXPOSURE_DEPENDENCY_UNSUPPORTED')
    this.#done=true;return true
  }
  async #materialize(kernel:TopicKernel,inputs:readonly OperationSequenceEntry[]):Promise<void> {
    for(;;) {
      const result=await kernel.materialize(inputs)
      if(result.stuck)throw new Error('REPLAY_REDUCER_STUCK')
      if(!result.pendingDependencies.length)return
      for(const dependency of result.pendingDependencies) {
        const at=dependency.indexOf('/'),kind=dependency.slice(0,at),hash=dependency.slice(at+1)
        if(kind==='history'||kind==='op')throw new MissingDependencyError(hash,'op',undefined,this.options.source)
        if(kind!=='cas'&&kind!=='module'&&kind!=='sqlite')throw new Error('OBSERVATION_DEPENDENCY_UNSUPPORTED:'+dependency)
        if(!await this.options.cas.ensureLoaded(hash,'public'))throw new MissingDependencyError(hash,kind)
      }
    }
  }
  #newKernel():TopicKernel {
    const o=this.options
    return TopicKernel.forFixedReplay({...sandboxOptionsOf(o.sandboxOptions??{}),genesis:this.#genesis!,cas:o.cas,observationContext:o.observationContext,blindHostMode:o.partition==='public',verificationMaxFuel:this.#genesis!.limits.maxFuel,nestedQueryMemo:false,
      onKeyExposureRead:()=>{this.#exposureRead=true},onObservationRead:(key,value)=>{this.#footprint[key]=structuredClone(value)}},this.#entries)
  }
  recoverMissingCache(error:unknown):boolean {
    if(!this.#resumed || !(error instanceof MissingDependencyError))return false
    this.#kernel?.dispose();this.#kernel=undefined;this.#commands=[];this.#position=0;this.#resumed=false;this.#done=false
    for(const key of this.#cache.prefixes.keys())if(key.startsWith(this.#key+':'))this.#cache.prefixes.delete(key)
    return true
  }
  dispose(){this.#kernel?.dispose()}
}
