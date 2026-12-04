import {authorityContributor,bytesToHex,endorseAuthority,initialAuthorityState,normalizeNativeAuthorityPolicy,validateAuthorityOperation,type AuthorityState,type AuthorityView,type LogGenesis,type SignedOperation} from '@chronolog/protocol'
import type {ContentAddressedStore} from '@chronolog/records'
import {FuelMeter} from './wasm-sandbox.js'
import {OPERATION_SEQUENCE_PAGE_OPERATIONS,putOperationSequence,readOperationSequenceRoot,readOperationSequenceGenesis,readOperationSequencePage,readOperationSequenceNode,authenticateOperationSequenceBytes,compareOperationSequenceEntries,type OperationSequenceRoot,type OperationSequencePage,type OperationSequenceEntry} from './operation-sequence.js'

export const AUTHORITY_SEQUENCE_PAGE_OPERATIONS=OPERATION_SEQUENCE_PAGE_OPERATIONS
const MAX_NODE_BYTES=65536
type SequenceRoot=OperationSequenceRoot
type SequencePage=OperationSequencePage
type Entry=OperationSequenceEntry
interface Prefix {readonly state:AuthorityState;readonly entries:readonly Entry[];readonly bytes:number}
type StepResult={done:false}|{done:true;source:string;genesisRef:string;view:AuthorityView;operations:readonly Entry[]}
interface Cache {readonly prefixes:Map<string,Prefix>;bytes:number}
const caches=new WeakMap<ContentAddressedStore,Cache>()
function cacheFor(cas:ContentAddressedStore):Cache {let c=caches.get(cas);if(!c){c={prefixes:new Map(),bytes:0};caches.set(cas,c)}return c}
function remember(cache:Cache,key:string,prefix:Prefix):void {
  if(cache.prefixes.has(key))return
  // Cached folds are local acceleration only. Eviction changes cost, never truth.
  const cost=prefix.bytes*3+4096
  if(cost>64*1024*1024)return
  cache.prefixes.set(key,prefix);cache.bytes+=cost
  while(cache.bytes>64*1024*1024 || cache.prefixes.size>32){const first=cache.prefixes.keys().next().value!;const p=cache.prefixes.get(first)!;cache.bytes-=p.bytes*3+4096;cache.prefixes.delete(first)}
}
/** The same signed-operation page format is used by ordinary replay. The native
 * verifier selects the closed authority semantics independently of the publisher. */
export const putAuthoritySequence=(cas:ContentAddressedStore,genesis:LogGenesis,operations:readonly SignedOperation[])=>putOperationSequence(cas,genesis,operations)

/** A resumable locally owned verifier. No constructor accepts a purported state or checkpoint.
 * One step reads at most 64 small headers or verifies one 64-operation page. Missing
 * CAS is retryable; only a completely authenticated page enters the prefix cache. */
export class AuthoritySequenceVerifier {
  #root:SequenceRoot|undefined;#genesis:LogGenesis|undefined;#prefix:Prefix|undefined
  #next:string|null|undefined;#expected=0
  #pages:{ref:string;page:SequencePage}[]=[]
  #work:Promise<StepResult>|undefined
  readonly #cache:Cache
  constructor(readonly cas:ContentAddressedStore,readonly historyRef:string){this.#cache=cacheFor(cas)}
  async step(fuelBudget:number):Promise<StepResult>{
    if(this.#work)return this.#work
    const work=this.#step(fuelBudget);this.#work=work
    try{return await work}finally{if(this.#work===work)this.#work=undefined}
  }
  async #step(fuelBudget:number):Promise<StepResult>{
    const fuel=new FuelMeter(fuelBudget)
    if(!this.#root){this.#root=await readOperationSequenceRoot(this.cas,this.historyRef,fuel);this.#next=this.#root.head;this.#expected=this.#root.count}
    const r=this.#root
    if(!this.#genesis)this.#genesis=await readOperationSequenceGenesis(this.cas,r,fuel)
    const genesis=this.#genesis
    if(!this.#prefix){
      for(let work=0;work<64 && !this.#prefix;work++){
        if(this.#next===null){if(this.#expected!==0)throw new Error('AUTHORITY_SEQUENCE_INVALID');this.#prefix={state:initialAuthorityState(normalizeNativeAuthorityPolicy(genesis.initialTopics.$authority)),entries:[],bytes:0};break}
        const ref=this.#next!,key=r.source+':'+r.genesisRef+':authority-sequence/v1:'+ref,cached=this.#cache.prefixes.get(key)
        if(cached){if(cached.entries.length!==this.#expected)throw new Error('AUTHORITY_SEQUENCE_INVALID');this.#prefix=cached;break}
        const page=await readOperationSequencePage(this.cas,ref,{source:r.source,genesisRef:r.genesisRef,end:this.#expected,tail:ref===r.head},fuel)
        this.#pages.push({ref,page});this.#next=page.previous;this.#expected=page.start
      }
      if(!this.#prefix)return {done:false}
    }
    const pending=this.#pages.at(-1)
    if(pending){
      const before=this.#prefix,entries:Entry[]=[],page=pending.page
      let state=before.state,bytes=before.bytes,last=before.entries.at(-1)
      if(page.start!==before.entries.length)throw new Error('AUTHORITY_SEQUENCE_INVALID')
      // Fetch the bounded unit before doing cryptographic work. A withheld final
      // body must not make every retry repeat signatures for the preceding 63.
      const bodies=[]
      for(const ref of page.operations)bodies.push(await readOperationSequenceNode(this.cas,ref,MAX_NODE_BYTES,fuel))
      for(const n of bodies){
        if(n.links.length)throw new Error('AUTHORITY_SEQUENCE_INVALID')
        const entry=await authenticateOperationSequenceBytes(n.bytes,fuel)
        if(last && compareOperationSequenceEntries(last,entry)>=0)throw new Error('AUTHORITY_SEQUENCE_ORDER')
        const command=validateAuthorityOperation(genesis,entry.core),author=bytesToHex(entry.core.author)
        if(!authorityContributor(state,command,author))throw new Error('OBSERVATION_AUTHORITY_CONTRIBUTOR')
        // Inert/rejected eligible endorsements stay in coverage, including quorum forks.
        state=endorseAuthority(state,r.source,author,command).state;entries.push(entry);last=entry;bytes+=n.bytes.length
      }
      this.#prefix={state,entries:[...before.entries,...entries],bytes};this.#pages.pop()
      remember(this.#cache,r.source+':'+r.genesisRef+':authority-sequence/v1:'+pending.ref,this.#prefix)
      if(this.#pages.length)return {done:false}
    }
    if(this.#prefix.entries.length!==r.count)throw new Error('AUTHORITY_SEQUENCE_INVALID')
    return structuredClone({done:true as const,source:r.source,genesisRef:r.genesisRef,operations:this.#prefix.entries,view:{format:'chronolog-authority-state/v1' as const,available:true,...this.#prefix.state,coverage:this.#prefix.entries.map(e=>bytesToHex(e.opId)).sort()}})
  }
}
const cursors=new WeakMap<ContentAddressedStore,Map<string,AuthoritySequenceVerifier>>()
export class AuthoritySequencePendingError extends Error {
  constructor(readonly historyRef:string){super('AUTHORITY_SEQUENCE_WORK_PENDING');this.name='AuthoritySequencePendingError'}
}
/** Convenience driver; each work unit yields to the host. A cold verifier still
 * authenticates all operations. Transport interruption resumes the same local cursor. */
export async function verifyAuthoritySequence(cas:ContentAddressedStore,historyRef:string,fuelBudget:number,maxWorkUnits=Number.MAX_SAFE_INTEGER){
  if(!Number.isSafeInteger(maxWorkUnits)||maxWorkUnits<1)throw new Error('AUTHORITY_SEQUENCE_WORK_LIMIT_INVALID')
  let map=cursors.get(cas);if(!map){map=new Map();cursors.set(cas,map)}
  let cursor=map.get(historyRef);if(!cursor){cursor=new AuthoritySequenceVerifier(cas,historyRef);map.set(historyRef,cursor);while(map.size>16)map.delete(map.keys().next().value!)}
  for(let work=0;work<maxWorkUnits;work++){const result=await cursor.step(fuelBudget);if(result.done){if(map.get(historyRef)===cursor)map.delete(historyRef);return result}await new Promise<void>(resolve=>setTimeout(resolve,0))}
  throw new AuthoritySequencePendingError(historyRef)
}
