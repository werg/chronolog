import {bytesToHex,canonicalJson,type JsonValue} from '@chronolog/protocol'
import {casRetentionOwner,parseCasRef,type BytesStore,type ContentAddressedStore} from '@chronolog/records'

export interface ObservationTransfer {readonly lease:string;readonly root:string}
interface RetainedTransfer extends ObservationTransfer {readonly owner:string|null}
const MAX_TRANSFERS=128
/** Local availability ownership, never source authority. The catalog and CAS owner
 * change atomically, so a crashed transfer remains discoverable and releasable. */
export class ObservationTransfers {
  readonly #owned=new Set<string>()
  #ephemeral:RetainedTransfer[]=[]
  readonly #key:string
  constructor(readonly cas:ContentAddressedStore,readonly store:BytesStore,logId:string){this.#key=`v2/${logId}/observation-preparations`}
  async #read():Promise<RetainedTransfer[]>{
    if(!this.cas.retention.supported)return [...this.#ephemeral]
    const bytes=await this.store.get(this.#key)
    if(bytes===null)return []
    if(bytes.length>65536)throw new Error('OBSERVATION_PREPARATION_CATALOG_INVALID')
    const value:unknown=JSON.parse(new TextDecoder().decode(bytes))
    if(!Array.isArray(value)||value.length>MAX_TRANSFERS)throw new Error('OBSERVATION_PREPARATION_CATALOG_INVALID')
    const rows:RetainedTransfer[]=[],seen=new Set<string>()
    for(const raw of value as unknown[]){
      if(!raw||typeof raw!=='object'||Array.isArray(raw))throw new Error('OBSERVATION_PREPARATION_CATALOG_INVALID')
      const r=raw as Record<string,unknown>
      if(Object.keys(r).length!==3||typeof r.lease!=='string'||!/^[0-9a-f]{64}$/u.test(r.lease)||typeof r.root!=='string'||!/^cas:sha256-[0-9a-f]{64}$/u.test(r.root)||typeof r.owner!=='string'||seen.has(r.lease))throw new Error('OBSERVATION_PREPARATION_CATALOG_INVALID')
      rows.push({lease:r.lease,root:r.root,owner:r.owner});seen.add(r.lease)
    }
    return rows
  }
  async list():Promise<readonly ObservationTransfer[]>{return (await this.#read()).map(({lease,root})=>({lease,root}))}
  async acquire(root:string):Promise<ObservationTransfer>{
    const hash=parseCasRef(root),lease=bytesToHex(crypto.getRandomValues(new Uint8Array(32)))
    for(let attempt=0;attempt<32;attempt++){
      const revision=this.cas.retention.supported?await this.cas.retention.revision():null,rows=await this.#read()
      if(rows.length>=MAX_TRANSFERS)throw new Error('OBSERVATION_PREPARATION_LIMIT')
      const owner=revision===null?null:casRetentionOwner(revision,'observation-transfer-'+lease)
      const next=[...rows,{lease,root,owner}]
      if(revision===null)this.#ephemeral=next
      else if(await this.cas.retention.tryCommit(revision,{owners:[{owner:owner!,create:true,roots:[hash]}],writes:[{key:this.#key,value:new TextEncoder().encode(canonicalJson(next as unknown as JsonValue))}]})===null)continue
      this.#owned.add(lease);return {lease,root}
    }
    throw new Error('OBSERVATION_PREPARATION_CONTENTION')
  }
  async release(input:ObservationTransfer):Promise<boolean>{
    if(!input||typeof input.lease!=='string'||!/^[0-9a-f]{64}$/u.test(input.lease)||typeof input.root!=='string'||!/^cas:sha256-[0-9a-f]{64}$/u.test(input.root))throw new Error('OBSERVATION_PREPARATION_INVALID')
    for(let attempt=0;attempt<32;attempt++){
      const revision=this.cas.retention.supported?await this.cas.retention.revision():null,rows=await this.#read(),held=rows.find(r=>r.lease===input.lease)
      if(!held){this.#owned.delete(input.lease);return false}
      if(held.root!==input.root)throw new Error('OBSERVATION_PREPARATION_ROOT_MISMATCH')
      const next=rows.filter(r=>r.lease!==input.lease)
      if(revision===null)this.#ephemeral=next
      else if(await this.cas.retention.tryCommit(revision,{owners:[{owner:held.owner!,release:true}],writes:[{key:this.#key,value:next.length?new TextEncoder().encode(canonicalJson(next as unknown as JsonValue)):null}]})===null)continue
      this.#owned.delete(input.lease);return true
    }
    throw new Error('OBSERVATION_PREPARATION_CONTENTION')
  }
  async close():Promise<void>{for(const row of await this.list())if(this.#owned.has(row.lease))await this.release(row)}
}
