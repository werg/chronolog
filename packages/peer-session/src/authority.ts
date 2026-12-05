import type {ObservationPacket} from './observations.js'
import type {ObservationTransfer} from './observation-transfers.js'
import {authorityCommandId,normalizeAuthorityCommand,normalizeAuthorityQuery,type AuthorityCommand,type AuthorityQuery,type JsonValue} from '@chronolog/protocol'
import type {ApplicationSession} from './session.js'

/** Friendly commands and queries for the log's pinned authority program.
 * Commands are complete, deterministic values so independent controllers endorse the same ID. */
export class SessionAuthority {
  constructor(private readonly session:ApplicationSession) {}
  async endorse(input:{readonly operationId:string;readonly command:AuthorityCommand}) {
    const command=normalizeAuthorityCommand(input.command)
    const id=authorityCommandId(this.session.logId,command)
    const operation=await this.session.submit({operationId:input.operationId,visibility:'public',awaitMaterialized:true,
      updates:[{topic:'$authority',input:{command:'endorse',arguments:{command}} as unknown as JsonValue}]})
    return {id,operation}
  }
  /** Target-local roles are independent of the source's controller and grant policy. */
  async trust(input:{
    readonly source:string
    readonly replaceDevices?:readonly string[]
    readonly capability?:string
    readonly capabilities?:Readonly<Record<string,{readonly accountId?:string;readonly writer?:boolean;readonly administrator?:boolean;readonly publisher?:boolean;readonly scopes?:readonly string[]}>>
    readonly maxDelegationDepth?:number
    readonly accountId?:string
    readonly writer?:boolean
    readonly administrator?:boolean
    readonly publisher?:boolean
    readonly scopes?:readonly string[]
  }) {
    const {source,replaceDevices,...policy}=input
    await this.session.recordKeyExposures()
    const keys=this.session.topic('$keys') as {groups?:Record<string,{currentEpoch:number;epochs:Record<string,{mailboxVerifyKey?:string}>}>} | null
    for (const [group,state] of Object.entries(keys?.groups??{})) {
      if(state.currentEpoch>=0 && !state.epochs[String(state.currentEpoch)]?.mailboxVerifyKey) {
        const repair=await this.session.rotateEpoch({group})
        if((await repair.operation.materialized()).outcome!=='accepted')throw new Error('AUTHORITY_KEY_MIGRATION_REQUIRED')
      }
    }
    return this.session.submit({visibility:'public',awaitMaterialized:true,updates:[{topic:'$admission',input:{source,policy,...(replaceDevices?{replaceDevices}:{}),action:'setObservationSource'}}]})
  }
  /** Self-authored enrollment (direct device grant or bounded N-hop authority delegation chain). */
  async join(input:{
    readonly operationId:string
    readonly source:string
    readonly generation:string
    readonly capability?:string
    readonly packet?:ObservationPacket
    readonly delegate?:{readonly source:string;readonly generation:string;readonly capability?:string;readonly packet:ObservationPacket}
    readonly delegates?:readonly {readonly source:string;readonly generation:string;readonly capability?:string;readonly packet:ObservationPacket}[]
  }) {
    if(input.packet!==undefined)await this.session.observations.receive(input.packet)
    if (input.delegate) await this.session.observations.receive(input.delegate.packet)
    if (input.delegates) {
      for (const hop of input.delegates) await this.session.observations.receive(hop.packet)
    }
    const observed={
      source:input.source,
      generation:input.generation,
      ...(input.capability!==undefined?{capability:input.capability}:{}),
      ...(input.delegate?{delegate:{source:input.delegate.source,generation:input.delegate.generation,...(input.delegate.capability!==undefined?{capability:input.delegate.capability}:{})}}:{}),
      ...(input.delegates?{delegates:input.delegates.map(d=>({source:d.source,generation:d.generation,...(d.capability!==undefined?{capability:d.capability}:{})}))}:{}),
    }
    const member={publicKey:this.session.identity.publicKey,wrapKey:this.session.device.wrapKey.publicKey}
    // ctx.can is intentionally fixed at the start of an operation. A newcomer
    // must establish verified membership before it may retain recipient boxes.
    // Both handles are deterministic so a lost reply can retry the same intent.
    const admission=await this.session.submit({operationId:input.operationId,visibility:'public',awaitMaterialized:true,
      updates:[{topic:'$admission',input:{action:'admitObserved',...observed,member}}]})
    if (!this.session.genesis.privateLog || (await admission.materialized()).outcome!=='accepted') return admission
    return this.session.admitMember({...member,observed,operationId:input.operationId+':keys'})
  }

  async query(query:AuthorityQuery) {
    const {kind,...arguments_}=normalizeAuthorityQuery(query)
    return (await this.session.query('$authority',{query:kind,arguments:arguments_})).value
  }
  /** Full verified authority projection, including pending votes and recovery enrollment. */
  view() {return this.query({kind:'view'})}
  export(query:AuthorityQuery) {return this.session.observations.export({kind:'authority',query:normalizeAuthorityQuery(query)})}
  prepare(query:AuthorityQuery) {return this.session.observations.prepare({kind:'authority',query:normalizeAuthorityQuery(query)})}
  readNodes(hashes:readonly string[]){return this.session.observations.readNodes(hashes)}
  releasePrepared(transfer:ObservationTransfer){return this.session.observations.releasePrepared(transfer)}
  preparedTransfers(){return this.session.observations.preparedTransfers()}
}
