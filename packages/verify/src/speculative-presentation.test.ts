/** Layer 3: real signed facts, adversarial snapshots, reordered/duplicate delivery and rollback. */
import {expect,it} from 'vitest'
import fc from 'fast-check'
import {MemoryBytesStore} from '@chronolog/records'
import {computeStateRoot,computePartitionRoots} from '@chronolog/materializer'
import {createApplicationSession,createLogGenesis,openApplicationDevice,type ApplicationSession} from '@chronolog/peer-session'
import {encodeSnapshotBundle,openSnapshotBundle} from '../../peer-session/src/snapshot-codec.js'

it('presentation never becomes authority and converges independently of candidate claims and arrival order',async()=>{
  await fc.assert(fc.asyncProperty(
    fc.integer({min:10,max:1000}),fc.boolean(),fc.array(fc.constantFrom('read','edit','deliver','duplicate','backdate'),{minLength:2,maxLength:9}),
    async(claim,paranoid,schedule)=>{
      const sessions:ApplicationSession[]=[]
      try{
        const owner=await openApplicationDevice({store:new MemoryBytesStore(),create:true})
        const gen=await createLogGenesis({creator:{publicKey:owner.identity.publicKey,wrapKey:owner.wrapKey.publicKey,administrator:true,writer:true,reader:true},privateLog:false,
          admission:{mode:paranoid?'paranoid':'attested'},imports:{kv:`export default {reduce(state,tx){return {ok:true,state:{...state,[tx.payload.arguments.key]:tx.payload.arguments.value}}},query(state){return state??{}}}`},topics:{notes:{module:'kv',initialState:{}}}})
        const open=async()=>{
          const device=await openApplicationDevice({store:new MemoryBytesStore(),create:true,managedSigner:owner.identity,managedWrapKey:owner.wrapKey})
          const session=await createApplicationSession({device,genesis:gen.genesisBytes,casNodes:gen.casNodes});sessions.push(session);return session
        }
        const source=await open(),recipient=await open()
        await(await source.command('set',{key:'source',value:7},{authorTimestampMs:2000n})).materialized()
        const opened=(await openSnapshotBundle((await source.exportMaterializedSnapshot())!,source.logId,false,()=>undefined))!
        const topics={...opened.cache.topics,notes:{source:claim}},cache={...opened.cache,topics,stateRoot:computeStateRoot(topics,false,opened.cache.executionState)}
        const roots=computePartitionRoots(topics,false,cache.executionState)
        const partitions=Object.fromEntries(Object.entries(opened.header.partitions).map(([id,part])=>[id,{...part,stateRoot:roots[id]??null}]))
        const bytes=await encodeSnapshotBundle({logId:source.logId,cache,casNodes:opened.casNodes,partitions,envelopes:opened.header.envelopes,evidence:[],sealer:owner.identity})
        await recipient.importMaterializedSnapshot(bytes)
        let edited=false,delivered=false,backdated=false
        for(const action of schedule){
          if(action==='edit'&&!edited){await(await recipient.command('set',{key:'mine',value:8},{operationId:'mine',authorTimestampMs:3000n})).materialized();edited=true}
          if(action==='backdate'&&!backdated){await(await recipient.command('set',{key:'source',value:1},{operationId:'early',authorTimestampMs:1000n})).materialized();backdated=true}
          if(action==='deliver'||action==='duplicate'){await recipient.mergeFacts(await source.exportFacts());delivered=true;await expect.poll(()=>recipient.snapshotProvisional).toBe(false)}
          const current=await recipient.readView({provisional:true})
          try{
            if(!paranoid&&!delivered){expect(current.revision.basis.state).toBe('provisional');expect(await current.query('notes')).toEqual({source:claim,...(edited?{mine:8}:{})})}
            else {expect(current.revision.basis.state).toBe('replayed');expect(await current.query('notes')).toEqual({...((delivered||backdated)?{source:delivered?7:1}:{}),...(edited?{mine:8}:{})})}
          }finally{current.release()}
          const verified=(await recipient.query('notes')).value
          expect(JSON.stringify(verified)).not.toContain(`:${claim}`)
          expect(recipient.revision().basis).toEqual({state:'replayed',control:'replayed'})
          const exported=await recipient.exportMaterializedSnapshot()
          if(exported!==null){
            const result=(await openSnapshotBundle(exported,recipient.logId,false,()=>undefined))!
            expect(result.cache.topics.notes).toEqual(verified)
          }
        }
        await recipient.mergeFacts(await source.exportFacts())
        await expect.poll(()=>recipient.snapshotProvisional).toBe(false)
        expect((await recipient.query('notes')).value).toEqual({source:7,...(edited?{mine:8}:{})})
        if(edited)expect((await(await recipient.operations.get('mine'))!.inspect()).stored).toBe(true)
      }finally{for(const session of sessions.reverse())await session.close()}
    }),{numRuns:12,seed:20261204})
},60000)
