import {afterEach,describe,expect,it,vi} from 'vitest'
import {MemoryBytesStore} from '@chronolog/records'
import {computePartitionRoots,computeStateRoot,TopicKernel} from '@chronolog/materializer'
import {createLogGenesis} from './genesis.js'
import {openApplicationDevice} from './device.js'
import {createApplicationSession} from './runtime.js'
import {createLiveView} from './live-view.js'
import {createApplicationOwner} from './session-owner.js'
import {WorkerApplicationSession} from './worker-application.js'
import {encodeSnapshotBundle,openSnapshotBundle} from './snapshot-codec.js'
import type {ApplicationSession} from './session.js'
import {decodeOperationCore,decodeSignedOperation} from '@chronolog/protocol'

const sessions:ApplicationSession[]=[]
afterEach(async()=>{vi.restoreAllMocks();for(const session of sessions.splice(0).reverse())await session.close()})
const KV=`
import { defineReducer } from 'chronolog/reducer';
const program = defineReducer({
  initialState: {},
  commands: { set: {
    input: { type: 'object', properties: { key: { type: 'string' }, value: true }, required: ['key', 'value'] },
    run(state, input) { return { state: { ...state, [input.key]: input.value } }; },
  } },
});
export default { ...program, query(state) { return state ?? {}; } };
`;
async function fixture(privateLog=false,paranoid=false,sql=false,native=false){
  const [a,b]=await Promise.all([openApplicationDevice({store:new MemoryBytesStore(),create:true}),openApplicationDevice({store:new MemoryBytesStore(),create:true})])
  const gen=await createLogGenesis({creator:{publicKey:a.identity.publicKey,wrapKey:a.wrapKey.publicKey,reader:true,writer:true,administrator:true},
    members:[{publicKey:b.identity.publicKey,wrapKey:b.wrapKey.publicKey,reader:true,writer:true}],privateLog,
    admission:{mode:paranoid?'paranoid':'attested'},...(native?{authority:{format:'chronolog-authority/v1' as const,controllers:[a.identity.publicKey],threshold:1}}:{}),
    imports:{kv:KV},topics:{notes:{module:'kv',initialState:{}},...(sql?{db:{module:'chronolog/sql'}}:{})}})
  const open=async(device:typeof a)=>{
    const s=await createApplicationSession({device,genesis:gen.genesisBytes,casNodes:gen.casNodes,...(gen.epoch0Key?{epochKeys:new Map([[0,gen.epoch0Key]])}:{})})
    sessions.push(s);return s
  }
  const source=await open(a),target=await open(b)
  await(await source.command('notes:set',{key:'old',value:7},{authorTimestampMs:2000n})).materialized()
  const bundle=(await source.exportMaterializedSnapshot())!
  return{a,b,gen,source,target,bundle}
}
async function forged(f:Awaited<ReturnType<typeof fixture>>){
  const opened=(await openSnapshotBundle(f.bundle,f.source.logId,f.gen.genesis.privateLog,()=>f.gen.epoch0Key))!
  const topics={...opened.cache.topics,notes:{old:999},$reducers:{imports:{evil:'not executable'},topics:{notes:{module:'evil'}}},
    $admission:{members:{[f.b.identity.publicKey]:{administrator:true,writer:true,reader:true}}}}
  const cache={...opened.cache,topics,stateRoot:computeStateRoot(topics,f.gen.genesis.privateLog,opened.cache.executionState)}
  const roots=computePartitionRoots(topics,f.gen.genesis.privateLog,cache.executionState)
  const partitions=Object.fromEntries(Object.entries(opened.header.partitions).map(([id,part])=>[id,{...part,stateRoot:roots[id]??null}]))
  return encodeSnapshotBundle({logId:f.source.logId,cache,casNodes:opened.casNodes,partitions,envelopes:opened.header.envelopes,evidence:[],sealer:f.a.identity,
    ...(f.gen.epoch0Key?{encryption:{epoch:0,key:f.gen.epoch0Key}}:{})})
}

describe('provisional snapshot presentation',()=>{
  it('pins native authority with its control revision across concurrent authority updates',async()=>{
    const f=await fixture(false,false,false,true)
    await f.target.importMaterializedSnapshot(f.bundle)
    let unblock!:()=>void,entered=false,captures=0
    const gate=new Promise<void>(resolve=>{unblock=resolve})
    // eslint-disable-next-line @typescript-eslint/unbound-method
    const pin=TopicKernel.prototype.pinState
    vi.spyOn(TopicKernel.prototype,'pinState').mockImplementation(async function(this:TopicKernel,capture){
      const held=await pin.call(this,capture)
      if(this.logIdHex===f.target.logId && ++captures===2){entered=true;await gate}
      return held
    })
    const reading=f.target.readView({provisional:true})
    try{
      await expect.poll(()=>entered).toBe(true)
      const issued=await f.source.authority.endorse({operationId:'concurrent-authority',command:{action:'issue',epoch:'root',grant:{nonce:'42'.repeat(16),publicKey:f.b.identity.publicKey,
        wrapKey:f.b.wrapKey.publicKey,capabilities:['member'],audiences:'any',outbox:[]}}})
      expect((await issued.operation.materialized()).outcome).toBe('accepted')
      const facts=await f.source.exportFacts()
      await f.target.mergeFacts({...facts,publicOps:facts.publicOps.filter(raw=>decodeOperationCore(decodeSignedOperation(raw).coreBytes).updates.some(update=>update.topic==='$authority'))})
      unblock()
      const view=await reading
      try{expect(await view.query('notes')).toEqual({old:7});expect(view.revision.basis.state).toBe('provisional')}
      finally{view.release()}
    }finally{unblock();await reading.then(view=>view.release(),()=>undefined)}
  })

  it('uses the verified native Home authority context for application previews',async()=>{
    const f=await fixture(false,false,false,true)
    const authority=f.target.topic('$authority')
    await f.target.importMaterializedSnapshot(await forged(f))
    const view=await f.target.readView({provisional:true})
    try{
      expect(await view.query('notes')).toEqual({old:999})
      expect(view.topic('$authority')).toEqual(authority)
      expect(f.target.isAdministrator(f.b.identity.publicKey)).toBe(false)
    }finally{view.release()}
  })
  it.each([false,true])('shows candidate data immediately while verified reads stay independent (private=%s)',async privateLog=>{
    const f=await fixture(privateLog)
    expect(await f.target.importMaterializedSnapshot(f.bundle)).toBe(true)
    const view=await f.target.readView({provisional:true})
    try{
      expect(await view.query('notes')).toEqual({old:7})
      expect(view.revision.basis).toEqual({state:'provisional',control:'replayed'})
      expect((await f.target.query('notes')).value).toEqual({})
      expect(f.target.isAdministrator(f.b.identity.publicKey)).toBe(false)
      expect(f.target.snapshotProvisional).toBe(true)
      expect(f.target.coveredFactIds('public').size).toBe(0)
      expect(f.target.coveredFactIds('private').size).toBe(0)
      expect(await f.target.exportMaterializedSnapshot()).toBeNull()
    }finally{view.release()}
  })

  it('updates live views, preserves signed edits and corrects forged state without executing claimed code',async()=>{
    const f=await fixture(),writes:string[]=[]
    const live=createLiveView(f.target,view=>view.query('notes'),{persistKey:'view',storage:{getItem:()=>null,setItem:(_key,value)=>{writes.push(value)}}})
    try{
      await live.ready()
      await f.target.importMaterializedSnapshot(await forged(f))
      await expect.poll(()=>live.snapshot?.value).toEqual({old:999})
      expect(live.snapshot?.revision.basis.state).toBe('provisional')
      const write=await f.target.command('set',{key:'mine',value:8},{operationId:'retained-edit',authorTimestampMs:3000n})
      expect((await write.materialized()).outcome).toBe('accepted')
      await expect.poll(()=>live.snapshot?.value).toEqual({old:999,mine:8})
      await f.target.mergeFacts(await f.source.exportFacts())
      await expect.poll(()=>f.target.snapshotProvisional).toBe(false)
      await expect.poll(()=>live.snapshot?.value).toEqual({old:7,mine:8})
      expect(live.snapshot?.revision.basis.state).toBe('replayed')
      expect(f.target.rejectedSnapshots).toBe(1)
      expect((await write.inspect()).stored).toBe(true)
      expect(writes.some(value=>(JSON.parse(value) as {value?:{old?:number}}).value?.old===999)).toBe(false)
    }finally{live.close()}
  })

  it('keeps paranoid reads on verified state',async()=>{
    const f=await fixture(false,true)
    await f.target.importMaterializedSnapshot(f.bundle)
    const view=await f.target.readView({provisional:true})
    try{expect(await view.query('notes')).toEqual({});expect(view.revision.basis.state).toBe('replayed')}
    finally{view.release()}
    expect(f.target.status.presentation).toBeUndefined()
  })

  it('uses the browser RPC defaults without changing explicit verified or final reads',async()=>{
    const f=await fixture(),owner=createApplicationOwner(f.target),channel=new MessageChannel()
    owner.attach(channel.port1);channel.port1.start();channel.port2.start()
    const client=new WorkerApplicationSession(channel.port2)
    await client.initialize({applicationId:f.target.applicationId})
    try{
      await f.target.importMaterializedSnapshot(f.bundle)
      expect((await client.query('notes')).value).toEqual({old:7})
      expect((await client.query('notes',null,{provisional:false})).value).toEqual({})
      const current=await client.readView(),verified=await client.readView({provisional:false})
      try{
        expect(await current.query('notes')).toEqual({old:7})
        expect(current.revision.basis.state).toBe('provisional')
        expect(await verified.query('notes')).toEqual({})
        expect(verified.revision.basis.state).toBe('replayed')
        await expect(client.readView({view:'final'})).rejects.toThrow('FINALITY_UNSUPPORTED')
      }finally{await current.release();await verified.release()}
    }finally{await client.close();channel.port1.close();channel.port2.close()}
  })

  it('queries SQL pages and projects retained writes while the original schema is still missing',async()=>{
    const f=await fixture(true,false,true)
    await(await f.source.command('db:migrate',{statements:['CREATE TABLE items (id TEXT PRIMARY KEY, qty INTEGER)']},{authorTimestampMs:2100n})).materialized()
    await(await f.source.command('db:exec',{sql:"INSERT INTO items VALUES ('source',7)"},{authorTimestampMs:2200n})).materialized()
    await f.target.importMaterializedSnapshot((await f.source.exportMaterializedSnapshot())!)
    const sql={query:'sql',arguments:{sql:'SELECT id,qty FROM items ORDER BY id'}}
    const held=await f.target.readView({provisional:true})
    try{
      expect(await held.query('db',sql)).toMatchObject({rows:[['source',7]]})
      const edit=await f.target.command('db:exec',{sql:"INSERT INTO items VALUES ('mine',8)"},{operationId:'offline-sql',authorTimestampMs:3000n})
      expect((await edit.inspect()).stored).toBe(true)
      const current=await f.target.readView({provisional:true})
      try{expect(await current.query('db',sql)).toMatchObject({rows:[['mine',8],['source',7]]})}finally{current.release()}
      await f.target.mergeFacts(await f.source.exportFacts())
      await expect.poll(()=>f.target.snapshotProvisional).toBe(false)
      expect((await f.target.query('db',sql)).value).toMatchObject({rows:[['mine',8],['source',7]]})
      // Held readers stay revision-coherent through correction, and release is idempotent.
      expect(await held.query('db',sql)).toMatchObject({rows:[['source',7]]})
      expect((await edit.materialized()).outcome).toBe('accepted')
    }finally{held.release();held.release()}
    await expect(held.query('db',sql)).rejects.toThrow('READ_VIEW_RELEASED')
  })

  it('leaves backdated edits to canonical replay instead of applying them after the candidate',async()=>{
    const f=await fixture()
    await f.target.importMaterializedSnapshot(f.bundle)
    const edit=await f.target.command('set',{key:'old',value:1},{operationId:'backdated-edit',authorTimestampMs:1000n})
    await edit.materialized()
    expect((await f.target.query('notes',null,{provisional:true})).value).toEqual({old:7})
    await f.target.mergeFacts(await f.source.exportFacts())
    await expect.poll(()=>f.target.snapshotProvisional).toBe(false)
    expect((await f.target.query('notes')).value).toEqual({old:7})
    expect((await edit.inspect()).stored).toBe(true)
  })

  it('opens a saved snapshot and permits durable edits while original replay is held behind a gate',async()=>{
    const f=await fixture()
    await f.source.close()
    let unblock!:()=>void,entered=false
    const gate=new Promise<void>(resolve=>{unblock=resolve})
    // Hold the real original-history replay at a deterministic boundary, rather than relying on timing.
    // eslint-disable-next-line @typescript-eslint/unbound-method
    const restore=TopicKernel.prototype.restoreMaterializedCache
    vi.spyOn(TopicKernel.prototype,'restoreMaterializedCache').mockImplementation(async function(this:TopicKernel,cache,inputs){entered=true;await gate;return restore.call(this,cache,inputs)})
    const device=await openApplicationDevice({store:f.a.store,create:true})
    let session:ApplicationSession|undefined
    try{
      session=await createApplicationSession({device,genesis:f.gen.genesisBytes,backgroundReplay:true})
      sessions.push(session)
      await expect.poll(()=>entered).toBe(true)
      const current=await session.readView({provisional:true})
      try{expect(await current.query('notes')).toEqual({old:7});expect(current.revision.basis.state).toBe('provisional')}
      finally{current.release()}
      const live=createLiveView(session,view=>view.query('notes'))
      try{
        await live.ready()
        const edit=await session.command('set',{key:'mine',value:8},{operationId:'during-replay',authorTimestampMs:3000n})
        expect(edit.stored).toBe(true)
        await expect.poll(()=>live.snapshot?.value).toEqual({old:7,mine:8})
      }finally{live.close()}
      unblock()
      expect((await session.query('notes')).value).toEqual({old:7,mine:8})
    }finally{unblock()}
  })

  it('replays a saved public policy change before selecting responsive presentation',async()=>{
    const f=await fixture()
    const policy=await f.source.submit({updates:[{topic:'$admission',input:{action:'setMode',mode:'paranoid'}}],authorTimestampMs:3000n})
    expect((await policy.materialized()).outcome).toBe('accepted')
    await f.source.close()
    const device=await openApplicationDevice({store:f.a.store,create:true})
    const reopened=await createApplicationSession({device,genesis:f.gen.genesisBytes,backgroundReplay:true})
    sessions.push(reopened)
    const view=await reopened.readView({provisional:true})
    try{expect(view.revision.basis.state).toBe('replayed');expect(await view.query('notes')).toEqual({old:7})}
    finally{view.release()}
    expect(reopened.status.presentation).toBeUndefined()
  })

  it('stops new private previews after an independently replayed removal even with original application facts missing',async()=>{
    const f=await fixture(true)
    await f.target.importMaterializedSnapshot(f.bundle)
    const removed=await f.source.removeMember(f.b.identity.publicKey)
    expect((await removed.materialized()).outcome).toBe('accepted')
    const facts=await f.source.exportFacts()
    await f.target.mergeFacts({...facts,encryptedEnvelopes:[]})
    expect(f.target.isReader(f.b.identity.publicKey)).toBe(false)
    expect(f.target.snapshotProvisional).toBe(true)
    expect(f.target.status.presentation).toBeUndefined()
    const view=await f.target.readView({provisional:true})
    try{expect(view.revision.basis.state).toBe('replayed');expect(await view.query('notes')).toEqual({})}
    finally{view.release()}
  })
})
