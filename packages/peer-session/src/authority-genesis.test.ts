import {expect,it} from 'vitest'
import {MemoryBytesStore} from '@chronolog/records'
import {assertValidReducersConfig,normalizeJsonValue,type AuthorityPolicy} from '@chronolog/protocol'
import {openApplicationDevice} from './device.js'
import {createLogGenesis} from './genesis.js'
import {createApplicationSession} from './runtime.js'

it('pins authority, sender and admission policy without freezing unrelated application imports',async()=>{
  const device=await openApplicationDevice({store:new MemoryBytesStore(),create:true})
  const authority:AuthorityPolicy={format:'chronolog-authority/v1',controllers:[device.identity.publicKey],threshold:1}
  const created=await createLogGenesis({creator:{publicKey:device.identity.publicKey},privateLog:false,authority,
    outbox:{format:'chronolog-outbox/v1',authority:'self',channels:['messages']}})
  const bindings=assertValidReducersConfig(created.genesis.initialTopics.$reducers!).topics
  expect(created.genesis.interpretation).toMatchObject({export:'authorityChronological',config:{authority}})
  expect(created.genesis.initialTopics.$authority).toEqual({})
  expect(created.genesis.initialTopics.$outbox).toEqual({})
  for(const name of ['$authority','$outbox','$admission']){
    expect(bindings[name]).toMatchObject({closedImports:true})
    expect(bindings[name]!.module).toMatch(/^cas:sha256-[0-9a-f]{64}$/u)
  }
  expect(created.genesis.initialTopics.$seals).toMatchObject({reducers:{$authority:true,$outbox:true,$admission:true}})
  const session=await createApplicationSession({device,genesis:created.genesisBytes,casNodes:created.casNodes})
  try{
    const installed=await session.updateReducers({imports:{'app/example':'export default {reduce(state){return {ok:true,state:state??{}}}}'}})
    expect(await installed.materialized()).toMatchObject({outcome:'accepted'})
    for(const name of ['$authority','$outbox','$admission']){
      const changed=await session.updateReducers({topics:{[name]:normalizeJsonValue({...bindings[name]!,config:{}})}})
      expect(await changed.materialized()).toMatchObject({outcome:'rejected',rejectionCode:'seal:reducer_locked'})
    }
    expect(await session.authority.query({kind:'controllers'})).toMatchObject({controllers:authority.controllers,threshold:1})
  }finally{await session.close()}
})

it('requires an explicit matching authority interpretation and an intentional admission composition',async()=>{
  const device=await openApplicationDevice({store:new MemoryBytesStore(),create:true})
  const options={creator:{publicKey:device.identity.publicKey},privateLog:false,
    authority:{format:'chronolog-authority/v1' as const,controllers:[device.identity.publicKey],threshold:1}}
  await expect(createLogGenesis({...options,interpretation:{module:'chronolog/interpretation',export:'chronological'}}))
    .rejects.toThrow('GENESIS_AUTHORITY_INTERPRETATION')
  await expect(createLogGenesis({...options,interpretation:{module:'chronolog/interpretation',export:'authorityChronological',config:{authority:{...options.authority,threshold:2}}}}))
    .rejects.toThrow('GENESIS_AUTHORITY_INTERPRETATION')
  await expect(createLogGenesis({...options,topics:{$admission:{module:'chronolog/admission',export:'openAdmission'}}}))
    .rejects.toThrow('GENESIS_AUTHORITY_ADMISSION_COMPOSITION_REQUIRED')
  await expect(createLogGenesis({creator:options.creator,outbox:{format:'chronolog-outbox/v1',authority:'self',channels:['messages']}}))
    .rejects.toThrow('GENESIS_OUTBOX_AUTHORITY_REQUIRED')
})
