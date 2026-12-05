import {expect,it,vi} from 'vitest'
import {MemoryBytesStore} from '@chronolog/records'
import {openApplicationDevice} from './device.js'
import {createLogGenesis} from './genesis.js'
import {createApplicationSession} from './runtime.js'
import {defineApplication} from './definition.js'

it('runs pinned authority and outbox programs in a private application with a definition',async()=>{
  const device=await openApplicationDevice({store:new MemoryBytesStore(),create:true})
  const created=await createLogGenesis({creator:{publicKey:device.identity.publicKey,wrapKey:device.wrapKey.publicKey},privateLog:true,
    authority:{format:'chronolog-authority/v1',controllers:[device.identity.publicKey],threshold:1},
    outbox:{format:'chronolog-outbox/v1',authority:'self',channels:['messages']}})
  const session=await createApplicationSession({device,genesis:created.genesisBytes,casNodes:created.casNodes,epochKeys:new Map([[0,created.epoch0Key!]]),
    definition:defineApplication({id:'home-test',version:'1',commands:{},queries:{}})})
  try {
    const expected={epoch:'root',controllers:[device.identity.publicKey],threshold:1,parent:null,carry:[]}
    expect(await session.authority.query({kind:'controllers'})).toEqual(expected)
    expect((await session.query('$authority',{query:'controllers',arguments:{}})).value).toEqual(expected)
    expect(await session.authority.view()).toMatchObject({available:true,epochs:{root:{controllers:expected.controllers,threshold:1,parent:null,carry:[]}}})
    await expect(session.query('$authority',{kind:'controllers'})).rejects.toThrow('invalid_invocation')
    expect(await session.authority.query({kind:'devices',publicKey:device.identity.publicKey,target:session.logId})).toEqual([])
    const issued=await session.authority.endorse({operationId:'private-home-controller',command:{action:'issue',epoch:'root',grant:{nonce:'66'.repeat(16),publicKey:device.identity.publicKey,wrapKey:device.wrapKey.publicKey,capabilities:['member'],audiences:'any',outbox:[{channel:'messages',sources:'self',destinations:'any'}]}}})
    const issuedResult=await issued.operation.materialized()
    expect(issuedResult,JSON.stringify(issuedResult)).toMatchObject({outcome:'accepted'})
    expect(await session.authority.query({kind:'authorized',generation:issued.id,publicKey:device.identity.publicKey,wrapKey:device.wrapKey.publicKey,target:session.logId,capability:'member'})).toBe(true)
    const sent=await session.outbox.send({operationId:'private-home-message',generation:issued.id,target:session.logId,channel:'messages',recipientPublicKey:device.wrapKey.publicKey,recipientEpoch:0,messages:['public control, private contents']})
    const full=vi.spyOn(session.observations,'export').mockRejectedValue(new Error('full packet path forbidden'))
    expect((await session.outbox.open(await session.outbox.export(sent.operation.id,0))).value).toBe('public control, private contents')
    expect(full).not.toHaveBeenCalled();full.mockRestore()
    expect(await session.outbox.preparedTransfers()).toEqual([])
  } finally {await session.close()}
})
