import {expect,it} from 'vitest'
import {ContentAddressedStore,MemoryBytesStore,casRef,parseCasRef} from '@chronolog/records'
import {ObservationTransfers} from '../../peer-session/src/observation-transfers.js'
import {createApplicationSession,createLogGenesis,openApplicationDevice} from '@chronolog/peer-session'

it('retains identical prepared roots by acquisition and recovers crashed leases without releasing another owner',async()=>{
  const store=new MemoryBytesStore(),cas=new ContentAddressedStore({store}),first=new ObservationTransfers(cas,store,'a'.repeat(64))
  const publication=await cas.beginPublication(),leaf=await publication.cas.put(new Uint8Array([1]),[],'public'),root=casRef(await publication.cas.put(new Uint8Array([2]),[leaf],'public'))
  const [a,b]=await Promise.all([first.acquire(root),first.acquire(root)])
  expect(a.lease).not.toBe(b.lease)
  await publication.finish()
  await cas.collectGarbage([])
  expect(await cas.get(leaf,'public')).not.toBeNull()
  await expect(first.release({...a,root:casRef('f'.repeat(64))})).rejects.toThrow('ROOT_MISMATCH')
  await first.release(a);await cas.collectGarbage([])
  expect(await cas.get(leaf,'public')).not.toBeNull()
  const reopened=new ObservationTransfers(cas,store,'a'.repeat(64))
  expect(await reopened.list()).toEqual([b])
  await reopened.close()
  expect(await first.list()).toEqual([b])
  expect(await reopened.release(b)).toBe(true)
  expect(await first.release(b)).toBe(false)
  await cas.collectGarbage([])
  expect(await cas.get(leaf,'public')).toBeNull()
  expect(await cas.get(parseCasRef(root),'public')).toBeNull()
})

it('holds out-of-order received nodes through pending verification, enforces handle identity, and releases on cancellation',async()=>{
  const sourceDevice=await openApplicationDevice({store:new MemoryBytesStore(),create:true}),targetDevice=await openApplicationDevice({store:new MemoryBytesStore(),create:true})
  const genesis=await createLogGenesis({privateLog:false,creator:{publicKey:sourceDevice.identity.publicKey},authority:{format:'chronolog-authority/v1',controllers:[sourceDevice.identity.publicKey],threshold:1}})
  const source=await createApplicationSession({device:sourceDevice,genesis:genesis.genesisBytes,casNodes:genesis.casNodes})
  const targetGenesis=await createLogGenesis({privateLog:false,creator:{publicKey:targetDevice.identity.publicKey}}),target=await createApplicationSession({device:targetDevice,genesis:targetGenesis.genesisBytes,casNodes:targetGenesis.casNodes})
  try{
    await source.authority.endorse({operationId:'retention-test',command:{action:'issue',epoch:'root',grant:{nonce:'77'.repeat(16),publicKey:sourceDevice.identity.publicKey,wrapKey:sourceDevice.wrapKey.publicKey,capabilities:['member'],audiences:'any',outbox:[]}}})
    const packet=await source.authority.prepare({kind:'controllers'})
    expect(packet.transfer).toBeDefined()
    const complete=await source.cas.collectSubgraph([parseCasRef(packet.transfer!.root)],{allowedPartition:'public',maxNodes:1000})
    const leaf=complete.find(n=>n.hash!==parseCasRef(packet.transfer!.root)&&n.bytes.length>4000)!
    expect(leaf).toBeDefined()
    const first=await target.observations.verifyStep({certificate:packet.certificate,casNodes:[{...leaf,partition:'public'}]})
    expect(first.status).toBe('pending')
    if(first.status==='requires-inputs')throw new Error(JSON.stringify(first))
    await target.cas.collectGarbage([])
    expect(await target.cas.get(leaf.hash,'public')).not.toBeNull()
    await expect(target.observations.receiveStep({certificate:packet.certificate,casNodes:[]},{verification:first.verification})).rejects.toThrow('HANDLE_MISMATCH')
    expect(await target.observations.cancelVerification(first.verification)).toBe(true)
    expect(await target.observations.cancelVerification(first.verification)).toBe(false)
    await target.cas.collectGarbage([])
    expect(await target.cas.get(leaf.hash,'public')).toBeNull()
    await expect(target.observations.verifyStep({certificate:packet.certificate,casNodes:[]},{verification:first.verification})).rejects.toThrow('HANDLE_MISMATCH')
    let chunk=packet,verification:string|undefined
    for(let i=0;i<100;i++){
      const step=await target.observations.verifyStep(chunk,{verification});if(step.status==='requires-inputs')throw new Error(JSON.stringify(step));verification=step.verification
      await target.cas.collectGarbage([])
      if(step.status==='verified')break
      chunk={certificate:packet.certificate,casNodes:await source.observations.readNodes(step.missing)}
      if(i===99)throw new Error('test hydration did not finish')
    }
    expect((await target.exportFacts()).evidence.filter(e=>e.kind==='observation')).toHaveLength(0)
    expect((await target.observations.receiveStep({certificate:packet.certificate,casNodes:[]})).status).toBe('verified')
    await target.observations.cancelVerification(verification!)
    await target.cas.collectGarbage([])
    expect(await target.cas.get(leaf.hash,'public')).not.toBeNull()
    await source.authority.releasePrepared(packet.transfer!)
    expect(await source.authority.preparedTransfers()).toEqual([])
  }finally{await source.close();await target.close()}
},30000)
