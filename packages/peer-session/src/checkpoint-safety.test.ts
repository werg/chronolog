import { expect, it, vi } from 'vitest'
import { MemoryBytesStore } from '@chronolog/records'
import { MLDSA65_PUBLIC_KEY_BYTES } from '@chronolog/protocol'
import { exportDeviceCheckpoint, restoreDeviceCheckpoint, isDeviceRetired, generateCheckpointKey } from './checkpoint.js'
import { openApplicationDevice, claimApplicationDevice } from './device.js'

function deferred<T>() {let resolve!:(value:T)=>void;const promise=new Promise<T>(yes=>{resolve=yes});return {resolve,promise}}
it('persists before retirement; persistence failure leaves the original identity usable',async()=>{
 const store=new MemoryBytesStore(),device=await openApplicationDevice({store,create:true}),original=Error('disk full')
 await expect(exportDeviceCheckpoint(store,{secret:generateCheckpointKey()})).rejects.toMatchObject({code:'CHECKPOINT_PERSISTENCE_REQUIRED'})
 await expect(exportDeviceCheckpoint(store,{secret:generateCheckpointKey(),persist:async()=>{expect((await isDeviceRetired(store)).retired).toBe(false);throw original}})).rejects.toBe(original)
 expect((await isDeviceRetired(store)).retired).toBe(false);expect((await openApplicationDevice({store})).identity.publicKey).toBe(device.identity.publicKey)
})
it('fences a live session and new device claims throughout persistence and after retirement',async()=>{
 const store=new MemoryBytesStore(),device=await openApplicationDevice({store,create:true}),release=claimApplicationDevice(device),persist=vi.fn()
 await expect(exportDeviceCheckpoint(store,{secret:generateCheckpointKey(),persist})).rejects.toMatchObject({code:'CHECKPOINT_SOURCE_IN_USE'});release()
 const gate=deferred<void>(),started=deferred<void>()
 const task=exportDeviceCheckpoint(store,{secret:generateCheckpointKey(),persist:async()=>{started.resolve();await gate.promise}})
 await started.promise;expect(()=>claimApplicationDevice(device)).toThrow('CHECKPOINT_SOURCE_IN_USE');gate.resolve();await task
 expect(()=>claimApplicationDevice(device)).toThrow('DEVICE_RETIRED_BY_CHECKPOINT');expect(persist).not.toHaveBeenCalled()
})
it('atomically refuses nonempty targets and unsupported storage without changing retained identity',async()=>{
 const source=new MemoryBytesStore(),secret=generateCheckpointKey();await source.put('identity',new Uint8Array([1]))
 const cp=await exportDeviceCheckpoint(source,{secret,retireSource:false}),target=new MemoryBytesStore();await target.put('identity',new Uint8Array([9]))
 await expect(restoreDeviceCheckpoint(target,cp.bytes,{secret})).rejects.toMatchObject({code:'CHECKPOINT_TARGET_NOT_EMPTY'})
 expect(await target.get('identity')).toEqual(new Uint8Array([9]));const put=vi.fn()
 await expect(restoreDeviceCheckpoint({get:async()=>null,put},cp.bytes,{secret})).rejects.toMatchObject({code:'CHECKPOINT_RESTORE_UNSUPPORTED'});expect(put).not.toHaveBeenCalled()
})
it('invalid headers and ciphertext cannot write the target',async()=>{
 const source=new MemoryBytesStore(),secret=generateCheckpointKey(),cp=await exportDeviceCheckpoint(source,{secret,retireSource:false})
 for(const mutate of [(b:Uint8Array)=>{b[5]=128},(b:Uint8Array)=>{b[6]=2},(b:Uint8Array)=>{b[b.length-1]!^=1}]){
  const bytes=cp.bytes.slice();mutate(bytes);const target=new MemoryBytesStore();await expect(restoreDeviceCheckpoint(target,bytes,{secret})).rejects.toBeInstanceOf(Error);expect(await target.entries()).toEqual([])
 }
})

it('refuses an unrestorable source key before persisting or retiring it',async()=>{
 const source=new MemoryBytesStore(),persist=vi.fn();await source.put('',new Uint8Array([1]))
 await expect(exportDeviceCheckpoint(source,{secret:generateCheckpointKey(),persist})).rejects.toMatchObject({code:'CHECKPOINT_CORRUPT'})
 expect(persist).not.toHaveBeenCalled();expect((await isDeviceRetired(source)).retired).toBe(false)
})

it('keeps the source usable when the durable retirement marker cannot be written', async () => {
  const store = new MemoryBytesStore(), device = await openApplicationDevice({ store, create: true })
  const put = store.put.bind(store), original = Error('retirement I/O failure')
  store.put = async (key, value) => {
    if (key === 'peer-session/checkpoint-retired/v1') throw original
    await put(key, value)
  }
  await expect(exportDeviceCheckpoint(store, { secret: generateCheckpointKey(), persist: () => undefined })).rejects.toBe(original)
  expect((await isDeviceRetired(store)).retired).toBe(false)
  const release = claimApplicationDevice(device)
  release()
  store.put = put
  await expect(exportDeviceCheckpoint(store, { secret: generateCheckpointKey(), persist: () => undefined })).resolves.toMatchObject({ retiredSource: true })
})

it('restores the device id from a passphrase checkpoint, never with a wrong passphrase or altered KDF cost', async () => {
  const source = new MemoryBytesStore(), secret = 'a sufficiently long passphrase', deviceId = 'ab'.repeat(MLDSA65_PUBLIC_KEY_BYTES)
  await source.put('key', Uint8Array.of(7))
  const cp = await exportDeviceCheckpoint(source, { secret, deviceId, retireSource: false }), target = new MemoryBytesStore()
  const altered = cp.bytes.slice()
  new DataView(altered.buffer).setUint32(7, 0xffff_ffff)
  await expect(restoreDeviceCheckpoint(target, altered, { secret })).rejects.toMatchObject({ code: 'CHECKPOINT_CORRUPT' })
  await expect(restoreDeviceCheckpoint(target, cp.bytes, { secret: 'a different long passphrase' })).rejects.toMatchObject({ code: 'CHECKPOINT_DECRYPT_FAILED' })
  expect((await restoreDeviceCheckpoint(target, cp.bytes, { secret })).metadata.deviceId).toBe(deviceId)
  expect(await target.get('key')).toEqual(Uint8Array.of(7))
})
