import { rmSync } from 'node:fs'
import { ownedTempDir } from '../../../tools/lib/owned-temp.mjs'
import { join } from 'node:path'
import { expect, it } from 'vitest'
import { NativeBytesStore } from './native.js'
it('invalid or over-quota restore writes leave native identity entirely absent',async()=>{
 const dir=ownedTempDir('chronolog-atomic-'),store=await NativeBytesStore.open(join(dir,'device.sqlite'),{quotaBytes:2,maxValueBytes:2})
 try{
  await expect(store.putAllIfEmpty([{key:'identity',value:new Uint8Array([1,2])},{key:'binding',value:new Uint8Array([3])}])).rejects.toThrow('QUOTA')
  expect(await store.entries()).toEqual([])
  await expect(store.putAllIfEmpty([{key:'identity',value:new Uint8Array([1])},{key:'identity',value:new Uint8Array([2])}])).rejects.toThrow('DUPLICATE')
  expect(await store.entries()).toEqual([])
  expect(await store.putAllIfEmpty([{key:'a',value:new Uint8Array([1,2])}])).toBe(true)
  expect(await store.putAllIfEmpty([{key:'a',value:new Uint8Array([9])}])).toBe(false)
  expect(await store.get('a')).toEqual(new Uint8Array([1,2]))
 }finally{await store.close();rmSync(dir,{recursive:true,force:true})}
})
