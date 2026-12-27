import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { walkContent } from './log-content-probe.js'

it('walks a large image without reading its pages again, and finds the same', async () => {
  const store = new MemoryBytesStore(), writer = new ContentAddressedStore({ store, maxCacheBytes: 1 })
  const pages = await Promise.all(Array.from({ length: 300 }, (_, i) => {
    const page = new Uint8Array(4096)
    new DataView(page.buffer).setUint32(4, i)
    return writer.put(page, [], 'public')
  }))
  const root = await writer.put(utf8('image'), pages, 'public')
  const walk = async (cas: ContentAddressedStore) => {
    const read: string[] = []
    const found = await walkContent({
      getMany: (hashes, ...rest) => { read.push(...hashes); return cas.getMany(hashes, ...rest) },
      leafSize: (hash, partition) => cas.leafSize(hash, partition),
    }, [root], new Set())
    return { read, found }
  }
  const warm = await walk(writer), cold = await walk(new ContentAddressedStore({ store, maxCacheBytes: 1 }))
  expect(warm.read).toEqual([root])
  expect(cold.read).toHaveLength(1 + pages.length)
  expect(warm.found).toEqual(cold.found)
  expect(warm.found.here).toHaveLength(1 + pages.length)
})
