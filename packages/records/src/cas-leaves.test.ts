import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { MemoryBytesStore } from './bytes-store.js'
import { ContentAddressedStore } from './cas.js'

const page = (fill: number) => new Uint8Array(4096).fill(fill)

it('knows the leaves it wrote or read by their size, and nothing of what it has not seen, may not read, or let go of', async () => {
  const store = new MemoryBytesStore(), writer = new ContentAddressedStore({ store })
  const leaf = await writer.put(page(1), [], 'public'), other = await writer.put(page(2), [], 'public')
  const root = await writer.put(utf8('root'), [leaf], 'public'), secret = await writer.put(page(3), [], 'private')
  // A program's descriptor names content that it doesn't link: whoever walks has to read JSON
  const json = await writer.put(utf8('{"format":"any"}'), [], 'public')
  expect([leaf, other, root, json].map(hash => writer.leafSize(hash, 'public'))).toEqual([4096, 4096, null, null])
  expect([writer.leafSize(secret, 'public'), writer.leafSize(secret, 'private')]).toEqual([null, 4096])

  const reader = new ContentAddressedStore({ store })
  // As a warm open does: the keys alone
  for (const key of await store.keys('cas/')) reader.indexPersistedKey(key)
  expect(reader.hasSync(leaf, 'public')).toBe(true)
  expect(reader.leafSize(leaf, 'public')).toBeNull()
  await reader.getMany([leaf], 'public')
  await reader.get(other, 'public')
  expect([leaf, other].map(hash => reader.leafSize(hash, 'public'))).toEqual([4096, 4096])

  expect(await reader.collectGarbage([root, secret, json])).toMatchObject({ deleted: 1 })
  expect([leaf, other].map(hash => reader.leafSize(hash, 'public'))).toEqual([4096, null])
})
