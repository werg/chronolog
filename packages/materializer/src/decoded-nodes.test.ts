import { expect, it } from 'vitest'
import { CasContentInvalidError, ContentAddressedStore, casRef, MemoryBytesStore, parseCasRef, putTreeDag } from '@chronolog/records'
import { packageNodeOf, treeNodeOf } from './decoded-nodes.js'

it('a listing is decoded once for as long as the store holds its node, and what is none is refused each time', async () => {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const root = parseCasRef((await putTreeDag(cas, { 'a.py': new TextEncoder().encode('a = 1\n') }, 'public')).ref)
  const file = await cas.put(new TextEncoder().encode('a = 1\n'), [], 'public')
  const read = (hash: string) => cas.getSyncView(hash, 'public')!
  expect(treeNodeOf(read(root)).entries).toEqual({ 'a.py': casRef(file) })
  expect(treeNodeOf(read(root))).toBe(treeNodeOf(read(root)))
  expect(packageNodeOf(read(root))).toBeNull()
  for (let i = 0; i < 2; i++) expect(() => treeNodeOf(read(file))).toThrow(CasContentInvalidError)
})
