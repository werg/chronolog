import { expect, it, vi } from 'vitest'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { seedStandardModules, STANDARD_MODULE_SOURCES, STANDARD_MODULE_IMPORTS } from './std-modules.js'

it('seeds the public standard modules under one retention fence, including on repeat', async () => {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const commit = vi.spyOn(cas.retention, 'tryCommit')
  for (const n of [1, 2]) {
    expect(await seedStandardModules(cas)).toEqual(STANDARD_MODULE_IMPORTS)
    expect(commit).toHaveBeenCalledTimes(n)
    const reopened = new ContentAddressedStore({ store })
    for (const [name, ref] of Object.entries(STANDARD_MODULE_IMPORTS)) {
      const node = await reopened.get(ref.slice('cas:sha256-'.length), 'public')
      expect(new TextDecoder().decode(node?.bytes)).toBe(STANDARD_MODULE_SOURCES[name])
    }
  }
  commit.mockRejectedValueOnce(new Error('storage interrupted'))
  await expect(seedStandardModules(cas)).rejects.toThrow('storage interrupted')
  expect(await seedStandardModules(cas)).toEqual(STANDARD_MODULE_IMPORTS)
})
