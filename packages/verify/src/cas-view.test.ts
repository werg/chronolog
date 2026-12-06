import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { CasViewCapacityError, ContentAddressedStore, createCasReadView, MemoryBytesStore, readCasClosure } from '@chronolog/records'

const scope = '37'.repeat(32)
describe('closed authenticated CAS views shared by scoped interpretation and witnesses', () => {
  it('authenticates every node and preserves public/private readability without ambient fallback', async () => {
    const source = new ContentAddressedStore({ store: new MemoryBytesStore(), scope })
    const publicHash = await source.put(utf8('public'), [], 'public'), privateHash = await source.put(utf8('private'), [], 'private')
    const ambient = await source.put(utf8('ambient unrelated data'), [], 'private')
    const root = await source.put(utf8('root'), [publicHash, privateHash], 'public')
    const publicClosure = await readCasClosure(source, [root], { partition: 'public' })
    expect(publicClosure.missing).toEqual([privateHash])
    const publicView = await createCasReadView({ scope, nodes: publicClosure.nodes })
    expect(await publicView.get(privateHash)).toBeNull()
    expect(await publicView.get(ambient)).toBeNull()
    expect(await publicView.get(publicHash, 'public')).not.toBeNull()
    const ownClosure = await readCasClosure(source, [root])
    expect(ownClosure.missing).toEqual([])
    const own = await createCasReadView({ scope, nodes: ownClosure.nodes })
    expect(await own.get(privateHash, 'private')).not.toBeNull()
    expect(await own.get(privateHash, 'public')).toBeNull()
    expect(await own.get(ambient)).toBeNull()
    const changed = ownClosure.nodes.map((node, i) => i === 0 ? { ...node, encoded: Uint8Array.of(0) } : node)
    await expect(createCasReadView({ scope, nodes: changed })).rejects.toThrow('CAS_HASH_MISMATCH')
  })

  it('checks private grants per node and deduplicates absent and repeated edges before allocation', async () => {
    const store = new MemoryBytesStore(), owner = new ContentAddressedStore({ store, scope })
    const secret = await owner.put(utf8('only source'), [], 'private'), missing = '48'.repeat(32)
    const child = await owner.put(utf8('child'), [secret, missing], 'public')
    const root = await owner.put(utf8('root'), [child, secret, missing], 'public')
    const foreign = new ContentAddressedStore({ store, scope: '49'.repeat(32) })
    const closure = await readCasClosure(foreign, [root, root, child, missing], { budget: { maxNodes: 4, maxBytes: 4096 } })
    expect(closure.nodes).toHaveLength(2)
    expect([...closure.missing].sort()).toEqual([secret, missing].sort())
    await expect(readCasClosure(foreign, [root], { budget: { maxNodes: 3, maxBytes: 4096 } })).rejects.toBeInstanceOf(CasViewCapacityError)
    await expect(readCasClosure(owner, [root], { budget: { maxNodes: 10, maxBytes: 1 } })).rejects.toBeInstanceOf(CasViewCapacityError)
  })

  it('captures supplied bytes before its first asynchronous import', async () => {
    const source = new ContentAddressedStore({ store: new MemoryBytesStore(), scope })
    const hash = await source.put(utf8('captured'), [], 'private')
    const closure = await readCasClosure(source, [hash])
    const opening = createCasReadView({ scope, nodes: closure.nodes })
    closure.nodes[0]!.encoded.fill(0)
    const view = await opening
    expect((await view.get(hash))!.bytes).toEqual(utf8('captured'))
  })
})
