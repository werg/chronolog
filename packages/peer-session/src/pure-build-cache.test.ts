import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putDerivationNode, putTreeDag } from '@chronolog/records'
import { createBytesStoreCasMirrorStore, createCasMirrorClient, createCasMirrorHandler, createPureBuildCache } from './mirror.js'

const cas = () => new ContentAddressedStore({ store: new MemoryBytesStore() })

it('restores only what the pin names, whole, and publishes nothing private', async () => {
  const store = createBytesStoreCasMirrorStore(new MemoryBytesStore())
  const handler = createCasMirrorHandler({ store, allowWrites: true })
  const mirror = createCasMirrorClient('https://mirror.example', {
    fetch: (url, init) => handler(new Request(url, init)),
  })
  const builder = cas(), consumer = cas()
  const cache = createPureBuildCache({ mirror })
  const fn = casRef(await builder.put(utf8('builder'), [], 'public'))
  const drv = await putDerivationNode(builder, {
    format: 'chronolog-drv/v2', profile: 'quickjs-inline', fn, inputs: [], params: {},
    limits: { maxMemoryBytes: 1024 * 1024, maxFuel: 10000 }, verifiable: true,
  })
  await consumer.putManyVerified(await builder.collectSubgraph([drv.hash], { allowedPartition: 'public' }))
  const tree = await putTreeDag(builder, { 'index.html': 'built' }, 'public')
  const pin = { drvRef: drv.ref, outputRef: tree.ref, pure: true } as const
  expect(await cache.restore(consumer, pin)).toBe(false)
  await cache.publish(builder, pin)
  expect(await cache.restore(consumer, { ...pin, outputRef: fn })).toBe(false)
  const incomplete = createPureBuildCache({ mirror: {
    ...mirror, fetchSubgraph: async hash => hash === tree.hash ? [await mirror.fetchNode(hash)].filter(n => n !== null) : [],
  } })
  expect(await incomplete.restore(consumer, pin)).toBe(false)
  expect(await consumer.get(tree.hash, 'public')).toBeNull()
  expect(await cache.restore(consumer, pin)).toBe(true)
  expect(await consumer.collectSubgraph([tree.hash])).toEqual(await builder.collectSubgraph([tree.hash]))
  const privateChild = await builder.put(utf8('private'), [], 'private')
  const badRoot = await builder.put(utf8('unshareable'), [privateChild], 'public')
  await expect(cache.publish(builder, { ...pin, outputRef: casRef(badRoot) })).rejects.toThrow('BUILD_GRAPH_MISSING')
  expect(await store.getNode(badRoot)).toBeNull()
  expect(await store.getNode(privateChild)).toBeNull()
})
