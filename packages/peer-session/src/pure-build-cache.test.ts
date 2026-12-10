import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { importSigningPrivateKey } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putDerivationNode, putTreeDag } from '@chronolog/records'
import { createLogIdentity } from './log-session.js'
import { createBytesStoreCasMirrorStore, createCasMirrorClient, createCasMirrorHandler, createPureBuildCache } from './mirror.js'

const cas = () => new ContentAddressedStore({ store: new MemoryBytesStore() })

it('restores only pinned public outputs and requires a distinct signer quorum over the exact build', async () => {
  const store = createBytesStoreCasMirrorStore(new MemoryBytesStore())
  const handler = createCasMirrorHandler({ store, allowWrites: true })
  const mirror = createCasMirrorClient('https://mirror.example', {
    fetch: (url, init) => handler(new Request(url, init)),
  })
  const builder = cas(), consumer = cas()
  const a = createLogIdentity(), b = createLogIdentity()
  const keys = await Promise.all([a, b].map(id => importSigningPrivateKey(id.signingSeed, false)))
  const policy = { mirror, threshold: 2, trustedSigners: new Set([a.publicKeyHex, b.publicKeyHex]) }
  const cache = createPureBuildCache(policy)
  const fn = casRef(await builder.put(utf8('builder'), [], 'public'))
  const drv = await putDerivationNode(builder, {
    format: 'chronolog-drv/v2', profile: 'quickjs-inline', fn, inputs: [], params: {},
    limits: { maxMemoryBytes: 1024 * 1024, maxFuel: 10000 }, verifiable: true,
  })
  await consumer.putManyVerified(await builder.collectSubgraph([drv.hash], { allowedPartition: 'public' }))
  const tree = await putTreeDag(builder, { 'index.html': 'built' }, 'public')
  const pin = { drvRef: drv.ref, outputRef: tree.ref, runtime: 'build/v1', pure: true } as const
  await cache.publish(builder, pin, a.publicKeyHex, keys[0]!)
  expect(await cache.restore(consumer, pin)).toBe(false)
  await cache.publish(builder, pin, b.publicKeyHex, keys[1]!)
  expect(await cache.restore(consumer, { ...pin, runtime: 'wrong' })).toBe(false)
  expect(await cache.restore(consumer, { ...pin, outputRef: fn })).toBe(false)
  const incomplete = createPureBuildCache({ ...policy, mirror: {
    ...mirror, fetchSubgraph: async hash => hash === tree.hash ? [await mirror.fetchNode(hash)].filter(n => n !== null) : [],
  } })
  expect(await incomplete.restore(consumer, pin)).toBe(false)
  expect(await consumer.get(tree.hash, 'public')).toBeNull()
  expect(await cache.restore(consumer, pin)).toBe(true)
  expect(await consumer.collectSubgraph([tree.hash])).toEqual(await builder.collectSubgraph([tree.hash]))
  const privateChild = await builder.put(utf8('private'), [], 'private')
  const badRoot = await builder.put(utf8('unshareable'), [privateChild], 'public')
  await expect(cache.publish(builder, { ...pin, outputRef: casRef(badRoot) }, a.publicKeyHex, keys[0]!)).rejects.toThrow('BUILD_GRAPH_MISSING')
  expect(await store.getNode(badRoot)).toBeNull()
  expect(await store.getNode(privateChild)).toBeNull()
  await cache.publish(builder, { ...pin, outputRef: fn }, a.publicKeyHex, keys[0]!)
  expect(await cache.restore(consumer, pin)).toBe(false)
})
