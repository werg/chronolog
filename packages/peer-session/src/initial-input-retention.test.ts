import { afterEach, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { ContentAddressedStore, MemoryBytesStore, encodeCasNode, hashCasNode } from '@chronolog/records'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { createApplicationSession } from './runtime.js'
import type { ApplicationSession } from './session.js'

const sessions: ApplicationSession[] = []
afterEach(async () => { for (const session of sessions.splice(0).reverse()) await session.close() })

async function fixture(privateLog: boolean) {
  const store = new MemoryBytesStore(), metadata = new MemoryBytesStore()
  const device = () => openApplicationDevice({ store: metadata, create: true,
    openStorage: async () => ({ store, close: async () => undefined }), close: async () => undefined })
  const creator = await device()
  const origin = await createLogGenesis({ privateLog,
    creator: { publicKey: creator.identity.publicKey, wrapKey: creator.wrapKey.publicKey } })
  const node = (value: string) => {
    const bytes = encodeCasNode(utf8(value))
    return { hash: hashCasNode(bytes), bytes, partition: privateLog ? 'private' as const : 'public' as const }
  }
  const open = async (extra: readonly ReturnType<typeof node>[] = []) => {
    const session = await createApplicationSession({ device: await device(), genesis: origin.genesisBytes,
      casNodes: [...origin.casNodes, ...extra],
      ...(origin.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, origin.epoch0Key]]) }) })
    sessions.push(session)
    return session
  }
  return { store, origin, node, open, receiptKey: `v2/${origin.logId}/retained-initial-inputs` }
}

it.each([false, true])('retains changed and concurrent initial inputs with one bounded receipt (private=%s)', async privateLog => {
  const f = await fixture(privateLog)
  await (await f.open()).close()
  const left = f.node('left initial input'), right = f.node('right initial input')
  const opened = await Promise.all([f.open([left]), f.open([right])])
  await Promise.all(opened.map(session => session.close()))
  await new ContentAddressedStore({ store: f.store }).collectGarbage([])
  const reopened = await f.open()
  for (const resource of [left, right]) expect(await reopened.cas.getRaw(resource.hash, resource.partition)).toEqual(resource.bytes)
  expect(await f.store.keys(f.receiptKey)).toEqual([f.receiptKey])
  expect((await f.store.get(f.receiptKey))?.length).toBe(32)
})

it('publishes no initial-input receipt when durable ownership fails, then safely retries', async () => {
  const f = await fixture(true), resource = f.node('input whose first ownership attempt failed')
  const conditionalBatch = f.store.conditionalBatch.bind(f.store)
  const failure = new Error('input ownership failed')
  let armed = true
  f.store.conditionalBatch = async (condition, changes, options) => {
    if (armed && changes.some(change => change.key.includes(`/owners/${encodeURIComponent(`log/${f.origin.logId}/inputs/`)}`))) {
      armed = false
      throw failure
    }
    return conditionalBatch(condition, changes, options)
  }
  await expect(f.open([resource])).rejects.toBe(failure)
  expect(await f.store.get(f.receiptKey)).toBeNull()
  const retried = await f.open([resource])
  await retried.close()
  await new ContentAddressedStore({ store: f.store }).collectGarbage([])
  expect(await new ContentAddressedStore({ store: f.store, scope: f.origin.logId }).getRaw(resource.hash, 'private')).toEqual(resource.bytes)
  expect((await f.store.get(f.receiptKey))?.length).toBe(32)
})
