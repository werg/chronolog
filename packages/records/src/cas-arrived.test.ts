/** Nodes from elsewhere can be read as soon as they are checked, and are stored right after. */
import { utf8 } from '@chronolog/canonical'
import { expect, it, onTestFinished, vi } from 'vitest'
import { CAS_ARRIVED_BYTES, CAS_LOOSE_BYTES, ContentAddressedStore, encodeCasNode } from './cas.js'
import { MemoryBytesStore } from './bytes-store.js'

/** A store whose writes wait until they are let go, or fail. */
function slow() {
  const store = new MemoryBytesStore(), batch = store.conditionalBatch.bind(store), waiting: (() => void)[] = [], state = { open: false, fails: false }
  store.conditionalBatch = async (...args) => {
    if (!state.open) await new Promise<void>(go => { waiting.push(go) })
    if (state.fails) throw new Error('QUOTA')
    return batch(...args)
  }
  return { store, state, open: () => { state.open = true; for (const go of waiting.splice(0)) go() } }
}
/** Pages under a root, made elsewhere: the root first, as a pack brings them. */
async function graph(pages: number, size = 10) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), nodes: { hash: string; bytes: Uint8Array; partition: 'public' }[] = []
  for (let i = 0; i < pages; i++) {
    const bytes = new Uint8Array(size).fill(i); bytes.set(utf8(`page ${i}`))
    nodes.push({ hash: await cas.put(bytes, [], 'public'), bytes: encodeCasNode(bytes, []), partition: 'public' })
  }
  const links = nodes.map(node => node.hash), top = utf8('top')
  return [{ hash: await cas.put(top, links, 'public'), bytes: encodeCasNode(top, [...links].sort()), partition: 'public' as const }, ...nodes]
}
const readable = async (cas: ContentAddressedStore, nodes: readonly { readonly hash: string }[]) =>
  (await cas.getMany(nodes.map(node => node.hash), 'public')).filter(node => node !== null).length

it('what came can be read before it is stored, and nobody may name it until it is', async () => {
  const at = slow(), cas = new ContentAddressedStore({ store: at.store }), nodes = await graph(20)
  expect(await cas.putManyVerified(nodes, { soon: true })).toBe(21)
  expect(await readable(cas, nodes)).toBe(21)
  const named = vi.fn()
  const naming = cas.assertStored([nodes[0]!.hash]).then(named)
  await new Promise(go => setTimeout(go, 20))
  expect(named).not.toHaveBeenCalled()
  at.open()
  await naming
  expect(await readable(new ContentAddressedStore({ store: at.store }), nodes)).toBe(21)
  // What is here already isn't written again
  expect(await cas.putManyVerified(nodes, { soon: true })).toBe(0)
})

it('a root that is stored before its pages isn\'t named before them', async () => {
  const at = slow(), cas = new ContentAddressedStore({ store: at.store }), [root, ...pages] = await graph(5)
  at.open()
  await cas.putManyVerified([root!], { soon: true })
  await cas.stored()
  at.state.open = false
  await cas.putManyVerified(pages, { soon: true })
  const named = vi.fn(), naming = cas.assertStored([root!.hash]).then(named)
  await new Promise(go => setTimeout(go, 20))
  expect(named).not.toHaveBeenCalled()
  at.open()
  await naming
})

it('refuses bytes that are not what they are called, and keeps none of them', async () => {
  const at = slow(), cas = new ContentAddressedStore({ store: at.store }), [first, second] = await graph(2)
  at.open()
  await expect(cas.putManyVerified([{ ...first!, bytes: second!.bytes }], { soon: true })).rejects.toThrow('CAS_NODE_HASH_MISMATCH')
  expect(cas.storing).toBe(false)
  expect(await readable(cas, [first!])).toBe(0)
})

it('waits for the store once much is on its way, and says so where the store takes nothing', async () => {
  const at = slow(), cas = new ContentAddressedStore({ store: at.store, maxChunkBytes: 1 << 20 }), nodes = await graph(CAS_ARRIVED_BYTES / (1 << 20) + 2, 1 << 20)
  const [root, ...pages] = nodes, taken = vi.fn()
  await cas.putManyVerified(pages.slice(0, 4), { soon: true })
  const rest = cas.putManyVerified(pages.slice(4), { soon: true }).then(taken)
  await new Promise(go => setTimeout(go, 20))
  expect(taken).not.toHaveBeenCalled()
  at.open()
  await rest
  // A write that fails: what came can be read, naming it is refused, and whoever brings more hears it
  at.state.fails = true
  const said = vi.fn()
  vi.stubGlobal('reportError', said)
  onTestFinished(() => { vi.unstubAllGlobals() })
  await cas.putManyVerified([root!], { soon: true })
  await expect(cas.assertStored([root!.hash])).rejects.toThrow('CONTENT_NOT_STORED')
  expect(await readable(cas, [root!])).toBe(1)
  await expect(cas.putManyVerified(await graph(1), { soon: true })).rejects.toThrow('QUOTA')
  // Once it takes something again, all is well
  at.state.fails = false
  await cas.assertStored([root!.hash])
  expect(said).toHaveBeenCalledTimes(1)
})

it('what this device made is here at once, up to a limit of what is not stored yet; past it, whoever writes waits', async () => {
  const at = slow(), cas = new ContentAddressedStore({ store: at.store }), size = 4 * 1024 * 1024 - 1024
  const bytes = new Uint8Array(size)
  for (let from = 0; from < size; from += 65_536) crypto.getRandomValues(bytes.subarray(from, from + 65_536))
  const put = (i: number) => { new DataView(bytes.buffer).setUint32(0, i); return cas.put(bytes.slice(), [], 'public', { soon: true }) }
  const under = Math.floor(CAS_LOOSE_BYTES / (size + 64))
  for (let i = 0; i < under; i++) await put(i)
  const done = vi.fn(), over = put(under).then(done)
  await new Promise(go => setTimeout(go, 20))
  expect(done).not.toHaveBeenCalled()
  at.open()
  await over
  expect(await cas.stored()).toBe(true)
})
