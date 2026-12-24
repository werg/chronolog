import { equalBytes, hexToBytes } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'
import { ContentAddressedStore, MemoryBytesStore, putBlobDag, readBlobDag } from '@chronolog/records'
import { expect, it } from 'vitest'
import { stateKeyOf } from './domain-tree.js'
import { openDeclared } from './batch-calls.js'
import { ContentPlaces, openBody, sealBody, sealedEpoch } from './log-sealed-content.js'
import { openSealed, sealContent } from './private-content.js'

const store = () => new ContentAddressedStore({ store: new MemoryBytesStore() })
const key = (epoch: number) => stateKeyOf(new Uint8Array(32).fill(epoch), epoch, '01'.repeat(32), 'app')
const named = (epoch: string) => [1, 2, 3].map(key).find(({ name }) => name === epoch)!
const keyOf = (epoch: string) => { const own = named(epoch) as ReturnType<typeof key> | undefined; return own === undefined || own.epoch > 2 ? null : own }
const large = new Uint8Array(3_000_000).map((_, i) => i * i >> 7)

/** A device that holds `bytes`, and another that got no more than the sealed copy of it. */
async function sealedCopy(bytes: Uint8Array) {
  const mine = store(), theirs = store(), { hash } = await putBlobDag(mine, bytes), { places, nodes } = await sealContent(mine, key(2), [hash], async () => undefined)
  for (const node of nodes) expect(await theirs.put(node.bytes, node.links, 'public')).toBe(node.hash)
  return { hash, at: places.get(hash)!, nodes, theirs }
}

it('the same body is sealed alike everywhere, another one with another key', () => {
  const [a, b] = [[1, 2, 3], [1, 2, 4]].map(bytes => sealBody(key(2), new Uint8Array(bytes)))
  expect(sealBody(key(2), new Uint8Array([1, 2, 3]))).toEqual(a)
  expect(a!.slice(32, 64)).not.toEqual(b!.slice(32, 64))
  expect([sealedEpoch(a!), sealedEpoch(new Uint8Array(3))]).toEqual([key(2).name, ''])
  expect(openBody(key(2), a!)).toEqual(new Uint8Array([1, 2, 3]))
  expect(() => openBody(key(1), a!)).toThrow()
  // Another epoch turns out to have come before it, and it has another number from then on
  const later = stateKeyOf(new Uint8Array(32).fill(2), 3, '01'.repeat(32), 'app')
  expect(later.name).toBe(sealedEpoch(a!))
  expect(openBody(later, a!)).toEqual(new Uint8Array([1, 2, 3]))
})

it('what a fact declares sealed is opened with all of it, and has the hash of the content itself', async () => {
  const { hash, at, nodes, theirs } = await sealedCopy(large)
  expect(nodes.length).toBeGreaterThan(2)
  expect(await openDeclared(theirs, keyOf, at)).toBe(hash)
  expect(equalBytes((await readBlobDag(theirs, hash))!, large)).toBe(true)
  // Node by node: each says where those lie that it names
  const again = store()
  for (const way = [[hash, at] as const]; way.length > 0;) {
    const [name, place] = way.pop()!, { bytes, partition, below, ...node } = openSealed(named, (await theirs.get(place, 'public'))!)
    expect(node.hash).toBe(name)
    await again.putManyVerified([{ hash: name, bytes, partition }])
    way.push(...below)
  }
  expect(equalBytes((await readBlobDag(again, hash))!, large)).toBe(true)
})

it('no copies are made of more than somebody wants, and none of what lies somewhere', async () => {
  const mine = store(), { hash } = await putBlobDag(mine, large), places = new Map<string, string>(), known = async (at: string) => places.get(at)
  expect(await sealContent(mine, key(2), [hash], known, 100_000)).toBeNull()
  const made = await sealContent(mine, key(1), [hash], known, 2 * large.length)
  for (const [name, at] of made!.places) places.set(name, at)
  // Another key changes nothing about it
  expect(await sealContent(mine, key(2), [hash], known, 0)).toEqual({ places: new Map([[hash, places.get(hash)]]), nodes: [] })
})

it('what is no whole copy means itself, whatever a device has already', async () => {
  const { hash, theirs, nodes } = await sealedCopy(large), other = await sealedCopy(new Uint8Array(3_000_000).fill(1))
  await openDeclared(theirs, keyOf, nodes.at(-1)!.hash)
  const encoded = await theirs.getRaw(hash)
  const seal = async (body: unknown, links: readonly string[], epoch = 2) => theirs.put(sealBody(key(epoch), encodeKernelCbor(body)), links, 'public'), below = nodes.at(-1)!.links
  for (const node of other.nodes) await theirs.put(node.bytes, node.links, 'public')
  // It opens as it should, and in the clear it doesn't lead to what it needs; then each of the others
  expect(await openDeclared(theirs, keyOf, await seal([encoded, below, 'public'], below))).toBe(hash)
  const wrong = [
    await seal([encoded, below, 'public'], []),
    await seal([encoded, other.nodes.at(-1)!.links.slice(0, below.length), 'public'], other.nodes.at(-1)!.links),
    await seal([encoded, below.slice(1), 'public'], below),
    await seal([encoded, below, 'nowhere'], below),
    await seal([new Uint8Array([1, 2, 3]), [], 'public'], []),
    await seal('nothing', []),
    await seal([encoded, below, 'public'], below, 3),
    await theirs.put(new Uint8Array([...hexToBytes(key(2).name), ...new Uint8Array(60)]), [], 'public'),
    await theirs.put(new Uint8Array(0), [], 'public'),
  ]
  for (const [i, id] of wrong.entries()) expect(await openDeclared(theirs, keyOf, id), `${i}`).toBe(id)
  await expect(openDeclared(theirs, keyOf, '77'.repeat(32))).rejects.toThrow('CAS_MISSING_NODE')
})

it('nobody opens a copy made here to look what it names, only one that somebody else made', async () => {
  const { hash, at, nodes, theirs } = await sealedCopy(large), mine = new ContentPlaces(), other = new ContentPlaces()
  const all = await sealContent(theirs, key(2), [hash], async () => at).then(({ places }) => places)
  mine.tell(all, nodes.map(node => node.hash))
  expect([mine.sure(hash), mine.unread(false)]).toEqual([at, []])
  other.tell(all)
  expect(other.unread(false)).toEqual([[hash, at]])
})
