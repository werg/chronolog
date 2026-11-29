import { describe, expect, it } from 'vitest'
import { assertCanonicalCbor, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes, type CborValue } from '@chronolog/canonical'
import { MemoryBytesStore } from './bytes-store.js'
import { ContentAddressedStore } from './cas.js'
import {
  lookupSharedMap, putSharedMap, putSharedValue, readSharedMap, readSharedMapEntries, readSharedValue,
  sharedMapSize, updateSharedMap, validateSharedValue,
} from './shared-values.js'

const hashOf = (ref: string) => ref.slice(11)
const FORMAT = 'chronolog-shared/v2'
const setup = () => {
  const store = new MemoryBytesStore()
  return { store, cas: new ContentAddressedStore({ store }) }
}

describe('canonical bounded shared-map leaves', () => {
  it.each([15, 16, 17, 31, 32, 33])('preserves one root across split/collapse and insertion order at %i entries', async size => {
    const { cas } = setup()
    const pairs = Array.from({ length: size }, (_, index) => [`key-${index}`, { value: index }] as const)
    const expected = Object.fromEntries(pairs)
    const full = await putSharedMap(cas, expected, 'public')
    let incremental = await putSharedMap(cas, {}, 'public')
    // A different key order at every boundary exercises both sides of the compressed trie.
    const order = [...pairs.filter((_, i) => i % 2 === 0).reverse(), ...pairs.filter((_, i) => i % 2 !== 0)]
    for (const [key, value] of order) incremental = await updateSharedMap(cas, incremental, { [key]: value }, 'public')
    expect(incremental).toBe(full)
    const retained = { ...expected }
    for (const [key] of order) {
      delete retained[key]
      incremental = await updateSharedMap(cas, incremental, { [key]: undefined }, 'public')
      expect(incremental).toBe(await putSharedMap(cas, retained, 'public'))
    }
    expect(await readSharedMap(cas, full, 'public')).toEqual(expected)
  })

  it('keeps a small object in one index page without hydrating its other values', async () => {
    const { store, cas } = setup()
    const values = Object.fromEntries(Array.from({ length: 16 }, (_, n) => [`receipt-${n}`, { payload: `value-${n}` }]))
    const root = await putSharedMap(cas, values, 'public')
    const rootNode = (await cas.get(hashOf(root), 'public'))!
    const leaf = (await cas.get(rootNode.links[0]!, 'public'))!
    const decoded = assertCanonicalCbor(leaf.bytes, DEFAULT_DECODE_LIMITS)
    expect(Array.isArray(decoded) && decoded[0] === FORMAT && decoded[1] === 'leaf').toBe(true)
    const entries = await readSharedMapEntries(cas, root, 'public')
    const chosenKey = 'receipt-7'
    for (const [key, value] of entries) if (key !== chosenKey) await store.delete(`cas/pub/${hashOf(value.ref)}`)
    const partial = new ContentAddressedStore({ store })
    expect(await sharedMapSize(partial, root, 'public')).toBe(16)
    const chosen = (await lookupSharedMap(partial, root, chosenKey, 'public'))!
    expect(await readSharedValue(partial, chosen.ref, 'public')).toEqual(values[chosenKey])
    expect(await lookupSharedMap(partial, root, 'absent', 'public')).toBeUndefined()
    await expect(validateSharedValue(partial, root, 'public')).rejects.toMatchObject({ code: 'SHARED_VALUE_MISSING_DEPENDENCY' })
    const changed = { payload: 'new local value' }
    const updated = await updateSharedMap(partial, root, { [chosenKey]: changed }, 'public')
    expect(updated).toBe(await putSharedMap(cas, { ...values, [chosenKey]: changed }, 'public'))
  })

  it('enforces member limits when an update grows a leaf without splitting it', async () => {
    const { cas } = setup()
    const root = await putSharedMap(cas, { a: 1, b: 2 }, 'public')
    await expect(updateSharedMap(cas, root, { c: 3 }, 'public', { maxEntries: 2 }))
      .rejects.toThrow('SHARED_VALUE_ENTRIES_EXCEEDED')
    expect(await readSharedMap(cas, root, 'public')).toEqual({ a: 1, b: 2 })
    expect(await readSharedMap(cas, await updateSharedMap(cas, root, { a: 3 }, 'public', { maxEntries: 2 }), 'public'))
      .toEqual({ a: 3, b: 2 })
  })

  it('rejects noncanonical leaf order, duplicates, oversized leaves and unnecessary branches', async () => {
    const { cas } = setup()
    const value = await putSharedValue(cas, true, 'public')
    const hash = hashOf(value)
    const entries = (keys: string[]) => keys.map(key => [key, hexToBytes(hash)])
    const rootFor = async (fields: readonly CborValue[], size: number, links: readonly string[]) => {
      const index = await cas.put(encodeCanonicalCbor([FORMAT, ...fields]), links, 'public')
      return cas.put(encodeCanonicalCbor([FORMAT, 'object', BigInt(size), hexToBytes(index)]), [index], 'public')
    }
    for (const keys of [['b', 'a'], ['a', 'a'], Array.from({ length: 17 }, (_, n) => `key-${String(n).padStart(2, '0')}`)]) {
      const root = await rootFor(['leaf', entries(keys)], keys.length, [hash])
      await expect(readSharedMap(cas, root, 'public')).rejects.toThrow('SHARED_VALUE_NODE_INVALID')
    }
    const missingLinks = await rootFor(['leaf', entries(['a'])], 1, [])
    await expect(readSharedMap(cas, missingLinks, 'public')).rejects.toThrow('SHARED_VALUE_LINKS_INVALID')
    const other = hashOf(await putSharedValue(cas, false, 'public'))
    const unnecessary = await rootFor(['branch', '', 16n, hexToBytes(hash), hexToBytes(other)], 16, [hash, other])
    await expect(readSharedMap(cas, unnecessary, 'public')).rejects.toThrow('SHARED_VALUE_NODE_INVALID')
    const obsolete = await cas.put(encodeCanonicalCbor(['chronolog-shared/v1', 'boolean', true]), [], 'public')
    await expect(readSharedValue(cas, obsolete, 'public')).rejects.toThrow('SHARED_VALUE_NODE_INVALID')
  })

  it('validates actual subtree sizes instead of trusting a forged branch count', async () => {
    const { cas } = setup()
    const root = await putSharedMap(cas, Object.fromEntries(Array.from({ length: 17 }, (_, n) => [`item-${n}`, n])), 'public')
    const rootNode = (await cas.get(hashOf(root), 'public'))!
    const branch = (await cas.get(rootNode.links[0]!, 'public'))!
    const fields = assertCanonicalCbor(branch.bytes, DEFAULT_DECODE_LIMITS)
    if (!Array.isArray(fields) || fields[1] !== 'branch') throw new Error('expected a branch')
    const badBranch = await cas.put(encodeCanonicalCbor([...fields.slice(0, 3), 18n, ...fields.slice(4)]), branch.links, 'public')
    const badRoot = await cas.put(encodeCanonicalCbor([FORMAT, 'object', 18n, hexToBytes(badBranch)]), [badBranch], 'public')
    await expect(readSharedMap(cas, badRoot, 'public')).rejects.toThrow('SHARED_VALUE_TRIE_INVALID')
    await expect(updateSharedMap(cas, badRoot, { 'item-0': undefined }, 'public')).rejects.toThrow('SHARED_VALUE_TRIE_INVALID')
  })
})
