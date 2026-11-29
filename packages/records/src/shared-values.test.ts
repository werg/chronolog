import { describe, expect, it } from 'vitest'
import { encodeCanonicalCbor, hexToBytes } from '@chronolog/canonical'
import { MemoryBytesStore } from './bytes-store.js'
import { ContentAddressedStore } from './cas.js'
import {
  isSharedRef,
  lookupSharedMap,
  lookupSharedPath,
  putSharedMap,
  putSharedValue,
  readSharedMap,
  readSharedValue,
  sharedRef,
  SharedValueMissingDependencyError,
  updateSharedMap,
  validateSharedValue,
  type SharedJsonValue,
  type SharedValueInput,
} from './shared-values.js'

const hashOf = (ref: string) => ref.slice(11)
function setup() {
  const store = new MemoryBytesStore()
  return { store, cas: new ContentAddressedStore({ store }) }
}

describe('canonical shared JSON values', () => {
  it('stages selected shared writes and path updates without changing concurrent ordinary durability', async () => {
    const { cas, store } = setup()
    const batch = cas.beginBatch()
    const root = await putSharedMap(cas, { a: 1 }, 'private', { staged: true })
    const updated = await updateSharedMap(cas, root, { b: 2 }, 'private', { staged: true })
    expect(await store.keys('cas/')).toEqual([])
    expect(await readSharedValue(cas, updated, 'private')).toEqual({ a: 1, b: 2 })
    const ordinary = await putSharedValue(cas, { durable: true }, 'public')
    const reader = new ContentAddressedStore({ store })
    expect(await readSharedValue(reader, ordinary, 'public')).toEqual({ durable: true })
    await expect(readSharedValue(reader, updated)).rejects.toBeInstanceOf(SharedValueMissingDependencyError)
    await cas.flushBatch(batch, { keepHashes: await cas.reachable([hashOf(updated)]) })
    expect(await readSharedValue(reader, updated, 'private')).toEqual({ a: 1, b: 2 })
    expect(updated).toBe(await putSharedValue(reader, { a: 1, b: 2 }, 'private'))
  })

  it('gives inline values and typed holes the same root, including primitive and nested array holes', async () => {
    const { cas } = setup()
    const subtree = { title: 'A branch', rows: [1, true, null, { value: 1.5 }] }
    const subtreeRef = await putSharedValue(cas, subtree, 'public')
    const titleRef = await putSharedValue(cas, subtree.title, 'public')
    const rowsRef = await putSharedValue(cas, subtree.rows, 'public')
    expect(await putSharedValue(cas, { title: sharedRef(titleRef), rows: sharedRef(rowsRef) }, 'public')).toBe(subtreeRef)
    const whole = { left: subtree, right: [subtree, 'unchanged'] }
    const inline = await putSharedValue(cas, whole, 'public')
    const holes = await putSharedValue(cas, { right: [sharedRef(subtreeRef), 'unchanged'], left: sharedRef(subtreeRef) }, 'public')
    expect(holes).toBe(inline)
    expect(await putSharedValue(cas, sharedRef(inline), 'public')).toBe(inline)
    expect(await readSharedValue(cas, holes, 'public')).toEqual(whole)
    expect(await putSharedValue(cas, -0, 'public')).toBe(await putSharedValue(cas, 0, 'public'))
  })

  it('never treats ordinary strings or JSON objects as references and safely preserves reserved keys', async () => {
    const { cas } = setup()
    const ref = await putSharedValue(cas, 'secret', 'public')
    const hole = sharedRef(ref)
    expect(isSharedRef(hole)).toBe(true)
    expect(Object.isFrozen(hole)).toBe(true)
    expect(isSharedRef({ ref })).toBe(false)
    const literal = JSON.parse(`{"__proto__":{"polluted":true},"ref":"${ref}","constructor":42}`) as SharedJsonValue
    const root = await putSharedValue(cas, literal, 'public')
    const read = await readSharedValue<Record<string, SharedJsonValue>>(cas, root, 'public')
    expect(read).toEqual(literal)
    expect(Object.hasOwn(read, '__proto__')).toBe(true)
    expect(Object.getPrototypeOf(read)).toBe(Object.prototype)
    expect(await putSharedValue(cas, { ref }, 'public')).not.toBe(await putSharedValue(cas, hole, 'public'))
    expect(await readSharedValue(cas, await putSharedValue(cas, ref, 'public'), 'public')).toBe(ref)
  })

  it('chunks long UTF-8 strings deterministically and preserves references across chunk boundaries', async () => {
    const { cas } = setup()
    const value = `${'a'.repeat(65_535)}🌳${'b'.repeat(65_536)}🦑`
    const ref = await putSharedValue(cas, value, 'public')
    expect(await readSharedValue(cas, ref, 'public')).toBe(value)
    const inline = await putSharedValue(cas, [value, value], 'public')
    expect(await putSharedValue(cas, [sharedRef(ref), sharedRef(ref)], 'public')).toBe(inline)
  })

  it('isolates private references and reports missing dependencies without exposing their content', async () => {
    const { cas } = setup()
    const secret = await putSharedValue(cas, { secret: 42 }, 'private')
    await expect(putSharedValue(cas, { leak: sharedRef(secret) }, 'public')).rejects.toBeInstanceOf(SharedValueMissingDependencyError)
    await expect(readSharedValue(cas, secret, 'public')).rejects.toMatchObject({ hash: hashOf(secret), partition: 'public' })
    const publicValue = await putSharedValue(cas, 'public', 'public')
    const mixed = await putSharedValue(cas, { publicValue: sharedRef(publicValue), secret: sharedRef(secret) }, 'private')
    expect(await readSharedValue(cas, mixed)).toEqual({ publicValue: 'public', secret: { secret: 42 } })
    await expect(readSharedValue(cas, 'aa'.repeat(32))).rejects.toMatchObject({ code: 'SHARED_VALUE_MISSING_DEPENDENCY' })
  })

  it('rejects cycles, accessors, sparse arrays, non-JSON values and resource-limit violations', async () => {
    const { cas } = setup()
    const cyclic: Record<string, unknown> = {}
    cyclic.self = cyclic
    await expect(putSharedValue(cas, cyclic as SharedValueInput)).rejects.toThrow('SHARED_VALUE_CYCLE')
    await expect(putSharedValue(cas, { get value(): number { throw new Error('must not run') } })).rejects.toThrow('SHARED_VALUE_INPUT_INVALID')
    for (const value of [NaN, Infinity, new Date(), new Uint8Array(3), [undefined], new Array(3)]) {
      await expect(putSharedValue(cas, value as SharedValueInput)).rejects.toThrow('SHARED_VALUE_INPUT_INVALID')
    }
    await expect(putSharedValue(cas, { a: 1, b: 2 }, 'public', { maxEntries: 1 })).rejects.toThrow('SHARED_VALUE_ENTRIES_EXCEEDED')
    await expect(putSharedValue(cas, { a: { b: { c: 1 } } }, 'public', { maxDepth: 2 })).rejects.toThrow('SHARED_VALUE_DEPTH_EXCEEDED')
    const root = await putSharedValue(cas, { a: [1, 2, 3], b: 'text' }, 'public')
    await expect(readSharedValue(cas, root, 'public', { maxNodes: 3 })).rejects.toThrow('SHARED_VALUE_NODES_EXCEEDED')
    await expect(readSharedValue(cas, root, 'public', { maxBytes: 32 })).rejects.toThrow('SHARED_VALUE_BYTES_EXCEEDED')
    await expect(putSharedValue(cas, sharedRef(root), 'public', { maxNodes: 3 })).rejects.toThrow('SHARED_VALUE_NODES_EXCEEDED')
  })

  it('rejects untyped CAS nodes, omitted explicit links and noncanonical scalar encodings', async () => {
    const { cas } = setup()
    const opaque = await cas.put(new TextEncoder().encode('not a shared value'), [], 'public')
    await expect(putSharedValue(cas, sharedRef(opaque), 'public')).rejects.toThrow()
    const number = await cas.put(encodeCanonicalCbor(['chronolog-shared/v2', 'number', '01']), [], 'public')
    await expect(readSharedValue(cas, number, 'public')).rejects.toThrow('SHARED_VALUE_NODE_INVALID')
    const child = await putSharedValue(cas, { a: 1 }, 'public')
    const invalid = await cas.put(encodeCanonicalCbor(['chronolog-shared/v2', 'object', 1n, hexToBytes(hashOf(child))]), [], 'public')
    await expect(readSharedValue(cas, invalid, 'public')).rejects.toThrow('SHARED_VALUE_LINKS_INVALID')
    const wrongType = await cas.put(encodeCanonicalCbor(['chronolog-shared/v2', 'object', 1n, hexToBytes(hashOf(child))]), [hashOf(child)], 'public')
    await expect(readSharedValue(cas, wrongType, 'public')).rejects.toThrow('SHARED_VALUE_TRIE_INVALID')
  })
})

describe('persistent shared maps and lazy paths', () => {
  it('has one root for every insertion order, deletion and reference placement', async () => {
    const { cas } = setup()
    const entries = Array.from({ length: 80 }, (_, n) => [`operation-${n}`, { n, values: [n % 4, 'shared'] }] as const)
    const full = await putSharedMap(cas, Object.fromEntries(entries), 'public')
    let root = await putSharedMap(cas, {}, 'public')
    for (const [key, value] of [...entries].reverse()) root = await updateSharedMap(cas, root, { [key]: value }, 'public')
    expect(root).toBe(full)
    const selected = await lookupSharedMap(cas, root, 'operation-35', 'public')
    expect(selected).toBeDefined()
    expect(await updateSharedMap(cas, root, { 'operation-35': selected }, 'public')).toBe(root)
    root = await updateSharedMap(cas, root, { 'operation-35': undefined, missing: undefined }, 'public')
    expect(await lookupSharedMap(cas, root, 'operation-35', 'public')).toBeUndefined()
    expect(root).toBe(await putSharedMap(cas, Object.fromEntries(entries.filter(([key]) => key !== 'operation-35')), 'public'))
    expect(await updateSharedMap(cas, root, { 'operation-35': selected! }, 'public')).toBe(full)
    expect(await readSharedMap(cas, full, 'public')).toEqual(Object.fromEntries(entries))
  })

  it('rewrites only one bounded trie path when a large operation map changes', async () => {
    const { store, cas } = setup()
    const values = Object.fromEntries(Array.from({ length: 1024 }, (_, n) => [n.toString(16).padStart(64, '0'), { signed: `signed-operation-${n}`, timestamp: n }]))
    const full = await putSharedMap(cas, values, 'public')
    const unchangedKey = 'a'.repeat(64), changedKey = 'b'.repeat(64)
    const before = (await store.keys('cas/pub/')).length
    const updated = await updateSharedMap(cas, full, { [changedKey]: { signed: 'new operation', timestamp: 1024 } }, 'public')
    const writes = (await store.keys('cas/pub/')).length - before
    expect(writes).toBeLessThan(32)
    expect(updated).toBe(await putSharedMap(cas, { ...values, [changedKey]: { signed: 'new operation', timestamp: 1024 } }, 'public'))
    expect(await lookupSharedMap(cas, updated, unchangedKey, 'public')).toBeUndefined()
    const key = Object.keys(values)[500]!
    expect(await lookupSharedMap(cas, updated, key, 'public')).toEqual(await lookupSharedMap(cas, full, key, 'public'))
  })

  it('looks up nested paths without fetching unrelated missing values and retains exact GC links', async () => {
    const { store, cas } = setup()
    const root = await putSharedValue(cas, { available: { rows: ['one', { text: 'two' }] }, missing: { secret: 'elsewhere' } }, 'public')
    const removed = await lookupSharedMap(cas, root, 'missing', 'public')
    expect(removed).toBeDefined()
    await store.delete(`cas/pub/${hashOf(removed!.ref)}`)
    const partial = new ContentAddressedStore({ store })
    const found = await lookupSharedPath(partial, root, ['available', 'rows', 1, 'text'], 'public')
    expect(await readSharedValue(partial, found!.ref, 'public')).toBe('two')
    expect(await lookupSharedPath(partial, root, ['available', 'rows', 100], 'public')).toBeUndefined()
    await expect(validateSharedValue(partial, root, 'public')).rejects.toMatchObject({ hash: hashOf(removed!.ref) })
    const reachable = await cas.reachable([hashOf(root)])
    expect(reachable.has(hashOf(found!.ref))).toBe(true)
  })

  it('collapses deleted paths to the canonical empty root and stores null independently of deletion', async () => {
    const { cas } = setup()
    const empty = await putSharedMap(cas, {}, 'public')
    let root = await updateSharedMap(cas, empty, { one: 1, two: 2, nil: null }, 'public')
    const nil = await lookupSharedMap(cas, root, 'nil', 'public')
    expect(await readSharedValue(cas, nil!.ref, 'public')).toBeNull()
    root = await updateSharedMap(cas, root, { one: undefined, two: undefined, nil: undefined }, 'public')
    expect(root).toBe(empty)
    expect(await readSharedMap(cas, root, 'public')).toEqual({})
  })
})
