/**
 * The same tree built the slowest and plainest way, straight from the text of docs/STATE_TREE.md, with a library's BLAKE3
 * and no code of this package. The tests and the vectors compare the two.
 */
import { blake3 } from '@noble/hashes/blake3.js'
import * as fc from 'fast-check'
import { encodeValue } from '../value.js'

const text = new TextEncoder()
const cat = (...parts: readonly Uint8Array[]): Uint8Array => Uint8Array.from(parts.flatMap(p => [...p]))
const h = (use: string, ...parts: readonly Uint8Array[]): Uint8Array => blake3(cat(...parts), { key: blake3(text.encode(`chronolog/state-tree/v1/${use}`)) })
const number = (n: number | bigint, size: number): Uint8Array => Uint8Array.from({ length: size }, (_, i) => Number(BigInt(n) >> BigInt(8 * i) & 255n))
const zero = new Uint8Array(32)

/** The two keys of a place in a private state. */
export interface ModelKey { readonly secret: Uint8Array; readonly inside: Uint8Array }
export const modelKey = (...parts: readonly Uint8Array[]): ModelKey => ({ secret: h('secret', ...parts), inside: h('inside', ...parts) })
const under = (k: ModelKey, member: Uint8Array): ModelKey => modelKey(k.inside, member)

export const modelPlace = (key: unknown): Uint8Array => h('key', typeof key === 'string' ? cat(number(1, 1), text.encode(key))
  : key instanceof Uint8Array ? cat(number(2, 1), key) : cat(number(3, 1), number(BigInt.asUintN(64, BigInt(key as number)), 8)))

export const modelTop = (root: Uint8Array, kind: number, count: number): Uint8Array => h('top', root, number(kind, 1), number(count, 8), new Uint8Array(23))

/** The root over `[place, digest]` entries, all in the part where `depth` bits are behind them. */
export function modelMap(entries: readonly (readonly [Uint8Array, Uint8Array])[], depth = 0): Uint8Array {
  if (entries.length === 0) return zero
  if (entries.length === 1) return h('map-leaf', ...entries[0]!)
  const side = (bit: number): Uint8Array => modelMap(entries.filter(([p]) => (p[Math.floor(depth / 8)]! >> (7 - depth % 8) & 1) === bit), depth + 1)
  return h('map-inner', side(0), side(1))
}

export function modelList(items: readonly Uint8Array[]): Uint8Array {
  let size = 1
  while (size < items.length) size *= 2
  let row = Array.from({ length: size }, (_, i) => items[i] ?? zero)
  while (row.length > 1) row = Array.from({ length: row.length / 2 }, (_, i) => h('list-inner', row[2 * i]!, row[2 * i + 1]!))
  return row[0]!
}

/** The digest of a place with this value, all of it written with one key. */
export const modelDigest = (value: unknown, k?: ModelKey): Uint8Array => modelWritten(value, k && [k], () => 0)

/**
 * The same where the state has had several keys: `keys` are those of the place, the oldest first, and `by` says for each path below it which of them the place
 * there was last written with.
 */
export function modelWritten(value: unknown, keys: readonly ModelKey[] | undefined, by: (path: readonly unknown[]) => number, path: readonly unknown[] = []): Uint8Array {
  const digest = content(value, (v, step, member) => modelWritten(v, keys?.map(k => under(k, member)), by, [...path, step]))
  return keys ? h('blind', h('salt', keys[by(path)]!.secret, digest), digest) : digest
}

function content(value: unknown, inner: (value: unknown, step: unknown, member: Uint8Array) => Uint8Array): Uint8Array {
  if (Array.isArray(value)) return modelTop(modelList(value.map((v, i) => inner(v, i, number(i, 8)))), 2, value.length)
  const bytes = typeof value === 'string' ? text.encode(value) : value
  if (bytes instanceof Uint8Array && bytes.length > 4096) {
    const pieces: Uint8Array[] = []
    for (let i = 0; i * 4096 < bytes.length; i++) pieces.push(h('piece', bytes.slice(i * 4096, (i + 1) * 4096)))
    return modelTop(modelList(pieces), typeof value === 'string' ? 3 : 4, bytes.length)
  }
  if (typeof value === 'object' && value !== null && !(value instanceof Uint8Array)) {
    const entries = (value instanceof Map ? [...value as Map<unknown, unknown>] : Object.entries(value).filter(([, v]) => v !== undefined))
      .map(([key, v]) => { const place = modelPlace(key); return [place, inner(v, key, place)] as const })
    return modelTop(modelMap(entries), 1, entries.length)
  }
  return h('value', encodeValue(value))
}

/** Values of every kind the kernel knows, small keys so that two of them often share some. */
export const anyValue = fc.letrec<{ value: unknown }>(tie => ({
  value: fc.oneof({ maxDepth: 4, depthIdentifier: 'v' },
    fc.constantFrom<unknown>(null, true, false, 0, 1, -1, 2 ** 40, 1.5, -0, 1e300, 12345678901234567890n, '', 'a', 'é', '1', 'x'.repeat(4096), 'x'.repeat(4097), 'é'.repeat(3000)),
    fc.uint8Array({ maxLength: 40 }), fc.string(),
    fc.array(tie('value'), { maxLength: 6 }),
    fc.dictionary(fc.constantFrom('a', 'b', 'c', 'a/b', '1', '', '__proto__x', 'é'), tie('value'), { maxKeys: 6 }),
    fc.uniqueArray(fc.tuple(fc.oneof(fc.integer(), fc.string({ maxLength: 2 })), tie('value')), { maxLength: 4, selector: ([k]) => k }).map(e => new Map(e))),
})).value
