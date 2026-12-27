/**
 * Maps and sets that are cheap to copy: a copy shares what it was made from and keeps only its own
 * changes, so a fact that changes one member of a large log does not copy them all. A map that has
 * been copied is no longer changed. They read, write and iterate exactly as `Map` and `Set` do, the
 * order included, since what is made from it is hashed.
 *
 * Whoever derives something from a map looks only at the keys a copy changed (`keysChanged`). To store one or send it to a worker, make a plain one of it (`new Map(layered)`):
 * a structured clone sees the inside of the plain class, which is empty here.
 */

/** Changes a copy carries along before it is made whole: at most about the square root of the size, so neither gets long. */
const carried = (size: number): number => 32 + 2 * Math.ceil(Math.sqrt(size))

/** The entries of a layered map or set (a set's values are `true`). */
class Layers<K, V> {
  /** Shared, and never changed again. */
  #base: ReadonlyMap<K, V>
  /** Keys of the base with another value now, and those that are gone from their place. */
  #replaced: Map<K, V>
  #gone: Set<K>
  /** What came after the base. */
  #added: Map<K, V>
  readonly changed = new Set<K>()
  /** What this was copied from, by its name only, so that no copy keeps an earlier one alive. */
  readonly from: object | undefined
  /** Another one after each change: a copy knows only what differs from what it was made from. */
  name = {}

  constructor(base: ReadonlyMap<K, V>, replaced = new Map<K, V>(), gone = new Set<K>(), added = new Map<K, V>(), from?: object) {
    this.from = from
    this.#base = base
    this.#replaced = replaced
    this.#gone = gone
    this.#added = added
  }

  copy(): Layers<K, V> {
    const own = this.#replaced.size + this.#gone.size + this.#added.size
    if (own > carried(this.#base.size)) return new Layers(new Map(this.entries()), undefined, undefined, undefined, this.name)
    return new Layers(this.#base, new Map(this.#replaced), new Set(this.#gone), new Map(this.#added), this.name)
  }

  get size(): number { return this.#base.size - this.#gone.size + this.#added.size }
  #inBase(key: K): boolean { return this.#base.has(key) && !this.#gone.has(key) }
  has(key: K): boolean { return this.#added.has(key) || this.#inBase(key) }
  get(key: K): V | undefined {
    if (this.#added.has(key)) return this.#added.get(key)
    if (this.#gone.has(key)) return undefined
    return this.#replaced.has(key) ? this.#replaced.get(key) : this.#base.get(key)
  }

  #change(key: K): void {
    this.changed.add(key)
    this.name = {}
  }

  set(key: K, value: V): void {
    this.#change(key)
    if (this.#inBase(key)) this.#replaced.set(key, value)
    else this.#added.set(key, value)
  }

  delete(key: K): boolean {
    if (!this.has(key)) return false
    this.#change(key)
    if (!this.#added.delete(key)) {
      this.#gone.add(key)
      this.#replaced.delete(key)
    }
    return true
  }

  clear(): void {
    for (const [key] of this.entries()) this.#change(key)
    this.#base = new Map()
    this.#replaced = new Map()
    this.#gone = new Set()
    this.#added = new Map()
  }

  *entries(): Generator<[K, V], undefined> {
    for (const [key, value] of this.#base) {
      if (!this.#gone.has(key)) yield [key, this.#replaced.has(key) ? this.#replaced.get(key)! : value]
    }
    yield* this.#added
  }
}

const LAYERS = Symbol('layers')

export class LayeredMap<K, V> extends Map<K, V> {
  [LAYERS]: Layers<K, V>

  constructor(from: Iterable<readonly [K, V]> = []) {
    super()
    this[LAYERS] = from instanceof LayeredMap ? (from as LayeredMap<K, V>)[LAYERS].copy() : new Layers(new Map(from))
  }

  override get size(): number { return (this[LAYERS] as Layers<K, V> | undefined)?.size ?? 0 }
  override has(key: K): boolean { return this[LAYERS].has(key) }
  override get(key: K): V | undefined { return this[LAYERS].get(key) }
  override set(key: K, value: V): this { this[LAYERS].set(key, value); return this }
  override delete(key: K): boolean { return this[LAYERS].delete(key) }
  override clear(): void { this[LAYERS].clear() }
  override entries(): MapIterator<[K, V]> { return this[LAYERS].entries() as MapIterator<[K, V]> }
  override [Symbol.iterator](): MapIterator<[K, V]> { return this.entries() }
  override *keys(): MapIterator<K> { for (const [key] of this[LAYERS].entries()) yield key }
  override *values(): MapIterator<V> { for (const [, value] of this[LAYERS].entries()) yield value }
  override forEach(callback: (value: V, key: K, map: Map<K, V>) => void, thisArg?: unknown): void {
    for (const [key, value] of this[LAYERS].entries()) callback.call(thisArg, value, key, this)
  }
}

export class LayeredSet<T> extends Set<T> {
  [LAYERS]: Layers<T, true>

  constructor(from: Iterable<T> = []) {
    super()
    if (from instanceof LayeredSet) this[LAYERS] = (from as LayeredSet<T>)[LAYERS].copy()
    else {
      const base = new Map<T, true>()
      for (const value of from) base.set(value, true)
      this[LAYERS] = new Layers(base)
    }
  }

  override get size(): number { return (this[LAYERS] as Layers<T, true> | undefined)?.size ?? 0 }
  override has(value: T): boolean { return this[LAYERS].has(value) }
  override add(value: T): this { if (!this.has(value)) this[LAYERS].set(value, true); return this }
  override delete(value: T): boolean { return this[LAYERS].delete(value) }
  override clear(): void { this[LAYERS].clear() }
  override *values(): SetIterator<T> { for (const [value] of this[LAYERS].entries()) yield value }
  override keys(): SetIterator<T> { return this.values() }
  override [Symbol.iterator](): SetIterator<T> { return this.values() }
  override *entries(): SetIterator<[T, T]> { for (const value of this.values()) yield [value, value] }
  override forEach(callback: (value: T, again: T, set: Set<T>) => void, thisArg?: unknown): void {
    for (const value of this.values()) callback.call(thisArg, value, value, this)
  }
}

type Keyed<K> = ReadonlyMap<K, unknown> | ReadonlySet<K>
const layersOf = <K>(of: Keyed<K>): Layers<K, unknown> | undefined =>
  (of instanceof LayeredMap || of instanceof LayeredSet ? (of as { [LAYERS]: Layers<K, unknown> })[LAYERS] : undefined)

/** The keys that may differ between two maps or sets: where `now` was copied from `was`, only those changed since, else all of both. */
export function keysChanged<K>(was: Keyed<K> | undefined, now: Keyed<K> | undefined): Iterable<K> {
  if (was === now) return []
  const [a, b] = [was && layersOf(was), now && layersOf(now)]
  if (a !== undefined && a.name === b?.name) return []
  if (a !== undefined && b !== undefined && b.from === a.name) return b.changed
  return new Set([...(was?.keys() ?? []), ...(now?.keys() ?? [])])
}

/** What names a map's or a set's content as it is now (`sameLayers`); a plain one's is not looked into. */
export const layersNow = (of: Keyed<string>): unknown => layersOf(of)?.name ?? of
/** Whether `of` still has the content it had when `then` was taken (`layersNow`). */
export const sameLayers = (of: Keyed<string>, then: unknown): boolean => layersNow(of) === then
