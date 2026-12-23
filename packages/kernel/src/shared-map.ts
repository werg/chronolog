import { perfCount } from '@chronolog/canonical'

/** A node of a tree balanced by size; never changed once made, so any number of maps can share it. */
interface Node<V> { readonly key: string; readonly value: V; readonly left: Node<V> | null; readonly right: Node<V> | null; readonly size: number }

const sizeOf = (n: Node<unknown> | null): number => n === null ? 0 : n.size
const make = <V>(key: string, value: V, left: Node<V> | null, right: Node<V> | null): Node<V> => ({ key, value, left, right, size: sizeOf(left) + sizeOf(right) + 1 })

/** `make`, turned once or twice where one side is more than three times the other (Hirai and Yamamoto, "Balancing weight-balanced trees"). */
function balance<V>(key: string, value: V, left: Node<V> | null, right: Node<V> | null): Node<V> {
  const l = sizeOf(left) + 1, r = sizeOf(right) + 1
  if (r > 3 * l) {
    const { key: k, value: v, left: rl, right: rr } = right!
    if (sizeOf(rl) + 1 < 2 * (sizeOf(rr) + 1)) return make(k, v, make(key, value, left, rl), rr)
    return make(rl!.key, rl!.value, make(key, value, left, rl!.left), make(k, v, rl!.right, rr))
  }
  if (l > 3 * r) {
    const { key: k, value: v, left: ll, right: lr } = left!
    if (sizeOf(lr) + 1 < 2 * (sizeOf(ll) + 1)) return make(k, v, ll, make(key, value, lr, right))
    return make(lr!.key, lr!.value, make(k, v, ll, lr!.left), make(key, value, lr!.right, right))
  }
  return make(key, value, left, right)
}

function put<V>(n: Node<V> | null, key: string, value: V): Node<V> {
  if (n === null) return make(key, value, null, null)
  if (key === n.key) return value === n.value ? n : make(key, value, n.left, n.right)
  if (key < n.key) { const left = put(n.left, key, value); return left === n.left ? n : balance(n.key, n.value, left, n.right) }
  const right = put(n.right, key, value)
  return right === n.right ? n : balance(n.key, n.value, n.left, right)
}

function first<V>(n: Node<V>): Node<V> { while (n.left !== null) n = n.left; return n }

function remove<V>(n: Node<V> | null, key: string): Node<V> | null {
  if (n === null) return null
  if (key < n.key) { const left = remove(n.left, key); return left === n.left ? n : balance(n.key, n.value, left, n.right) }
  if (key > n.key) { const right = remove(n.right, key); return right === n.right ? n : balance(n.key, n.value, n.left, right) }
  if (n.left === null) return n.right
  if (n.right === null) return n.left
  const next = first(n.right)
  return balance(next.key, next.value, n.left, remove(n.right, next.key))
}

/** What stands before and after `key`, and its node: for a look at both, not kept, so not balanced. */
function split<V>(n: Node<V> | null, key: string): readonly [Node<V> | null, Node<V> | null, Node<V> | null] {
  if (n === null) return [null, null, null]
  if (key === n.key) return [n.left, n, n.right]
  if (key < n.key) { const [before, at, after] = split(n.left, key); return [before, at, make(n.key, n.value, after, n.right)] }
  const [before, at, after] = split(n.right, key)
  return [make(n.key, n.value, n.left, before), at, after]
}

/** The keys whose value differs, in order; what both share is not gone into. */
function* differences<V>(then: Node<V> | null, now: Node<V> | null): Generator<string, undefined> {
  if (then === now) return undefined
  const at = now ?? then!
  const [before, was, after] = now === null ? [at.left, at, at.right] as const : split(then, at.key)
  yield* differences(before, now === null ? null : now.left)
  if (now === null || was === null || was.value !== now.value) yield at.key
  yield* differences(after, now === null ? null : now.right)
  return undefined
}

/**
 * A map by text whose copy costs nothing, whatever it holds: a copy shares the tree, and a change
 * makes the few nodes on its way anew. Entries come in the order of their keys (by UTF-16 units),
 * and no choice of keys makes it slow. What walks over all entries is counted
 * (`kernel.shared-map.visited`): work for one fact must not.
 */
export class SharedMap<V> implements ReadonlyMap<string, V> {
  #root: Node<V> | null = null

  constructor(entries: Iterable<readonly [string, V]> = []) {
    if (entries instanceof SharedMap) this.#root = (entries as SharedMap<V>).#root
    else for (const [key, value] of entries) this.set(key, value)
  }

  /** A copy that later changes of this one do not reach, and the other way round. */
  copy(): SharedMap<V> { return new SharedMap(this) }

  get size(): number { return sizeOf(this.#root) }

  #find(key: string): Node<V> | null {
    let n = this.#root
    while (n !== null && n.key !== key) n = key < n.key ? n.left : n.right
    return n
  }

  get(key: string): V | undefined { return this.#find(key)?.value }
  has(key: string): boolean { return this.#find(key) !== null }
  set(key: string, value: V): this { this.#root = put(this.#root, key, value); return this }
  delete(key: string): boolean {
    const root = remove(this.#root, key)
    if (root === this.#root) return false
    this.#root = root
    return true
  }
  clear(): void { this.#root = null }

  /** The keys added, removed or given another value (`===`) since `then`, in order: work for what changed, where one began as a copy of the other. */
  *changedSince(then: SharedMap<V>): Generator<string, undefined> {
    for (const key of differences(then.#root, this.#root)) { perfCount('kernel.shared-map.visited'); yield key }
    return undefined
  }

  /** The keys that begin with `prefix`, in order: work for those alone. */
  *keysWith(prefix: string): Generator<string, undefined> {
    const above: Node<V>[] = []
    for (let n = this.#root; n !== null; n = n.key < prefix ? n.right : n.left) if (n.key >= prefix) above.push(n)
    while (above.length > 0) {
      const next = above.pop()!
      if (!next.key.startsWith(prefix)) return undefined
      perfCount('kernel.shared-map.visited')
      yield next.key
      for (let n = next.right; n !== null; n = n.left) above.push(n)
    }
    return undefined
  }

  /** The entries as they are when the walk begins. */
  *#nodes(): Generator<Node<V>, undefined> {
    const above: Node<V>[] = []
    let n = this.#root, visited = 0
    try {
      while (n !== null || above.length > 0) {
        while (n !== null) { above.push(n); n = n.left }
        const next = above.pop()!
        visited++
        yield next
        n = next.right
      }
    } finally { perfCount('kernel.shared-map.visited', visited) }
    return undefined
  }

  *keys(): Generator<string, undefined> { for (const n of this.#nodes()) yield n.key; return undefined }
  *values(): Generator<V, undefined> { for (const n of this.#nodes()) yield n.value; return undefined }
  *entries(): Generator<[string, V], undefined> { for (const n of this.#nodes()) yield [n.key, n.value]; return undefined }
  [Symbol.iterator](): Generator<[string, V], undefined> { return this.entries() }
  forEach(fn: (value: V, key: string, map: ReadonlyMap<string, V>) => void, receiver?: unknown): void {
    for (const n of this.#nodes()) fn.call(receiver, n.value, n.key, this)
  }
}

/** A set of texts, shared like `SharedMap`. */
export class SharedSet implements ReadonlySet<string> {
  readonly #map: SharedMap<true>

  constructor(values: Iterable<string> = []) {
    this.#map = values instanceof SharedSet ? values.#map.copy() : new SharedMap<true>()
    if (!(values instanceof SharedSet)) for (const value of values) this.add(value)
  }

  copy(): SharedSet { return new SharedSet(this) }
  get size(): number { return this.#map.size }
  has(value: string): boolean { return this.#map.has(value) }
  add(value: string): this { this.#map.set(value, true); return this }
  delete(value: string): boolean { return this.#map.delete(value) }
  clear(): void { this.#map.clear() }
  /** The values added or removed since `then` (`SharedMap.changedSince`). */
  changedSince(then: SharedSet): Generator<string, undefined> { return this.#map.changedSince(then.#map) }
  /** The values that begin with `prefix`, in order. */
  with(prefix: string): Generator<string, undefined> { return this.#map.keysWith(prefix) }
  keys(): Generator<string, undefined> { return this.#map.keys() }
  values(): Generator<string, undefined> { return this.#map.keys() }
  *entries(): Generator<[string, string], undefined> { for (const key of this.#map.keys()) yield [key, key]; return undefined }
  [Symbol.iterator](): Generator<string, undefined> { return this.#map.keys() }
  forEach(fn: (value: string, key: string, set: ReadonlySet<string>) => void, receiver?: unknown): void {
    for (const key of this.#map.keys()) fn.call(receiver, key, key, this)
  }
}
