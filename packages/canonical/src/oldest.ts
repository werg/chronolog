/** Where each collection's [`takeOldest`] has got to. */
const walking = new WeakMap<object, Iterator<unknown>>()

/**
 * A Map used as a queue (new keys at the end): takes the oldest entry out and returns it, or `undefined` when there is
 * none. Deleting a key and setting it again makes it the newest. A new `keys().next()` walks past every key deleted from
 * the front since the Map's table was last rebuilt, so a large Map that keeps evicting spends its time there; one kept
 * iterator per Map does not.
 */
export function takeOldest<K, V>(of: Map<K, V>): [key: K, value: V] | undefined {
  if (of.size === 0) return undefined
  let next = walking.get(of)?.next() as IteratorResult<K> | undefined
  // An iterator that reached the end stays there
  if (next === undefined || next.done === true) {
    const keys = of.keys()
    walking.set(of, keys)
    next = keys.next()
  }
  const key = next.value as K
  const value = of.get(key) as V
  of.delete(key)
  return [key, value]
}
