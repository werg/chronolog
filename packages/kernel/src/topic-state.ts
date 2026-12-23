import { SharedMap } from './shared-map.js'

/** A value that is still in storage: a topic's state or its results, where a domain was opened without them. Cloned cuts share a single load. */
export class TopicPage<T = unknown> {
  #value?: { readonly data: T }
  #pending?: Promise<void> | undefined

  /** `load` answers for its value: what it gives is what stands under the domain's root. */
  constructor(readonly name: string, private readonly load: () => Promise<T>) {}
  get resident(): boolean { return this.#value !== undefined }
  read(): T {
    if (!this.#value) throw new TopicPageMiss(this)
    return this.#value.data
  }
  async hydrate(): Promise<void> {
    if (this.#value) return
    return this.#pending ??= this.load().then(data => { this.#value = { data } }).finally(() => { this.#pending = undefined })
  }
}

export class TopicPageMiss extends Error {
  constructor(readonly page: TopicPage) { super('TOPIC_NOT_RESIDENT:' + page.name) }
}

/** What `held` is, or was loaded as. */
export const residentValue = <T>(held: T | TopicPage<T>): T => held instanceof TopicPage ? held.read() : held

/** The state of `topics[name]`, loaded first when it is still in storage. */
export async function loadedTopic(topics: Readonly<Record<string, unknown>>, name: string): Promise<unknown> {
  try { return topics[name] } catch (error) {
    if (!(error instanceof TopicPageMiss)) throw error
    await error.page.hydrate()
    return topics[name]
  }
}

/** Every topic's state by name. A copy shares them all (`SharedMap`), and a change reaches only the one it is made in. */
export class TopicState implements ReadonlyMap<string, unknown> {
  #values = new SharedMap<unknown>()
  #copy = false

  snapshot(copyValues = false): TopicState {
    const cut = new TopicState()
    cut.#values = this.#values.copy()
    cut.#copy = copyValues
    return cut
  }

  set(key: string, value: unknown): void { this.#values.set(key, value) }
  delete(key: string): void { this.#values.delete(key) }
  get size(): number { return this.#values.size }
  has(key: string): boolean { return this.#values.has(key) }
  raw(key: string): unknown { return this.#values.get(key) }
  get(key: string): unknown {
    const raw = this.raw(key)
    const value = residentValue<unknown>(raw)
    return this.#copy ? structuredClone(value) : value
  }
  keys() { return this.#values.keys() }
  /** The topics whose value is another one than `then`, those one of the two lacks included. */
  changedSince(then: TopicState): Generator<string, undefined> { return this.#values.changedSince(then.#values) }
  *values() { for (const key of this.keys()) yield this.get(key); return undefined }
  *entries() { for (const key of this.keys()) yield [key, this.get(key)] as [string, unknown]; return undefined }
  [Symbol.iterator]() { return this.entries() }
  forEach(fn: (value: unknown, key: string, map: ReadonlyMap<string, unknown>) => void, receiver?: unknown): void {
    for (const [key, value] of this) fn.call(receiver, value, key, this)
  }
}
