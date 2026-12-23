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

// Reducer hosts can mirror immutable values without invoking the isolation
// getter, which would both copy the value and count a read the VM never made.
const mirrors = new WeakMap<object, Map<string, unknown>>()
/** In a mirror: the fold notes when this topic is read, so its host reads it only when the program does. */
export const READ_WHEN_ASKED = Symbol('chronolog.readWhenAsked')
export function registerTopicMirror(record: object, key: string, value: unknown): void {
  let index = mirrors.get(record)
  if (!index) mirrors.set(record, index = new Map<string, unknown>())
  index.set(key, value)
}
export function topicMirror(record: object): ReadonlyMap<string, unknown> | undefined {
  return mirrors.get(record)
}

// Keys are append-only for the lifetime of a fold. A cut shares the index
// and pages. Updating a value copies one page, adding a key copies the index.
const WIDTH = 64
export class TopicState implements ReadonlyMap<string, unknown> {
  #index = new Map<string, number>()
  #pages: unknown[][] = []
  #owned = new Set<number>()
  #sharedIndex = false
  #copy = false

  snapshot(copyValues = false): TopicState {
    const cut = new TopicState()
    cut.#index = this.#index
    cut.#sharedIndex = this.#sharedIndex = true
    cut.#pages = this.#pages.slice()
    cut.#copy = copyValues
    this.#owned.clear()
    return cut
  }

  set(key: string, value: unknown): void {
    let i = this.#index.get(key)
    if (i === undefined) {
      if (this.#sharedIndex) {
        this.#index = new Map(this.#index)
        this.#sharedIndex = false
      }
      i = this.#index.size
      this.#index.set(key, i)
    }
    const p = Math.floor(i / WIDTH)
    if (!this.#owned.has(p)) {
      this.#pages[p] = this.#pages[p]?.slice() ?? []
      this.#owned.add(p)
    }
    this.#pages[p]![i % WIDTH] = value
  }

  get size(): number { return this.#index.size }
  has(key: string): boolean { return this.#index.has(key) }
  raw(key: string): unknown {
    const i = this.#index.get(key)
    if (i === undefined) return undefined
    return this.#pages[Math.floor(i / WIDTH)]![i % WIDTH]
  }
  get(key: string): unknown {
    const raw = this.raw(key)
    const value = residentValue<unknown>(raw)
    return this.#copy ? structuredClone(value) : value
  }
  keys() { return this.#index.keys() }
  *values() { for (const key of this.keys()) yield this.get(key); return undefined }
  *entries() { for (const key of this.keys()) yield [key, this.get(key)] as [string, unknown]; return undefined }
  [Symbol.iterator]() { return this.entries() }
  forEach(fn: (value: unknown, key: string, map: ReadonlyMap<string, unknown>) => void, receiver?: unknown): void {
    for (const [key, value] of this) fn.call(receiver, value, key, this)
  }
}
