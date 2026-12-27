/** The topics a program may read, as whoever hands them out has them. */
export interface TopicSource {
  has(name: string): boolean
  readonly size: number
  /** All of them, ascending. */
  names(): Iterable<string>
  /** The shared value (or its `TopicPage`), without a read being noted; undefined for no such topic. */
  raw(name: string): unknown
  /** The program read this topic, or whether it is there. */
  note?(name: string): void
}

const sources = new WeakMap<object, TopicSource>()
const made = new WeakMap<object, ReadonlyMap<string, unknown>>()

/** What a view was made of (undefined for a plain record): a host takes shared values from here, and notes what its program read. */
export function topicSource(view: object): TopicSource | undefined { return sources.get(view) }

/**
 * A record that costs nothing to make, however many names it has: a value is made when it is first
 * asked for, and the names are gone through only by whoever lists them.
 */
export function lazyRecord<T>(of: { has(name: string): boolean; names(): Iterable<string>; get(name: string): T }): Readonly<Record<string, T>> {
  const values = new Map<string, T>()
  const read = (name: string): T | undefined => {
    if (values.has(name)) return values.get(name)
    if (!of.has(name)) return undefined
    const value = of.get(name)
    values.set(name, value)
    return value
  }
  const record = new Proxy(Object.create(null) as Record<string, T>, {
    get: (_, name) => typeof name === 'string' ? read(name) : undefined,
    has: (_, name) => typeof name === 'string' && of.has(name),
    ownKeys: () => [...of.names()],
    getOwnPropertyDescriptor: (_, name) => typeof name === 'string' && of.has(name) ? { enumerable: true, configurable: true, get: () => read(name) } : undefined,
    set: () => false,
    defineProperty: () => false,
    deleteProperty: () => false,
    preventExtensions: () => false,
  })
  made.set(record, values)
  return record
}

/** `record`, with `value` under `name` in place of what it has there: whatever else it has is made as before, when it is asked for. */
export function withEntry<T>(record: Readonly<Record<string, T>> = {}, name: string, value: T): Readonly<Record<string, T>> {
  return lazyRecord({
    has: key => key === name || Object.hasOwn(record, key),
    names: () => new Set([...Object.keys(record), name]),
    get: key => key === name ? value : record[key]!,
  })
}

/** What was read of a `lazyRecord` so far, by name, in the order it was read (undefined for a plain record). */
export function readSoFar(record: object): ReadonlyMap<string, unknown> | undefined { return made.get(record) }

/** Topics by name for a program, each value its `own` (a copy), as a `lazyRecord`. */
export function topicView(source: TopicSource, own: (value: unknown, name: string) => unknown): Readonly<Record<string, unknown>> {
  const view = lazyRecord({
    has: name => { source.note?.(name); return source.has(name) },
    names: () => source.names(),
    get: name => own(source.raw(name), name),
  })
  sources.set(view, source)
  return view
}
