import { compareTuples, mapKey, tupleKey, type DatalogTuple, type DatalogValue } from './values.js'

interface Bucket { readonly rows: Map<string, DatalogTuple>; sorted?: readonly DatalogTuple[] | undefined }
/** By the value of the first column, then of the next, down to the rows that have them all. */
type Branch = Map<ReturnType<typeof mapKey>, Branch | Bucket>
interface Index { readonly columns: readonly number[]; readonly root: Branch }

const NONE: readonly DatalogTuple[] = Object.freeze([])
const inOrder = (rows: ReadonlyMap<string, DatalogTuple>): readonly DatalogTuple[] => [...rows.values()].sort(compareTuples)

/** The rows of a relation, by key. An index over some columns is built when they are first asked for, and kept up from then on. */
export class TupleSet {
  readonly #rows: Map<string, DatalogTuple>
  readonly #indexes = new Map<number | string, Index>()
  /** How many columns a row has, once there was one. */
  #width = -1
  #sorted: readonly DatalogTuple[] | undefined
  #copy: TupleSet | undefined

  constructor(rows: Iterable<readonly [string, DatalogTuple]> = []) {
    this.#rows = new Map(rows)
    for (const row of this.#rows.values()) { this.#width = row.length; break }
  }

  get size(): number { return this.#rows.size }
  has(key: string): boolean { return this.#rows.has(key) }
  get(key: string): DatalogTuple | undefined { return this.#rows.get(key) }
  /** Rows with their keys, in no order that means anything. */
  entries(): IterableIterator<[string, DatalogTuple]> { return this.#rows.entries() }

  add(key: string, row: DatalogTuple): boolean {
    if (this.#rows.has(key)) return false
    this.#rows.set(key, row)
    this.#width = row.length
    this.#sorted = this.#copy = undefined
    for (const index of this.#indexes.values()) this.#put(index, key, row)
    return true
  }

  delete(key: string): boolean {
    const row = this.#rows.get(key)
    if (row === undefined) return false
    this.#rows.delete(key)
    this.#sorted = this.#copy = undefined
    for (const { columns, root } of this.#indexes.values()) {
      const path = [root]
      for (const c of columns.slice(0, -1)) path.push(path.at(-1)!.get(mapKey(row[c]!)) as Branch)
      const bucket = path.at(-1)!.get(mapKey(row[columns.at(-1)!]!)) as Bucket
      bucket.rows.delete(key)
      bucket.sorted = undefined
      if (bucket.rows.size > 0) continue
      // What leads to nothing any more goes too
      for (let i = path.length - 1; i >= 0; i--) {
        path[i]!.delete(mapKey(row[columns[i]!]!))
        if (path[i]!.size > 0) break
      }
    }
    return true
  }

  #put({ columns, root }: Index, key: string, row: DatalogTuple): void {
    let at = root
    for (const c of columns.slice(0, -1)) {
      const by = mapKey(row[c]!)
      let next = at.get(by) as Branch | undefined
      if (next === undefined) at.set(by, (next = new Map()))
      at = next
    }
    const by = mapKey(row[columns.at(-1)!]!), bucket = at.get(by) as Bucket | undefined
    if (bucket === undefined) at.set(by, { rows: new Map([[key, row]]) })
    else {
      bucket.rows.set(key, row)
      bucket.sorted = undefined
    }
  }

  #bucket(columns: readonly number[], values: readonly DatalogValue[]): Bucket | undefined {
    let id: number | string = 0
    if (columns.at(-1)! < 50) for (const c of columns) id += 2 ** c
    else id = columns.join()
    let index = this.#indexes.get(id)
    if (index === undefined) {
      this.#indexes.set(id, (index = { columns: [...columns], root: new Map() }))
      for (const [key, row] of this.#rows) this.#put(index, key, row)
    }
    let at: Branch | Bucket | undefined = index.root
    for (const value of values) {
      if (at === undefined) return undefined
      at = (at as Branch).get(mapKey(value))
    }
    return at as Bucket | undefined
  }

  /** The row that holds `values` in all its columns: that needs no index. */
  #one(values: readonly DatalogValue[]): readonly DatalogTuple[] {
    const row = this.#rows.get(tupleKey(values))
    return row === undefined ? NONE : [row]
  }

  /** The rows whose `columns` (ascending) hold `values`, in no order that means anything. */
  find(columns: readonly number[], values: readonly DatalogValue[]): Iterable<DatalogTuple> {
    if (columns.length === 0) return this.#rows.values()
    return columns.length === this.#width ? this.#one(values) : this.#bucket(columns, values)?.rows.values() ?? NONE
  }

  count(columns: readonly number[], values: readonly DatalogValue[]): number {
    if (columns.length === 0) return this.size
    return columns.length === this.#width ? this.#one(values).length : this.#bucket(columns, values)?.rows.size ?? 0
  }

  /** The same rows in the order of `compareTuples`. The same array until one of them changes, but for a row that is asked for by all its columns. */
  lookup(columns: readonly number[], values: readonly DatalogValue[]): readonly DatalogTuple[] {
    if (columns.length === 0) return this.sorted()
    if (columns.length === this.#width) return this.#one(values)
    const bucket = this.#bucket(columns, values)
    return bucket === undefined ? NONE : (bucket.sorted ??= inOrder(bucket.rows))
  }

  /** All rows in that order. */
  sorted(): readonly DatalogTuple[] { return (this.#sorted ??= inOrder(this.#rows)) }

  /** These rows as they are now. The same copy, until one of them changes: nobody may change it. */
  snapshot(): TupleSet { return (this.#copy ??= new TupleSet(this.#rows)) }
}
