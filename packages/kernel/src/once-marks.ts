/**
 * What a domain keeps of the requests that count once and of the rows of other logs that can be taken once (docs/ENTRY_FORMAT.md §3, docs/SHOWN.md §2): a mark for each,
 * with the id of the entry that counts. There may be very many, so a state that was opened names only the maps they stand in, and a mark is looked up when an
 * entry asks for it.
 *
 * They stand by the day their end falls on, and those without an end by themselves. So whole days go at once, and nobody looks through marks for that.
 */
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { SharedMap, SharedSet } from './shared-map.js'
import { TopicPage } from './topic-state.js'

const DAY_MS = 86_400_000
/** Where those stand that never go. */
const FOR_GOOD = 'ever'

/** A row that can be taken once. `place`: the log and domain it stands in, `<log>/<domain>`. */
export interface OnceMark { readonly place: string; readonly mark: Uint8Array; readonly ends: number | null }
/** `<day>/<place>/<mark>`, the way to it below `once` in the domain's state. */
export const markName = ({ place, mark, ends }: OnceMark): string => `${ends === null ? FOR_GOOD : Math.floor(ends / DAY_MS)}/${place}/${bytesToHex(mark)}`
const dayOf = (map: string): number | string => { const day = map.slice(0, map.indexOf('/')); return day === FOR_GOOD ? day : Number(day) }
const placeIn = (map: string): string => map.slice(map.indexOf('/') + 1)
/** The steps of that way. */
export const markPath = (name: string): readonly [number | string, string, Uint8Array] => [dayOf(name), placeIn(mapOf(name)), hexToBytes(name.slice(name.lastIndexOf('/') + 1))]
const mapOf = (name: string): string => name.slice(0, name.lastIndexOf('/'))

/** The marks of a state that lies in storage. */
export interface StoredMarks {
  /** `<day>/<place>` of each map there is. */
  readonly maps: readonly string[]
  /** Who counts by the mark of this name, or null. */
  readonly find: (name: string) => Promise<string | null>
  /** All of them, by name. */
  readonly all: () => Promise<Iterable<readonly [string, string]>>
}

/** What a fold began with, shared by all copies: what was looked up is the same for each. */
class Stored {
  readonly maps: ReadonlySet<string>
  readonly #from: StoredMarks
  readonly #pages = new Map<string, TopicPage<string | null>>()
  #all: SharedMap<string> | null = null
  constructor(from: StoredMarks) { this.#from = from; this.maps = new Set(from.maps) }
  get all(): SharedMap<string> | null { return this.maps.size === 0 ? NONE : this.#all }
  page(name: string): TopicPage<string | null> {
    let page = this.#pages.get(name)
    if (page === undefined) this.#pages.set(name, page = new TopicPage(name, () => this.#from.find(name)))
    return page
  }
  async load(): Promise<void> { this.#all ??= this.all ?? new SharedMap(await this.#from.all()) }
}
const NONE = new SharedMap<string>()

/** A change at a place below `once`, with the value that stands there from then on: undefined where nothing does. */
export interface MarkChange { readonly path: readonly (number | string | Uint8Array)[]; readonly value?: unknown }

export class OnceMarks {
  #stored: Stored | null = null
  /** Set since, by name. */
  #own = new SharedMap<string>()
  /** The maps there are. */
  #maps = new SharedSet()
  /** Marks of days before this one are gone. */
  #day = 0

  static of(stored: StoredMarks): OnceMarks {
    const marks = new OnceMarks()
    marks.#stored = new Stored(stored)
    marks.#maps = new SharedSet(stored.maps)
    return marks
  }

  /** A copy that later changes of this one do not reach. */
  copy(): OnceMarks {
    const copy = new OnceMarks()
    copy.#stored = this.#stored
    copy.#own = this.#own.copy()
    copy.#maps = this.#maps.copy()
    copy.#day = this.#day
    return copy
  }

  get size(): number { return this.#maps.size }

  #older(name: string): string | null | TopicPage<string | null> {
    if (this.#stored === null || !this.#maps.has(mapOf(name)) || !this.#stored.maps.has(mapOf(name))) return null
    return this.#stored.all !== null ? this.#stored.all.get(name) ?? null : this.#stored.page(name)
  }
  /** The entry that counts by this mark, or null. Throws `TopicPageMiss` where that is still in storage. */
  get(name: string): string | null {
    const own = this.#own.get(name)
    if (own !== undefined) return own
    const older = this.#older(name)
    return older instanceof TopicPage ? older.read() : older
  }
  /** Like `get`, and undefined for what is still in storage. */
  peek(name: string): string | null | undefined {
    const own = this.#own.get(name)
    if (own !== undefined) return own
    const older = this.#older(name)
    return older instanceof TopicPage ? older.resident ? older.read() : undefined : older
  }
  /** Whether it was set here, and doesn't come from storage. */
  isOwn(name: string): boolean { return this.#own.has(name) }

  set(name: string, entry: string): void { this.#own.set(name, entry); this.#maps.add(mapOf(name)) }

  /** An entry of this time was folded, and none comes after it that is dated before: a mark whose end lies on an earlier day can stop none any more. */
  pass(ms: number): void {
    const day = Math.floor(ms / DAY_MS)
    if (day <= this.#day) return
    this.#day = day
    for (const map of [...this.#maps]) if ((dayOf(map) as number) < day) {
      this.#maps.delete(map)
      for (const name of [...this.#own.keysWith(`${map}/`)]) this.#own.delete(name)
    }
  }

  /** Whether all are in memory. */
  get whole(): boolean { return this.#stored === null || this.#stored.all !== null || [...this.#maps].every(map => !this.#stored!.maps.has(map)) }
  async load(): Promise<void> { if (!this.whole) await this.#stored!.load() }
  /** Whether both began with the same state, so that what they share needn't be known. */
  sameStart(then: OnceMarks): boolean { return this.#stored === then.#stored }
  /** Whether it has every map of the state it began with. */
  get hasAll(): boolean { return this.#stored === null || [...this.#stored.maps].every(map => this.#maps.has(map)) }

  /** All of a map. */
  #all(map: string): SharedMap<string> {
    const marks = new SharedMap<string>(), older = this.#stored?.maps.has(map) === true ? this.#stored.all : NONE
    if (older === null) throw new Error('ONCE_MARKS_NOT_LOADED')
    for (const from of [older, this.#own]) for (const name of from.keysWith(`${map}/`)) if (from === this.#own || !marks.has(name)) marks.set(name, from.get(name)!)
    return marks
  }

  /** Each map with its marks. Throws while some are in storage (`load`). */
  *entries(): Generator<readonly [string, ReadonlyMap<string, string>], undefined> { for (const map of this.#maps) yield [map, this.#all(map)]; return undefined }

  /** Whether `changesSince(then)` can be said: a map of the state both began with that `then` lacks takes all its marks. */
  follows(then: OnceMarks): boolean {
    if (this.whole) return true
    return this.sameStart(then) && [...this.#maps].every(map => then.#maps.has(map) || !this.#stored!.maps.has(map))
  }

  /** What leads from the marks of `then` to these. */
  *changesSince(then: OnceMarks): Generator<MarkChange, undefined> {
    const byDay = (maps: SharedSet): Map<number | string, string[]> => { const days = new Map<number | string, string[]>(); for (const map of maps) { const day = dayOf(map), held = days.get(day); if (held === undefined) days.set(day, [map]); else held.push(map) } return days }
    const now = byDay(this.#maps), was = byDay(then.#maps), same = this.sameStart(then)
    const value = (map: string): Map<Uint8Array, Uint8Array> => new Map([...this.#all(map)].map(([name, entry]) => [markPath(name)[2], hexToBytes(entry)]))
    for (const [day, maps] of was) {
      if (!now.has(day)) yield { path: [day] }
      else for (const map of maps) if (!this.#maps.has(map)) yield { path: [day, placeIn(map)] }
    }
    for (const [day, maps] of now) {
      if (!was.has(day)) yield { path: [day], value: Object.fromEntries(maps.map(map => [placeIn(map), value(map)])) }
      else for (const map of maps) if (!same || !then.#maps.has(map)) yield { path: [day, placeIn(map)], value: value(map) }
    }
    if (same) for (const name of this.#own.changedSince(then.#own)) if (this.#maps.has(mapOf(name)) && then.#maps.has(mapOf(name))) {
      const entry = this.#own.get(name)
      yield { path: markPath(name), ...(entry === undefined ? {} : { value: hexToBytes(entry) }) }
    }
    return undefined
  }
}
