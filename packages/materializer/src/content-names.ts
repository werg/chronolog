import { base64ToBytes, bytesToBase64, CanonicalError, decodeUtf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { CasContentInvalidError, casRef, contentHash, contentListNodes, contentListText, tryParseCasRef, type ContentAddressedStore } from '@chronolog/records'
import { parseJson } from './guest-memory.js'
import { digestStr } from './wasi-proc-v3-vfs.js'
import type { RepeatedQueries } from './repeated-queries.js'
import type { TopicAnswer } from './queries-ahead.js'
import { PendingProcQueryError } from './wasi-chronolog-device.js'

export const SOURCE_TREE_FORMAT = 'chronolog-source-tree/v2'

/**
 * What `/src` of a private domain asks: sealed content by reference, bytes of the run sealed, or the
 * nodes of a content list stored, which are in clear and link sealed content.
 */
export type ContentQuery = { readonly action: 'get'; readonly ref: JsonValue } | { readonly action: 'seal'; readonly base64: string; readonly mediaType: string } |
  { readonly action: 'list'; readonly nodes: readonly { readonly base64: string; readonly links: readonly string[] }[] }

/** The id of the sealed content a reference is for. */
export function sealedContentId(ref: JsonValue | undefined): string | undefined {
  return ref !== null && typeof ref === 'object' && 'profile' in ref && ref.profile === 'authored-content-v1' ? contentHash(ref) ?? undefined : undefined
}

/** The references in `value`, in the order they are written. `value` is no deeper than JSON of the log. */
function sealedContentRefs(value: JsonValue | undefined): JsonValue[] {
  const refs: JsonValue[] = []
  const visit = (v: JsonValue | undefined): void => {
    if (v === null || typeof v !== 'object') return
    if (sealedContentId(v) !== undefined) refs.push(v)
    for (const child of Array.isArray(v) ? v as readonly JsonValue[] : Object.values(v)) visit(child)
  }
  visit(value)
  return refs
}

/** What a name is known by: the id of sealed content, or the root node of the content list a directory is. */
const nameId = (ref: JsonValue): string | undefined => sealedContentId(ref) ?? (typeof ref === 'string' ? tryParseCasRef(ref) ?? undefined : undefined)

/** The files and directories a source tree names. Other content names none. */
function refsInContent(answer: TopicAnswer): JsonValue[] {
  if (typeof answer.value !== 'string') return []
  try {
    const bytes = base64ToBytes(answer.value)
    // `{`: a file of another kind is not decoded
    if (bytes[0] !== 0x7b) return []
    const { format, entries } = parseJson(decodeUtf8(bytes)) as Readonly<Record<string, JsonValue>>
    if (format !== SOURCE_TREE_FORMAT || !Array.isArray(entries)) return []
    return (entries as readonly JsonValue[]).flatMap(entry => Array.isArray(entry) && nameId(entry[3] as JsonValue) !== undefined ? [entry[3] as JsonValue] : [])
  } catch (error) {
    if (error instanceof SyntaxError || error instanceof CanonicalError) return []
    throw error
  }
}

/** Of the contents of one level, the first this many come with one stop, then twice as many with each. */
const FIRST_STOP = 32

/**
 * The sealed content one attempt of a run (or of a resident process's step) may read: what the log
 * or a source tree it read has named, in that order. The names say what a host could get ahead, so
 * they also say how often a run has to start again for its content, on every device alike: once for
 * each level (a tree in a tree), and some times for many of one level.
 */
class ContentNames {
  readonly #levels = new Map<string, number>()
  readonly #read = new Set<string>()
  #level = 0
  #atLevel = 0
  /** The files and directories named, in order. */
  readonly refs: JsonValue[] = []
  /** The stops counted. */
  stops = 0
  constructor(private readonly repeated: RepeatedQueries) {}

  /** `refs` are named by content `of`, or by an answer of the log. */
  add(refs: readonly JsonValue[], of?: string): void {
    const level = (of === undefined ? this.#level : this.#levels.get(of) ?? this.#level) + 1
    for (const ref of refs) {
      const id = nameId(ref)!
      if (this.#levels.has(id)) continue
      this.#levels.set(id, level)
      this.refs.push(ref)
    }
  }

  /** Count a read of `id`, the first time. */
  read(id: string): void {
    if (this.#read.has(id)) return
    this.#read.add(id)
    const level = this.#levels.get(id) ?? this.#level + 1
    if (level > this.#level) { this.#level = level; this.#atLevel = 0 }
    const n = this.#atLevel++
    if (n === 0 || (n >= FIRST_STOP && (n & (n - 1)) === 0)) { this.stops++; this.repeated.stop() }
  }
}

/** Content got ahead that the run may never read: this many, and as many as it did read. */
const AHEAD_UNREAD = 32
/** How long one round goes on getting content the run may not need, and how much is asked for at once. */
const AHEAD_MS = 1000, AT_ONCE = 8

/**
 * The host's side of `ContentNames`: at content a run stops for, it also gets what was named next to
 * it. That is the host's own economy, as `QueriesAhead` is. A run that stops more often than its
 * names account for gets twice as much with each stop, until all that was named is here.
 */
export class ContentAhead {
  readonly #answers = new Map<string, TopicAnswer>()
  readonly #refs = new Map<string, readonly JsonValue[]>()
  readonly #unread = new Set<string>()
  #read = 0
  #stops = 0

  constructor(private readonly cas: ContentAddressedStore) {}

  /** The answer held to the query with `key`, now that the run asks for it. */
  held(key: string): TopicAnswer | undefined {
    const answer = this.#answers.get(key)
    if (answer !== undefined && this.#unread.delete(key)) this.#read++
    return answer
  }

  set(key: string, answer: TopicAnswer): void { this.#answers.set(key, answer) }

  refsOf(key: string, answer: TopicAnswer): readonly JsonValue[] {
    let refs = this.#refs.get(key)
    if (refs === undefined) this.#refs.set(key, refs = refsInContent(answer))
    return refs
  }

  /** The sealed content of a name: a file's own, or a directory's text once the node that names it is here. */
  async #contentOf(name: JsonValue): Promise<JsonValue | undefined> {
    if (typeof name !== 'string') return name
    const node = await this.cas.get(nameId(name)!)
    if (node === null) return undefined
    try {
      const text = contentListText(node) as JsonValue
      return sealedContentId(text) === undefined ? undefined : text
    } catch (error) {
      if (error instanceof CasContentInvalidError) return undefined
      throw error
    }
  }

  /** Get the content `ref` of the name `id`, and more of what `names` has. */
  async fetch(ref: JsonValue, id: string | undefined, names: ContentNames, ask: (query: ContentQuery) => Promise<TopicAnswer>): Promise<void> {
    const wanted = contentKey({ action: 'get', ref })
    const answer = await ask({ action: 'get', ref })
    this.set(wanted, answer)
    this.#read++
    const more = Math.max(0, ++this.#stops - names.stops)
    let room = (AHEAD_UNREAD + this.#read) * 2 ** Math.min(more, 30) - this.#unread.size
    const until = performance.now() + AHEAD_MS * 2 ** Math.min(more, 10)
    // What `ref` names, then what was named after it, then the rest: the order a walk of a tree reads in
    const at = names.refs.findIndex(named => nameId(named) === id)
    const next: JsonValue[] = []
    const first = (refs: readonly JsonValue[]): void => { for (let i = refs.length; i-- > 0;) next.push(refs[i]!) }
    first(names.refs.slice(0, Math.max(0, at)))
    first(names.refs.slice(at + 1))
    first(this.refsOf(wanted, answer))
    const seen = new Set([wanted])
    while (next.length > 0 && room > 0 && performance.now() < until) {
      const batch: { readonly key: string; readonly query: ContentQuery }[] = []
      while (next.length > 0 && batch.length < Math.min(AT_ONCE, room)) {
        const content = await this.#contentOf(next.pop()!)
        if (content === undefined) continue
        const query: ContentQuery = { action: 'get', ref: content }, key = contentKey(query)
        if (seen.has(key)) continue
        seen.add(key)
        const held = this.#answers.get(key)
        if (held === undefined) batch.push({ key, query })
        else first(this.refsOf(key, held))
      }
      // Perhaps the run never reads one that fails: then its failure is nobody's
      const answers = await Promise.all(batch.map(({ query }) => ask(query).catch(() => undefined)))
      for (const [i, { key }] of [...batch.entries()].reverse()) {
        const got = answers[i]
        if (got === undefined) continue
        this.set(key, got)
        this.#unread.add(key)
        first(this.refsOf(key, got))
      }
      room -= batch.length
    }
  }
}

const contentKey = (query: ContentQuery): string => digestStr(JSON.stringify(query))

/** Sealed content the attempt has no answer for yet: the host gets it with `fetch` and runs again. */
export class PendingContentError extends PendingProcQueryError {
  constructor(ref: JsonValue, readonly fetch: () => Promise<void>) { super('$content', { action: 'get', ref }) }
}

/**
 * What one attempt asks of the sealed content of a private domain. Its answers are bound to content
 * and depend on this device's keys: they are outside the read set.
 */
export class RunContent {
  readonly #names: ContentNames

  constructor(private readonly ahead: ContentAhead, repeated: RepeatedQueries, private readonly query: (query: ContentQuery) => Promise<TopicAnswer>) {
    this.#names = new ContentNames(repeated)
  }

  /** `value`, an answer of the log, may name content. */
  named(value: JsonValue | undefined): void { this.#names.add(sealedContentRefs(value)) }

  /** The log named the directory `list`, a content list. */
  namedList(list: string): void { this.#names.add([list]) }

  /** The bytes of `ref`, the text of `list` if it is one's, in base64, or the error every device gets for it. */
  get(ref: JsonValue, list?: string): TopicAnswer {
    const query: ContentQuery = { action: 'get', ref }, key = contentKey(query), id = nameId(list ?? ref)
    if (id !== undefined) this.#names.read(id)
    const held = this.ahead.held(key)
    if (held === undefined) throw new PendingContentError(ref, () => this.ahead.fetch(ref, id, this.#names, this.query))
    this.#names.add(this.ahead.refsOf(key, held), id)
    return held
  }

  /** The reference `bytes` have sealed. For what a run wrote, once it has ended: it is not run again for it. */
  async seal(bytes: Uint8Array, mediaType: string): Promise<JsonValue> {
    const { value, error } = await this.query({ action: 'seal', base64: bytesToBase64(bytes), mediaType })
    if (value === undefined) throw new Error(`PRIVATE_CONTENT_SEAL:${error}`)
    this.named(value)
    return value
  }

  /** The content list with `text`, the JSON of `value`, sealed. */
  async sealList(text: Uint8Array, value: JsonValue, mediaType: string): Promise<string> {
    const { root, nodes } = contentListNodes(await this.seal(text, mediaType), value)
    const { error } = await this.query({ action: 'list', nodes: nodes.map(({ bytes, links }) => ({ base64: bytesToBase64(bytes), links })) })
    if (error !== undefined) throw new Error(`PRIVATE_CONTENT_LIST:${error}`)
    return casRef(root)
  }
}
