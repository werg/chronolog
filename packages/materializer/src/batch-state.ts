/**
 * The state of a topic as a batch program's runner keeps it. The program itself keeps nothing of it: it asks by path (batch-words.ts), and is answered from here.
 *
 * - `TopicMemory` stays between calls: the nodes of one topic that this device has read or made, in the module of the state tree (rust/core/tree). It saves reading
 *   and changes no answer. A node that isn't in memory ends the call (`Lacks`), and whoever called fetches it and calls again.
 * - `TopicNow` is one topic during a call: what one fact writes stays apart until it counts (`commit`, or `drop`), and what the facts of a batch wrote goes into
 *   the tree at once, so that the nodes that they share are made once.
 */
import { AMOUNT, AMOUNTS, bytesToHex, compareBytes, equalBytes, joinBytes, stepBytes } from '@chronolog/canonical'
import { contentResourceHashes, mayNameContent } from '@chronolog/records'
import { stateParts, TreeKeyError, valuesIn, WitnessError, type NewPart, type NotShown, type PartsTree, type PlaceKind, type StateParts, type TreeWords, type WordEdits } from '@chronolog/state-tree'
import { Stopped } from './batch-stopped.js'
import { BatchFaultError, WrongNodeError, type BatchHost, type BatchKey, type BatchNode, type BatchState } from './batch-types.js'
import { HostFaultError } from './sandbox-errors.js'
import { decodeStateNode, encodeStateNode, type StatePart } from './state-node.js'

// ---- paths ----

/** The most steps of a path. */
export const MAX_PATH_STEPS = 60

/** A path as a program writes it and as the tree reads it: the number of steps (4, the lower byte first), then each with its length (4) before it. A step is 1 and a text, 2 and bytes, or 3 and a whole number (8). Before the key of an amount stands 4, and before that of a map of amounts 5. */
export interface WordPath {
  readonly bytes: Uint8Array
  /** The steps as one string of bytes, for maps. Where a string begins with another one of these, the path does. */
  readonly key: string
  /** How long `key` is up to each step. */
  readonly ends: readonly number[]
  /** `amount`: an amount in a table. `amounts`: such a table, or one within it. `row`: anything else. */
  readonly is: 'row' | 'amount' | 'amounts'
}
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true })
const CHARS = Array.from({ length: 256 }, (_, byte) => String.fromCharCode(byte))
/** Every word has a path, so this is asked for more often than anything else here. Eight at a time is the fastest way that engines have. */
function keyOf(bytes: Uint8Array): string {
  let key = '', at = 4
  for (; at + 8 <= bytes.length; at += 8) {
    key += String.fromCharCode(bytes[at]!, bytes[at + 1]!, bytes[at + 2]!, bytes[at + 3]!, bytes[at + 4]!, bytes[at + 5]!, bytes[at + 6]!, bytes[at + 7]!)
  }
  for (; at < bytes.length; at++) key += CHARS[bytes[at]!]!
  return key
}
const u32 = (n: number): number[] => [n & 255, n >>> 8 & 255, n >>> 16 & 255, n >>> 24]
const sizeAt = (bytes: Uint8Array, at: number): number => (bytes[at]! | bytes[at + 1]! << 8 | bytes[at + 2]! << 16 | bytes[at + 3]! << 24) >>> 0
/** Null for bytes that are no path. They are kept as they are. */
export function readPath(bytes: Uint8Array): WordPath | null {
  if (bytes.length < 4) return null
  const steps = sizeAt(bytes, 0), ends: number[] = []
  if (steps > MAX_PATH_STEPS) return null
  let at = 4, is: WordPath['is'] = 'row'
  for (let i = 0; i < steps; i++) {
    if (at + 4 > bytes.length) return null
    const from = at + 4, end = from + sizeAt(bytes, at), kind = bytes[from]
    if (end > bytes.length || !isKeyIn(bytes, from, end)) return null
    // The empty text at the top is the runner's (ROW_PATH)
    if (i === 0 && kind === 1 && end - from === 1) return null
    // In a topic amounts stand in tables of their own from the top, so nothing that is written or dropped beside them has any below it
    if (is === 'amount' || i > 0 && (is === 'amounts') !== (kind === AMOUNT || kind === AMOUNTS) || i === 0 && kind === AMOUNT) return null
    is = kind === AMOUNT ? 'amount' : kind === AMOUNTS ? 'amounts' : 'row'
    ends.push((at = end) - 4)
  }
  return at === bytes.length ? { bytes, key: keyOf(bytes), ends, is } : null
}
/** Where the runner keeps which program a topic has that lies below another program's. No word leads there, and no list names it. */
export const ROW_PATH: WordPath = { bytes: Uint8Array.of(1, 0, 0, 0, 1, 0, 0, 0, 1), key: keyOf(Uint8Array.of(1, 0, 0, 0, 1, 0, 0, 0, 1)), ends: [5], is: 'row' }
/** Whether these bytes are one step, a key of a map. */
export const isKey = (step: Uint8Array): boolean => isKeyIn(step, 0, step.length)
function isKeyIn(bytes: Uint8Array, from: number, end: number): boolean {
  if (from >= end) return false
  const kind = bytes[from]!
  if (kind === AMOUNT || kind === AMOUNTS) return from + 1 < end && bytes[from + 1]! <= 3 && isKeyIn(bytes, from + 1, end)
  if (kind !== 1) return kind === 2 || kind === 3 && end - from === 9
  let at = from + 1
  while (at < end && bytes[at]! < 128) at++
  if (at === end) return true
  try { utf8.decode(bytes.subarray(at, end)); return true } catch { return false }
}
/** The table `name` of amounts. */
export function tableOf(name: string): WordPath {
  const step = stepBytes([AMOUNTS, name])
  return readPath(Uint8Array.of(...u32(1), ...u32(step.length), ...step))!
}
/** The name of the table that an amount or a table of them stands in, as `tableOf(name).key`. */
export const tableKey = (path: WordPath): string => path.key.slice(0, path.ends[0])
const upTo = (path: WordPath, steps: number): WordPath => {
  const end = path.ends[steps - 1] ?? 0, bytes = path.bytes.slice(0, 4 + end)
  bytes.set(u32(steps))
  return { bytes, key: path.key.slice(0, end), ends: path.ends.slice(0, steps), is: path.is === 'row' || steps === 0 ? 'row' : steps === path.ends.length ? path.is : 'amounts' }
}

// ---- values ----

const MAP = Uint8Array.of(0xa0)
/** The number in the head of a canonical item, and where its bytes begin. */
function head(value: Uint8Array): readonly [n: number, size: number] {
  const short = value[0]! & 31
  if (short < 24) return [short, 1]
  const size = 1 << (short - 24)
  return [value.subarray(1, 1 + size).reduce((n, byte) => n * 256 + byte, 0), 1 + size]
}
/** What a value is, and how much. */
export function placeOf(value: Uint8Array): Place {
  const major = value[0]! >> 5
  if (major === 5) return { kind: 'map', size: head(value)[0] }
  if (major === 4) return { kind: 'list', size: head(value)[0] }
  return { kind: 'value', size: major === 2 || major === 3 ? head(value)[0] : 1, value }
}
const NOWHERE: Place = { kind: 'nothing', size: 0 }
const placeFrom = ({ kind, count, value }: { readonly kind: PlaceKind; readonly count: number; readonly value?: Uint8Array }): Place => value === undefined ? { kind, size: count } : placeOf(value)
/** `size`: the bytes of a text or byte string, the members of a map or list, 1 for any other value. `value`: a plain one. */
export interface Place { readonly kind: PlaceKind; readonly size: number; readonly value?: Uint8Array }

/** The whole number that a value is, or null. */
export function wholeOf(value: Uint8Array): bigint | null {
  const major = value[0]! >> 5
  if (major < 2) {
    const [, size] = head(value), n = size === 1 ? BigInt(value[0]! & 31) : value.subarray(1).reduce((n, byte) => n << 8n | BigInt(byte), 0n)
    return major === 0 ? n : -1n - n
  }
  if (value[0] !== 0xc2 && value[0] !== 0xc3) return null
  const [, size] = head(value.subarray(1)), n = value.subarray(1 + size).reduce((n, byte) => n << 8n | BigInt(byte), 0n)
  return value[0] === 0xc2 ? n : -1n - n
}
/** The largest amount that can be written or added, and that may come of it where the fact writes the topic: 256 bits. */
const MAX_AMOUNT = (1n << 256n) - 1n
/** Whether a value is a whole number from 0 to the largest amount. */
export function isAmount(value: Uint8Array): boolean {
  const n = wholeOf(value)
  return n !== null && n >= 0n && n <= MAX_AMOUNT
}
function wholeBytes(n: bigint): Uint8Array {
  const major = n < 0n ? 1 : 0, digits = n < 0n ? -1n - n : n
  if (digits < 24n) return Uint8Array.of(major << 5 | Number(digits))
  let hex = digits.toString(16)
  if (hex.length % 2 === 1) hex = `0${hex}`
  const size = hex.length / 2
  if (size > 8) {
    const all = Uint8Array.from({ length: size }, (_, i) => parseInt(hex.slice(2 * i, 2 * i + 2), 16))
    const before = size < 24 ? [0x40 | size] : size < 256 ? [0x58, size] : [0x59, size >> 8, size & 255]
    if (size > 0xffff) throw new Stopped('size', 'a number with too many digits')
    const out = new Uint8Array(1 + before.length + size)
    out.set([0xc2 | major, ...before])
    out.set(all, 1 + before.length)
    return out
  }
  const wide = size === 1 ? 1 : size === 2 ? 2 : size <= 4 ? 4 : 8, out = new Uint8Array(1 + wide)
  out[0] = major << 5 | (wide === 1 ? 24 : wide === 2 ? 25 : wide === 4 ? 26 : 27)
  hex = hex.padStart(2 * wide, '0')
  for (let i = 0; i < wide; i++) out[1 + i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16)
  return out
}

// ---- where a tree comes from ----

/** The trees of one topic, and how what is lacking gets into them. */
export interface TreeSource {
  readonly words: TreeWords
  /** The state with nothing in it. It isn't given back. */
  empty(): PartsTree
  /** Brings the parts with these digests, or throws. */
  bring(digests: readonly Uint8Array[]): void
  edit(tree: PartsTree, edits: WordEdits): PartsTree | NotShown
  /** The keys that a judge needs for an edit of a private state. */
  readonly keysFor?: ((tree: PartsTree, edits: WordEdits) => Uint8Array) | undefined
  release(tree: PartsTree): void
}

/** The call can't go on: these parts of a topic are not in memory. Nothing that it had come to counts, not even a refusal. */
export class Lacks extends Error {
  constructor(readonly topic: string, readonly parts: readonly StatePart[]) {
    super(`lacks ${parts.length} parts of ${topic}`)
    this.name = 'Lacks'
  }
}

/** A question to a state that was not answered for want of a part. It is put again, once more is there, before the program is. */
export type Look = (tree: PartsTree, words: TreeWords) => object | Uint8Array | null

interface Links { readonly hash: string; readonly links: readonly StatePart[] }
/** Trees that stay in memory, and states whose place is known, of one topic. */
const TREES_KEPT = 4, TOPS_KEPT = 64

/**
 * What this device has in memory of one topic. All its states were made from one another here, or came as the same copy: a copy from somebody else can
 * have wrong links under the right digests (`WrongNodeError`), and they may not get into a state that is right.
 */
export class TopicMemory implements TreeSource {
  readonly #parts: StateParts
  readonly words: TreeWords
  /** The content that each part is, by its digest, and what it links. */
  readonly #links = new Map<string, Links>()
  /** By root, the one used last at the end. */
  readonly #tops = new Map<string, { readonly part: StatePart; tree: PartsTree | null }>()
  #empty: PartsTree | null = null
  /** What a call broke off at. */
  readonly wanted = new Map<string, Look>()
  /** For a call: where it finds what is not in memory. */
  host: BatchHost | null = null
  /** How many calls are using it. */
  uses = 0

  /** `stateKey`: the number of the key to write with, the last one if a call that writes nothing doesn't say. */
  readonly stateKey: number | undefined

  constructor(readonly name: string, readonly keys: readonly BatchKey[] | undefined, stateKey: number | undefined) {
    this.stateKey = keys === undefined ? undefined : stateKey ?? keys.at(-1)!.number
    this.#parts = stateParts(keys === undefined ? undefined : { all: new Map(keys.map(k => [k.number, k])), write: this.stateKey! })
    this.words = this.#parts.words()
  }

  get nodes(): number { return this.#links.size }
  /** Whether a call with this state and these keys may use it. */
  serves(state: BatchState | null, keys: readonly BatchKey[] | undefined, stateKey: number | undefined): boolean {
    return sameKeys(this.keys, keys) && (stateKey === undefined || this.stateKey === stateKey) && (state === null || this.#tops.get(bytesToHex(state.root))?.part.hash === state.top.hash)
  }
  /** Takes a state that came from elsewhere, into a memory that has none yet. */
  begin(state: BatchState): void { this.#tops.set(bytesToHex(state.root), { part: state.top, tree: null }) }

  tree(state: BatchState): PartsTree {
    const name = bytesToHex(state.root), top = this.#tops.get(name)!
    this.#tops.delete(name)
    this.#tops.set(name, top)
    return top.tree ??= this.#parts.open(state.root)
  }
  empty(): PartsTree { return this.#empty ??= this.#parts.of({}) }
  release(tree: PartsTree): void { this.#parts.release(tree) }

  bring(digests: readonly Uint8Array[]): void {
    const missing = digests.flatMap(digest => this.#load(digest) ?? [])
    if (missing.length > 0) throw new Lacks(this.name, missing)
  }
  /** Null, or the part that is not in memory. */
  #load(digest: Uint8Array): StatePart | null {
    const name = bytesToHex(digest), top = this.#tops.get(name)?.part, at = top === undefined ? this.#parts.placeOf(digest) : null
    const above = at === null ? undefined : this.#links.get(bytesToHex(at.node)), part = at === null ? top : above?.links[at.at]
    if (part === undefined) throw new HostFaultError('batch program: a part of a state that nobody named')
    const node = this.host!.node(part, this.name)
    if (node === null) return part
    const wrong = (): WrongNodeError => new WrongNodeError([...this.#tops.values()].map(top => top.part.hash), name, part, above?.hash ?? null)
    const state = decodeStateNode(node)
    if (state === null) throw wrong()
    try { this.#parts.load(digest, state.bytes) } catch (error) {
      if (error instanceof TreeKeyError) throw new BatchFaultError('key', bytesToHex(error.digest))
      throw error instanceof WitnessError ? wrong() : error
    }
    const names = this.#namesIn(state.bytes)
    if (names.length !== state.content.length || names.some((hash, i) => hash !== state.content[i])) throw wrong()
    this.#links.set(name, { hash: part.hash, links: state.links })
    return null
  }
  #namesIn(bytes: Uint8Array): readonly string[] { return mayNameContent(bytes) ? contentResourceHashes(valuesIn(bytes, this.keys !== undefined)) : [] }

  edit(tree: PartsTree, edits: WordEdits): PartsTree | NotShown {
    try { return this.words.with(tree, edits) } catch (error) {
      throw error instanceof TreeKeyError ? new BatchFaultError('key', bytesToHex(error.digest)) : error
    }
  }

  get keysFor(): ((tree: PartsTree, edits: WordEdits) => Uint8Array) | undefined {
    const { keys, stateKey } = this
    // The one to write with goes last
    return keys === undefined ? undefined : (tree, edits) => this.words.keysFor(tree, edits, [...keys.filter(k => k.number !== stateKey), ...keys.filter(k => k.number === stateKey)])
  }

  /** What is needed for the questions that a call broke off at, as far as the state in `tree` lets one tell. */
  follow(tree: PartsTree | null): readonly StatePart[] {
    const missing: StatePart[] = []
    for (const [name, look] of this.wanted) {
      if (tree === null) { this.wanted.delete(name); continue }
      for (;;) {
        const answer = look(tree, this.words), lacking = answer === null || answer instanceof Uint8Array ? [] : 'lacking' in answer ? answer.lacking as readonly Uint8Array[] : []
        if (lacking.length === 0) { this.wanted.delete(name); break }
        const more = lacking.flatMap(digest => this.#load(digest) ?? [])
        if (more.length > 0) { missing.push(...more); break }
      }
    }
    return missing
  }

  /** What `tree` is as content: `out` gets the nodes that whoever has all of `before` lacks. `kept`: from here on the memory has the tree. */
  write(tree: PartsTree, before: PartsTree | null, out: Map<string, BatchNode>): { readonly state: BatchState; readonly kept: boolean } {
    let parts: readonly NewPart[]
    for (;;) {
      const some = this.#parts.writeAfter(tree, before)
      if (!('found' in some)) { parts = some; break }
      this.bring([some.digest])
    }
    const made: StatePart[] = []
    for (const { digest, bytes, links, level, near } of parts) {
      const at = links.map((link): StatePart => {
        const part = 'made' in link ? made[link.made] : 'node' in link ? this.#links.get(bytesToHex(link.node))?.links[link.at] : undefined
        if (part === undefined) throw new HostFaultError('batch program: a new part names one that nobody knows')
        return part
      })
      const node = encodeStateNode({ bytes, links: at, content: this.#namesIn(bytes) }), part = { hash: node.prepared.hash, level, near }
      made.push(part)
      this.#links.set(bytesToHex(digest), { hash: part.hash, links: at })
      if (!out.has(`${part.hash} ${this.name}`)) out.set(`${part.hash} ${this.name}`, { ...node, topic: this.name, level, near })
    }
    const name = bytesToHex(tree.root), was = this.#tops.get(name), part = made.at(-1) ?? was?.part
    if (part === undefined) throw new HostFaultError('batch program: a state without a top')
    const kept = was?.tree == null
    this.#tops.delete(name)
    this.#tops.set(name, { part, tree: was?.tree ?? tree })
    return { state: { root: tree.root, top: part }, kept }
  }

  /** Gives back what nobody needs who isn't in a call. */
  tidy(): void {
    let trees = 0, tops = 0
    for (const [root, top] of [...this.#tops].reverse()) {
      if (top.tree !== null && ++trees > TREES_KEPT) { this.#parts.release(top.tree); top.tree = null }
      if (++tops > TOPS_KEPT) { if (top.tree !== null) this.#parts.release(top.tree); this.#tops.delete(root) }
    }
  }
  close(): void {
    if (this.#empty !== null) this.#parts.release(this.#empty)
    for (const { tree } of this.#tops.values()) if (tree !== null) this.#parts.release(tree)
    this.#tops.clear()
    this.#parts.close()
  }
}
const sameKeys = (a: readonly BatchKey[] | undefined, b: readonly BatchKey[] | undefined): boolean => a === b || (a !== undefined && b !== undefined &&
  a.length === b.length && a.every((k, i) => k.number === b[i]!.number && equalBytes(k.secret, b[i]!.secret) && equalBytes(k.inside, b[i]!.inside)))

// ---- one topic in a call ----

interface Written { readonly path: WordPath; readonly value: Uint8Array | null }
/** Writes that are not in a tree yet. None of them lies inside another. */
class Writes {
  readonly all = new Map<string, Written>()
  /** Every way there. */
  readonly #above = new Set<string>()
  get size(): number { return this.all.size }
  /** Null: what stands at `path` has nothing to do with these. `across`: one of them is above it or below. */
  at(path: WordPath): Written | 'across' | null {
    if (this.all.size === 0) return null
    const here = this.all.get(path.key)
    if (here !== undefined) return here
    return this.#above.has(path.key) || path.ends.slice(0, -1).some(end => this.all.has(path.key.slice(0, end))) || path.ends.length > 0 && this.all.has('') ? 'across' : null
  }
  /** Whether one of them lies below. */
  below(path: WordPath): boolean { return this.#above.has(path.key) }
  put(written: Written): void {
    const { key, ends } = written.path
    this.all.set(key, written)
    if (ends.length > 0) this.#above.add('')
    for (const end of ends.slice(0, -1)) this.#above.add(key.slice(0, end))
  }
  clear(): void { this.all.clear(); this.#above.clear() }
}

/** The keys of a list of steps (`TreeWords.list`) as a map to nothing, in CBOR: how a judge is told names. */
function named(steps: Uint8Array): Uint8Array {
  const view = new DataView(steps.buffer, steps.byteOffset, steps.length), keys: Uint8Array[] = []
  for (let at = 0; at < steps.length;) {
    const size = view.getUint32(at, true), step = steps.subarray(at + 4, at += 4 + size)
    keys.push(keyIn(step))
  }
  keys.sort((a, b) => a.length - b.length || compareBytes(a, b))
  const out = headed(5, new Uint8Array(0), keys.length), all = new Uint8Array(out.length + keys.reduce((n, key) => n + key.length + 1, 0)).fill(0xf6)
  all.set(out)
  let at = out.length
  for (const key of keys) { all.set(key, at); at += key.length + 1 }
  return all
}
/** A key in CBOR as the tree gives it out: that of an amount with a mark before it (rust/core/tree/src/cbor.rs). */
function keyIn(step: Uint8Array): Uint8Array {
  if (step[0] === AMOUNT || step[0] === AMOUNTS) return Uint8Array.of(step[0] === AMOUNT ? 0xc8 : 0xc9, ...keyIn(step.subarray(1)))
  return step[0] === 3 ? wholeBytes(new DataView(step.buffer, step.byteOffset).getBigInt64(1, true)) : headed(step[0] === 1 ? 3 : 2, step.subarray(1))
}
function headed(major: number, bytes: Uint8Array, count = bytes.length): Uint8Array {
  const n = wholeBytes(BigInt(count)), out = new Uint8Array(n.length + bytes.length)
  out.set(n)
  out[0]! |= major << 5
  out.set(bytes, n.length)
  return out
}
/** A plain value longer than this lies in pieces, of which a tree from a witness has only the root. */
const LONG = 1_024

export class TopicNow {
  /** With all that counts, but for `#done`. Null: nothing is in it. */
  #tree: PartsTree | null
  readonly #done = new Writes()
  /** With all that counts and some of what the fact wrote. Undefined: none of that is in a tree. */
  #tried: PartsTree | null | undefined
  readonly #own = new Writes()
  /** Trees made in this call, to be given back. */
  readonly #made = new Set<PartsTree>()
  /** What the fact said that it will ask for. Nobody looks whether it is in memory before the call lacks something. */
  readonly #soon = new Map<string, WordPath>()
  /** Amounts that the fact knows to the last unit: it read them, or wrote them, and nothing was added since. Only these may be written over or dropped. */
  readonly #known = new Set<string>()
  /** Ways that are known to be maps in all that counts. */
  readonly #maps = new Set<string>()
  /** What was found in `#tree`, by path. While evidence is taken down each question is put to the tree again, since that is what notes it. */
  readonly #seen = new Map<string, Place>()
  /** Names and long values that were told, for a judge. */
  told: Uint8Array[] | null = null
  /** The keys of each edit, for a judge of a private state. */
  editKeys: Uint8Array[] | null = null

  /** `held`: it may have a row of the runner's, which stays out of what lists and sizes say. */
  constructor(readonly name: string, readonly source: TreeSource, tree: PartsTree | null, readonly held: boolean, readonly wants?: Map<string, Look>) { this.#tree = tree }

  // ---- the runner's row ----

  row(): Uint8Array | null { return this.#value(ROW_PATH) }
  setRow(row: Uint8Array): void { this.set(ROW_PATH, row) }
  /** Drops the runner's row when a child program declares `over: true` (C11). */
  dropRow(): void { this.set(ROW_PATH, null) }
  /** Whether nothing is in it, no row either. */
  get empty(): boolean { return this.#at(ROOT_PATH) === null }

  // ---- reading ----

  #full<T extends object | null>(what: string, path: WordPath, look: () => T | { readonly lacking: readonly Uint8Array[] }, again: Look): Exclude<T, { readonly lacking: readonly Uint8Array[] }> {
    for (;;) {
      const answer = look()
      if (answer === null || !('lacking' in answer)) return answer as Exclude<T, { readonly lacking: readonly Uint8Array[] }>
      try { this.source.bring(answer.lacking) } catch (error) {
        if (error instanceof Lacks) this.wants?.set(`${what} ${path.key}`, again)
        throw error
      }
    }
  }
  /** What was written at `path` and is in no tree, or the tree that says what stands there. */
  #at(path: WordPath): Written | PartsTree | null {
    const own = this.#own.at(path)
    if (own === 'across') this.#settle()
    else if (own !== null) return own
    if (this.#tried !== undefined) return this.#tried
    const done = this.#done.at(path)
    if (done === 'across') this.#flush()
    else if (done !== null) return done
    return this.#tree
  }
  /** The tree with all that was written at `path` and around it. */
  #treeAt(path: WordPath): PartsTree | null {
    const at = this.#at(path)
    if (at === null || !('path' in at)) return at
    if (this.#own.at(path) !== null) this.#settle(); else this.#flush()
    return this.#tried !== undefined ? this.#tried : this.#tree
  }

  /** Null: nothing. */
  get(path: WordPath): Uint8Array | null {
    const value = this.#value(path)
    if (path.is === 'amount') this.#known.add(path.key)
    return value
  }
  #value(path: WordPath): Uint8Array | null {
    const at = this.#at(path)
    if (at === null) return null
    if ('path' in at) return at.value
    const seen = this.#seenIn(at)?.get(path.key)
    if (seen !== undefined && (seen.kind === 'nothing' || seen.value !== undefined)) return seen.value ?? null
    const { words } = this.source, value = this.#full('get', path, () => words.value(at, path.bytes), (tree, words) => words.value(tree, path.bytes))
    if (value === null) this.#seenIn(at)?.set(path.key, NOWHERE)
    else if (value.length <= LONG && value[0]! >> 5 !== 4 && value[0]! >> 5 !== 5) this.#seenIn(at)?.set(path.key, placeOf(value))
    if (value !== null && this.told !== null && (value.length > LONG || value[0]! >> 5 === 4 || value[0]! >> 5 === 5)) this.told.push(value)
    return value
  }
  place(path: WordPath): Place {
    if (this.held && path.ends.length === 0) {
      const { kind, size } = this.#place(path), own = size - (size > 0 && this.row() !== null ? 1 : 0)
      return own === 0 ? NOWHERE : { kind, size: own }
    }
    return this.#place(path)
  }
  #place(path: WordPath): Place {
    const at = this.#at(path)
    if (at === null) return { kind: 'nothing', size: 0 }
    if ('path' in at) return at.value === null ? { kind: 'nothing', size: 0 } : placeOf(at.value)
    return this.#placeIn(at, path)
  }
  #seenIn(tree: PartsTree): Map<string, Place> | null { return tree === this.#tree && this.told === null ? this.#seen : null }
  #placeIn(tree: PartsTree, path: WordPath): Place {
    const seen = this.#seenIn(tree)?.get(path.key)
    if (seen !== undefined) return seen
    const { words } = this.source, place = placeFrom(this.#full('place', path, () => words.place(tree, path.bytes), (tree, words) => words.place(tree, path.bytes)))
    this.#seenIn(tree)?.set(path.key, place)
    return place
  }
  /** Keys of the map at `path`, each with its length before it; null where there is none. */
  list(path: WordPath, most: number, after: Uint8Array): Uint8Array | null {
    // One more than was asked for, since the row may be among them
    if (this.held && path.ends.length === 0) return this.place(path).kind === 'nothing' ? null : ownNames(this.#list(path, most + 1, after), most)
    return this.#list(path, most, after)
  }
  #list(path: WordPath, most: number, after: Uint8Array): Uint8Array | null {
    const tree = this.#treeAt(path)
    if (tree === null) return null
    const { words } = this.source, keys = this.#full('list', path, () => words.list(tree, path.bytes, most, after), (tree, words) => words.list(tree, path.bytes, most, after))
    if (keys !== null && keys.length > 0) this.told?.push(named(keys))
    return keys
  }
  /** Keys under which this has something else than `was`, both without any writes. */
  differ(was: TopicNow, path: WordPath, most: number, after: Uint8Array): Uint8Array {
    return this.held && path.ends.length === 0 ? ownNames(this.#differ(was, path, most + 1, after), most)! : this.#differ(was, path, most, after)
  }
  #differ(was: TopicNow, path: WordPath, most: number, after: Uint8Array): Uint8Array {
    const { words } = this.source, [from, to] = [was, this].map(t => t.#tree ?? this.source.empty()) as [PartsTree, PartsTree]
    return this.#full('differ', path, () => words.differ(from, to, path.bytes, most, after), () => null)!
  }

  /**
   * The fact will ask for this. If it isn't in memory it is fetched together with the first thing that the call can't go on without, so ways into several topics take
   * no longer than one. No answer depends on it. Evidence holds only what was asked for, so while that is taken down this does nothing.
   */
  soon(path: WordPath): void {
    if (this.wants !== undefined && this.#tree !== null && this.told === null) this.#soon.set(path.key, path)
  }
  /** The call ended for want of a part. */
  lacked(): void { for (const { key, bytes } of this.#soon.values()) this.wants!.set(`place ${key}`, (tree, words) => words.place(tree, bytes)) }

  // ---- writing ----

  /** `value`: one that the tree takes at this place (`TreeWords.isValue`), or null for nothing. */
  set(path: WordPath, value: Uint8Array | null): void {
    if (this.#own.at(path) === 'across') this.#settle()
    this.#own.put({ path, value })
  }
  /** Writes over an amount or drops it. Whoever adds to it asks nobody, so what stands there now may be more than the fact expects: it has to have looked. */
  setAmount(path: WordPath, value: Uint8Array | null): void {
    if (!this.#known.has(path.key)) throw new Stopped('message', 'it writes over an amount that it has not read, or that it has added to since')
    this.set(path, value)
  }
  /** Drops a table of amounts that has none any more. */
  dropTable(path: WordPath): void {
    const { kind, size } = this.place(path)
    if (kind === 'nothing') return
    if (size > 0) throw new Stopped('message', 'it drops a table with amounts in it')
    this.set(path, null)
  }
  /** Adds to an amount. `bounded`: the fact writes the topic, so what comes of it is known before its outcome is, and more than the largest amount ends the call. */
  addIn(path: WordPath, value: Uint8Array, bounded = false): void {
    const before = this.#value(path), held = before === null ? 0n : wholeOf(before)
    // Only somebody else's evidence could show that
    if (held === null) throw new Stopped('message', 'something else than an amount stands in place of one')
    const sum = held === 0n ? value : wholeBytes(held + wholeOf(value)!)
    if (bounded && !isAmount(sum)) throw new Stopped('message', 'what it adds comes to more than the largest amount')
    this.#known.delete(path.key)
    this.set(path, sum)
  }
  /** All of the amount `from` is added to that at `to`. What there is of both together stays the same, so this needs no bound and no look. */
  move(from: WordPath, to: WordPath): void {
    const all = this.#value(from)
    if (all === null || from.key === to.key) return
    this.set(from, null)
    this.#known.delete(from.key)
    this.addIn(to, all)
  }
  /**
   * Leaves a row where the fact needn't look. A row with greater bytes and a map stay as they are, and a row on the way gives way to a map. So any number of these come to the
   * same in any order, and none can fail. It isn't for anything that counts by how much it is: that is an amount.
   */
  offer(path: WordPath, value: Uint8Array): void {
    for (let steps = 1; steps < path.ends.length; steps++) {
      const way = upTo(path, steps), { kind } = this.place(way)
      if (kind === 'nothing') break
      if (kind !== 'map') { this.set(way, MAP); break }
    }
    const { kind } = this.place(path)
    if (kind === 'map' || kind === 'list') return
    const before = this.#value(path)
    if (before === null || compareBytes(before, value) < 0) this.set(path, value)
  }

  /**
   * Before what the fact wrote counts: whether it can be written, which is the program's fault if not, with all that it takes in memory. `now`: it goes into a tree
   * of its own at once, and doesn't wait for the other facts.
   */
  prepare(now: boolean): void {
    // Whoever writes over an amount has read it in the same call
    this.#known.clear()
    if (this.#own.size === 0) return
    // What goes can change the place of what stands beside it, so only the tree knows what it takes
    const inTree = now || this.#tried !== undefined || [...this.#own.all.values()].some(({ path, value }) => value === null || this.#done.at(path) === 'across' || !this.#way(path))
    if (inTree) { this.#settle(); return }
    for (const { path } of this.#own.all.values()) if (this.#done.at(path) === null && this.#tree !== null) this.#kindIn(this.#tree, path)
  }
  /** What the fact wrote counts, after `prepare`. */
  commit(): void {
    this.#known.clear()
    this.#soon.clear()
    if (this.#tried === undefined) {
      for (const written of this.#own.all.values()) { this.#forgetMaps(written); this.#done.put(written) }
      this.#own.clear()
      return
    }
    this.#becomes(this.#tried)
    this.#tried = undefined
    this.#maps.clear()
  }
  /** Whether all that leads to `path` are maps that stand there already, without what the fact wrote: that lies below them, and is no reason to put it into a tree of its own. */
  #way(path: WordPath): boolean {
    for (let steps = path.ends.length - 1; steps > 0; steps--) {
      const key = path.key.slice(0, path.ends[steps - 1])
      if (this.#maps.has(key)) return true
      if (this.#counted(upTo(path, steps)) !== 'map') return false
      this.#maps.add(key)
    }
    return true
  }
  /** What stands at `path` in all that counts. */
  #counted(path: WordPath): PlaceKind {
    const done = this.#done.at(path)
    if (done !== null && done !== 'across') return done.value === null ? 'nothing' : placeOf(done.value).kind
    // What counts was written below maps, or it would be in the tree
    if (done === 'across' && this.#done.below(path)) return 'map'
    if (done === 'across') this.#flush()
    return this.#tree === null ? 'nothing' : this.#kindIn(this.#tree, path)
  }
  #forgetMaps({ path: { key } }: Written): void { if (this.#maps.has(key)) for (const way of this.#maps) if (way.startsWith(key)) this.#maps.delete(way) }
  /** Nothing that the fact wrote counts. */
  drop(): void {
    this.#known.clear()
    this.#soon.clear()
    this.#own.clear()
    this.#tried = undefined
    this.#maps.clear()
  }

  /** What counts by now, for whoever may have to come `back` to it. */
  mark(): PartsTree | null { return this.tree() }
  back(to: PartsTree | null): void {
    this.drop()
    this.#done.clear()
    this.#becomes(to)
  }

  #flush(): void {
    if (this.#done.size === 0) return
    this.#becomes(this.#edit(this.#tree, this.#done))
    this.#done.clear()
  }
  #becomes(tree: PartsTree | null): void {
    if (tree !== this.#tree) this.#seen.clear()
    this.#tree = tree
  }
  #settle(): void {
    if (this.#tried === undefined) this.#flush()
    this.#tried = this.#edit(this.#tried === undefined ? this.#tree : this.#tried, this.#own)
    this.#own.clear()
  }

  #edit(from: PartsTree | null, writes: Writes): PartsTree | null {
    const { source } = this
    let tree = from ?? source.empty(), emptied = false
    const known = new Set<string>(), edits: [Uint8Array, Uint8Array | null][] = []
    for (const { path, value } of writes.all.values()) {
      if (value === null) {
        // What isn't there needn't go
        if (this.#kindIn(tree, path) === 'nothing') continue
        emptied = true
      } else {
        for (let steps = 1; steps < path.ends.length; steps++) {
          const key = path.key.slice(0, path.ends[steps - 1])
          if (known.has(key)) continue
          const way = upTo(path, steps), kind = this.#kindIn(tree, way)
          if (kind === 'nothing') tree = this.#with(tree, [[way.bytes, MAP]])
          else if (kind !== 'map' && kind !== 'list') throw new Stopped('message', 'it writes below a value that has no places')
          known.add(key)
        }
      }
      edits.push([path.bytes, value])
    }
    if (edits.length === 0) return from
    tree = this.#with(tree, edits)
    // A topic with nothing in it is as one that never was
    return emptied && this.#countOf(tree) === 0 ? null : tree
  }
  #kindIn(tree: PartsTree, path: WordPath): PlaceKind { return this.#placeIn(tree, path).kind }
  #countOf(tree: PartsTree): number {
    const root = this.source.words.place(tree, NO_STEPS)
    return 'kind' in root ? root.count : 1
  }
  #with(tree: PartsTree, edits: WordEdits): PartsTree {
    for (;;) {
      let next: PartsTree | NotShown
      try { next = this.source.edit(tree, edits); if (!('found' in next) && this.editKeys !== null) this.editKeys.push(this.source.keysFor!(tree, edits)) } catch (error) {
        // The tree says so of edits that make no sense, such as one behind the end of a list
        if (error instanceof Error && /^STATE_TREE_(?:EDIT|VALUE)/u.test(error.message)) throw new Stopped('message', error.message)
        throw error
      }
      if (!('found' in next)) { this.#made.add(next); return next }
      this.source.bring([next.digest])
    }
  }

  // ---- at the end of a fact or a batch ----

  /** The tree with all that counts. Null: nothing is in it. It is given back with the others, unless `keep` takes it. */
  tree(): PartsTree | null { this.#flush(); return this.#tree }
  keep(tree: PartsTree): void { this.#made.delete(tree) }
  /** Gives back the trees of the call that nobody kept. */
  end(): void { for (const tree of this.#made) this.source.release(tree); this.#made.clear() }
}
const NO_STEPS = new Uint8Array(4)
/** The first `most` of these keys, each with its length before it, without the runner's. */
function ownNames(keys: Uint8Array | null, most: number): Uint8Array | null {
  if (keys === null) return null
  const out: Uint8Array[] = []
  for (let at = 0; at < keys.length && out.length < most;) {
    const end = at + 4 + sizeAt(keys, at)
    if (end - at !== 5 || keys[at + 4] !== 1) out.push(keys.subarray(at, end))
    at = end
  }
  return joinBytes(out)
}
export const ROOT_PATH: WordPath = { bytes: NO_STEPS, key: '', ends: [], is: 'row' }
