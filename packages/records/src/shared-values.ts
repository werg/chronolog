import {
  assertCanonicalCbor,
  bytesToHex,
  decodeUtf8,
  DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor,
  hexToBytes,
  sha256Sync,
  utf8,
  type CborValue,
} from '@chronolog/canonical'
import { prepareCasNode, type CasPartition, type ContentAddressedStore, type PreparedCasNode } from './cas.js'

/** JSON values have one Merkle representation, irrespective of which subtrees arrived by reference. */
export type SharedJsonValue = null | boolean | number | string | readonly SharedJsonValue[] | { readonly [key: string]: SharedJsonValue }
export type SharedValueInput = null | boolean | number | string | SharedReference | readonly SharedValueInput[] | { readonly [key: string]: SharedValueInput }

const REFERENCE = Symbol('chronolog.sharedReference')
const references = new WeakSet<object>()
export interface SharedReference { readonly ref: string; readonly [REFERENCE]: true }

/** A typed hole, never inferred from an ordinary JSON string or object. */
export function sharedRef(refOrHash: string): SharedReference {
  const value: SharedReference = Object.freeze({ ref: refOf(hashOf(refOrHash)), [REFERENCE]: true as const })
  references.add(value)
  return value
}

export function isSharedRef(value: unknown): value is SharedReference {
  return value !== null && typeof value === 'object' && references.has(value)
}

export interface SharedValueLimits {
  /** Logical JSON nesting, excluding the bounded internal map trie (default 128). */
  readonly maxDepth?: number
  /** Total nodes visited/written by one operation, including repeated logical uses (default 5 million). */
  readonly maxNodes?: number
  /** Total encoded bytes visited/written by one operation (default 512 MiB). */
  readonly maxBytes?: number
  /** Members per object/array (default 1 million). */
  readonly maxEntries?: number
}

export interface SharedValueReadOptions extends SharedValueLimits {
  /** Charge each visited node, including repeated reads, without depending on the CAS cache. */
  readonly onRead?: (encodedBytes: number) => void
}

export interface SharedValueWriteOptions extends SharedValueLimits {
  /** Join an active CAS replay batch; ordinary writes remain durable, even during other batches. */
  readonly staged?: boolean
}

export class SharedValueMissingDependencyError extends Error {
  readonly code = 'SHARED_VALUE_MISSING_DEPENDENCY'
  constructor(readonly hash: string, readonly partition: CasPartition | 'any') {
    super(`SHARED_VALUE_MISSING_DEPENDENCY:${hash}:${partition}`)
    this.name = 'SharedValueMissingDependencyError'
  }
}

const FORMAT = 'chronolog-shared/v2'
// A small object needs one bounded index page, not a separate CAS node per field.
// This is part of the canonical format, so every insertion order uses the same buckets.
const LEAF_ENTRIES = 16
const HEX32 = /^[0-9a-f]{64}$/u
const TEXT_CHUNK_BYTES = 65_536
const MAX_KEY_BYTES = 65_536
const MAX_NODE_BYTES = 4 * 1024 * 1024
type ReadPartition = CasPartition | 'any'
type Entry = readonly [key: string, hash: string]
type ValueNode =
  | { readonly kind: 'scalar'; readonly value: null | boolean | number | string }
  | { readonly kind: 'text'; readonly bytes: number; readonly chunks: readonly string[] }
  | { readonly kind: 'object' | 'array'; readonly size: number; readonly root: string | null }
type TrieNode =
  | { readonly kind: 'leaf'; readonly prefix: string; readonly entries: readonly Entry[]; readonly size: number }
  | { readonly kind: 'branch'; readonly prefix: string; readonly left: string; readonly right: string; readonly size: number }
type Node = ValueNode | TrieNode | { readonly kind: 'chunk'; readonly bytes: Uint8Array }
interface TrieSummary { readonly hash: string; readonly prefix: string; readonly size: number }

/** Host-only memoization: neither cache membership nor decoding cost affects logical fuel. */
class BoundedCache<T> {
  readonly #items = new Map<string, { readonly value: T; readonly bytes: number }>()
  #bytes = 0
  constructor(readonly maxEntries: number, readonly maxBytes: number) {}
  get(key: string): T | undefined {
    const item = this.#items.get(key)
    if (item === undefined) return undefined
    this.#items.delete(key)
    this.#items.set(key, item)
    return item.value
  }
  set(key: string, value: T, bytes: number): void {
    if (bytes > this.maxBytes) return
    const previous = this.#items.get(key)
    if (previous !== undefined) { this.#items.delete(key); this.#bytes -= previous.bytes }
    this.#items.set(key, { value, bytes })
    this.#bytes += bytes
    while (this.#items.size > this.maxEntries || this.#bytes > this.maxBytes) {
      const oldest = this.#items.keys().next().value!
      this.#bytes -= this.#items.get(oldest)!.bytes
      this.#items.delete(oldest)
    }
  }
}

interface DecodedNode { readonly node: Node; readonly links: readonly string[] }
const decodedCaches = new WeakMap<ContentAddressedStore, BoundedCache<DecodedNode>>()
const keyDigests = new BoundedCache<string>(8192, 4 * 1024 * 1024)
const preparedValues = new BoundedCache<PreparedCasNode>(8192, 16 * 1024 * 1024)
const byteBits = Array.from({ length: 256 }, (_, byte) => byte.toString(2).padStart(8, '0'))
function bitsOf(bytes: Uint8Array): string { return [...bytes].map(byte => byteBits[byte]!).join('') }

function fail(code: string): never { throw new Error(code) }
function hashOf(ref: string): string {
  if (typeof ref !== 'string') return fail('SHARED_VALUE_REF_INVALID')
  const hash = ref.startsWith('cas:sha256-') ? ref.slice(11) : ref
  if (!HEX32.test(hash)) return fail('SHARED_VALUE_REF_INVALID')
  return hash
}
function refOf(hash: string): string { return `cas:sha256-${hash}` }
function hashBytes(value: CborValue | undefined): string {
  if (!(value instanceof Uint8Array) || value.byteLength !== 32) return fail('SHARED_VALUE_NODE_INVALID')
  return bytesToHex(value)
}
function integer(value: CborValue | undefined): number {
  if (typeof value !== 'bigint' || value < 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) return fail('SHARED_VALUE_NODE_INVALID')
  return Number(value)
}
function keyBits(key: string): string {
  const cached = keyDigests.get(key)
  if (cached !== undefined) return cached
  const bytes = utf8(key)
  if (bytes.byteLength > MAX_KEY_BYTES) return fail('SHARED_VALUE_KEY_TOO_LARGE')
  const bits = bitsOf(sha256Sync(bytes))
  keyDigests.set(key, bits, 128 + key.length * 2 + bits.length * 2)
  return bits
}
function commonPrefix(a: string, b: string): string {
  let n = 0
  while (n < a.length && n < b.length && a[n] === b[n]) n++
  return a.slice(0, n)
}
function plainObject(value: object): boolean {
  const prototype: unknown = Object.getPrototypeOf(value)
  return prototype === Object.prototype || prototype === null
}
function defineValue(object: Record<string, SharedJsonValue>, key: string, value: SharedJsonValue): void {
  Object.defineProperty(object, key, { value, enumerable: true, configurable: true, writable: true })
}
function inputEntries(value: object): readonly [string, unknown][] {
  if (!plainObject(value) || Object.getOwnPropertySymbols(value).length !== 0) return fail('SHARED_VALUE_INPUT_INVALID')
  return Object.keys(value).sort().map(key => {
    const descriptor = Object.getOwnPropertyDescriptor(value, key)!
    if (!('value' in descriptor)) return fail('SHARED_VALUE_INPUT_INVALID')
    return [key, descriptor.value]
  })
}

class Work {
  readonly maxDepth: number
  readonly maxNodes: number
  readonly maxBytes: number
  readonly maxEntries: number
  #nodes = 0
  #bytes = 0
  readonly cache: BoundedCache<DecodedNode>
  constructor(readonly cas: ContentAddressedStore, readonly partition: ReadPartition, limits: SharedValueLimits, readonly onRead?: (encodedBytes: number) => void, readonly staged = false) {
    let cache = decodedCaches.get(cas)
    if (cache === undefined) {
      cache = new BoundedCache<DecodedNode>(8192, 16 * 1024 * 1024)
      decodedCaches.set(cas, cache)
    }
    this.cache = cache
    const bound = (value: number | undefined, fallback: number): number => {
      const result = value ?? fallback
      if (!Number.isSafeInteger(result) || result < 1) return fail('SHARED_VALUE_LIMIT_INVALID')
      return result
    }
    this.maxDepth = bound(limits.maxDepth, 128)
    if (this.maxDepth > 256) fail('SHARED_VALUE_LIMIT_INVALID')
    this.maxNodes = bound(limits.maxNodes, 5_000_000)
    this.maxBytes = bound(limits.maxBytes, 512 * 1024 * 1024)
    this.maxEntries = bound(limits.maxEntries, 1_000_000)
  }
  depth(depth: number): void { if (depth > this.maxDepth) fail('SHARED_VALUE_DEPTH_EXCEEDED') }
  entries(size: number): void { if (size > this.maxEntries) fail('SHARED_VALUE_ENTRIES_EXCEEDED') }
  charge(bytes: number): void {
    this.#nodes++
    this.#bytes += bytes
    if (this.#nodes > this.maxNodes) fail('SHARED_VALUE_NODES_EXCEEDED')
    if (this.#bytes > this.maxBytes) fail('SHARED_VALUE_BYTES_EXCEEDED')
  }
  async get(hash: string): Promise<Node> {
    const raw = await this.cas.get(hash, this.partition)
    return this.accept(hash, raw)
  }
  getSync(hash: string): Node {
    return this.accept(hash, this.cas.getSync(hash, this.partition))
  }
  chargeRead(bytes: number): void {
    this.charge(bytes)
    this.onRead?.(bytes)
  }
  private accept(hash: string, raw: ReturnType<ContentAddressedStore['getSync']>): Node {
    if (raw === null) throw new SharedValueMissingDependencyError(hash, this.partition)
    if (raw.bytes.byteLength > MAX_NODE_BYTES) return fail('SHARED_VALUE_NODE_TOO_LARGE')
    this.chargeRead(raw.bytes.byteLength)
    let decoded = this.cache.get(hash)
    if (decoded === undefined) {
      const { node, links } = decodeNode(raw.bytes)
      decoded = { node, links: [...new Set(links)].sort() }
      // Bound decoded strings, links and object overhead as well as the raw payload size.
      this.cache.set(hash, decoded, 1024 + raw.bytes.byteLength * 4 + decoded.links.length * 128)
    }
    const { node, links } = decoded
    if (raw.links.length !== links.length || raw.links.some((link, i) => link !== links[i])) return fail('SHARED_VALUE_LINKS_INVALID')
    if ('size' in node) this.entries(node.size)
    return node
  }
  async put(fields: readonly CborValue[] | (() => readonly CborValue[]), links: readonly string[], partition: CasPartition, key?: string): Promise<string> {
    // Container keys use their existing hexadecimal child hashes, so cache hits need neither
    // temporary byte arrays nor canonical encoding. Scalar tuples are already JSON-safe.
    // Bulk text chunks bypass the memo rather than allocating large hexadecimal keys.
    if (key === undefined && typeof fields !== 'function' && fields[0] !== 'chunk') key = JSON.stringify(fields)
    let prepared = key === undefined ? undefined : preparedValues.get(key)
    let raw: readonly CborValue[] | undefined
    if (prepared === undefined) {
      raw = [FORMAT, ...(typeof fields === 'function' ? fields() : fields)]
      const bytes = encodeCanonicalCbor(raw)
      if (bytes.byteLength > MAX_NODE_BYTES) return fail('SHARED_VALUE_NODE_TOO_LARGE')
      prepared = prepareCasNode(bytes, links)
      if (key !== undefined) preparedValues.set(key, prepared, 512 + key.length * 2 + prepared.byteLength * 2 + links.length * 128)
    }
    // Decoded metadata has its own per-CAS budget. Do not retain a second copy in
    // the global prepared-work memo or rebuild lazy fields when this CAS is warm.
    let decoded: DecodedNode | undefined
    if (this.cache.get(prepared.hash) === undefined) {
      const { node, links: decodedLinks } = parseNode(raw ?? [FORMAT, ...(typeof fields === 'function' ? fields() : fields)])
      decoded = { node, links: [...new Set(decodedLinks)].sort() }
    }
    this.charge(prepared.byteLength)
    const hash = await this.cas.putPrepared(prepared, partition, { staged: this.staged })
    // Construction already has the validated logical node. Preserve it instead of decoding our
    // own bytes on the first read; accept() still checks CAS residency, scope, links and charges.
    if (decoded !== undefined) this.cache.set(hash, decoded, 1024 + prepared.byteLength * 4 + decoded.links.length * 128)
    return hash
  }
}

function decodeNode(bytes: Uint8Array): { readonly node: Node; readonly links: readonly string[] } {
  const decoded = assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
  if (!Array.isArray(decoded)) return fail('SHARED_VALUE_NODE_INVALID')
  return parseNode(decoded)
}

function parseNode(raw: readonly CborValue[]): DecodedNode {
  if (raw[0] !== FORMAT || typeof raw[1] !== 'string') return fail('SHARED_VALUE_NODE_INVALID')
  const kind = raw[1]
  if (kind === 'null' && raw.length === 2) return { node: { kind: 'scalar', value: null }, links: [] }
  if (kind === 'boolean' && raw.length === 3 && typeof raw[2] === 'boolean') return { node: { kind: 'scalar', value: raw[2] }, links: [] }
  if (kind === 'number' && raw.length === 3 && typeof raw[2] === 'string') {
    const value = Number(raw[2])
    if (!Number.isFinite(value) || JSON.stringify(value) !== raw[2]) return fail('SHARED_VALUE_NODE_INVALID')
    return { node: { kind: 'scalar', value }, links: [] }
  }
  if (kind === 'string' && raw.length === 3 && typeof raw[2] === 'string' && utf8(raw[2]).byteLength <= TEXT_CHUNK_BYTES) {
    return { node: { kind: 'scalar', value: raw[2] }, links: [] }
  }
  if (kind === 'text' && raw.length === 4 && Array.isArray(raw[3])) {
    const size = integer(raw[2])
    const chunks = raw[3].map(hashBytes)
    if (size <= TEXT_CHUNK_BYTES || chunks.length !== Math.ceil(size / TEXT_CHUNK_BYTES)) return fail('SHARED_VALUE_NODE_INVALID')
    return { node: { kind: 'text', bytes: size, chunks }, links: chunks }
  }
  if (kind === 'chunk' && raw.length === 3 && raw[2] instanceof Uint8Array && raw[2].byteLength > 0 && raw[2].byteLength <= TEXT_CHUNK_BYTES) {
    return { node: { kind: 'chunk', bytes: raw[2].slice() }, links: [] }
  }
  if ((kind === 'object' || kind === 'array') && raw.length === 4) {
    const size = integer(raw[2])
    const root = raw[3] === null ? null : hashBytes(raw[3])
    if ((size === 0) !== (root === null)) return fail('SHARED_VALUE_NODE_INVALID')
    return { node: { kind, size, root }, links: root === null ? [] : [root] }
  }
  if (kind === 'leaf' && raw.length === 3 && Array.isArray(raw[2]) && raw[2].length > 0) {
    const entries: Entry[] = []
    let prefix: string | undefined
    for (const candidate of raw[2]) {
      if (!Array.isArray(candidate)) return fail('SHARED_VALUE_NODE_INVALID')
      const item: readonly CborValue[] = candidate
      if (item.length !== 2 || typeof item[0] !== 'string') return fail('SHARED_VALUE_NODE_INVALID')
      if (entries.length > 0 && entries[entries.length - 1]![0] >= item[0]) return fail('SHARED_VALUE_NODE_INVALID')
      const bits = keyBits(item[0])
      prefix = prefix === undefined ? bits : commonPrefix(prefix, bits)
      entries.push([item[0], hashBytes(item[1])])
    }
    // Equal full key digests cannot be split, even if their collision bucket exceeds the bound.
    if (entries.length > LEAF_ENTRIES && prefix!.length !== 256) return fail('SHARED_VALUE_NODE_INVALID')
    return { node: { kind: 'leaf', prefix: prefix!, entries, size: entries.length }, links: entries.map(([, hash]) => hash) }
  }
  if (kind === 'branch' && raw.length === 6 && typeof raw[2] === 'string' && /^[01]{0,255}$/u.test(raw[2])) {
    const size = integer(raw[3]), left = hashBytes(raw[4]), right = hashBytes(raw[5])
    if (size <= LEAF_ENTRIES || left === right) return fail('SHARED_VALUE_NODE_INVALID')
    return { node: { kind: 'branch', prefix: raw[2], size, left, right }, links: [left, right] }
  }
  return fail('SHARED_VALUE_NODE_INVALID')
}

async function trie(work: Work, hash: string, expectedPrefix = ''): Promise<TrieNode> {
  return assertTrie(await work.get(hash), expectedPrefix)
}
function assertTrie(node: Node, expectedPrefix = ''): TrieNode {
  if ((node.kind !== 'leaf' && node.kind !== 'branch') || !node.prefix.startsWith(expectedPrefix)) return fail('SHARED_VALUE_TRIE_INVALID')
  return node
}
function childrenMatch(node: Extract<TrieNode, { kind: 'branch' }>, left: TrieSummary, right: TrieSummary): void {
  if (!left.prefix.startsWith(`${node.prefix}0`) || !right.prefix.startsWith(`${node.prefix}1`) || left.size + right.size !== node.size) fail('SHARED_VALUE_TRIE_INVALID')
}
async function writeLeaf(work: Work, entries: readonly Entry[], partition: CasPartition): Promise<TrieSummary> {
  work.entries(entries.length)
  const sorted = [...entries].sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
  let prefix = keyBits(sorted[0]![0])
  for (const [key] of sorted.slice(1)) prefix = commonPrefix(prefix, keyBits(key))
  const hash = await work.put(() => ['leaf', sorted.map(([key, child]) => [key, hexToBytes(child)])],
    sorted.map(([, child]) => child), partition, JSON.stringify(['leaf', sorted]))
  return { hash, prefix, size: entries.length }
}
async function writeBranch(work: Work, left: TrieSummary, right: TrieSummary, partition: CasPartition): Promise<TrieSummary> {
  const prefix = commonPrefix(left.prefix, right.prefix)
  if (!left.prefix.startsWith(`${prefix}0`) || !right.prefix.startsWith(`${prefix}1`)) return fail('SHARED_VALUE_TRIE_INVALID')
  const size = left.size + right.size
  work.entries(size)
  if (size <= LEAF_ENTRIES) {
    const a = await trie(work, left.hash), b = await trie(work, right.hash)
    if (a.kind !== 'leaf' || b.kind !== 'leaf' || a.size !== left.size || b.size !== right.size ||
      a.prefix !== left.prefix || b.prefix !== right.prefix) return fail('SHARED_VALUE_TRIE_INVALID')
    return writeLeaf(work, [...a.entries, ...b.entries], partition)
  }
  const hash = await work.put(() => ['branch', prefix, BigInt(size), hexToBytes(left.hash), hexToBytes(right.hash)], [left.hash, right.hash], partition,
    JSON.stringify(['branch', prefix, size, left.hash, right.hash]))
  return { hash, prefix, size }
}
async function buildTrie(work: Work, entries: readonly Entry[], partition: CasPartition): Promise<TrieSummary | null> {
  if (entries.length === 0) return null
  const sorted = entries.map(entry => ({ entry, bits: keyBits(entry[0]) })).sort((a, b) => a.bits < b.bits ? -1 : a.bits > b.bits ? 1 : a.entry[0] < b.entry[0] ? -1 : 1)
  const build = async (start: number, end: number): Promise<TrieSummary> => {
    const prefix = commonPrefix(sorted[start]!.bits, sorted[end - 1]!.bits)
    if (end - start <= LEAF_ENTRIES || prefix.length === 256) return writeLeaf(work, sorted.slice(start, end).map(item => item.entry), partition)
    let low = start + 1, high = end - 1
    while (low < high) {
      const mid = (low + high) >>> 1
      if (sorted[mid]!.bits[prefix.length] === '0') low = mid + 1
      else high = mid
    }
    const left = await build(start, low), right = await build(low, end)
    return writeBranch(work, left, right, partition)
  }
  return build(0, sorted.length)
}

type ReadSteps<T> = Generator<string, T, Node>

async function readAsync<T>(work: Work, steps: ReadSteps<T>): Promise<T> {
  let next = steps.next()
  while (!next.done) next = steps.next(await work.get(next.value))
  return next.value
}
function readSync<T>(work: Work, steps: ReadSteps<T>): T {
  let next = steps.next()
  while (!next.done) next = steps.next(work.getSync(next.value))
  return next.value
}

function* readText(work: Work, node: Extract<ValueNode, { kind: 'text' }>): ReadSteps<string> {
  if (node.bytes > work.maxBytes) return fail('SHARED_VALUE_BYTES_EXCEEDED')
  const bytes = new Uint8Array(node.bytes)
  for (let i = 0; i < node.chunks.length; i++) {
    const chunk = yield node.chunks[i]!
    const size = Math.min(TEXT_CHUNK_BYTES, node.bytes - i * TEXT_CHUNK_BYTES)
    if (chunk.kind !== 'chunk' || chunk.bytes.byteLength !== size) return fail('SHARED_VALUE_TEXT_INVALID')
    bytes.set(chunk.bytes, i * TEXT_CHUNK_BYTES)
  }
  return decodeUtf8(bytes)
}

function* readValueSteps(work: Work, hash: string, depth: number, active: Set<string>, materialize: boolean): ReadSteps<SharedJsonValue> {
  work.depth(depth)
  if (active.has(hash)) return fail('SHARED_VALUE_CYCLE')
  active.add(hash)
  try {
    const node = yield hash
    if (node.kind === 'scalar') return node.value
    if (node.kind === 'text') return yield* readText(work, node)
    if (node.kind !== 'object' && node.kind !== 'array') return fail('SHARED_VALUE_TYPE_INVALID')
    const out: Record<string, SharedJsonValue> = {}
    const array: SharedJsonValue[] = []
    function* walk(root: string, prefix: string): ReadSteps<TrieSummary> {
      const branch = assertTrie(yield root, prefix)
      if (branch.kind === 'leaf') {
        for (const [key, child] of branch.entries) {
          let index = -1
          if (node.kind === 'array') {
            index = Number(key)
            if (!Number.isSafeInteger(index) || index < 0 || index >= node.size || String(index) !== key) return fail('SHARED_VALUE_ARRAY_INVALID')
          }
          const value = yield* readValueSteps(work, child, depth + 1, active, materialize)
          if (materialize) {
            if (node.kind === 'array') array[index] = value
            else defineValue(out, key, value)
          }
        }
      } else {
        const left = yield* walk(branch.left, `${branch.prefix}0`)
        const right = yield* walk(branch.right, `${branch.prefix}1`)
        childrenMatch(branch, left, right)
      }
      return { hash: root, prefix: branch.prefix, size: branch.size }
    }
    if (node.root !== null && (yield* walk(node.root, '')).size !== node.size) return fail('SHARED_VALUE_TRIE_INVALID')
    return materialize ? node.kind === 'array' ? array : out : null
  } finally { active.delete(hash) }
}

function readValue(work: Work, hash: string, depth: number, active: Set<string>, materialize: boolean): Promise<SharedJsonValue> {
  return readAsync(work, readValueSteps(work, hash, depth, active, materialize))
}

async function writeValue(work: Work, value: unknown, partition: CasPartition, depth: number, active: Set<object>): Promise<string> {
  work.depth(depth)
  if (isSharedRef(value)) {
    const hash = hashOf(value.ref)
    await readValue(work, hash, depth, new Set(), false)
    return hash
  }
  if (value === null) return work.put(['null'], [], partition)
  if (typeof value === 'boolean') return work.put(['boolean', value], [], partition)
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) return fail('SHARED_VALUE_INPUT_INVALID')
    return work.put(['number', JSON.stringify(value)], [], partition)
  }
  if (typeof value === 'string') {
    const bytes = utf8(value)
    if (bytes.byteLength <= TEXT_CHUNK_BYTES) return work.put(['string', value], [], partition)
    if (bytes.byteLength > work.maxBytes) return fail('SHARED_VALUE_BYTES_EXCEEDED')
    const chunks: string[] = []
    for (let offset = 0; offset < bytes.byteLength; offset += TEXT_CHUNK_BYTES) chunks.push(await work.put(['chunk', bytes.subarray(offset, offset + TEXT_CHUNK_BYTES)], [], partition))
    return work.put(() => ['text', BigInt(bytes.byteLength), chunks.map(hexToBytes)], chunks, partition, JSON.stringify(['text', bytes.byteLength, chunks]))
  }
  if (typeof value !== 'object' || active.has(value)) return fail(typeof value === 'object' ? 'SHARED_VALUE_CYCLE' : 'SHARED_VALUE_INPUT_INVALID')
  active.add(value)
  try {
    const array = Array.isArray(value)
    if (array) work.entries(value.length)
    const entries: readonly [string, unknown][] = array
      ? Array.from({ length: value.length }, (_, index) => {
        const descriptor = Object.getOwnPropertyDescriptor(value, String(index))
        if (descriptor === undefined || !('value' in descriptor)) return fail('SHARED_VALUE_INPUT_INVALID')
        return [String(index), descriptor.value]
      })
      : inputEntries(value)
    if (array && (Object.keys(value).length !== value.length || Object.getOwnPropertySymbols(value).length > 0)) return fail('SHARED_VALUE_INPUT_INVALID')
    work.entries(entries.length)
    const children: Entry[] = []
    for (const [key, child] of entries) children.push([key, await writeValue(work, child, partition, depth + 1, active)])
    const root = await buildTrie(work, children, partition)
    const kind = array ? 'array' : 'object'
    return work.put(() => [kind, BigInt(entries.length), root === null ? null : hexToBytes(root.hash)], root === null ? [] : [root.hash], partition,
      JSON.stringify([kind, entries.length, root?.hash ?? null]))
  } finally { active.delete(value) }
}

/** Store JSON with explicit shared holes; a public root can reference public descendants only. */
export async function putSharedValue(cas: ContentAddressedStore, value: SharedValueInput, partition: CasPartition = 'private', options: SharedValueWriteOptions = {}): Promise<string> {
  const work = new Work(cas, partition === 'public' ? 'public' : 'any', options, undefined, options.staged === true)
  return refOf(await writeValue(work, value, partition, 0, new Set()))
}

/** Expand typed storage nodes to ordinary JSON; references never leak into the logical value. */
export async function readSharedValue<T extends SharedJsonValue = SharedJsonValue>(cas: ContentAddressedStore, ref: string, partition: ReadPartition = 'any', options: SharedValueReadOptions = {}): Promise<T> {
  return await readValue(new Work(cas, partition, options, options.onRead), hashOf(ref), 0, new Set(), true) as T
}

/** Read an already-resident value; a cold node is an explicit dependency, never a missing value. */
export function readSharedValueSync<T extends SharedJsonValue = SharedJsonValue>(cas: ContentAddressedStore, ref: string, partition: ReadPartition = 'any', options: SharedValueReadOptions = {}): T {
  const work = new Work(cas, partition, options, options.onRead)
  return readSync(work, readValueSteps(work, hashOf(ref), 0, new Set(), true)) as T
}

/** Fully check a graph without retaining its materialized object/array values. */
export async function validateSharedValue(cas: ContentAddressedStore, ref: string, partition: ReadPartition = 'any', options: SharedValueReadOptions = {}): Promise<void> {
  await readValue(new Work(cas, partition, options, options.onRead), hashOf(ref), 0, new Set(), false)
}

export async function putSharedMap(cas: ContentAddressedStore, value: Readonly<Record<string, SharedValueInput>>, partition: CasPartition = 'private', options: SharedValueWriteOptions = {}): Promise<string> {
  if (!plainObject(value) || isSharedRef(value)) return fail('SHARED_VALUE_MAP_REQUIRED')
  return putSharedValue(cas, value, partition, options)
}

export async function readSharedMap(cas: ContentAddressedStore, ref: string, partition: ReadPartition = 'any', options: SharedValueReadOptions = {}): Promise<Record<string, SharedJsonValue>> {
  const value = await readSharedValue(cas, ref, partition, options)
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return fail('SHARED_VALUE_MAP_REQUIRED')
  return value as Record<string, SharedJsonValue>
}
export const getSharedMap = readSharedMap

function* mapSizeSteps(ref: string): ReadSteps<number> {
  const node = yield hashOf(ref)
  if (node.kind !== 'object') return fail('SHARED_VALUE_MAP_REQUIRED')
  return node.size
}

/** Read the committed object size from its canonical root, without loading its entries. */
export function sharedMapSize(cas: ContentAddressedStore, ref: string, partition: ReadPartition = 'any', options: SharedValueReadOptions = {}): Promise<number> {
  return readAsync(new Work(cas, partition, options, options.onRead), mapSizeSteps(ref))
}

export function sharedMapSizeSync(cas: ContentAddressedStore, ref: string, partition: ReadPartition = 'any', options: SharedValueReadOptions = {}): number {
  return readSync(new Work(cas, partition, options, options.onRead), mapSizeSteps(ref))
}

function* mapEntriesSteps(ref: string): ReadSteps<readonly (readonly [string, SharedReference])[]> {
  const node = yield hashOf(ref)
  if (node.kind !== 'object') return fail('SHARED_VALUE_MAP_REQUIRED')
  const entries: [string, SharedReference][] = []
  function* walk(hash: string, prefix: string): ReadSteps<TrieSummary> {
    const branch = assertTrie(yield hash, prefix)
    if (branch.kind === 'leaf') {
      for (const [key, value] of branch.entries) entries.push([key, sharedRef(value)])
    } else {
      const left = yield* walk(branch.left, `${branch.prefix}0`)
      const right = yield* walk(branch.right, `${branch.prefix}1`)
      childrenMatch(branch, left, right)
    }
    return { hash, prefix: branch.prefix, size: branch.size }
  }
  if (node.root !== null && (yield* walk(node.root, '')).size !== node.size) return fail('SHARED_VALUE_TRIE_INVALID')
  if (entries.length !== node.size) return fail('SHARED_VALUE_TRIE_INVALID')
  return entries.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
}

/** Enumerate canonical map keys and typed value holes without loading the values. */
export function readSharedMapEntries(cas: ContentAddressedStore, ref: string, partition: ReadPartition = 'any', options: SharedValueReadOptions = {}): Promise<readonly (readonly [string, SharedReference])[]> {
  return readAsync(new Work(cas, partition, options, options.onRead), mapEntriesSteps(ref))
}

function* lookup(root: string | null, key: string): ReadSteps<string | undefined> {
  const bits = keyBits(key)
  let hash = root, prefix = ''
  while (hash !== null) {
    const node = assertTrie(yield hash, prefix)
    if (!bits.startsWith(node.prefix)) return undefined
    if (node.kind === 'leaf') return node.entries.find(([item]) => item === key)?.[1]
    prefix = `${node.prefix}${bits[node.prefix.length]}`
    hash = bits[node.prefix.length] === '0' ? node.left : node.right
  }
  return undefined
}

function* lookupMapSteps(ref: string, key: string): ReadSteps<SharedReference | undefined> {
  const node = yield hashOf(ref)
  if (node.kind !== 'object') return fail('SHARED_VALUE_MAP_REQUIRED')
  const hash = yield* lookup(node.root, key)
  return hash === undefined ? undefined : sharedRef(hash)
}

/** Read one map path without expanding sibling values. Missing keys return undefined. */
export async function lookupSharedMap(cas: ContentAddressedStore, ref: string, key: string, partition: ReadPartition = 'any', options: SharedValueReadOptions = {}): Promise<SharedReference | undefined> {
  return readAsync(new Work(cas, partition, options, options.onRead), lookupMapSteps(ref, key))
}

/** Synchronous lazy lookup; only the chosen trie path must be resident in the allowed partition. */
export function lookupSharedMapSync(cas: ContentAddressedStore, ref: string, key: string, partition: ReadPartition = 'any', options: SharedValueReadOptions = {}): SharedReference | undefined {
  return readSync(new Work(cas, partition, options, options.onRead), lookupMapSteps(ref, key))
}

function* lookupPathSteps(work: Work, ref: string, path: readonly (string | number)[]): ReadSteps<SharedReference | undefined> {
  let hash = hashOf(ref)
  for (let index = 0; index < path.length; index++) {
    work.depth(index)
    const node = yield hash
    const key = path[index]!
    if (node.kind !== 'object' && node.kind !== 'array') return undefined
    if (node.kind === 'array' && (typeof key !== 'number' || !Number.isSafeInteger(key) || key < 0 || key >= node.size)) return undefined
    if (node.kind === 'object' && typeof key !== 'string') return undefined
    const found = yield* lookup(node.root, String(key))
    if (found === undefined) return undefined
    hash = found
  }
  return sharedRef(hash)
}

/** Lookup object keys / numeric array indices, leaving the result as a typed shared hole. */
export async function lookupSharedPath(cas: ContentAddressedStore, ref: string, path: readonly (string | number)[], partition: ReadPartition = 'any', options: SharedValueReadOptions = {}): Promise<SharedReference | undefined> {
  const work = new Work(cas, partition, options, options.onRead)
  return readAsync(work, lookupPathSteps(work, ref, path))
}

export function lookupSharedPathSync(cas: ContentAddressedStore, ref: string, path: readonly (string | number)[], partition: ReadPartition = 'any', options: SharedValueReadOptions = {}): SharedReference | undefined {
  const work = new Work(cas, partition, options, options.onRead)
  return readSync(work, lookupPathSteps(work, ref, path))
}

async function updateTrie(work: Work, root: string | null, key: string, value: string | undefined, partition: CasPartition): Promise<TrieSummary | null> {
  if (root === null) return value === undefined ? null : writeLeaf(work, [[key, value]], partition)
  const node = await trie(work, root), bits = keyBits(key)
  const unchanged = { hash: root, prefix: node.prefix, size: node.size }
  const prefix = commonPrefix(node.prefix, bits)
  if (prefix !== node.prefix) {
    if (value === undefined) return unchanged
    const added = await writeLeaf(work, [[key, value]], partition)
    return bits[prefix.length] === '0' ? writeBranch(work, added, unchanged, partition) : writeBranch(work, unchanged, added, partition)
  }
  if (node.kind === 'leaf') {
    const old = node.entries.find(([item]) => item === key)
    if (old?.[1] === value) return unchanged
    const entries = node.entries.filter(([item]) => item !== key)
    if (value !== undefined) entries.push([key, value])
    entries.sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)
    return buildTrie(work, entries, partition)
  }
  const leftNode = await trie(work, node.left, `${node.prefix}0`), rightNode = await trie(work, node.right, `${node.prefix}1`)
  const left = { hash: node.left, prefix: leftNode.prefix, size: leftNode.size }, right = { hash: node.right, prefix: rightNode.prefix, size: rightNode.size }
  childrenMatch(node, left, right)
  if (bits[node.prefix.length] === '0') {
    const changed = await updateTrie(work, node.left, key, value, partition)
    return changed === null ? right : changed.hash === node.left ? unchanged : writeBranch(work, changed, right, partition)
  }
  const changed = await updateTrie(work, node.right, key, value, partition)
  return changed === null ? left : changed.hash === node.right ? unchanged : writeBranch(work, left, changed, partition)
}

/**
 * Persistent object update. Undefined deletes a key; explicit null stores null. Only each changed
 * key's compressed hash-trie path is rewritten, and the root equals a fresh put of the whole map.
 * Unvisited siblings retain their refs; use validateSharedValue for a complete untrusted-graph audit.
 */
export async function updateSharedMap(cas: ContentAddressedStore, ref: string, changes: Readonly<Record<string, SharedValueInput | undefined>>, partition: CasPartition = 'private', options: SharedValueWriteOptions = {}): Promise<string> {
  const work = new Work(cas, partition === 'public' ? 'public' : 'any', options, undefined, options.staged === true), node = await work.get(hashOf(ref))
  if (node.kind !== 'object') return fail('SHARED_VALUE_MAP_REQUIRED')
  let root = node.root
  let size = node.size
  for (const [key, value] of inputEntries(changes)) {
    const child = value === undefined ? undefined : await writeValue(work, value, partition, 1, new Set())
    const updated = await updateTrie(work, root, key, child, partition)
    root = updated?.hash ?? null
    size = updated?.size ?? 0
  }
  return refOf(await work.put(() => ['object', BigInt(size), root === null ? null : hexToBytes(root)], root === null ? [] : [root], partition,
    JSON.stringify(['object', size, root])))
}
