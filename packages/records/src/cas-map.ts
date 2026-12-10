/**
 * `chronolog-cas-map/v1`: the one persistent, content-addressed map over 32-byte digest keys
 * (operation ids, request handles). Replay history and execution state both store their
 * per-operation tables in it.
 *
 * Shape: a hash-array-mapped trie indexed by the hex nibbles of each key's *position*
 * `SHA-256("chronolog-cas-map/v1 position" ‖ key)`, so the trie stays balanced for any key set
 * (structured keys included). A subtree holding at most {@link CAS_MAP_LEAF_MAX} entries is one
 * leaf; a larger one is a branch of up to 16 children, one per next position nibble. The shape is
 * a function of the key set alone, so equal maps have equal roots on every replica, whatever the
 * insertion order.
 *
 * - Leaf:   `[format, kind, 0, [[key bstr(32), value], ...]]` with keys strictly ascending;
 *   node links are the values' links (`codec.links`).
 * - Branch: `[format, kind, 1, [[nibble, child bstr(32), count], ...]]` with nibbles strictly
 *   ascending and `Σ count > LEAF_MAX`; node links are the child hashes.
 *
 * Every read checks a node against its place in the trie (position prefix, depth) and the count its parent
 * claims, so a dishonest tree can neither misplace a key nor understate its size along any path
 * it is read. Iterating the whole map checks every count. Lookups touch O(log₁₆ n) nodes; an
 * update rewrites only the touched path, never a large sibling page.
 *
 * Reads are synchronous over the CAS's RAM tiers (`getSync`) and fault with
 * {@link CasMissingNodeError}; {@link hydrateCasRead} loads the one missing node and retries.
 */
import {
  assertCanonicalCbor,
  bytesToHex,
  DEFAULT_DECODE_LIMITS,
  encodeCanonicalCbor,
  hexToBytes,
  sha256Sync,
  utf8,
  type CborValue,
} from '@chronolog/canonical'
import { computeCasHash, type CasPartition, type ContentAddressedStore } from './cas.js'

export const CAS_MAP_FORMAT = 'chronolog-cas-map/v1'
/** Entries a leaf holds before it splits into a branch. */
export const CAS_MAP_LEAF_MAX = 32
const FANOUT = 16
const KEY_HEX = /^[0-9a-f]{64}$/u
const KIND = /^[a-z][a-z0-9-]{0,31}$/u
const NIBBLES = '0123456789abcdef'
const POSITION_DOMAIN = utf8('chronolog-cas-map/v1 position')
const POSITION_BUF = new Uint8Array(POSITION_DOMAIN.length + 32)
POSITION_BUF.set(POSITION_DOMAIN)
const POSITION_KEY_OFFSET = POSITION_DOMAIN.length

const nibbleOfCode = (code: number): number => code <= 57 ? code - 48 : code - 87
const nibbleOfChar = (ch: string): number => nibbleOfCode(ch.charCodeAt(0))

/** Where `key` lives in the trie: its nibbles index the branches from the root down. */
function positionOf(key: string): string {
  for (let i = 0; i < 32; i++) {
    const o = i * 2
    POSITION_BUF[POSITION_KEY_OFFSET + i] = (nibbleOfCode(key.charCodeAt(o)) << 4) | nibbleOfCode(key.charCodeAt(o + 1))
  }
  return bytesToHex(sha256Sync(POSITION_BUF))
}
const byKey = <T extends readonly [string, ...unknown[]]>(a: T, b: T): number => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0

const CAS_MISSING_NODE_BRAND = Symbol.for('chronolog.CasMissingNodeError')

/** A CAS node a synchronous read needs is not in RAM. `hydrateCasRead` loads it and retries. */
export class CasMissingNodeError extends Error {
  readonly code = 'CAS_MISSING_NODE'
  readonly [CAS_MISSING_NODE_BRAND] = true
  constructor(readonly hash: string, readonly partition: CasPartition | 'any') {
    super(`CAS_MISSING_NODE: ${hash}`)
    this.name = 'CasMissingNodeError'
  }
  static override [Symbol.hasInstance](value: unknown): boolean {
    return typeof value === 'object' && value !== null && (CAS_MISSING_NODE_BRAND in value || Object.prototype.isPrototypeOf.call(CasMissingNodeError.prototype, value))
  }
}

/**
 * Run a synchronous CAS read, loading each node it faults on until it completes. Retains
 * faulted nodes for the duration of the read so a working set larger than the LRU cache
 * never evicts an already-loaded node across restarts. A node the store does not hold rethrows.
 */
export async function hydrateCasRead<T>(cas: ContentAddressedStore, read: () => T): Promise<T> {
  const seen = new Set<string>()
  const release = cas.retainReads()
  try {
    for (;;) {
      try { return read() } catch (error) {
        if (!(error instanceof CasMissingNodeError)) throw error
        const key = `${error.partition}:${error.hash}`
        if (seen.has(key) || !(await cas.ensureLoaded(error.hash, error.partition, { prefetch: false }))) throw error
        seen.add(key)
      }
    }
  } finally {
    release()
  }
}

/** Value encoding of one map kind. `kind` is bound into every node, so maps of different kinds never alias. */
export interface CasMapCodec<V> {
  readonly kind: string
  encode(key: string, value: V): CborValue
  /** Decode and validate; throw on anything non-canonical. */
  decode(key: string, raw: unknown): V
  /** CAS hashes the value references (sorted or not); they become the leaf's links. */
  links?(value: V): readonly string[]
}

/** Where new nodes go. `put` returns the node's CAS hash. */
export interface CasMapWriter {
  put(bytes: Uint8Array, links: readonly string[]): string
}

/** A node written by a {@link collectingWriter}, ready for a durable `cas.put`. */
export interface CasMapPendingNode {
  readonly hash: string
  readonly bytes: Uint8Array
  readonly links: readonly string[]
}

const STAGED_CAS = Symbol('cas-map-staged-cas')
interface StagedMapWriter extends CasMapWriter {
  readonly [STAGED_CAS]?: ContentAddressedStore
}

/** Stage new nodes into the CAS's synchronous RAM tier (inside a replay batch, or until flushed). */
export function stagedWriter(
  cas: ContentAddressedStore,
  partition: CasPartition,
  onPut?: (node: CasMapPendingNode) => void,
): CasMapWriter {
  const writer: StagedMapWriter = {
    put: (bytes, links) => {
      const hash = cas.putSync(bytes, links, partition)
      if (onPut !== undefined) onPut({ hash, bytes, links: links.length <= 1 ? [...links] : [...new Set(links)].sort() })
      return hash
    },
    [STAGED_CAS]: cas,
  }
  return writer
}

/** Hash new nodes without storing them; the caller persists `nodes` (children before parents). */
export function collectingWriter(): CasMapWriter & { readonly nodes: Map<string, CasMapPendingNode> } {
  const nodes = new Map<string, CasMapPendingNode>()
  return {
    nodes,
    put(bytes, links) {
      const sorted = links.length <= 1 ? (links.length === 1 ? [links[0]!] : []) : [...new Set(links)].sort()
      const hash = computeCasHash(bytes, sorted)
      if (!nodes.has(hash)) nodes.set(hash, { hash, bytes, links: sorted })
      return hash
    },
  }
}

/** Durably store collected nodes in write order (children first). */
export async function persistCasMapNodes(
  cas: ContentAddressedStore,
  nodes: Iterable<CasMapPendingNode>,
  partition: CasPartition,
  options: { readonly staged?: boolean } = {},
): Promise<void> {
  for (const node of nodes) await cas.put(node.bytes, node.links, partition, options)
}

interface Child { readonly hash: string; readonly count: number }
/** `[position, key, value]`, sorted by position. */
type Positioned<T> = readonly [string, string, T]

/** Consecutive runs of position-sorted items sharing the nibble at `depth`. */
function* groupByNibble<T>(sorted: readonly Positioned<T>[], depth: number): Generator<[string, readonly Positioned<T>[]]> {
  let start = 0
  while (start < sorted.length) {
    const nibble = sorted[start]![0][depth]!
    let end = start
    while (end < sorted.length && sorted[end]![0][depth] === nibble) end++
    yield [nibble, sorted.slice(start, end)]
    start = end
  }
}
type MapNode<V> =
  | { readonly leaf: true; readonly entries: ReadonlyMap<string, V>; readonly positions: ReadonlyMap<string, string>; readonly count: number }
  | { readonly leaf: false; readonly children: readonly (Child | null)[]; readonly count: number }

function samePrefix(position: string, target: string, len: number): boolean {
  for (let i = 0; i < len; i++) if (position.charCodeAt(i) !== target.charCodeAt(i)) return false
  return true
}

const invalid = (): never => { throw new Error('CAS_MAP_INVALID') }

function sameLinks(actual: readonly string[], expected: readonly string[]): boolean {
  const want = [...new Set(expected)].sort()
  return actual.length === want.length && actual.every((link, i) => link === want[i])
}

// Decoded nodes, per CAS (collected with it) and per kind: a hit skips CBOR decoding and value validation.
const MAX_DECODED = 4096
const decodedCaches = new WeakMap<ContentAddressedStore, Map<string, MapNode<unknown>>>()
function decodedCache(cas: ContentAddressedStore): Map<string, MapNode<unknown>> {
  let cache = decodedCaches.get(cas)
  if (cache === undefined) { cache = new Map(); decodedCaches.set(cas, cache) }
  return cache
}
function remember(cas: ContentAddressedStore, key: string, node: MapNode<unknown>): void {
  const cache = decodedCache(cas)
  cache.delete(key)
  cache.set(key, node)
  if (cache.size > MAX_DECODED) cache.delete(cache.keys().next().value!)
}

/** A typed map kind over CAS. Roots are raw CAS hashes; `null` is the empty map. */
export class CasMap<V> {
  constructor(readonly codec: CasMapCodec<V>) {
    if (!KIND.test(codec.kind)) throw new Error('CAS_MAP_KIND_INVALID')
  }

  /** The value at `key`, or undefined. */
  getSync(cas: ContentAddressedStore, root: string | null, key: string, partition: CasPartition | 'any' = 'any'): V | undefined {
    if (root === null || !KEY_HEX.test(key)) return undefined
    const position = positionOf(key)
    let node = this.#read(cas, root, partition, 0, position)
    for (let depth = 0; ; depth++) {
      if (node.leaf) return node.entries.get(key)
      const child = node.children[nibbleOfCode(position.charCodeAt(depth))]
      if (child === null || child === undefined) return undefined
      node = this.#read(cas, child.hash, partition, depth + 1, position, child.count)
    }
  }

  /** Number of entries (reads the root only). */
  countSync(cas: ContentAddressedStore, root: string | null, partition: CasPartition | 'any' = 'any'): number {
    return root === null ? 0 : this.#read(cas, root, partition, 0, '').count
  }

  /** Every entry in ascending key order; checks every node's count. */
  entriesSync(cas: ContentAddressedStore, root: string | null, partition: CasPartition | 'any' = 'any'): [string, V][] {
    const out: [string, V][] = []
    if (root !== null) this.#collect(cas, root, partition, 0, '', undefined, out)
    return out.sort(byKey)
  }

  /**
   * Every entry in ascending key order, loading nodes the walk needs as it goes: a branch loads
   * its missing children together, and a fault resumes the walk where it stopped instead of
   * restarting it, so a cold read loads each node once (linear in the map, not quadratic).
   */
  async entries(cas: ContentAddressedStore, root: string | null, partition: CasPartition | 'any' = 'any'): Promise<[string, V][]> {
    const out: [string, V][] = []
    if (root === null) return out
    const release = cas.retainReads()
    try {
      await this.#collectAsync(cas, root, partition, 0, '', undefined, out)
    } finally {
      release()
    }
    return out.sort(byKey)
  }

  /** Apply `changes` (undefined deletes) and return the new root; only touched paths are rewritten. */
  updateSync(
    cas: ContentAddressedStore,
    root: string | null,
    changes: Iterable<readonly [string, V | undefined]>,
    writer: CasMapWriter,
    partition: CasPartition | 'any' = 'any',
  ): string | null {
    const sorted = [...new Map([...changes].map(([k, v]) => {
      if (!KEY_HEX.test(k)) return invalid()
      return [k, v] as const
    }))].map(([k, v]) => [positionOf(k), k, v] as const).sort(byKey)
    if (sorted.length === 0) return root
    const res = this.#update(cas, root === null ? null : { hash: root, count: -1 }, sorted, 0, '', writer, partition)
    if (res === null) return null
    return res.leaf ? this.#write(res.entries, 0, writer)!.hash : res.child.hash
  }

  /** Write a whole map from scratch. */
  buildSync(entries: Iterable<readonly [string, V]>, writer: CasMapWriter): string | null {
    const map = new Map<string, V>()
    for (const [k, v] of entries) { if (!KEY_HEX.test(k)) return invalid(); map.set(k, v) }
    return this.#write([...map].map(([k, v]) => [positionOf(k), k, v] as const).sort(byKey), 0, writer)?.hash ?? null
  }

  #read(cas: ContentAddressedStore, hash: string, partition: CasPartition | 'any', depth: number, prefix: string, claimed?: number): MapNode<V> {
    const cacheKey = `${this.codec.kind}:${hash}`
    let node = decodedCache(cas).get(cacheKey) as MapNode<V> | undefined
    if (node !== undefined) {
      if (!cas.hasLoadedSync(hash, partition)) throw new CasMissingNodeError(hash, partition)
    } else {
      const raw = cas.getSyncView !== undefined ? cas.getSyncView(hash, partition) : cas.getSync(hash, partition)
      if (raw === null) throw new CasMissingNodeError(hash, partition)
      node = this.#decode(raw.bytes, raw.links)
      remember(cas, cacheKey, node)
    }
    if (claimed !== undefined && claimed >= 0 && node.count !== claimed) return invalid()
    if (depth > 63 || (!node.leaf && depth === 63)) return invalid()
    if (node.leaf && depth > 0) {
      // A leaf is valid only where its keys' positions put it.
      for (const position of node.positions.values()) if (!samePrefix(position, prefix, depth)) return invalid()
    }
    return node
  }

  #decode(bytes: Uint8Array, links: readonly string[]): MapNode<V> {
    const raw = assertCanonicalCbor(bytes, DEFAULT_DECODE_LIMITS)
    if (!Array.isArray(raw) || raw.length !== 4 || raw[0] !== CAS_MAP_FORMAT || raw[1] !== this.codec.kind || !Array.isArray(raw[3])) return invalid()
    const items = raw[3]
    if (raw[2] === 0n) {
      if (items.length === 0 || items.length > CAS_MAP_LEAF_MAX) return invalid()
      const entries = new Map<string, V>()
      const positions = new Map<string, string>()
      const valueLinks: string[] = []
      let prev = ''
      for (const item of items) {
        if (!Array.isArray(item) || item.length !== 2 || !(item[0] instanceof Uint8Array) || item[0].byteLength !== 32) return invalid()
        const key = bytesToHex(item[0])
        if (key <= prev) return invalid()
        prev = key
        const value = this.codec.decode(key, item[1])
        entries.set(key, value)
        positions.set(key, positionOf(key))
        if (this.codec.links !== undefined) valueLinks.push(...this.codec.links(value))
      }
      if (!sameLinks(links, valueLinks)) return invalid()
      return { leaf: true, entries, positions, count: entries.size }
    }
    if (raw[2] !== 1n || items.length === 0 || items.length > FANOUT) return invalid()
    const children = new Array<Child | null>(FANOUT).fill(null)
    const childLinks: string[] = []
    let prev = -1, count = 0
    for (const item of items) {
      if (!Array.isArray(item) || item.length !== 3 || typeof item[0] !== 'bigint' || !(item[1] instanceof Uint8Array) ||
          item[1].byteLength !== 32 || typeof item[2] !== 'bigint') return invalid()
      const nibble = Number(item[0])
      if (item[0] < 0n || nibble >= FANOUT || nibble <= prev || item[2] < 1n || item[2] > BigInt(Number.MAX_SAFE_INTEGER)) return invalid()
      prev = nibble
      const hash = bytesToHex(item[1])
      children[nibble] = { hash, count: Number(item[2]) }
      childLinks.push(hash)
      count += Number(item[2])
    }
    if (count <= CAS_MAP_LEAF_MAX || !Number.isSafeInteger(count) || !sameLinks(links, childLinks)) return invalid()
    return { leaf: false, children, count }
  }

  #collect(cas: ContentAddressedStore, hash: string, partition: CasPartition | 'any', depth: number, prefix: string, claimed: number | undefined, out: [string, V][]): void {
    const node = this.#read(cas, hash, partition, depth, prefix, claimed)
    if (node.leaf) { for (const entry of node.entries) out.push(entry); return }
    for (let n = 0; n < FANOUT; n++) {
      const child = node.children[n]
      if (child !== null && child !== undefined) this.#collect(cas, child.hash, partition, depth + 1, prefix + NIBBLES[n], child.count, out)
    }
  }

  async #readAsync(cas: ContentAddressedStore, hash: string, partition: CasPartition | 'any', depth: number, prefix: string, claimed: number | undefined): Promise<MapNode<V>> {
    // A node loaded ahead may have been evicted again before the walk reached it: load it once more.
    for (let attempt = 0; ; attempt++) {
      try { return this.#read(cas, hash, partition, depth, prefix, claimed) } catch (error) {
        if (!(error instanceof CasMissingNodeError) || error.hash !== hash || attempt >= 2) throw error
        if (!(await cas.ensureLoaded(hash, partition, { prefetch: false }))) throw error
      }
    }
  }

  async #collectAsync(cas: ContentAddressedStore, hash: string, partition: CasPartition | 'any', depth: number, prefix: string, claimed: number | undefined, out: [string, V][]): Promise<void> {
    const node = await this.#readAsync(cas, hash, partition, depth, prefix, claimed)
    if (node.leaf) { for (const entry of node.entries) out.push(entry); return }
    const missing: Promise<boolean>[] = []
    for (const child of node.children) {
      if (child !== null && !cas.hasLoadedSync(child.hash, partition)) missing.push(cas.ensureLoaded(child.hash, partition, { prefetch: false }))
    }
    await Promise.all(missing)
    for (let n = 0; n < FANOUT; n++) {
      const child = node.children[n]
      if (child !== null && child !== undefined) await this.#collectAsync(cas, child.hash, partition, depth + 1, prefix + NIBBLES[n], child.count, out)
    }
  }

  #collectPositioned(cas: ContentAddressedStore, hash: string, partition: CasPartition | 'any', depth: number, prefix: string, claimed: number | undefined, out: Positioned<V>[]): void {
    const node = this.#read(cas, hash, partition, depth, prefix, claimed)
    if (node.leaf) {
      for (const [k, v] of node.entries) out.push([node.positions.get(k)!, k, v])
      return
    }
    for (let n = 0; n < FANOUT; n++) {
      const child = node.children[n]
      if (child !== null && child !== undefined) this.#collectPositioned(cas, child.hash, partition, depth + 1, prefix + NIBBLES[n], child.count, out)
    }
  }

  #update(
    cas: ContentAddressedStore, at: Child | null, changes: readonly Positioned<V | undefined>[],
    depth: number, prefix: string, writer: CasMapWriter, partition: CasPartition | 'any',
  ): { readonly leaf: true; readonly entries: readonly Positioned<V>[] } | { readonly leaf: false; readonly child: Child } | null {
    const node = at === null ? null : this.#read(cas, at.hash, partition, depth, prefix, at.count)
    if (node === null || node.leaf) {
      const entries = new Map<string, V>(node?.entries)
      const positions = new Map<string, string>(node?.positions)
      for (const [pos, key, value] of changes) {
        if (value === undefined) {
          entries.delete(key)
          positions.delete(key)
        } else {
          entries.set(key, value)
          positions.set(key, pos)
        }
      }
      if (entries.size === 0) return null
      const positioned: Positioned<V>[] = []
      for (const [k, v] of entries) positioned.push([positions.get(k)!, k, v])
      positioned.sort(byKey)
      if (positioned.length <= CAS_MAP_LEAF_MAX) return { leaf: true, entries: positioned }
      return { leaf: false, child: this.#write(positioned, depth, writer)! }
    }
    type Slot = { readonly leaf: true; readonly entries: readonly Positioned<V>[] } | { readonly leaf: false; readonly child: Child } | null
    const slots: Slot[] = node.children.map(child => child === null ? null : { leaf: false, child })
    for (const [nibble, group] of groupByNibble(changes, depth)) {
      const n = nibbleOfChar(nibble)
      slots[n] = this.#update(cas, node.children[n] ?? null, group, depth + 1, prefix + nibble, writer, partition)
    }
    let count = 0
    for (const slot of slots) count += slot === null ? 0 : slot.leaf ? slot.entries.length : slot.child.count
    if (count === 0) return null
    if (count <= CAS_MAP_LEAF_MAX) {
      // Shrunk to leaf size: fold in-memory updated slots and untouched CAS children into one leaf
      // without writing orphan intermediate child nodes.
      const combined: Positioned<V>[] = []
      for (let n = 0; n < FANOUT; n++) {
        const slot = slots[n]
        if (slot === null || slot === undefined) continue
        if (slot.leaf) {
          for (const entry of slot.entries) combined.push(entry)
        } else {
          this.#collectPositioned(cas, slot.child.hash, partition, depth + 1, prefix + NIBBLES[n], slot.child.count, combined)
        }
      }
      return { leaf: true, entries: combined.sort(byKey) }
    }
    const children = slots.map(slot => slot === null ? null : slot.leaf ? this.#write(slot.entries, depth + 1, writer)! : slot.child)
    return { leaf: false, child: this.#writeBranch(children, count, writer) }
  }

  /** Write position-sorted entries (all under the current prefix) as a canonical subtree at `depth`. */
  #write(sorted: readonly Positioned<V>[], depth: number, writer: CasMapWriter): Child | null {
    if (sorted.length === 0) return null
    if (sorted.length <= CAS_MAP_LEAF_MAX) {
      const byKeyOrder = [...sorted].sort((a, b) => a[1] < b[1] ? -1 : 1)
      const rows: CborValue[] = new Array<CborValue>(byKeyOrder.length)
      const links: string[] = []
      const hasLinks = this.codec.links !== undefined
      for (let i = 0; i < byKeyOrder.length; i++) {
        const [, key, value] = byKeyOrder[i]!
        rows[i] = [hexToBytes(key), this.codec.encode(key, value)]
        if (hasLinks) links.push(...this.codec.links!(value))
      }
      const uniqueLinks = links.length <= 1 ? links : [...new Set(links)].sort()
      const hash = writer.put(encodeCanonicalCbor([CAS_MAP_FORMAT, this.codec.kind, 0n, rows]), uniqueLinks)
      const stagedCas = (writer as StagedMapWriter)[STAGED_CAS]
      if (stagedCas !== undefined) {
        const entries = new Map<string, V>()
        const positions = new Map<string, string>()
        for (const [pos, key, value] of byKeyOrder) { entries.set(key, value); positions.set(key, pos) }
        remember(stagedCas, `${this.codec.kind}:${hash}`, { leaf: true, entries, positions, count: byKeyOrder.length })
      }
      return { hash, count: sorted.length }
    }
    const children = new Array<Child | null>(FANOUT).fill(null)
    for (const [nibble, group] of groupByNibble(sorted, depth)) children[nibbleOfChar(nibble)] = this.#write(group, depth + 1, writer)
    return this.#writeBranch(children, sorted.length, writer)
  }

  #writeBranch(children: readonly (Child | null)[], count: number, writer: CasMapWriter): Child {
    const rows: CborValue[] = []
    const links: string[] = []
    for (let n = 0; n < FANOUT; n++) {
      const child = children[n]
      if (child === null || child === undefined) continue
      rows.push([BigInt(n), hexToBytes(child.hash), BigInt(child.count)])
      links.push(child.hash)
    }
    const uniqueLinks = links.length <= 1 ? links : [...new Set(links)].sort()
    const hash = writer.put(encodeCanonicalCbor([CAS_MAP_FORMAT, this.codec.kind, 1n, rows]), uniqueLinks)
    const stagedCas = (writer as StagedMapWriter)[STAGED_CAS]
    if (stagedCas !== undefined) {
      remember(stagedCas, `${this.codec.kind}:${hash}`, { leaf: false, children, count })
    }
    return { hash, count }
  }
}
