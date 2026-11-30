import { bytesToHex, decodeUtf8, hexToBytes, utf8 } from '@chronolog/canonical'
import { computeCasHash, type CasNode, type CasPartition, type ContentAddressedStore } from '@chronolog/records'

export const MERKLE_PAGE_SIZE = 4096
export const MERKLE_FANOUT = 64
const HASH_BYTES = 32
const ZERO_HASH = '0'.repeat(64)

interface RootManifest {
  readonly v: 1
  readonly pageSize: 4096
  readonly byteLength: number
  readonly depth: number
  readonly treeRoot: string | null
}

function requiredDepth(pageCount: number): number {
  if (pageCount <= 1) return 0
  let cap = 1
  let depth = 0
  while (cap < pageCount) { cap *= MERKLE_FANOUT; depth++ }
  return depth
}

/**
 * Pure Merkle-paged virtual file backed by ContentAddressedStore.
 * - 4 KiB pages organized in a 64-way Merkle tree (depth 3 covers 1 GiB)
 * - Every interior node stores explicit child links in CAS so cas.reachable([dbRoot]) covers the full DB
 * - Unchanged pages stay untouched; commit() writes only dirty pages + O(log N) interior nodes
 */
export class MerklePageFile {
  readonly #cas: ContentAddressedStore
  readonly #readPartition: CasPartition | 'any'
  readonly #writePartition: CasPartition
  readonly #onMissingCas: (hash: string, parent?: string) => never
  #baseRoot: string | null
  #baseTreeRoot: string | null = null
  #baseDepth = 0
  #baseByteLength = 0
  #byteLength = 0
  #dirtyPages = new Map<number, Uint8Array | null>()
  #cleanPageCache = new Map<number, Uint8Array>()
  #mutated = false

  constructor(options: {
    readonly dbRoot: string | null
    readonly cas: ContentAddressedStore
    readonly partition: CasPartition
    /** `parent`: the tree node linking `hash` (a reader can read its siblings ahead). */
    readonly onMissingCas: (hash: string, parent?: string) => never
  }) {
    this.#cas = options.cas
    this.#readPartition = options.partition === 'public' ? 'public' : 'any'
    this.#writePartition = options.partition
    this.#onMissingCas = options.onMissingCas
    this.#baseRoot = options.dbRoot

    if (options.dbRoot !== null) {
      const node = this.#getNode(options.dbRoot)
      const manifest = JSON.parse(decodeUtf8(node.bytes)) as RootManifest
      if (manifest.v !== 1 || manifest.pageSize !== MERKLE_PAGE_SIZE) {
        throw new Error('SQLITE_CAS_MANIFEST_INVALID')
      }
      this.#baseTreeRoot = manifest.treeRoot
      this.#baseDepth = manifest.depth
      this.#baseByteLength = manifest.byteLength
      this.#byteLength = manifest.byteLength
    }
  }

  get byteLength(): number {
    return this.#byteLength
  }

  #getNode(hash: string, parent?: string): { readonly bytes: Uint8Array; readonly links: readonly string[] } {
    const node = this.#cas.getSync(hash, this.#readPartition)
    if (node === null) this.#onMissingCas(hash, parent)
    return node
  }

  #readCleanPage(pageIndex: number): Uint8Array {
    const cached = this.#cleanPageCache.get(pageIndex)
    if (cached !== undefined) return cached
    const basePages = Math.ceil(this.#baseByteLength / MERKLE_PAGE_SIZE)
    if (this.#baseTreeRoot === null || pageIndex >= basePages) {
      return new Uint8Array(MERKLE_PAGE_SIZE)
    }
    let currentHash: string | null = this.#baseTreeRoot
    let parentHash: string | undefined
    let depth = this.#baseDepth
    while (depth > 0 && currentHash !== null) {
      const stride = MERKLE_FANOUT ** (depth - 1)
      const slot = Math.floor(pageIndex / stride) % MERKLE_FANOUT
      const node = this.#getNode(currentHash, parentHash)
      const slice = node.bytes.subarray(slot * HASH_BYTES, (slot + 1) * HASH_BYTES)
      const hex = bytesToHex(slice)
      parentHash = currentHash
      currentHash = hex === ZERO_HASH ? null : hex
      depth--
    }
    const page = currentHash === null ? new Uint8Array(MERKLE_PAGE_SIZE) : this.#getNode(currentHash, parentHash).bytes
    this.#cleanPageCache.set(pageIndex, page)
    return page
  }

  #getPage(pageIndex: number): Uint8Array {
    const dirty = this.#dirtyPages.get(pageIndex)
    if (dirty !== undefined) return dirty ?? new Uint8Array(MERKLE_PAGE_SIZE)
    return this.#readCleanPage(pageIndex)
  }

  readInto(offset: number, dest: Uint8Array): boolean {
    const amt = dest.length
    if (offset >= this.#byteLength) {
      dest.fill(0)
      return false
    }
    let copied = 0
    while (copied < amt) {
      const pos = offset + copied
      if (pos >= this.#byteLength) {
        dest.fill(0, copied)
        return false
      }
      const pageIndex = Math.floor(pos / MERKLE_PAGE_SIZE)
      const pageOffset = pos % MERKLE_PAGE_SIZE
      const availInFile = this.#byteLength - pos
      const chunk = Math.min(amt - copied, MERKLE_PAGE_SIZE - pageOffset, availInFile)
      const page = this.#getPage(pageIndex)
      dest.set(page.subarray(pageOffset, pageOffset + chunk), copied)
      copied += chunk
    }
    return true
  }

  writeFrom(offset: number, src: Uint8Array): void {
    this.#mutated = true
    let written = 0
    while (written < src.length) {
      const pos = offset + written
      const pageIndex = Math.floor(pos / MERKLE_PAGE_SIZE)
      const pageOffset = pos % MERKLE_PAGE_SIZE
      const chunk = Math.min(src.length - written, MERKLE_PAGE_SIZE - pageOffset)
      let page = this.#dirtyPages.get(pageIndex)
      if (page === undefined || page === null) {
        const fresh = new Uint8Array(MERKLE_PAGE_SIZE)
        if (page === undefined && chunk < MERKLE_PAGE_SIZE) fresh.set(this.#readCleanPage(pageIndex))
        page = fresh
        this.#dirtyPages.set(pageIndex, page)
      }
      page.set(src.subarray(written, written + chunk), pageOffset)
      written += chunk
    }
    if (offset + src.length > this.#byteLength) {
      this.#byteLength = offset + src.length
    }
  }

  truncate(newSize: number): void {
    this.#mutated = true
    const oldPages = Math.ceil(this.#byteLength / MERKLE_PAGE_SIZE)
    const newPages = Math.ceil(newSize / MERKLE_PAGE_SIZE)
    this.#byteLength = newSize
    for (const p of [...this.#dirtyPages.keys()]) {
      if (p >= newPages) this.#dirtyPages.delete(p)
    }
    const tailOffset = newSize % MERKLE_PAGE_SIZE
    if (tailOffset !== 0 && newPages > 0) {
      const lastIdx = newPages - 1
      let lastPage = this.#dirtyPages.get(lastIdx)
      if (lastPage === undefined) {
        lastPage = this.#readCleanPage(lastIdx).slice()
        this.#dirtyPages.set(lastIdx, lastPage)
      } else if (lastPage === null) {
        lastPage = new Uint8Array(MERKLE_PAGE_SIZE)
        this.#dirtyPages.set(lastIdx, lastPage)
      }
      lastPage.fill(0, tailOffset)
    }
    if (newPages < oldPages) {
      // Mark truncated tail range dirty as null so tree clears those leaves
      for (let p = newPages; p < oldPages; p++) {
        this.#dirtyPages.set(p, null)
      }
    }
  }

  /** Commit all dirty pages into CAS and return the new 32-byte dbRoot hash. */
  commit(): string {
    if (!this.#mutated && this.#baseRoot !== null) return this.#baseRoot

    const pageCount = Math.ceil(this.#byteLength / MERKLE_PAGE_SIZE)
    if (pageCount === 0) {
      const manifest: RootManifest = { v: 1, pageSize: MERKLE_PAGE_SIZE, byteLength: 0, depth: 0, treeRoot: null }
      const root = this.#cas.putSync(utf8(JSON.stringify(manifest)), [], this.#writePartition)
      this.#baseRoot = root
      this.#baseTreeRoot = null
      this.#baseDepth = 0
      this.#baseByteLength = 0
      this.#dirtyPages.clear()
      this.#cleanPageCache.clear()
      this.#mutated = false
      return root
    }

    const targetDepth = requiredDepth(pageCount)
    // Lift existing tree root if depth grew
    let startTreeRoot = this.#baseTreeRoot
    let curDepth = this.#baseDepth
    while (curDepth < targetDepth && startTreeRoot !== null) {
      const buf = new Uint8Array(MERKLE_FANOUT * HASH_BYTES)
      buf.set(hexToBytes(startTreeRoot), 0)
      startTreeRoot = this.#cas.putSync(buf, [startTreeRoot], this.#writePartition)
      curDepth++
    }
    // Descend if tree shrank via truncate
    while (curDepth > targetDepth && startTreeRoot !== null) {
      const node = this.#getNode(startTreeRoot)
      const first = bytesToHex(node.bytes.subarray(0, HASH_BYTES))
      startTreeRoot = first === ZERO_HASH ? null : first
      curDepth--
    }

    // Build leaf hash map for dirty pages within the target tree capacity
    const treeCapacity = MERKLE_FANOUT ** targetDepth
    const dirtyLeaves = new Map<number, string | null>()
    for (const [pageIdx, pageBytes] of this.#dirtyPages) {
      if (pageIdx >= treeCapacity) continue
      if (pageIdx >= pageCount || pageBytes === null || pageBytes.length === 0) {
        dirtyLeaves.set(pageIdx, null)
      } else {
        dirtyLeaves.set(pageIdx, this.#cas.putSync(pageBytes, [], this.#writePartition))
      }
    }

    const updateSubtree = (
      existingHash: string | null,
      depth: number,
      baseIndex: number,
      updates: Map<number, string | null>,
    ): string | null => {
      if (updates.size === 0) return existingHash
      if (depth === 0) {
        return updates.get(baseIndex) ?? existingHash
      }
      const stride = MERKLE_FANOUT ** (depth - 1)
      const bySlot = new Map<number, Map<number, string | null>>()
      for (const [idx, val] of updates) {
        const slot = Math.floor((idx - baseIndex) / stride)
        let sub = bySlot.get(slot)
        if (sub === undefined) { sub = new Map(); bySlot.set(slot, sub) }
        sub.set(idx, val)
      }

      const buf = existingHash === null
        ? new Uint8Array(MERKLE_FANOUT * HASH_BYTES)
        : this.#getNode(existingHash).bytes.slice()

      for (const [slot, subUpdates] of bySlot) {
        const childSlice = buf.subarray(slot * HASH_BYTES, (slot + 1) * HASH_BYTES)
        const childHex = bytesToHex(childSlice)
        const existingChild = childHex === ZERO_HASH ? null : childHex
        const nextChild = updateSubtree(existingChild, depth - 1, baseIndex + slot * stride, subUpdates)
        if (nextChild === null) childSlice.fill(0)
        else childSlice.set(hexToBytes(nextChild))
      }

      const links: string[] = []
      for (let slot = 0; slot < MERKLE_FANOUT; slot++) {
        const hex = bytesToHex(buf.subarray(slot * HASH_BYTES, (slot + 1) * HASH_BYTES))
        if (hex !== ZERO_HASH) links.push(hex)
      }
      if (links.length === 0) return null
      return this.#cas.putSync(buf, links, this.#writePartition)
    }

    const nextTreeRoot = updateSubtree(startTreeRoot, targetDepth, 0, dirtyLeaves)
    const manifest: RootManifest = {
      v: 1,
      pageSize: MERKLE_PAGE_SIZE,
      byteLength: this.#byteLength,
      depth: targetDepth,
      treeRoot: nextTreeRoot,
    }
    const nextRoot = this.#cas.putSync(
      utf8(JSON.stringify(manifest)),
      nextTreeRoot === null ? [] : [nextTreeRoot],
      this.#writePartition,
    )

    this.#baseRoot = nextRoot
    this.#baseTreeRoot = nextTreeRoot
    this.#baseDepth = targetDepth
    this.#baseByteLength = this.#byteLength
    this.#dirtyPages.clear()
    this.#cleanPageCache.clear()
    this.#mutated = false
    return nextRoot
  }
}

export interface MerkleDbDiff {
  readonly baseRoot: string | null
  readonly nextRoot: string | null
  readonly baseByteLength: number
  readonly nextByteLength: number
  readonly addedPages: readonly number[]
  readonly removedPages: readonly number[]
  readonly modifiedPages: readonly number[]
  readonly totalChangedPages: number
}

/**
 * Walk two 64-way Merkle page trees in lockstep, skipping identical subtree hashes in O(1),
 * and return the exact list of added, removed, and modified 4 KiB SQLite page indices.
 */
export function diffMerkleDbRoots(
  cas: Pick<ContentAddressedStore, 'getSync'>,
  baseRoot: string | null,
  nextRoot: string | null,
  partition: CasPartition | 'any' = 'any',
): MerkleDbDiff {
  if (baseRoot === nextRoot) {
    let byteLength = 0
    if (baseRoot !== null) {
      const node = cas.getSync(baseRoot, partition)
      if (node !== null) byteLength = (JSON.parse(decodeUtf8(node.bytes)) as RootManifest).byteLength
    }
    return {
      baseRoot,
      nextRoot,
      baseByteLength: byteLength,
      nextByteLength: byteLength,
      addedPages: [],
      removedPages: [],
      modifiedPages: [],
      totalChangedPages: 0,
    }
  }

  const readManifest = (root: string | null): RootManifest => {
    if (root === null) return { v: 1, pageSize: MERKLE_PAGE_SIZE, byteLength: 0, depth: 0, treeRoot: null }
    const node = cas.getSync(root, partition)
    if (node === null) throw new Error(`SQLITE_CAS_MISSING_ROOT:${root}`)
    const parsed = JSON.parse(decodeUtf8(node.bytes)) as RootManifest
    if (parsed.v !== 1 || parsed.pageSize !== MERKLE_PAGE_SIZE) throw new Error('SQLITE_CAS_MANIFEST_INVALID')
    return parsed
  }

  const baseMan = readManifest(baseRoot)
  const nextMan = readManifest(nextRoot)
  const basePages = Math.ceil(baseMan.byteLength / MERKLE_PAGE_SIZE)
  const nextPages = Math.ceil(nextMan.byteLength / MERKLE_PAGE_SIZE)

  // Fast subtree walk when depths match; lift virtual tree if depths differ
  const maxDepth = Math.max(baseMan.depth, nextMan.depth)
  const addedPages: number[] = []
  const removedPages: number[] = []
  const modifiedPages: number[] = []

  const getChildHash = (nodeHash: string | null, depth: number, actualDepth: number, slot: number): string | null => {
    if (nodeHash === null) return null
    if (depth > actualDepth) {
      return slot === 0 ? nodeHash : null
    }
    const node = cas.getSync(nodeHash, partition)
    if (node === null) throw new Error(`SQLITE_CAS_MISSING_NODE:${nodeHash}`)
    const hex = bytesToHex(node.bytes.subarray(slot * HASH_BYTES, (slot + 1) * HASH_BYTES))
    return hex === ZERO_HASH ? null : hex
  }

  const walk = (
    hashA: string | null,
    depthA: number,
    hashB: string | null,
    depthB: number,
    depth: number,
    baseIdx: number,
  ): void => {
    if (hashA === hashB && depthA === depthB) return
    if (hashA === null && hashB === null) return
    if (depth === 0) {
      const inA = baseIdx < basePages && hashA !== null
      const inB = baseIdx < nextPages && hashB !== null
      if (!inA && inB) addedPages.push(baseIdx)
      else if (inA && !inB) removedPages.push(baseIdx)
      else if (inA && inB && hashA !== hashB) modifiedPages.push(baseIdx)
      return
    }
    const stride = MERKLE_FANOUT ** (depth - 1)
    const maxPages = Math.max(basePages, nextPages)
    for (let slot = 0; slot < MERKLE_FANOUT; slot++) {
      const childBase = baseIdx + slot * stride
      if (childBase >= maxPages) break
      const childA = getChildHash(hashA, depth, depthA, slot)
      const childB = getChildHash(hashB, depth, depthB, slot)
      const nextDepthA = depth > depthA ? depthA : depth - 1
      const nextDepthB = depth > depthB ? depthB : depth - 1
      walk(childA, nextDepthA, childB, nextDepthB, depth - 1, childBase)
    }
  }

  walk(baseMan.treeRoot, baseMan.depth, nextMan.treeRoot, nextMan.depth, maxDepth, 0)
  return {
    baseRoot,
    nextRoot,
    baseByteLength: baseMan.byteLength,
    nextByteLength: nextMan.byteLength,
    addedPages,
    removedPages,
    modifiedPages,
    totalChangedPages: addedPages.length + removedPages.length + modifiedPages.length,
  }
}

/**
 * Create a zero-copy in-memory overlay over an existing ContentAddressedStore.
 * Reads fall through to baseCas; writes stay strictly inside the ephemeral overlay Map
 * so speculative SQL branches never mutate persisted CAS storage.
 */
export function createOverlayCas(baseCas: ContentAddressedStore): ContentAddressedStore {
  const overlay = new Map<string, { readonly node: CasNode; readonly partitions: Set<CasPartition> }>()
  const putSync = (bytes: Uint8Array, links: readonly string[] = [], partition: CasPartition = 'private'): string => {
    const unique = [...new Set(links)].sort()
    const hash = computeCasHash(bytes, unique)
    const existing = overlay.get(hash)
    if (existing !== undefined) {
      existing.partitions.add(partition)
    } else {
      overlay.set(hash, { node: { bytes: bytes.slice(), links: unique }, partitions: new Set([partition]) })
    }
    return hash
  }
  return {
    getSync(hash: string, partition: CasPartition | 'any' = 'any'): CasNode | null {
      const local = overlay.get(hash)
      if (local !== undefined && (partition === 'any' || local.partitions.has(partition))) {
        return local.node
      }
      return baseCas.getSync(hash, partition)
    },
    async get(hash: string, partition: CasPartition | 'any' = 'any'): Promise<CasNode | null> {
      const local = overlay.get(hash)
      if (local !== undefined && (partition === 'any' || local.partitions.has(partition))) {
        return local.node
      }
      return baseCas.get(hash, partition)
    },
    hasSync(hash: string, partition: CasPartition | 'any' = 'any'): boolean {
      const local = overlay.get(hash)
      if (local !== undefined && (partition === 'any' || local.partitions.has(partition))) return true
      return baseCas.hasSync(hash, partition)
    },
    putSync,
    async put(bytes: Uint8Array, links: readonly string[] = [], partition: CasPartition = 'private'): Promise<string> {
      return putSync(bytes, links, partition)
    },
  } as unknown as ContentAddressedStore
}
