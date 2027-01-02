import {
  casRef, computeBlobDagHash, computeCasHash, MerklePageFile, parseCasRef, putBlobDag,
  type BlobDagReader, type CasNode, type CasPartition, type ContentAddressedStore,
} from '@chronolog/records'
import { ENTRY_BYTES, type HeldVisitor } from './wasi-held.js'
import { isProgramModule } from './wasm-dynamic-linking.js'

const PAGE = 65_536, BLOCK = 4096
/** A changed file of up to this size is stored as a blob, a larger one as its pages. */
export const BLOB_FILE_MAX_BYTES = 16 * 1024 * 1024

/** What a store holds a file as: its pages, or a blob. */
export type StoredFile = MerklePageFile | BlobDagReader
/** A file's content as a checkpoint keeps it: a blob's root, or a page file's, what `stored()` said of it, and whether it is a program. */
export type StoredContent = { readonly size: number; readonly stored: number; readonly program?: true } & ({ readonly ref: string } | { readonly pageRoot: string })
/** What an answer or a checkpoint stores of a file: a blob's bytes, or nodes, each after those it links. */
export type StagedContent = Uint8Array | readonly CasNode[]
export interface StagedFile {
  /** The page file's root (`pages`), or the blob's. */
  readonly ref: string
  readonly pages: boolean
  /** What the store may not hold yet. */
  readonly content: StagedContent
}

/** What `content` keeps while it is held. */
export function walkStaged(content: StagedContent, visit: HeldVisitor): void {
  if (content instanceof Uint8Array) visit.buffer(content)
  else for (const { bytes, links } of content) {
    visit.buffer(bytes)
    visit.bytes(ENTRY_BYTES * (1 + links.length))
  }
}

export async function putStagedContent(cas: Pick<ContentAddressedStore, 'put'>, content: StagedContent, partition: CasPartition): Promise<void> {
  if (content instanceof Uint8Array) await putBlobDag(cas, content, partition)
  else for (const node of content) await cas.put(node.bytes, node.links, partition)
}

export interface PagedFileStore {
  readonly cas: ContentAddressedStore
  readonly partition: CasPartition | 'any'
  readonly onMissingCas: (hash: string, parent?: string) => never
}

/** What a file was: a stored one, opened when it is first read. */
interface Base {
  readonly size: number
  readonly ref: string | null
  readonly pages: boolean
  readonly file: () => StoredFile
}

function isZero(bytes: Uint8Array): boolean {
  let at = 0
  if (bytes.byteOffset % 4 === 0) {
    const words = new Uint32Array(bytes.buffer, bytes.byteOffset, bytes.byteLength >> 2)
    for (let i = 0; i < words.length; i++) if (words[i] !== 0) return false
    at = words.length * 4
  }
  for (; at < bytes.byteLength; at++) if (bytes[at] !== 0) return false
  return true
}

/** Whether two pieces of the same length, each at a whole word of its buffer, are the same. */
function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  const words = a.byteLength >> 2, x = new Int32Array(a.buffer, a.byteOffset, words), y = new Int32Array(b.buffer, b.byteOffset, words)
  for (let i = 0; i < words; i++) if (x[i] !== y[i]) return false
  for (let i = words * 4; i < a.byteLength; i++) if (a[i] !== b[i]) return false
  return true
}

/**
 * A file as a run has it: what it was (`base`), and the pages written since. A page never written,
 * or written with zeros only where the file had none, takes no room, so a file's size says nothing
 * about what a device has to hold of it: that is `held`, which the run bounds.
 *
 * Its content is a function of the bytes alone when it is stored: a blob, or past
 * `BLOB_FILE_MAX_BYTES` a page file (`chronolog:pages`), of which only the changed pages are new.
 */
export class PagedFile {
  readonly #store: PagedFileStore
  /** Null once nothing of it shows, or the changed file has taken all of it (`#prepare`). */
  #base: Base | null
  /** The base's bytes that still show: a shorter size hides those past it for good. */
  #live: number
  #size: number
  /** The pages written, as far as they were (the rest is zeros): those in `#own` are this file's alone, the others a snapshot shows too. */
  #pages = new Map<number, Uint8Array>()
  #own = new Set<number>()
  /** At most what the file takes in a store, its holes apart, to the page. */
  #stored: number
  #staged: StagedFile | undefined
  /** What was found out of the content as it is, its blob root and `isProgram`: a snapshot and the file share it until one of them changes. */
  #known: { hash?: string; program?: boolean } = {}

  private constructor(store: PagedFileStore, base: Base | null, live: number, size: number, stored: number) {
    this.#store = store
    this.#base = base
    this.#live = live
    this.#size = size
    this.#stored = stored
  }

  /** `content` as a file. It is read, never changed, and stays as it is. */
  static over(content: Uint8Array | StoredFile, store: PagedFileStore): PagedFile {
    const size = content.byteLength
    if (!(content instanceof Uint8Array)) {
      const pages = content instanceof MerklePageFile, root = content instanceof MerklePageFile ? content.baseRoot : content.root
      return new PagedFile(store, { size, ref: root ? casRef(root) : null, pages, file: () => content }, size, size, size)
    }
    const file = new PagedFile(store, null, 0, size, 0)
    file.#take(content)
    return file
  }

  /** Take `bytes`, from the start on, for the file's pages where none are written. */
  #take(bytes: Uint8Array): void {
    for (let at = 0; at < bytes.byteLength; at += PAGE) {
      const page = bytes.subarray(at, at + PAGE)
      if (!this.#pages.has(at / PAGE) && !isZero(page)) this.#pages.set(at / PAGE, page)
    }
    this.#stored = this.#pages.size * PAGE
  }

  /** The file a checkpoint kept as `content`. `open` is called once something of it is read. */
  static kept(content: StoredContent, open: () => StoredFile, store: PagedFileStore): PagedFile {
    const { size, stored } = content, pages = 'pageRoot' in content
    let file: StoredFile | undefined
    const kept = new PagedFile(store, { size, ref: pages ? content.pageRoot : content.ref, pages, file: () => file ??= open() }, size, size, stored)
    kept.#known.program = content.program === true
    return kept
  }

  get byteLength(): number { return this.#size }

  /** Whether it is a linked program. A checkpoint says so of what it keeps: a mode is asked of many files whose content nobody reads. */
  get isProgram(): boolean { return this.#known.program ??= isProgramModule(this) }

  /** The most a run holds of the file once it has `size` bytes, `added` pages of them new: the pages written, and what `reads` says. */
  held(size = this.#size, added = 0): number {
    return Math.min(size, (this.#pages.size + added) * PAGE + this.reads(size))
  }

  /**
   * How many bytes of what the file was a change that leaves it `size` bytes takes for its own: all
   * of them, unless they are more than a blob is stored with and in pages. Those are changed in place.
   */
  reads(size: number): number {
    const live = Math.min(this.#live, size)
    return this.#base === null || (this.#base.pages && live > BLOB_FILE_MAX_BYTES) ? 0 : live
  }

  /**
   * Make ready for a change that leaves the file `size` bytes. All that `staged` will need of the base is
   * read here, so the call that changes a file is the one to find content that contradicts itself.
   */
  #prepare(size: number): void {
    const base = this.#base
    if (base === null) return
    const taken = this.reads(size)
    this.#live = Math.min(this.#live, size)
    if (taken < this.#live) {
      // The page tree is cut and extended along the path to its last page
      base.file().readInto(this.#live - 1, new Uint8Array(1))
      return
    }
    if (taken > 0) {
      const bytes = new Uint8Array(taken)
      base.file().readInto(0, bytes)
      this.#take(bytes)
    }
    this.#base = null
    this.#live = 0
  }

  /** The most a store takes for it then: its holes take nothing there. */
  stored(size = this.#size, added = 0): number {
    return Math.min(size, this.#stored + added * PAGE)
  }

  /** How many pages a write of `length` bytes at `offset` adds to those written. */
  added(offset: number, length: number): number {
    const first = Math.floor(offset / PAGE), end = Math.ceil((offset + length) / PAGE)
    let added = Math.max(0, end - first)
    if (added < this.#pages.size) for (let index = first; index < end; index++) added -= this.#pages.has(index) ? 1 : 0
    else for (const index of this.#pages.keys()) added -= index >= first && index < end ? 1 : 0
    return added
  }

  /** How many of those are holes now. */
  filled(offset: number, length: number): number {
    let filled = 0
    const before = new Uint8Array(PAGE)
    for (let index = Math.floor(offset / PAGE); index * PAGE < offset + length; index++) {
      if (this.#pages.has(index)) continue
      if (index * PAGE < this.#live) this.#baseInto(index * PAGE, before)
      if (index * PAGE >= this.#live || isZero(before)) filled++
    }
    return filled
  }

  /** The file as it is now; neither sees what the other writes later. */
  snapshot(): PagedFile {
    const copy = new PagedFile(this.#store, this.#base, this.#live, this.#size, this.#stored)
    copy.#pages = new Map(this.#pages)
    copy.#staged = this.#staged
    copy.#known = this.#known
    this.#own.clear()
    return copy
  }

  /** The bytes that writing `length` bytes at `offset`, or cutting the file, allocates when it then has `size`. */
  allocates(size: number, offset: number, length: number): number {
    let bytes = this.reads(size) + (size < this.#size && size % PAGE > 0 ? PAGE : 0)
    if (length === 0) return bytes
    for (let index = Math.floor(offset / PAGE); index * PAGE < offset + length; index++) {
      const end = Math.min(PAGE, offset + length - index * PAGE)
      if (!this.#roomFor(index, end)) bytes += this.#pageSize(index, end) + (this.#pages.has(index) ? 0 : ENTRY_BYTES)
    }
    return bytes
  }

  /** What the pages written keep. */
  walk(visit: HeldVisitor): void {
    if (!visit.first(this)) return
    for (const page of this.#pages.values()) visit.buffer(page)
    visit.bytes(this.#pages.size * ENTRY_BYTES)
  }

  #baseInto(offset: number, target: Uint8Array): void {
    const take = this.#base === null ? 0 : Math.min(target.byteLength, Math.max(0, this.#live - offset))
    if (take > 0) this.#base!.file().readInto(offset, target.subarray(0, take))
    target.fill(0, take)
  }

  /** Read up to `target.byteLength` bytes from `offset` on. Returns how many. */
  readInto(offset: number, target: Uint8Array): number {
    const take = Math.min(target.byteLength, Math.max(0, this.#size - offset))
    if (this.#pages.size === 0) this.#baseInto(offset, target.subarray(0, take))
    else for (let done = 0; done < take;) {
      const at = offset + done, from = at % PAGE
      const part = target.subarray(done, Math.min(take, done + PAGE - from))
      const page = this.#pages.get(Math.floor(at / PAGE))
      if (page === undefined) this.#baseInto(at, part)
      else {
        const written = page.subarray(from, from + part.byteLength)
        part.set(written)
        part.fill(0, written.byteLength)
      }
      done += part.byteLength
    }
    return take
  }

  /**
   * Where `bytes`, which stand at `offset`, are not the file's, by blocks of 4 KiB: the ranges, as places in `bytes`, neighbours
   * in one. `offset` and the place of `bytes` in their buffer are whole blocks.
   */
  changes(offset: number, bytes: Uint8Array): [from: number, to: number][] {
    const ranges: [number, number][] = [], scratch = new Uint8Array(BLOCK)
    for (let at = 0; at < bytes.byteLength; at += BLOCK) {
      const mine = bytes.subarray(at, at + BLOCK), from = (offset + at) % PAGE, page = this.#pages.get(Math.floor((offset + at) / PAGE))
      let its = page?.subarray(from, from + mine.byteLength)
      if (its === undefined || its.byteLength < mine.byteLength || its.byteOffset % 4 !== 0) {
        its = scratch.subarray(0, mine.byteLength)
        this.readInto(offset + at, its)
      }
      if (sameBytes(mine, its)) continue
      const last = ranges.at(-1), to = at + mine.byteLength
      if (last?.[1] === at) last[1] = to
      else ranges.push([at, to])
    }
    return ranges
  }

  /** Whether `other` has the same bytes. They are read where neither's store says so. */
  equals(other: PagedFile): boolean {
    if (this === other) return true
    if (this.#size !== other.#size) return false
    const [mine, its] = [this.#base, other.#base]
    if (this.#unchanged(mine) && other.#unchanged(its) && mine.ref !== null && mine.ref === its.ref) return true
    const a = new Uint8Array(Math.min(this.#size, PAGE)), b = new Uint8Array(a.byteLength)
    for (let at = 0; at < this.#size; at += PAGE) {
      const length = this.readInto(at, a)
      other.readInto(at, b)
      for (let i = 0; i < length; i++) if (a[i] !== b[i]) return false
    }
    return true
  }

  /** All its bytes: only for a file the caller knows to be small enough. */
  bytes(): Uint8Array {
    const out = new Uint8Array(this.#size)
    this.readInto(0, out)
    return out
  }

  /** Whether the first `end` bytes of the page at `index` can be written to as it is. */
  #roomFor(index: number, end: number): boolean {
    return this.#own.has(index) && (this.#pages.get(index)?.byteLength ?? 0) >= end
  }

  /** The bytes of a new page at `index` for its first `end`: twice the room each time it grows, so that many small writes copy little. */
  #pageSize(index: number, end: number): number {
    const shown = this.#pages.get(index)?.byteLength ?? Math.min(PAGE, Math.max(0, this.#live - index * PAGE))
    return 1 << (32 - Math.clz32(Math.max(end, shown, 1) - 1))
  }

  /** The page at `index`, this file's alone, with its first `end` bytes to write to. */
  #page(index: number, end: number): Uint8Array {
    const held = this.#pages.get(index)
    if (held !== undefined && this.#roomFor(index, end)) return held
    const page = new Uint8Array(this.#pageSize(index, end))
    if (held !== undefined) page.set(held)
    else if (this.#base === null || index * PAGE >= this.#live) this.#stored += PAGE
    else {
      this.#baseInto(index * PAGE, page)
      if (isZero(page)) this.#stored += PAGE
    }
    this.#own.add(index)
    this.#pages.set(index, page)
    return page
  }

  write(offset: number, bytes: Uint8Array): void {
    if (bytes.byteLength === 0) return
    this.#prepare(this.#size)
    for (let done = 0; done < bytes.byteLength;) {
      const at = offset + done, index = Math.floor(at / PAGE), from = at % PAGE
      const part = bytes.subarray(done, Math.min(bytes.byteLength, done + PAGE - from))
      done += part.byteLength
      if (!this.#pages.has(index) && isZero(part)) {
        if (at >= this.#live) continue
        const before = new Uint8Array(part.byteLength)
        this.#baseInto(at, before)
        if (isZero(before)) continue
      }
      this.#page(index, from + part.byteLength).set(part, from)
    }
    this.#size = Math.max(this.#size, offset + bytes.byteLength)
    this.#staged = undefined
    this.#known = {}
  }

  truncate(size: number): void {
    if (size === this.#size) return
    this.#prepare(size)
    if (size < this.#size) {
      const last = Math.floor(size / PAGE), from = size % PAGE
      // The last page's bytes past the end read as zeros should the file grow again
      if (from > 0 && (this.#pages.get(last)?.byteLength ?? 0) > from) this.#page(last, 0).fill(0, from)
      for (const index of [...this.#pages.keys()]) {
        if (index * PAGE < size) continue
        this.#pages.delete(index)
        this.#own.delete(index)
      }
      this.#stored = Math.min(this.#stored, Math.ceil(size / PAGE) * PAGE)
    }
    this.#size = size
    this.#staged = undefined
    this.#known = {}
  }

  /** Whether it is what it was, all of it. */
  #unchanged(base: Base | null): base is Base {
    return base !== null && this.#pages.size === 0 && this.#live === base.size && this.#size === base.size
  }

  /** The blob root of its bytes where that takes no reading: a stored blob nothing changed, or one `blobRoot` was asked for. */
  get knownRoot(): string | undefined {
    const base = this.#base
    return this.#known.hash ?? (this.#unchanged(base) && !base.pages && base.ref !== null ? parseCasRef(base.ref) : undefined)
  }

  /** The blob root of its bytes, which are `bytes`. */
  blobRoot(bytes: Uint8Array): string { return this.knownRoot ?? (this.#known.hash = computeBlobDagHash(bytes)) }

  /** The content as an answer or a checkpoint names it. */
  staged(): StagedFile { return this.#staged ??= this.#stage() }

  #stage(): StagedFile {
    const base = this.#base
    if (this.#unchanged(base) && base.ref !== null) {
      return { ref: base.ref, pages: base.pages, content: [] }
    }
    if (this.#size <= BLOB_FILE_MAX_BYTES) {
      const bytes = this.bytes()
      return { ref: casRef(this.blobRoot(bytes)), pages: false, content: bytes }
    }
    const { cas, partition, onMissingCas } = this.#store
    // A changed file has a base only where that is a page tree (`#prepare`)
    const paged = base === null ? null : base.file() as MerklePageFile
    // The run has no outcome yet, so its nodes stay out of the store
    const made = new Map<string, CasNode>()
    const view = (hash: string, from?: CasPartition | 'any'): CasNode | null => made.get(hash) ?? cas.getSyncView(hash, from)
    const collected = {
      getSync: view, getSyncView: view,
      putSync(bytes: Uint8Array, links: readonly string[]): string {
        const node = { bytes, links: [...new Set(links)].sort() }, hash = computeCasHash(node.bytes, node.links)
        made.set(hash, node)
        return hash
      },
    } as unknown as ContentAddressedStore
    const file = new MerklePageFile({
      dbRoot: paged?.baseRoot ?? null, cas: collected, partition: partition === 'any' ? 'public' : partition, onMissingCas,
      allowedReadPartitions: partition === 'any' ? ['public', 'private'] : [partition],
      ...(paged === null ? { pageSize: PAGE } : {}),
    })
    if (paged !== null && this.#live < paged.byteLength) file.truncate(this.#live)
    for (const [index, page] of this.#pages) file.writeFrom(index * PAGE, page.subarray(0, Math.min(PAGE, this.#size - index * PAGE)))
    file.truncate(this.#size)
    return { ref: casRef(file.commit()), pages: true, content: [...made.values()] }
  }
}
