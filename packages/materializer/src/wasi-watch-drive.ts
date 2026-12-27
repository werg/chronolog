/**
 * What others do to the drive, for those who watch it (`Watches`). A checkpoint keeps what the job has seen of the watched directories, by the leaves of the
 * drive's tree, and what its last step did there itself. The next step compares that with the drive it gets: leaves that it knows by their hash
 * are not looked at, so what did not change costs nothing, however many directories are watched.
 */
import { bytesToHex, decodeUtf8, sha256Sync, utf8 } from '@chronolog/canonical'
import { prollyLeafEntriesSync, prollyValueHashesSync } from '@chronolog/prolly/sync'
import { casRef, computeCasHash, parseCasRef, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import type { StagedContent, StoredContent } from './paged-file.js'
import { MissingContentNodesError } from './sandbox-errors.js'
import { committedPathOf, movedPath, vfsRegionDigest, vfsRegionNodes, type DriveMove, type VfsEntry } from './wasi-proc-v3-vfs.js'
import { IN_ATTRIB, IN_CLOSE_WRITE, IN_MODIFY, parentPath, type StoredWatches, type Watches } from './wasi-watch.js'

/** What a waiting job wants to hear of: that the drive has another tree than `drive` at one of `paths`. One that ends in `/` stands for all below it, another for itself and what is in it. */
export interface Watching { readonly drive: string | null; readonly paths: readonly string[] }
/** The most paths of that, and of the parts of the tree that are compared. */
const MAX_REGIONS = 64

export interface StoredWatchedDrive {
  /** What the drive had at the paths that were compared. */
  readonly regions: Readonly<Record<string, string>>
  /** The leaves of the tree there with what of them is watched (`SeenLeaves`). */
  readonly seen?: string
  /** What the last step did (`OwnChanges`), or all steps since there was no tree. */
  readonly own?: StoredContent
}
/** What a checkpoint that keeps `state` links for it. */
export const watchContents = (state: (StoredWatches & { readonly drive?: StoredWatchedDrive }) | undefined): { readonly refs: readonly string[]; readonly bodies: readonly StoredContent[] } => ({
  refs: state?.drive?.seen === undefined ? [] : [state.drive.seen], bodies: [state?.list, state?.drive?.own].filter(content => content !== undefined),
})

type Kind = VfsEntry['kind']
/** An entry of the drive as it was seen: `token` stands for what it holds, `at` for its modification time. */
type Row = readonly [path: string, valueHash: string, kind: Kind, ino: number, token: string, mode: number, at: string]
interface SeenLeaves { readonly format: 'chronolog-watched-drive/v1'; readonly leaves: readonly (readonly [leaf: string, rows: string | null])[] }
/** A path that the job changed: it is gone (`null`), or a `kind` that the operation `by` wrote or that still holds `token`. */
type OwnChange = readonly [path: string, kind: Kind | null, by: string, token: string | null]
interface OwnChanges { readonly moves: readonly DriveMove[]; readonly paths: readonly OwnChange[] }

/** The step that keeps what is seen. Paths are the drive's. */
export interface WatchedStep {
  readonly moves: readonly DriveMove[]
  readonly changed: Iterable<string>
  /** The ID of its operation, which the drive has for who wrote a file last. */
  readonly by: () => string
  /** What is there at the end of the step, and what the tree has of that. */
  readonly now: (path: string) => Kind | null
  readonly before: (path: string) => VfsEntry | null
  readonly save: (bytes: Uint8Array) => StoredContent
  readonly node: (nodes: StagedContent) => void
  readonly link: (hash: string) => void
}

interface Tree {
  readonly cas: ContentAddressedStore
  readonly partition: CasPartition | 'any'
  readonly treeRoot: string | null
  readonly reads: { trees?: Record<string, string>; pure: boolean }
}

const MOUNT = '/mnt'
const mounted = (path: string): string => path === '/' ? MOUNT : MOUNT + path
const onDrive = (path: string): string[] => path === MOUNT ? ['/'] : path.startsWith(`${MOUNT}/`) ? [path.slice(MOUNT.length)] : []

/** Paths that have all of `paths` at or below them: the outermost ones, or where these are many the directories that they are in. */
export function watchedRegions(paths: Iterable<string>): string[] {
  let regions = outermost(paths)
  while (regions.length > MAX_REGIONS) {
    const depth = Math.max(...regions.map(path => path.split('/').length))
    regions = outermost(regions.map(path => path.split('/').length === depth ? parentPath(path) : path))
  }
  return regions
}
function outermost(paths: Iterable<string>): string[] {
  const all = new Set(paths)
  return [...all].filter(path => {
    for (let at = path; at !== '/';) if (all.has(at = parentPath(at))) return false
    return true
  }).sort()
}

/** What an entry says beside its path, and the operation that wrote it. */
interface Said { readonly row: readonly [kind: Kind, ino: number, token: string, mode: number, at: string]; readonly opId: string | undefined }
/** By the hashes of their values: a step that lacks some of many starts again. */
const said = new Map<string, Said>()
const MAX_SAID = 65_536

/** What an entry holds, whoever wrote the same there: another content is another token, and so is the same written again. */
const tokenOf = (entry: VfsEntry & { readonly opId?: string }): string => entry.kind === 'dir' ? 'dir'
  : bytesToHex(sha256Sync(utf8(JSON.stringify([entry.opId ?? null, entry.pageRoot ?? entry.ref ?? null, entry.size ?? 0, entry.target ?? null])))).slice(0, 24)

function readEntry(bytes: Uint8Array): Said {
  let entry: VfsEntry & { readonly opId?: string }
  // One that is none is there all the same
  try { entry = JSON.parse(decodeUtf8(bytes)) as typeof entry } catch { return { row: ['file', 0, bytesToHex(sha256Sync(bytes)).slice(0, 24), 0, ''], opId: undefined } }
  return { row: [entry.kind, entry.ino ?? 0, tokenOf(entry), entry.mode ?? (entry.kind === 'dir' ? 0o755 : 0o644), entry.mtimeNs ?? String(entry.updatedAtMs ?? 0)], opId: entry.opId }
}

/** What the job knows of a path, before a step compares: as it was seen, and what it did to it. */
interface Known { readonly row?: Row; readonly own?: OwnChange; readonly moved?: true }

export class WatchedDrive {
  /** The leaves that are known, once they are needed, each with its rows or where these are. */
  #leaves: Map<string, readonly Row[] | string | null> | undefined
  /** They are others than the checkpoint's. */
  #differs = false
  #own: OwnChanges | undefined
  readonly #digests = new Map<string, string>()

  constructor(private readonly watches: Watches, private readonly tree: Tree, private readonly stored: StoredWatchedDrive | undefined, private readonly load: (content: StoredContent) => Uint8Array) {}

  #paths(): Set<string> { return new Set([...this.watches.paths()].flatMap(onDrive)) }
  #missing = (hashes: readonly string[]): never => { throw new MissingContentNodesError(hashes[0]!, hashes) }
  #nodes(hashes: readonly string[]): Uint8Array[] {
    const { cas, partition } = this.tree, found = hashes.map(hash => cas.getSyncView(hash, partition)), missing = hashes.filter((_, i) => found[i] === null)
    return missing.length > 0 ? this.#missing(missing) : found.map(node => node!.bytes)
  }

  /** What the tree has at each of `regions`, which the step has read by that. */
  #regions(regions: readonly string[]): Record<string, string> {
    const { cas, partition, treeRoot, reads } = this.tree
    const trees = reads.trees ??= {}
    reads.pure = false
    for (const path of regions) {
      let digest = this.#digests.get(path)
      if (digest === undefined) this.#digests.set(path, digest = vfsRegionDigest(cas, treeRoot, path, partition, this.#missing))
      trees[path] = digest
    }
    return Object.fromEntries(regions.map(path => [path, trees[path]!]))
  }
  #leavesOf(regions: readonly string[]): string[] {
    const { cas, partition, treeRoot } = this.tree
    return [...new Set(regions.flatMap(path => vfsRegionNodes(cas, treeRoot!, path, true, partition, this.#missing)))]
  }
  #entries(leaves: readonly string[]): { readonly leaf: string; readonly entries: readonly { readonly path: string; readonly valueHash: string }[] }[] {
    const { cas, partition } = this.tree, found = prollyLeafEntriesSync(cas, leaves, { partition, onMissingCas: this.#missing })
    return leaves.map((leaf, i) => ({ leaf, entries: found[i]!.map(({ storageKey, valueHash }) => ({ path: decodeUtf8(storageKey), valueHash })) }))
  }
  /** What the entries say whose values these are. */
  #read(hashes: readonly string[]): Said[] {
    const { cas, partition } = this.tree, missing: string[] = []
    const found = hashes.map(hash => {
      let read = said.get(hash)
      if (read !== undefined) return read
      const node = cas.getSyncView(hash, partition)
      if (node === null) { missing.push(hash); return undefined }
      said.set(hash, read = readEntry(node.bytes))
      return read
    })
    while (said.size > Math.max(MAX_SAID, hashes.length)) said.delete(said.keys().next().value!)
    return missing.length > 0 ? this.#missing(missing) : found.map(read => read!)
  }

  #known(): Map<string, readonly Row[] | string | null> {
    if (this.#leaves !== undefined) return this.#leaves
    const seen = this.stored?.seen
    return this.#leaves = new Map(seen === undefined ? [] : (JSON.parse(decodeUtf8(this.#nodes([parseCasRef(seen)])[0]!)) as SeenLeaves).leaves)
  }
  /** The rows of known leaves. */
  #rows(leaves: readonly string[]): Row[] {
    const known = this.#known(), of = leaves.map(leaf => known.get(leaf) ?? []), refs = of.filter(rows => typeof rows === 'string'), found = this.#nodes(refs)
    let at = 0
    return of.flatMap(rows => typeof rows === 'string' ? JSON.parse(decodeUtf8(found[at++]!)) as readonly Row[] : rows)
  }

  /** At the start of a step: tells what others did since the last one. */
  look(): void {
    const { stored, watches } = this, { treeRoot, cas, partition } = this.tree
    let paths = this.#paths()
    if (paths.size === 0 || stored === undefined) return
    if (stored.own !== undefined) this.#own = JSON.parse(decodeUtf8(this.load(stored.own))) as OwnChanges
    const regions = watchedRegions(paths), digests = this.#regions(regions)
    if (treeRoot === null || (this.#own === undefined && regions.every(path => stored.regions[path] === digests[path]))) return
    const known = this.#known(), all = this.#leavesOf(regions), there = new Set(all), fresh = this.#entries(all.filter(leaf => !known.has(leaf)))
    const { moves, paths: own } = this.#own ?? { moves: [], paths: [] }
    let was = new Map<string, Known>()
    for (const row of this.#rows([...known.keys()].filter(leaf => !there.has(leaf)))) {
      const path = movedTo(moves, row[0])
      if (path !== null) was.set(path, { row })
    }
    for (const change of own) {
      const [path, kind] = change, { row } = was.get(path) ?? {}
      if (kind !== null) was.set(path, { ...(row === undefined ? {} : { row }), own: change })
      else for (const at of [...was.keys()]) if (movedPath(at, path, path) !== null) was.delete(at)
    }

    const wants = (path: string): boolean => paths.has(path) || (path !== '/' && paths.has(parentPath(path)))
    const now = new Map<string, { readonly row: Row; readonly opId?: string | undefined }>()
    /** Entries of the drive that are watched and not known as they are. */
    const take = (entries: readonly { readonly path: string; readonly valueHash: string }[]): void => {
      const others = entries.filter(({ path, valueHash }) => {
        if (!wants(path) || now.has(path)) return false
        const { row, own } = was.get(path) ?? {}
        if (own !== undefined || row?.[1] !== valueHash) return true
        now.set(path, { row })
        return false
      })
      const found = this.#read(others.map(({ valueHash }) => valueHash))
      others.forEach(({ path, valueHash }, i) => { now.set(path, { row: [path, valueHash, ...found[i]!.row], opId: found[i]!.opId }) })
    }
    const entries = fresh.flatMap(({ entries }) => entries)
    for (;;) {
      take(entries)
      // What seems gone may be in a leaf that is known
      const left = [...was.keys()].filter(path => !now.has(path)), hashes = prollyValueHashesSync(cas, treeRoot, left.map(utf8), { partition, onMissingCas: this.#missing })
      take(left.flatMap((path, i) => { const valueHash = hashes[i] ?? null; return valueHash === null ? [] : [{ path, valueHash }] }))
      // The same file or directory under another name was renamed. Below a directory the watches go along, and what they hear of is looked at by its new name
      const inodes = new Map([...now].flatMap(([path, { row }]) => was.has(path) || row[3] === 0 ? [] : [[row[3], path] as const]))
      const from = left.sort().find(path => { const to = inodes.get(was.get(path)!.row?.[3] ?? 0); return !now.has(path) && to !== undefined && now.get(to)!.row[2] === was.get(path)!.row![2] })
      if (from === undefined) break
      const { row } = was.get(from)!, to = inodes.get(row![3])!
      watches.moved(mounted(from), mounted(to), row![2] === 'dir', null)
      was = new Map([...was].map(([path, known]) => { const next = movedPath(path, from, to); return next === null ? [path, known] : [next, { ...known, moved: true }] }))
      paths = this.#paths()
    }

    for (const path of [...was.keys()].filter(path => !now.has(path)).sort().reverse()) {
      const { row, own } = was.get(path)!
      watches.removed(mounted(path), (own?.[1] ?? row![2]) === 'dir')
    }
    for (const [path, { row, opId }] of [...now].sort(([a], [b]) => (a < b ? -1 : 1))) {
      const [, , kind, , token, mode, at] = row, before = was.get(path), full = mounted(path), dir = kind === 'dir'
      const comes = (): void => {
        watches.created(full, dir)
        if (kind === 'file') watches.tell(full, IN_CLOSE_WRITE)
      }
      if (before === undefined) comes()
      else if (before.own !== undefined) {
        const [, made, by, held] = before.own
        if (made !== kind) { watches.removed(full, made === 'dir'); comes() }
        else if (!dir && opId !== by && token !== held) this.#written(full)
      } else {
        const [, , kindBefore, , tokenBefore, modeBefore, atBefore] = before.row!
        if (kindBefore !== kind || (kind === 'symlink' && token !== tokenBefore)) { watches.removed(full, kindBefore === 'dir'); comes() }
        else if (token !== tokenBefore) this.#written(full)
        else if (before.moved === undefined && (mode !== modeBefore || at !== atBefore)) watches.tell(full, IN_ATTRIB, dir)
      }
    }
    const rows = new Map(fresh.map(({ leaf, entries }) => [leaf, entries.flatMap(({ path }) => now.has(path) ? [now.get(path)!.row] : [])] as const))
    this.#leaves = new Map(all.map(leaf => [leaf, rows.has(leaf) ? rows.get(leaf)! : known.get(leaf)!]))
    this.#differs = true
    this.#own = undefined
  }
  #written(path: string): void {
    this.watches.tell(path, IN_MODIFY)
    this.watches.tell(path, IN_CLOSE_WRITE)
  }

  /** At the end of a step: what the next one compares with. Undefined where nothing of the drive is watched. */
  keep(step: WatchedStep): StoredWatchedDrive | undefined {
    const { watches, stored } = this, { treeRoot } = this.tree, paths = this.#paths()
    if (paths.size === 0) return undefined
    const wants = (path: string): boolean => paths.has(path) || (path !== '/' && paths.has(parentPath(path)))
    const regions = watchedRegions(paths), digests = this.#regions(regions)
    // Without a tree there is nothing that could say who wrote it: what earlier steps did still counts
    const own = new Map((treeRoot === null ? this.#own?.paths ?? [] : []).map(change => [change[0], change] as const))
    for (const path of step.changed) {
      if (!wants(path)) continue
      const before = step.before(path)
      own.set(path, [path, step.now(path), step.by(), before === null ? null : tokenOf(before)])
    }
    const kept: StoredWatchedDrive = {
      regions: digests,
      ...(own.size === 0 && step.moves.length === 0 ? {} : { own: step.save(utf8(JSON.stringify({ moves: step.moves, paths: [...own.values()].sort(([a], [b]) => (a < b ? -1 : 1)) } satisfies OwnChanges))) }),
    }
    if (treeRoot === null) return kept
    if (watches.changed || stored === undefined) this.#watch(paths, step.moves)
    if (!this.#differs) {
      if (stored?.seen !== undefined) step.link(parseCasRef(stored.seen))
      return { ...kept, ...(stored?.seen === undefined ? {} : { seen: stored.seen }) }
    }
    const nodes = new Map<string, { readonly bytes: Uint8Array; readonly links: readonly string[] }>()
    const put = (value: unknown, links: readonly string[] = []): string => {
      const bytes = utf8(JSON.stringify(value)), hash = computeCasHash(bytes, links)
      nodes.set(hash, { bytes, links })
      return hash
    }
    const leaves = [...this.#known()].map(([leaf, rows]) => [leaf, typeof rows === 'string' || rows === null ? rows : rows.length === 0 ? null : put(rows)] as const)
    const root = put({ format: 'chronolog-watched-drive/v1', leaves } satisfies SeenLeaves, [...new Set(leaves.flatMap(([, rows]) => rows ?? []))].sort())
    step.node([...nodes.values()])
    step.link(root)
    return { ...kept, seen: casRef(root) }
  }
  /** The leaves of what is watched now, with what is in the directories that the step began to watch. */
  #watch(paths: Iterable<string>, moves: readonly DriveMove[]): void {
    const inTree = (path: string): string[] => { const at = committedPathOf(moves, path); return at === null ? [] : [at] }
    const known = this.#known(), leaves = new Map(this.#leavesOf(watchedRegions([...paths].flatMap(inTree))).map(leaf => [leaf, known.get(leaf) ?? null]))
    const added = new Set([...this.watches.added].flatMap(({ path }) => onDrive(path)).flatMap(inTree))
    for (const { leaf, entries } of this.#entries(this.#leavesOf(watchedRegions(added)))) {
      const news = entries.filter(({ path }) => added.has(path) || (path !== '/' && added.has(parentPath(path))))
      if (news.length === 0) continue
      const rows = new Map(this.#rows([leaf]).map(row => [row[0], row])), found = this.#read(news.map(({ valueHash }) => valueHash))
      news.forEach(({ path, valueHash }, i) => { rows.set(path, [path, valueHash, ...found[i]!.row]) })
      leaves.set(leaf, [...rows.values()].sort(([a], [b]) => (a < b ? -1 : 1)))
    }
    this.#leaves = leaves
    this.#differs = true
  }

  /** What the job waits for. */
  watching(): Watching | undefined {
    const paths = this.#paths(), { treeRoot } = this.tree
    if (paths.size === 0) return undefined
    const above = new Set([...paths].flatMap(path => path === '/' ? [] : aboveOf(path)))
    return { drive: treeRoot === null ? null : casRef(treeRoot), paths: watchedRegions(paths).map(path => above.has(path) ? `${mounted(path)}/` : mounted(path)) }
  }
}

function aboveOf(path: string): string[] {
  const all: string[] = []
  for (let at = path; at !== '/';) all.push(at = parentPath(at))
  return all
}
/** Where the moves of a step took what stood at `path`: null where another came in its place. */
function movedTo(moves: readonly DriveMove[], path: string): string | null {
  for (const { from, to } of moves) {
    const next = movedPath(path, from, to)
    if (next === null && movedPath(path, to, to) !== null) return null
    path = next ?? path
  }
  return path
}
