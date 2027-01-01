import { perfCount, bytesToBase64, bytesToHex, decodeUtf8, joinBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { decodeProllyNodeCached } from '@chronolog/prolly'
import { getProllyValueNodeSync, prollyRangeNodesSync, rangeProllyKeysSync } from '@chronolog/prolly/sync'
import { canonicalJson, JSON_VALUE_LIMITS, type JsonValue } from '@chronolog/protocol'
import {
  CasContentInvalidError, casRef, computeBlobDagHash, contentListNodes, MerklePageFile, openBlobDagSync, openContentList, parseCasRef,
  type BlobDagReader, type CasNode, type CasPartition, type ContentAddressedStore, type ContentList, type MerklePageSize,
} from '@chronolog/records'
import { packageNodeOf, treeNodeOf } from './decoded-nodes.js'
import { PagedFile, type PagedFileStore, type StagedContent, type StagedFile, type StoredContent, type StoredFile } from './paged-file.js'
import { MissingContentNodesError, MissingContentTreeError, type MissingDependencyError } from './sandbox-errors.js'
import type { FetchMissing } from './derivation-job.js'
import { canPause } from './wasm-paused-reads.js'

const CAS_REF_RE = /^cas:sha256-[0-9a-f]{64}$/u

export function wasiDriveRoot(context: JsonValue | undefined): string | null {
  const drive = context && typeof context === 'object' && 'drive' in context ? context.drive : null
  const root = drive && typeof drive === 'object' && 'treeRoot' in drive ? drive.treeRoot : null
  return typeof root === 'string' && CAS_REF_RE.test(root) ? parseCasRef(root) : null
}

/**
 * Drive files a run writes go into its output inline (`writeFile { base64 }`), in path order,
 * while each fits in what remains of this many bytes; any other goes by reference
 * (`writeFile { casRef }`), its blob stored with the answer.
 */
export const DRIVE_INLINE_WRITE_BYTES = 16 * 1024
/**
 * The most files a run writes inline. Each inline file is a command of its own for every replica to
 * apply; a run that writes more (a scaffold, a copy of a folder) sends them all by reference, as one
 * `writeTree`, however small they are.
 */
export const DRIVE_INLINE_WRITE_FILES = 64
/** The text of the content list a drive `writeTree` names: ASCII JSON `{ format, files: [[path, ref, size, mode?, mtimeNs?], ...] }`. */
export const DRIVE_FILE_LIST_FORMAT = 'chronolog-file-list/v1'
/** The most files one `writeTree` list holds. */
export const DRIVE_FILE_LIST_MAX_FILES = 65_536

/**
 * A file of a `writeTree`: its path, blob and size, then its mode where that is not 0o644, its modification time where that is not the
 * operation's, and its inode where the run chose one. What is left out before another one is null.
 */
export type DriveTreeFile = readonly [path: string, ref: string, size: number, mode?: number | null, mtimeNs?: string | null, ino?: number]
export function driveTreeFile(path: string, ref: string, size: number, mode?: number, mtimeNs?: string, ino?: number): DriveTreeFile {
  if (ino !== undefined) return [path, ref, size, mode ?? null, mtimeNs ?? null, ino]
  return mtimeNs !== undefined ? [path, ref, size, mode ?? null, mtimeNs] : mode !== undefined && mode !== 0o644 ? [path, ref, size, mode] : [path, ref, size]
}

/** A `chronolog-file-list/v1` blob: `files` sorted by path (as JS compares strings), as ASCII JSON. */
export function driveFileList(files: readonly DriveTreeFile[]): Uint8Array {
  return asciiJson({ format: DRIVE_FILE_LIST_FORMAT, files: files as unknown as JsonValue })
}

function asciiJson(value: JsonValue): Uint8Array {
  return utf8(JSON.stringify(value).replace(/[\u0080-\uffff]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`))
}

/** A drive command a run stages. */
export interface DriveCommand { readonly command: string; readonly arguments: Record<string, JsonValue> }
/** Files a `writeTree` puts below `path`, each by its path relative to it. */
export interface DriveTree { readonly path: string; readonly files: DriveTreeFile[] }

const MAX_DRIVE_FILE_LIST_BYTES = 4 * 1024 * 1024
const byFirst = (a: readonly [string, ...unknown[]], b: readonly [string, ...unknown[]]): number => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0)

/** Add what the store may not hold of `file` to `contents`. */
export function keepContent(contents: StagedContent[], { content }: StagedFile): void {
  if (content.length > 0 || content instanceof Uint8Array) contents.push(content)
}

/**
 * The commands that write a run's files (drive paths, sorted): inline (`writeFile { base64 }`)
 * while they fit DRIVE_INLINE_WRITE_BYTES, the rest by reference, their blobs pushed to `blobs`;
 * all by reference when there are more than DRIVE_INLINE_WRITE_FILES. Files by reference
 * (within one of `scopes`, drive paths, where there are any) go as one `writeTree` of the
 * deepest directory above them all, so a run that writes a thousand files stages one command; a lone
 * file as `writeFile { casRef }`. A `writeTree` carries the time of a file that has its own (`treeTimed`);
 * for a file of any other command that is left to the caller.
 * With `inlineBytes` 0 every file goes by reference. `inodes` has those the run chose, by path.
 * A file stored in pages goes as them, holes and all (`writeFile { pageRoot }`).
 */
export function stageDriveFiles(
  contents: readonly (readonly [path: string, content: PagedFile, mode: number, mtimeNs?: string | undefined])[], scopes: readonly string[] | undefined, blobs: StagedContent[], inlineBytes = DRIVE_INLINE_WRITE_BYTES,
  inodes: ReadonlyMap<string, number> = new Map(),
): { readonly trees: DriveTree[]; readonly writes: DriveCommand[] } {
  const writes: DriveCommand[] = []
  const groups = new Map<string, DriveTreeFile[]>()
  let inline = 0
  if (contents.length > DRIVE_INLINE_WRITE_FILES) inlineBytes = 0
  for (const [path, content, mode, mtimeNs] of contents) {
    const size = content.byteLength, ino = inodes.get(path), numbered = ino === undefined ? {} : { ino }
    if (inlineBytes > 0 && inline + size <= inlineBytes) {
      inline += size
      writes.push({ command: 'writeFile', arguments: { path, base64: bytesToBase64(content.bytes()), mode, ...numbered } })
      continue
    }
    const staged = content.staged()
    keepContent(blobs, staged)
    if (staged.pages) {
      writes.push({ command: 'writeFile', arguments: { path, pageRoot: staged.ref, mode, ...numbered } })
      continue
    }
    const scope = scopes?.filter(r => r !== '/' && path.startsWith(r + '/')).sort((a, b) => b.length - a.length)[0]
    const key = scope ?? '/'
    const group = groups.get(key)
    const file = driveTreeFile(path, staged.ref, size, mode, mtimeNs, ino)
    if (group === undefined) groups.set(key, [file])
    else group.push(file)
  }
  const trees: DriveTree[] = []
  for (const group of groups.values()) {
    let dir = group[0]![0].slice(0, group[0]![0].lastIndexOf('/'))
    for (const [p] of group) while (dir !== '' && !p.startsWith(dir + '/')) dir = dir.slice(0, dir.lastIndexOf('/'))
    if (group.length === 1) {
      for (const [path, ref, , mode, , ino] of group) writes.push({ command: 'writeFile', arguments: { path, casRef: ref, mode: mode ?? 0o644, ...(ino === undefined ? {} : { ino }) } })
    } else {
      trees.push({ path: dir || '/', files: group.map(([p, ...file]) => [p.slice(dir.length + 1), ...file]) })
    }
  }
  // Single writes in path order, as the files came.
  writes.sort((a, b) => (a.arguments.path! < b.arguments.path! ? -1 : a.arguments.path! > b.arguments.path! ? 1 : 0))
  return { trees, writes }
}

/**
 * A rename a step made on the drive, staged as `move { from, to }` after the commands for what the
 * step did before it: the paths are where the entry stood, and goes, at that point of the step.
 */
export interface DriveMove { readonly from: string; readonly to: string }

/** `path` moved along with `from` to `to` (`from` itself or a path below it), or null. */
export function movedPath(path: string, from: string, to: string): string | null {
  return path === from ? to : path.startsWith(from + '/') ? to + path.slice(from.length) : null
}

/**
 * Where the entry a step sees at `path` stood in the committed tree, its moves undone: null when no
 * committed entry is there (a move took it away, or put another in its place).
 */
export function committedPathOf(moves: readonly DriveMove[], path: string): string | null {
  for (let i = moves.length - 1; i >= 0; i--) {
    const { from, to } = moves[i]!
    const back = movedPath(path, to, from)
    if (back !== null) path = back
    else if (movedPath(path, from, to) !== null) return null
  }
  return path
}

/** The names the step's moves put in its directory `dir`, each where the later moves left it. */
export function movedInNames(moves: readonly DriveMove[], dir: string): string[] {
  const names: string[] = []
  const prefix = dir === '/' ? '/' : dir + '/'
  for (let i = 0; i < moves.length; i++) {
    let path: string | null = moves[i]!.to
    for (let j = i + 1; j < moves.length && path !== null; j++) {
      const { from, to } = moves[j]!
      path = movedPath(path, from, to) ?? (path === to ? null : path)
    }
    if (path !== null && path.startsWith(prefix) && !path.slice(prefix.length).includes('/')) names.push(path.slice(prefix.length))
  }
  return names
}

/** A rename's effect on a step's paths: what stood at or below `to` goes, what stood at or below `from` moves there. */
export function moveKeys(paths: Map<string, unknown> | Set<string>, from: string, to: string): void {
  const moved: [string, unknown][] = []
  for (const [key, value] of [...paths.entries()] as [string, unknown][]) {
    const next = movedPath(key, from, to)
    if (next === null && movedPath(key, to, to) === null) continue
    paths.delete(key)
    if (next !== null) moved.push([next, value])
  }
  for (const [key, value] of moved) {
    if (paths instanceof Map) paths.set(key, value)
    else paths.add(key)
  }
}

/**
 * The content list `ref`, by itself: a run waits for its nodes, and never for all they link. `charge`
 * the run for the bytes of each.
 */
export function readContentList(cas: ContentAddressedStore, ref: string, partition: CasPartition | 'any', charge: (bytes: number) => void): ContentList {
  return openContentList(parseCasRef(ref), hashes => {
    const nodes = hashes.map(hash => cas.getSyncView(hash, partition))
    const missing = hashes.filter((_, i) => nodes[i] === null)
    if (missing.length > 0) throw new MissingContentNodesError(missing[0]!, missing)
    return nodes.map(node => {
      charge(node!.bytes.byteLength + 32 * node!.links.length)
      return node!
    })
  })
}

/**
 * `commands` of one phase without the `delete`s below another: a directory's takes all that is in it.
 * A run that removes a tree names each file it removed while its output has room for them.
 */
export function outermostDeletes(commands: readonly DriveCommand[]): DriveCommand[] {
  const gone = new Set<string>()
  for (const { command, arguments: { path } } of commands) if (command === 'delete') gone.add(path as string)
  const below = (path: string): boolean => {
    for (let at = path.lastIndexOf('/'); at > 0; at = path.lastIndexOf('/', at - 1)) if (gone.has(path.slice(0, at))) return true
    return false
  }
  return commands.filter(c => c.command !== 'delete' || !below(c.arguments.path as string))
}

/** The text of the list a drive `delete` names in `paths`: ASCII JSON `{ format, paths }`, relative to its `path` and sorted (as JS compares strings). */
export const DRIVE_PATH_LIST_FORMAT = 'chronolog-path-list/v1'

/** The text of the list a drive `utimes` names in `list`: ASCII JSON `{ format, times: [[path, mtimeNs], ...] }`, relative to its `path` and sorted so. */
export const DRIVE_TIME_LIST_FORMAT = 'chronolog-time-list/v1'

/**
 * `paths` (drive paths) for lists that each name those below one directory: within one of `scopes` where there are any,
 * else in all, or without `root` below one of the root's directories. `alone` are those that no list may name so.
 */
function underDirectories(paths: readonly string[], scopes: readonly string[] | undefined, root: boolean): { readonly lists: { readonly dir: string; readonly paths: string[] }[]; readonly alone: string[] } {
  const groups = new Map<string, string[]>(), alone: string[] = []
  for (const path of paths) {
    const scope = scopes?.filter(r => r !== '/' && path.startsWith(r + '/')).sort((a, b) => b.length - a.length)[0]
    // Without a scope, and where the root may not be named, those below one of its directories go together
    const key = scope ?? (root ? '/' : path.slice(0, path.indexOf('/', 1) + 1))
    const group = groups.get(key)
    if (key === '') alone.push(path)
    else if (group === undefined) groups.set(key, [path])
    else group.push(path)
  }
  const lists: { dir: string; paths: string[] }[] = []
  for (const group of groups.values()) {
    if (group.length === 1) {
      alone.push(group[0]!)
      continue
    }
    let dir = group[0]!.slice(0, group[0]!.lastIndexOf('/'))
    for (const p of group) while (dir !== '' && !p.startsWith(dir + '/')) dir = dir.slice(0, dir.lastIndexOf('/'))
    lists.push({ dir, paths: group.sort() })
  }
  return { lists, alone }
}

/**
 * The `utimes` that give files and directories (drive paths) their times: one that names them all, or where they
 * are more than DRIVE_INLINE_WRITE_FILES one `utimes { path, list }` for each of `scopes`, the list pushed to `blobs`.
 */
export function timeCommands(times: ReadonlyMap<string, string>, scopes: readonly string[] | undefined, blobs: StagedContent[], root = false): DriveCommand[] {
  const named = (paths: readonly string[]): DriveCommand[] =>
    paths.length === 0 ? [] : [{ command: 'utimes', arguments: { times: Object.fromEntries([...paths].sort().map(p => [p, times.get(p)!])) } }]
  if (times.size <= DRIVE_INLINE_WRITE_FILES) return named([...times.keys()])
  const { lists, alone } = underDirectories([...times.keys()], scopes, root)
  return [...lists.map(({ dir, paths }): DriveCommand => {
    const list = asciiJson({ format: DRIVE_TIME_LIST_FORMAT, times: paths.map(p => [p.slice(dir.length + 1), times.get(p)!]) })
    blobs.push(list)
    return { command: 'utimes', arguments: { path: dir || '/', list: casRef(computeBlobDagHash(list)) } }
  }), ...named(alone)]
}

/** The files whose times their `writeTree` of `trees` carries. */
export function treeTimed(trees: readonly DriveTree[]): Set<string> {
  return new Set(trees.flatMap(({ path, files }) => files.filter(file => typeof file[4] === 'string').map(([p]) => path === '/' ? `/${p}` : `${path}/${p}`)))
}

/**
 * `commands` of one phase with their `delete`s, where they are more than DRIVE_INLINE_WRITE_FILES, as
 * one `delete { path, paths }` for each of `scopes` (drive paths; without any, one in all): `path` is
 * the deepest directory above them, `paths` the list of them, pushed to `blobs`. No `delete` may be
 * below another. A command of a process may not name the drive's root, so what would need it stays.
 */
export function listedDeletes(commands: readonly DriveCommand[], scopes: readonly string[] | undefined, blobs: StagedContent[], root = false): DriveCommand[] {
  const deletes = commands.filter(c => c.command === 'delete')
  if (deletes.length <= DRIVE_INLINE_WRITE_FILES) return [...commands]
  const { lists, alone } = underDirectories(deletes.map(c => c.arguments.path as string), scopes, root)
  const found: DriveCommand[] = alone.map(path => ({ command: 'delete', arguments: { path } }))
  for (const { dir, paths } of lists) {
    const list = asciiJson({ format: DRIVE_PATH_LIST_FORMAT, paths: paths.map(p => p.slice(dir.length + 1)) })
    blobs.push(list)
    found.push({ command: 'delete', arguments: { path: dir || '/', paths: casRef(computeBlobDagHash(list)) } })
  }
  return [...found, ...commands.filter(c => c.command !== 'delete')]
}

/** The directories a `writeTree` of `trees` makes: every directory above one of their files. */
export function driveTreeDirs(trees: readonly DriveTree[]): Set<string> {
  const made = new Set<string>()
  for (const tree of trees) {
    for (const [rel] of tree.files) {
      const full = tree.path === '/' ? `/${rel}` : `${tree.path}/${rel}`
      for (let at = full.lastIndexOf('/'); at > 0; at = full.lastIndexOf('/', at - 1)) {
        const d = full.slice(0, at)
        if (made.has(d)) break
        made.add(d)
      }
    }
  }
  return made
}

/**
 * `writeTree` commands for `trees`, each list stored in `blobs`: a tree of more files than a list
 * holds (DRIVE_FILE_LIST_MAX_FILES, 4 MiB) goes as several.
 */
export function driveTreeCommands(trees: readonly DriveTree[], blobs: StagedContent[]): DriveCommand[] {
  const cmds: DriveCommand[] = []
  for (const tree of trees) {
    const sorted = [...tree.files].sort(byFirst)
    // A file's share of the list: its path, escaped at worst, and its ref, size and inode.
    const cost = (i: number): number => sorted[i]![0].length * 6 + 140
    for (let start = 0; start < sorted.length;) {
      let end = start + 1, bytes = cost(start)
      while (end < sorted.length && end - start < DRIVE_FILE_LIST_MAX_FILES && bytes + cost(end) <= MAX_DRIVE_FILE_LIST_BYTES) bytes += cost(end++)
      const files = sorted.slice(start, end), text = driveFileList(files)
      const { root, nodes } = contentListNodes(casRef(computeBlobDagHash(text)), files)
      blobs.push(text, nodes)
      cmds.push({ command: 'writeTree', arguments: { path: tree.path, tree: casRef(root) } })
      start = end
    }
  }
  return cmds
}

export interface VfsEntry {
  readonly kind: 'file' | 'dir' | 'symlink'
  readonly ino?: number
  readonly path: string
  readonly mode?: number
  readonly version?: number
  readonly size?: number
  readonly pageRoot?: string
  readonly pageSize?: number
  /** A file stored by reference (vfs `writeFile { casRef }`): a `chronolog-blob/v1` root, read when it has no `pageRoot`. */
  readonly ref?: string
  readonly target?: string
  readonly updatedAtMs?: number
  /** Its modification time in nanoseconds (decimal), when it is not `updatedAtMs` (vfs `utimes`). */
  readonly mtimeNs?: string
}

/** The modification time a drive entry records beside its operation's, if any. */
export function entryTime(e: VfsEntry): bigint | undefined {
  return typeof e.mtimeNs === 'string' && /^[0-9]{1,19}$/u.test(e.mtimeNs) ? BigInt(e.mtimeNs) : undefined
}

/** What a read set names of a directory: its child names, however many (`canonicalJson` of them, whose limits are a payload's). */
export function listingDigest(names: readonly string[]): string {
  return digestStr(JSON.stringify(names))
}

/** An answer wraps a state or a result in one object (`{ value }`), and those may be as large as a value may be. */
export const TOPIC_ANSWER_LIMITS = { maxBytes: JSON_VALUE_LIMITS.maxBytes + 16, maxNodes: JSON_VALUE_LIMITS.maxNodes + 1, maxDepth: JSON_VALUE_LIMITS.maxDepth + 1 }

/** What a read set names of a topic query's answer. */
export function topicAnswerDigest(answer: { readonly value?: JsonValue; readonly error?: string }): string {
  return digestStr(canonicalJson(answer, TOPIC_ANSWER_LIMITS))
}

/** The key a run keeps a topic query's answer under: a query may be as long as a reducer's own may. */
export function topicQueryKey(topic: string, query: JsonValue): string {
  return canonicalJson([topic, query], TOPIC_ANSWER_LIMITS)
}

export function digestStr(s: string): string {
  return bytesToHex(sha256Sync(utf8(s)))
}

/** The digest of a run's whole context (`WasiProcV3Reads.context`). */
export const wasiContextDigest = (context: JsonValue | undefined): string => digestStr(canonicalJson(context ?? null))

/** The blob a file without pages is read from, if it names one. */
function contentRef(e: VfsEntry): string | null {
  return !e.pageRoot && typeof e.ref === 'string' ? e.ref : null
}

/**
 * The digest a read set records for a committed entry: every field a guest can observe through
 * `stat` (kind, inode, mode, size, target, modification time), with the defaults `stat` uses, and
 * the page root, or for a file stored by reference its blob, that binds the content.
 */
export function vfsEntryDigest(e: VfsEntry | null): string | null {
  if (e === null) return null
  const ref = contentRef(e)
  return digestStr(canonicalJson({
    ...(ref === null ? {} : { ref }),
    kind: e.kind,
    ino: e.ino ?? 10,
    version: e.version ?? 1,
    mode: e.mode ?? (e.kind === 'dir' ? 0o755 : 0o644),
    size: e.size ?? 0,
    pageRoot: e.pageRoot ?? null,
    target: e.target ?? null,
    updatedAtMs: e.updatedAtMs ?? 0,
    ...(e.mtimeNs === undefined ? {} : { mtimeNs: e.mtimeNs }),
  }))
}

function nextPrefixEnd(prefix: Uint8Array): Uint8Array | undefined {
  const out = prefix.slice()
  for (let i = out.length - 1; i >= 0; i--) {
    if (out[i]! < 0xff) {
      out[i] = out[i]! + 1
      return out.subarray(0, i + 1)
    }
  }
  return undefined
}

export function getCommittedVfsEntry(
  cas: ContentAddressedStore, treeRoot: string, vfsPath: string,
  partition: CasPartition | 'any', onMissingCas: (hash: string, parent?: string) => never,
): VfsEntry | null {
  const node = getProllyValueNodeSync(cas, treeRoot, utf8(vfsPath), { partition, onMissingCas })
  if (node === null) return null
  let entry: VfsEntry
  try { entry = JSON.parse(decodeUtf8(node.bytes)) as VfsEntry } catch (error) { throw new CasContentInvalidError('WASI_PROC_V3_DRIVE_ENTRY_INVALID', { cause: error }) }
  // Its content comes with the entry that links it
  const content = entry?.pageRoot || entry?.ref
  if (typeof content === 'string' && CAS_REF_RE.test(content) && !node.links.includes(parseCasRef(content))) throw new CasContentInvalidError('WASI_PROC_V3_DRIVE_ENTRY_INVALID')
  return entry
}

/** What a read set records of a part of the drive's tree that contradicts itself: such a read has an answer too, and holds only where the tree does the same. */
export const INVALID_READ = 'invalid'

/** What a read set records of `read`: the digest of what it finds. */
export function readDigest<T>(read: () => T, digest: (found: T) => string | null): string | null {
  try { return digest(read()) } catch (error) {
    if (error instanceof CasContentInvalidError) return INVALID_READ
    throw error
  }
}

/** `read()`, its digest recorded also where it throws because the tree contradicts itself. */
export function recordedRead<T, D extends string | null>(read: () => T, digest: (found: T) => D, record: (digest: D | string) => void): T {
  let found: T
  try { found = read() } catch (error) {
    if (error instanceof CasContentInvalidError) record(INVALID_READ)
    throw error
  }
  record(digest(found))
  return found
}

/** The nodes of the drive's tree that hold `path` and all that is below it: every leaf, or as few as say what is there. */
export function vfsRegionNodes(
  cas: ContentAddressedStore, treeRoot: string, path: string, leaves: boolean, partition: CasPartition | 'any', onMissing: (hashes: readonly string[]) => never,
): string[] {
  const own = utf8(path), below = utf8(path === '/' ? path : `${path}/`), end = nextPrefixEnd(below)!, options = { partition, leaves, onMissingCas: onMissing }
  // What sorts between a directory and what is in it (`a-b` between `a` and `a/b`) is not of it
  return [...path === '/' ? [] : prollyRangeNodesSync(cas, treeRoot, { ...options, start: own, end: joinBytes([own, new Uint8Array(1)]) }), ...prollyRangeNodesSync(cas, treeRoot, { ...options, start: below, end })]
}
/** What a read set names of `path` and all that is below it: it differs where anything there does. */
export const vfsRegionDigest = (cas: ContentAddressedStore, treeRoot: string | null, path: string, partition: CasPartition | 'any', onMissing: (hashes: readonly string[]) => never): string =>
  digestStr(JSON.stringify(treeRoot === null ? [] : vfsRegionNodes(cas, treeRoot, path, false, partition, onMissing)))

/** How many entries stand below `vfsDir`, counted up to `most`. */
export function countCommittedVfsBelow(
  cas: ContentAddressedStore, treeRoot: string, vfsDir: string, most: number,
  partition: CasPartition | 'any', onMissingCas: (hash: string) => never,
): number {
  const start = utf8(vfsDir + '/'), end = nextPrefixEnd(start)
  return rangeProllyKeysSync(cas, treeRoot, { partition, start, ...(end !== undefined ? { end } : {}), limit: most, onMissingCas }).length
}

export function getCommittedVfsChildren(
  cas: ContentAddressedStore, treeRoot: string, vfsDir: string,
  partition: CasPartition | 'any', onMissingCas: (hash: string) => never,
): string[] {
  const prefix = vfsDir === '/' ? '/' : `${vfsDir}/`
  const prefixBytes = utf8(prefix)
  const end = nextPrefixEnd(prefixBytes)
  const keys = rangeProllyKeysSync(cas, treeRoot, {
    partition,
    start: prefixBytes,
    ...(end !== undefined ? { end } : {}),
    onMissingCas,
  })
  const names = new Set<string>()
  for (const key of keys) {
    const p = decodeUtf8(key)
    if (p === vfsDir || !p.startsWith(prefix)) continue
    const rest = p.slice(prefix.length)
    const slash = rest.indexOf('/')
    names.add(slash < 0 ? rest : rest.slice(0, slash))
  }
  return [...names].sort()
}

/**
 * Prefetch a mounted VFS Prolly index and the direct dentry metadata nodes for `dirs` (never file
 * bodies) in batched `links: false` fetches. Replaces serial per-level / per-leaf Wasm restarts
 * during cold `ls` / `stat` with at most one fetch per Prolly level plus one batched dentry fetch.
 */
export async function prefetchVfsDrive(
  cas: ContentAddressedStore,
  treeRoot: string,
  dirs: readonly string[],
  fetch: (hashes: readonly string[], options?: { readonly links?: false }) => Promise<unknown>,
  partition: CasPartition | 'any' = 'public',
  limits: { readonly maxIndexNodes?: number; readonly maxDentries?: number } = {},
): Promise<void> {
  const maxIndexNodes = limits.maxIndexNodes ?? 64
  const maxDentries = limits.maxDentries ?? 256
  // Read each held index node once. Bound concurrent cold store reads and keep
  // the traversal in index order even if storage replies arrive out of order.
  const read = async (hashes: readonly string[]) => {
    const nodes: Awaited<ReturnType<typeof cas.get>>[] = []
    for (let i = 0; i < hashes.length; i += 16) {
      nodes.push(...await Promise.all(hashes.slice(i, i + 16).map(h => cas.get(h, partition))))
    }
    return nodes
  }
  const loadIndex = async (hashes: readonly string[]) => {
    const nodes = await read(hashes)
    const missing = hashes.filter((_, i) => nodes[i] === null)
    if (missing.length) {
      await fetch(missing, { links: false })
      const loaded = await read(missing)
      let at = 0
      for (let i = 0; i < nodes.length; i++) if (nodes[i] === null) nodes[i] = loaded[at++]!
    }
    return nodes.map((node, i) => {
      if (node === null) throw new Error(`CONTENT_MISSING:${hashes[i]}`)
      return decodeProllyNodeCached(cas, hashes[i]!, node)
    })
  }
  const normalizedDirs = [...new Set(dirs.map(d => (d === '' || d === '/' ? '/' : d.endsWith('/') ? d.slice(0, -1) : d)))]
  const prefixes = normalizedDirs.map(d => (d === '/' ? '/' : `${d}/`))
  const matchesDir = (p: string): boolean => {
    if (normalizedDirs.includes(p)) return true
    for (const prefix of prefixes) {
      if (p.startsWith(prefix) && !p.slice(prefix.length).includes('/')) return true
    }
    return false
  }
  const root = (await loadIndex([treeRoot]))[0]!
  if (root.kind !== 'root') throw new Error('WASI_PROC_V3_INVALID_DRIVE_ROOT')
  if (root.count === 0) return

  let frontier: string[] = [root.nodeCasHash]
  const dentries = new Set<string>()
  let indexSeen = 0
  while (frontier.length > 0 && indexSeen < maxIndexNodes) {
    const batch = frontier.slice(0, maxIndexNodes - indexSeen)
    indexSeen += batch.length
    const next: string[] = []
    for (const node of await loadIndex(batch)) {
      if (node.kind === 'branch') {
        for (const child of node.children) {
          if (next.length >= maxIndexNodes - indexSeen) break
          next.push(child.casHash)
        }
      } else if (node.kind === 'leaf') {
        for (const entry of node.entries) {
          if (dentries.size >= maxDentries) break
          if (matchesDir(decodeUtf8(entry.storageKey))) dentries.add(entry.valueHash)
        }
      } else throw new Error('WASI_PROC_V3_INVALID_DRIVE_INDEX')
    }
    frontier = next
  }

  const hashes = [...dentries]
  const missing: string[] = []
  for (let i = 0; i < hashes.length; i += 16) {
    const batch = hashes.slice(i, i + 16)
    const nodes = await read(batch)
    for (let j = 0; j < batch.length; j++) if (nodes[j] === null) missing.push(batch[j]!)
  }
  if (missing.length) await fetch(missing, { links: false })
}

/** A fault inside the content tree under `root`: the run loads that tree whole before it restarts. */
export function missingInTree(root: string): (hash: string) => never {
  return hash => { throw new MissingContentTreeError(hash, root) }
}

/**
 * A committed file's content; a missing node of it loads the whole file (`MissingContentTreeError`).
 * An entry whose content is held and is not the file it says is a `CasContentInvalidError`.
 */
export function openCommittedVfsFile(
  cas: ContentAddressedStore, entry: VfsEntry | null, partition: CasPartition | 'any',
): StoredFile | undefined {
  if (entry?.kind !== 'file' || !entry.size) return undefined
  const ref = contentRef(entry)
  if (ref !== null) {
    if (!CAS_REF_RE.test(ref)) throw new CasContentInvalidError('WASI_PROC_V3_REF_FILE_INVALID')
    const root = parseCasRef(ref)
    const blob = openBlobDagSync(cas, root, partition, missingInTree(root))
    if (blob.byteLength !== entry.size) throw new CasContentInvalidError('WASI_PROC_V3_REF_FILE_SIZE_MISMATCH')
    return blob
  }
  if (!entry.pageRoot) return undefined
  const root = parseCasRef(entry.pageRoot)
  const onMissingCas = missingInTree(root)
  const file = new MerklePageFile({
    dbRoot: root,
    cas,
    partition: partition === 'any' ? 'public' : partition,
    allowedReadPartitions: partition === 'any' ? ['public', 'private'] : [partition],
    ...(entry.pageSize !== undefined ? { pageSize: entry.pageSize as MerklePageSize } : {}),
    onMissingCas,
  })
  if (file.byteLength !== entry.size) throw new CasContentInvalidError('WASI_PROC_V3_PAGE_FILE_SIZE_MISMATCH')
  return file
}

/** The file a checkpoint keeps as `content` (`isStoredContent`), read as a drive file is. */
export function keptFile(content: StoredContent, store: PagedFileStore): PagedFile {
  return PagedFile.kept(content, () => openCommittedVfsFile(store.cas, { kind: 'file', path: '', ...content }, store.partition)!, store)
}

/** Whether `value` is a file's content among the `links` of what keeps it. */
export function isStoredContent(value: unknown, links: { has(hash: string): boolean }): value is StoredContent {
  if (value === null || typeof value !== 'object' || Object.keys(value).length !== (Object.hasOwn(value, 'program') ? 4 : 3)) return false
  const { size, stored, program = true, ref, pageRoot = ref } = value as Record<string, unknown>
  return program === true && typeof pageRoot === 'string' && CAS_REF_RE.test(pageRoot) && links.has(parseCasRef(pageRoot)) &&
    Number.isSafeInteger(size) && Number.isSafeInteger(stored) && (stored as number) >= 0 && (stored as number) <= (size as number)
}

export function isWasmMagic(bytes: Uint8Array): boolean {
  return bytes.byteLength >= 4 && bytes[0] === 0x00 && bytes[1] === 0x61 && bytes[2] === 0x73 && bytes[3] === 0x6d
}

/**
 * Load what a WASI run faulted on before it runs again. A fault inside a content tree a run reads
 * as a whole (a mounted package, a drive file, a program) loads that tree breadth first in
 * batches (`hydrateTree`), once per run attempt loop (`hydrated` remembers the roots), into the
 * nodes the run retains (`retainReads({ wholeTrees: true })`, bounded by the store's
 * `maxRetainedBytes`): a cold run restarts once per tree instead of once per node. A tree larger
 * than the bound is loaded up to it, and a later fault in it loads that node and its read-ahead.
 * A fault on a node the run reads alone (`MissingContentNodesError`: a package's root, its library's
 * index, the root of a package file a lookup opens) loads that node and the others it names, each
 * alone and in one request, and never what they link: the run
 * restarts once they are held, and goes on if the one it faulted on is. Any other fault loads the
 * node and its read-ahead. Loading never changes what a run reads, so its output and read set are
 * the same however warm the store is.
 *
 * What the store lacks, `fetch` asks the log for, so the run waits for it here. Where nobody gives it,
 * or no such way is offered, the run ends for it and its caller fetches it before the next one.
 */
export async function loadWasiFault(
  cas: ContentAddressedStore, error: MissingDependencyError, partition: CasPartition | 'any', hydrated: Set<string>, fetch?: FetchMissing,
): Promise<boolean> {
  if (await loadHeld(cas, error, partition, hydrated)) return true
  if (fetch === undefined) return false
  perfCount('wasi-proc-v3.fault-fetch')
  const nodes = error instanceof MissingContentNodesError ? error.nodes : [error.hash]
  const tree = error instanceof MissingContentTreeError || error instanceof MissingContentNodesError ? error.within : undefined
  await fetch(tree !== undefined ? { tree } : { nodes }).catch(() => undefined)
  if (error instanceof MissingContentTreeError) hydrated.delete(error.treeRoot)
  return loadHeld(cas, error, partition, hydrated)
}

async function loadHeld(
  cas: ContentAddressedStore, error: MissingDependencyError, partition: CasPartition | 'any', hydrated: Set<string>,
): Promise<boolean> {
  if (error instanceof MissingContentNodesError) {
    const held = await cas.ensureLoadedMany(error.nodes, partition)
    return held[error.nodes.indexOf(error.hash)] === true
  }
  if (error instanceof MissingContentTreeError && !hydrated.has(error.treeRoot)) {
    hydrated.add(error.treeRoot)
    await cas.hydrateTree(error.treeRoot, partition)
  }
  // A tree too large to hold whole still loads its root's other links with each fault.
  const siblingsOf = error.parent ?? (error instanceof MissingContentTreeError ? error.treeRoot : undefined)
  return cas.ensureLoaded(error.hash, partition, siblingsOf === undefined ? {} : { siblingsOf })
}

/** `all` from behind `root` on, then from the start; null when it isn't in it. */
function after(all: readonly string[], root: string): readonly string[] | null {
  const at = all.indexOf(root)
  return at < 0 ? null : [...all.slice(at + 1), ...all.slice(0, at)]
}

/** What `node` links. A package's or a tree's links are in no order that means anything, so there its files come first, by path. */
function linksByPath(node: CasNode): readonly string[] {
  let files = packageNodeOf(node)?.files
  if (files === undefined) try { files = treeNodeOf(node).entries } catch { return node.links }
  return [...new Set([...Object.values(files).map(parseCasRef), ...node.links])]
}

/** The stops of one run that load only what it faulted on; each later one also reads ahead (`FaultReadAhead`). */
const FAULTS_WITHOUT_READ_AHEAD = 4
const FIRST_READ_AHEAD_BYTES = 256 * 1024
/** What a run that goes on where it paused may have read ahead for nothing: this much, and as many times what it made use of. */
const UNUSED_AHEAD_BYTES = 1024 * 1024
const UNUSED_AHEAD_TIMES = 3

/**
 * A run starts again for what it faulted on, so one that reads many small files one after another
 * would do all its work again for each. After the first few stops, each stop also loads what the
 * run may read next, twice as much as the stop before: the drive's index and entries, and the
 * content of the files that follow the one it faulted on (in path order, then from the start), the
 * other libraries on its search path, or the rest of the package or tree that holds it. The number of stops grows with the logarithm of
 * what a run reads. A stop that only pauses the run costs it one read and none of its work, so there the read-ahead grows
 * with what the run makes use of: a program that reads a few files here and there of a large installation (a Node program
 * its modules) would otherwise have all of it loaded, at every step. Like every load, it changes when a run ends, never
 * what it answers.
 */
export class FaultReadAhead {
  #stops = 0
  #reading = false
  #ahead = 0
  readonly #usedBefore: number
  /** The content that each entry of the drive names, by the entry: they are looked through at each stop. */
  readonly #contentOf = new Map<string, string | null>()
  /** Nodes that may hold what a stop is for, and were not held themselves yet: the packages, then what the run stopped for. */
  #holders: string[]
  /** What the held ones link, by each link: a run stops hundreds of times, and there are hundreds of packages. */
  readonly #beside = new Map<string, { readonly holder: string; readonly links: readonly string[] }>()
  /** The library that the last stop was in. */
  #within: string | undefined
  /** The packages' libraries, in the packages' order. */
  readonly #libraries = new Set<string>()
  readonly #ofPackages: ReadonlySet<string>

  constructor(
    private readonly cas: ContentAddressedStore,
    private readonly partition: CasPartition | 'any',
    private readonly treeRoot: string | null,
    packages: Readonly<Record<string, string>>,
  ) {
    this.#holders = Object.values(packages).map(parseCasRef)
    this.#ofPackages = new Set(this.#holders)
    this.#usedBefore = cas.aheadRead
  }

  /**
   * After a stop's own load (`loadWasiFault`): what it reads ahead, one stop's at a time. It never fails a run: what is wrong here, the
   * run finds itself if it reads it. A run that starts again waits for it, one that goes on where it paused (`paused`) does not.
   */
  async after(error: MissingDependencyError, paused = false): Promise<void> {
    const root = error instanceof MissingContentTreeError ? error.treeRoot : error.hash
    this.#holders.push(root)
    if (++this.#stops <= FAULTS_WITHOUT_READ_AHEAD || this.#reading) return
    let bytes = FIRST_READ_AHEAD_BYTES * 2 ** Math.min(this.#stops - FAULTS_WITHOUT_READ_AHEAD - 1, 20)
    if (paused) {
      const used = this.cas.aheadRead - this.#usedBefore
      bytes = Math.min(bytes, UNUSED_AHEAD_BYTES + (1 + UNUSED_AHEAD_TIMES) * used - this.#ahead)
      if (bytes <= 0) return
    }
    this.#reading = true
    try {
      let next = this.#next(root)
      if (next === null && this.treeRoot !== null) {
        // The run has looked up the file it stopped for, so what the drive's index has around it is held
        next = after(this.#driveContents(), root)
        if (next === null) {
          this.#ahead += await this.cas.readAhead([this.treeRoot], this.partition, bytes)
          next = after(this.#driveContents(), root)
        }
      }
      if (next !== null && next.length > 0) this.#ahead += await this.cas.readAhead(next, this.partition, bytes)
    } catch { /* read when it is asked for */ } finally { this.#reading = false }
  }

  /** The contents beside `root` in what holds it, those after it first; null when no package and nothing the run stopped for names it. */
  #next(root: string): readonly string[] | null {
    const unheld: string[] = []
    // A package brings its library, which is looked at behind it
    for (const holders = this.#holders; holders.length > 0;) {
      const hash = holders.shift()!, node = this.cas.getSyncView(hash, this.partition)
      if (node === null) { unheld.push(hash); continue }
      if (node.links.length === 0) continue
      const lib = this.#ofPackages.has(hash) ? packageNodeOf(node)?.tool?.libRoot : undefined
      if (lib !== undefined && !this.#libraries.has(parseCasRef(lib))) { this.#libraries.add(parseCasRef(lib)); holders.push(parseCasRef(lib)) }
      const beside = { holder: hash, links: linksByPath(node) }
      for (const link of beside.links) if (!this.#beside.has(link)) this.#beside.set(link, beside)
    }
    this.#holders = unheld
    // Packages, their libraries, and trees read by reference link what they hold
    const beside = this.#beside.get(root), library = this.#libraries.has(root) ? root : beside !== undefined && this.#libraries.has(beside.holder) ? beside.holder : undefined
    const moved = library !== undefined && library !== this.#within && (library === root || this.#within !== undefined)
    this.#within = library
    // A search path is looked through one library after another (Python's, for a module or a
    // distribution's metadata): those the run has listed, whose index is held
    if (moved) {
      const others = after([...this.#libraries].filter(lib => lib === library || this.cas.getSyncView(lib, this.partition) !== null), library)
      if (others !== null && others.length > 0) return others
    }
    return beside === undefined ? null : after(beside.links, root)
  }

  /** What the drive's held index leads to, in path order: each file's content, or its entry while that is not held. */
  #driveContents(): string[] {
    const out: string[] = []
    const visit = (hash: string): void => {
      const held = this.cas.getSyncView(hash, this.partition)
      if (held === null) return
      const node = decodeProllyNodeCached(this.cas, hash, held)
      if (node.kind === 'root') { if (node.count > 0) visit(node.nodeCasHash) }
      else if (node.kind === 'branch') for (const child of node.children) visit(child.casHash)
      else if (node.kind === 'leaf') {
        for (const { valueHash } of node.entries) {
          let content = this.#contentOf.get(valueHash)
          if (content === undefined) {
            const value = this.cas.getSyncView(valueHash, this.partition)
            if (value === null) { out.push(valueHash); continue }
            const entry = JSON.parse(decodeUtf8(value.bytes)) as VfsEntry, ref = entry.pageRoot ?? contentRef(entry)
            content = ref !== null && CAS_REF_RE.test(ref) ? parseCasRef(ref) : null
            this.#contentOf.set(valueHash, content)
          }
          if (content !== null) out.push(content)
        }
      }
    }
    if (this.treeRoot !== null) visit(this.treeRoot)
    return out
  }
}

function parentDir(p: string): string {
  if (p === '/') return '/'
  const idx = p.lastIndexOf('/')
  return idx <= 0 ? '/' : p.slice(0, idx)
}

type PackageEntryKind = 'file' | 'dir'

/** What a package or tree node lists: each file's blob, and each directory's entries. */
interface FileIndex {
  readonly files: ReadonlyMap<string, string>
  readonly dirs: ReadonlyMap<string, ReadonlyMap<string, PackageEntryKind>>
}

/** A mounted package as one run sees it. */
interface PackageMount {
  readonly root: FileIndex
  /** The library's tree (`tool.libRoot`): a file below `/lib` faults in it, not in the whole package. */
  readonly lib?: string
  /** The library's files, once the run looked below `/lib`. */
  library?: FileIndex
  /** The package's list of the library files that its programs read when they start (`START_FILES`). */
  readonly start?: string
  /** The program file each of the package's commands runs, and the one any other name runs. */
  readonly bin?: Readonly<Record<string, string>>
  readonly entry?: string
}

/**
 * A file of a package that names, a line each, the files of its library that its programs read when they start, as somebody saw them do
 * it. A device that lacks one of them brings those, and the whole library only for a file that is not among them. It is advice: a wrong
 * list costs time and bytes, and no run reads anything else for it. The programs see it as they see any file of the package.
 */
export const START_FILES = 'start-files'
/** A list that is longer than one node, or names more, is none. */
const MAX_START_FILES = 4096

/** The index of `entries` below `prefix`; `dir` is a directory of it even when it holds nothing. */
function fileIndex(entries: Readonly<Record<string, string>>, prefix = '', dir?: string): FileIndex {
  const files = new Map<string, string>()
  const dirs = new Map<string, Map<string, PackageEntryKind>>([['/', new Map()]])
  const add = (path: string, kind: PackageEntryKind): void => {
    for (let at = path; at !== '/'; at = parentDir(at), kind = 'dir') {
      const parent = parentDir(at), name = at.slice(at.lastIndexOf('/') + 1), names = dirs.get(parent)
      if (names === undefined) { dirs.set(parent, new Map([[name, kind]])); continue }
      if (kind === 'file' || !names.has(name)) names.set(name, kind)
      return
    }
  }
  if (dir !== undefined) { dirs.set(dir, new Map()); add(dir, 'dir') }
  for (const [path, ref] of Object.entries(entries)) {
    // Decoded package and tree keys are normalized relative POSIX paths.
    const full = prefix + '/' + path
    files.set(full, parseCasRef(ref))
    add(full, 'file')
  }
  return { files, dirs }
}

// Every attempt of every step looks through the same packages, thousands of files, and asks the same
// files' sizes and inodes. All of it follows from the content, so it is kept by hash; a run takes it
// only once its own store has answered for the node (`getSyncView` of its partition).
/** Package and tree nodes' files, and libraries' (below `/lib`), by the node's hash. */
const packageIndexes = new Map<string, FileIndex>()
const libraryIndexes = new Map<string, FileIndex>()
const startLists = new Map<string, ReadonlySet<string>>()
/** The content of the library's files that the list `bytes` names. */
function startContents(bytes: Uint8Array, contentOf: (path: string) => string | undefined): Set<string> {
  return new Set(new TextDecoder().decode(bytes).split('\n', MAX_START_FILES).flatMap(path => contentOf(path) ?? []))
}

/**
 * Bring what `program` reads of its package's library when it starts, if one of `packages` has it as a program of its own and says so
 * (`START_FILES`): in at most three requests, before the run asks for it.
 */
export async function prefetchStartFiles(
  cas: ContentAddressedStore, program: string, packages: Iterable<string>,
  fetch: (hashes: readonly string[], options: { readonly links: false }) => Promise<unknown>, partition: CasPartition | 'any' = 'public',
): Promise<void> {
  // The store's own nodes, not copies: what a package says is decoded once for them (`packageNodeOf`)
  const held = (hashes: readonly string[]) => cas.getMany(hashes, partition, { view: true })
  const bring = async (hashes: Iterable<string>) => {
    const all = [...hashes], have = await held(all), lacking = all.filter((_, i) => have[i] === null)
    if (lacking.length > 0) await fetch(lacking, { links: false })
    return held(all)
  }
  const refs = [...new Set(packages)], nodes = await held(refs.map(parseCasRef))
  for (const [i, node] of nodes.entries()) {
    const pkg = node === null ? null : packageNodeOf(node), lib = pkg?.tool?.libRoot
    if (lib === undefined || !Object.hasOwn(pkg!.files, START_FILES)) continue
    if (refs[i] !== program && ![...Object.values(pkg!.files), ...Object.values(pkg!.tool?.continuation ?? {})].includes(program)) continue
    const [tree, list] = await bring([parseCasRef(lib), parseCasRef(pkg!.files[START_FILES]!)])
    if (!tree || !list || list.links.length > 0) return
    const { entries } = treeNodeOf(tree)
    const files = await bring(startContents(list.bytes, path => Object.hasOwn(entries, path) ? parseCasRef(entries[path]!) : undefined))
    await bring(new Set(files.flatMap(file => file?.links ?? [])))
    return
  }
}
const NO_FILES: ReadonlySet<string> = new Set()
const MAX_INDEXES = 128
const blobSizes = new Map<string, number>()
/** Inodes by path below `/pkg`. */
const pathInodes = new Map<string, number>()
const MAX_FILE_FACTS = 65_536

/** `cache`'s value for `key`, made when it has none; the oldest goes when `max` are held. */
function kept<T>(cache: Map<string, T>, max: number, key: string, make: () => T): T {
  let value = cache.get(key)
  if (value === undefined) {
    value = make()
    if (cache.size >= max) cache.delete(cache.keys().next().value!)
    cache.set(key, value)
  }
  return value
}

/** Whether a package path is its library directory or below it. */
const inLib = (rel: string): boolean => rel === '/lib' || rel.startsWith('/lib/')

/** Whether a fault on the file at `rel` loads the package's library whole: a file below its `/lib`. */
const inLibTree = (idx: PackageMount, rel: string): boolean => idx.lib !== undefined && rel.startsWith('/lib/')

/**
 * Most file roots one lookup fault loads (`MissingContentNodesError`): the file's own and those of
 * the files beside it that the run does not hold, in path order, so a program that looks through a
 * directory (a compiler's headers) restarts once per directory, not once per file.
 */
export const PACKAGE_LOOKUP_FAULT_NODES = 64
/** Most file roots one fault loads for the sizes of every file below a directory (`filesBelow`). */
const PACKAGE_LIST_FAULT_NODES = 4096

export type PackageMountNode =
  | { readonly kind: 'dir'; readonly ino: number }
  | { readonly kind: 'file'; readonly ino: number; readonly size: number; readonly reader: BlobDagReader; /** A command, as `/bin` has it. */ readonly executable?: true }

/**
 * The immutable `/pkg/<name>` view a process sees: each named `chronolog-pkg/v1`, `chronolog-tree/v1`
 * or executable blob, read-only and content-addressed. The view is fixed by the name -> ref map a
 * run is given (its descriptor's and its inputs' packages), so a read here depends on those bytes
 * alone: it is never a drive read and never invalidates on a drive edit. Both one-shot runs and
 * resumable proc-tree processes mount packages through this one view. Paths are relative to
 * `/pkg` (`/` is the mount itself).
 */
/** The directories of a package that `/usr` shows, those of all packages in one: headers, libraries to link and what describes them. */
export const SHARED_DIRS: readonly string[] = ['include', 'lib', 'share']
/** `/usr`'s own directories beside `bin`, with their inodes. */
const USR_INODES: ReadonlyMap<string, number> = new Map(SHARED_DIRS.map((dir, i) => ['/' + dir, 24 + i]))
const USR_INO = 21, BIN_INO = 22
/** The directories a program finds the packages under (`PackageMounts.at`), as a listing of `/` has them beside `/pkg`. */
export const SYSTEM_DIRS: readonly { readonly name: string; readonly ino: number }[] = [{ name: 'bin', ino: BIN_INO }, { name: 'usr', ino: USR_INO }]
/** Whether `path` is where `PackageMounts.at` looks: read-only, and no part of the drive. */
export const inPackages = (path: string): boolean => /^\/(?:pkg|bin|usr)(?:\/|$)/u.test(path)

export class PackageMounts {
  readonly #cas: ContentAddressedStore
  readonly #partition: CasPartition | 'any'
  readonly #packages: Readonly<Record<string, string>>
  readonly #pathInodes: boolean
  readonly #mounts = new Map<string, PackageMount>()
  /** Packages whose `/lib` this run looked at (a library put on a search path), by name. */
  readonly #libraries = new Set<string>()
  #shared: readonly string[] | undefined

  constructor(options: {
    readonly cas: ContentAddressedStore
    readonly partition: CasPartition | 'any'
    readonly packages: Readonly<Record<string, string>>
    /** Inodes derived from each path (`packageInodes: 'path-v1'`) rather than the original positional ones. */
    readonly pathInodes: boolean
  }) {
    this.#cas = options.cas
    this.#partition = options.partition
    this.#packages = options.packages
    this.#pathInodes = options.pathInodes
  }

  /** The mounted package names, sorted. */
  names(): string[] {
    return Object.keys(this.#packages).sort()
  }

  // Header-search tools identify files by (device, inode). Keep file stat
  // and readdir in sync, independent of access order and graph pagination.
  // Requests predating this opt-in keep their original observable values.
  #inode(path: string, legacy: number): number {
    if (!this.#pathInodes) return legacy
    return kept(pathInodes, MAX_FILE_FACTS, path, () => 2 ** 48 + Number.parseInt(digestStr('/pkg' + path).slice(0, 12), 16))
  }

  /**
   * The mounted packages' roots this store does not hold, with `hash`: what a fault on one of them
   * loads alone, in one request (`MissingContentNodesError`).
   */
  #unheldRoots(hash: string): never {
    const roots = Object.values(this.#packages).map(ref => parseCasRef(ref)).filter(root => this.#cas.getSyncView(root, this.#partition) === null)
    throw new MissingContentNodesError(hash, roots)
  }

  /**
   * The indexes of the libraries whose `/lib` this run looked at that the store does not hold, with
   * `hash`: a search path lists each of them in turn (Python's path finder on an import).
   */
  #unheldLibraries(hash: string): never {
    const libs: string[] = []
    for (const name of this.#libraries) {
      const mount = this.#mounts.get(name)
      if (mount?.lib === undefined || mount.library !== undefined || this.#cas.getSyncView(mount.lib, this.#partition) !== null) continue
      libs.push(mount.lib)
      if (mount.start !== undefined) libs.push(mount.start)
    }
    throw new MissingContentNodesError(hash, libs)
  }

  /**
   * The index of package `name`, with its library's files when `lib` (a path below `/lib`, or a
   * listing of it): `stat` of `/lib` itself needs the package's root alone.
   */
  #index(name: string, below: boolean): PackageMount | null {
    let mount = this.#mounts.get(name)
    if (mount === undefined) {
      if (!Object.hasOwn(this.#packages, name)) return null
      const hash = parseCasRef(this.#packages[name]!)
      const node = this.#cas.getSyncView(hash, this.#partition)
      if (node === null) return this.#unheldRoots(hash)
      const pkg = packageNodeOf(node)
      const lib = pkg?.tool?.libRoot === undefined ? undefined : parseCasRef(pkg.tool.libRoot)
      const program = (): FileIndex => fileIndex({ [name + '.wasm']: casRef(hash) })
      let root: FileIndex
      if (pkg !== null) root = kept(packageIndexes, MAX_INDEXES, hash, () => fileIndex(pkg.files, '', lib === undefined ? undefined : '/lib'))
      else if (isWasmMagic(node.bytes)) root = program()
      else {
        try { root = kept(packageIndexes, MAX_INDEXES, hash, () => fileIndex(treeNodeOf(node).entries)) } catch {
          // Chunked executable. Validate the blob structure at first file access.
          root = program()
        }
      }
      mount = {
        root, ...(lib !== undefined ? { lib } : {}), ...(lib !== undefined && root.files.has('/' + START_FILES) ? { start: root.files.get('/' + START_FILES)! } : {}),
        ...(pkg?.tool?.bin !== undefined ? { bin: pkg.tool.bin } : {}), ...(pkg?.wasm !== undefined ? { entry: pkg.wasm.entry } : {}),
      }
      this.#mounts.set(name, mount)
    }
    if (mount.lib !== undefined && mount.library === undefined && below) {
      const tree = this.#cas.getSyncView(mount.lib, this.#partition)
      if (tree === null) { this.#libraries.add(name); return this.#unheldLibraries(mount.lib) }
      mount.library = kept(libraryIndexes, MAX_INDEXES, mount.lib, () => fileIndex(treeNodeOf(tree).entries, '/lib'))
    }
    return mount
  }

  /** The blob of the file at `rel`: the library's own files go before the package's. */
  #blob(mount: PackageMount, rel: string): string | undefined {
    return mount.library?.files.get(rel) ?? mount.root.files.get(rel)
  }

  /** The entries of the directory `rel`, sorted by name, or null when it is not one. */
  #entries(mount: PackageMount, rel: string): (readonly [string, PackageEntryKind])[] | null {
    const own = mount.root.dirs.get(rel), library = mount.library?.dirs.get(rel)
    if (own === undefined && library === undefined) return null
    return [...new Map([...own ?? [], ...library ?? []])].sort(byFirst)
  }

  /** The file at `rel` (blob `hash`), seen at `sub`: its size is read now, and may fault; its content when `reader` reads it. */
  #fileNode(mount: PackageMount, rel: string, hash: string, sub: string): Extract<PackageMountNode, { kind: 'file' }> {
    // Its size has said that its root is held and sound: the rest is for whoever reads it
    const size = this.#size(mount, rel, hash)
    let open: BlobDagReader | undefined
    const reader: BlobDagReader = { byteLength: size, root: hash, readInto: (offset, target) => (open ??= this.#open(mount, rel, hash, rel)).readInto(offset, target) }
    return { kind: 'file', ino: this.#inode(sub, 5), size, reader }
  }

  #size(mount: PackageMount, rel: string, hash: string): number {
    const read = (): number => this.#open(mount, rel, hash, rel).byteLength
    return this.#cas.getSyncView(hash, this.#partition) === null ? read() : kept(blobSizes, MAX_FILE_FACTS, hash, read)
  }

  /** The program the command `name` runs (`/pkg/<name>` spawned), as a file; null when no such command is mounted. */
  command(name: string): Extract<PackageMountNode, { kind: 'file' }> | null {
    const idx = this.#index(name, false)
    if (idx === null) return null
    const rel = '/' + (idx.bin !== undefined && Object.hasOwn(idx.bin, name) ? idx.bin[name]! : idx.entry ?? `${name}.wasm`)
    const hash = this.#blob(idx, rel)
    return hash === undefined ? null : this.#fileNode(idx, rel, hash, `/${name}${rel}`)
  }

  /** The node at `sub` (normalized, relative to `/pkg`), or null when there is none. */
  stat(sub: string): PackageMountNode | null {
    if (sub === '/') return { kind: 'dir', ino: 3 }
    const parts = sub.slice(1).split('/')
    const rel = parts.length === 1 ? '/' : '/' + parts.slice(1).join('/')
    const idx = this.#index(parts[0]!, rel.startsWith('/lib/'))
    if (idx === null) return null
    if (rel === '/lib' && idx.lib !== undefined && idx.library === undefined) this.#libraries.add(parts[0]!)
    if (idx.root.dirs.has(rel) || idx.library?.dirs.has(rel) === true) return { kind: 'dir', ino: this.#inode(sub, 4) }
    const hash = this.#blob(idx, rel)
    return hash === undefined ? null : this.#fileNode(idx, rel, hash, sub)
  }

  /** The content of the files that `START_FILES` of this package names; none where it has no list, or nobody gave it. */
  #startOf(idx: PackageMount): ReadonlySet<string> {
    const { lib, start, library } = idx, list = start === undefined || library === undefined ? null : this.#cas.getSyncView(start, this.#partition)
    if (list === null || list.links.length > 0) return NO_FILES
    return kept(startLists, MAX_INDEXES, `${lib!}/${start!}`, () => startContents(list.bytes, path => library!.files.get('/lib/' + path)))
  }

  /** `missing`, of the library's file `hash`, is not held: the files of a start come together, first what each begins with and then the rest of them. */
  #lackedOfLibrary(idx: PackageMount, hash: string, missing: string): never {
    const start = this.#startOf(idx)
    if (!start.has(hash)) return missingInTree(idx.lib!)(missing)
    const held = (node: string) => this.#cas.getSyncView(node, this.#partition), all = [...start]
    throw new MissingContentNodesError(missing, (missing === hash ? all : all.flatMap(root => held(root)?.links ?? [])).filter(node => held(node) === null))
  }

  /**
   * The reader of the file at `rel` (blob `hash`), which is read alone. Opening it, which a lookup
   * does for its size, needs its blob's root node only: a fault there loads that node and the unheld
   * roots of the files beside `near` (a path in the directory looked at), each alone. A read of its
   * content then loads the file whole, never the rest of the package: a program that only looks at
   * its executable (CPython resolving `sys.executable`) loads one node of it.
   *
   * An import system reads many of the files below the package's `/lib`. Those that a start reads
   * (`START_FILES`) come together. Of the others, a run that pauses for what it lacks loads those it
   * reads and what `FaultReadAhead` reads ahead, and a device without them asks the log for the
   * library; where no run can pause, a fault loads the library whole.
   */
  #open(idx: PackageMount, rel: string, hash: string, near: string): BlobDagReader {
    const lib = inLibTree(idx, rel) ? idx.lib : undefined
    if (lib !== undefined && (!canPause() || this.#startOf(idx).has(hash))) return openBlobDagSync(this.#cas, hash, this.#partition, missing => this.#lackedOfLibrary(idx, hash, missing))
    return openBlobDagSync(this.#cas, hash, this.#partition, missing => {
      if (missing !== hash) throw new MissingContentTreeError(missing, hash, lib)
      throw new MissingContentNodesError(hash, this.#unheldBeside(idx, near), lib)
    })
  }

  /** The roots of the files in the directory of `near` that the store does not hold (without the library's where that is loaded whole). */
  #unheldBeside(idx: PackageMount, near: string): string[] {
    const dir = parentDir(near)
    const prefix = dir === '/' ? '/' : `${dir}/`
    const out: string[] = []
    for (const [name, kind] of this.#entries(idx, dir) ?? []) {
      if (out.length >= PACKAGE_LOOKUP_FAULT_NODES) break
      if (kind !== 'file' || (inLibTree(idx, prefix + name) && !canPause())) continue
      const hash = this.#blob(idx, prefix + name)!
      if (this.#cas.getSyncView(hash, this.#partition) === null) out.push(hash)
    }
    return out
  }

  /**
   * Every file below the directory `sub` (not `/` itself): its path relative to `sub`, its blob
   * and its size, in path order. Null when `sub` is not a directory.
   */
  filesBelow(sub: string): { readonly path: string; readonly hash: string; readonly size: number }[] | null {
    if (sub === '/') return null
    const parts = sub.slice(1).split('/')
    const rel = parts.length === 1 ? '/' : '/' + parts.slice(1).join('/')
    // A package's library tree is indexed when a path in it is first asked for.
    const idx = this.#index(parts[0]!, rel === '/' || inLib(rel))
    if (idx === null || this.#entries(idx, rel) === null) return null
    const prefix = rel === '/' ? '/' : `${rel}/`
    const below = [...new Map([...idx.root.files, ...idx.library?.files ?? []])].filter(([file]) => file.startsWith(prefix))
    // Every size is asked for, so one fault loads the files' roots of all the directories below
    const unheld = below.map(([, hash]) => hash).filter(hash => this.#cas.getSyncView(hash, this.#partition) === null)
    if (unheld.length > 0) throw new MissingContentNodesError(unheld[0]!, unheld.slice(0, PACKAGE_LIST_FAULT_NODES))
    const out = below.map(([file, hash]) => ({ path: file.slice(prefix.length), hash, size: this.#size(idx, file, hash) }))
    return out.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
  }

  /** The packages with files of their own in one of `SHARED_DIRS`, in the order of their names. */
  #sharing(): readonly string[] {
    return this.#shared ??= this.names().filter(name => {
      const dirs = this.#index(name, false)!.root.dirs
      return SHARED_DIRS.some(dir => (dirs.get('/' + dir)?.size ?? 0) > 0)
    })
  }

  /** Where `sub`, a path below `/usr`, is: in the first package that has it itself (not in its library's tree). Null when none does. */
  shared(sub: string): PackageMountNode | null {
    if (!SHARED_DIRS.includes(sub.slice(1).split('/', 1)[0]!)) return null
    for (const name of this.#sharing()) {
      const { root } = this.#index(name, false)!
      if (root.files.has(sub) || root.dirs.has(sub)) return this.stat(`/${name}${sub}`)
    }
    return null
  }

  /** What the packages have in the directory `sub` below `/usr`, in one listing; null when it is a directory in none. */
  sharedEntries(sub: string): { readonly name: string; readonly kind: 'file' | 'dir'; readonly ino: number }[] | null {
    if (this.shared(sub)?.kind !== 'dir') return null
    const found = new Map<string, { readonly name: string; readonly kind: 'file' | 'dir'; readonly ino: number }>()
    for (const pkg of this.#sharing()) {
      for (const [name, kind] of this.#index(pkg, false)!.root.dirs.get(sub) ?? []) {
        if (!found.has(name)) found.set(name, { name, kind, ino: this.#inode(`/${pkg}${sub}/${name}`, 200 + found.size) })
      }
    }
    return [...found.values()].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  }

  /**
   * The node at `path` as a program sees the packages: `/pkg` has them, `/bin` and `/usr/bin` their
   * commands as files, and `/usr` what they have in `SHARED_DIRS`. Null where nothing is.
   */
  at(path: string): PackageMountNode | null {
    if (path === '/pkg' || path.startsWith('/pkg/')) return this.stat(path.slice(4) || '/')
    if (path === '/usr') return { kind: 'dir', ino: USR_INO }
    const usr = path.startsWith('/usr/'), sub = usr ? path.slice(4) : path
    if (sub === '/bin') return { kind: 'dir', ino: BIN_INO }
    if (sub.startsWith('/bin/')) {
      const command = this.command(sub.slice(5))
      return command && { ...command, executable: true }
    }
    if (!usr) return null
    const own = USR_INODES.get(sub)
    return own !== undefined ? { kind: 'dir', ino: own } : this.shared(sub)
  }

  /** The entries of the directory `path`, as `at` sees it; null when it is not one. */
  list(path: string): { readonly name: string; readonly kind: 'file' | 'dir'; readonly ino: number }[] | null {
    if (path === '/pkg' || path.startsWith('/pkg/')) return this.readdir(path.slice(4) || '/')
    if (path === '/usr') return [{ name: 'bin', kind: 'dir', ino: BIN_INO }, ...[...USR_INODES].map(([dir, ino]) => ({ name: dir.slice(1), kind: 'dir' as const, ino }))]
    const usr = path.startsWith('/usr/'), sub = usr ? path.slice(4) : path
    if (sub === '/bin') return this.readdir('/')!.map(entry => ({ ...entry, kind: 'file' as const }))
    return usr ? this.sharedEntries(sub) ?? (USR_INODES.has(sub) ? [] : null) : null
  }

  /** The sorted entries of the directory `sub`, or null when it is not one. */
  readdir(sub: string): { readonly name: string; readonly kind: 'file' | 'dir'; readonly ino: number }[] | null {
    if (sub === '/') return this.names().map((name, i) => ({ name, kind: 'dir' as const, ino: this.#inode('/' + name, 100 + i) }))
    const parts = sub.slice(1).split('/')
    const rel = parts.length === 1 ? '/' : '/' + parts.slice(1).join('/')
    const idx = this.#index(parts[0]!, inLib(rel))
    const entries = idx === null ? null : this.#entries(idx, rel)
    return entries === null ? null : entries.map(([name, kind], i) => ({ name, kind, ino: this.#inode(sub + '/' + name, 200 + i) }))
  }
}
