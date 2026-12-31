/**
 * Canonical `/tmp` snapshot format (`chronolog-proc-tmp/v4`), shared by resident WASI
 * continuations (`wasi-proc-v3-quantum.ts`) and one-shot WASI runs (`wasi-proc-v3.ts`) that opt
 * into persisting `/tmp` across invocations.
 */
import { decodeUtf8, equalBytes, utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { casRef, parseCasRef, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import { BLOB_FILE_MAX_BYTES, putStagedContent, type PagedFile, type PagedFileStore } from './paged-file.js'
import { isStoredContent, keptFile } from './wasi-proc-v3-vfs.js'
import { MODE_FIFO, normalizePosixPath } from './wasi-vfs-router.js'

/**
 * What a process's `/tmp` holds in a checkpoint or persisted one-shot run:
 * `{ format, nextIno, dirs, files, symlinks }`, sorted by path, linking every file's content.
 * A file that was given no mode has `null`, or `"program"` when it is one (`newMode`).
 */
export const PROC_TMP_FORMAT = 'chronolog-proc-tmp/v4'

// The manifest is its own CAS object. A pip build environment has thousands
// of paths even when its files are small. Keep the file byte cap separate.
export const TMP_MANIFEST_LIMITS = { maxBytes: 1024 * 1024, maxNodes: 65_536, maxDepth: 32 } as const

/** `/tmp`'s inode, as in a one-shot run; its entries count from `TMP_FIRST_INO`, apart from the drive's and the packages'. */
export const TMP_ROOT_INO = 2
export const TMP_FIRST_INO = 2 ** 30
const FILE_MODE = 0o644
const MAX_LINK_TARGET = 4095

const normVfsPath = (raw: string): string | null => normalizePosixPath(raw, { rejectBackslash: true })
const isMode = (mode: unknown): mode is number => typeof mode === 'number' && Number.isInteger(mode) && mode >= 0 && mode <= 0o777
const isFileMode = (mode: unknown): mode is number => typeof mode === 'number' && isMode(mode >= MODE_FIFO ? mode - MODE_FIFO : mode)
const isFileTime = (time: unknown): time is string => typeof time === 'string' && /^(?:0|[1-9][0-9]{0,18})$/u.test(time)
const isLinkTarget = (target: unknown): target is string => typeof target === 'string' && target.length > 0 && target.length <= MAX_LINK_TARGET

/** The mode of a file that was given none: a linked program can be run, as in a one-shot run. */
export const newTmpMode = (file: PagedFile): number => file.isProgram ? 0o755 : FILE_MODE

/** A file of `/tmp`, and what it counts toward the cap. */
export interface TmpDir { readonly ino: number; readonly mode: number; readonly mtimeNs: bigint }
/** `mode` null: it was never set (`newTmpMode`). */
export interface TmpFile extends Omit<TmpDir, 'mode'> { readonly file: PagedFile; readonly stored: number; readonly mode: number | null }
export interface TmpLink extends Omit<TmpDir, 'mode'> { readonly target: string }
export interface ProcTmp { readonly files: Map<string, TmpFile>; readonly dirs: Map<string, TmpDir>; readonly symlinks: Map<string, TmpLink>; nextIno: number }

export const emptyTmp = (): ProcTmp => ({ files: new Map(), dirs: new Map(), symlinks: new Map(), nextIno: TMP_FIRST_INO })
export const tmpParent = (sub: string): string => sub.slice(0, sub.lastIndexOf('/')) || '/'
/** The root of a view's private file system, which is kept beside `/tmp`: its paths begin with this in place of a slash, so that no program can name them. */
export const PRIVATE_ROOT = /^tmpfs[1-9][0-9]{0,15}(?=\/|$)/u
export const isPrivateRoot = (sub: string): boolean => !sub.includes('/')

/** The `/tmp` a checkpoint or persisted one-shot run links, or null when the node is not one. Files are opened when they are read. */
export async function readProcTmp(store: PagedFileStore, ref: string, cap: number): Promise<ProcTmp | null> {
  const hash = parseCasRef(ref)
  const node = await store.cas.get(hash, store.partition)
  if (node === null) return store.onMissingCas(hash)
  if (node.bytes.byteLength > TMP_MANIFEST_LIMITS.maxBytes) return null
  let parsed: { format?: unknown; nextIno?: unknown; dirs?: unknown; files?: unknown; symlinks?: unknown }
  try {
    const text = decodeUtf8(node.bytes)
    parsed = JSON.parse(text) as typeof parsed
    if (!equalBytes(utf8(canonicalJson(parsed as JsonValue, TMP_MANIFEST_LIMITS)), node.bytes)) return null
  } catch { return null }
  if (parsed === null || typeof parsed !== 'object' || parsed.format !== PROC_TMP_FORMAT || !Array.isArray(parsed.dirs) || !Array.isArray(parsed.files) || !Array.isArray(parsed.symlinks) ||
      typeof parsed.nextIno !== 'number' || !Number.isSafeInteger(parsed.nextIno) || parsed.nextIno < TMP_FIRST_INO) return null
  const tmp = emptyTmp()
  tmp.nextIno = parsed.nextIno
  const links = new Set(node.links)
  const inodes = new Set<number>()
  const entry = (path: unknown, ino: unknown, prev: string): path is string => typeof path === 'string' && path !== '/' && normVfsPath(path.replace(PRIVATE_ROOT, '/tmpfs')) === path.replace(PRIVATE_ROOT, '/tmpfs') && path > prev &&
    typeof ino === 'number' && Number.isSafeInteger(ino) && ino >= TMP_FIRST_INO && ino < tmp.nextIno && !inodes.has(ino) &&
    (isPrivateRoot(path) || tmpParent(path) === '/' || tmp.dirs.has(tmpParent(path)))
  let prev = ''
  for (const row of parsed.dirs) {
    if (!Array.isArray(row) || row.length !== 4 || !entry(row[0], row[1], prev)) return null
    if (!isMode(row[2]) || !isFileTime(row[3])) return null
    tmp.dirs.set(prev = row[0], { ino: row[1] as number, mode: row[2], mtimeNs: BigInt(row[3]) })
    inodes.add(row[1] as number)
  }
  let total = 0
  prev = ''
  for (const row of parsed.files) {
    if (!Array.isArray(row) || row.length !== 7 || !entry(row[0], row[1], prev) || isPrivateRoot(row[0]) || tmp.dirs.has(row[0])) return null
    const [path, ino, fileRef, size, stored, mode, time] = row as [string, number, ...unknown[]]
    const program = mode === 'program', content = { size, stored, ...(program ? { program } : {}), [(size as number) > BLOB_FILE_MAX_BYTES ? 'pageRoot' : 'ref']: fileRef }
    if ((mode !== null && !program && !isFileMode(mode)) || !isFileTime(time) || !isStoredContent(content, links) || (total += content.stored) > cap) return null
    tmp.files.set(prev = path, { file: keptFile(content, store), stored: content.stored, ino, mode: program ? null : mode, mtimeNs: BigInt(time) })
    inodes.add(ino)
  }
  prev = ''
  for (const row of parsed.symlinks) {
    if (!Array.isArray(row) || row.length !== 4 || !entry(row[0], row[1], prev) || isPrivateRoot(row[0]) || tmp.dirs.has(row[0]) || tmp.files.has(row[0])) return null
    if (!isLinkTarget(row[2]) || !isFileTime(row[3])) return null
    tmp.symlinks.set(prev = row[0], { ino: row[1] as number, target: row[2], mtimeNs: BigInt(row[3]) })
    inodes.add(row[1] as number)
  }
  return tmp
}

/** Store `tmp` in CAS: its node's ref, `undefined` when empty, or `null` if the manifest exceeds limits. */
export async function writeProcTmp(
  cas: ContentAddressedStore,
  tmp: ProcTmp,
  partition: CasPartition,
  options?: { readonly soon?: boolean },
): Promise<string | null | undefined> {
  if (tmp.files.size === 0 && tmp.dirs.size === 0 && tmp.symlinks.size === 0) return undefined
  const byPath = <T>(map: Map<string, T>): [string, T][] => [...map].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  const files: JsonValue[] = []
  const links = new Set<string>()
  for (const [path, file] of byPath(tmp.files)) {
    const staged = file.file.staged()
    await putStagedContent(cas, staged.content, partition)
    files.push([path, file.ino, staged.ref, file.file.byteLength, file.stored, file.mode ?? (file.file.isProgram ? 'program' : null), String(file.mtimeNs)])
    links.add(parseCasRef(staged.ref))
  }
  const node = {
    format: PROC_TMP_FORMAT,
    nextIno: tmp.nextIno,
    dirs: byPath(tmp.dirs).map(([path, { ino, mode, mtimeNs }]) => [path, ino, mode, String(mtimeNs)]),
    files,
    symlinks: byPath(tmp.symlinks).map(([path, { ino, target, mtimeNs }]) => [path, ino, target, String(mtimeNs)]),
  }
  let bytes: Uint8Array
  try { bytes = utf8(canonicalJson(node, TMP_MANIFEST_LIMITS)) } catch (error) {
    if ((error as { code?: string }).code === 'SCHEMA_INVALID') return null
    throw error
  }
  return casRef(await cas.put(bytes, [...links], partition, options?.soon ? { soon: true } : undefined))
}
