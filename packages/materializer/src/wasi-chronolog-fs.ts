// SPDX-License-Identifier: MIT
// Unified Chronolog POSIX / Plan 9 virtual filesystem for wasi-proc-v3 (one-shot and resident).
//
// Mounts Chronolog's native content-addressed primitives directly into the Unix namespace with
// zero byte duplication and 100% deterministic read-set parity across executing & trusting replicas:
//
//   /src   — Live Git source repository (`chronolog/source`), read-write! Reads resolve lazily from
//            CAS (`chronolog-source-tree/v1`); writes stage a deterministic Git commit (`source.push`)
//            reusing unchanged CAS blob refs. `/src/.branches/<name>/...` exposes every branch.
//   /db    — Live SQLite databases (`chronolog/sql` / `chronolog-db`), read-write!
//            `/db/<topic>.sqlite` (and `/db/main.sqlite`) mounts `state.dbRoot` directly as a
//            zero-copy demand-paged `MerklePageFile` readable by standard `sqlite3` & Python `sqlite3`.
//            `/db/<topic>/schema.sql`, `/db/<topic>/tables/<table>.{jsonl,csv}`, `audit.jsonl`,
//            `conflicts.json`, and writable Plan 9 SQL control file `/db/<topic>/exec` (`/db/exec`).
//   /www   — Live published UI bundle (`$publications` `chronolog-tree/v1`), read-only zero-copy CAS
//            mount, plus `/www/.branches/<name>/...` and `/www/.meta.json`.
//   /proc  — Live Chronolog process table (`proc-tree` / `proc-tree/*`): `/proc/<pid>/status.json`,
//            `/proc/<pid>/cmdline`, `/proc/<pid>/stdout`, and `/proc/self/info.json`.
//   /sys   — Plan 9 topic & CAS introspection/control:
//            `/sys/log/topics.json`, `/sys/topics/<topic>/state.json`, writable
//            `/sys/topics/<topic>/ctl` (stages `topic_write`), `/sys/topics/<name>.json` shorthand,
//            and `/sys/cas/<sha256>` (admitted CAS blobs only).

import { pushAll } from './push-all.js'
import { base64ToBytes, bytesToBase64, bytesToHex, CanonicalError, compareBytes, decodeUtf8, utf8 } from '@chronolog/canonical'
import { canonicalJson, ProtocolError, type JsonValue } from '@chronolog/protocol'
import {
  CasContentInvalidError, casRef, computeBlobDagHash, contentHash, contentListNodes, contentListText, decodeTreeNode, MerklePageFile, openBlobDagSync, parseCasRef,
  type CasPartition, type ContentAddressedStore,
} from '@chronolog/records'
import { sealedContentId, SOURCE_TREE_FORMAT, type RunContent } from './content-names.js'
import { parseJson } from './guest-memory.js'
import { PagedFile, type PagedFileStore, type StagedContent, type StoredContent, type StoredFile } from './paged-file.js'
import { digestStr, keptFile, missingInTree, readContentList } from './wasi-proc-v3-vfs.js'
import { MissingContentNodesError, MissingDependencyError } from './sandbox-errors.js'
import { ENTRY_BYTES, Journal, NODE_BYTES, UndoMap, UndoSet, type HeldVisitor, type Mark } from './wasi-held.js'

const ERRNO_SUCCESS = 0
const ERRNO_ACCES = 2
const ERRNO_EXIST = 20
const ERRNO_INVAL = 28
const ERRNO_ISDIR = 31
const ERRNO_NOENT = 44
const ERRNO_NOSPC = 51
const ERRNO_NOTDIR = 54
const ERRNO_NOTEMPTY = 55
const ERRNO_ROFS = 69

const SOURCE_TREE_MEDIA_TYPE = 'application/vnd.chronolog.source-tree+json'
const HEX64_RE = /^[0-9a-f]{64}$/u
const SHA1_RE = /^[0-9a-f]{40}$/u
const CAS_REF_RE = /^cas:sha256-([0-9a-f]{64})$/u

/** Synchronous SHA-1 (used for Git blob/tree/commit hashes in `/src`). */
function sha1Bytes(input: Uint8Array): Uint8Array {
  const len = input.byteLength
  const bitLen = BigInt(len) * 8n
  const padLen = ((56 - ((len + 1) % 64)) + 64) % 64
  const buf = new Uint8Array(len + 1 + padLen + 8)
  buf.set(input)
  buf[len] = 0x80
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength)
  dv.setBigUint64(buf.byteLength - 8, bitLen, false)

  let h0 = 0x67452301 | 0
  let h1 = 0xefcdab89 | 0
  let h2 = 0x98badcfe | 0
  let h3 = 0x10325476 | 0
  let h4 = 0xc3d2e1f0 | 0
  const w = new Int32Array(80)
  const rotl = (v: number, n: number) => (v << n) | (v >>> (32 - n))

  for (let off = 0; off < buf.byteLength; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getInt32(off + i * 4, false)
    for (let i = 16; i < 80; i++) w[i] = rotl(w[i - 3]! ^ w[i - 8]! ^ w[i - 14]! ^ w[i - 16]!, 1)
    let a = h0, b = h1, c = h2, d = h3, e = h4
    for (let i = 0; i < 80; i++) {
      let f: number, k: number
      if (i < 20) { f = (b & c) | (~b & d); k = 0x5a827999 }
      else if (i < 40) { f = b ^ c ^ d; k = 0x6ed9eba1 }
      else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc | 0 }
      else { f = b ^ c ^ d; k = 0xca62c1d6 | 0 }
      const temp = (rotl(a, 5) + f + e + k + w[i]!) | 0
      e = d; d = c; c = rotl(b, 30); b = a; a = temp
    }
    h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0
  }
  const out = new Uint8Array(20)
  const odv = new DataView(out.buffer)
  odv.setInt32(0, h0, false); odv.setInt32(4, h1, false); odv.setInt32(8, h2, false)
  odv.setInt32(12, h3, false); odv.setInt32(16, h4, false)
  return out
}

function gitObjectSha(kind: 'blob' | 'tree' | 'commit', body: Uint8Array): string {
  const header = utf8(`${kind} ${body.byteLength}\0`)
  const full = new Uint8Array(header.byteLength + body.byteLength)
  full.set(header)
  full.set(body, header.byteLength)
  return bytesToHex(sha1Bytes(full))
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  return out
}

const TREE_MODE = '40000'
/** Another repository's commit (a submodule): an empty directory here. */
const GITLINK_MODE = '160000'
const MODE_RE = /^(?:100644|100755|100664|120000|40000|160000)$/u
const NO_ENTRIES: ReadonlyMap<string, SourceTreeEntry> = new Map()
const isDirMode = (mode: string): boolean => mode === TREE_MODE || mode === GITLINK_MODE

/** `entries` in the order of a Git tree: by the bytes of their names, a directory's as if it ended in `/`. */
function inGitOrder(entries: Iterable<SourceTreeEntry>): SourceTreeEntry[] {
  return [...entries].map(entry => ({ entry, key: utf8(entry.mode === TREE_MODE ? `${entry.name}/` : entry.name) }))
    .sort((a, b) => compareBytes(a.key, b.key)).map(({ entry }) => entry)
}

function encodeGitTree(entries: readonly SourceTreeEntry[]): Uint8Array {
  const parts: Uint8Array[] = []
  let total = 0
  for (const e of entries) {
    const head = utf8(`${e.mode} ${e.name}\0`)
    const shaBytes = hexToBytes(e.sha)
    parts.push(head, shaBytes)
    total += head.byteLength + shaBytes.byteLength
  }
  const out = new Uint8Array(total)
  let off = 0
  for (const p of parts) { out.set(p, off); off += p.byteLength }
  return out
}

function isRecord(v: unknown): v is Record<string, JsonValue> {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

function extractCasHash(ref: unknown): string | null {
  if (typeof ref === 'string') {
    const m = CAS_REF_RE.exec(ref)
    if (m) return m[1]!
    if (HEX64_RE.test(ref)) return ref
    return null
  }
  if (isRecord(ref) && typeof ref.hash === 'string' && HEX64_RE.test(ref.hash)) {
    return ref.hash
  }
  return null
}

function stableIno(path: string): number {
  return 2 ** 47 + Number.parseInt(digestStr('chronolog-fs:' + path).slice(0, 12), 16)
}

function csvCell(v: JsonValue): string {
  if (v === null || v === undefined) return ''
  const s = typeof v === 'string' ? v : JSON.stringify(v)
  return /[",\r\n]/u.test(s) ? `"${s.replaceAll('"', '""')}"` : s
}

function splitSqlStatements(text: string): string[] {
  const out: string[] = []
  let cur = ''
  let quote: string | null = null
  let lineComment = false
  let blockComment = false
  for (let i = 0; i < text.length; i++) {
    const ch = text[i]!, next = text[i + 1] ?? ''
    if (lineComment) {
      cur += ch
      if (ch === '\n') lineComment = false
      continue
    }
    if (blockComment) {
      cur += ch
      if (ch === '*' && next === '/') { cur += '/'; i++; blockComment = false }
      continue
    }
    if (quote !== null) {
      cur += ch
      if (ch === quote) {
        if (next === quote) { cur += next; i++ }
        else quote = null
      }
      continue
    }
    if (ch === '-' && next === '-') { cur += '--'; i++; lineComment = true; continue }
    if (ch === '/' && next === '*') { cur += '/*'; i++; blockComment = true; continue }
    if (ch === '\'' || ch === '"' || ch === '`') { cur += ch; quote = ch; continue }
    if (ch === ';') {
      const trimmed = cur.trim()
      if (trimmed) out.push(trimmed)
      cur = ''
      continue
    }
    cur += ch
  }
  const tail = cur.trim()
  if (tail) out.push(tail)
  return out
}

export type ChronologFsNamespace = 'src' | 'db' | 'www' | 'proc' | 'sys'

export const CHRONOLOG_FS_ROOTS: readonly ChronologFsNamespace[] = ['db', 'proc', 'src', 'sys', 'www']

/** What a Plan 9 control file (`/db/.../exec`, `/sys/topics/.../ctl`) commands. */
export interface ControlFile {
  readonly kind: 'db_exec' | 'topic_ctl'
  readonly topic: string
}

export interface ChronologFsStat {
  readonly kind: 'file' | 'dir'
  readonly ino: number
  readonly size: number
  readonly mode: number
  readonly updatedAtMs: number
  readonly readOnly: boolean
  /** Lazy demand-paged CAS reader (`BlobDagReader` or `MerklePageFile`) when backed by CAS. */
  readonly reader?: StoredFile
  /** Materialized bytes for synthetic virtual files (JSON/CSV/SQL/meta). */
  readonly bytes?: Uint8Array
  /** Control file target: writes stage topic commands rather than storing file content. */
  readonly control?: ControlFile
}

export interface ChronologFsDirEntry {
  readonly name: string
  readonly kind: 'file' | 'dir'
  readonly ino: number
}

/** A command a program sends to a topic, whose `applyFrom` applies it in the fact of the run. */
export interface TopicWrite {
  readonly command: string
  readonly arguments: JsonValue
}

/** What a command's text may hold; how much of it a run sends is the host's to say. */
const COMMAND_LIMITS = { maxBytes: Number.MAX_SAFE_INTEGER, maxNodes: Number.MAX_SAFE_INTEGER, maxDepth: 27 }

export interface ChronologFsHost {
  readonly cas: ContentAddressedStore
  readonly partition: CasPartition | 'any'
  /** The sealed content of a private domain, where all of `/src` is. */
  readonly content?: Pick<RunContent, 'get' | 'namedList' | 'seal' | 'sealList'> | undefined
  /** Charge the run for `bytes` of a source tree read for it. */
  readonly charge: (bytes: number) => void
  readonly timeMs: number
  readonly queriesLog: boolean
  readonly askTopic: (topic: string, query: JsonValue) => { readonly value?: JsonValue; readonly error?: string }
  readonly canWrite: (topic: string) => boolean
  /**
   * Take all of `writes`, or none and say why: NOSPC when a later step has room, FBIG when none has.
   * With `ended` the program is gone and cannot be told: they are taken whatever their size.
   */
  readonly stageWrites: (topic: string, writes: readonly TopicWrite[], ended: boolean) => number
  readonly isAdmittedCas: (hash: string) => boolean
  /** What the process changed in `/src` in its earlier steps. */
  readonly work?: SourceWork
  /** The first step of a fork: `work` is the process's it was forked from. */
  readonly forked?: boolean
  readonly forks?: SourceForks | undefined
  readonly sourceTopic?: string | undefined
  readonly dbTopic?: string | undefined
  readonly wwwRoot?: string | undefined
  readonly osTopic?: string | undefined
}

interface SourceTreeEntry {
  readonly name: string
  readonly mode: string
  readonly sha: string
  /** A file's content, or the content list a directory is (`cas:`). Null for a submodule, whose content is not here. */
  readonly ref: JsonValue
}

/**
 * Source that is here and contradicts itself, the same on every device: no source tree, an entry
 * that is none, or content that is not what its reference says. Never content that is not here
 * yet, which a run waits for. A call that reads it answers EIO.
 */
export class SourceTreeInvalidError extends CasContentInvalidError {
  constructor(what: string) {
    super(`SOURCE_TREE_INVALID:${what}`)
    this.name = 'SourceTreeInvalidError'
  }
}

/** Nodes of directories one fault loads. */
const DIRECTORIES_AT_ONCE = 256
/** The most of one directory, some 250,000 names: its size is only what its author says, and it is held whole. */
const MAX_TREE_BYTES = 64 * 1024 * 1024

/** The entries of a source tree, by name. */
function sourceTree(raw: Uint8Array): ReadonlyMap<string, SourceTreeEntry> {
  let parsed: unknown
  try {
    parsed = parseJson(decodeUtf8(raw))
  } catch (error) {
    if (error instanceof SyntaxError || error instanceof CanonicalError) throw new SourceTreeInvalidError('json')
    throw error
  }
  if (!isRecord(parsed) || parsed.format !== SOURCE_TREE_FORMAT || !Array.isArray(parsed.entries)) throw new SourceTreeInvalidError('format')
  const out = new Map<string, SourceTreeEntry>()
  for (const item of parsed.entries as unknown[]) {
    const [name, mode, sha, ref] = Array.isArray(item) ? item as unknown[] : []
    if (typeof name !== 'string' || name === '' || name === '.' || name === '..' || /[/\0\p{Surrogate}]/u.test(name) || out.has(name)) throw new SourceTreeInvalidError('name')
    if (typeof mode !== 'string' || !MODE_RE.test(mode)) throw new SourceTreeInvalidError('mode')
    if (typeof sha !== 'string' || !SHA1_RE.test(sha)) throw new SourceTreeInvalidError('sha')
    if (mode === GITLINK_MODE ? ref !== null : mode === TREE_MODE ? !isListRef(ref) : !isRecord(ref) || contentHash(ref) === null) throw new SourceTreeInvalidError('ref')
    out.set(name, { name, mode, sha, ref: ref as JsonValue })
  }
  return out
}

/** The reference of a directory: a content list. */
const isListRef = (ref: unknown): ref is string => typeof ref === 'string' && CAS_REF_RE.test(ref)
const refBytes = (ref: JsonValue): number => isRecord(ref) && Number.isSafeInteger(ref.bytes) ? Math.max(0, ref.bytes as number) : 0
const sameEntry = (a: SourceTreeEntry | undefined, b: SourceTreeEntry): boolean =>
  a !== undefined && (a === b || (a.mode === b.mode && a.sha === b.sha && JSON.stringify(a.ref) === JSON.stringify(b.ref)))
const nameOf = (path: string): string => path.slice(path.lastIndexOf('/') + 1)
const gitFile = (mode: number, bytes: Uint8Array): Pick<SourceTreeEntry, 'mode' | 'sha'> =>
  ({ mode: mode & 0o111 ? '100755' : '100644', sha: gitObjectSha('blob', bytes) })
/** Whether both are the same to Git, or both are not there: sealing the same content twice gives two references. */
const sameObject = (a: Pick<SourceTreeEntry, 'mode' | 'sha'> | undefined, b: Pick<SourceTreeEntry, 'mode' | 'sha'> | undefined): boolean =>
  a === b || (a !== undefined && b !== undefined && a.mode === b.mode && a.sha === b.sha)
/** `work` for each of `items`, a few at a time. */
async function atOnce<T>(items: readonly T[], work: (item: T) => Promise<void>): Promise<void> {
  for (let i = 0; i < items.length; i += 8) await Promise.all(items.slice(i, i + 8).map(work))
}
const parentPath = (path: string): string => path.slice(0, path.lastIndexOf('/')) || '/'

function bytesReader(bytes: Uint8Array): StoredFile {
  return {
    byteLength: bytes.byteLength,
    readInto(offset: number, target: Uint8Array): number {
      const start = Math.max(0, Math.min(offset, bytes.byteLength))
      const count = Math.min(target.byteLength, bytes.byteLength - start)
      if (count > 0) target.set(bytes.subarray(start, start + count), 0)
      return count
    },
  }
}

interface SrcOverlayFile {
  /** What was written, or the committed file a rename put there. */
  content: PagedFile | SourceTreeEntry
  mode: number
  updatedAtMs: number
}

interface SrcBase {
  readonly topic: string
  readonly branch: string
  readonly head: string | null
  /** The root directory. Null without a commit. */
  readonly treeRef: string | null
  /** The files of the commit, and their bytes. */
  readonly files: number
  readonly bytes: number
}

/** What was forked of a process since its last step: a fork of it as it is now, or of an earlier step. */
export interface SourceForks {
  readonly here?: true
  readonly earlier?: true
}

/** Files with their content, or the entry of the commit a rename took it from. */
type KeptFiles = readonly { readonly path: string; readonly mode: number; readonly updatedAtMs: number; readonly content?: StoredContent; readonly entry?: SourceTreeEntry }[]

/**
 * The changes of a resident process in `/src` between two steps, as its checkpoint keeps them: the
 * commit they are made on, which stays the one of the first change, and each path that is new,
 * another one or gone. They land as one commit when the process ends.
 */
export interface SourceWork {
  readonly base: SrcBase
  readonly files: KeptFiles
  readonly dirs: readonly string[]
  readonly deleted: readonly string[]
  /** All of it was changed before this process was forked: the process that changed it commits it. */
  readonly inherited?: true
  /**
   * The forks this process and its fork have in common, the oldest first: what each path changed
   * since was then, a file, deleted, or as in `base`. A path that is not there has not changed since.
   */
  readonly forks?: readonly { readonly files: KeptFiles; readonly deleted: readonly string[]; readonly asBase: readonly string[] }[]
  /** An earlier step of this process was forked: what that fork took over is not known here. */
  readonly forkedEarlier?: true
}

/** What is changed in `/src`: files that are new or others, and paths that are gone. */
interface SrcState {
  readonly files: Map<string, SrcOverlayFile>
  readonly deleted: Set<string>
}

/** How many commits of a branch the end of a forked process reads, 256 with each question. */
const HISTORY_PAGE = 256
const HISTORY_PAGES = 16
/** As many commits as a repository takes in one push. */
const COMMITS_AT_ONCE = 64

export class ChronologFs {
  readonly #host: ChronologFsHost
  readonly #store: PagedFileStore
  #topicsCache: string[] | null = null
  #sourceTopicCache: string | null | undefined = undefined
  readonly #sourceTrees = new Map<string, ReadonlyMap<string, SourceTreeEntry>>()
  readonly #sealedFiles = new Map<string, StoredFile>()
  /** The directories named so far, by their root nodes. */
  readonly #sourceLists = new Set<string>()
  #wwwIndexCache = new Map<string, { files: Map<string, string>; dirs: Set<string> }>()
  #dbTopicsCache: string[] | null = null
  #dbSchemaCache = new Map<string, Record<string, JsonValue> | null>()
  readonly #journal = new Journal()
  /** Topics that took SQL in this step: they answer nothing until the next one. */
  readonly #dbWritten = new UndoSet(this.#journal)

  // Writable overlay for `/src` (default branch) — flushed into a deterministic `source.push`.
  readonly #srcOverlay = new UndoMap<SrcOverlayFile>(this.#journal)
  readonly #srcDirs = new UndoSet(this.#journal)
  /** Paths below which nothing of the base commit is left, whatever was made there since. */
  readonly #srcDeleted = new UndoSet(this.#journal)
  #srcBaseCommit: SrcBase | null = null
  /** Whether this process changed any of it, not only the one it was forked from. */
  #srcChanged = false
  /** What each path changed since a fork was then (`SourceWork.forks`). */
  readonly #srcForks: Map<string, SrcOverlayFile | 'deleted' | 'base'>[] = []
  #srcForkedEarlier = false

  constructor(host: ChronologFsHost) {
    this.#host = host
    this.#store = { cas: host.cas, partition: host.partition, onMissingCas: hash => { throw new MissingDependencyError(hash, 'cas') } }
    if (host.work === undefined) return
    const { base, files, dirs, deleted, inherited, forks = [], forkedEarlier } = host.work
    this.#srcBaseCommit = base
    this.#srcChanged = host.forked !== true && inherited !== true
    const open = (kept: KeptFiles) => kept.map(({ path, mode, updatedAtMs, content, entry }) =>
      [path, { content: entry ?? keptFile(content!, this.#store), mode, updatedAtMs }] as const)
    for (const [path, file] of open(files)) this.#srcOverlay.set(path, file)
    for (const dir of dirs) this.#srcDirs.add(dir)
    for (const path of deleted) this.#srcDeleted.add(path)
    for (const fork of forks) {
      this.#srcForks.push(new Map<string, SrcOverlayFile | 'deleted' | 'base'>([...open(fork.files), ...fork.deleted.map(path => [path, 'deleted'] as const), ...fork.asBase.map(path => [path, 'base'] as const)]))
    }
    // Two forks with no change between them are one
    if ((host.forked === true || host.forks?.here === true) && this.#srcForks.at(-1)?.size !== 0) this.#srcForks.push(new Map())
    this.#srcForkedEarlier = forkedEarlier === true || host.forks?.earlier === true
  }

  /** What is changed in `/src` and not committed, for a checkpoint, which keeps each file with `save`. */
  work(save: (file: PagedFile) => StoredContent): SourceWork | undefined {
    const base = this.#srcBaseCommit
    if (base === null || this.#srcOverlay.size + this.#srcDirs.size + this.#srcDeleted.size === 0) return undefined
    const keep = (files: Iterable<readonly [string, SrcOverlayFile]>): KeptFiles => [...files].sort(([a], [b]) => (a < b ? -1 : 1)).map(([path, { content, mode, updatedAtMs }]) =>
      ({ path, mode, updatedAtMs, ...(content instanceof PagedFile ? { content: save(content) } : { entry: content }) }))
    return {
      base, dirs: [...this.#srcDirs].sort(), deleted: [...this.#srcDeleted].sort(), ...(this.#srcChanged ? {} : { inherited: true as const }),
      files: keep(this.#srcOverlay),
      ...(this.#srcForks.length === 0 ? {} : { forks: this.#srcForks.map(fork => ({
        files: keep([...fork].flatMap(([path, was]) => typeof was === 'string' ? [] : [[path, was] as const])),
        deleted: [...fork].filter(([, was]) => was === 'deleted').map(([path]) => path).sort(),
        asBase: [...fork].filter(([, was]) => was === 'base').map(([path]) => path).sort(),
      })) }),
      ...(this.#srcForkedEarlier ? { forkedEarlier: true as const } : {}),
    }
  }

  /** Remember the writes below `/src` so far. */
  mark(): Mark { return this.#journal.mark() }

  /** What the writes below `/src` keep. */
  walkHeld(visit: HeldVisitor): void {
    const file = ({ content }: SrcOverlayFile): void => { if (content instanceof PagedFile) content.walk(visit) }
    for (const [path, value] of this.#srcOverlay) { visit.bytes(NODE_BYTES + 2 * path.length); file(value) }
    for (const paths of [this.#srcDirs, this.#srcDeleted]) for (const path of paths) visit.bytes(ENTRY_BYTES + 2 * path.length)
    this.#journal.walk(visit, before => { if (typeof before === 'object') file(before as SrcOverlayFile) })
  }

  /** Split a normalized absolute path into a Chronolog virtual namespace, or null if not one. */
  static split(p: string): { readonly ns: ChronologFsNamespace; readonly sub: string } | null {
    for (const ns of CHRONOLOG_FS_ROOTS) {
      if (p === `/${ns}`) return { ns, sub: '/' }
      if (p.startsWith(`/${ns}/`)) return { ns, sub: p.slice(ns.length + 1) }
    }
    return null
  }

  /** Root entries exposed in `/` for this namespace engine. */
  rootEntries(): ChronologFsDirEntry[] {
    return CHRONOLOG_FS_ROOTS.map(name => ({ name, kind: 'dir' as const, ino: stableIno('/' + name) }))
  }

  #listTopics(): string[] {
    if (this.#topicsCache !== null) return this.#topicsCache
    if (!this.#host.queriesLog) return (this.#topicsCache = [])
    const ans = this.#host.askTopic('$topics', null)
    if (Array.isArray(ans.value)) {
      this.#topicsCache = ans.value.filter((t): t is string => typeof t === 'string').sort()
    } else {
      this.#topicsCache = []
    }
    return this.#topicsCache
  }

  #askValue(topic: string, query: JsonValue): JsonValue | null {
    if (!this.#host.queriesLog) return null
    const ans = this.#host.askTopic(topic, query)
    return ans.error === undefined ? (ans.value ?? null) : null
  }

  // ---- /src (chronolog/source) ------------------------------------------------------------------

  #resolveSourceTopic(): string | null {
    if (this.#sourceTopicCache !== undefined) return this.#sourceTopicCache
    if (this.#host.sourceTopic) return (this.#sourceTopicCache = this.#host.sourceTopic)
    const topics = this.#listTopics()
    if (topics.includes('source')) return (this.#sourceTopicCache = 'source')
    const scoped = topics.find(t => t.startsWith('source/'))
    if (scoped) return (this.#sourceTopicCache = scoped)
    // Fallback probe for hosts that don't enumerate $topics
    if (this.#host.queriesLog) {
      const summary = this.#askValue('source', { kind: 'summary' })
      if (isRecord(summary) && typeof summary.defaultBranch === 'string') return (this.#sourceTopicCache = 'source')
    }
    return (this.#sourceTopicCache = null)
  }

  /** What the repository answers. One that answers with an error is not an empty one. */
  #askSource(topic: string, query: JsonValue): JsonValue | null {
    const { value, error } = this.#host.askTopic(topic, query)
    if (error !== undefined) throw new SourceTreeInvalidError(error)
    return value ?? null
  }

  #sourceSummary(topic: string): Record<string, JsonValue> | null {
    const val = this.#askSource(topic, { kind: 'summary' })
    return isRecord(val) ? val : null
  }

  /** The commit `sha` as the topic has it, or null when there is none. */
  #commit(topic: string, sha: string | null): Pick<SrcBase, 'treeRef' | 'files' | 'bytes'> | null {
    if (sha === null || !SHA1_RE.test(sha)) return null
    const ans = this.#askSource(topic, { kind: 'commits', shas: [sha] })
    const commit: unknown = isRecord(ans) && Array.isArray(ans.commits) ? (ans.commits as unknown[])[0] : undefined
    // The topic names it as a branch's. A commit whose directories are no content lists cannot be read
    const treeRef = isRecord(commit) ? commit.treeRef : undefined
    if (!isRecord(commit) || !isListRef(treeRef)) throw new SourceTreeInvalidError('commit')
    this.#sourceLists.add(parseCasRef(treeRef))
    this.#host.content?.namedList(treeRef)
    const count = (n: JsonValue | undefined): number => Number.isSafeInteger(n) ? Math.max(0, n as number) : 0
    return { treeRef, files: count(commit.files), bytes: count(commit.bytes) }
  }

  /** The content of a file, or the text of the directory `list`. */
  #openSourceReader(ref: JsonValue, list?: string): StoredFile {
    if (sealedContentId(ref) !== undefined) {
      if (this.#host.content === undefined) throw new SourceTreeInvalidError('ref')
      const key = JSON.stringify(ref)
      let file = this.#sealedFiles.get(key)
      if (file === undefined) {
        const { value } = this.#host.content.get(ref, list)
        if (typeof value !== 'string') throw new SourceTreeInvalidError('content')
        this.#sealedFiles.set(key, file = bytesReader(base64ToBytes(value)))
      }
      return file
    }
    const hash = contentHash(ref)
    if (hash === null) throw new SourceTreeInvalidError('ref')
    return openBlobDagSync(this.#host.cas, hash, this.#host.partition, missingInTree(hash))
  }

  /** `hash` is of a directory and not here. A walk goes on to the others named, so what is next of them comes with it. */
  #missingDirectories(hash: string): MissingContentNodesError {
    const { cas, partition } = this.#host, nodes: string[] = []
    for (const root of this.#sourceLists) {
      if (nodes.length === DIRECTORIES_AT_ONCE) break
      const node = cas.getSyncView(root, partition)
      if (node === null) { nodes.push(root); continue }
      try {
        const text = contentListText(node) as JsonValue, textRoot = sealedContentId(text) === undefined ? contentHash(text) : null
        if (textRoot !== null && cas.getSyncView(textRoot, partition) === null) nodes.push(textRoot)
      } catch (error) {
        // The walk may never read it
        if (!(error instanceof CasContentInvalidError)) throw error
      }
    }
    return new MissingContentNodesError(hash, nodes)
  }

  /**
   * The directory `treeRef`, a content list. An empty one when there is none. An entry whose content
   * the list does not link never came with the commit, so a directory with one is broken.
   */
  #readSourceTree(treeRef: JsonValue): ReadonlyMap<string, SourceTreeEntry> {
    if (treeRef === null) return NO_ENTRIES
    if (!isListRef(treeRef)) throw new SourceTreeInvalidError('ref')
    let tree = this.#sourceTrees.get(treeRef)
    if (tree === undefined) {
      const { cas, partition } = this.#host, root = parseCasRef(treeRef)
      if (cas.getSyncView(root, partition) === null) throw this.#missingDirectories(root)
      const list = readContentList(cas, treeRef, partition, bytes => this.#host.charge(bytes))
      const text = list.text as JsonValue, textRoot = contentHash(text)
      if (sealedContentId(text) === undefined && textRoot !== null && cas.getSyncView(textRoot, partition) === null) throw this.#missingDirectories(textRoot)
      const reader = this.#openSourceReader(text, treeRef)
      if (reader.byteLength > MAX_TREE_BYTES) throw new SourceTreeInvalidError('size')
      this.#host.charge(reader.byteLength)
      const raw = new Uint8Array(reader.byteLength)
      reader.readInto(0, raw)
      tree = sourceTree(raw)
      list.check([...tree.values()].flatMap(entry => contentHash(entry.ref) ?? []))
      this.#sourceTrees.set(treeRef, tree)
      for (const entry of tree.values()) if (isListRef(entry.ref)) this.#sourceLists.add(parseCasRef(entry.ref))
    }
    return tree
  }

  #lookupInSourceTree(rootTreeRef: JsonValue, relPath: string): { kind: 'dir'; treeRef: JsonValue } | { kind: 'file'; entry: SourceTreeEntry } | null {
    let dir = rootTreeRef
    const parts = relPath === '/' ? [] : relPath.slice(1).split('/')
    for (const [i, name] of parts.entries()) {
      const hit = this.#readSourceTree(dir).get(name)
      if (hit === undefined) return null
      if (!isDirMode(hit.mode)) return i === parts.length - 1 ? { kind: 'file', entry: hit } : null
      dir = hit.ref
    }
    return { kind: 'dir', treeRef: dir }
  }

  #srcDeletedAnc(sub: string, deleted: ReadonlySet<string> = this.#srcDeleted): boolean {
    for (let cur = sub; cur !== '/'; cur = parentPath(cur)) if (deleted.has(cur)) return true
    return false
  }

  /** `path` is about to change: what it was at the last fork is kept. */
  #srcChanges(path: string): void {
    this.#srcChanged = true
    const fork = this.#srcForks.at(-1)
    if (fork !== undefined && !fork.has(path)) fork.set(path, this.#srcOverlay.get(path) ?? (this.#srcDeletedAnc(path) ? 'deleted' : 'base'))
  }

  #ensureSrcBase(): SrcBase | null {
    if (this.#srcBaseCommit !== null) return this.#srcBaseCommit
    const topic = this.#resolveSourceTopic()
    if (topic === null) return null
    const summary = this.#sourceSummary(topic)
    const branch = summary && typeof summary.defaultBranch === 'string' ? summary.defaultBranch : 'main'
    const head = summary && typeof summary.head === 'string' && SHA1_RE.test(summary.head) ? summary.head : null
    return (this.#srcBaseCommit = { topic, branch, head, ...(this.#commit(topic, head) ?? { treeRef: null, files: 0, bytes: 0 }) })
  }

  #statSrc(sub: string): ChronologFsStat | null {
    if (sub === '/') {
      const topic = this.#resolveSourceTopic()
      return { kind: 'dir', ino: stableIno('/src'), size: 0, mode: 0o755, updatedAtMs: this.#host.timeMs, readOnly: topic === null || !this.#host.canWrite(topic) }
    }
    const base = this.#ensureSrcBase()
    if (base === null) return null
    if (sub === '/.meta.json') {
      const summary = this.#sourceSummary(base.topic) ?? {}
      const bytes = utf8(JSON.stringify({ topic: base.topic, ...summary }, null, 2) + '\n')
      return { kind: 'file', ino: stableIno('/src/.meta.json'), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (sub === '/.branches' || sub.startsWith('/.branches/')) {
      return this.#statSrcBranches(base.topic, sub.slice('/.branches'.length) || '/')
    }
    // Check overlay first
    const ov = this.#srcOverlay.get(sub)
    if (ov !== undefined) {
      const { content } = ov, reader = content instanceof PagedFile ? content : this.#openSourceReader(content.ref)
      return { kind: 'file', ino: stableIno('/src' + sub), size: reader.byteLength, mode: ov.mode, updatedAtMs: ov.updatedAtMs, readOnly: false, reader }
    }
    if (this.#srcDirs.has(sub)) {
      return { kind: 'dir', ino: stableIno('/src' + sub), size: 0, mode: 0o755, updatedAtMs: this.#host.timeMs, readOnly: false }
    }
    if (this.#srcDeletedAnc(sub)) return null
    const hit = this.#lookupInSourceTree(base.treeRef, sub)
    if (hit === null) return null
    const ro = !this.#host.canWrite(base.topic)
    if (hit.kind === 'dir') {
      return { kind: 'dir', ino: stableIno('/src' + sub), size: 0, mode: ro ? 0o555 : 0o755, updatedAtMs: this.#host.timeMs, readOnly: ro }
    }
    const reader = this.#openSourceReader(hit.entry.ref)
    const mode = hit.entry.mode === '100755' ? 0o755 : 0o644
    return { kind: 'file', ino: stableIno('/src' + sub), size: reader.byteLength, mode, updatedAtMs: this.#host.timeMs, readOnly: ro, reader }
  }

  #statSrcBranches(topic: string, rest: string): ChronologFsStat | null {
    if (rest === '/') return { kind: 'dir', ino: stableIno('/src/.branches'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    const refsRes = this.#askSource(topic, { kind: 'refs', prefix: 'refs/heads/' })
    const refs: unknown[] = isRecord(refsRes) && Array.isArray(refsRes.refs) ? (refsRes.refs as unknown[]) : []
    const parts = rest.slice(1).split('/')
    const branchName = parts[0]!
    const refObj: unknown = refs.find(r => isRecord(r) && r.name === `refs/heads/${branchName}`)
    if (!isRecord(refObj) || typeof refObj.sha !== 'string') return null
    const { treeRef } = this.#commit(topic, refObj.sha) ?? { treeRef: null }
    const rel = parts.length === 1 ? '/' : '/' + parts.slice(1).join('/')
    const hit = this.#lookupInSourceTree(treeRef, rel)
    if (hit === null) return null
    if (hit.kind === 'dir') return { kind: 'dir', ino: stableIno('/src/.branches' + rest), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    const reader = this.#openSourceReader(hit.entry.ref)
    return { kind: 'file', ino: stableIno('/src/.branches' + rest), size: reader.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, reader }
  }

  /** What is at `sub`, without reading a file's content. */
  #srcKind(base: SrcBase, sub: string): 'file' | 'dir' | null {
    if (sub === '/' || this.#srcDirs.has(sub)) return 'dir'
    if (this.#srcOverlay.has(sub)) return 'file'
    return this.#srcDeletedAnc(sub) ? null : this.#lookupInSourceTree(base.treeRef, sub)?.kind ?? null
  }

  #readdirSrc(sub: string): ChronologFsDirEntry[] | null {
    const base = this.#ensureSrcBase()
    if (base === null) return sub === '/' ? [] : null
    if (sub === '/.branches' || sub.startsWith('/.branches/')) {
      return this.#readdirSrcBranches(base.topic, sub.slice('/.branches'.length) || '/')
    }
    const st = this.#statSrc(sub)
    if (st === null || st.kind !== 'dir') return null
    const map = new Map<string, 'file' | 'dir'>()
    if (sub === '/') {
      map.set('.branches', 'dir')
      map.set('.meta.json', 'file')
    }
    if (!this.#srcDeletedAnc(sub)) {
      const hit = this.#lookupInSourceTree(base.treeRef, sub)
      if (hit?.kind === 'dir') {
        for (const e of this.#readSourceTree(hit.treeRef).values()) {
          if (!this.#srcDeleted.has(sub === '/' ? `/${e.name}` : `${sub}/${e.name}`)) map.set(e.name, isDirMode(e.mode) ? 'dir' : 'file')
        }
      }
    }
    const prefix = sub === '/' ? '/' : `${sub}/`
    for (const p of this.#srcDirs) {
      if (p.startsWith(prefix)) {
        const rest = p.slice(prefix.length)
        const seg = rest.includes('/') ? rest.slice(0, rest.indexOf('/')) : rest
        if (seg) map.set(seg, 'dir')
      }
    }
    for (const p of this.#srcOverlay.keys()) {
      if (p.startsWith(prefix)) {
        const rest = p.slice(prefix.length)
        const slash = rest.indexOf('/')
        if (slash < 0) map.set(rest, 'file')
        else map.set(rest.slice(0, slash), 'dir')
      }
    }
    return [...map.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([name, kind]) => ({ name, kind, ino: stableIno('/src' + (sub === '/' ? `/${name}` : `${sub}/${name}`)) }))
  }

  #readdirSrcBranches(topic: string, rest: string): ChronologFsDirEntry[] | null {
    const refsRes = this.#askSource(topic, { kind: 'refs', prefix: 'refs/heads/' })
    const refs: unknown[] = isRecord(refsRes) && Array.isArray(refsRes.refs) ? (refsRes.refs as unknown[]) : []
    if (rest === '/') {
      return refs
        .filter((r): r is Record<string, JsonValue> => isRecord(r) && typeof r.name === 'string' && r.name.startsWith('refs/heads/'))
        .map(r => (r.name as string).slice('refs/heads/'.length))
        .sort()
        .map(name => ({ name, kind: 'dir' as const, ino: stableIno('/src/.branches/' + name) }))
    }
    const parts = rest.slice(1).split('/')
    const branchName = parts[0]!
    const refObj: unknown = refs.find(r => isRecord(r) && r.name === `refs/heads/${branchName}`)
    if (!isRecord(refObj) || typeof refObj.sha !== 'string') return null
    const { treeRef } = this.#commit(topic, refObj.sha) ?? { treeRef: null }
    const rel = parts.length === 1 ? '/' : '/' + parts.slice(1).join('/')
    const hit = this.#lookupInSourceTree(treeRef, rel)
    if (!hit || hit.kind !== 'dir') return null
    return [...this.#readSourceTree(hit.treeRef).values()]
      .map((e): ChronologFsDirEntry => ({
        name: e.name,
        kind: isDirMode(e.mode) ? 'dir' : 'file',
        ino: stableIno('/src/.branches' + `${rest}/${e.name}`),
      }))
      .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  }

  // ---- /db (chronolog/sql / chronolog-db) -------------------------------------------------------

  #listDbTopics(): string[] {
    if (this.#dbTopicsCache !== null) return this.#dbTopicsCache
    const topics = this.#listTopics()
    const candidates = new Set<string>()
    if (this.#host.dbTopic) candidates.add(this.#host.dbTopic)
    for (const t of topics) {
      if (t === 'db' || t === 'sql' || t.startsWith('db/') || t.startsWith('sql/')) candidates.add(t)
    }
    if (candidates.size === 0 && this.#host.queriesLog) {
      for (const fallback of ['db', 'sql']) {
        if (this.#dbSchema(fallback) !== null) candidates.add(fallback)
      }
    }
    const confirmed: string[] = []
    for (const t of [...candidates].sort()) {
      if (this.#dbSchema(t) !== null) confirmed.push(t)
    }
    this.#dbTopicsCache = confirmed
    return confirmed
  }

  #defaultDbTopic(): string | null {
    if (this.#host.dbTopic && (this.#dbWritten.has(this.#host.dbTopic) || this.#dbSchema(this.#host.dbTopic) !== null)) return this.#host.dbTopic
    const list = this.#listDbTopics()
    if (list.includes('db')) return 'db'
    if (list.includes('sql')) return 'sql'
    return list[0] ?? null
  }

  #dbSchema(topic: string): Record<string, JsonValue> | null {
    if (this.#dbSchemaCache.has(topic)) return this.#dbSchemaCache.get(topic) ?? null
    const val = this.#askValue(topic, { query: 'schema', arguments: {} })
    let out: Record<string, JsonValue> | null = isRecord(val) && ('dbRoot' in val || 'schemaVersion' in val) ? val : null
    // A newly bound SQL topic before its first table may return null raw state; still expose an
    // empty schema so `/db/exec` and `/db/main.sqlite` are available to initialize the database!
    if (out === null && (topic === 'db' || topic === 'sql' || topic.startsWith('db/') || topic.startsWith('sql/'))) {
      const topics = this.#listTopics()
      if (topics.includes(topic) || this.#host.canWrite(topic)) {
        out = { dbRoot: null, schemaVersion: 0, policies: {}, tables: [], objects: [] }
      }
    }
    this.#dbSchemaCache.set(topic, out)
    return out
  }

  #openDbPageFile(dbRoot: string): MerklePageFile {
    const hash = parseCasRef(dbRoot)
    return new MerklePageFile({
      dbRoot: hash,
      cas: this.#host.cas,
      partition: this.#host.partition === 'any' ? 'public' : this.#host.partition,
      allowedReadPartitions: this.#host.partition === 'any' ? ['public', 'private'] : [this.#host.partition],
      onMissingCas: missingInTree(hash),
    })
  }

  #statDb(sub: string): ChronologFsStat | null {
    if (sub === '/') return { kind: 'dir', ino: stableIno('/db'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (sub === '/exec') {
      const def = this.#defaultDbTopic()
      if (def === null) return null
      return { kind: 'file', ino: stableIno('/db/exec'), size: 0, mode: 0o222, updatedAtMs: this.#host.timeMs, readOnly: !this.#host.canWrite(def), bytes: new Uint8Array(0), control: { kind: 'db_exec', topic: def } }
    }
    if (sub === '/main.sqlite') {
      const def = this.#defaultDbTopic()
      if (def === null) return null
      return this.#statDbSqlite(def, '/db/main.sqlite')
    }
    const segs = sub.slice(1).split('/')
    const first = segs[0]!
    if (segs.length === 1 && first.endsWith('.sqlite')) {
      const topic = first.slice(0, -'.sqlite'.length)
      return this.#statDbSqlite(topic, '/db' + sub)
    }
    const topic = first
    const rest = segs.length === 1 ? '/' : '/' + segs.slice(1).join('/')
    const schema = this.#dbWritten.has(topic) && (rest === '/' || rest === '/exec') ? {} : this.#dbSchema(topic)
    if (schema === null) return null
    if (rest === '/') return { kind: 'dir', ino: stableIno('/db/' + topic), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (rest === '/exec') {
      return { kind: 'file', ino: stableIno('/db' + sub), size: 0, mode: 0o222, updatedAtMs: this.#host.timeMs, readOnly: !this.#host.canWrite(topic), bytes: new Uint8Array(0), control: { kind: 'db_exec', topic } }
    }
    if (rest === '/schema.json') {
      const bytes = utf8(JSON.stringify(schema, null, 2) + '\n')
      return { kind: 'file', ino: stableIno('/db' + sub), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (rest === '/schema.sql') {
      const objs: unknown[] = Array.isArray(schema.objects) ? (schema.objects as unknown[]) : []
      const lines = objs
        .filter((o): o is Record<string, JsonValue> => isRecord(o) && typeof o.sql === 'string' && !(typeof o.name === 'string' && o.name.startsWith('_rls_')))
        .map(o => {
          const s = (o.sql as string).trim()
          return s.endsWith(';') ? s : `${s};`
        })
      const bytes = utf8(lines.length > 0 ? lines.join('\n\n') + '\n' : '')
      return { kind: 'file', ino: stableIno('/db' + sub), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (rest === '/audit.jsonl') {
      const val = this.#askValue(topic, { query: 'audit', arguments: { limit: 200 } })
      const entries = isRecord(val) && Array.isArray(val.audit) ? val.audit : (isRecord(val) && Array.isArray(val.entries) ? val.entries : [])
      const bytes = utf8(entries.map(e => JSON.stringify(e)).join('\n') + (entries.length ? '\n' : ''))
      return { kind: 'file', ino: stableIno('/db' + sub), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (rest === '/conflicts.json') {
      const val = this.#askValue(topic, { query: 'conflicts', arguments: { unresolvedOnly: true } })
      const bytes = utf8(JSON.stringify(val ?? { conflicts: [] }, null, 2) + '\n')
      return { kind: 'file', ino: stableIno('/db' + sub), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (rest === '/tables') {
      return { kind: 'dir', ino: stableIno('/db' + sub), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    }
    if (rest.startsWith('/tables/')) {
      const file = rest.slice('/tables/'.length)
      if (file.includes('/')) return null
      const isJsonl = file.endsWith('.jsonl')
      const isCsv = file.endsWith('.csv')
      if (!isJsonl && !isCsv) return null
      const tableName = file.slice(0, isJsonl ? -'.jsonl'.length : -'.csv'.length)
      const tables = Array.isArray(schema.tables) ? schema.tables : []
      if (!tables.some(t => isRecord(t) && t.name === tableName)) return null
      const quoted = '"' + tableName.replaceAll('"', '""') + '"'
      const res = this.#askValue(topic, { query: 'sql', arguments: { sql: `SELECT * FROM ${quoted} LIMIT 10000`, params: [] } })
      const cols = isRecord(res) && Array.isArray(res.columns) ? res.columns.map(String) : []
      const rows = isRecord(res) && Array.isArray(res.rows) ? res.rows : []
      let text: string
      if (isJsonl) {
        const lines: string[] = []
        for (const r of rows) {
          if (!Array.isArray(r)) continue
          const obj: Record<string, JsonValue> = {}
          for (let i = 0; i < cols.length; i++) obj[cols[i]!] = (r[i] ?? null) as JsonValue
          lines.push(JSON.stringify(obj))
        }
        text = lines.length ? lines.join('\n') + '\n' : ''
      } else {
        const lines: string[] = [cols.map(c => csvCell(c)).join(',')]
        for (const r of rows) {
          if (!Array.isArray(r)) continue
          lines.push(r.map(v => csvCell((v ?? null) as JsonValue)).join(','))
        }
        text = lines.join('\n') + '\n'
      }
      const bytes = utf8(text)
      return { kind: 'file', ino: stableIno('/db' + sub), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    return null
  }

  #statDbSqlite(topic: string, fullPath: string): ChronologFsStat | null {
    const schema = this.#dbSchema(topic)
    if (schema === null) return null
    const dbRoot = typeof schema.dbRoot === 'string' && CAS_REF_RE.test(schema.dbRoot) ? schema.dbRoot : null
    if (dbRoot === null) {
      return { kind: 'file', ino: stableIno(fullPath), size: 0, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes: new Uint8Array(0) }
    }
    const reader = this.#openDbPageFile(dbRoot)
    return { kind: 'file', ino: stableIno(fullPath), size: reader.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, reader }
  }

  #readdirDb(sub: string): ChronologFsDirEntry[] | null {
    if (sub === '/') {
      const topics = this.#listDbTopics()
      const entries: ChronologFsDirEntry[] = []
      if (topics.length > 0) {
        entries.push({ name: 'exec', kind: 'file', ino: stableIno('/db/exec') })
        entries.push({ name: 'main.sqlite', kind: 'file', ino: stableIno('/db/main.sqlite') })
      }
      for (const t of topics) {
        if (t.includes('/')) continue
        entries.push({ name: t, kind: 'dir', ino: stableIno('/db/' + t) })
        entries.push({ name: `${t}.sqlite`, kind: 'file', ino: stableIno(`/db/${t}.sqlite`) })
      }
      return entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    }
    const segs = sub.slice(1).split('/')
    const topic = segs[0]!
    const schema = this.#dbSchema(topic)
    if (schema === null) return null
    if (segs.length === 1) {
      return [
        { name: 'audit.jsonl', kind: 'file', ino: stableIno(`/db/${topic}/audit.jsonl`) },
        { name: 'conflicts.json', kind: 'file', ino: stableIno(`/db/${topic}/conflicts.json`) },
        { name: 'exec', kind: 'file', ino: stableIno(`/db/${topic}/exec`) },
        { name: 'schema.json', kind: 'file', ino: stableIno(`/db/${topic}/schema.json`) },
        { name: 'schema.sql', kind: 'file', ino: stableIno(`/db/${topic}/schema.sql`) },
        { name: 'tables', kind: 'dir', ino: stableIno(`/db/${topic}/tables`) },
      ]
    }
    if (segs.length === 2 && segs[1] === 'tables') {
      const tables = Array.isArray(schema.tables) ? schema.tables : []
      const out: ChronologFsDirEntry[] = []
      for (const t of tables) {
        if (!isRecord(t) || typeof t.name !== 'string') continue
        out.push({ name: `${t.name}.csv`, kind: 'file', ino: stableIno(`/db/${topic}/tables/${t.name}.csv`) })
        out.push({ name: `${t.name}.jsonl`, kind: 'file', ino: stableIno(`/db/${topic}/tables/${t.name}.jsonl`) })
      }
      return out.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    }
    return null
  }

  // ---- /www ($publications) ---------------------------------------------------------------------

  #wwwBranches(): Record<string, JsonValue> | null {
    const val = this.#askValue('$publications', { kind: 'branches' })
    return isRecord(val) ? val : null
  }

  #wwwTreeIndex(treeRoot: string): { files: Map<string, string>; dirs: Set<string> } {
    const hash = parseCasRef(treeRoot)
    const cached = this.#wwwIndexCache.get(hash)
    if (cached !== undefined) return cached
    const node = this.#host.cas.getSyncView(hash, this.#host.partition)
    if (node === null) return missingInTree(hash)(hash)
    const decoded = decodeTreeNode(node.bytes, node.links)
    const files = new Map<string, string>()
    const dirs = new Set<string>(['/'])
    for (const [path, ref] of Object.entries(decoded.entries)) {
      const norm = path.startsWith('/') ? path : '/' + path
      const fh = extractCasHash(ref)
      if (!fh) continue
      files.set(norm, fh)
      for (let idx = norm.lastIndexOf('/'); idx > 0; idx = norm.lastIndexOf('/', idx - 1)) {
        dirs.add(norm.slice(0, idx))
      }
    }
    const out = { files, dirs }
    this.#wwwIndexCache.set(hash, out)
    return out
  }

  #wwwDefaultTreeRoot(): string | null {
    const pub = this.#wwwBranches()
    if (pub && Array.isArray(pub.branches)) {
      const branches = pub.branches as unknown[]
      const defName = typeof pub.defaultBranch === 'string' ? pub.defaultBranch : 'main'
      const b: unknown = branches.find(x => isRecord(x) && x.name === defName) ?? branches[0]
      if (isRecord(b) && isRecord(b.current) && typeof b.current.treeRoot === 'string') return b.current.treeRoot
    }
    return typeof this.#host.wwwRoot === 'string' && CAS_REF_RE.test(this.#host.wwwRoot) ? this.#host.wwwRoot : null
  }

  #statWwwTree(treeRoot: string | null, rel: string, fullPrefix: string): ChronologFsStat | null {
    if (rel === '/') return { kind: 'dir', ino: stableIno(fullPrefix), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (treeRoot === null) return null
    const idx = this.#wwwTreeIndex(treeRoot)
    if (idx.dirs.has(rel)) return { kind: 'dir', ino: stableIno(fullPrefix + rel), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    const fh = idx.files.get(rel)
    if (fh === undefined) return null
    const reader = openBlobDagSync(this.#host.cas, fh, this.#host.partition, missingInTree(fh))
    return { kind: 'file', ino: stableIno(fullPrefix + rel), size: reader.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, reader }
  }

  #readdirWwwTree(treeRoot: string | null, rel: string, fullPrefix: string, extra: ChronologFsDirEntry[] = []): ChronologFsDirEntry[] | null {
    if (treeRoot === null) return rel === '/' ? extra : null
    const idx = this.#wwwTreeIndex(treeRoot)
    if (!idx.dirs.has(rel)) return null
    const prefix = rel === '/' ? '/' : `${rel}/`
    const map = new Map<string, 'file' | 'dir'>()
    for (const e of extra) map.set(e.name, e.kind)
    for (const d of idx.dirs) {
      if (d !== rel && d.startsWith(prefix) && !d.slice(prefix.length).includes('/')) map.set(d.slice(prefix.length), 'dir')
    }
    for (const f of idx.files.keys()) {
      if (f.startsWith(prefix) && !f.slice(prefix.length).includes('/')) map.set(f.slice(prefix.length), 'file')
    }
    return [...map.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([name, kind]) => ({ name, kind, ino: stableIno(fullPrefix + (rel === '/' ? `/${name}` : `${rel}/${name}`)) }))
  }

  #statWww(sub: string): ChronologFsStat | null {
    if (sub === '/.meta.json') {
      const pub = this.#wwwBranches()
      const bytes = utf8(JSON.stringify(pub ?? { treeRoot: this.#host.wwwRoot ?? null }, null, 2) + '\n')
      return { kind: 'file', ino: stableIno('/www/.meta.json'), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (sub === '/.branches' || sub.startsWith('/.branches/')) {
      const rest = sub.slice('/.branches'.length) || '/'
      if (rest === '/') return { kind: 'dir', ino: stableIno('/www/.branches'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
      const pub = this.#wwwBranches()
      const branches: unknown[] = pub && Array.isArray(pub.branches) ? (pub.branches as unknown[]) : []
      const parts = rest.slice(1).split('/')
      const b: unknown = branches.find(x => isRecord(x) && x.name === parts[0])
      if (!isRecord(b) || !isRecord(b.current) || typeof b.current.treeRoot !== 'string') return null
      const rel = parts.length === 1 ? '/' : '/' + parts.slice(1).join('/')
      return this.#statWwwTree(b.current.treeRoot, rel, `/www/.branches/${parts[0]}`)
    }
    return this.#statWwwTree(this.#wwwDefaultTreeRoot(), sub, '/www')
  }

  #readdirWww(sub: string): ChronologFsDirEntry[] | null {
    if (sub === '/.branches' || sub.startsWith('/.branches/')) {
      const rest = sub.slice('/.branches'.length) || '/'
      const pub = this.#wwwBranches()
      const branches: unknown[] = pub && Array.isArray(pub.branches) ? (pub.branches as unknown[]) : []
      if (rest === '/') {
        return branches
          .filter((b): b is Record<string, JsonValue> => isRecord(b) && typeof b.name === 'string')
          .map(b => ({ name: b.name as string, kind: 'dir' as const, ino: stableIno('/www/.branches/' + (b.name as string)) }))
          .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
      }
      const parts = rest.slice(1).split('/')
      const b: unknown = branches.find(x => isRecord(x) && x.name === parts[0])
      if (!isRecord(b) || !isRecord(b.current) || typeof b.current.treeRoot !== 'string') return null
      const rel = parts.length === 1 ? '/' : '/' + parts.slice(1).join('/')
      return this.#readdirWwwTree(b.current.treeRoot, rel, `/www/.branches/${parts[0]}`)
    }
    const extra: ChronologFsDirEntry[] = sub === '/'
      ? [{ name: '.branches', kind: 'dir', ino: stableIno('/www/.branches') }, { name: '.meta.json', kind: 'file', ino: stableIno('/www/.meta.json') }]
      : []
    return this.#readdirWwwTree(this.#wwwDefaultTreeRoot(), sub, '/www', extra)
  }

  // ---- /proc (proc-tree & OS processes) ---------------------------------------------------------

  #allProcs(): Map<string, { topic: string; proc: Record<string, JsonValue> }> {
    const out = new Map<string, { topic: string; proc: Record<string, JsonValue> }>()
    const topics = this.#listTopics().filter(t => t === 'proc-tree' || t === 'procs' || t.startsWith('proc-tree/'))
    for (const topic of topics) {
      const state = this.#askValue(topic, null)
      const procs = isRecord(state) && isRecord(state.procs) ? state.procs : null
      if (!procs) continue
      for (const [pid, val] of Object.entries(procs)) {
        if (isRecord(val)) out.set(pid, { topic, proc: val })
      }
    }
    return out
  }

  #statProc(sub: string): ChronologFsStat | null {
    if (sub === '/') return { kind: 'dir', ino: stableIno('/proc'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (sub === '/self') return { kind: 'dir', ino: stableIno('/proc/self'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (sub === '/self/info.json') {
      const info = { osTopic: this.#host.osTopic ?? null, sourceTopic: this.#resolveSourceTopic(), dbTopics: this.#listDbTopics(), timeMs: this.#host.timeMs }
      const bytes = utf8(JSON.stringify(info, null, 2) + '\n')
      return { kind: 'file', ino: stableIno('/proc/self/info.json'), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    const segs = sub.slice(1).split('/')
    const pid = segs[0]!
    const entry = this.#allProcs().get(pid)
    if (!entry) return null
    if (segs.length === 1) return { kind: 'dir', ino: stableIno('/proc/' + pid), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (segs.length !== 2) return null
    const file = segs[1]!
    if (file === 'status.json') {
      const bytes = utf8(JSON.stringify({ topic: entry.topic, ...entry.proc }, null, 2) + '\n')
      return { kind: 'file', ino: stableIno('/proc' + sub), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (file === 'cmdline') {
      const args = Array.isArray(entry.proc.args)
        ? entry.proc.args.map(String).join(' ')
        : (typeof entry.proc.command === 'string' ? entry.proc.command : '')
      const bytes = utf8(args + '\n')
      return { kind: 'file', ino: stableIno('/proc' + sub), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (file === 'stdout') {
      const stdout = typeof entry.proc.stdout === 'string' ? entry.proc.stdout : ''
      const bytes = utf8(stdout)
      return { kind: 'file', ino: stableIno('/proc' + sub), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    return null
  }

  #readdirProc(sub: string): ChronologFsDirEntry[] | null {
    if (sub === '/') {
      const entries: ChronologFsDirEntry[] = [{ name: 'self', kind: 'dir', ino: stableIno('/proc/self') }]
      for (const pid of [...this.#allProcs().keys()].sort()) {
        entries.push({ name: pid, kind: 'dir', ino: stableIno('/proc/' + pid) })
      }
      return entries
    }
    if (sub === '/self') return [{ name: 'info.json', kind: 'file', ino: stableIno('/proc/self/info.json') }]
    const segs = sub.slice(1).split('/')
    if (segs.length === 1 && this.#allProcs().has(segs[0]!)) {
      const pid = segs[0]!
      return [
        { name: 'cmdline', kind: 'file', ino: stableIno(`/proc/${pid}/cmdline`) },
        { name: 'status.json', kind: 'file', ino: stableIno(`/proc/${pid}/status.json`) },
        { name: 'stdout', kind: 'file', ino: stableIno(`/proc/${pid}/stdout`) },
      ]
    }
    return null
  }

  // ---- /sys (Plan 9 topic & CAS introspection + control) ----------------------------------------

  #statSys(sub: string): ChronologFsStat | null {
    if (sub === '/') return { kind: 'dir', ino: stableIno('/sys'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (sub === '/log') return { kind: 'dir', ino: stableIno('/sys/log'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (sub === '/log/topics.json') {
      const bytes = utf8(JSON.stringify(this.#listTopics(), null, 2) + '\n')
      return { kind: 'file', ino: stableIno('/sys/log/topics.json'), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
    }
    if (sub === '/cas') return { kind: 'dir', ino: stableIno('/sys/cas'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (sub.startsWith('/cas/')) {
      const raw = sub.slice('/cas/'.length)
      if (raw.includes('/')) return null
      const hash = raw.startsWith('sha256-') ? raw.slice('sha256-'.length) : raw
      if (!HEX64_RE.test(hash) || !this.#host.isAdmittedCas(hash)) return null
      const reader = openBlobDagSync(this.#host.cas, hash, this.#host.partition, missingInTree(hash))
      return { kind: 'file', ino: stableIno('/sys/cas/' + hash), size: reader.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, reader }
    }
    if (sub === '/topics') return { kind: 'dir', ino: stableIno('/sys/topics'), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    if (sub.startsWith('/topics/')) {
      return this.#statSysTopic(sub.slice('/topics/'.length))
    }
    return null
  }

  #statSysTopic(rest: string): ChronologFsStat | null {
    const topics = this.#listTopics()
    // Shorthand: `/sys/topics/<topic>.json` for top-level or nested topic
    if (rest.endsWith('.json') && !rest.endsWith('/state.json')) {
      const topic = rest.slice(0, -'.json'.length)
      if (topics.includes(topic) || (this.#host.queriesLog && topics.length === 0)) {
        const val = this.#askValue(topic, null)
        if (val !== null || topics.includes(topic)) {
          const bytes = utf8(JSON.stringify(val, null, 2) + '\n')
          return { kind: 'file', ino: stableIno('/sys/topics/' + rest), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
        }
      }
    }
    if (rest.endsWith('/state.json')) {
      const topic = rest.slice(0, -'/state.json'.length)
      if (topics.includes(topic) || (this.#host.queriesLog && topics.length === 0)) {
        const val = this.#askValue(topic, null)
        if (val !== null || topics.includes(topic)) {
          const bytes = utf8(JSON.stringify(val, null, 2) + '\n')
          return { kind: 'file', ino: stableIno('/sys/topics/' + rest), size: bytes.byteLength, mode: 0o444, updatedAtMs: this.#host.timeMs, readOnly: true, bytes }
        }
      }
      return null
    }
    if (rest.endsWith('/ctl')) {
      const topic = rest.slice(0, -'/ctl'.length)
      if (!topic) return null
      if (topics.includes(topic) || this.#host.canWrite(topic)) {
        return { kind: 'file', ino: stableIno('/sys/topics/' + rest), size: 0, mode: 0o222, updatedAtMs: this.#host.timeMs, readOnly: !this.#host.canWrite(topic), bytes: new Uint8Array(0), control: { kind: 'topic_ctl', topic } }
      }
      return null
    }
    // Directory for an exact topic or prefix of nested topics (e.g. `os` for `os/desktop`)
    if (topics.includes(rest) || topics.some(t => t.startsWith(rest + '/'))) {
      return { kind: 'dir', ino: stableIno('/sys/topics/' + rest), size: 0, mode: 0o555, updatedAtMs: this.#host.timeMs, readOnly: true }
    }
    return null
  }

  #readdirSys(sub: string): ChronologFsDirEntry[] | null {
    if (sub === '/') {
      return [
        { name: 'cas', kind: 'dir', ino: stableIno('/sys/cas') },
        { name: 'log', kind: 'dir', ino: stableIno('/sys/log') },
        { name: 'topics', kind: 'dir', ino: stableIno('/sys/topics') },
      ]
    }
    if (sub === '/log') return [{ name: 'topics.json', kind: 'file', ino: stableIno('/sys/log/topics.json') }]
    if (sub === '/cas') return []
    if (sub === '/topics' || sub.startsWith('/topics/')) {
      const prefix = sub === '/topics' ? '' : sub.slice('/topics/'.length)
      const topics = this.#listTopics()
      const map = new Map<string, 'file' | 'dir'>()
      if (prefix !== '' && topics.includes(prefix)) {
        map.set('ctl', 'file')
        map.set('state.json', 'file')
      }
      const matchPrefix = prefix === '' ? '' : prefix + '/'
      for (const t of topics) {
        if (!t.startsWith(matchPrefix)) continue
        const tail = t.slice(matchPrefix.length)
        if (!tail) continue
        const slash = tail.indexOf('/')
        if (slash < 0) {
          map.set(tail, 'dir')
          map.set(`${tail}.json`, 'file')
        } else {
          map.set(tail.slice(0, slash), 'dir')
        }
      }
      if (map.size === 0 && prefix !== '') return null
      return [...map.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([name, kind]) => ({ name, kind, ino: stableIno(sub + '/' + name) }))
    }
    return null
  }

  // ---- Unified Public Operations ----------------------------------------------------------------

  stat(rawPath: string): ChronologFsStat | null {
    const s = ChronologFs.split(rawPath)
    if (s === null) return null
    switch (s.ns) {
      case 'src': return this.#statSrc(s.sub)
      case 'db': return this.#statDb(s.sub)
      case 'www': return this.#statWww(s.sub)
      case 'proc': return this.#statProc(s.sub)
      case 'sys': return this.#statSys(s.sub)
    }
  }

  readdir(rawPath: string): ChronologFsDirEntry[] | null {
    const s = ChronologFs.split(rawPath)
    if (s === null) return null
    switch (s.ns) {
      case 'src': return this.#readdirSrc(s.sub)
      case 'db': return this.#readdirDb(s.sub)
      case 'www': return this.#readdirWww(s.sub)
      case 'proc': return this.#readdirProc(s.sub)
      case 'sys': return this.#readdirSys(s.sub)
    }
  }

  /** Write to a writable Chronolog virtual file (`/src/...`, `/db/.../exec`, `/sys/topics/.../ctl`). */
  writeFile(rawPath: string, bytes: Uint8Array, mode = 0o644): number {
    const s = ChronologFs.split(rawPath)
    if (s === null) return ERRNO_INVAL
    if (s.ns === 'db' || s.ns === 'sys') {
      const control = this.stat(rawPath)?.control
      return control === undefined ? ERRNO_ROFS : this.sendControl(control, bytes)
    }
    return s.ns === 'src' ? this.#putSrc(s.sub, PagedFile.over(bytes.slice(), this.#store), mode) : ERRNO_ROFS
  }

  #putSrc(sub: string, content: SrcOverlayFile['content'], mode: number): number {
    const base = this.#ensureSrcBase()
    if (base === null) return ERRNO_ROFS
    if (!this.#host.canWrite(base.topic)) return ERRNO_ACCES
    if (sub === '/' || sub === '/.meta.json' || sub === '/.branches' || sub.startsWith('/.branches/')) return ERRNO_ROFS
    const parent = this.#srcKind(base, parentPath(sub))
    if (parent !== 'dir') return parent === null ? ERRNO_NOENT : ERRNO_NOTDIR
    if (this.#srcKind(base, sub) === 'dir') return ERRNO_ISDIR
    this.#srcChanges(sub)
    this.#srcOverlay.set(sub, { content, mode: mode & 0o111 ? 0o755 : 0o644, updatedAtMs: this.#host.timeMs })
    return ERRNO_SUCCESS
  }

  /** Stage the commands `bytes` holds, which are text: all of them, or none. */
  sendControl(control: ControlFile, bytes: Uint8Array, ended = false): number {
    if (!this.#host.canWrite(control.topic)) return ERRNO_ACCES
    let text: string
    try { text = decodeUtf8(bytes).trim() } catch (error) {
      if (error instanceof CanonicalError) return ERRNO_INVAL
      throw error
    }
    if (!text) return ERRNO_SUCCESS
    if (control.kind === 'db_exec') {
      let statements: JsonValue[]
      if (text.startsWith('{')) {
        let parsed: unknown
        try { parsed = parseJson(text) } catch { return ERRNO_INVAL }
        if (!isRecord(parsed)) return ERRNO_INVAL
        if (Array.isArray(parsed.statements)) statements = parsed.statements as JsonValue[]
        else if (typeof parsed.sql === 'string') statements = [{ sql: parsed.sql, params: Array.isArray(parsed.params) ? (parsed.params as JsonValue[]) : [] }]
        else return ERRNO_INVAL
      } else {
        statements = splitSqlStatements(text).map(sql => ({ sql, params: [] }))
      }
      if (statements.length === 0) return ERRNO_SUCCESS
      return this.#send(control, [{ command: 'exec', arguments: { statements } }], ended)
    }
    // topic_ctl: newline-delimited JSON `{ "command": "...", "arguments": ... }`
    const commands: TopicWrite[] = []
    for (const line of text.split('\n')) {
      const trimmed = line.trim()
      if (!trimmed) continue
      let parsed: unknown
      try { parsed = parseJson(trimmed) } catch { return ERRNO_INVAL }
      if (!isRecord(parsed) || typeof parsed.command !== 'string' || !parsed.command) return ERRNO_INVAL
      commands.push({ command: parsed.command, arguments: parsed.arguments ?? {} })
    }
    return this.#send(control, commands, ended)
  }

  #send(control: ControlFile, commands: readonly TopicWrite[], ended: boolean): number {
    // A command no log can record is none
    try { canonicalJson(commands as unknown as JsonValue, COMMAND_LIMITS) } catch (error) {
      if (error instanceof ProtocolError) return ERRNO_INVAL
      throw error
    }
    const rc = this.#host.stageWrites(control.topic, commands, ended)
    if (rc === ERRNO_SUCCESS && control.kind === 'db_exec') this.#dbWritten.add(control.topic)
    return rc
  }

  mkdir(rawPath: string): number {
    const s = ChronologFs.split(rawPath)
    if (s === null) return ERRNO_INVAL
    if (s.ns !== 'src') return ERRNO_ROFS
    const base = this.#ensureSrcBase()
    if (base === null) return ERRNO_ROFS
    if (!this.#host.canWrite(base.topic)) return ERRNO_ACCES
    if (s.sub === '/' || s.sub === '/.meta.json' || s.sub === '/.branches' || s.sub.startsWith('/.branches/')) return ERRNO_ROFS
    if (this.#srcKind(base, s.sub) !== null) return ERRNO_EXIST
    const parent = this.#srcKind(base, parentPath(s.sub))
    if (parent !== 'dir') return parent === null ? ERRNO_NOENT : ERRNO_NOTDIR
    this.#srcDirs.add(s.sub)
    return ERRNO_SUCCESS
  }

  unlink(rawPath: string): number {
    const s = ChronologFs.split(rawPath)
    if (s === null) return ERRNO_INVAL
    if (s.ns !== 'src') return ERRNO_ROFS
    const base = this.#ensureSrcBase()
    if (base === null) return ERRNO_ROFS
    if (!this.#host.canWrite(base.topic)) return ERRNO_ACCES
    if (s.sub === '/' || s.sub === '/.meta.json' || s.sub === '/.branches' || s.sub.startsWith('/.branches/')) return ERRNO_ROFS
    const kind = this.#srcKind(base, s.sub)
    if (kind !== 'file') return kind === null ? ERRNO_NOENT : ERRNO_ISDIR
    this.#srcChanges(s.sub)
    this.#srcOverlay.delete(s.sub)
    this.#srcDeleted.add(s.sub)
    return ERRNO_SUCCESS
  }

  rmdir(rawPath: string): number {
    const s = ChronologFs.split(rawPath)
    if (s === null) return ERRNO_INVAL
    if (s.ns !== 'src') return ERRNO_ROFS
    const base = this.#ensureSrcBase()
    if (base === null) return ERRNO_ROFS
    if (!this.#host.canWrite(base.topic)) return ERRNO_ACCES
    if (s.sub === '/' || s.sub === '/.meta.json' || s.sub === '/.branches' || s.sub.startsWith('/.branches/')) return ERRNO_ROFS
    const kind = this.#srcKind(base, s.sub)
    if (kind !== 'dir') return kind === null ? ERRNO_NOENT : ERRNO_NOTDIR
    try {
      if (this.#readdirSrc(s.sub)?.length) return ERRNO_NOTEMPTY
    } catch (error) {
      // One that cannot be read holds nothing: removing it is how such source is repaired
      if (!(error instanceof CasContentInvalidError)) throw error
    }
    this.#srcChanges(s.sub)
    this.#srcDirs.delete(s.sub)
    this.#srcDeleted.add(s.sub)
    return ERRNO_SUCCESS
  }

  rename(rawFrom: string, rawTo: string): number {
    const a = ChronologFs.split(rawFrom), b = ChronologFs.split(rawTo)
    if (a === null || b === null || a.ns !== 'src' || b.ns !== 'src') return ERRNO_ROFS
    const base = this.#ensureSrcBase()
    const kind = base === null ? null : a.sub.startsWith('/.') && this.#statSrc(a.sub)?.readOnly ? 'fixed' : this.#srcKind(base, a.sub)
    if (base === null || kind === null) return ERRNO_NOENT
    if (a.sub === b.sub) return ERRNO_SUCCESS
    if (kind !== 'file') return kind === 'dir' ? ERRNO_ISDIR : ERRNO_ROFS
    // A committed file moves by reference
    const written = this.#srcOverlay.get(a.sub), hit = this.#lookupInSourceTree(written === undefined ? base.treeRef : null, a.sub)
    const content = written?.content ?? (hit?.kind === 'file' ? hit.entry : undefined)
    if (content === undefined) return ERRNO_NOENT
    const rc = this.#putSrc(b.sub, content, written?.mode ?? (content instanceof PagedFile ? 0o644 : Number.parseInt(content.mode, 8) & 0o777))
    if (rc !== ERRNO_SUCCESS) return rc
    return this.unlink(rawFrom)
  }

  /**
   * Flush any `/src` edits into a deterministic Git commit + `chronolog-source-tree/v1` tree staged
   * as `source.push`, appending newly written files and directories to `blobs`. A process that changed
   * a file it had changed before a fork commits what it was at the fork first, so that the other side
   * can tell which version its own goes on from: both commits land, or neither.
   */
  async flushWrites(blobs: StagedContent[]): Promise<void> {
    if (!this.#srcChanged || (this.#srcOverlay.size === 0 && this.#srcDeleted.size === 0)) return
    const from = this.#ensureSrcBase()
    if (from === null || !this.#host.canWrite(from.topic)) return
    const { onto, states, untold } = this.#ontoBranch(from, this.#srcStates())
    const last = states.length - 1
    const own = states.flatMap((state, i) => i === last || [...this.#srcForks[i]!.values()].some(was => was !== 'base') ? [state] : []).slice(-COMMITS_AT_ONCE)
    const commits: JsonValue[] = [], entries = new Map<SrcOverlayFile, SourceTreeEntry>()
    let base = onto
    for (const state of own) {
      const message = state !== states[last] ? 'Files as they were when this process was forked' : untold === undefined ? 'Update /src' : `Update /src\n\n${untold}`
      const next = await this.#commitState(base, state, message, blobs, entries)
      if (next === null) continue
      commits.push(next.commit)
      base = next.base
    }
    this.#srcOverlay.clear()
    this.#srcDirs.clear()
    this.#srcDeleted.clear()
    this.#srcForks.length = 0
    if (commits.length === 0) return
    this.#host.stageWrites(onto.topic, [{ command: 'push', arguments: { ref: `refs/heads/${onto.branch}`, expectedOldSha: onto.head, newSha: base.head, commits } }], true)
  }

  /** What was changed at each fork, the oldest first, and what is now. */
  #srcStates(): SrcState[] {
    const states: SrcState[] = [{ files: this.#srcOverlay, deleted: this.#srcDeleted }]
    for (const fork of [...this.#srcForks].reverse()) {
      const files = new Map(states[0]!.files), deleted = new Set(states[0]!.deleted)
      for (const [path, was] of fork) {
        files.delete(path)
        deleted.delete(path)
        if (was === 'deleted') deleted.add(path)
        else if (was !== 'base') files.set(path, was)
      }
      states.unshift({ files, deleted })
    }
    return states
  }

  /**
   * The commit that makes `state` of `base`, or null where it is that already. Only directories
   * with a change below them are read and written again; every other entry stays as it is. In a
   * private domain what is written is sealed: once for each file written (`entries` has those of the
   * commits before) and each directory that changed. The run has read each of those: a call that
   * changes one that cannot be read fails.
   */
  async #commitState(base: SrcBase, state: SrcState, message: string, blobs: StagedContent[], entries: Map<SrcOverlayFile, SourceTreeEntry>): Promise<{ readonly base: SrcBase; readonly commit: JsonValue } | null> {
    const written: StagedContent[] = []
    const { content } = this.#host
    const publicRef = (bytes: Uint8Array, mediaType: string): JsonValue => {
      written.push(bytes)
      return { profile: 'chronolog-blob-v2', visibility: 'public', hash: computeBlobDagHash(bytes), bytes: bytes.byteLength, mediaType }
    }
    const store = (bytes: Uint8Array): Promise<JsonValue> => content?.seal(bytes, 'application/octet-stream') ?? Promise.resolve(publicRef(bytes, 'application/octet-stream'))
    const storeTree = async (tree: JsonValue): Promise<string> => {
      const bytes = utf8(JSON.stringify(tree))
      if (content !== undefined) return content.sealList(bytes, tree, SOURCE_TREE_MEDIA_TYPE)
      const { root, nodes } = contentListNodes(publicRef(bytes, SOURCE_TREE_MEDIA_TYPE), tree)
      written.push(nodes)
      return casRef(root)
    }

    // What changed in each directory: an entry, or null for one that is gone
    const changed = new Map<string, Map<string, SourceTreeEntry | null>>([['/', new Map()]])
    const changes = (dir: string): Map<string, SourceTreeEntry | null> => {
      for (let at = dir; !changed.has(at); at = parentPath(at)) changed.set(at, new Map())
      return changed.get(dir)!
    }
    for (const path of state.deleted) changes(parentPath(path)).set(nameOf(path), null)
    await atOnce([...state.files], async ([path, file]) => {
      const name = nameOf(path)
      let entry = entries.get(file)
      if (entry === undefined) {
        if (file.content instanceof PagedFile) {
          const bytes = file.content.bytes()
          entry = { name, ...gitFile(file.mode, bytes), ref: await store(bytes) }
        } else entry = { ...file.content, name }
        entries.set(file, entry)
      }
      changes(parentPath(path)).set(name, entry)
    })

    let { files, bytes } = base
    const count = (entry: SourceTreeEntry, by: 1 | -1): void => {
      if (isDirMode(entry.mode)) return
      files += by
      bytes += by * refBytes(entry.ref)
    }
    let root: SourceTreeEntry | undefined
    const write = async (dir: string): Promise<void> => {
      const before = this.#baseDir(base, dir, state.deleted), gone = this.#srcDeletedAnc(dir, state.deleted)
      const after = new Map(gone ? NO_ENTRIES : before)
      for (const [name, entry] of changed.get(dir)!) if (entry === null) after.delete(name); else after.set(name, entry)
      for (const entry of before.values()) if (after.get(entry.name) !== entry) count(entry, -1)
      for (const entry of after.values()) if (before.get(entry.name) !== entry) count(entry, 1)
      if (!gone && after.size === before.size && [...after.values()].every(entry => sameEntry(before.get(entry.name), entry))) return
      const name = nameOf(dir)
      // Git has no empty directory, but for the root
      if (after.size === 0 && dir !== '/') { changes(parentPath(dir)).set(name, null); return }
      const inOrder = inGitOrder(after.values())
      const ref = await storeTree({ format: SOURCE_TREE_FORMAT, entries: inOrder.map(e => [e.name, e.mode, e.sha, e.ref]) })
      // The next commit of this run goes on from it
      this.#sourceTrees.set(ref, after)
      const entry: SourceTreeEntry = { name, mode: TREE_MODE, sha: gitObjectSha('tree', encodeGitTree(inOrder)), ref }
      if (dir === '/') root = entry
      else changes(parentPath(dir)).set(name, entry)
    }
    // The deepest first: a directory is written once those in it are
    const levels: string[][] = []
    for (const dir of changed.keys()) (levels[dir === '/' ? 0 : dir.split('/').length - 1] ??= []).push(dir)
    for (const level of levels.reverse()) await atOnce(level, write)
    if (root === undefined) return null

    pushAll(blobs, written)
    const sec = Math.max(0, Math.floor(this.#host.timeMs / 1000))
    const lines = [`tree ${root.sha}`]
    if (base.head !== null) lines.push(`parent ${base.head}`)
    lines.push(`author Chronolog OS <os@chronolog.local> ${sec} +0000`)
    lines.push(`committer Chronolog OS <os@chronolog.local> ${sec} +0000`)
    lines.push('')
    lines.push(message)
    const raw = utf8(lines.join('\n') + '\n')
    const sha = gitObjectSha('commit', raw), treeRef = root.ref as string
    files = Math.max(0, files)
    bytes = Math.max(0, bytes)
    return { base: { ...base, head: sha, treeRef, files, bytes }, commit: { sha, raw: bytesToBase64(raw), treeRef, files, bytes } }
  }

  /**
   * The commit these changes go on, and what of each state is still to be changed there: the branch's,
   * once it has moved, or `base` and all of it where both sides changed a file differently since: then
   * the repository keeps the commits beside the branch. It reads the directories of what changed here.
   *
   * Both sides start at `base`. For a file this process had changed before a fork, they start at the
   * last of its versions the branch has had, which the branch's commits since `base` tell: the other
   * process commits what it took over before its own change of it.
   */
  #ontoBranch(base: SrcBase, states: readonly SrcState[]): { readonly onto: SrcBase; readonly states: readonly SrcState[]; readonly untold?: string } {
    const beside = { onto: base, states }
    const summary = this.#sourceSummary(base.topic), head = summary?.head
    if (typeof head !== 'string' || head === base.head || summary?.defaultBranch !== base.branch) return beside
    type GitObject = Pick<SourceTreeEntry, 'mode' | 'sha'> | undefined
    const objects = new Map<SrcOverlayFile, GitObject>()
    const objectOf = (file: SrcOverlayFile): GitObject => {
      let object = objects.get(file)
      if (object === undefined) objects.set(file, object = file.content instanceof PagedFile ? gitFile(file.mode, file.content.bytes()) : file.content)
      return object
    }
    const at = (treeRef: string | null, path: string): SourceTreeEntry | undefined => {
      const dir = this.#lookupInSourceTree(treeRef, parentPath(path))
      return dir?.kind === 'dir' ? this.#readSourceTree(dir.treeRef).get(nameOf(path)) : undefined
    }
    try {
      const commit = this.#commit(base.topic, head)
      if (commit === null) return beside
      const onto: SrcBase = { ...base, head, ...commit }
      const rest = states.map((): SrcState => ({ files: new Map(), deleted: new Set() })), last = rest.at(-1)!
      const now = states.at(-1)!, paths = new Set([...now.files.keys(), ...now.deleted]), holders = new Set<string>()
      for (const path of paths) for (let dir = parentPath(path); dir !== '/' && !holders.has(dir); dir = parentPath(dir)) holders.add(dir)
      const overDirs: string[] = []
      let line: readonly string[] | null | 'long' | undefined
      for (const path of paths) {
        const was = at(base.treeRef, path), there = at(onto.treeRef, path)
        // A directory goes with what was removed from it, which is named; one that could not be read goes whole
        const whole = was !== undefined && isDirMode(was.mode) && !holders.has(path)
        const object = (entry: SourceTreeEntry | undefined): GitObject => entry !== undefined && isDirMode(entry.mode) && !whole ? undefined : entry
        const versions = [object(was), ...states.map(({ files, deleted }) => {
          const file = files.get(path)
          return file !== undefined ? objectOf(file) : this.#srcDeletedAnc(path, deleted) ? undefined : object(was)
        })]
        const theirs = object(there), first = versions[0]
        if (sameObject(versions.at(-1), theirs)) continue
        let from = 0
        if (this.#srcForkedEarlier || versions.slice(1, -1).some(version => !sameObject(version, first))) {
          line ??= this.#treesSince(base, head)
          if (line === 'long') return { ...beside, untold: `Whether the branch has these files already cannot be told: it has moved by more than ${HISTORY_PAGE * HISTORY_PAGES} commits since.` }
          if (line === null) return beside
          let unknown = false
          for (const treeRef of line) {
            const version = object(at(treeRef, path))
            if (sameObject(version, versions[from])) continue
            const next = versions.findIndex((own, i) => i > from && sameObject(own, version))
            if (next > 0) from = next
            else if (from === 0) unknown = true
          }
          if (unknown && this.#srcForkedEarlier) return beside
        }
        if (!sameObject(theirs, versions[from])) {
          // Only the branch changed it
          if (versions.slice(from).every(version => sameObject(version, versions[from]))) continue
          return beside
        }
        if (now.files.has(path) && !whole && there !== undefined && isDirMode(there.mode)) overDirs.push(path)
        states.forEach(({ files, deleted }, i) => {
          if (i + 1 <= from) return
          const file = files.get(path)
          if (file !== undefined) rest[i]!.files.set(path, file)
          else if (this.#srcDeletedAnc(path, deleted)) rest[i]!.deleted.add(path)
        })
      }
      // A file does not take the place of a directory the branch has files in, nor a directory that of a file
      const emptied = (dir: SourceTreeEntry, path: string): boolean => dir.mode === TREE_MODE &&
        [...this.#readSourceTree(dir.ref).values()].every(entry => last.deleted.has(`${path}/${entry.name}`) || emptied(entry, `${path}/${entry.name}`))
      if (!overDirs.every(path => emptied(at(onto.treeRef, path)!, path))) return beside
      for (const path of last.files.keys()) {
        for (let dir = parentPath(path); dir !== '/'; dir = parentPath(dir)) {
          const entry = at(onto.treeRef, dir)
          if (entry !== undefined && !isDirMode(entry.mode) && !last.deleted.has(dir)) return beside
        }
      }
      return { onto, states: rest }
    } catch (error) {
      // A branch that cannot be read is left as it is
      if (error instanceof CasContentInvalidError) return beside
      throw error
    }
  }

  /**
   * The root directories of the branch's commits after `base` up to `head`, the oldest first, by first
   * parents: null where that does not lead to `base`, and `long` where it is too far.
   */
  #treesSince(base: SrcBase, head: string): readonly string[] | null | 'long' {
    const trees: string[] = []
    let next: JsonValue = head, cursor: JsonValue = null
    for (let page = 0; page < HISTORY_PAGES; page++) {
      const log = this.#askSource(base.topic, { kind: 'log', ref: head, limit: HISTORY_PAGE, ...(cursor === null ? {} : { cursor }) })
      if (!isRecord(log) || !Array.isArray(log.commits)) throw new SourceTreeInvalidError('log')
      // A commit comes before its parents
      for (const commit of log.commits) {
        if (!isRecord(commit) || commit.sha !== next) continue
        if (!isListRef(commit.treeRef) || !Array.isArray(commit.parents)) throw new SourceTreeInvalidError('commit')
        this.#sourceLists.add(parseCasRef(commit.treeRef))
        this.#host.content?.namedList(commit.treeRef)
        trees.push(commit.treeRef)
        next = (commit.parents as readonly JsonValue[])[0] ?? null
        if (next === base.head) return trees.reverse()
        if (next === null) return null
      }
      cursor = log.cursor ?? null
      if (cursor === null) return null
    }
    return 'long'
  }

  /** The entries the base commit has in `dir`: none where it has no such directory, or a removed one that contradicts itself. */
  #baseDir(base: SrcBase, dir: string, deleted: ReadonlySet<string>): ReadonlyMap<string, SourceTreeEntry> {
    try {
      const hit = this.#lookupInSourceTree(base.treeRef, dir)
      return hit?.kind === 'dir' ? this.#readSourceTree(hit.treeRef) : NO_ENTRIES
    } catch (error) {
      if (error instanceof CasContentInvalidError && this.#srcDeletedAnc(dir, deleted)) return NO_ENTRIES
      throw error
    }
  }
}
